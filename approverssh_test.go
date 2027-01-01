package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/config"
)

// answering takes connections at the socket called word in dir and says name to each.
func answering(t *testing.T, dir, word, name string) {
	t.Helper()
	os.MkdirAll(dir, 0o711)
	l, err := net.Listen("unix", filepath.Join(dir, word))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, name)
			c.Close()
		}
	}()
}

func TestTheRelayReachesTwoSocketsAndNothingElse(t *testing.T) {
	at := approverHere(t).Dir
	answering(t, at, "connect", "daemon")
	answering(t, at, "pair", "pairing")
	answering(t, at, "other", "other")
	for _, c := range []struct {
		args  []string
		asked string
		code  int
		out   string
	}{{[]string{at}, "connect", 0, "daemon"}, {[]string{at}, "pair", 0, "pairing"}, {[]string{at}, "", 2, ""}, {[]string{at}, "sh", 2, ""}, {[]string{at}, "other", 2, ""},
		{[]string{at}, "../d/connect", 2, ""}, {[]string{at}, "connect; id", 2, ""}, {[]string{at}, "internal-sftp", 2, ""}, {[]string{at, at}, "connect", 2, ""},
		{nil, "connect", 2, ""}, {[]string{"d"}, "connect", 2, ""}, {[]string{at + "x"}, "connect", 1, ""}} {
		held, w := io.Pipe() // a phone that says nothing yet
		var out bytes.Buffer
		if code := runRelay(c.args, c.asked, held, &out, io.Discard); code != c.code || out.String() != c.out {
			t.Errorf("%v %q: %d %q", c.args, c.asked, code, out.String())
		}
		w.Close()
	}
}

func TestTheRelayKeyIsMadeOnce(t *testing.T) {
	c := &config.Config{Approver: approverHere(t)}
	if _, err := connection(c.Approver, nil); err == nil || !strings.Contains(err.Error(), "relay-key") {
		t.Errorf("without a key: %v", err)
	}
	a, err := relayKeyLine(c, "/usr/bin/securl")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := relayKeyLine(c, "/usr/bin/securl"); a != b || !strings.HasPrefix(a, `restrict,command="/usr/bin/securl approver relay `+c.Approver.Dir+`" ecdsa-sha2-nistp256 `) {
		t.Errorf("%s\n%s", a, b)
	}
	if st, _ := os.Stat(c.Approver.Key); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	for _, p := range []string{`/a b/securl`, `/a"/securl`, "/a\n/securl", "/$x/securl"} {
		if _, err := relayKeyLine(c, p); err == nil {
			t.Errorf("%q was written into authorized_keys", p)
		}
	}
}

// The key is tried against the real sshd of this machine: what it can do is up to the line that securl prints, and to sshd.
func TestSSHDLetsTheRelayKeyDoNothingElse(t *testing.T) {
	const sshd = "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no sshd")
	}
	me, err := user.Current()
	if err != nil || me.Uid == "0" {
		t.Skip("needs an account that is not root")
	}
	dir := t.TempDir()
	hostKey := filepath.Join(dir, "host")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %s", out)
	}
	pub, _ := os.ReadFile(hostKey + ".pub")
	free, err := net.Listen("tcp", "127.0.0.1:0") // for sshd
	if err != nil {
		t.Fatal(err)
	}
	door := free.Addr().String()
	free.Close()
	c := &config.Config{Approver: approverHere(t)}
	c.Approver.Address, c.Approver.HostKey = door, string(pub)
	answering(t, c.Approver.Dir, "connect", "daemon")
	answering(t, c.Approver.Dir, "pair", "pairing")
	secret, err := net.Listen("tcp", "127.0.0.1:0") // another service of this computer
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	line, err := relayKeyLine(c, binary(t))
	if err != nil {
		t.Fatal(err)
	}
	keys, conf := filepath.Join(dir, "keys"), filepath.Join(dir, "sshd_config")
	os.WriteFile(keys, []byte(line+"\n"), 0o600)
	_, port, _ := net.SplitHostPort(door)
	os.WriteFile(conf, []byte("ListenAddress 127.0.0.1\nPort "+port+"\nHostKey "+hostKey+"\nAuthorizedKeysFile "+keys+
		"\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile none\nAllowTcpForwarding yes\nAllowStreamLocalForwarding yes\nAllowAgentForwarding yes\nSubsystem sftp internal-sftp\n"), 0o600)
	var log bytes.Buffer
	d := exec.Command(sshd, "-D", "-e", "-f", conf)
	d.Stderr = &log
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Process.Kill(); d.Wait() })

	way, err := connection(c.Approver, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(way.Key)
	want, _ := ssh.NewPublicKey(way.ServerKey)
	dial := func() (*ssh.Client, error) {
		return ssh.Dial("tcp", way.Address, &ssh.ClientConfig{User: me.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(want),
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, Timeout: 3 * time.Second})
	}
	client, err := dial()
	for i := 0; err != nil && i < 50; i++ {
		time.Sleep(50 * time.Millisecond)
		client, err = dial()
	}
	if err != nil {
		d.Process.Kill()
		d.Wait()
		t.Fatalf("%v\n%s", err, log.String())
	}
	defer client.Close()
	run := func(command string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		s.StdinPipe()
		out, err := s.Output(command)
		return string(out), err
	}
	for asked, want := range map[string]string{"connect": "daemon", "pair": "pairing"} {
		if out, err := run(asked); out != want {
			t.Errorf("%s: %q %v", asked, out, err)
		}
	}
	made := filepath.Join(dir, "made")
	for _, asked := range []string{"touch " + made, "connect; touch " + made, "connect $(touch " + made + ")", "sh -c 'touch " + made + "'"} {
		if out, err := run(asked); err == nil || out != "" {
			t.Errorf("%s: %q %v", asked, out, err)
		}
	}
	if _, err := os.Stat(made); err == nil {
		t.Error("the relay key ran a command")
	}
	if s, err := client.NewSession(); err == nil {
		if s.RequestPty("xterm", 24, 80, nil) == nil {
			t.Error("the relay key got a terminal")
		}
		s.Close()
	}
	if s, err := client.NewSession(); err == nil { // sshd runs the relay for it, which refuses
		s.StdinPipe()
		out, _ := s.StdoutPipe()
		s.RequestSubsystem("sftp")
		if b, _ := io.ReadAll(out); len(b) > 0 {
			t.Errorf("sftp answered: %q", b)
		}
		s.Close()
	}
	for network, to := range map[string]string{"tcp": secret.Addr().String(), "unix": filepath.Join(c.Approver.Dir, "connect")} {
		if x, err := client.Dial(network, to); err == nil {
			x.Close()
			t.Errorf("the relay key forwards to %s", network)
		}
	}
	if l, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Error("the relay key opens a port on the server")
	}
}
