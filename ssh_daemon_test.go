//go:build linux || darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTheDaemonServesTheSSHAgentAndSSHEnvNamesIt(t *testing.T) {
	bin := binary(t)
	home, run := t.TempDir(), shortRuntimeDir(t)
	env := append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "cfg"), "XDG_RUNTIME_DIR="+run)
	command := func(args ...string) (string, error) {
		c := exec.Command(bin, args...)
		c.Env = env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	line, err := command("ssh", "env")
	if err != nil || !strings.HasPrefix(line, "export SSH_AUTH_SOCK='") {
		t.Fatalf("%v: %s", err, line)
	}
	sock := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "export SSH_AUTH_SOCK='"), "'")
	if filepath.Base(sock) != "ssh.sock" || !strings.HasPrefix(sock, run) {
		t.Fatalf("the socket is %s", sock)
	}

	daemon := exec.Command(bin, "daemon")
	daemon.Env = env
	var log strings.Builder
	daemon.Stderr = &log
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Process.Kill() })
	var info os.FileInfo
	for i := 0; i < 200; i++ {
		if info, err = os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("no private socket: %v %v\n%s", info, err, log.String())
	}
	if _, err := exec.LookPath("ssh-add"); err == nil {
		c := exec.Command("ssh-add", "-l")
		c.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
		if out, _ := c.CombinedOutput(); !strings.Contains(string(out), "no identities") {
			t.Errorf("a locked daemon answered: %s", out)
		}
	}
	// The daemon makes the socket again when its file is deleted.
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if _, err = os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Errorf("the socket was not made again: %v", err)
	}
	if out, err := command("approvals", "policy", "ssh", "shared"); err == nil || !strings.Contains(out, "terminal") {
		t.Errorf("%v: %s", err, out)
	}
	// Without a terminal nothing that shows or changes a key runs, whatever the daemon holds.
	if out, err := command("ssh", "list"); err == nil || !strings.Contains(out, "terminal") {
		t.Errorf("%v: %s", err, out)
	}
	if err := daemon.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := daemon.Wait(); err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Error("the socket is left behind")
	}
}
