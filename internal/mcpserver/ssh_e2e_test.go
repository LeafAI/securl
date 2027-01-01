package mcpserver_test

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/browsertest"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/sshagent"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
	"github.com/LeafAI/securl/internal/web"
)

type sshEnv struct {
	*env
	v    *vault.Vault
	sock string
}

func setupSSH(t *testing.T) *sshEnv {
	t.Helper()
	browsertest.Require(t)
	for _, tool := range []string{"ssh-add", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	if err := web.WriteTo(dir); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.Load(dir + "/nonexistent.yaml")
	cfg.Keys.Dir = dir + "/keys"
	cfg.Security.AllowLocalAddresses = true
	cfg.Web.PageURL = "file://" + dir + "/index.html"
	cfg.Web.TTL = time.Minute
	rec := &recorder{}
	v := testVault(t, cfg)
	srv, app, err := mcpserver.New(cfg, mcpserver.Options{Notifier: rec, Tunnels: localTunnels{}, Log: func(string, ...any) {}, Vault: v})
	if err != nil {
		t.Fatal(err)
	}
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })

	short, err := os.MkdirTemp("/tmp", "sshe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	sock := filepath.Join(short, "ssh.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sshagent.Serve(ctx, l, app, sshagent.Options{CheckPeer: func(net.Conn) error { return nil }})
	}()
	t.Cleanup(func() { cancel(); app.Lock(); <-done })
	return &sshEnv{env: &env{auditFile: cfg.Audit.File, cs: cs, rec: rec, dir: dir, site: httptest.NewServer(nil)}, v: v, sock: sock}
}

type outcome struct {
	out string
	err error
}

// start runs a program that uses the agent, without waiting for it: a signature may need a person first.
func (e *sshEnv) start(t *testing.T, name string, args ...string) <-chan outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + e.dir, "SSH_AUTH_SOCK=" + e.sock}
	ch := make(chan outcome, 1)
	go func() {
		defer cancel()
		b, err := cmd.CombinedOutput()
		ch <- outcome{string(b), err}
	}()
	return ch
}

// sign signs a file with ssh-keygen through the agent, which is what `git commit -S` does with an SSH key.
func (e *sshEnv) sign(t *testing.T, key sshkeys.Key) <-chan outcome {
	t.Helper()
	dir := t.TempDir()
	pub, data := filepath.Join(dir, "key.pub"), filepath.Join(dir, "data")
	if err := os.WriteFile(pub, []byte(key.AuthorizedKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(data, []byte("a commit"), 0o600); err != nil {
		t.Fatal(err)
	}
	return e.start(t, "ssh-keygen", "-Y", "sign", "-n", "git", "-f", pub, data)
}

func (e *sshEnv) key(t *testing.T, name string, policy sshkeys.Policy) sshkeys.Key {
	t.Helper()
	if _, err := sshkeys.Generate(e.v, name, "ed25519", name+"@test"); err != nil {
		t.Fatal(err)
	}
	if err := sshkeys.SetPolicy(e.v, name, policy); err != nil {
		t.Fatal(err)
	}
	k, err := sshkeys.Get(e.v, name)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (e *sshEnv) messages() int {
	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	return len(e.rec.msgs)
}

func finished(t *testing.T, ch <-chan outcome, ok bool) string {
	t.Helper()
	select {
	case r := <-ch:
		if ok != (r.err == nil) {
			t.Fatalf("want success=%v, got %v\n%s", ok, r.err, r.out)
		}
		return r.out
	case <-time.After(100 * time.Second):
		t.Fatal("the program did not end")
		return ""
	}
}

func TestAKeySignsOnlyAfterAPersonApprovesItAndUntilTheApprovalsEnd(t *testing.T) {
	e := setupSSH(t)
	one, two := e.key(t, "work", sshkeys.Ask), e.key(t, "home", sshkeys.Ask)

	// Listing asks nobody.
	list := finished(t, e.start(t, "ssh-add", "-L"), true)
	if !strings.Contains(list, "work@test") || !strings.Contains(list, "home@test") || e.messages() != 0 {
		t.Fatalf("%d messages, listed: %s", e.messages(), list)
	}

	waiting := e.sign(t, one)
	msg := e.rec.wait(t, 1)
	for _, want := range []string{"work", one.Fingerprint, "git", "ssh-keygen", "until"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message does not say %q: %s", want, msg)
		}
	}
	human(t, msg, e.dir, "submit", `{"confirm":"APPROVE"}`, "")
	finished(t, waiting, true)

	finished(t, e.sign(t, one), true)
	if e.messages() != 1 {
		t.Fatalf("an approved key asked again: %d messages", e.messages())
	}

	// Another key is approved by name, and ends when the first does.
	waiting = e.sign(t, two)
	human(t, e.rec.wait(t, 2), e.dir, "submit", `{"confirm":"APPROVE"}`, "")
	finished(t, waiting, true)
	out, bad := e.call(t, "approvals_status", nil)
	if bad || out["active"] != true || len(out["approved"].([]any)) != 2 {
		t.Fatalf("%v", out)
	}

	if out, bad := e.call(t, "approvals_end", nil); bad {
		t.Fatal(out)
	}
	waiting = e.sign(t, one)
	human(t, e.rec.wait(t, 3), e.dir, "reject", "{}", "not me")
	finished(t, waiting, false)

	audit, _ := os.ReadFile(e.auditFile)
	for _, want := range []string{`"ssh_sign"`, `"refused"`, one.Fingerprint} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("the audit log has no %s", want)
		}
	}
	if strings.Contains(string(audit), "PRIVATE KEY") || strings.Contains(string(audit), "a commit") {
		t.Error("the audit log holds a key or the signed data")
	}
}

func TestPoliciesLockingAndRefusedRequests(t *testing.T) {
	e := setupSSH(t)
	every, free := e.key(t, "prod", sshkeys.AlwaysAsk), e.key(t, "ci", sshkeys.Allow)

	finished(t, e.sign(t, free), true)
	if e.messages() != 0 {
		t.Fatal("an allowed key asked")
	}
	for n := 1; n <= 2; n++ {
		waiting := e.sign(t, every)
		human(t, e.rec.wait(t, n), e.dir, "submit", `{"confirm":"APPROVE"}`, "")
		finished(t, waiting, true)
	}

	// Nothing else is served: no key is added or removed through the socket.
	file := filepath.Join(t.TempDir(), "other")
	finished(t, e.start(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", file), true)
	finished(t, e.start(t, "ssh-add", file), false)
	finished(t, e.start(t, "ssh-add", "-D"), false)
	if list := finished(t, e.start(t, "ssh-add", "-L"), true); !strings.Contains(list, "ci@test") {
		t.Fatal(list)
	}

	if out, bad := e.call(t, "ssh_key_list", nil); bad || len(out["keys"].([]any)) != 2 {
		t.Fatalf("%v", out)
	}

	e.v.Lock()
	if list := finished(t, e.start(t, "ssh-add", "-L"), true); !strings.Contains(list, "ci@test [securl is locked, run: securl unlock]") {
		t.Fatalf("a locked vault does not say why it will not sign: %s", list)
	}
	finished(t, e.sign(t, free), false)
	if err := os.Remove(filepath.Join(e.v.Dir(), "ssh-public-keys.json")); err != nil {
		t.Fatal(err)
	}
	if list := finished(t, e.start(t, "ssh-add", "-L"), false); strings.Contains(list, "no identities") {
		t.Fatalf("a locked vault looks empty: %s", list)
	}
}

func TestTheModeOfTheSSHKindOverridesALooserKeyAndEndsAlone(t *testing.T) {
	e := setupSSH(t)
	work, free := e.key(t, "work", sshkeys.Ask), e.key(t, "ci", sshkeys.Allow)
	web, err := approval.JoinVault(e.v, approval.Web, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	waiting := e.sign(t, work)
	human(t, e.rec.wait(t, 1), e.dir, "submit", `{"confirm":"APPROVE"}`, "")
	finished(t, waiting, true)
	if out, bad := e.call(t, "approvals_end", map[string]any{"kind": "db"}); !bad {
		t.Fatalf("%v", out)
	}
	out, bad := e.call(t, "approvals_end", map[string]any{"kind": "ssh"})
	if bad || out["active"] != true || len(out["approved"].([]any)) != 0 || len(out["kinds"].([]any)) != 2 {
		t.Fatalf("%v", out)
	}
	if p, err := approval.Load(e.v, approval.Web); err != nil || p.ID != web.ID || !p.Active(time.Now()) {
		t.Fatalf("web ended too: %+v %v", p, err)
	}
	waiting = e.sign(t, work)
	human(t, e.rec.wait(t, 2), e.dir, "reject", "{}", "ended")
	finished(t, waiting, false)

	if err := approval.SetMode(e.v, approval.SSH, approval.AlwaysAsk, time.Now()); err != nil {
		t.Fatal(err)
	}
	for n := 3; n <= 4; n++ {
		waiting = e.sign(t, free)
		msg := e.rec.wait(t, n)
		if !strings.Contains(msg, "this one signature") {
			t.Errorf("the message promises more: %s", msg)
		}
		human(t, msg, e.dir, "submit", `{"confirm":"APPROVE"}`, "")
		finished(t, waiting, true)
	}
}

// A real login to a real sshd, so that what the agent signs is what a server accepts.
func TestSSHLogsInWithAKeyHeldBySecurl(t *testing.T) {
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("there is no sshd")
	}
	e := setupSSH(t)
	if _, err := sshkeys.Generate(e.v, "a-pq", "mldsa44-ed25519", ""); err != nil {
		t.Fatal(err)
	}
	k := e.key(t, "login", sshkeys.Ask)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	host := filepath.Join(dir, "host")
	finished(t, e.start(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host), true)
	authorized, pub := filepath.Join(dir, "authorized_keys"), filepath.Join(dir, "key.pub")
	for _, f := range []string{authorized, pub} {
		if err := os.WriteFile(f, []byte(k.AuthorizedKey()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(free.Addr().String())
	free.Close()
	conf := filepath.Join(dir, "sshd_config")
	text := "ListenAddress 127.0.0.1\nPort " + port + "\nHostKey " + host + "\nAuthorizedKeysFile " + authorized +
		"\nPidFile " + dir + "/pid\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	server := exec.Command(sshd, "-D", "-e", "-f", conf)
	var serverLog strings.Builder
	server.Stderr = &serverLog
	if err := server.Start(); err != nil {
		t.Skipf("sshd does not start: %v", err)
	}
	t.Cleanup(func() { server.Process.Kill(); server.Wait() })
	up := false
	for i := 0; i < 100 && !up; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			c.Close()
			up = true
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Skipf("sshd did not listen: %s", serverLog.String())
	}

	waiting := e.start(t, "ssh", "-F", "/dev/null", "-p", port, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent="+e.sock, "-i", pub, me.Username+"@127.0.0.1", "echo", "logged-in")
	msg := e.rec.wait(t, 1)
	if !strings.Contains(msg, "SSH login as user "+me.Username) {
		t.Errorf("the message does not say it is a login: %s", msg)
	}
	human(t, msg, e.dir, "submit", `{"confirm":"APPROVE"}`, "")
	if out := finished(t, waiting, true); !strings.Contains(out, "logged-in") {
		t.Fatalf("%s\n%s", out, serverLog.String())
	}

	// A person who runs ssh without -v reads the reason.
	e.v.Lock()
	out := finished(t, e.start(t, "ssh", "-F", "/dev/null", "-p", port, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes", "-o", "IdentityFile=none", "-o", "IdentityAgent="+e.sock, me.Username+"@127.0.0.1", "echo", "logged-in"), false)
	if !strings.Contains(out, "run: securl unlock") {
		t.Errorf("ssh does not say that securl is locked: %s", out)
	}
	t.Logf("%s", out)
}

// The same key kept twice is used under the stricter of its two policies.
func TestAKeyKeptTwiceCannotBeReachedUnderTheLooserPolicy(t *testing.T) {
	e := setupSSH(t)
	k := e.key(t, "a-strict", sshkeys.AlwaysAsk)
	file, _, err := sshkeys.Export(e.v, "a-strict", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b-loose", "0-loose"} {
		if _, err := sshkeys.Import(e.v, name, "", file, nil); err != nil {
			t.Fatal(err)
		}
		if err := sshkeys.SetPolicy(e.v, name, sshkeys.Allow); err != nil {
			t.Fatal(err)
		}
	}
	waiting := e.sign(t, k)
	human(t, e.rec.wait(t, 1), e.dir, "reject", "{}", "no")
	finished(t, waiting, false)
}

// An OpenSSH that does not know the post-quantum type must still use the Ed25519 key beside it.
func TestAPostQuantumKeyDoesNotStopAnOlderClient(t *testing.T) {
	e := setupSSH(t)
	if _, err := sshkeys.Generate(e.v, "a-pq", "mldsa44-ed25519", "pq@test"); err != nil {
		t.Fatal(err)
	}
	k := e.key(t, "b-ed", sshkeys.Allow)
	if list := finished(t, e.start(t, "ssh-add", "-L"), true); !strings.Contains(list, "b-ed@test") {
		t.Fatalf("the Ed25519 key is not listed: %s", list)
	}
	finished(t, e.sign(t, k), true)
	if e.messages() != 0 {
		t.Error("the client asked for a signature by another key")
	}
}
