//go:build securl_e2e && linux

// Package e2e sets two machines up with the real program, the real ssh, terminals and daemons. Only Zulip, the phone and systemctl are
// stand-ins. It needs sshd and expect. It is for Linux only: on a Mac it would restart the daemon of the person who runs it.
package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approverapp/phonefake"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/setup"
	"github.com/LeafAI/securl/internal/sshtest"
)

const (
	pass   = "a passphrase long enough to use"
	botKey = "key-of-the-bot-0123456789abcdefg"
)

// systemctl starts the daemon as the service would, in the home of its caller.
const systemctl = `#!/bin/sh
echo "$*" >> "$HOME/calls"
case "$*" in *" restart "*)
  [ -f "$HOME/pid" ] && kill "$(cat "$HOME/pid")" && sleep 1
  nohup "$HOME/.local/bin/securl" daemon > "$HOME/daemon.log" 2>&1 < /dev/null &
  echo $! > "$HOME/pid" ;;
esac
exit 0
`

// person answers what a terminal window asks.
const person = `
set timeout 120
spawn -noecho sh $env(SCRIPT)
expect {
  -re {(assphrase[^:\n]*|Repeat it): $} { send "$env(PASS)\r"; exp_continue }
  -re {\[y/N\] $} { send "y\r"; exp_continue }
  eof {}
  timeout { puts TIMEOUT; exit 99 }
}
catch wait r
exit [lindex $r 3]
`

func home(t *testing.T, bin []byte) (dir string, env []string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("sh", "-c", "kill $(cat "+dir+"/pid)").Run()
		if t.Failed() {
			b, _ := os.ReadFile(dir + "/daemon.log")
			t.Logf("daemon of %s:\n%s", dir, b)
		}
		os.RemoveAll(dir)
	})
	for _, d := range []string{"fake", "run", ".local/bin"} {
		os.MkdirAll(filepath.Join(dir, d), 0o700)
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("fake/systemctl", systemctl)
	write("fake/loginctl", "#!/bin/sh\nexit 0\n")
	write("fake/sudo", "#!/bin/sh\necho \"sudo $*\" >> \"$HOME/calls\"\n")
	if bin != nil {
		write(".local/bin/securl", string(bin))
	}
	return dir, []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir + "/cfg", "XDG_RUNTIME_DIR=" + dir + "/run", "PATH=" + dir + "/fake:/usr/bin:/bin:/usr/sbin:/sbin"}
}

func TestTwoMachinesFromNothing(t *testing.T) {
	expect, err := exec.LookPath("expect")
	if err != nil {
		t.Fatal("expect is needed")
	}
	if err := os.MkdirAll("/run/systemd/system", 0o755); err != nil {
		t.Skip(err)
	}
	files := t.TempDir()
	built := filepath.Join(files, "securl_linux_"+runtime.GOARCH)
	cmd := exec.Command("go", "build", "-buildvcs=false", "-tags", "securl_e2e", "-o", built, ".")
	cmd.Dir, cmd.Env = "../../..", append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	bin, _ := os.ReadFile(built)
	os.WriteFile(filepath.Join(files, "securl_macos.pkg"), nil, 0o600)

	chat := &chatfake.Server{}
	l, err := net.Listen("tcp", "127.0.0.1:18765")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := chat.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))

	hereHome, hereEnv := home(t, bin)
	thereHome, thereEnv := home(t, nil)
	// A machine keeps the name that its person gave it.
	os.MkdirAll(filepath.Join(thereHome, "cfg/securl"), 0o700)
	os.WriteFile(filepath.Join(thereHome, "cfg/securl/config.yaml"), []byte("identity: my-server\n"), 0o600)
	thirdHome, thirdEnv := home(t, nil)
	srv := sshtest.Start(t, "SetEnv "+strings.Join(thereEnv, " "))
	srv3 := sshtest.Start(t, "SetEnv "+strings.Join(thirdEnv, " "))
	conf := filepath.Join(files, "ssh_config")
	hosts := ""
	for name, h := range map[string]*sshtest.Server{"server": srv, "third": srv3} {
		hosts += fmt.Sprintf("Host "+name+"\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %s\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n", h.Port, h.User, h.Key)
	}
	os.WriteFile(conf, []byte(hosts), 0o600)
	os.WriteFile(filepath.Join(hereHome, "fake", "ssh"), []byte("#!/bin/sh\nexec /usr/bin/ssh -F "+conf+" \"$@\"\n"), 0o755)
	t.Setenv("PATH", filepath.Join(hereHome, "fake")+":"+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	var mu sync.Mutex
	var windows sync.WaitGroup
	screens := map[string]string{}
	drive := filepath.Join(files, "person.exp")
	os.WriteFile(drive, []byte(person), 0o600)
	s := setup.Session{Files: files, Run: setup.SSH, Binary: filepath.Join(hereHome, ".local/bin/securl"), Wait: 2 * time.Minute,
		Settings: setup.Settings{Site: "https://chat.example.invalid", Email: "bot@example.invalid", Key: botKey, UserID: 7, Channel: "securl-abc"},
		Window: func(_ context.Context, title, script string) error {
			f, err := os.CreateTemp(files, "window")
			if err != nil {
				return err
			}
			f.WriteString(script)
			f.Close()
			windows.Go(func() {
				c := exec.CommandContext(ctx, expect, drive)
				c.Env = append(append([]string{}, hereEnv...), "TERM=xterm", "PASS="+pass, "SCRIPT="+f.Name())
				// A file and not a pipe: the daemon that the stand-in of systemctl starts would keep a pipe open.
				screen, _ := os.Create(f.Name() + ".out")
				c.Stdout, c.Stderr = screen, screen
				err := c.Run()
				if err != nil {
					t.Errorf("the window of %s: %v", title, err)
				}
				out, _ := os.ReadFile(screen.Name())
				mu.Lock()
				screens[title] = string(out)
				mu.Unlock()
			})
			return nil
		}}
	digits := make(chan string, 2)
	hc := &http.Client{Transport: chat}
	show := func(e setup.Event) {
		t.Logf("%s %s", e.Step, e.Host)
		switch e.Step {
		case "code":
			go func() { digits <- phonefake.Scan(ctx, t, hc, e.Text) }()
		case "digits":
			digits <- e.Text
		}
	}
	err = s.Start(ctx, []setup.Choice{{}, {Host: "server"}}, show)
	if err != nil {
		cancel()
	}
	windows.Wait()
	for n, s := range screens {
		t.Logf("window %s:\n%s", n, s)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(screens["server"], "ready on my-server") {
		t.Error("the server lost its name")
	}
	if a, b := <-digits, <-digits; a != b || len(a) != 6 {
		t.Errorf("the digits differ: %q %q", a, b)
	}

	// Another machine later: nothing is given but the passphrases, and this computer stays as it is.
	configHere := filepath.Join(hereHome, "cfg/securl/config.yaml")
	before, _ := os.ReadFile(configHere)
	pidBefore, _ := os.ReadFile(filepath.Join(hereHome, "pid"))
	more := s
	more.Settings, more.Own = setup.Settings{}, true
	if err = more.Start(ctx, []setup.Choice{{}, {Host: "third"}}, show); err != nil {
		cancel()
	}
	windows.Wait()
	t.Logf("window here:\n%s\nwindow third:\n%s", screens["this computer"], screens["third"])
	if err != nil {
		t.Fatal(err)
	}
	if a, b := <-digits, <-digits; a != b || len(a) != 6 {
		t.Errorf("the digits differ: %q %q", a, b)
	}
	after, _ := os.ReadFile(configHere)
	pidAfter, _ := os.ReadFile(filepath.Join(hereHome, "pid"))
	if string(after) != string(before) || string(pidAfter) != string(pidBefore) {
		t.Error("the configuration of this computer changed, or its daemon was started anew")
	}

	for name, m := range map[string]struct {
		home string
		env  []string
	}{"here": {hereHome, hereEnv}, "server": {thereHome, thereEnv}, "third": {thirdHome, thirdEnv}} {
		run := func(args ...string) string {
			c := exec.Command(filepath.Join(m.home, ".local/bin/securl"), args...)
			c.Env = m.env
			out, _ := c.CombinedOutput()
			return string(out)
		}
		if out := run("daemon", "status"); !strings.Contains(out, "vault unlocked") {
			t.Errorf("%s: %s", name, out)
		}
		if out := run("session", "list"); !strings.Contains(out, `"sessions"`) {
			t.Errorf("%s: %s", name, out)
		}
		conf, _ := os.ReadFile(filepath.Join(m.home, "cfg/securl/config.yaml"))
		if !strings.Contains(string(conf), "bot@example.invalid") || strings.Contains(string(conf), botKey) {
			t.Errorf("%s: %s", name, conf)
		}
		if left, _ := exec.Command("grep", "-rlE", regexp.QuoteMeta(botKey)+"|"+regexp.QuoteMeta(pass), m.home).Output(); len(left) > 0 {
			t.Errorf("%s: a secret can be read in %s", name, left)
		}
	}
	if left, _ := filepath.Glob("/tmp/securl-setup-*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	for _, s := range screens {
		if strings.Contains(s, pass) || strings.Contains(s, botKey) {
			t.Error("a secret was on a screen")
		}
	}
}
