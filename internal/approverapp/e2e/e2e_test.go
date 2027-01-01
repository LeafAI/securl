//go:build securl_e2e

// Package e2e is securl's side of the end-to-end test of the app: a real server and the real `device add`, with a fake Zulip that the app
// reaches over HTTP. flutter/e2e.sh runs it together with flutter/integration_test.
package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicecli"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/sshagent"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

const pass = "a passphrase long enough to use"

type log struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *log) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *log) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type nobody struct{ t *testing.T }

func (n nobody) Markdown(_ context.Context, title, _ string) error {
	n.t.Errorf("a link was sent: %s", title)
	return nil
}

func TestTheAppAgainstARealServer(t *testing.T) {
	dev := os.Getenv("SECURL_E2E_DEVICE")
	if dev == "" {
		t.Skip("run flutter/e2e.sh")
	}
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", "key-for-a-test-0123456789abcdefg")
	chat := &chatfake.Server{}
	hc := &http.Client{Transport: chat}
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "none.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ZulipLinks = &config.ZulipLinks{Site: "https://chat.example.invalid", Email: "bot@example.invalid", UserID: 7}
	cfg.Vault.IdleLock = 8 * time.Second
	v := vault.NewWithCost(cfg.Vault.Dir, 1, 8, 1)
	if err := v.Init(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := sshkeys.Generate(v, "work", "", ""); err != nil {
		t.Fatal(err)
	}
	v.Lock()

	// What the app reads besides Zulip: the pairing code, and what to do next.
	screen := &log{}
	var mu sync.Mutex
	digits, step := "", "pair"
	set := func(s string) { mu.Lock(); step = s; mu.Unlock(); t.Logf("step: %s", s) }
	mux := http.NewServeMux()
	mux.HandleFunc("/e2e/state", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if d := r.URL.Query().Get("digits"); d != "" {
			digits = d
		}
		json.NewEncoder(w).Encode(map[string]string{"step": step, "code": regexp.MustCompile(`securl-pair:\S+`).FindString(screen.String())})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		res, err := chat.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	})
	l, err := net.Listen("tcp", "127.0.0.1:18765")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, mux)
	defer l.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "flutter", "test", "integration_test/e2e_test.dart", "-d", dev, "--dart-define=SECURL_E2E_URL="+os.Getenv("SECURL_E2E_URL"),
		"--dart-define=SECURL_E2E_REAL_KEYS="+strconv.FormatBool(os.Getenv("SECURL_E2E_REAL_KEYS") == "1"))
	cmd.Dir = "../../../flutter"
	out := &log{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	appDone := make(chan error, 1)
	go func() { appDone <- cmd.Wait(); cancel() }()
	fail := func(what string, args ...any) {
		t.Helper()
		// The app gives up by itself after two minutes, and then says what it was waiting for.
		select {
		case <-appDone:
		case <-time.After(150 * time.Second):
		}
		cancel()
		t.Logf("the app said:\n%s", tail(out.String()))
		t.Fatalf(what, args...)
	}

	if os.Getenv("SECURL_E2E_REAL_KEYS") == "1" {
		go beThePerson(ctx, dev)
	}

	// The code lives five minutes and building the app may take longer, so pairing starts when the app does.
	for !strings.Contains(out.String(), "E2E READY") {
		if ctx.Err() != nil {
			fail("the app did not start")
		}
		time.Sleep(200 * time.Millisecond)
	}
	env := devicecli.Env{Config: cfg, Vault: v, Host: "e2e-computer", Out: screen, Err: screen, HTTP: hc, Every: 200 * time.Millisecond,
		Secret: func() (string, error) { return pass, nil },
		Confirm: func(string) bool {
			for ctx.Err() == nil {
				mu.Lock()
				d := digits
				mu.Unlock()
				if len(d) == 6 {
					return strings.Contains(screen.String(), d[:3]+" "+d[3:])
				}
				time.Sleep(100 * time.Millisecond)
			}
			return false
		}}
	if code := devicecli.Run(ctx, []string{"add", "--channel", "private", "--text"}, env); code != 0 {
		fail("device add: exit %d: %s", code, regexp.MustCompile(`securl-pair:\S+|[█▀▄ ]{20,}`).ReplaceAllString(screen.String(), ""))
	}

	srv, app, err := mcpserver.New(cfg, mcpserver.Options{Notifier: nobody{t}, Vault: v, ZulipHTTP: hc, TypedFirst: true, Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := app.UnlockTyped(pass); err != nil {
		t.Fatal(err)
	}
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}

	set("approve")
	ids, _ := app.Identities()
	if _, err := app.Sign(ctx, ids[0].Public.Marshal(), []byte("data"), sshagent.Caller{}); err != nil {
		fail("an SSH signature that was approved in the app: %v", err)
	}

	set("wake")
	for !v.Wiped() {
		time.Sleep(100 * time.Millisecond)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "vault_unlock", Arguments: map[string]any{"max_block_seconds": 200}})
	if err != nil || res.IsError || v.State() != vault.Unlocked {
		fail("waking the vault from the app: %v %+v", err, res)
	}

	set("reject")
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "session_open", Arguments: map[string]any{"url": "https://gitlab.com", "site": "gitlab", "reason": "end-to-end test", "max_block_seconds": 200}})
	if b, _ := json.Marshal(res); err != nil || !res.IsError || !strings.Contains(string(b), "user_rejected") {
		fail("rejecting a login in the app: %v %s", err, b)
	}

	set("end")
	if err := <-appDone; err != nil {
		fail("the app's own checks: %v", err)
	}
	for _, m := range chat.Sent() {
		if strings.Contains(m.Content, "http") || strings.Contains(m.Content, "gitlab") || strings.Contains(m.Content, "e2e-computer") {
			t.Errorf("the channel can read: %.100s", m.Content)
		}
	}
	t.Logf("%s: paired, approved, woke and rejected", dev)
}

// beThePerson confirms whenever the device asks: with the PIN 1234 on an Android emulator, with a matching face on an iOS simulator.
func beThePerson(ctx context.Context, dev string) {
	run := func(name string, args ...string) string {
		b, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
		return string(b)
	}
	for ctx.Err() == nil {
		if strings.HasPrefix(dev, "emulator-") {
			adb := func(args ...string) string {
				return run(os.Getenv("ANDROID_HOME")+"/platform-tools/adb", append([]string{"-s", dev, "shell"}, args...)...)
			}
			if w := adb("dumpsys", "window"); regexp.MustCompile(`mCurrentFocus=.*(BiometricPrompt|ConfirmDeviceCredential|ConfirmLock)`).MatchString(w) {
				adb("input", "text", "1234")
				adb("input", "keyevent", "66")
			}
		} else {
			run("xcrun", "simctl", "spawn", dev, "notifyutil", "-p", "com.apple.BiometricKit_Sim.pearl.match")
		}
		time.Sleep(1500 * time.Millisecond)
	}
}

func tail(s string) string {
	if len(s) > 6000 {
		s = s[len(s)-6000:]
	}
	return s
}
