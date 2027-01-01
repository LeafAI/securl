package mcpserver

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/totp"
	"github.com/LeafAI/securl/internal/vault"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The bots' keys and the code that protects the link are in the vault. A daemon takes them when a person opens it, and can still use them
// to ask for the vault to be opened again after it has locked itself.
func TestTheLinkBotWorksFromTheVaultAfterTheFirstUnlock(t *testing.T) {
	const linkKey, hookKey = "link-key-in-the-vault-0123456789", "hook-key-in-the-vault-0123456789"
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", "")
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	cfg.Vault.Dir = dir + "/vault"
	cfg.Security.LinkTOTP.Enabled = true
	cfg.Vault.IdleLock = 300 * time.Millisecond
	cfg.ZulipLinks = &config.ZulipLinks{Site: "https://chat.example.invalid", Email: "links-bot@example.invalid", UserID: 123,
		APIKeyFile: filepath.Join(dir, "links.key"), Answers: &config.ZulipAnswers{Channel: "answers", APIKeyFile: filepath.Join(dir, "answers.key")}}

	v := vault.NewWithCost(cfg.Vault.Dir, 1, 8, 1)
	if err := v.Init(gatePass); err != nil {
		t.Fatal(err)
	}
	secret, _ := totp.NewSecret()
	for name, value := range map[string]string{config.ZulipLinkKeyName: linkKey, config.ZulipAnswersKeyName: hookKey, config.LinkSecretName: totp.FormatSecret(secret)} {
		if err := v.Put(name, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	v.Lock()

	var mu sync.Mutex
	var sent []string
	requests := 0
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		if _, key, _ := r.BasicAuth(); key != linkKey {
			t.Errorf("%s %s with another key", r.Method, r.URL.Path)
		}
		body := `{"result":"success","messages":[]}`
		if r.Method == "POST" {
			r.ParseForm()
			sent = append(sent, r.PostForm.Get("content"))
			body = `{"result":"success","id":42}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	srv, s, err := New(cfg, Options{Notifier: quiet{}, Tunnels: noTunnels{}, Log: func(string, ...any) {}, Vault: v, ZulipHTTP: hc, TypedFirst: true})
	if err != nil {
		t.Fatalf("a daemon starts without its keys: %v", err)
	}
	t.Cleanup(s.Close)
	g := &gateEnv{s: s, cs: connect(t, s, srv), v: v, cfg: cfg, dir: dir}

	if _, isErr := g.call(t, "vault_unlock", nil); !isErr {
		t.Error("a link before the first unlock")
	}
	mu.Lock()
	if requests != 0 {
		t.Errorf("%d requests to Zulip before the first unlock", requests)
	}
	mu.Unlock()

	if err := s.UnlockTyped(gatePass); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); !v.Wiped(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the idle time does not end")
		}
	}
	out, isErr := g.call(t, "vault_unlock", map[string]any{"max_block_seconds": 2})
	if isErr || out["status"] != "pending" {
		t.Fatalf("%v", out)
	}
	// Hiding the link behind every code of its lifetime is slow on purpose, and slower on a busy runner.
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		n := len(sent)
		mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no link was sent")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(sent[0], "vault.invalid") || strings.Contains(sent[0], hookKey) || strings.Contains(sent[0], linkKey) || !strings.Contains(sent[0], "&e=") {
		t.Errorf("the link must hide its contents behind the one-time code:\n%s", sent[0])
	}
}

// Without a usable key each request says so, and none goes to another bot.
func TestAMissingBotKeyStopsNothingButTheLinks(t *testing.T) {
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", "")
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	cfg.Vault.Dir = dir + "/vault"
	cfg.ZulipLinks = &config.ZulipLinks{Site: "https://chat.example.invalid", Email: "links-bot@example.invalid", UserID: 123}
	v := vault.NewWithCost(cfg.Vault.Dir, 1, 8, 1)
	if err := v.Init(gatePass); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	sent := make(chan string, 10)
	_, s, err := New(cfg, Options{Notifier: counting{sent}, Tunnels: noTunnels{}, Log: func(string, ...any) {}, Vault: v, TypedFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.UnlockTyped(gatePass); err != nil {
		t.Fatalf("the vault opens without the bot: %v", err)
	}
	if err := s.links.Markdown(t.Context(), "t", "b"); err == nil || len(sent) != 0 {
		t.Errorf("a link went elsewhere: %v, %d", err, len(sent))
	}
	if _, _, err := New(cfg, Options{Notifier: counting{sent}, Tunnels: noTunnels{}, Log: func(string, ...any) {}, Vault: v}); err == nil {
		t.Error("a server that needs the link for its first unlock cannot start without the key")
	}
}
