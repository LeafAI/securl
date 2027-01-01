package setup

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approverapp/phonefake"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/vault"
)

const joinPass = "a passphrase long enough to use"

var joinSettings = Settings{Site: "https://chat.example.invalid", Email: "securl-bot@example.invalid", Key: newBotKey, UserID: 7, Channel: "securl-abc"}

type box struct {
	Machine
	dir     string
	mu      sync.Mutex
	screen  strings.Builder
	started string
}

func (b *box) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.screen.Write(p)
}
func (b *box) text() string         { b.mu.Lock(); defer b.mu.Unlock(); return b.screen.String() }
func cheap(dir string) *vault.Vault { return vault.NewWithCost(dir, 1, 8, 1) }

func newBox(t *testing.T, host string, chat *chatfake.Server) *box {
	t.Helper()
	b := &box{dir: t.TempDir()}
	b.Machine = Machine{ConfigPath: filepath.Join(b.dir, "config.yaml"), Host: host, Say: b, HTTP: &http.Client{Transport: chat},
		Every: 5 * time.Millisecond, TestTTL: 10 * time.Second, Vault: cheap,
		Passphrase: func(string) (string, error) { return joinPass, nil },
		Confirm:    func(string) bool { return true },
		Start:      func(_ context.Context, pass string) error { b.started = pass; return nil }}
	return b
}

func (b *box) registry(t *testing.T) (*devicehub.Registry, *config.Config) {
	t.Helper()
	cfg, err := config.Load(b.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	v := cheap(cfg.Vault.Dir)
	if err := v.Unlock(joinPass); err != nil {
		t.Fatal(err)
	}
	defer v.Lock()
	r, err := devicehub.Load(v.Get)
	if err != nil {
		t.Fatal(err)
	}
	if key, _ := v.Get(config.ZulipLinkKeyName); r.Active() && string(key) != newBotKey {
		t.Error("the key of the bot is not in the vault")
	}
	return r, cfg
}

func scan(ctx context.Context, t *testing.T, chat *chatfake.Server, code string) string {
	return phonefake.Scan(ctx, t, &http.Client{Transport: chat}, code)
}

// run joins the machines and returns what each side ended with.
func run(t *testing.T, chat *chatfake.Server, show func(Progress), boxes ...*box) (gather error, joins []error) {
	t.Helper()
	return runWith(t, chat, nil, show, boxes...)
}

func runWith(t *testing.T, chat *chatfake.Server, proxies []string, show func(Progress), boxes ...*box) (gather error, joins []error) {
	t.Helper()
	return runBy(t, chat, func(conns []Conn, show func(Progress)) error { return Gather(joinSettings, proxies, conns, show) }, show, boxes...)
}

func runOwn(t *testing.T, chat *chatfake.Server, proxies []string, show func(Progress), boxes ...*box) (gather error, joins []error) {
	t.Helper()
	return runBy(t, chat, func(conns []Conn, show func(Progress)) error { return GatherOwn(proxies, conns, show) }, show, boxes...)
}

func runBy(t *testing.T, chat *chatfake.Server, bring func([]Conn, func(Progress)) error, show func(Progress), boxes ...*box) (gather error, joins []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var conns []Conn
	joins = make([]error, len(boxes))
	var wg sync.WaitGroup
	for i, b := range boxes {
		here, there := net.Pipe()
		conns = append(conns, here)
		wg.Go(func() { joins[i] = b.Join(ctx, there); there.Close() })
	}
	gather = bring(conns, func(p Progress) {
		if p.Code != "" {
			go func() {
				if d := scan(ctx, t, chat, p.Code); d != "" {
					show(Progress{Host: "phone", Digits: d})
				}
			}()
		}
		show(p)
	})
	for _, c := range conns { // as the app does when Gather has returned
		c.(net.Conn).Close()
	}
	wg.Wait()
	return gather, joins
}

func TestSeveralMachinesAreSetUpWithOneCode(t *testing.T) {
	chat := &chatfake.Server{}
	boxes := []*box{newBox(t, "mac", chat), newBox(t, "server", chat), newBox(t, "build", chat)}
	var mu sync.Mutex
	digits, done := map[string]string{}, 0
	err, joins := run(t, chat, func(p Progress) {
		mu.Lock()
		defer mu.Unlock()
		if p.Digits != "" {
			digits[p.Host] = p.Digits
		}
		if p.Done {
			done++
		}
	}, boxes...)
	if err != nil || errors.Join(joins...) != nil {
		t.Fatalf("%v, %v", err, joins)
	}
	mu.Lock()
	defer mu.Unlock()
	if done != 3 || digits["phone"] == "" || digits["phone"] != digits[""] {
		t.Errorf("%d done, digits %v", done, digits)
	}
	seeds := map[string]bool{}
	for _, b := range boxes {
		r, cfg := b.registry(t)
		if len(r.Devices) != 1 || r.Devices[0].Name != "Pixel" || b.started != joinPass || cfg.ZulipLinks == nil || cfg.ZulipLinks.Email != joinSettings.Email || cfg.Vault.IdleLock != 30*time.Minute {
			t.Errorf("%s: %+v, started %v, %+v", b.Host, r.Devices, b.started != "", cfg.ZulipLinks)
		}
		seeds[string(r.Seed)] = true
		raw, _ := os.ReadFile(b.ConfigPath)
		if strings.Contains(string(raw), newBotKey) || strings.Contains(b.text(), newBotKey) || strings.Contains(b.text(), joinPass) {
			t.Errorf("%s: a secret is in the configuration or on the screen", b.Host)
		}
	}
	if len(seeds) != 3 {
		t.Error("two machines share a signing key")
	}
}

// Whatever stops setup, no machine is left with a device or a changed configuration.
func TestASetupThatStopsChangesNoMachine(t *testing.T) {
	for name, spoil := range map[string]func([]*box){
		"other digits":       func(b []*box) { b[0].Confirm = func(string) bool { return false } },
		"no passphrase":      func(b []*box) { b[1].Passphrase = func(string) (string, error) { return "", errors.New("closed") } },
		"a short passphrase": func(b []*box) { b[1].Passphrase = func(string) (string, error) { return "short", nil } },
	} {
		t.Run(name, func(t *testing.T) {
			chat := &chatfake.Server{}
			boxes := []*box{newBox(t, "mac", chat), newBox(t, "server", chat)}
			spoil(boxes)
			err, joins := run(t, chat, func(Progress) {}, boxes...)
			if err == nil || joins[0] == nil || joins[1] == nil {
				t.Errorf("gather %v, machines %v", err, joins)
			}
			for _, b := range boxes {
				if _, err := os.Stat(b.ConfigPath); err == nil || b.started != "" {
					t.Errorf("%s was changed", b.Host)
				}
			}
		})
	}
}

func TestAnExistingMachineKeepsWhatItHas(t *testing.T) {
	const old = "# mine\nlimits: {per_site: 3}\nvault: {idle_lock: 2h}\nzulip_links:\n  site: https://old.example.invalid\n  email: old@example.invalid\n  user_id: 1\n  api_key_file: zulip-links.key\n  answers: {channel: old}\n"
	for _, agree := range []bool{true, false} {
		chat := &chatfake.Server{}
		b := newBox(t, "mac", chat)
		os.WriteFile(b.ConfigPath, []byte(old), 0o600)
		asked := ""
		b.Confirm = func(q string) bool {
			if strings.Contains(q, "old@") {
				asked = q
				return agree
			}
			return true
		}
		err, _ := run(t, chat, func(Progress) {}, b)
		if asked == "" || (err == nil) != agree {
			t.Fatalf("asked %q, %v", asked, err)
		}
		raw, _ := os.ReadFile(b.ConfigPath)
		if !agree {
			if string(raw) != old {
				t.Errorf("changed without consent:\n%s", raw)
			}
			continue
		}
		_, cfg := b.registry(t)
		if cfg.Limits.PerSite != 3 || cfg.Vault.IdleLock != 2*time.Hour || cfg.ZulipLinks.Email != joinSettings.Email || cfg.ZulipLinks.APIKeyFile != "" || cfg.ZulipLinks.Answers != nil || !strings.Contains(string(raw), "# mine") {
			t.Errorf("%s", raw)
		}
		if !strings.HasPrefix(string(raw), "# mine\nlimits: {per_site: 3}\nvault: {idle_lock: 2h}\nzulip_links:\n") {
			t.Errorf("lines that had to stay are different:\n%s", raw)
		}
		if s := b.text(); !strings.Contains(s, "-   email: old@example.invalid") || !strings.Contains(s, "+   email: "+joinSettings.Email) || strings.Contains(s, "per_site") {
			t.Errorf("the changes are not shown:\n%s", s)
		}
		copies, _ := filepath.Glob(b.ConfigPath + ".before-setup-*")
		if len(copies) != 1 {
			t.Fatalf("%v", copies)
		}
		if kept, _ := os.ReadFile(copies[0]); string(kept) != old {
			t.Error("no copy of the old configuration")
		}
	}
}

// A machine that is configured and has no idle lock does not get one: that changes how it behaves, and setup does not need it.
func TestAConfiguredMachineGetsOnlyWhatSetupNeeds(t *testing.T) {
	const old = "limits:\n    per_site:   3   # mine\n\n\nidentity: 'my server'\n"
	b := newBox(t, "mac", &chatfake.Server{})
	os.WriteFile(b.ConfigPath, []byte(old), 0o600)
	ed, err := b.configure(joinSettings)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := ed.Bytes()
	want := old + "zulip_links:\n  site: " + joinSettings.Site + "\n  email: " + joinSettings.Email + "\n  user_id: 7\n"
	if string(now) != want {
		t.Errorf("got:\n%s\nwant:\n%s", now, want)
	}
}
