package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/vault"
)

// counting is a bot that only counts what it was given.
type counting struct{ n chan string }

func (c counting) Markdown(_ context.Context, title, _ string) error { c.n <- title; return nil }

func firstUnlockServer(t *testing.T, idle time.Duration) (*gateEnv, chan string) {
	t.Helper()
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	cfg.Vault.Dir, cfg.Vault.IdleLock = dir+"/vault", idle
	v := vault.NewWithCost(cfg.Vault.Dir, 1, 8, 1)
	if err := v.Init(gatePass); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	sent := make(chan string, 100)
	srv, s, err := New(cfg, Options{Notifier: counting{sent}, Tunnels: noTunnels{}, Log: func(string, ...any) {}, Vault: v, TypedFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return &gateEnv{s: s, cs: connect(t, s, srv), v: v, cfg: cfg, dir: dir}, sent
}

func TestNoToolSendsAnythingBeforeTheFirstUnlock(t *testing.T) {
	g, sent := firstUnlockServer(t, 0)
	calls := map[string]map[string]any{"vault_unlock": {}}
	for tool, args := range sensitiveCalls {
		calls[tool] = args
	}
	for tool, args := range calls {
		out, isErr := g.call(t, tool, args)
		if !isErr {
			t.Errorf("%s answered while the vault was never opened: %v", tool, out)
		}
		if hint, _ := out["hint"].(string); hint != unlockHintTyped {
			t.Errorf("%s must send the person to a terminal: %v", tool, out)
		}
	}
	if len(sent) != 0 {
		t.Errorf("%d messages before the first unlock", len(sent))
	}
	if st, _ := g.call(t, "vault_status", nil); st["unlock_in_terminal"] != true {
		t.Errorf("the status does not say it: %v", st)
	}
	if err := g.s.UnlockTyped(gatePass); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.call(t, "vault_status", nil); st["unlock_in_terminal"] != nil {
		t.Errorf("once open, nothing is left to say: %v", st)
	}
}

// A wrong passphrase does not count as the first unlock.
func TestAWrongPassphraseLeavesTheFirstUnlockToBeDone(t *testing.T) {
	g, _ := firstUnlockServer(t, 0)
	if g.s.UnlockTyped("not the passphrase at all") == nil {
		t.Fatal("a wrong passphrase opened the vault")
	}
	if out, isErr := g.call(t, "vault_unlock", nil); !isErr || out["code"] != codeTypedUnlock {
		t.Errorf("a link became possible: %v", out)
	}
}

// The secrets go away when the idle time is over, with nobody looking. State and gate are not called before the check, because they
// lock the vault themselves.
func TestTheIdleTimeEndsWithNobodyAsking(t *testing.T) {
	g, _ := firstUnlockServer(t, 300*time.Millisecond)
	if err := g.s.UnlockTyped(gatePass); err != nil {
		t.Fatal(err)
	}
	if !g.s.hasCore() {
		t.Fatal("the vault was opened")
	}
	deadline := time.Now().Add(10 * time.Second)
	for g.s.hasCore() {
		if time.Now().After(deadline) {
			t.Fatal("everything that handles a secret is still there long after the idle time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !g.v.Wiped() {
		t.Error("the vault still holds its key")
	}
}

// However an unlock and the end of the idle time meet, a vault that is open has a timer.
func TestAnOpenVaultAlwaysHasItsIdleTimer(t *testing.T) {
	g, _ := firstUnlockServer(t, 20*time.Millisecond)
	for i := 0; i < 60; i++ {
		if err := g.s.UnlockTyped(gatePass); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(15+i%10) * time.Millisecond)
	}
	deadline := time.Now().Add(10 * time.Second)
	for g.s.hasCore() || !g.v.Wiped() {
		if time.Now().After(deadline) {
			t.Fatal("the vault stayed open with nobody using it")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *Server) hasCore() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.core != nil }

// Without an idle time nothing is locked.
func TestNoIdleTimeMeansNoTimer(t *testing.T) {
	g := gateServer(t, "open", func(c *config.Config) { c.Vault.IdleLock = 0 })
	if g.s.idle != nil {
		t.Error("a timer runs for a vault that never locks itself")
	}
}
