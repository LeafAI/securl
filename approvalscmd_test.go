package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/vault"
)

func TestApprovalsPolicyNeedsThePassphraseAndChecksItsWords(t *testing.T) {
	const pass = "correct horse battery staple"
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "none.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.File = filepath.Join(dir, "audit.log")
	v := vault.NewWithCost(dir, 1, 8, 1)
	if err := v.Init(pass); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	typed := func(s string) func() (string, error) { return func() (string, error) { return s, nil } }
	for _, c := range []struct {
		args   []string
		secret func() (string, error)
		code   int
	}{
		{[]string{"ssh"}, typed(pass), 2},
		{[]string{"db", "shared"}, typed(pass), 2},
		{[]string{"web", "always-ask"}, typed(pass), 2},
		{[]string{"ssh", "always-ask"}, nil, 1},
		{[]string{"ssh", "always-ask"}, typed("wrong"), 1},
		{[]string{"ssh", "always-ask"}, typed(pass), 0},
	} {
		var out, errOut bytes.Buffer
		if code := approvalsPolicy(c.args, cfg, v, &out, &errOut, c.secret); code != c.code {
			t.Errorf("%v: exit %d, want %d: %s", c.args, code, c.code, errOut.String())
		}
		if v.State() != vault.Locked {
			t.Fatal("the vault was left open")
		}
	}
	if err := v.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if m, err := approval.ModeOf(v, approval.SSH); err != nil || m != approval.AlwaysAsk {
		t.Errorf("%s %v", m, err)
	}
	if b, _ := os.ReadFile(cfg.Audit.File); strings.Count(string(b), `"approval_policy"`) != 1 {
		t.Errorf("audit: %s", b)
	}
}
