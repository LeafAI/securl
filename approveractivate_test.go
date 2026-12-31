package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/config"
)

func TestActivateAsksFirstAndNeedsATerminal(t *testing.T) {
	c, _ := approverRig(t)
	dir := t.TempDir()
	a := activation{config: filepath.Join(dir, "config.yaml"), keys: filepath.Join(dir, "ssh", "authorized_keys"), account: "dev", program: "/usr/bin/securl",
		sshConnection: "10.0.0.9 50000 10.0.0.5 22"}
	untouched := func(name string) {
		t.Helper()
		if l, _ := os.ReadDir(dir); len(l) > 0 {
			t.Errorf("%s: something was written: %v", name, l)
		}
	}
	c.in = strings.NewReader("n\n")
	if err := c.activate(t.Context(), a); err == nil {
		t.Error("went on after a no")
	}
	untouched("no")
	b := a
	b.sshConnection = ""
	if err := c.activate(t.Context(), b); err == nil || !strings.Contains(err.Error(), "host:port") {
		t.Errorf("without an address: %v", err)
	}
	b = a
	b.account = "root"
	if err := c.activate(t.Context(), b); err == nil {
		t.Error("root")
	}
	c.secret = nil
	c.in = strings.NewReader("y\n")
	if err := c.activate(t.Context(), a); err == nil {
		t.Error("without a terminal")
	}
	untouched("no terminal")
}

func TestActivateAddsTheSettingsAndLeavesTheRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	const before = "# mine\nidentity: laptop"
	os.WriteFile(path, []byte(before), 0o640)
	c, err := addApprover(path, "10.0.0.5:22", "dev")
	if err != nil || c.Approver.User != "dev" || c.Identity != "laptop" {
		t.Fatalf("%v %+v", err, c)
	}
	b, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(b), before+"\napprover:") {
		t.Errorf("%s", b)
	}
	if again, err := config.Load(path); err != nil || again.Approver != c.Approver {
		t.Errorf("%v", err)
	}
	for _, odd := range []string{"{identity: laptop}\n", "identity: laptop\n...\n", "approver:\n"} { // nothing can be added at the end of these
		os.WriteFile(path, []byte(odd), 0o600)
		if _, err := addApprover(path, "10.0.0.5:22", "dev"); err == nil {
			t.Errorf("%q", odd)
		}
		if b, _ := os.ReadFile(path); string(b) != odd {
			t.Errorf("%q became %q", odd, b)
		}
	}
}

func TestActivateAddsItsKeyOnce(t *testing.T) {
	c := &config.Config{Approver: approverHere(t)}
	line, err := relayKeyLine(c, "/usr/bin/securl")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	for range 2 {
		if err := addKey(path, line); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(path); string(b) != line+"\n" {
		t.Errorf("%s", b)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	mine := "# my own"
	os.WriteFile(path, []byte(mine), 0o600)
	addKey(path, line)
	if b, _ := os.ReadFile(path); string(b) != mine+"\n"+line+"\n" {
		t.Errorf("%s", b)
	}
	_, bare, _ := strings.Cut(line, `" `)
	os.WriteFile(path, []byte(bare+"\n"), 0o600)
	if err := addKey(path, line); err == nil {
		t.Error("the key is there without its restrictions, and nothing was said")
	}
}

func TestDaemonInTheAppNeedsAPersonOnlyTheFirstTime(t *testing.T) {
	c, _ := approverRig(t)
	c.v.Unlock("correct horse battery staple")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if _, _, err := startInApp(t.Context(), c.cfg, path); err == nil { // a test has no terminal
		t.Error("set up without a person")
	}
	c.cfg.Approver = approverHere(t)
	p, _ := approver.New()
	ph := aPhone(t)
	_, ph.Link = phoneKey(t)
	if err := approver.Add(c.v, p.Seed, ph); err != nil {
		t.Fatal(err)
	}
	if _, _, err := startInApp(t.Context(), c.cfg, path); err == nil {
		t.Error("the phone cannot come in without the relay key, and nothing was set up")
	}
	if _, err := relayKeyLine(c.cfg, "/usr/bin/securl"); err != nil {
		t.Fatal(err)
	}
	if cfg, typed, err := startInApp(t.Context(), c.cfg, path); err != nil || cfg != c.cfg || typed != "" {
		t.Errorf("with a paired phone: %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the configuration was written")
	}
}
