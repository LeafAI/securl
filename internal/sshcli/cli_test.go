package sshcli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/vault"
)

const pass = "correct horse battery staple"

type shell struct {
	t   *testing.T
	dir string
}

func newShell(t *testing.T) shell {
	t.Helper()
	dir := t.TempDir()
	if err := vault.NewWithCost(filepath.Join(dir, "vault"), 1, 8, 1).Init(pass); err != nil {
		t.Fatal(err)
	}
	return shell{t, dir}
}

// run types the given answers at the prompts; a nil slice means there is no terminal.
func (s shell) run(answers []string, args ...string) (int, string) {
	var out bytes.Buffer
	env := Env{Config: &config.Config{}, Vault: vault.NewWithCost(filepath.Join(s.dir, "vault"), 1, 8, 1), Out: &out, Err: &out}
	env.Config.Audit.File = filepath.Join(s.dir, "audit.log")
	if answers != nil {
		env.ReadSecret = func() (string, error) {
			if len(answers) == 0 {
				s.t.Fatalf("an unexpected prompt: %s", out.String())
			}
			a := answers[0]
			answers = answers[1:]
			return a, nil
		}
	}
	return Run(args, env), out.String()
}

func (s shell) ok(answers []string, args ...string) string {
	s.t.Helper()
	code, out := s.run(answers, args...)
	if code != 0 {
		s.t.Fatalf("%v: exit %d\n%s", args, code, out)
	}
	return out
}

func TestMakeExportImportAndRemoveAKey(t *testing.T) {
	s := newShell(t)
	s.ok([]string{pass}, "generate", "work", "--comment", "me@host")
	public := s.ok([]string{pass}, "public", "work")
	file := filepath.Join(s.dir, "key")
	s.ok([]string{pass, "file passphrase", "file passphrase"}, "export", "work", file)
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the exported file: %v %v", info, err)
	}
	if code, out := s.run([]string{pass, "file passphrase", "file passphrase"}, "export", "work", file); code == 0 {
		t.Fatalf("an existing file was overwritten: %s", out)
	}
	s.ok([]string{pass}, "delete", "work")
	s.ok([]string{pass, "file passphrase"}, "import", "work", file, "--comment", "me@host")
	// The prompt is part of what was captured, so the key line is compared.
	if got := s.ok([]string{pass}, "public", "work"); got != public {
		t.Errorf("the key changed: %q %q", public, got)
	}
	s.ok([]string{pass}, "policy", "work", "always-ask")
	if out := s.ok([]string{pass}, "list"); !strings.Contains(out, "always-ask") {
		t.Error(out)
	}
	log, _ := os.ReadFile(filepath.Join(s.dir, "audit.log"))
	for _, want := range []string{"ssh_key_generated", "ssh_key_exported", "ssh_key_deleted", "ssh_key_imported", "ssh_key_policy"} {
		if !bytes.Contains(log, []byte(want)) {
			t.Errorf("the audit log has no %s", want)
		}
	}
	if bytes.Contains(log, []byte("PRIVATE KEY")) || bytes.Contains(log, []byte("file passphrase")) {
		t.Error("the audit log holds a secret")
	}
}

func TestNothingChangesWithoutATerminalOrThePassphrase(t *testing.T) {
	s := newShell(t)
	s.ok([]string{pass}, "generate", "work")
	out := filepath.Join(s.dir, "key")
	for _, args := range [][]string{{"generate", "x"}, {"export", "work", out, "--unencrypted"}, {"delete", "work"}, {"policy", "work", "allow"}, {"import", "y", out}} {
		if code, text := s.run(nil, args...); code != 1 || !strings.Contains(text, "terminal") {
			t.Errorf("%v without a terminal: %d %s", args, code, text)
		}
		if code, text := s.run([]string{"not the passphrase at all"}, args...); code != 1 {
			t.Errorf("%v with a wrong passphrase: %d %s", args, code, text)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a file was written")
	}
	if text := s.ok([]string{pass}, "list"); !strings.Contains(text, "work") || !strings.Contains(text, " ask ") {
		t.Errorf("something changed: %s", text)
	}
	if code, _ := s.run([]string{pass, "one passphrase", "another one!"}, "export", "work", out); code != 1 {
		t.Error("two different passphrases were accepted")
	}
}
