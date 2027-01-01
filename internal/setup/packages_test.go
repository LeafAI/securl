package setup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPackagesThatAreOnTheMachine(t *testing.T) {
	run, home := here(t)
	old := time.Now().Add(-time.Hour)
	for _, n := range []string{"builds/it's new/securl-2.rpm", "securl-1.rpm", ".cache/securl-0.rpm", "other.rpm"} {
		p := filepath.Join(home, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, nil, 0o600)
		if n == "securl-1.rpm" {
			os.Chtimes(p, old, old)
		}
	}
	got, err := Packages(t.Context(), run, "server")
	if err != nil {
		t.Fatal(err)
	}
	got = slices.DeleteFunc(got, func(p string) bool { return !strings.Contains(p, filepath.Base(filepath.Dir(home))) }) // what else is in /tmp
	if len(got) != 2 || !strings.HasSuffix(got[0], "it's new/securl-2.rpm") || !strings.HasSuffix(got[1], "/securl-1.rpm") {
		t.Errorf("%q", got)
	}
}

func TestAPackageOnTheMachineIsLookedAtFirst(t *testing.T) {
	run, home := here(t)
	rpm := `#!/bin/sh
for f; do :; done
cat "$f"
`
	os.WriteFile(filepath.Join(home, "fakebin/rpm"), []byte(rpm), 0o755)
	tg := Target{Host: "server", OS: "linux", Arch: "amd64", Systemd: true}
	for name, c := range map[string]struct{ text, want string }{
		"good it's.rpm": {"securl x86_64 1.2\n", ""},
		"arm.rpm":       {"securl aarch64 1.2\n", "is for aarch64"},
		"nginx.rpm":     {"nginx x86_64 1.2\n", "not of securl"},
		"broken.rpm":    {"", "cannot read"},
	} {
		os.WriteFile(filepath.Join(home, name), []byte(c.text), 0o600)
		v, err := inspect(t.Context(), run, tg, "~/"+name)
		if c.want == "" && (err != nil || v != "1.2") || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %q %v", name, v, err)
		}
	}
	for _, p := range []string{"~/absent.rpm", "securl.rpm", "", "/tmp/a\nb.rpm"} {
		if _, err := inspect(t.Context(), run, tg, p); err == nil {
			t.Errorf("%q was taken", p)
		}
	}
}

// The package stays on its machine: it is copied there to where the terminal window installs it from, and is not sent.
func TestAPackageOnTheMachineIsInstalledFromThere(t *testing.T) {
	var scripts []string
	s := Session{Run: func(_ context.Context, _, script string, input []byte) ([]byte, error) {
		scripts = append(scripts, script)
		switch {
		case len(input) > 0:
			t.Error("something was sent")
		case script == probe:
			return []byte("os=Linux\narch=x86_64\nsystemd=yes\npackage=rpm\n"), nil
		case strings.Contains(script, "mktemp"):
			return []byte("/tmp/securl-setup-abc123\n"), nil
		case strings.Contains(script, "rpm -qp"):
			return []byte("securl x86_64 1.2\n"), nil
		}
		return nil, nil
	}}
	script, _, err := s.prepare(t.Context(), "/tmp/x.sock", Choice{Host: "server", Package: "~/my builds/securl.rpm", Remote: true})
	if err != nil {
		t.Fatal(err)
	}
	if last := scripts[len(scripts)-1]; last != `f="$HOME"/'my builds/securl.rpm'; cp -- "$f" /tmp/securl-setup-abc123/securl.rpm` {
		t.Error(last)
	}
	if !strings.Contains(script, "sudo dnf install -y /tmp/securl-setup-abc123/securl.rpm") {
		t.Error(script)
	}
}
