package setup

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostsOfAnSSHConfiguration(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config"), []byte("Include more/*.conf\n# Host no\nHost a b *.corp !c\n  HostName x\nhost=eq\nHost -oProxyCommand=x a\nMatch host z\n"), 0o600)
	os.Mkdir(filepath.Join(dir, "more"), 0o700)
	os.WriteFile(filepath.Join(dir, "more", "1.conf"), []byte("Host inc\nInclude ../config\n"), 0o600)
	if got := strings.Join(Hosts(filepath.Join(dir, "config")), " "); got != "inc a b eq" {
		t.Errorf("%q", got)
	}
	for _, bad := range []string{"", "-oProxyCommand=id", "a b", "a;id", "$(id)", "a\n"} {
		if ValidHost(bad) == nil {
			t.Errorf("%q is taken for a name", bad)
		}
	}
}

// here runs the scripts on this machine, in a home of its own, with a systemctl that only notes what it was asked.
func here(t *testing.T) (run Runner, home string) {
	home = t.TempDir()
	bin := filepath.Join(home, "fakebin")
	os.Mkdir(bin, 0o755)
	for _, n := range []string{"systemctl", "loginctl"} {
		os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\necho \"$(basename \"$0\") $*\" >> \"$HOME/calls\"\n"), 0o755)
	}
	return func(ctx context.Context, _, script string, input []byte) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(string(input))
		return cmd.Output()
	}, home
}

func TestInstallPutsAProgramThatRunsInPlace(t *testing.T) {
	run, home := here(t)
	target := Target{Host: "server", OS: "linux", Arch: "amd64", Systemd: true}
	good := []byte("#!/bin/sh\necho securl new\n")
	if err := Install(t.Context(), run, target, good); err != nil {
		t.Fatal(err)
	}
	at := filepath.Join(home, ".local/bin/securl")
	if b, _ := os.ReadFile(at); string(b) != string(good) {
		t.Errorf("%q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".config/systemd/user/securl.service")); string(b) != unit {
		t.Errorf("%q", b)
	}
	calls, _ := os.ReadFile(filepath.Join(home, "calls"))
	if !strings.Contains(string(calls), "enable securl.service") || strings.Contains(string(calls), "start") {
		t.Errorf("%s", calls)
	}
	// A program that does not run here leaves the old one alone.
	if err := Install(t.Context(), run, target, []byte("#!/bin/sh\nexit 1\n")); err == nil {
		t.Error("a broken program was installed")
	}
	if b, _ := os.ReadFile(at); string(b) != string(good) {
		t.Error("the working program was replaced")
	}
}

func TestProbeAndPlan(t *testing.T) {
	said := func(s string) Runner {
		return func(context.Context, string, string, []byte) ([]byte, error) { return []byte(s), nil }
	}
	tg, err := Probe(t.Context(), said("os=Linux\narch=aarch64\ninstalled=securl 1\nsystemd=yes\n"), "server")
	if err != nil || tg.Arch != "arm64" || tg.OS != "linux" || tg.Linger {
		t.Fatalf("%+v %v", tg, err)
	}
	p, err := tg.Plan("")
	if err != nil || !strings.Contains(strings.Join(p, "\n"), "replace securl 1") || !strings.Contains(strings.Join(p, "\n"), "linger") {
		t.Errorf("%v %v", p, err)
	}
	for name, s := range map[string]string{"a mac": "os=Darwin\narch=arm64\n", "a package": "os=Linux\narch=x86_64\nsystemd=yes\npackage=rpm\n",
		"no systemd": "os=Linux\narch=x86_64\n", "a processor": "os=Linux\narch=riscv64\nsystemd=yes\n"} {
		tg, _ := Probe(t.Context(), said(s), "server")
		if _, err := tg.Plan(""); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
	run, _ := here(t)
	if tg, err := Probe(t.Context(), run, "me"); err != nil || tg.OS == "" {
		t.Errorf("the real script: %+v %v", tg, err)
	}
	if _, err := Probe(t.Context(), func(context.Context, string, string, []byte) ([]byte, error) { return nil, ErrNeedsTerminal }, "x"); !errors.Is(err, ErrNeedsTerminal) {
		t.Errorf("%v", err)
	}
}

func TestAMachineWithAPackageIsUpdatedByAPackage(t *testing.T) {
	tg := Target{Host: "server", OS: "linux", Arch: "amd64", Systemd: true, Package: "rpm"}
	for file, ok := range map[string]bool{"": false, "x.deb": false, "x.exe": false, "/a/x.rpm": true} {
		if p, err := tg.Plan(file); (err == nil) != ok {
			t.Errorf("%q: %v %v", file, p, err)
		}
	}
}
