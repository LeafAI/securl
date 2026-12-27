package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The one-target build makes a package for a single architecture: "-" stands for the other binary.
func TestThePackageCanHoldOneArchitectureOnly(t *testing.T) {
	pkgSkip(t)
	for _, c := range []struct{ arch, host, other string }{{"arm64", "arm64", "x86_64"}, {"amd64", "x86_64", "arm64"}} {
		dir := t.TempDir()
		args := []string{pkgScript, nightlyVersion, "-", "-", filepath.Join(dir, "securl.pkg")}
		args[map[string]int{"arm64": 2, "amd64": 3}[c.arch]] = fakeBinary(t, dir, c.arch, nightlyVersion)
		if b, err := exec.Command("bash", args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c.arch, err, b)
		}
		root := expand(t, args[4])
		out, err := exec.Command("lipo", "-archs", firstMatch(t, root, "*/Payload/securl")).Output()
		if err != nil || strings.TrimSpace(string(out)) != c.host {
			t.Errorf("%s: the binary holds %q: %v", c.arch, out, err)
		}
		dist, _ := os.ReadFile(filepath.Join(root, "Distribution"))
		if !bytes.Contains(dist, []byte(`hostArchitectures="`+c.host+`"`)) || bytes.Contains(dist, []byte(c.other)) {
			t.Errorf("%s: the Installer must offer it to %s Macs only:\n%s", c.arch, c.host, dist)
		}
	}
	if b, err := exec.Command("bash", pkgScript, nightlyVersion, "-", "-", filepath.Join(t.TempDir(), "x.pkg")).CombinedOutput(); err == nil {
		t.Errorf("a package with no binary was built: %s", b)
	}
}

func TestReleaseBuildsOnlyAKnownSingleTarget(t *testing.T) {
	cmd := exec.Command("bash", "scripts/release.sh", filepath.Join(t.TempDir(), "d"), nightlyVersion)
	cmd.Env = append(os.Environ(), "RELEASE_TARGET=plan9/386", "SECURL_DRIVERS=")
	if b, err := cmd.CombinedOutput(); err == nil || !bytes.Contains(b, []byte("RELEASE_TARGET must be one of")) {
		t.Errorf("an unknown target was accepted: %v\n%s", err, b)
	}
}

// A package signed with a self-signed certificate is called untrusted and `installer` refuses it, so it carries no signature,
// whatever certificates the environment names.
func TestThePackageIsNotSigned(t *testing.T) {
	pkgSkip(t)
	pkg, _ := buildPkg(t, nightlyVersion)
	out, _ := exec.Command("pkgutil", "--check-signature", pkg).CombinedOutput()
	if !bytes.Contains(out, []byte("Status: no signature")) {
		t.Errorf("the package is signed: %s", out)
	}
	script, _ := os.ReadFile(pkgScript)
	if bytes.Contains(script, []byte("productsign ")) {
		t.Error("macos-pkg.sh signs the package")
	}
}
