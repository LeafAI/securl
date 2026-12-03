package configcli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Asked: the address, the name, the environment, and what an agent may reach. Everything else is a default that is not written.
func TestSiteVaultAsksForTheAddressTheNameTheEnvironmentAndThePathsAndWritesOnlyThose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// address, name (default), environment (1 = dev), paths, writes? (no)
	r := run(t, path, "https://vault.dev.corp.example:8200\n\n1\nsecret/data/app, secret/metadata/app\nn\n", "site", "vault")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	c := load(t, path)
	if len(c.VaultSites) != 1 {
		t.Fatalf("sites: %+v", c.VaultSites)
	}
	v := c.VaultSites[0]
	if v.Name != "vault" && v.Name != "vault-dev" || v.MatchHost != "vault.dev.corp.example" || v.Environment != "dev" ||
		strings.Join(v.AllowedPaths, ",") != "secret/data/app,secret/metadata/app" || v.AllowWrites {
		t.Errorf("spec %+v", v)
	}
	b, _ := readFile(t, path)
	for _, never := range []string{"auth_mount", "namespace", "allow_writes", "max_session", "allow_dynamic", "8200", "password", "token"} {
		if strings.Contains(b, never) {
			t.Errorf("the file holds %q, which was not chosen:\n%s", never, b)
		}
	}
	for _, want := range []string{"securl doctor", "read only", "secret/data/app"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the output does not say %q:\n%s", want, r.out)
		}
	}
}

func TestSiteVaultWithFlagsAsksNothingAndDoesNotNeedATerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "", "site", "vault", "--url", "https://vault.test.corp.example", "--name", "vt", "--environment", "test",
		"--paths", "kv/data/team-a/app", "--auth-mount", "corp-ldap", "--namespace", "team-a")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	v := load(t, path).VaultSites[0]
	if v.Name != "vt" || v.Environment != "test" || v.AuthMount != "corp-ldap" || v.Namespace != "team-a" || v.AllowWrites || len(v.AllowedPaths) != 1 {
		t.Errorf("spec %+v", v)
	}
}

// Allowing writes is a decision about risk: it is confirmed, and a script has to say so on purpose.
func TestSiteVaultWritesNeedAnExplicitYes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "", "site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--allow-writes")
	if r.code == 0 || !strings.Contains(r.out+r.err, "--yes-allow-writes") {
		t.Errorf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	r = run(t, path, "", "site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--allow-writes", "--yes-allow-writes")
	if r.code != 0 || !load(t, path).VaultSites[0].AllowWrites {
		t.Errorf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	// asked: the default answer is no
	path2 := filepath.Join(t.TempDir(), "c.yaml")
	r = run(t, path2, "https://vault.dev.corp.example\nv\n1\nsecret/data/app\ny\nn\n", "site", "vault")
	if r.code != 0 || load(t, path2).VaultSites[0].AllowWrites {
		t.Errorf("a 'no' to the confirmation still allowed writes: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

func TestSiteVaultRefusesWhatCannotWorkAtTheQuestion(t *testing.T) {
	for name, args := range map[string][]string{
		"production":            {"--url", "https://v.example", "--name", "v", "--environment", "production", "--paths", "secret/data/app"},
		"no paths":              {"--url", "https://v.example", "--name", "v", "--environment", "dev"},
		"sys path":              {"--url", "https://v.example", "--name", "v", "--environment", "dev", "--paths", "sys/mounts"},
		"star":                  {"--url", "https://v.example", "--name", "v", "--environment", "dev", "--paths", "*"},
		"a built-in name":       {"--url", "https://v.example", "--name", "gitlab", "--environment", "dev", "--paths", "secret/data/app"},
		"a url with path":       {"--url", "https://v.example/ui", "--name", "v", "--environment", "dev", "--paths", "secret/data/app"},
		"plain http":            {"--url", "http://v.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app"},
		"a flag for a password": {"--url", "https://v.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--password", "x"},
		"a flag for a token":    {"--url", "https://v.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--token", "x"},
	} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		r := run(t, path, "", append([]string{"site", "vault"}, args...)...)
		if r.code == 0 {
			t.Errorf("%s: accepted\n%s%s", name, r.out, r.err)
		}
		if strings.Contains(r.out+r.err, "x\n") && strings.Contains(name, "flag for") && !strings.Contains(r.out+r.err, "never") {
			t.Errorf("%s: the refusal does not say a credential is never given here: %s%s", name, r.out, r.err)
		}
	}
}

func TestSiteVaultSaysWhatItWillAndWillNotDo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "", "site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	for _, want := range []string{"LDAP", "never sees the token", "auth/", "sys/", "securl doctor"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the output does not say %q:\n%s", want, r.out)
		}
	}
}

func TestSiteVaultAllowedHostsAreOfferedWhenTheyAreSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "", "set", "security.allowed_hosts", "*.corp.example"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	r := run(t, path, "", "site", "vault", "--url", "https://vault.other.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app")
	if r.code == 0 || !strings.Contains(r.out+r.err, "allowed_hosts") {
		t.Errorf("a host outside the allow-list is saved: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

func TestSiteVaultReplacesAndRemoveFindsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	args := []string{"site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app"}
	if r := run(t, path, "", args...); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	r := run(t, path, "", append(args, "--paths", "secret/data/other")...)
	if r.code != 0 || !strings.Contains(r.out, "replaced") {
		t.Errorf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if c := load(t, path); len(c.VaultSites) != 1 || c.VaultSites[0].AllowedPaths[0] != "secret/data/other" {
		t.Errorf("sites %+v", c.VaultSites)
	}
	if l := run(t, path, "", "site", "list"); !strings.Contains(l.out, "Vault") || !strings.Contains(l.out, "vault.dev.corp.example") {
		t.Errorf("list:\n%s", l.out)
	}
	if rm := run(t, path, "", "site", "remove", "v"); rm.code != 0 {
		t.Errorf("remove by name: %s%s", rm.out, rm.err)
	}
	if c := load(t, path); len(c.VaultSites) != 0 {
		t.Errorf("not removed: %+v", c.VaultSites)
	}
}

// The flags are written in the documents, and a document that sends somebody to a flag the command does not have is worse than none. So
// every flag the command parses is named in the guide, and every flag the guide names for it is one the command parses.
func TestTheFlagsOfSiteVaultAreTheOnesTheGuideNames(t *testing.T) {
	src, err := os.ReadFile("vault_site.go")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`fs\.(?:StringVar|BoolVar)\(&f\.\w+, "([a-z-]+)"`).FindAllStringSubmatch(string(src), -1) {
		have[m[1]] = true
	}
	if len(have) < 9 {
		t.Fatalf("found only %d flags in vault_site.go: %v", len(have), have)
	}
	b, err := os.ReadFile("../../docs/OPERATING.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	i := strings.Index(doc, "### Vault, signed in to with LDAP")
	sec := doc[i:]
	if j := strings.Index(sec[10:], "\n### "); j >= 0 {
		sec = sec[:j+10]
	}
	for _, flag := range []string{"url", "name", "environment", "paths", "yes-allow-writes", "allow-writes"} {
		if !have[flag] {
			t.Errorf("the command has no --%s, and the guide names it", flag)
		}
		if !strings.Contains(sec, "--"+flag) {
			t.Errorf("the guide does not name --%s", flag)
		}
	}
	for _, m := range regexp.MustCompile(`--([a-z][a-z-]+)`).FindAllStringSubmatch(sec, -1) {
		if !have[m[1]] {
			t.Errorf("the guide names --%s for site vault, which the command does not have", m[1])
		}
	}
	// the usage string and the flag error list every flag, so that a person who mistypes one is told the valid ones
	for flag := range have {
		if !strings.Contains(string(src), "--"+flag) {
			t.Errorf("--%s is not in the message a mistyped flag gets", flag)
		}
	}
}

// The default of a question about risk is the safe answer: a person who only presses Enter allows nothing.
func TestPressingEnterAtTheWritesQuestionsAllowsNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// address, name (default), environment (default dev), paths, "also change?" (Enter)
	r := run(t, path, "https://vault.dev.corp.example\n\n\nsecret/data/app\n\n", "site", "vault")
	if r.code != 0 || load(t, path).VaultSites[0].AllowWrites {
		t.Fatalf("Enter at the first question allowed writes: exit %d\n%s%s", r.code, r.out, r.err)
	}
	// said yes to the first, Enter at the second
	path2 := filepath.Join(t.TempDir(), "c.yaml")
	r = run(t, path2, "https://vault.dev.corp.example\n\n\nsecret/data/app\ny\n\n", "site", "vault")
	if r.code != 0 || load(t, path2).VaultSites[0].AllowWrites {
		t.Errorf("Enter at the confirmation allowed writes: exit %d\n%s%s", r.code, r.out, r.err)
	}
	// both yes
	path3 := filepath.Join(t.TempDir(), "c.yaml")
	r = run(t, path3, "https://vault.dev.corp.example\n\n\nsecret/data/app\ny\ny\n", "site", "vault")
	if r.code != 0 || !load(t, path3).VaultSites[0].AllowWrites {
		t.Errorf("two yeses did not allow writes: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// --allow-writes by itself is never enough: the check and the result are one thing, and this holds the result for each way to give it.
func TestWritesComeOnlyFromBothFlags(t *testing.T) {
	for name, extra := range map[string][]string{"neither": nil, "yes only": {"--yes-allow-writes"}, "allow only": {"--allow-writes"}, "both": {"--allow-writes", "--yes-allow-writes"}} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		args := append([]string{"site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app"}, extra...)
		r := run(t, path, "", args...)
		want := name == "both"
		if want && r.code != 0 || !want && name != "allow only" && r.code != 0 {
			t.Errorf("%s: exit %d\n%s%s", name, r.code, r.out, r.err)
			continue
		}
		if r.code == 0 && load(t, path).VaultSites[0].AllowWrites != want {
			t.Errorf("%s: writes = %v", name, !want)
		}
	}
}

func TestAScriptNeverWidensAllowedHostsAndAPersonIsAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "", "set", "security.allowed_hosts", "*.corp.example"); r.code != 0 {
		t.Fatal(r.out, r.err)
	}
	r := run(t, path, "", "site", "vault", "--url", "https://vault.other.example", "--name", "v", "--environment", "dev", "--paths", "secret/data/app")
	if r.code == 0 || !strings.Contains(r.out+r.err, "script") {
		t.Errorf("a script widened the list or did not say why it did not: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got, _ := readFile(t, path); strings.Contains(got, "vault.other.example") {
		t.Errorf("the host was added:\n%s", got)
	}
	// a person says yes: the host is added and the site saved
	r = run(t, path, "https://vault.other.example\n\n\nsecret/data/app\nn\ny\n", "site", "vault")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got, _ := readFile(t, path); !strings.Contains(got, "vault.other.example") || len(load(t, path).VaultSites) != 1 {
		t.Errorf("not added:\n%s", got)
	}
	// a person says no: nothing is saved
	path2 := filepath.Join(t.TempDir(), "c.yaml")
	run(t, path2, "", "set", "security.allowed_hosts", "*.corp.example")
	r = run(t, path2, "https://vault.other.example\n\n\nsecret/data/app\nn\nn\n", "site", "vault")
	if r.code == 0 || len(load(t, path2).VaultSites) != 0 {
		t.Errorf("a refusal still saved the site: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// A site that the loader would refuse is refused before it is written, with the same words, so that a file is never left that will not load.
func TestASiteThatTheLoaderWouldRefuseIsNeverWritten(t *testing.T) {
	for name, args := range map[string][]string{
		"a reserved name":      {"--name", "redis", "--environment", "dev", "--paths", "secret/data/app"},
		"a dynamic engine":     {"--name", "v", "--environment", "dev", "--paths", "database/creds/ro"},
		"a refused prefix":     {"--name", "v", "--environment", "dev", "--paths", "secret/data/app,auth/token"},
		"a bad mount":          {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--auth-mount", "a/b"},
		"a bad namespace":      {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--namespace", "a b"},
		"a negative session":   {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--max-session", "-1h"},
		"a zero session":       {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--max-session", "0s"},
		"a session too long":   {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--max-session", "25h"},
		"a session not a time": {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "--max-session", "soon"},
		"a stray argument":     {"--name", "v", "--environment", "dev", "--paths", "secret/data/app", "extra"},
	} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		r := run(t, path, "", append([]string{"site", "vault", "--url", "https://vault.dev.corp.example"}, args...)...)
		if r.code == 0 {
			t.Errorf("%s: accepted\n%s%s", name, r.out, r.err)
		}
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), "vault_sites") {
			t.Errorf("%s: a site was written:\n%s", name, b)
		}
	}
	// the flags that are given for what they say
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "", "site", "vault", "--url", "https://vault.dev.corp.example", "--name", "v", "--environment", "dev",
		"--paths", "database/creds/ro", "--allow-dynamic-credentials", "--max-session", "90m")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if v := load(t, path).VaultSites[0]; !v.AllowDynamicCredentials || v.MaxSession.Minutes() != 90 {
		t.Errorf("flags not kept: %+v", v)
	}
}

func TestAMistypedFlagIsToldTheValidOnesAndAskedNothing(t *testing.T) {
	r := run(t, filepath.Join(t.TempDir(), "c.yaml"), "", "site", "vault", "--evironment", "dev")
	if r.code == 0 || !strings.Contains(r.out+r.err, "--environment") || !strings.Contains(r.out+r.err, "never given here") {
		t.Errorf("exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// "Nothing is saved" is a property of the file, not of the message: a site that cannot work leaves the file exactly as it was, and one
// that can is written once. The checks that stop it are independent (the questions, the loader's own rules, and the save), so this holds
// the result for each of them, with the file byte for byte.
func TestARefusedSiteLeavesTheFileExactlyAsItWas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "", "set", "security.allowed_hosts", "*.corp.example"); r.code != 0 {
		t.Fatal(r.out, r.err)
	}
	before, _ := readFile(t, path)
	for name, args := range map[string][]string{
		"a built-in name":         {"--name", "gitlab", "--environment", "dev", "--paths", "secret/data/app"},
		"a name another site has": {"--name", "redis", "--environment", "dev", "--paths", "secret/data/app"},
		"a production vault":      {"--name", "v", "--environment", "production", "--paths", "secret/data/app"},
		"no paths":                {"--name", "v", "--environment", "dev"},
		"a host outside the list": {"--name", "v", "--environment", "dev", "--paths", "secret/data/app"},
	} {
		url := "https://vault.dev.corp.example"
		if strings.Contains(name, "host outside") {
			url = "https://vault.elsewhere.example"
		}
		r := run(t, path, "", append([]string{"site", "vault", "--url", url}, args...)...)
		if r.code == 0 {
			t.Errorf("%s: accepted", name)
		}
		if after, _ := readFile(t, path); after != before {
			t.Errorf("%s: the file changed:\n%s", name, after)
		}
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a backup was made for changes that were never saved")
	}
}
