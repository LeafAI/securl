package hcvault

import (
	"os"
	"strings"
	"testing"
)

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../../../" + rel)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The guide is what an owner reads before they let an agent near a Vault: it has to name every key of the entry, every prefix that is never
// reachable, and the one place a person is told what is not done. A key or a refusal that the code has and the guide lacks is a document
// that tells the owner less than what securl will do.
func TestTheGuideNamesEveryKeyEveryRefusedPrefixAndWhatIsNotDone(t *testing.T) {
	doc := read(t, "docs/OPERATING.md")
	i := strings.Index(doc, "### Vault, signed in to with LDAP")
	if i < 0 {
		t.Fatal("the guide has no section for Vault")
	}
	sec := doc[i:]
	if j := strings.Index(sec[10:], "\n### "); j >= 0 {
		sec = sec[:j+10]
	}
	for _, prefix := range refused {
		if !strings.Contains(sec, prefix+"/") {
			t.Errorf("the guide does not say %s/ is never reachable", prefix)
		}
	}
	for _, want := range []string{healthPath, selfPath, "X-Vault-", "wrap-ttl", "allow_writes", "allow_dynamic_credentials", "environment", "securl config site vault",
		"--yes-allow-writes", "MFA", "never", "policy", "max_session", "LDAP", "redirect"} {
		if !strings.Contains(sec, want) {
			t.Errorf("the guide does not say %q", want)
		}
	}
}

func TestTheOtherDocumentsPointAtVault(t *testing.T) {
	for _, c := range []struct{ file, needle string }{
		{"README.md", "site vault"},
		{"DESIGN.md", "site vault"},
		{"MCP_TOOLS.md", "vault_sites"},
		{"skills/securl/SKILL.md", "securl config site vault"},
		{"skills/securl/SKILL.md", "vault_sites"},
	} {
		if !strings.Contains(read(t, c.file), c.needle) {
			t.Errorf("%s does not say %q", c.file, c.needle)
		}
	}
	flat := strings.Join(strings.Fields(read(t, "skills/securl/SKILL.md")), " ")
	for _, want := range []string{"never shown the token", "invalid_argument", "do not write it into a file"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the skill does not tell an agent %q", want)
		}
	}
}
