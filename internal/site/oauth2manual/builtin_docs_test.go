package oauth2manual

import (
	"os"
	"strings"
	"testing"
)

func section(t *testing.T, path, heading string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "#") || !strings.Contains(l, heading) {
			continue
		}
		level := len(l) - len(strings.TrimLeft(l, "#"))
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if strings.HasPrefix(lines[j], "#") && len(lines[j])-len(strings.TrimLeft(lines[j], "#")) <= level {
				end = j
				break
			}
		}
		return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(strings.Join(lines[i:end], " "), "**", "")), " "))
	}
	t.Fatalf("%s has no heading with %q", path, heading)
	return ""
}

// The documents say what is built in, and say it from the table: a provider added to the table with no word in the guide, or a
// provider in the guide that is not in the table, is a document that tells a person something false about what securl will do.
func TestTheGuideNamesEveryBuiltinAppAndProviderAndOnlyThose(t *testing.T) {
	doc := section(t, "../../../docs/OPERATING.md", "oauth2_manual_sites")
	for _, app := range Apps() {
		if !strings.Contains(doc, "`"+app+"`") && !strings.Contains(doc, "app: "+app) {
			t.Errorf("the guide does not name the built-in app %q", app)
		}
		for _, prov := range Providers(app) {
			if !strings.Contains(doc, "`"+prov+"`") && !strings.Contains(doc, "provider: "+prov) {
				t.Errorf("the guide does not name %q, a built-in provider of %s", prov, app)
			}
			if r, err := Resolve(Spec{Name: "x", App: app, Provider: prov}); err == nil && !strings.Contains(doc, r.IDP.Host) {
				t.Errorf("the guide does not say the host of %s (%s)", prov, r.IDP.Host)
			}
		}
	}
	for _, wants := range []string{
		"securl config site oauth", "written by the owner", "beats", "idp.host", "not built in", "slack", "azure", "oidc",
		"csrf", "x-csrf-token", "read", "write",
	} {
		if !strings.Contains(doc, wants) {
			t.Errorf("the guide does not say %q", wants)
		}
	}
}

func TestTheOtherDocumentsPointAtTheCommand(t *testing.T) {
	for _, c := range []struct{ file, heading string }{
		{"../../../README.md", "Set it up without editing YAML"},
		{"../../../DESIGN.md", "5.3 `securl config`"},
	} {
		if doc := section(t, c.file, c.heading); !strings.Contains(doc, "site oauth") {
			t.Errorf("%s: %q does not name `site oauth`", c.file, c.heading)
		}
	}
	b, _ := os.ReadFile("../../../skills/securl/SKILL.md")
	flat := strings.Join(strings.Fields(string(b)), " ")
	for _, want := range []string{"securl config site oauth", "oauth2_manual_sites"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the skill does not say %q", want)
		}
	}
}
