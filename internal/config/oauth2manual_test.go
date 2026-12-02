package config

import (
	"strings"
	"testing"
)

const manualYAML = `
oauth2_manual_sites:
  - name: outline
    match_host: docs.corp.example
    start_path: /auth/google
    callback_path: /auth/google.callback
    idp:
      host: accounts.google.com
    probe: {path: /api/auth.info, method: POST, expect_status: 200}
`

func TestOAuth2ManualSitesParseAndValidate(t *testing.T) {
	if err := ParseStrict([]byte(manualYAML)); err != nil {
		t.Fatalf("strict: %v", err)
	}
	c, err := Parse([]byte(manualYAML), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.OAuth2ManualSites) != 1 {
		t.Fatalf("sites = %+v", c.OAuth2ManualSites)
	}
	s := c.OAuth2ManualSites[0]
	if s.Name != "outline" || s.MatchHost != "docs.corp.example" || s.StartPath != "/auth/google" || s.CallbackPath != "/auth/google.callback" ||
		s.IDP.Host != "accounts.google.com" || s.Probe.Path != "/api/auth.info" || s.Probe.Method != "POST" || s.Probe.ExpectStatus != 200 {
		t.Errorf("parsed wrongly: %+v", s)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("a valid configuration: %v", err)
	}
}

// There is no allow_http: the page shows a link for https only, so a key for plain http would be one that can never work.
func TestOAuth2ManualSitesHaveNoSwitchForPlainHTTP(t *testing.T) {
	err := ParseStrict([]byte("oauth2_manual_sites:\n  - name: o\n    idp: {host: localhost:9000, allow_http: true}\n"))
	if err == nil || !strings.Contains(err.Error(), "allow_http") {
		t.Errorf("err = %v", err)
	}
}

func TestOAuth2ManualSitesTyposAreReportedWithASuggestion(t *testing.T) {
	err := ParseStrict([]byte("oauth2_manual_sites:\n  - name: o\n    idp: {hots: accounts.google.com}\n"))
	if err == nil || !strings.Contains(err.Error(), `"hots"`) || !strings.Contains(err.Error(), `"host"`) {
		t.Errorf("err = %v", err)
	}
	err = ParseStrict([]byte("oauth2_manual_site:\n  - name: o\n"))
	if err == nil || !strings.Contains(err.Error(), "oauth2_manual_sites") {
		t.Errorf("top-level typo: %v", err)
	}
}

func TestOAuth2ManualSitesValidationRules(t *testing.T) {
	cases := map[string]struct{ yaml, want string }{
		"no provider host":                 {"oauth2_manual_sites:\n  - {name: o}\n", "idp.host"},
		"a provider with a scheme":         {"oauth2_manual_sites:\n  - {name: o, idp: {host: 'https://accounts.google.com'}}\n", "idp.host"},
		"a probe that writes":              {"oauth2_manual_sites:\n  - {name: o, idp: {host: accounts.google.com}, probe: {method: DELETE}}\n", "probe.method"},
		"duplicate name":                   {"oauth2_manual_sites:\n  - {name: o, idp: {host: a.example}}\n  - {name: o, idp: {host: a.example}}\n", "twice"},
		"a name an oauth2_sites entry has": {"oauth2_sites:\n  - {name: o, idp: {type: gitlab, url: 'https://g.corp.example'}}\noauth2_manual_sites:\n  - {name: o, idp: {host: a.example}}\n", "twice"},
		"provider not allowed":             {"security: {allowed_hosts: ['*.apps.example']}\noauth2_manual_sites:\n  - {name: o, idp: {host: accounts.google.com}}\n", "allowed_hosts"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse([]byte(tc.yaml), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			err = c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	for name, ok := range map[string]string{
		"a provider that is allowed": "security: {allowed_hosts: ['accounts.google.com']}\noauth2_manual_sites:\n  - {name: o, idp: {host: accounts.google.com}}\n",
		"allowed by a pattern":       "security: {allowed_hosts: ['*.google.com']}\noauth2_manual_sites:\n  - {name: o, idp: {host: accounts.google.com}}\n",
		"allowed host, another port": "security: {allowed_hosts: ['accounts.google.com']}\noauth2_manual_sites:\n  - {name: o, idp: {host: 'accounts.google.com:8443'}}\n",
	} {
		c, err := Parse([]byte(ok), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

const presetYAML = `
oauth2_manual_sites:
  - name: docs
    match_host: docs.corp.example
    app: outline
    provider: google
`

// A site that names only the app and the provider is a whole site: it parses, it validates, and what it is held to (the provider's host
// in security.allowed_hosts) is the host that the table gave it, not an empty one.
func TestASiteThatNamesOnlyTheAppAndTheProviderIsValidAndHeldToTheTablesHost(t *testing.T) {
	if err := ParseStrict([]byte(presetYAML)); err != nil {
		t.Fatalf("strict: %v", err)
	}
	c, err := Parse([]byte(presetYAML), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a site with an app and a provider: %v", err)
	}
	for name, tc := range map[string]struct {
		allowed string
		ok      bool
	}{
		"the table's host is allowed":    {"['accounts.google.com']", true},
		"another host is the only one":   {"['*.apps.example']", false},
		"a pattern that covers the host": {"['*.google.com']", true},
		"an empty host would match this": {"['']", false},
	} {
		y := "security: {allowed_hosts: " + tc.allowed + "}\n" + presetYAML
		c, err := Parse([]byte(y), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		err = c.Validate()
		if tc.ok && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "accounts.google.com") || !strings.Contains(err.Error(), "allowed_hosts")) {
			t.Errorf("%s: err = %v, want the table's host named", name, err)
		}
	}
}

func TestAnUnknownAppOrProviderIsRefusedByTheConfigAndSaysWhatIsKnown(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown app":      {"oauth2_manual_sites:\n  - {name: d, app: wiki, provider: google}\n", "outline"},
		"unknown provider": {"oauth2_manual_sites:\n  - {name: d, app: outline, provider: okta}\n", "discord, google"},
		"provider only":    {"oauth2_manual_sites:\n  - {name: d, provider: google}\n", "name the app"},
	} {
		c, err := Parse([]byte(tc.yaml), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// Two sites that the table makes the same (one by app and provider, one by the values written out) are one name twice only if the
// names are the same: the names are the owner's.
func TestTheNamesAreTheOwnersAndAPresetDoesNotChangeThem(t *testing.T) {
	y := "oauth2_manual_sites:\n  - {name: a, app: outline, provider: google}\n  - {name: b, app: outline, provider: discord}\n"
	c, _ := Parse([]byte(y), t.TempDir())
	if err := c.Validate(); err != nil {
		t.Errorf("%v", err)
	}
	y = "oauth2_manual_sites:\n  - {name: a, app: outline, provider: google}\n  - {name: a, app: outline, provider: discord}\n"
	c, _ = Parse([]byte(y), t.TempDir())
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("%v", err)
	}
}
