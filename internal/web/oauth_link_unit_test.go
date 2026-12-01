package web_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// oauthLinkRuns runs the page's own oauthLink function (cut out of securl.js, so it is the code that ships) in Node over a list of
// [address, host] pairs, and returns what it said for each. It is a unit test of the one place on the page where text from a link
// becomes something a person can click, and it needs no browser.
func oauthLinkRuns(t *testing.T, pairs [][2]any) []struct {
	OK   bool   `json:"ok"`
	Href string `json:"href"`
	Host string `json:"host"`
	Why  string `json:"why"`
} {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	src, err := os.ReadFile("static/securl.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	a, b := strings.Index(s, "const MAX_AUTHORIZE"), strings.Index(s, "// ---- unlocking an encrypted link ----")
	if a < 0 || b < a {
		t.Fatal("oauthLink is not where the test looks for it")
	}
	in, _ := json.Marshal(pairs)
	script := "const oauthLink = new Function(" + string(mustJSON(s[a:b]+"; return oauthLink;")) + ")();\n" +
		"const pairs = " + string(in) + ";\nconsole.log(JSON.stringify(pairs.map(([a, h]) => oauthLink(a === '__undef__' ? undefined : a, h === '__null__' ? null : h))));\n"
	dir := t.TempDir()
	js := filepath.Join(dir, "olk.js")
	if err := os.WriteFile(js, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", js).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var res []struct {
		OK   bool   `json:"ok"`
		Href string `json:"href"`
		Host string `json:"host"`
		Why  string `json:"why"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return res
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

const goodHost = "accounts.example"

func TestOAuthLinkShowsAnAddressThatIsWhatItClaims(t *testing.T) {
	good := [][2]any{
		{"https://accounts.example/o?x=1", goodHost},
		{"https://accounts.example/o/oauth2/v2/auth?client_id=a&state=b&redirect_uri=https%3A%2F%2Fd.example%2Fcb", goodHost},
		{"https://accounts.example:8443/o", "accounts.example:8443"},
		{"https://accounts.example/a%2e%2e/b", goodHost}, // an encoded dot is a dot a person can read; the browser keeps it as written
	}
	for i, r := range oauthLinkRuns(t, good) {
		if !r.OK || r.Href != good[i][0] {
			t.Errorf("%v: %+v", good[i], r)
		}
	}
}

// Each case names the rule that must stop it, by what the page says, so that a rule that is gone is not covered by another one that
// would also have stopped the same address.
func TestOAuthLinkRefusesWhatItShouldAndSaysWhich(t *testing.T) {
	type c struct {
		name, address, host, says string
	}
	cases := []c{
		{"http", "http://accounts.example/o", goodHost, "not https"},
		{"ftp", "ftp://accounts.example/o", goodHost, "not https"},
		{"javascript", "javascript:alert(1)", goodHost, "not https"},
		{"data", "data:text/html,x", goodHost, "not https"},
		{"a user name", "https://u@accounts.example/o", goodHost, "user name"},
		{"a user and password", "https://u:p@accounts.example/o", goodHost, "user name"},
		{"an empty password", "https://u:@accounts.example/o", goodHost, "user name"},
		{"a password and no user name", "https://:p@accounts.example/o", goodHost, "user name"},
		{"a # part", "https://accounts.example/o#x", goodHost, "after #"},
		{"an empty # part", "https://accounts.example/o?x=1#", goodHost, "after #"},
		{"another host", "https://evil.example/o", goodHost, "not at the host"},
		{"a host that ends the same", "https://xaccounts.example/o", goodHost, "not at the host"},
		{"a host that starts the same", "https://accounts.example.evil.test/o", goodHost, "not at the host"},
		{"another port", "https://accounts.example:8443/o", goodHost, "not at the host"},
		{"the port the link did not name", "https://accounts.example:8443/o", "accounts.example", "not at the host"},
		{"a space", "https://accounts.example/a b", goodHost, "space"},
		{"a tab", "https://accounts.example/a\tb", goodHost, "space"},
		{"a newline", "https://accounts.example/a\nb", goodHost, "space"},
		{"a carriage return", "https://accounts.example/a\rb", goodHost, "space"},
		{"a backslash", "https://accounts.example\\@evil.test/o", goodHost, "backslash"},
		{"a NUL", "https://accounts.example/a\u0000b", goodHost, "space"},
		{"a DEL", "https://accounts.example/a\u007fb", goodHost, "space"},
		{"a control character", "https://accounts.example/a\u0001b", goodHost, "space"},
		{"not an address", "not a url", goodHost, "space"},
		{"no scheme", "accounts.example/o", goodHost, "not an address"},
		{"a relative address", "/o?x=1", goodHost, "not an address"},
		{"too long", "https://accounts.example/" + strings.Repeat("a", 2000), goodHost, "too long"},
		{"empty", "", goodHost, "empty"},
		{"capitals in the host (the browser lowercases it)", "https://ACCOUNTS.example/o", goodHost, "not written the way"},
		{"the default port written out", "https://accounts.example:443/o", goodHost, "not written the way"},
		{"dot segments", "https://accounts.example/a/../b", goodHost, "not written the way"},
		{"no path (the browser adds a slash)", "https://accounts.example", goodHost, "not written the way"},
		{"an empty host", "https://accounts.example/o", "", "not a host name"},
		{"a host with a slash", "https://accounts.example/o", "accounts.example/x", "not a host name"},
		{"a host with a space", "https://accounts.example/o", "accounts example", "not a host name"},
		{"a host in capitals", "https://accounts.example/o", "ACCOUNTS.example", "not a host name"},
		{"a host with a user", "https://accounts.example/o", "u@accounts.example", "not a host name"},
		{"a host with a scheme", "https://accounts.example/o", "https://accounts.example", "not a host name"},
		{"a host that starts with a dot", "https://accounts.example/o", ".accounts.example", "not a host name"},
		{"a host that ends with a dot", "https://accounts.example/o", "accounts.example.", "not a host name"},
		{"a host with a port that is not digits", "https://accounts.example/o", "accounts.example:abc", "not a host name"},
		{"a host with a port of six digits", "https://accounts.example/o", "accounts.example:123456", "not a host name"},
		{"no address", "__undef__", goodHost, "no address"},
		{"no host", "https://accounts.example/o", "__null__", "no address"},
	}
	pairs := make([][2]any, len(cases))
	for i, k := range cases {
		pairs[i] = [2]any{k.address, k.host}
	}
	for i, r := range oauthLinkRuns(t, pairs) {
		k := cases[i]
		if r.OK {
			t.Errorf("%s: the page would show %q", k.name, r.Href)
			continue
		}
		if !strings.Contains(r.Why, k.says) {
			t.Errorf("%s: it says %q, want it to say %q (another rule stopped it)", k.name, r.Why, k.says)
		}
	}
}
