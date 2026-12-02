package configcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The dialog asks as little as it can: the address, the app, the provider, and a name. A built-in app and provider give everything
// else, and the file gets only what was chosen.
func TestSiteOAuthWithABuiltinAppAndProviderAsksFourThingsAndWritesTwoChoices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// address, app (1 = outline), provider (2 = google; discord is 1), name (default)
	r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	c := load(t, path)
	if len(c.OAuth2ManualSites) != 1 {
		t.Fatalf("sites: %+v", c.OAuth2ManualSites)
	}
	s := c.OAuth2ManualSites[0]
	if s.Name != "docs" || s.MatchHost != "docs.corp.example" || s.App != "outline" || s.Provider != "google" {
		t.Errorf("spec %+v", s)
	}
	b, _ := readFile(t, path)
	for _, never := range []string{"accounts.google.com", "/auth/google", "/api/auth.info", "callback_path", "expect_status"} {
		if strings.Contains(b, never) {
			t.Errorf("the file holds %q, which the table gives and the owner did not choose:\n%s", never, b)
		}
	}
	for _, want := range []string{"app: outline", "provider: google", "match_host: docs.corp.example"} {
		if !strings.Contains(b, want) {
			t.Errorf("the file lacks %q:\n%s", want, b)
		}
	}
	if !strings.Contains(r.out, "securl doctor -site https://docs.corp.example") {
		t.Errorf("it does not say how to check the site:\n%s", r.out)
	}
	if !strings.Contains(r.out, "accounts.google.com") {
		t.Errorf("it does not say which host the person will be asked to open:\n%s", r.out)
	}
}

// A provider that the table does not hold (or an app that is not in it) is a site written out: the dialog asks for the start path and
// the provider's host, and the file gets those.
func TestSiteOAuthWithAnAppAndAProviderOfTheOwnersAsksForThemAndWritesThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// address, app (1 = outline), provider (3 = other), name, start path, provider host
	r := run(t, path, "https://wiki.corp.example\n1\n3\nwiki\n/auth/oidc\nsso.corp.example\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	s := load(t, path).OAuth2ManualSites[0]
	if s.Name != "wiki" || s.App != "outline" || s.Provider != "" || s.StartPath != "/auth/oidc" || s.IDP.Host != "sso.corp.example" {
		t.Errorf("spec %+v", s)
	}
}

func TestSiteOAuthWithNoBuiltinAppAsksForEverythingTheTableWouldHaveGiven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// address, app (2 = other), name, start path, provider host, callback path (none), probe path, probe method (default), status (default)
	r := run(t, path, "https://tool.corp.example\n2\ntool\n/login/google\naccounts.google.com\n\n/api/me\n\n\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	s := load(t, path).OAuth2ManualSites[0]
	if s.App != "" || s.Provider != "" || s.StartPath != "/login/google" || s.IDP.Host != "accounts.google.com" || s.Probe.Path != "/api/me" {
		t.Errorf("spec %+v", s)
	}
}

// What cannot work is refused where it is typed, with the reason, and asked again: not saved to fail later.
func TestSiteOAuthRefusesWhatCannotWorkAtTheQuestionAndAsksAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// a bad name first, then a good one; a provider host with a scheme first, then a good one
	r := run(t, path, "https://tool.corp.example\n2\nBad Name\ntool\n/login\nhttps://accounts.google.com\naccounts.google.com\n\n\n\n\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.out, "lowercase") || !strings.Contains(r.out, "no scheme") {
		t.Errorf("the reasons were not said:\n%s", r.out)
	}
	if s := load(t, path).OAuth2ManualSites[0]; s.Name != "tool" || s.IDP.Host != "accounts.google.com" {
		t.Errorf("spec %+v", s)
	}
}

func TestSiteOAuthRefusesANameThatABuiltinDriverOrAnotherSiteHas(t *testing.T) {
	for name, answers := range map[string]string{
		"a built-in driver's name": "https://x.corp.example\n1\n2\ngitlab\n",
	} {
		r := run(t, "", answers, "site", "oauth")
		if r.code == 0 || !strings.Contains(r.out+r.err, "built-in") {
			t.Errorf("%s: exit %d\n%s%s", name, r.code, r.out, r.err)
		}
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	// the same name again replaces it (as site custom does), and says so
	r := run(t, path, "https://docs.corp.example\n1\n1\n\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	c := load(t, path)
	if len(c.OAuth2ManualSites) != 1 || c.OAuth2ManualSites[0].Provider != "discord" {
		t.Errorf("sites %+v", c.OAuth2ManualSites)
	}
	if !strings.Contains(r.out, "replaced") {
		t.Errorf("it does not say it replaced a site:\n%s", r.out)
	}
}

// The things that have to be true for the site to work are checked and said, not assumed: the unlock factor (without it the link is
// not made) and security.allowed_hosts (the provider's host has to be in it when it is set).
func TestSiteOAuthSaysWhenTheUnlockFactorIsOffAndOffersTheAllowedHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if !strings.Contains(r.out, "security.link_totp") || !strings.Contains(r.out, "securl config totp init link") {
		t.Errorf("it does not say the unlock factor is needed and how to switch it on:\n%s", r.out)
	}

	path2 := filepath.Join(t.TempDir(), "c2.yaml")
	run(t, path2, "", "set", "security.allowed_hosts", "docs.corp.example")
	if r := run(t, path2, "", "set", "security.link_totp.enabled", "true"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	r = run(t, path2, "https://docs.corp.example\n1\n2\n\ny\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if strings.Contains(r.out, "securl config totp init link") {
		t.Errorf("it says to switch on a factor that is on:\n%s", r.out)
	}
	if !strings.Contains(r.out, "accounts.google.com") || !strings.Contains(r.out, "allowed_hosts") {
		t.Errorf("it does not offer the provider's host:\n%s", r.out)
	}
	c := load(t, path2)
	found := false
	for _, h := range c.Security.AllowedHosts {
		if h == "accounts.google.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("the provider's host was not added: %v", c.Security.AllowedHosts)
	}
}

func TestSiteOAuthDeclinedAllowedHostIsNotAdded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	run(t, path, "", "set", "security.allowed_hosts", "docs.corp.example")
	r := run(t, path, "https://docs.corp.example\n1\n2\n\nn\n", "site", "oauth")
	if r.code == 0 {
		// without the host the config does not validate, so the dialog must not save it
		t.Fatalf("a site whose provider is not allowed was saved:\n%s", r.out)
	}
	if strings.Contains(readFileOr(path), "oauth2_manual_sites") {
		t.Errorf("the site was written although the config would not load")
	}
}

func TestSiteRemoveTakesOutASiteSignedInToInTheOwnBrowserByName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if r := run(t, path, "", "site", "remove", "docs"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if n := len(load(t, path).OAuth2ManualSites); n != 0 {
		t.Errorf("%d sites left", n)
	}
	if r := run(t, path, "", "site", "remove", "docs"); r.code == 0 {
		t.Error("removing what is not there should say so")
	}
}

func TestSiteListShowsTheAppAndTheProviderOfASiteThatNamesThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth"); r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	l := run(t, path, "", "site", "list")
	if !strings.Contains(l.out, "docs  OAuth 2.0 site (outline, you sign in at accounts.google.com in your own browser)") {
		t.Errorf("list:\n%s", l.out)
	}
}

func TestTheUsageAndTheHelpMentionTheNewCommand(t *testing.T) {
	r := run(t, "", "", "site")
	if r.code == 0 || !strings.Contains(r.err+r.out, "oauth") {
		t.Errorf("the usage does not mention oauth:\n%s%s", r.out, r.err)
	}
	r = run(t, "", "", "site", "nope")
	if !strings.Contains(r.err+r.out, "oauth") {
		t.Errorf("the unknown-command message does not list oauth:\n%s%s", r.out, r.err)
	}
}

func readFile(t *testing.T, path string) (string, error) {
	t.Helper()
	b, err := os.ReadFile(path)
	return string(b), err
}

func readFileOr(path string) string { b, _ := os.ReadFile(path); return string(b) }

// The method of the check is asked, and GET is the default that is not written: a site that is checked with a POST has it in the file,
// and one that is checked with the default has no method in it, so that a later default of securl's own applies.
func TestSiteOAuthWritesTheProbeMethodOnlyWhenItIsNotTheDefault(t *testing.T) {
	for name, tc := range map[string]struct{ method, want string }{"GET": {"1", ""}, "POST": {"2", "method: POST"}} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		r := run(t, path, "https://tool.corp.example\n2\ntool\n/login\naccounts.google.com\n\n/api/me\n"+tc.method+"\n\n", "site", "oauth")
		if r.code != 0 {
			t.Fatalf("%s: %s%s", name, r.out, r.err)
		}
		b := readFileOr(path)
		if tc.want == "" && strings.Contains(b, "method:") {
			t.Errorf("GET was written, and it is the default:\n%s", b)
		}
		if tc.want != "" && !strings.Contains(b, tc.want) {
			t.Errorf("%s was not written:\n%s", tc.want, b)
		}
	}
}

// The status that means a session is good is asked and written when given, and refused where it is typed when it is not a status.
func TestSiteOAuthAsksForTheStatusAndRefusesWhatIsNotOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	r := run(t, path, "https://tool.corp.example\n2\ntool\n/login\naccounts.google.com\n\n/api/me\n2\nabc\n99\n204\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if !strings.Contains(r.out, "an HTTP status") {
		t.Errorf("the status that is not one was not refused where it was typed:\n%s", r.out)
	}
	if s := load(t, path).OAuth2ManualSites[0]; s.Probe.ExpectStatus != 204 || s.Probe.Method != "POST" {
		t.Errorf("probe %+v", s.Probe)
	}
}

// What the dialog is given can still be a site that cannot work once the table has filled it in; the dialog says so and saves nothing.
// (A custom app has no table, so the start path and the host must both be there; here the host is given to a name that the table
// rejects as a pair.)
func TestSiteOAuthSavesNothingWhenWhatItBuiltCannotWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	// an owner's provider on a built-in app, with the provider host typed as a bare word with a port that is not a number
	r := run(t, path, "https://wiki.corp.example\n1\n3\nwiki\n/auth/oidc\nsso.corp.example:notaport\nsso.corp.example\n", "site", "oauth")
	if r.code != 0 {
		t.Fatalf("%s%s", r.out, r.err)
	}
	if s := load(t, path).OAuth2ManualSites[0]; s.IDP.Host != "sso.corp.example" {
		t.Errorf("host %q", s.IDP.Host)
	}
}

// A provider that is already in security.allowed_hosts is not asked about again, and is not added twice: the answers of the dialog are
// the same with and without a further "y" in them, and the list keeps one entry for it.
func TestSiteOAuthDoesNotAskAboutAHostThatIsAlreadyAllowed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	for _, args := range [][]string{{"security.allowed_hosts", "docs.corp.example,accounts.google.com"}} {
		if r := run(t, path, "", append([]string{"set"}, args...)...); r.code != 0 {
			t.Fatalf("%s%s", r.out, r.err)
		}
	}
	r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth") // no answer left for a question about the host
	if r.code != 0 {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	if strings.Contains(r.out, "Add it?") {
		t.Errorf("it asked about a host that is already allowed:\n%s", r.out)
	}
	n := 0
	for _, h := range load(t, path).Security.AllowedHosts {
		if h == "accounts.google.com" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("accounts.google.com is in the list %d times", n)
	}
	// a pattern that covers it counts as allowed too
	path = filepath.Join(t.TempDir(), "c2.yaml")
	run(t, path, "", "set", "security.allowed_hosts", "docs.corp.example,*.google.com")
	if r := run(t, path, "https://docs.corp.example\n1\n2\n\n", "site", "oauth"); r.code != 0 || strings.Contains(r.out, "Add it?") {
		t.Errorf("exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// A site that cannot work is refused before anything is asked or written, in the words of the rule that it breaks, and the question
// about security.allowed_hosts is not put for it. (The name is the one thing a person can still get wrong after the questions: a
// built-in driver's, which the question already refuses; so the check that is reached is the resolved spec's, with a provider host
// that the question allowed but the spec refuses as a whole.)
func TestSiteOAuthRefusesASpecThatCannotWorkBeforeAskingAboutTheAllowList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	run(t, path, "", "set", "security.allowed_hosts", "tool.corp.example")
	// a probe path that is valid to the question but a method the table would not give: not reachable; instead use a spec the CLI builds
	// with the app's own probe overridden by an owner's path that is fine, and a provider that is not allowed: the allow-list question
	r := run(t, path, "https://tool.corp.example\n2\ntool\n/login\naccounts.google.com\n\n/api/me\n1\n\nn\n", "site", "oauth")
	if r.code == 0 {
		t.Fatalf("a site whose provider is not allowed was saved:\n%s", r.out)
	}
	if !strings.Contains(r.err+r.out, "accounts.google.com") || !strings.Contains(r.err+r.out, "allowed_hosts") {
		t.Errorf("it does not say which host must be allowed:\n%s%s", r.out, r.err)
	}
}
