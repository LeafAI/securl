package oauth2manual

import (
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

func csrfOf(t *testing.T, s Spec) *site.CSRFRule {
	t.Helper()
	d := newDriver(t, s)
	c, ok := d.(site.CSRF)
	if !ok {
		t.Fatal("the driver does not implement site.CSRF")
	}
	return c.CSRFRule()
}

// Outline, as its source says (server/middlewares/csrf.ts, shared/constants.ts, server/utils/csrf.ts): a write made with the
// session cookie must carry x-csrf-token equal to the cookie, which is __Host-csrfToken on https and csrfToken on http, and which the
// site issues on any page that is not an API call.
func TestTheOutlineAppAsksForTheCSRFTokenTheWayOutlineDoes(t *testing.T) {
	got := csrfOf(t, Spec{Name: "docs", MatchHost: "docs.example.com", App: "outline", Provider: "google"})
	if got == nil {
		t.Fatal("outline has a CSRF rule")
	}
	if got.Header != "x-csrf-token" || strings.Join(got.Cookies, ",") != "__Host-csrfToken,csrfToken" || got.Prime != "/" {
		t.Errorf("rule %+v", *got)
	}
}

func TestASiteOfNoAppHasNoRuleUnlessTheOwnerWritesOne(t *testing.T) {
	if got := csrfOf(t, okSpec()); got != nil {
		t.Errorf("a site that asked for nothing was given %+v", *got)
	}
	s := okSpec()
	s.CSRF = CSRF{Header: "x-xsrf-token", Cookies: []string{"XSRF-TOKEN"}, Prime: "/app"}
	got := csrfOf(t, s)
	if got == nil || got.Header != "x-xsrf-token" || strings.Join(got.Cookies, ",") != "XSRF-TOKEN" || got.Prime != "/app" {
		t.Errorf("the owner's rule: %+v", got)
	}
}

// What the owner writes beats the table, field by field, as it does for the probe.
func TestWhatTheOwnerWritesOfTheRuleBeatsTheApp(t *testing.T) {
	got, err := Resolve(Spec{Name: "x", App: "outline", Provider: "google", CSRF: CSRF{Header: "x-other"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.CSRF.Header != "x-other" || strings.Join(got.CSRF.Cookies, ",") != "__Host-csrfToken,csrfToken" || got.CSRF.Prime != "/" {
		t.Errorf("%+v", got.CSRF)
	}
	got, _ = Resolve(Spec{Name: "x", App: "outline", Provider: "google", CSRF: CSRF{Cookies: []string{"mine"}, Prime: "/p"}})
	if got.CSRF.Header != "x-csrf-token" || strings.Join(got.CSRF.Cookies, ",") != "mine" || got.CSRF.Prime != "/p" {
		t.Errorf("%+v", got.CSRF)
	}
}

func TestARuleThatCannotWorkIsAnErrorWhenTheSiteIsDefined(t *testing.T) {
	for name, c := range map[string]CSRF{
		"cookie header":   {Header: "Cookie", Cookies: []string{"c"}},
		"header only":     {Header: "x-csrf-token"},
		"cookies only":    {Cookies: []string{"c"}},
		"bad cookie":      {Header: "x-csrf-token", Cookies: []string{"a b"}},
		"prime with host": {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "//evil.example/"},
		"prime query":     {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "/a?b"},
	} {
		s := okSpec()
		s.CSRF = c
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := New(s); err == nil {
			t.Errorf("%s: New accepted", name)
		}
	}
}

// doctor says whose each value is, so that nobody has to guess which one securl chose.
func TestInspectSaysWhoseTheRuleIs(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := Spec{Name: "docs", MatchHost: "docs.example.com", App: "outline", StartPath: startPath, IDP: IDP{Host: googleHost}}
	d := newDriver(t, s)
	lines, _ := d.(site.Inspector).Inspect(t.Context(), baseURL(t, docs), site.JarClient(docs.Client()))
	text := strings.Join(lines, "\n")
	for _, want := range []string{"csrf.header: x-csrf-token (from the built-in app)", "csrf.cookies: __Host-csrfToken, csrfToken (from the built-in app)", "csrf.prime: / (from the built-in app)"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect does not say %q:\n%s", want, text)
		}
	}
	s.CSRF = CSRF{Header: "x-mine", Cookies: []string{"a", "b"}, Prime: "/p"}
	d = newDriver(t, s)
	lines, _ = d.(site.Inspector).Inspect(t.Context(), baseURL(t, docs), site.JarClient(docs.Client()))
	text = strings.Join(lines, "\n")
	for _, want := range []string{"csrf.header: written by the owner (x-mine)", "csrf.cookies: written by the owner (a, b)", "csrf.prime: written by the owner (/p)"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect does not say %q:\n%s", want, text)
		}
	}
}

// The rule a driver hands out is a copy: a caller that changes it changes nothing of the site's (the table's, or the owner's spec).
func TestTheRuleADriverHandsOutIsACopy(t *testing.T) {
	s := Spec{Name: "docs", MatchHost: "docs.example.com", App: "outline", Provider: "google"}
	d := newDriver(t, s)
	a := d.(site.CSRF).CSRFRule()
	a.Cookies[0] = "tampered"
	a.Header = "x-tampered"
	if b := d.(site.CSRF).CSRFRule(); b.Cookies[0] != "__Host-csrfToken" || b.Header != "x-csrf-token" {
		t.Errorf("a change leaked into the driver: %+v", *b)
	}
	if got := builtin["outline"].csrf.Cookies[0]; got != "__Host-csrfToken" {
		t.Errorf("a change leaked into the built-in table: %q", got)
	}
	r1, _ := Resolve(s)
	r1.CSRF.Cookies[0] = "tampered"
	if got := builtin["outline"].csrf.Cookies[0]; got != "__Host-csrfToken" {
		t.Errorf("a resolved spec shares the table's slice: %q", got)
	}
	owner := Spec{Name: "docs", IDP: IDP{Host: "sso.example"}, CSRF: CSRF{Header: "x-a", Cookies: []string{"c"}}}
	od := newDriver(t, owner)
	od.(site.CSRF).CSRFRule().Cookies[0] = "tampered"
	if owner.CSRF.Cookies[0] != "c" {
		t.Errorf("the owner's spec was changed through the rule: %q", owner.CSRF.Cookies[0])
	}
}
