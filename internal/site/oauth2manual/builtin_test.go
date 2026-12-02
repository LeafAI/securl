package oauth2manual

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// The table of what securl knows. Every value in it was checked against the application's source or a live answer, and the test holds
// each one, so that a value cannot be changed without this test saying so. Nothing is in the table that was not checked: a provider
// whose host depends on the application's own configuration (an OIDC provider) or that was not seen is left out, and the owner writes
// idp.host themselves.
func TestTheBuiltinTableHoldsExactlyWhatWasChecked(t *testing.T) {
	type want struct {
		app, provider, start, callback, idpHost string
	}
	for _, w := range []want{
		{"outline", "google", "/auth/google", "/auth/google.callback", "accounts.google.com"},
		{"outline", "discord", "/auth/discord", "/auth/discord.callback", "discord.com"},
	} {
		got, err := Resolve(Spec{Name: "x", App: w.app, Provider: w.provider})
		if err != nil {
			t.Fatalf("%s/%s: %v", w.app, w.provider, err)
		}
		if got.StartPath != w.start || got.CallbackPath != w.callback || got.IDP.Host != w.idpHost {
			t.Errorf("%s/%s resolves to start %q callback %q host %q; want %q %q %q", w.app, w.provider, got.StartPath, got.CallbackPath, got.IDP.Host, w.start, w.callback, w.idpHost)
		}
	}
	if got := Apps(); strings.Join(got, ",") != "outline" {
		t.Errorf("apps: %v", got)
	}
	if got := Providers("outline"); strings.Join(got, ",") != "discord,google" {
		t.Errorf("providers of outline: %v: only what was checked is in the table", got)
	}
}

// What an application needs of every one of its sites, whatever the provider: how a session is checked. Outline's API is POST, and
// auth.info is a read (it needs no CSRF token), so it is a probe that can never change anything.
func TestAnApplicationGivesTheProbeThatIsSafeForIt(t *testing.T) {
	got, err := Resolve(Spec{Name: "x", App: "outline", Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Probe.Path != "/api/auth.info" || got.Probe.Method != "POST" || got.Probe.ExpectStatus != 200 {
		t.Errorf("probe %+v", got.Probe)
	}
}

// What the owner writes beats the table, field by field, and what they leave out is filled in: nothing the owner wrote is replaced.
func TestWhatTheOwnerWritesBeatsTheTableFieldByField(t *testing.T) {
	got, err := Resolve(Spec{Name: "docs", MatchHost: "docs.corp.example", App: "outline", Provider: "google",
		StartPath: "/custom/start", Probe: Probe{Path: "/api/other"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.StartPath != "/custom/start" || got.Probe.Path != "/api/other" {
		t.Errorf("the owner's values were replaced: %+v", got)
	}
	if got.CallbackPath != "/auth/google.callback" || got.IDP.Host != "accounts.google.com" || got.Probe.Method != "POST" || got.Probe.ExpectStatus != 200 {
		t.Errorf("what the owner left out was not filled in: %+v", got)
	}
	if got.Name != "docs" || got.MatchHost != "docs.corp.example" {
		t.Errorf("the name and the match host are the owner's: %+v", got)
	}
	got, err = Resolve(Spec{Name: "docs", App: "outline", Provider: "google", IDP: IDP{Host: "accounts.google.example"}, CallbackPath: "/cb"})
	if err != nil || got.IDP.Host != "accounts.google.example" || got.CallbackPath != "/cb" {
		t.Errorf("an owner's provider host and callback beat the table's: %+v %v", got, err)
	}
}

// A spec with no app and no provider is the spec of before: nothing is filled in, nothing changes.
func TestASpecWithNoAppAndNoProviderIsLeftAlone(t *testing.T) {
	in := okSpec()
	got, err := Resolve(in)
	if err != nil || !reflect.DeepEqual(got, in) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestAnUnknownAppOrProviderOrAPairThatDoesNotGoTogetherIsRefusedAndSaysWhatIsKnown(t *testing.T) {
	for name, tc := range map[string]struct {
		spec  Spec
		wants []string
	}{
		"an unknown app":                      {Spec{Name: "x", App: "wiki", Provider: "google"}, []string{"app", "wiki", "outline"}},
		"a provider with no app":              {Spec{Name: "x", Provider: "google"}, []string{"provider", "app"}},
		"an unknown provider of a known app":  {Spec{Name: "x", App: "outline", Provider: "okta"}, []string{"okta", "outline", "discord", "google", "idp.host"}},
		"a provider that is not yet checked":  {Spec{Name: "x", App: "outline", Provider: "slack"}, []string{"slack", "idp.host"}},
		"an app with no provider and no host": {Spec{Name: "x", App: "outline"}, []string{"provider", "idp.host"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Resolve(tc.spec)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.wants {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%v does not say %q", err, w)
				}
			}
		})
	}
}

// An app with the owner's own provider host is a way to use an application whose provider securl does not know (an OIDC login): the
// app's start path cannot be filled in without a provider, so the owner gives the start path, and the host is theirs.
func TestAnAppWithAnOwnersProviderHostNeedsNoBuiltinProvider(t *testing.T) {
	got, err := Resolve(Spec{Name: "docs", App: "outline", StartPath: "/auth/oidc", IDP: IDP{Host: "sso.corp.example"}})
	if err != nil {
		t.Fatalf("%v", err)
	}
	if got.IDP.Host != "sso.corp.example" || got.StartPath != "/auth/oidc" || got.Probe.Path != "/api/auth.info" {
		t.Errorf("%+v", got)
	}
	if got.CallbackPath != "" {
		t.Errorf("a callback path was filled in for a provider that is not in the table: %q", got.CallbackPath)
	}
}

// What comes out of Resolve is a spec that validates on its own: no App and no Provider are needed after it.
func TestWhatResolveReturnsValidatesAndCarriesNoPresetNames(t *testing.T) {
	got, err := Resolve(Spec{Name: "docs", App: "outline", Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Errorf("%v", err)
	}
	if got.App != "" || got.Provider != "" {
		t.Errorf("the resolved spec still names its preset: %+v", got)
	}
}

// The table is not changed through what Resolve hands back or through what Apps and Providers return.
func TestTheTableCannotBeChangedFromOutside(t *testing.T) {
	a := Apps()
	a[0] = "changed"
	if Apps()[0] != "outline" {
		t.Error("Apps hands out the table's own slice")
	}
	p := Providers("outline")
	p[0] = "changed"
	if Providers("outline")[0] == "changed" {
		t.Error("Providers hands out the table's own slice")
	}
	if Providers("nope") != nil {
		t.Error("an unknown app has providers")
	}
}

// New builds the driver from a spec that still names its preset: the driver sees the resolved one.
func TestNewResolvesThePresetBeforeBuildingTheDriver(t *testing.T) {
	d, err := New(Spec{Name: "docs", MatchHost: "docs.example.com", App: "outline", Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	dd := d.(*driver)
	if dd.spec.IDP.Host != "accounts.google.com" || dd.spec.StartPath != "/auth/google" || dd.spec.CallbackPath != "/auth/google.callback" {
		t.Errorf("%+v", dd.spec)
	}
	if _, err := New(Spec{Name: "x", App: "wiki", Provider: "google"}); err == nil {
		t.Error("an unknown app built a driver")
	}
}

// Resolve says which values it filled in, so that a person who runs doctor can tell what securl chose for them from what they wrote.
func TestResolveSaysWhichValuesItFilledInAndWhichTheOwnerWrote(t *testing.T) {
	_, filled, err := ResolveReport(Spec{Name: "docs", App: "outline", Provider: "google", StartPath: "/mine", Probe: Probe{Path: "/api/other"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"callback_path": "/auth/google.callback", "idp.host": "accounts.google.com", "probe.method": "POST", "probe.expect_status": "200"}
	for k, v := range want {
		if filled[k] != v {
			t.Errorf("filled[%q] = %q, want %q (all: %v)", k, filled[k], v, filled)
		}
	}
	for _, k := range []string{"start_path", "probe.path"} {
		if _, ok := filled[k]; ok {
			t.Errorf("%s was written by the owner and is reported as filled in", k)
		}
	}
	if _, filled, _ := ResolveReport(okSpec()); len(filled) != 0 {
		t.Errorf("a spec with no preset reports %v", filled)
	}
}

// doctor says what the preset gave and what it did not: the app and the provider, each value that came from the table, and that the
// rest is the owner's own.
func TestInspectSaysWhatThePresetGaveAndWhatTheOwnerWrote(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	d := newDriver(t, s)
	lines, err := d.(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	if strings.Contains(text, "built-in") {
		t.Errorf("a site with no preset speaks of one:\n%s", text)
	}
	s.App, s.Provider = "outline", ""
	s.StartPath = startPath
	s.IDP = IDP{Host: googleHost}
	s.Probe = Probe{} // the app gives the probe: the path, the method and the status come from it
	d = newDriver(t, s)
	lines, _ = d.(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
	text = strings.Join(lines, "\n")
	if strings.Contains(text, "callback_path") {
		t.Errorf("a callback path that nobody gave is reported:\n%s", text)
	}
	for _, want := range []string{"built-in app outline", "probe.path: /api/auth.info (from the built-in app)", "probe.method: POST (from the built-in app)",
		"probe.expect_status: 200 (from the built-in app)", "start_path: written by the owner (/auth/google)", "idp.host: written by the owner"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect does not say %q:\n%s", want, text)
		}
	}
}

// An expect_status the owner wrote is theirs, as the other fields are: the app's 200 does not replace it. (204 is what an app that
// answers a check with no body would want.)
func TestAStatusTheOwnerWroteIsKept(t *testing.T) {
	got, err := Resolve(Spec{Name: "x", App: "outline", Provider: "google", Probe: Probe{ExpectStatus: 204}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Probe.ExpectStatus != 204 {
		t.Errorf("the owner's status was replaced: %d", got.Probe.ExpectStatus)
	}
	_, filled, _ := ResolveReport(Spec{Name: "x", App: "outline", Provider: "google", Probe: Probe{ExpectStatus: 204}})
	if _, ok := filled["probe.expect_status"]; ok {
		t.Errorf("a status the owner wrote is reported as filled in")
	}
}

// Apps and Providers are sorted whatever the table holds: the CLI shows them in this order and numbers its choices by it, so an order
// that changed from one run to the next would make the same typed "2" mean different things. The table is swapped for a larger one
// here, because with the one app it has today any order is sorted.
func TestAppsAndProvidersAreSortedWhateverTheTableHolds(t *testing.T) {
	saved := builtin
	t.Cleanup(func() { builtin = saved })
	mk := func(provs ...string) appPreset {
		m := map[string]string{}
		for _, p := range provs {
			m[p] = p + ".example"
		}
		return appPreset{providers: m}
	}
	builtin = map[string]appPreset{"zeta": mk("b", "a", "c"), "alpha": mk("z", "y"), "mid": mk("q", "p", "r", "o")}
	for i := 0; i < 20; i++ { // a map iterates in a different order each time: twenty looks make an unsorted result show itself
		if got := strings.Join(Apps(), ","); got != "alpha,mid,zeta" {
			t.Fatalf("apps: %s", got)
		}
		if got := strings.Join(Providers("mid"), ","); got != "o,p,q,r" {
			t.Fatalf("providers: %s", got)
		}
	}
}

// A status the owner wrote is shown as theirs, and the app's is shown as the app's: the line for it says which.
func TestInspectSaysWhoseTheExpectedStatusIs(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	for name, tc := range map[string]struct {
		status int
		want   string
	}{
		"the app's":   {0, "probe.expect_status: 200 (from the built-in app)"},
		"the owner's": {204, "probe.expect_status: written by the owner (204)"},
	} {
		s := spec(t, docs)
		s.App, s.Provider, s.StartPath, s.IDP = "outline", "", startPath, IDP{Host: googleHost}
		s.Probe = Probe{ExpectStatus: tc.status}
		lines, _ := newDriver(t, s).(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
		if text := strings.Join(lines, "\n"); !strings.Contains(text, tc.want) {
			t.Errorf("%s: inspect does not say %q:\n%s", name, tc.want, text)
		}
	}
}

func TestInspectShowsAProbeTheOwnerWroteAsTheirs(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs) // spec() writes a probe path and a method itself
	s.App, s.StartPath, s.IDP = "outline", startPath, IDP{Host: googleHost}
	lines, _ := newDriver(t, s).(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
	text := strings.Join(lines, "\n")
	for _, want := range []string{"probe.path: written by the owner (" + probePath + ")", "probe.method: written by the owner (GET)"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect does not say %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "probe.path: "+probePath+" (from the built-in app)") {
		t.Errorf("a path the owner wrote is reported as the app's:\n%s", text)
	}
}
