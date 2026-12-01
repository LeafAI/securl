package oauth2manual

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

func okSpec() Spec {
	return Spec{Name: "docs", MatchHost: "docs.example.com", StartPath: "/auth/google", IDP: IDP{Host: "accounts.example"},
		Probe: Probe{Path: "/api/auth.info", Method: "POST", ExpectStatus: 200}}
}

func TestAGoodSpecIsAccepted(t *testing.T) {
	if err := okSpec().Validate(); err != nil {
		t.Fatal(err)
	}
	s := okSpec()
	s.StartPath, s.Probe = "", Probe{}
	if err := s.Validate(); err != nil {
		t.Errorf("start_path and the probe are optional: %v", err)
	}
}

func TestASpecThatCannotWorkIsRefusedAndSaysWhich(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(*Spec)
		want string
	}{
		"no name":                        {func(s *Spec) { s.Name = " " }, "name"},
		"no provider":                    {func(s *Spec) { s.IDP.Host = "" }, "idp.host"},
		"a provider with a path":         {func(s *Spec) { s.IDP.Host = "accounts.example/x" }, "idp.host"},
		"a provider with a scheme":       {func(s *Spec) { s.IDP.Host = "https://accounts.example" }, "idp.host"},
		"a provider with a user":         {func(s *Spec) { s.IDP.Host = "u@accounts.example" }, "idp.host"},
		"a provider with a space":        {func(s *Spec) { s.IDP.Host = "accounts example" }, "idp.host"},
		"start_path without /":           {func(s *Spec) { s.StartPath = "auth" }, "start_path"},
		"probe.path without /":           {func(s *Spec) { s.Probe.Path = "x" }, "probe.path"},
		"callback_path without /":        {func(s *Spec) { s.CallbackPath = "cb" }, "callback_path"},
		"a probe method that writes":     {func(s *Spec) { s.Probe.Method = "DELETE" }, "probe.method"},
		"a probe status that is not one": {func(s *Spec) { s.Probe.ExpectStatus = 99 }, "expect_status"},
		"a start path with a query":      {func(s *Spec) { s.StartPath = "/a?x=1" }, "start_path"},
		"a callback path with a query":   {func(s *Spec) { s.CallbackPath = "/a?x=1" }, "callback_path"},
		"a path with a newline":          {func(s *Spec) { s.StartPath = "/a\nb" }, "start_path"},
	} {
		t.Run(name, func(t *testing.T) {
			s := okSpec()
			tc.mut(&s)
			err := s.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%v does not name %q", err, tc.want)
			}
		})
	}
}

// There is no switch for plain http to the provider: the page shows a link only for https, so such a provider could not be signed in to,
// and a configuration key for it would only be a way to lower the guard. An old key is an unknown key, and is reported as one.
func TestThereIsNoSwitchForPlainHTTPToTheProvider(t *testing.T) {
	if idpScheme != "https" && !testing.Testing() {
		t.Fatal("the scheme is not https")
	}
	for _, f := range reflect.VisibleFields(reflect.TypeOf(IDP{})) {
		if strings.Contains(strings.ToLower(f.Name), "http") {
			t.Errorf("IDP has a field %s", f.Name)
		}
	}
}

func TestTheDriverIsNamedAndMatchedByTheSpec(t *testing.T) {
	d, err := New(okSpec())
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "docs" || !d.NeedsLogin() {
		t.Errorf("%q %v", d.Name(), d.NeedsLogin())
	}
	for in, want := range map[string]bool{"https://docs.example.com": true, "https://DOCS.example.com/x": true, "https://wiki.example.com": false} {
		u, _ := url.Parse(in)
		if d.Match(u) != want {
			t.Errorf("Match(%s) = %v", in, !want)
		}
	}
	s := okSpec()
	s.MatchHost = ""
	d2, _ := New(s)
	u, _ := url.Parse("https://docs.example.com")
	if d2.Match(u) {
		t.Error("a driver with no match_host matched an address: it is named by the person")
	}
}

// Nothing is remembered: there is no password of the person's to keep, and the sign-in is the person's own, in their own browser. A
// driver that took part in remembered credentials would be offered a "remember" box for a login that has no credential.
func TestTheDriverDoesNotTakePartInRememberedCredentials(t *testing.T) {
	d, _ := New(okSpec())
	if _, ok := d.(site.CredentialScope); ok {
		t.Error("the driver implements site.CredentialScope")
	}
}

func TestTheDetailSaysWhatThePersonDoesAndThatNoPasswordIsGiven(t *testing.T) {
	d, _ := New(okSpec())
	u, _ := url.Parse("https://docs.example.com")
	text := d.(site.Detailer).Detail(u)
	for _, want := range []string{"docs.example.com", "accounts.example", "your own browser", "address", "No password"} {
		if !strings.Contains(text, want) {
			t.Errorf("the detail does not say %q: %s", want, text)
		}
	}
}

func TestInspectDescribesTheStartWithoutAskingAnyone(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	d := newDriver(t, spec(t, docs))
	lines, err := d.(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{"localhost:9443", "code", "oauth_csrf", callbackPath} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect does not say %q:\n%s", want, text)
		}
	}
	if _, cb, _ := docs.counts(); cb != 0 {
		t.Errorf("inspect played a callback")
	}
	for _, leak := range []string{"state=", "client-id-123"} {
		if strings.Contains(text, leak) {
			t.Errorf("inspect shows %q: it names cookies and parameters, never values", leak)
		}
	}
}

func TestInspectOfASiteThatIsNotOAuthSaysWhy(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	s.StartPath = probePath
	_, err := newDriver(t, s).(site.Inspector).Inspect(context.Background(), baseURL(t, docs), site.JarClient(docs.Client()))
	if !errors.Is(err, site.ErrLoginRejected) {
		t.Errorf("%v", err)
	}
}
