package oauth2manual

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// The provider is on this machine too, under another name than the site's (localhost, and the site is 127.0.0.1), so that the jar keeps
// their cookies apart as it does for two real hosts, and so that http to it is allowed.
const googleHost = "localhost:9443"

func login(t *testing.T, docs *fakeDocs, p *person, s Spec) (*site.Session, error) {
	t.Helper()
	p.docs = docs
	d := newDriver(t, s)
	return d.Login(context.Background(), baseURL(t, docs), p, site.JarClient(docs.Client()))
}

// The whole login, as it is meant to go: the driver starts the sign-in itself (so the site's CSRF cookie is in its jar), shows the
// person the provider's address, takes back the address the browser was sent to, and plays that callback with the same jar. What is
// kept is the site's session cookie, and nothing of the callback.
func TestTheLoginStartsItselfAsksOnceAndKeepsTheSitesSession(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	p := &person{}
	sess, err := login(t, docs, p, spec(t, docs))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if len(p.asked) != 1 || p.asked[0] != Mode {
		t.Fatalf("rounds asked: %v, want one %q", p.asked, Mode)
	}
	starts, callbacks, exchanged := docs.counts()
	if starts != 1 || callbacks != 1 || exchanged != 1 {
		t.Errorf("site saw %d starts, %d callbacks, %d code exchanges; want 1, 1, 1", starts, callbacks, exchanged)
	}
	var got *http.Cookie
	for _, c := range sess.Cookies {
		if c.Name == sessionCookie {
			got = c
		}
		if c.Name == csrfCookie {
			t.Errorf("the CSRF cookie was kept: it is spent")
		}
	}
	if got == nil || got.Value != siteSessionVal {
		t.Fatalf("the session cookie is not in the session: %v", sess.Cookies)
	}
	if sess.ExpiresAt.IsZero() {
		t.Error("the session has no end although the cookie has one")
	}
	if len(sess.Headers) != 0 || len(sess.Tokens) != 0 {
		t.Errorf("headers %v tokens %v: only the site's cookies are kept", sess.Headers, sess.Tokens)
	}
}

// The round is one box for the callback, and the address is handed over beside it, not inside a field: with the host it must be at,
// which is the configured provider's and nobody else's.
func TestTheRoundHasOneBoxForTheCallbackAndTheAddressBesideIt(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	p := &person{}
	if _, err := login(t, docs, p, spec(t, docs)); err != nil {
		t.Fatal(err)
	}
	f := p.fields[0]
	if len(f) != 1 || f[0].Name != callbackField || !f[0].Secret || f[0].Image != "" {
		t.Fatalf("fields %+v: one secret box for the pasted address, and the address is not a field", f)
	}
	if p.hosts[0] != googleHost {
		t.Errorf("the round says the address must be at %q, want the configured %q", p.hosts[0], googleHost)
	}
	u, err := url.Parse(p.shown[0])
	if err != nil || u.Scheme != "http" || u.Host != googleHost || u.Path != idpAuthorize {
		t.Fatalf("the address shown is %q", p.shown[0])
	}
	q := u.Query()
	for _, k := range []string{"response_type", "client_id", "state", "redirect_uri"} {
		if q.Get(k) == "" {
			t.Errorf("the address shown has no %s", k)
		}
	}
}

// An asker that cannot show an address (a plain Asker) is refused before anything is sent: a driver must not fall back to hiding the
// address in a field, where it would be shown as a label or kept in a record.
func TestAnAskerThatCannotShowAnAddressIsRefusedAndNobodyIsAsked(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	called := false
	plain := askerFunc(func(context.Context, string, []site.Field) (site.Credentials, error) { called = true; return nil, nil })
	_, err := newDriver(t, spec(t, docs)).Login(context.Background(), baseURL(t, docs), plain, site.JarClient(docs.Client()))
	if err == nil || called {
		t.Fatalf("err %v, asked %v", err, called)
	}
	if _, cb, _ := docs.counts(); cb != 0 {
		t.Errorf("%d callbacks", cb)
	}
}

// What the person pastes is checked before anything is sent, and none of these may reach the site: a callback that is not the site's,
// has another state than the one this login started, has no code, or carries an error the provider sent. A wrong paste costs
// nothing: the site's code is not spent. Each case names the check that must stop it, and the kind of error, because a check that
// is only "caught by something else later" (the site refusing the callback) is not a check that is kept.
func TestAWrongPasteIsRefusedBeforeAnythingIsSentByTheCheckThatIsForIt(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	st := func(a string) string { u, _ := url.Parse(a); return u.Query().Get("state") }
	port := portOf(docs.URL)
	type tc struct {
		answer func(string) string
		kind   error  // the kind of error: bad input (typed again) or a refused login
		says   string // what the message says, so that it is that check that spoke
	}
	for name, c := range map[string]tc{
		"another host": {func(a string) string {
			return "http://other.localhost:" + port + callbackPath + "?code=c&state=" + st(a)
		}, site.ErrBadCredentials, "not the site's own"},
		"another scheme":             {func(a string) string { return "https://127.0.0.1:" + port + callbackPath + "?code=c&state=" + st(a) }, site.ErrBadCredentials, "not the site's own"},
		"another port":               {func(a string) string { return "http://127.0.0.1:1" + callbackPath + "?code=c&state=" + st(a) }, site.ErrBadCredentials, "not the site's own"},
		"another path":               {func(a string) string { return docs.base() + "/anything?code=c&state=" + st(a) }, site.ErrBadCredentials, "not the site's callback"},
		"another state":              {func(a string) string { return docs.base() + callbackPath + "?code=c&state=not-the-state" }, site.ErrBadCredentials, "state differs"},
		"no state":                   {func(a string) string { return docs.base() + callbackPath + "?code=c" }, site.ErrBadCredentials, "state differs"},
		"no code":                    {func(a string) string { return docs.base() + callbackPath + "?state=" + st(a) }, site.ErrBadCredentials, "no code"},
		"an error from the provider": {func(a string) string { return docs.base() + callbackPath + "?error=access_denied&state=" + st(a) }, site.ErrLoginRejected, "reported an error"},
		"credentials in the address": {func(a string) string {
			return "http://user:pw@127.0.0.1:" + port + callbackPath + "?code=c&state=" + st(a)
		}, site.ErrBadCredentials, "user name or a password"},
		"not an address":                 {func(string) string { return "this is not a url" }, site.ErrBadCredentials, "not an address"},
		"a relative address":             {func(string) string { return callbackPath + "?code=c&state=x" }, site.ErrBadCredentials, "not an address"},
		"empty":                          {func(string) string { return "" }, site.ErrBadCredentials, "nothing was pasted"},
		"only spaces":                    {func(string) string { return "  \t\n " }, site.ErrBadCredentials, "nothing was pasted"},
		"the authorize address itself":   {func(a string) string { return a }, site.ErrBadCredentials, "not the site's own"},
		"a fragment (the implicit flow)": {func(a string) string { return docs.base() + callbackPath + "#code=c&state=" + st(a) }, site.ErrBadCredentials, "# part"},
		"a fragment after a good query":  {func(a string) string { return docs.base() + callbackPath + "?code=c&state=" + st(a) + "#x" }, site.ErrBadCredentials, "# part"},
	} {
		t.Run(name, func(t *testing.T) {
			_, cb0, ex0 := docs.counts()
			p := &person{answer: c.answer}
			_, err := login(t, docs, p, spec(t, docs))
			if err == nil {
				t.Fatal("a wrong paste logged in")
			}
			if !errors.Is(err, c.kind) {
				t.Errorf("error %v is not %v", err, c.kind)
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("error %q does not say %q: another check stopped it", err, c.says)
			}
			if _, cb1, ex1 := docs.counts(); cb1 != cb0 || ex1 != ex0 {
				t.Errorf("the site was sent a callback (%d -> %d) after a paste that is not its own", cb0, cb1)
			}
			for _, leak := range []string{"not-the-state", "user:pw", "access_denied"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("the error repeats what was pasted (%q): %v", leak, err)
				}
			}
		})
	}
}

// A paste with spaces and a line break round it (copied from an address bar, or from a message) is the same address.
func TestAnAddressPastedWithSpacesRoundItIsTheSameAddress(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	p := &person{}
	p.answer = func(a string) string { p.docs = docs; return "  \n" + p.realCallback(a) + " \t\n" }
	if _, err := login(t, docs, p, spec(t, docs)); err != nil {
		t.Fatalf("%v", err)
	}
}

// The reason the driver starts the sign-in itself. The site's CSRF cookie is set on the response to the start, and the state it
// sends the browser off with holds that cookie's hash. A callback made by anything that does not hold the cookie is refused by the
// site. So a login that began in the person's browser, and was pasted back here, cannot work, and this test is what stops anyone
// "simplifying" the flow into that.
func TestACallbackWithoutTheCookieOfTheStartIsRefusedBySite(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	// the browser starts the sign-in: its cookie is in its own jar, and the state in the address it was sent to is the one it got
	browser := site.JarClient(docs.Client())
	resp, err := site.NoRedirect(browser).Get(docs.base() + startPath)
	if err != nil {
		t.Fatal(err)
	}
	authorize := resp.Header.Get("Location")
	// the driver, with a jar of its own that never saw the start, is given the callback of that browser
	p := &person{docs: docs, answer: func(string) string {
		u, _ := url.Parse(authorize)
		return docs.base() + callbackPath + "?" + url.Values{"code": {docs.issue()}, "state": {u.Query().Get("state")}}.Encode()
	}}
	_, err = newDriver(t, spec(t, docs)).Login(context.Background(), baseURL(t, docs), p, site.JarClient(docs.Client()))
	if err == nil {
		t.Fatal("a callback of a sign-in this driver did not start logged in")
	}
}

func TestACodeThatTheSiteRefusesIsALoginThatIsRefused(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	p := &person{answer: func(a string) string {
		u, _ := url.Parse(a)
		return u.Query().Get("redirect_uri") + "?code=spent-or-forged&state=" + u.Query().Get("state")
	}}
	_, err := login(t, docs, p, spec(t, docs))
	if !errors.Is(err, site.ErrLoginRejected) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "spent-or-forged") {
		t.Errorf("the error repeats the code: %v", err)
	}
}

// The authorize address the site sends the browser to is the only thing the person is asked to open, so it is held to what the owner
// configured: the provider's host, a code request, a return to the site. Anything else is refused before anyone is asked.
func TestAnAuthorizeAddressThatIsNotTheConfiguredProvidersIsNeverShown(t *testing.T) {
	docs := newFakeDocs(t, "evil.localhost:9443") // the site sends the browser to a provider that is not the configured one
	s := spec(t, docs)
	s.IDP.Host = googleHost
	p := &person{}
	_, err := login(t, docs, p, s)
	if err == nil || !errors.Is(err, site.ErrLoginRejected) {
		t.Fatalf("got %v", err)
	}
	if len(p.asked) != 0 {
		t.Errorf("a person was asked to open an address of %q", "evil.localhost")
	}
	if strings.Contains(err.Error(), "evil.localhost:9443/o") {
		t.Errorf("the error carries the address: %v", err)
	}
}

func TestAnAuthorizeRequestWithoutWhatOAuthNeedsIsRefusedBeforeAnyoneIsAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(*fakeDocs)
		says string // the check that must be the one that speaks: another check that would also stop it must not hide a missing one
	}{
		"the state is missing":                                        {func(d *fakeDocs) { d.noState = true }, "has no state"},
		"the site does not ask for a code":                            {func(d *fakeDocs) { d.implicit = true }, "response_type"},
		"the code returns to another host":                            {func(d *fakeDocs) { d.otherReturn = true }, "does not return to the site"},
		"there is no client_id":                                       {func(d *fakeDocs) { d.noClientID = true }, "has no client_id"},
		"there is no redirect_uri":                                    {func(d *fakeDocs) { d.noRedirectURI = true }, "has no redirect_uri"},
		"the provider is reached over https when http was configured": {func(d *fakeDocs) { d.idpScheme = "https" }, "not the configured provider"},
		"the address has a user name in it":                           {func(d *fakeDocs) { d.idpUser = "someone" }, "credentials or a fragment"},
	} {
		t.Run(name, func(t *testing.T) {
			docs := newFakeDocs(t, googleHost)
			tc.mut(docs)
			p := &person{}
			_, err := login(t, docs, p, spec(t, docs))
			if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("got %v, want a refused login that says %q", err, tc.says)
			}
			if len(p.asked) != 0 {
				t.Error("a person was asked")
			}
		})
	}
}

func TestASiteThatDoesNotRedirectToAProviderIsSaidToNeedNone(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	s.StartPath = probePath // answers, and does not redirect
	p := &person{}
	_, err := login(t, docs, p, s)
	if !errors.Is(err, site.ErrLoginRejected) || len(p.asked) != 0 {
		t.Fatalf("got %v, asked %v", err, p.asked)
	}
}

func TestAPersonWhoDeclinesStopsTheLoginAndNothingIsSent(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	declined := errors.New("declined")
	d := newDriver(t, spec(t, docs))
	_, err := d.Login(context.Background(), baseURL(t, docs), &decliner{err: declined}, site.JarClient(docs.Client()))
	if !errors.Is(err, declined) {
		t.Fatalf("got %v", err)
	}
	if _, callbacks, _ := docs.counts(); callbacks != 0 {
		t.Errorf("%d callbacks", callbacks)
	}
}

// decliner is a person who is shown the address and says no.
type decliner struct{ err error }

func (d *decliner) Ask(context.Context, string, []site.Field) (site.Credentials, error) {
	return nil, d.err
}
func (d *decliner) AskAddress(context.Context, string, site.OpenAddress, []site.Field) (site.Credentials, error) {
	return nil, d.err
}

type askerFunc func(context.Context, string, []site.Field) (site.Credentials, error)

func (f askerFunc) Ask(ctx context.Context, m string, fs []site.Field) (site.Credentials, error) {
	return f(ctx, m, fs)
}

// Only a code flow: a provider that answers with the token in the address (the implicit flow) has nothing for this driver to play
// back, because a browser never sends the part after # to anybody.
func TestThePasteDoesNotNeedAndDoesNotAcceptAFragment(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	p := &person{answer: func(a string) string {
		u, _ := url.Parse(a)
		return docs.base() + callbackPath + "#access_token=t&state=" + u.Query().Get("state")
	}}
	if _, err := login(t, docs, p, spec(t, docs)); err == nil {
		t.Fatal("a token in the fragment was taken")
	}
}

// A site that never reaches a provider (it sends the browser round in a circle) is given up on, after a bounded number of requests,
// and nobody is asked.
func TestASiteThatRedirectsInACircleIsGivenUpOn(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	docs.loop = true
	p := &person{}
	_, err := login(t, docs, p, spec(t, docs))
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), "redirected") || len(p.asked) != 0 {
		t.Fatalf("got %v, asked %v", err, p.asked)
	}
	if starts, _, _ := docs.counts(); starts != maxHops {
		t.Errorf("the site was asked %d times, want exactly %d", starts, maxHops)
	}
}

// After the callback the driver follows only what stays on the site. A redirect to another host is not followed, and says so.
func TestARedirectToAnotherSiteAfterTheCallbackIsNotFollowed(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	docs.afterElsewhere = true
	_, err := login(t, docs, &person{}, spec(t, docs))
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), "not the site") {
		t.Fatalf("got %v", err)
	}
}

// What the site answers to the callback is told apart: a refusal is a login that was refused (the code may be spent), a site that
// cannot answer is unreachable, and a callback that gives no session is refused.
func TestWhatTheSiteAnswersToTheCallbackIsTold(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		mut     func(*fakeDocs)
		unreach bool
		says    string
	}{
		{"a 400", 400, nil, false, "HTTP 400"},
		{"a 401", 401, nil, false, "HTTP 401"},
		{"a 404", 404, nil, false, "HTTP 404"},
		{"a 500", 500, nil, true, "HTTP 500"},
		{"a 502", 502, nil, true, "HTTP 502"},
		{"a 503", 503, nil, true, "HTTP 503"},
		{"a 429", 429, nil, true, "HTTP 429"},
		{"a 204 that is not a session", 204, nil, false, "did not issue a session cookie"},
		{"a redirect home that issues no cookie", 0, func(d *fakeDocs) { d.noCookies = true }, false, "did not issue a session cookie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs := newFakeDocs(t, googleHost)
			docs.callbackStatus = tc.status
			if tc.mut != nil {
				tc.mut(docs)
			}
			_, err := login(t, docs, &person{}, spec(t, docs))
			if err == nil {
				t.Fatal("logged in")
			}
			if errors.Is(err, site.ErrUnreachable) != tc.unreach || (!tc.unreach && !errors.Is(err, site.ErrLoginRejected)) {
				t.Errorf("unreachable = %v, want %v: %v", errors.Is(err, site.ErrUnreachable), tc.unreach, err)
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%q does not say %q", err, tc.says)
			}
		})
	}
}

// A session that the probe then refuses is a login that was refused: the site issued a cookie that it does not accept.
func TestASessionThatTheSiteDoesNotAcceptRightAfterIsARefusedLogin(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	s.Probe = Probe{Path: "/home", Method: "GET", ExpectStatus: 418}
	_, err := login(t, docs, &person{}, s)
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), "did not accept the session") {
		t.Fatalf("got %v", err)
	}
}

// A site that cannot be asked at the probe is unreachable, and not a refused login: the person's sign-in may have been fine.
func TestASiteThatCannotBeAskedAtTheProbeIsUnreachableNotRefused(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	s.Probe = Probe{Path: "/unavailable", Method: "GET"}
	docs.Config.Handler.(*http.ServeMux).HandleFunc("/unavailable", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	_, err := login(t, docs, &person{}, s)
	if !errors.Is(err, site.ErrUnreachable) || errors.Is(err, site.ErrLoginRejected) {
		t.Fatalf("got %v", err)
	}
}

// The configured callback path holds the site to a path the owner knows: a site whose redirect_uri is elsewhere is refused before
// anybody is asked, and one that matches goes on.
func TestAConfiguredCallbackPathHoldsTheSitesRedirectUri(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	s := spec(t, docs)
	s.CallbackPath = "/somewhere/else"
	p := &person{}
	_, err := login(t, docs, p, s)
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), "callback_path") || len(p.asked) != 0 {
		t.Fatalf("got %v, asked %v", err, p.asked)
	}
	s.CallbackPath = callbackPath
	if _, err := login(t, docs, &person{}, s); err != nil {
		t.Fatalf("the path that matches: %v", err)
	}
}

// The site may be served under a path (/wiki): the sign-in starts under it, and the callback is under it too.
func TestTheStartPathIsAddedToTheSitesOwnPath(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.URL.Path; w.WriteHeader(200) }))
	defer srv.Close()
	s := okSpec()
	s.StartPath = "/auth/google"
	s.IDP = IDP{Host: googleHost}
	base, _ := url.Parse(srv.URL + "/wiki/")
	newDriver(t, s).Login(context.Background(), base, &person{}, srv.Client())
	if got != "/wiki/auth/google" {
		t.Errorf("the sign-in was started at %q", got)
	}
}
