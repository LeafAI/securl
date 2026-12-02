package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/site"
)

const csrfToken = "CSRF-TOKEN-0123456789abcdefghij"

// outlineRule is what a site that wants a copy of a cookie in a header of its writes says: the header, the cookies it may be read
// from (the host-bound one first), and a page that makes the site issue it.
func outlineRule() *site.CSRFRule {
	return &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"__Host-csrfToken", "csrfToken"}, Prime: "/"}
}

func csrfSession(cookies ...*http.Cookie) *site.Session {
	return &site.Session{Cookies: append([]*http.Cookie{{Name: "sid", Value: cookieVal, Path: "/"}}, cookies...)}
}

func csrfCookie(v string) *http.Cookie { return &http.Cookie{Name: "csrfToken", Value: v, Path: "/"} }

func csrfReq(base *url.URL, method, path string) Request {
	r := req(base, method, path)
	r.CSRF = outlineRule()
	return r
}

func TestAWriteCarriesTheCurrentValueOfTheSitesCSRFCookieInTheHeaderTheDriverNamed(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	res, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), csrfReq(base, "POST", "/api/x"))
	if err != nil {
		t.Fatal(err)
	}
	got := sn.last()
	if v := got.Header.Get("X-Csrf-Token"); v != csrfToken {
		t.Errorf("the site received %q", v)
	}
	if !strings.Contains(got.Header.Get("Cookie"), "csrfToken="+csrfToken) {
		t.Errorf("a double-submit check needs the cookie too: %q", got.Header.Get("Cookie"))
	}
	if !res.CSRFSent {
		t.Error("the result must say a token was put on the request")
	}
}

func TestOnlyAWriteCarriesTheCSRFHeader(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		p, base, sn := newProxy(t, http.HandlerFunc(echo))
		res, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), csrfReq(base, m, "/api/x"))
		if err != nil {
			t.Fatal(err)
		}
		if v := sn.last().Header.Get("X-Csrf-Token"); v != "" || res.CSRFSent {
			t.Errorf("%s carried %q: a read needs none", m, v)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		p, base, sn := newProxy(t, http.HandlerFunc(echo))
		if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), csrfReq(base, m, "/api/x")); err != nil {
			t.Fatal(err)
		}
		if v := sn.last().Header.Get("X-Csrf-Token"); v != csrfToken {
			t.Errorf("%s carried %q", m, v)
		}
	}
}

func TestASiteWithNoRuleIsUnchanged(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	res, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), req(base, "POST", "/api/x"))
	if err != nil {
		t.Fatal(err)
	}
	if v := sn.last().Header.Get("X-Csrf-Token"); v != "" || res.CSRFSent {
		t.Errorf("a site that asked for nothing was given %q", v)
	}
}

// The first cookie in the list that the site gave and that applies to this address is the one read. A cookie marked Secure is not
// sent over http, so on http the plain one is used, which is how a site that names its cookie by the scheme behaves.
func TestTheFirstCookieOfTheListThatAppliesIsTheOneRead(t *testing.T) {
	secure := &http.Cookie{Name: "__Host-csrfToken", Value: "HOST-TOKEN-aaaaaaaaaaaaaaaaaaaaaaaa", Path: "/", Secure: true}
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	if _, err := p.Do(context.Background(), csrfSession(secure, csrfCookie(csrfToken)), csrfReq(base, "POST", "/x")); err != nil {
		t.Fatal(err)
	}
	if v := sn.last().Header.Get("X-Csrf-Token"); v != csrfToken {
		t.Errorf("over http the Secure cookie does not apply, so the plain one is read: %q", v)
	}
	r := csrfReq(base, "POST", "/x")
	r.CSRF = &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken", "other"}, Prime: "/"}
	other := &http.Cookie{Name: "other", Value: "OTHER-TOKEN-bbbbbbbbbbbbbbbbbbbbbbbbbb", Path: "/"}
	if _, err := p.Do(context.Background(), csrfSession(other, csrfCookie(csrfToken)), r); err != nil {
		t.Fatal(err)
	}
	if v := sn.last().Header.Get("X-Csrf-Token"); v != csrfToken {
		t.Errorf("the list is in order of preference: %q", v)
	}
}

func TestACookieThatHasExpiredOrDoesNotApplyIsNotRead(t *testing.T) {
	old := &http.Cookie{Name: "csrfToken", Value: csrfToken, Path: "/", Expires: time.Now().Add(-time.Hour)}
	elsewhere := &http.Cookie{Name: "csrfToken", Value: csrfToken, Path: "/other"}
	for _, c := range []*http.Cookie{old, elsewhere} {
		p, base, sn := newProxy(t, http.HandlerFunc(echo))
		r := csrfReq(base, "POST", "/api/x")
		r.CSRF = &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken"}}
		if _, err := p.Do(context.Background(), csrfSession(c), r); err != nil {
			t.Fatal(err)
		}
		if v := sn.last().Header.Get("X-Csrf-Token"); v != "" {
			t.Errorf("a cookie the site would not be sent was read: %q", v)
		}
	}
}

func TestAValueThatCannotSitInAHeaderIsNotSent(t *testing.T) {
	// A cookie with a control character is refused by the standard library in the Cookie header, before this code could use it, so the
	// values here are ones a Cookie header takes and a header of its own does not: a value over the limit.
	for _, v := range []string{strings.Repeat("a", maxHeaderBytes+1), strings.Repeat("b", maxHeaderBytes+100)} {
		p, base, sn := newProxy(t, http.HandlerFunc(echo))
		r := csrfReq(base, "POST", "/x")
		r.CSRF = &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken"}}
		if _, err := p.Do(context.Background(), csrfSession(csrfCookie(v)), r); err != nil {
			t.Fatal(err)
		}
		if got := sn.last().Header.Get("X-Csrf-Token"); got != "" || sn.last().Header.Get("X-Evil") != "" {
			t.Errorf("a value of %d bytes was put in a header", len(v))
		}
	}
}

// With no cookie and no page to ask, the request goes as it is, once: the site's own answer says what is missing.
func TestWithNoCookieAndNoPageTheRequestIsSentWithoutTheHeader(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	r := csrfReq(base, "POST", "/x")
	r.CSRF = &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken"}}
	res, err := p.Do(context.Background(), csrfSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	if sn.count() != 1 || sn.last().Header.Get("X-Csrf-Token") != "" || res.CSRFSent {
		t.Errorf("%d requests, header %q", sn.count(), sn.last().Header.Get("X-Csrf-Token"))
	}
}

func primeServer(counter *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/app/" {
			*counter++
			http.SetCookie(w, &http.Cookie{Name: "csrfToken", Value: csrfToken, Path: "/"})
			w.WriteHeader(200)
			return
		}
		echo(w, r)
	})
}

func TestWithNoCookieThePageTheDriverNamedIsAskedFirstAndItsCookieIsUsedAndKept(t *testing.T) {
	var primes int
	p, base, sn := newProxy(t, primeServer(&primes))
	base.Path = "/app" // the site lives under a prefix: the page is under it too
	res, err := p.Do(context.Background(), csrfSession(), csrfReq(base, "POST", "/api/x"))
	if err != nil {
		t.Fatal(err)
	}
	reqs := sn.all()
	if len(reqs) != 2 || reqs[0].Method != "GET" || reqs[0].Path != "/app/" || reqs[1].Method != "POST" {
		t.Fatalf("requests: %+v", reqs)
	}
	if v := reqs[1].Header.Get("X-Csrf-Token"); v != csrfToken {
		t.Errorf("the write carried %q", v)
	}
	if !strings.Contains(reqs[0].Header.Get("Cookie"), "sid="+cookieVal) {
		t.Errorf("the page is asked with the session: %q", reqs[0].Header.Get("Cookie"))
	}
	if res.NewSession == nil {
		t.Fatal("the cookie the page set must be kept for the next request")
	}
	kept := false
	for _, c := range res.NewSession.Cookies {
		kept = kept || c.Name == "csrfToken" && c.Value == csrfToken
	}
	if !kept {
		t.Error("the new session does not hold the token cookie")
	}
}

func TestTheNextWriteDoesNotAskForThePageAgain(t *testing.T) {
	var primes int
	p, base, sn := newProxy(t, primeServer(&primes))
	base.Path = "/app"
	first, err := p.Do(context.Background(), csrfSession(), csrfReq(base, "POST", "/api/x"))
	if err != nil {
		t.Fatal(err)
	}
	before := sn.count()
	if _, err := p.Do(context.Background(), first.NewSession, csrfReq(base, "POST", "/api/x")); err != nil {
		t.Fatal(err)
	}
	if sn.count()-before != 1 || primes != 1 {
		t.Errorf("the second write made %d requests, and the page was asked %d times", sn.count()-before, primes)
	}
}

func TestAReadNeverAsksForThePage(t *testing.T) {
	var primes int
	p, base, sn := newProxy(t, primeServer(&primes))
	if _, err := p.Do(context.Background(), csrfSession(), csrfReq(base, "GET", "/api/x")); err != nil {
		t.Fatal(err)
	}
	if sn.count() != 1 || primes != 0 {
		t.Errorf("a read made %d requests", sn.count())
	}
}

// A site that sends the cookie again on any answer has it renewed in the middle of a followed chain: each request of the chain carries
// the value the jar holds at that moment, and one that became a read carries none.
func TestEachRequestOfAFollowedChainCarriesTheValueTheJarHoldsThen(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.SetCookie(w, &http.Cookie{Name: "csrfToken", Value: "RENEWED-TOKEN-cccccccccccccccccccc", Path: "/"})
			http.Redirect(w, r, "/b", http.StatusTemporaryRedirect)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusSeeOther)
		default:
			w.WriteHeader(200)
		}
	}))
	r := csrfReq(base, "POST", "/a")
	r.FollowRedirects = true
	if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r); err != nil {
		t.Fatal(err)
	}
	reqs := sn.all()
	if len(reqs) != 3 {
		t.Fatalf("requests: %d", len(reqs))
	}
	if reqs[0].Header.Get("X-Csrf-Token") != csrfToken {
		t.Errorf("first: %q", reqs[0].Header.Get("X-Csrf-Token"))
	}
	if reqs[1].Header.Get("X-Csrf-Token") != "RENEWED-TOKEN-cccccccccccccccccccc" {
		t.Errorf("a 307 keeps the write, and the cookie was renewed: %q", reqs[1].Header.Get("X-Csrf-Token"))
	}
	if reqs[2].Method != "GET" || reqs[2].Header.Get("X-Csrf-Token") != "" {
		t.Errorf("a 303 makes a read, which carries none: %s %q", reqs[2].Method, reqs[2].Header.Get("X-Csrf-Token"))
	}
}

func TestTheTokenIsRemovedFromWhatTheSiteAnswers(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"seen":"` + r.Header.Get("X-Csrf-Token") + `"}`))
	}))
	res, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), csrfReq(base, "POST", "/x"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Body, csrfToken) {
		t.Errorf("the agent was given the token: %s", res.Body)
	}
}

func TestTheAgentCannotSetTheHeaderThatCarriesTheCSRFToken(t *testing.T) {
	for _, h := range []string{"x-csrf-token", "X-CSRF-Token", "X-Csrf-Token"} {
		for _, m := range []string{"POST", "GET"} {
			p, base, sn := newProxy(t, http.HandlerFunc(echo))
			r := csrfReq(base, m, "/x")
			r.Headers = map[string]string{h: "forged"}
			_, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r)
			if !errors.Is(err, ErrInvalid) || sn.count() != 0 {
				t.Errorf("%s %s: err %v, %d requests", m, h, err, sn.count())
			}
		}
	}
	// The name is the site's, not a name securl reserves: for a site with no rule the header is the agent's own.
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	r := req(base, "POST", "/x")
	r.Headers = map[string]string{"x-csrf-token": "mine"}
	if _, err := p.Do(context.Background(), csrfSession(), r); err != nil || sn.last().Header.Get("X-Csrf-Token") != "mine" {
		t.Errorf("a site with no rule: %v", err)
	}
}

func TestARuleThatIsNotAHeaderOfItsOwnIsRefusedAndNothingIsSent(t *testing.T) {
	bad := map[string]site.CSRFRule{
		"no header":         {Cookies: []string{"c"}},
		"not a token":       {Header: "x csrf", Cookies: []string{"c"}},
		"crlf":              {Header: "x-a\r\nx-b", Cookies: []string{"c"}},
		"cookie header":     {Header: "Cookie", Cookies: []string{"c"}},
		"authorization":     {Header: "authorization", Cookies: []string{"c"}},
		"host":              {Header: "Host", Cookies: []string{"c"}},
		"no cookies":        {Header: "x-csrf-token"},
		"empty cookie name": {Header: "x-csrf-token", Cookies: []string{""}},
		"bad cookie name":   {Header: "x-csrf-token", Cookies: []string{"a;b"}},
		"too many cookies":  {Header: "x-csrf-token", Cookies: []string{"a", "b", "c", "d", "e"}},
		"prime no slash":    {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "app"},
		"prime query":       {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "/a?b=1"},
		"prime fragment":    {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "/a#b"},
		"prime absolute":    {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "//evil.example/"},
		"prime control":     {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "/a\r\nb"},
		"prime too long":    {Header: "x-csrf-token", Cookies: []string{"c"}, Prime: "/" + strings.Repeat("a", 300)},
	}
	for name, rule := range bad {
		rule := rule
		if err := ValidateCSRF(&rule); err == nil {
			t.Errorf("%s: ValidateCSRF accepted it", name)
		}
		p, base, sn := newProxy(t, http.HandlerFunc(echo))
		r := req(base, "POST", "/x")
		r.CSRF = &rule
		if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r); !errors.Is(err, ErrInvalid) || sn.count() != 0 {
			t.Errorf("%s: err %v, %d requests", name, err, sn.count())
		}
	}
	if err := ValidateCSRF(nil); err != nil {
		t.Errorf("no rule is fine: %v", err)
	}
	if err := ValidateCSRF(outlineRule()); err != nil {
		t.Errorf("the rule for Outline: %v", err)
	}
}

// Two things may not both write one header: a header the session already carries (it is set after, and would silently win), and the
// header of the second factor.
func TestARuleMayNotShareItsHeaderWithTheSessionOrTheSecondFactor(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	s := csrfSession(csrfCookie(csrfToken))
	s.Headers = map[string]string{"X-CSRF-Token": "fixed-value-0123456789"}
	if _, err := p.Do(context.Background(), s, csrfReq(base, "POST", "/x")); !errors.Is(err, ErrInvalid) || sn.count() != 0 {
		t.Errorf("session header: %v, %d requests", err, sn.count())
	}
	r := csrfReq(base, "POST", "/x")
	r.SecondFactor = &SecondFactor{Header: "X-CSRF-Token", Code: (&codeSource{codes: []string{"123456"}}).Next}
	if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r); !errors.Is(err, ErrInvalid) || sn.count() != 0 {
		t.Errorf("second factor header: %v, %d requests", err, sn.count())
	}
}

// The token and the one-time code are two headers: both are put on a write.
func TestTheTokenAndTheSecondFactorCodeTravelTogether(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	r := csrfReq(base, "POST", "/x")
	r.SecondFactor = &SecondFactor{Header: "x-ga-code", Code: (&codeSource{codes: []string{"123456"}}).Next}
	if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r); err != nil {
		t.Fatal(err)
	}
	if got := sn.last(); got.Header.Get("X-Csrf-Token") != csrfToken || got.Header.Get("X-Ga-Code") != "123456" {
		t.Errorf("headers: %v", got.Header)
	}
}

// A redirect to another origin is never followed, so the token cannot be sent anywhere but the site it came from.
func TestTheTokenNeverLeavesTheSiteItCameFrom(t *testing.T) {
	_, elsewhere, osn := newProxy(t, http.HandlerFunc(echo))
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.String()+"/steal", http.StatusTemporaryRedirect)
	}))
	r := csrfReq(base, "POST", "/x")
	r.FollowRedirects = true
	if _, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r); err != nil {
		t.Fatal(err)
	}
	if sn.count() != 1 || osn.count() != 0 {
		t.Errorf("requests to the site %d, elsewhere %d", sn.count(), osn.count())
	}
}

// A cookie with no value is no token: sending an empty header would be a write the site refuses with a CSRF error that says nothing,
// where leaving it out lets the page that issues the cookie be asked first.
func TestACookieWithNoValueIsNotAToken(t *testing.T) {
	var primes int
	p, base, sn := newProxy(t, primeServer(&primes))
	base.Path = "/app"
	empty := &http.Cookie{Name: "csrfToken", Value: "", Path: "/"}
	if _, err := p.Do(context.Background(), csrfSession(empty), csrfReq(base, "POST", "/api/x")); err != nil {
		t.Fatal(err)
	}
	reqs := sn.all()
	if primes != 1 || len(reqs) != 2 || reqs[1].Header.Get("X-Csrf-Token") != csrfToken {
		t.Errorf("an empty cookie is not a token: the page was asked %d times, the write carried %q", primes, reqs[len(reqs)-1].Header.Get("X-Csrf-Token"))
	}
}

// An empty cookie earlier in the list does not hide a real one after it: the empty one is not a token, so the next is read.
func TestAnEmptyCookieDoesNotHideARealOneLaterInTheList(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	r := csrfReq(base, "POST", "/x")
	r.CSRF = &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"first", "csrfToken"}}
	empty := &http.Cookie{Name: "first", Value: "", Path: "/"}
	if _, err := p.Do(context.Background(), csrfSession(empty, csrfCookie(csrfToken)), r); err != nil {
		t.Fatal(err)
	}
	if v := sn.last().Header.Get("X-Csrf-Token"); v != csrfToken {
		t.Errorf("the empty cookie hid the real one: %q", v)
	}
}

// The token the page issues during the request (it was not in the session) is scrubbed from the answer too, even when the site echoes it.
func TestATokenIssuedDuringTheRequestIsScrubbedFromTheAnswer(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			http.SetCookie(w, &http.Cookie{Name: "csrfToken", Value: csrfToken, Path: "/"})
			return
		}
		w.Write([]byte(`{"seen":"` + r.Header.Get("X-Csrf-Token") + `"}`))
	}))
	res, err := p.Do(context.Background(), csrfSession(), csrfReq(base, "POST", "/x"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Body, csrfToken) || !res.CSRFSent {
		t.Errorf("sent %v, body %s", res.CSRFSent, res.Body)
	}
}

// The audit says that a token was sent when any request of the chain carried one, not only the last: a write that is answered with a
// 303 to a page ends on a read, which carries none.
func TestTheResultSaysATokenWasSentEvenWhenTheChainEndsOnARead(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusSeeOther)
			return
		}
		w.WriteHeader(200)
	}))
	r := csrfReq(base, "POST", "/a")
	r.FollowRedirects = true
	res, err := p.Do(context.Background(), csrfSession(csrfCookie(csrfToken)), r)
	if err != nil {
		t.Fatal(err)
	}
	if sn.count() != 2 || sn.last().Method != "GET" || sn.last().Header.Get("X-Csrf-Token") != "" {
		t.Fatalf("the chain: %d requests, last %s", sn.count(), sn.last().Method)
	}
	if !res.CSRFSent {
		t.Error("the first request carried a token and the result does not say so")
	}
}

// The page is asked in the scheme of the site: a site on https is never asked over http, where the session's cookies and the answer's
// Secure cookie would cross the network in the clear.
func TestThePageIsAskedInTheSchemeOfTheSite(t *testing.T) {
	var scheme []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/" {
			scheme = append(scheme, "https")
			http.SetCookie(w, &http.Cookie{Name: "__Host-csrfToken", Value: csrfToken, Path: "/", Secure: true})
			return
		}
		w.Write([]byte(r.Header.Get("X-Csrf-Token")))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	p := &Proxy{HC: srv.Client()}
	res, err := p.Do(context.Background(), csrfSession(), csrfReq(base, "POST", "/api/x"))
	if err != nil {
		t.Fatal(err)
	}
	if len(scheme) != 1 || !res.CSRFSent {
		t.Fatalf("the page was asked %d times over https, token sent %v", len(scheme), res.CSRFSent)
	}
	// the Secure host-bound cookie the page set is the one that was read, and it came back as the header
	if strings.Contains(res.Body, csrfToken) {
		t.Errorf("the token came back: %s", res.Body)
	}
}
