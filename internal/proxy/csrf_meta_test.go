package proxy

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

const metaToken = "dGhpcy1pcy1hLWdpdGxhYi10b2tlbg+/0123456789abcdefg=="

// gitlabRule is what a site that keeps its token in a <meta> tag of a page says: the header, the meta name and the page.
func gitlabRule() *site.CSRFRule {
	return &site.CSRFRule{Header: "X-CSRF-Token", Meta: "csrf-token", Prime: "/help"}
}

// metaServer answers GET /help (or /app/help) with a page that holds the token in a meta tag, and anything else as echo does.
func metaServer(page string, counter *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/help") {
			*counter++
			http.SetCookie(w, &http.Cookie{Name: "_session", Value: "ROTATED-SESSION-0123456789", Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(page))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"seen":"` + r.Header.Get("X-Csrf-Token") + `"}`))
	})
}

func metaPage(token string) string {
	return `<html><head><meta name="csrf-param" content="authenticity_token" />` +
		`<meta name="csrf-token" content="` + token + `" /></head><body>x</body></html>`
}

func TestAWriteCarriesTheTokenOfThePageTheDriverNamedInTheHeaderItNamed(t *testing.T) {
	var pages int
	p, base, sn := newProxy(t, metaServer(metaPage(metaToken), &pages))
	r := req(base, "POST", "/api/x")
	r.CSRF = gitlabRule()
	res, err := p.Do(context.Background(), csrfSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	reqs := sn.all()
	if len(reqs) != 2 || reqs[0].Method != "GET" || reqs[0].Path != "/help" || reqs[1].Method != "POST" {
		t.Fatalf("requests: %+v", reqs)
	}
	if v := reqs[1].Header.Get("X-Csrf-Token"); v != metaToken {
		t.Errorf("the write carried %q", v)
	}
	if !strings.Contains(reqs[0].Header.Get("Cookie"), "sid="+cookieVal) {
		t.Errorf("the page is asked with the session: %q", reqs[0].Header.Get("Cookie"))
	}
	if !strings.Contains(reqs[1].Header.Get("Cookie"), "_session=ROTATED-SESSION-0123456789") {
		t.Errorf("the cookie the page renewed must go with the write: %q", reqs[1].Header.Get("Cookie"))
	}
	if !res.CSRFSent {
		t.Error("the result must say a token was put on the request")
	}
	if strings.Contains(res.Body, metaToken) {
		t.Errorf("the agent was given the token: %s", res.Body)
	}
	if res.NewSession == nil {
		t.Fatal("the renewed session cookie must be kept")
	}
}

func TestAReadNeverAsksForTheMetaPage(t *testing.T) {
	var pages int
	p, base, sn := newProxy(t, metaServer(metaPage(metaToken), &pages))
	r := req(base, "GET", "/api/x")
	r.CSRF = gitlabRule()
	res, err := p.Do(context.Background(), csrfSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	if sn.count() != 1 || pages != 0 || res.CSRFSent || sn.last().Header.Get("X-Csrf-Token") != "" {
		t.Errorf("a read made %d requests, %d page loads", sn.count(), pages)
	}
}

func TestThePageIsUnderTheSitesPrefixAndTheMetaMayComeInEitherOrderAndEscaped(t *testing.T) {
	page := `<meta content="a&#43;b/c=" name="csrf-token">`
	var pages int
	p, base, sn := newProxy(t, metaServer(page, &pages))
	base.Path = "/app"
	r := req(base, "POST", "/api/x")
	r.CSRF = gitlabRule()
	if _, err := p.Do(context.Background(), csrfSession(), r); err != nil {
		t.Fatal(err)
	}
	reqs := sn.all()
	if len(reqs) != 2 || reqs[0].Path != "/app/help" {
		t.Fatalf("requests: %+v", reqs)
	}
	if v := reqs[1].Header.Get("X-Csrf-Token"); v != "a+b/c=" {
		t.Errorf("the write carried %q", v)
	}
}

func TestAPageWithNoTokenOrAFailingPageLeavesTheWriteGoingWithoutTheHeader(t *testing.T) {
	for name, h := range map[string]http.Handler{
		"no meta": metaServer("<html>nothing</html>", new(int)),
		"empty":   metaServer(metaPage(""), new(int)),
		"failing": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				http.Error(w, "no", 500)
				return
			}
			echo(w, r)
		}),
	} {
		p, base, sn := newProxy(t, h)
		r := req(base, "POST", "/api/x")
		r.CSRF = gitlabRule()
		res, err := p.Do(context.Background(), csrfSession(), r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sn.count() != 2 || sn.last().Method != "POST" || sn.last().Header.Get("X-Csrf-Token") != "" || res.CSRFSent {
			t.Errorf("%s: %d requests, header %q", name, sn.count(), sn.last().Header.Get("X-Csrf-Token"))
		}
	}
}

func TestATokenThatCannotSitInAHeaderIsNotSent(t *testing.T) {
	for _, v := range []string{"abc\r\nX-Evil: 1", strings.Repeat("a", maxHeaderBytes+1), "has space inside", "tab\tinside"} {
		var pages int
		p, base, sn := newProxy(t, metaServer(metaPage(v), &pages))
		r := req(base, "POST", "/api/x")
		r.CSRF = gitlabRule()
		if _, err := p.Do(context.Background(), csrfSession(), r); err != nil {
			t.Fatal(err)
		}
		if got := sn.last(); got.Header.Get("X-Csrf-Token") != "" || got.Header.Get("X-Evil") != "" {
			t.Errorf("%q was put in a header", v)
		}
	}
}

func TestTheMetaTokenNeverLeavesTheSiteItCameFrom(t *testing.T) {
	_, elsewhere, osn := newProxy(t, http.HandlerFunc(echo))
	var pages int
	inner := metaServer(metaPage(metaToken), &pages)
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			http.Redirect(w, r, elsewhere.String()+"/steal", http.StatusTemporaryRedirect)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	r := req(base, "POST", "/x")
	r.CSRF = gitlabRule()
	r.FollowRedirects = true
	if _, err := p.Do(context.Background(), csrfSession(), r); err != nil {
		t.Fatal(err)
	}
	if sn.count() != 2 || osn.count() != 0 {
		t.Errorf("requests to the site %d, elsewhere %d: a redirect to another site is never followed", sn.count(), osn.count())
	}
}

func TestEachWriteAsksForAFreshPageAndTheTokenIsScrubbedFromWhatComesBack(t *testing.T) {
	var pages int
	p, base, _ := newProxy(t, metaServer(metaPage(metaToken), &pages))
	for i := 0; i < 2; i++ {
		r := req(base, "POST", "/api/x")
		r.CSRF = gitlabRule()
		res, err := p.Do(context.Background(), csrfSession(), r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Body, metaToken) {
			t.Errorf("write %d: the token came back: %s", i, res.Body)
		}
	}
	if pages != 2 {
		t.Errorf("the page was asked %d times for two writes: the token is not kept between requests", pages)
	}
}

func TestAMetaRuleNeedsAPageAndAMetaNameAndNeedsNoCookie(t *testing.T) {
	bad := map[string]site.CSRFRule{
		"no page":       {Header: "x-csrf-token", Meta: "csrf-token"},
		"bad meta name": {Header: "x-csrf-token", Meta: "a b", Prime: "/help"},
		"bad page":      {Header: "x-csrf-token", Meta: "csrf-token", Prime: "help"},
		"no header":     {Meta: "csrf-token", Prime: "/help"},
		"too many":      {Header: "x-csrf-token", Meta: "csrf-token", Prime: "/help", Cookies: []string{"a", "b", "c", "d", "e"}},
	}
	for name, rule := range bad {
		rule := rule
		if err := ValidateCSRF(&rule); err == nil {
			t.Errorf("%s: ValidateCSRF accepted it", name)
		}
	}
	if err := ValidateCSRF(gitlabRule()); err != nil {
		t.Errorf("the rule for GitLab: %v", err)
	}
}

func TestAnAgentCannotSetTheHeaderThatCarriesTheMetaToken(t *testing.T) {
	var pages int
	p, base, sn := newProxy(t, metaServer(metaPage(metaToken), &pages))
	r := req(base, "POST", "/api/x")
	r.CSRF = gitlabRule()
	r.Headers = map[string]string{"X-CSRF-Token": "mine"}
	if _, err := p.Do(context.Background(), csrfSession(), r); err == nil || sn.count() != 0 {
		t.Errorf("err %v, %d requests", err, sn.count())
	}
}
