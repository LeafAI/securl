package oauthcore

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

func u(t *testing.T, s string) *url.URL {
	t.Helper()
	p, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostPortFillsInTheDefaultPortOfTheScheme(t *testing.T) {
	for in, want := range map[string]string{
		"https://Example.COM/x":    "example.com:443",
		"http://example.com":       "example.com:80",
		"https://example.com:8443": "example.com:8443",
		"http://example.com:443":   "example.com:443",
	} {
		if got := HostPort(u(t, in)); got != want {
			t.Errorf("HostPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// The same site is the same scheme, host and port: a different scheme, port or host is another site, even where the host is alike.
func TestSameSiteNeedsTheSameSchemeHostAndPort(t *testing.T) {
	base := u(t, "https://docs.example.com")
	for in, want := range map[string]bool{
		"https://docs.example.com/auth/cb?code=1": true,
		"https://DOCS.example.com:443/x":          true,
		"http://docs.example.com/":                false,
		"https://docs.example.com:8443/":          false,
		"https://docs.example.com.evil.test/":     false,
		"https://evil.test/docs.example.com":      false,
		"https://xdocs.example.com/":              false,
	} {
		if got := SameSite(base, u(t, in)); got != want {
			t.Errorf("SameSite(base, %q) = %v, want %v", in, got, want)
		}
	}
}

func TestOnlyTheFiveRedirectStatusesAreRedirects(t *testing.T) {
	for code := 100; code < 600; code++ {
		want := code == 301 || code == 302 || code == 303 || code == 307 || code == 308
		if IsRedirect(code) != want {
			t.Errorf("IsRedirect(%d) = %v", code, !want)
		}
	}
}

func TestRejectedIsALoginRejectionThatSaysWhy(t *testing.T) {
	err := Rejected("because %s", "of this")
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(err.Error(), "because of this") {
		t.Errorf("%v", err)
	}
}

func TestLocationResolvesAgainstTheCurrentAddressAndDropsTheFragment(t *testing.T) {
	cur := u(t, "https://a.example/x/y")
	mk := func(code int, loc string) *http.Response {
		r := &http.Response{StatusCode: code, Header: http.Header{}}
		if loc != "" {
			r.Header.Set("Location", loc)
		}
		return r
	}
	next, ok := Location(mk(302, "/next?q=1#frag"), cur)
	if !ok || next.String() != "https://a.example/next?q=1" {
		t.Errorf("%v %v", next, ok)
	}
	if next, ok = Location(mk(302, "https://b.example/z"), cur); !ok || next.Host != "b.example" {
		t.Errorf("%v %v", next, ok)
	}
	for name, r := range map[string]*http.Response{"not a redirect": mk(200, "/next"), "no Location": mk(302, ""), "bad Location": mk(302, "http://[::1")} {
		if _, ok := Location(r, cur); ok {
			t.Errorf("%s was taken for a redirect", name)
		}
	}
}

// Fetch makes one request and does not follow a redirect: the caller decides where it goes. An unreachable server is Unreachable.
func TestFetchMakesOneRequestAndDoesNotFollowARedirect(t *testing.T) {
	var hits int
	var gotBody, gotType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method == http.MethodPost {
			b := make([]byte, 64)
			n, _ := r.Body.Read(b)
			gotBody, gotType = string(b[:n]), r.Header.Get("Content-Type")
		}
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.Write([]byte("body"))
	}))
	defer srv.Close()
	nc := site.NoRedirect(srv.Client())
	resp, _, err := Fetch(context.Background(), nc, http.MethodGet, u(t, srv.URL+"/redir"), nil)
	if err != nil || resp.StatusCode != 302 || hits != 1 {
		t.Fatalf("status %v hits %d err %v", resp, hits, err)
	}
	_, body, err := Fetch(context.Background(), nc, http.MethodPost, u(t, srv.URL+"/p"), url.Values{"a": {"b"}})
	if err != nil || gotBody != "a=b" || gotType != "application/x-www-form-urlencoded" {
		t.Errorf("post: body %q type %q err %v (%q)", gotBody, gotType, err, body)
	}
	srv.Close()
	if _, _, err = Fetch(context.Background(), nc, http.MethodGet, u(t, srv.URL), nil); !errors.Is(err, site.ErrUnreachable) {
		t.Errorf("a closed server: %v", err)
	}
	if _, _, err = Fetch(context.Background(), nc, "BAD METHOD", u(t, "https://a.example"), nil); !errors.Is(err, site.ErrLoginRejected) {
		t.Errorf("a request that cannot be built: %v", err)
	}
}

func cookie(name, val, domain string, mod func(*http.Cookie)) *http.Cookie {
	c := &http.Cookie{Name: name, Value: val, Domain: domain, Path: "/"}
	if mod != nil {
		mod(c)
	}
	return c
}

// The recorder keeps what the site issued: a cookie of another host is not the site's, one that expires is dropped, a later one of
// the same name replaces the earlier, and the session ends when the earliest cookie that was issued after the identity provider does.
func TestTheRecorderKeepsOnlyTheSitesOwnCookiesWithTheirExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	r := NewRecorder(u(t, "https://docs.example.com"))
	r.now = func() time.Time { return now }
	r.Add([]*http.Cookie{
		cookie("csrf", "one", "docs.example.com", nil),
		cookie("other", "x", "evil.test", nil),
		cookie("parent", "p", "example.com", nil),
		cookie("sibling", "s", "mail.example.com", nil),
		cookie("", "noname", "", nil),
	}, false)
	r.Add([]*http.Cookie{cookie("csrf", "two", "docs.example.com", nil)}, false)
	r.Add([]*http.Cookie{
		cookie("sess", "S", "", func(c *http.Cookie) { c.MaxAge = 3600 }),
		cookie("late", "L", "", func(c *http.Cookie) { c.Expires = now.Add(48 * time.Hour) }),
	}, true)
	s := r.Session()
	got := map[string]string{}
	for _, c := range s.Cookies {
		got[c.Name] = c.Value
	}
	want := map[string]string{"csrf": "two", "parent": "p", "sess": "S", "late": "L"}
	if len(got) != len(want) {
		t.Fatalf("cookies %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("cookie %s = %q, want %q", k, got[k], v)
		}
	}
	if !s.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("the session ends %v, want the earliest cookie issued after the identity provider: %v", s.ExpiresAt, now.Add(time.Hour))
	}
	// a cookie the site deletes is gone, and one that has already expired is not kept
	r.Add([]*http.Cookie{cookie("csrf", "", "docs.example.com", func(c *http.Cookie) { c.MaxAge = -1 })}, true)
	r.Add([]*http.Cookie{cookie("old", "o", "", func(c *http.Cookie) { c.Expires = now.Add(-time.Hour) })}, true)
	for _, c := range r.Session().Cookies {
		if c.Name == "csrf" || c.Name == "old" {
			t.Errorf("%s was kept", c.Name)
		}
	}
}

func TestDomainMatchIsTheHostOrASubdomainOfIt(t *testing.T) {
	for _, tc := range []struct {
		host, domain string
		want         bool
	}{
		{"docs.example.com", "docs.example.com", true},
		{"docs.example.com", ".example.com", true},
		{"docs.example.com", "EXAMPLE.com", true},
		{"example.com", "docs.example.com", false},
		{"evilexample.com", "example.com", false},
		{"docs.example.com", "ample.com", false},
	} {
		if got := DomainMatch(tc.host, tc.domain); got != tc.want {
			t.Errorf("DomainMatch(%q, %q) = %v", tc.host, tc.domain, got)
		}
	}
}
