package oauth2manual

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

func probeWith(t *testing.T, s Spec, base string, sess *site.Session, hc *http.Client) error {
	t.Helper()
	u, _ := url.Parse(base)
	return newDriver(t, s).Probe(context.Background(), u, sess, hc)
}

func TestTheProbeAsksWithTheSessionsCookiesAndAcceptsA2xx(t *testing.T) {
	docs := newFakeDocs(t, googleHost)
	sess, err := login(t, docs, &person{}, spec(t, docs))
	if err != nil {
		t.Fatal(err)
	}
	if err := probeWith(t, spec(t, docs), docs.base(), sess, docs.Client()); err != nil {
		t.Fatalf("a good session: %v", err)
	}
	if err := probeWith(t, spec(t, docs), docs.base(), &site.Session{}, docs.Client()); err == nil {
		t.Error("a session with no cookie passed")
	}
}

func TestTheProbeTellsASessionThatEndedFromASiteThatCannotBeAsked(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		method  string
		expect  int
		ok      bool
		unreach bool
	}{
		{"2xx", 200, "GET", 0, true, false},
		{"204", 204, "GET", 0, true, false},
		{"the status that is expected", 200, "POST", 200, true, false},
		{"a 2xx that is not the expected one", 204, "POST", 200, false, false},
		{"unauthorized", 401, "GET", 0, false, false},
		{"forbidden", 403, "GET", 0, false, false},
		{"a redirect to the sign-in", 302, "GET", 0, false, false},
		{"bad gateway", 502, "GET", 0, false, true},
		{"unavailable", 503, "GET", 0, false, true},
		{"timeout", 504, "GET", 0, false, true},
		{"too many requests", 429, "GET", 0, false, true},
		{"server error", 500, "GET", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotMethod, gotCookie string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod, gotCookie = r.Method, r.Header.Get("Cookie")
				if tc.status == 302 {
					http.Redirect(w, r, "/login", 302)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			s := okSpec()
			s.IDP.Host = "localhost:1"
			s.Probe = Probe{Path: "/p", Method: tc.method, ExpectStatus: tc.expect}
			sess := &site.Session{Cookies: []*http.Cookie{{Name: sessionCookie, Value: "v1v1v1v1"}}}
			err := probeWith(t, s, srv.URL, sess, srv.Client())
			switch {
			case tc.ok && err != nil:
				t.Fatalf("got %v", err)
			case !tc.ok && err == nil:
				t.Fatal("passed")
			case tc.unreach != errors.Is(err, site.ErrUnreachable) && !tc.ok:
				t.Errorf("unreachable = %v for %v", errors.Is(err, site.ErrUnreachable), err)
			}
			if gotMethod != tc.method || gotCookie != sessionCookie+"=v1v1v1v1" {
				t.Errorf("sent %s with Cookie %q", gotMethod, gotCookie)
			}
		})
	}
}

func TestAnUnreachableSiteIsNotASessionThatEnded(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	hc, base := srv.Client(), srv.URL
	srv.Close()
	err := probeWith(t, okSpec(), base, &site.Session{Cookies: []*http.Cookie{{Name: "a", Value: "b"}}}, hc)
	if !errors.Is(err, site.ErrUnreachable) {
		t.Errorf("%v", err)
	}
}

// With no probe configured the site's own front page is asked: a 2xx is a session.
func TestWithNoProbeConfiguredTheSitesFrontPageIsAsked(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { path = r.URL.Path }))
	defer srv.Close()
	s := okSpec()
	s.Probe = Probe{}
	if err := probeWith(t, s, srv.URL, &site.Session{Cookies: []*http.Cookie{{Name: "a", Value: "b"}}}, srv.Client()); err != nil || path != "/" {
		t.Errorf("err %v path %q", err, path)
	}
}
