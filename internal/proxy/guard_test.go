package proxy

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
)

// guardCalls records what a guard was asked, so that a test can say the guard was consulted and with what: names only, never a value.
type guardCalls struct {
	mu    sync.Mutex
	calls []string
	deny  func(method, path string) string
}

func (g *guardCalls) fn(method, path string, q, h []string) string {
	sort.Strings(q)
	sort.Strings(h)
	g.mu.Lock()
	g.calls = append(g.calls, method+" "+path+" q="+strings.Join(q, ",")+" h="+strings.Join(h, ","))
	g.mu.Unlock()
	if g.deny != nil {
		return g.deny(method, path)
	}
	return ""
}

func (g *guardCalls) n() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.calls) }

func TestAGuardIsAskedAboutEveryRequestWithNamesAndNoValues(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{}
	r := req(base, "GET", "/v1/secret/data/app")
	r.Query = map[string][]string{"version": {"3"}, "list": {"true"}}
	r.Headers = map[string]string{"X-Request-Id": "SECRET-LOOKING-VALUE-1234", "Accept": "application/json"}
	r.Guard = g.fn
	if _, err := p.Do(context.Background(), session(), r); err != nil {
		t.Fatal(err)
	}
	if g.n() != 1 || sn.count() != 1 {
		t.Fatalf("guard asked %d times, %d requests sent", g.n(), sn.count())
	}
	got := g.calls[0]
	if got != "GET /v1/secret/data/app q=list,version h=Accept,X-Request-Id" {
		t.Errorf("the guard was asked: %q", got)
	}
	if strings.Contains(got, "SECRET-LOOKING") || strings.Contains(got, "true") && strings.Contains(got, "=true") {
		t.Errorf("the guard was shown a value: %q", got)
	}
}

func TestARequestTheGuardRefusesIsNeverSentAndTheRefusalIsAnInvalidRequest(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{deny: func(string, string) string { return "not on the list" }}
	r := req(base, "GET", "/v1/sys/mounts")
	r.Guard = g.fn
	_, err := p.Do(context.Background(), session(), r)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not on the list") {
		t.Errorf("err = %v", err)
	}
	if sn.count() != 0 {
		t.Errorf("%d requests reached the site", sn.count())
	}
}

// A request that fails the checks of the proxy itself is refused before the guard is asked, so a driver never sees a path it did not
// have to judge, and never a request that would not have been sent anyway.
func TestTheGuardIsAskedOnlyAboutRequestsTheProxyWouldSend(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{}
	for _, path := range []string{"//evil.example/x", "/a/../b", "/a?b=1", "relative"} {
		r := req(base, "GET", path)
		r.Guard = g.fn
		if _, err := p.Do(context.Background(), session(), r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if g.n() != 0 {
		t.Errorf("the guard was asked about %d requests the proxy refused", g.n())
	}
}

// A followed redirect is a new request: the site may send the agent to a path it was not allowed to ask for, and that path is judged
// too, with the method the next hop will use.
func TestEveryHopOfAFollowedRedirectIsJudgedAgain(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secret/data/app" {
			http.Redirect(w, r, "/v1/sys/mounts", http.StatusMovedPermanently)
			return
		}
		w.Write([]byte("reached " + r.URL.Path))
	}))
	g := &guardCalls{deny: func(_, path string) string {
		if strings.HasPrefix(path, "/v1/sys") {
			return "sys is never reachable"
		}
		return ""
	}}
	r := req(base, "GET", "/v1/secret/data/app")
	r.FollowRedirects = true
	r.Guard = g.fn
	_, err := p.Do(context.Background(), session(), r)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "sys is never reachable") {
		t.Fatalf("err = %v", err)
	}
	if sn.count() != 1 {
		t.Errorf("%d requests reached the site: the redirected one must not", sn.count())
	}
	if g.n() != 2 || !strings.HasPrefix(g.calls[1], "GET /v1/sys/mounts") {
		t.Errorf("the guard was asked: %v", g.calls)
	}
}

// A redirect that is not followed is just an answer: the agent is shown the Location and nothing is sent to it.
func TestARedirectThatIsNotFollowedIsNotJudgedAndNotSent(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v1/sys/mounts", http.StatusMovedPermanently)
	}))
	g := &guardCalls{}
	r := req(base, "GET", "/v1/secret/data/app")
	r.Guard = g.fn
	res, err := p.Do(context.Background(), session(), r)
	if err != nil || res.Status != 301 || sn.count() != 1 || g.n() != 1 {
		t.Errorf("status %v err %v sent %d asked %d", res, err, sn.count(), g.n())
	}
}

// The method the next hop uses is the one the guard hears: a 301/302/303 turns a write into a read.
func TestTheGuardHearsTheMethodTheRedirectedRequestWillUse(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/a" {
			http.Redirect(w, r, "/v1/b", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	g := &guardCalls{}
	r := req(base, "POST", "/v1/a")
	r.FollowRedirects = true
	r.Guard = g.fn
	if _, err := p.Do(context.Background(), session(), r); err != nil {
		t.Fatal(err)
	}
	if g.n() != 2 || !strings.HasPrefix(g.calls[0], "POST /v1/a") || !strings.HasPrefix(g.calls[1], "GET /v1/b") {
		t.Errorf("the guard heard %v", g.calls)
	}
}

// With no guard the proxy is what it was.
func TestWithNoGuardNothingIsAskedAndTheRequestGoes(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	if _, err := p.Do(context.Background(), session(), req(base, "GET", "/v1/sys/mounts")); err != nil || sn.count() != 1 {
		t.Errorf("err %v, %d requests", err, sn.count())
	}
}

// The names of the headers the guard hears include only what the agent supplied, never the session's own or the gateway's.
func TestTheGuardIsNotToldTheSessionsOwnHeaders(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{}
	r := req(base, "GET", "/v1/x")
	r.Guard = g.fn
	if _, err := p.Do(context.Background(), session(), r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(g.calls[0], "Authorization") || strings.Contains(g.calls[0], "X-Csrftoken") || !strings.HasSuffix(g.calls[0], "h=") {
		t.Errorf("the guard heard %q", g.calls[0])
	}
}

// The names the guard hears are those of the request that is going out, not of the one the agent first made: a site may redirect to an
// address that carries a parameter (wrap-ttl) that changes what the next site does.
func TestTheGuardHearsTheQueryOfTheRedirectedAddress(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/a" {
			http.Redirect(w, r, "/v1/b?wrap-ttl=60&Namespace=x", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	g := &guardCalls{deny: func(_, path string) string { return "" }}
	deny := func(method, path string, q, h []string) string {
		g.fn(method, path, q, h)
		for _, n := range q {
			if strings.EqualFold(n, "wrap-ttl") {
				return "wrap-ttl is not allowed"
			}
		}
		return ""
	}
	r := req(base, "GET", "/v1/a")
	r.FollowRedirects = true
	r.Guard = deny
	_, err := p.Do(context.Background(), session(), r)
	if !errors.Is(err, ErrInvalid) || sn.count() != 1 {
		t.Fatalf("err %v, %d requests", err, sn.count())
	}
	if !strings.Contains(g.calls[1], "q=Namespace,wrap-ttl") {
		t.Errorf("the guard heard %q", g.calls[1])
	}
}

// The first request's query names come from what is going out too (the encoded form), so a parameter the agent hid in an odd form is
// heard as the site will read it.
func TestTheGuardHearsTheQueryNamesAsTheSiteWillReadThem(t *testing.T) {
	p, base, _ := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{}
	r := req(base, "GET", "/v1/a")
	r.Query = map[string][]string{"a b": {"1"}, "wrap-ttl": {"60", "90"}}
	r.Guard = g.fn
	if _, err := p.Do(context.Background(), session(), r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g.calls[0], "q=a b,wrap-ttl") {
		t.Errorf("the guard heard %q", g.calls[0])
	}
}

// The guard hears the path as it is sent, escapes and all. Heard decoded, "app%2fx" would be "app/x", which a list may allow, while the
// site receives the escaped one and may read it as something else.
func TestTheGuardHearsThePathAsItIsSentWithItsEscapes(t *testing.T) {
	p, base, sn := newProxy(t, http.HandlerFunc(echo))
	g := &guardCalls{}
	r := req(base, "GET", "/v1/secret/data/app%2fx")
	r.Guard = g.fn
	if _, err := p.Do(context.Background(), session(), r); err != nil {
		t.Fatal(err)
	}
	if g.n() != 1 || !strings.HasPrefix(g.calls[0], "GET /v1/secret/data/app%2fx ") {
		t.Errorf("the guard heard %v", g.calls)
	}
	if sn.last().Path != "/v1/secret/data/app/x" && !strings.Contains(sn.last().Path, "app") {
		t.Errorf("the site got %q", sn.last().Path)
	}
}
