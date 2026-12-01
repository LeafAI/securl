package oauth2manual

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// fakeDocs is a site that is an OAuth 2.0 client of an identity provider, built the way the one this driver is for is built
// (Outline, as it was read from its source and seen answering): the login start sets a CSRF cookie and sends the browser to the
// provider with a signed state that holds the hash of that cookie's value; the callback is answered only when the cookie that comes
// with it is the one the state was made for, and the code is used once.
//
// The site and the provider are on two host names, as in real life, so a cookie of one is never sent to the other.
type fakeDocs struct {
	*httptest.Server
	idpHost string // where the authorize URL points: the provider's host as the owner configured it

	mu             sync.Mutex
	secret         []byte
	codes          map[string]bool // issued and unused
	sessions       map[string]bool
	starts         int
	callbacks      int
	exchanged      int
	pkce           bool   // the start asks for a PKCE challenge
	badState       bool   // the start sends a state that is not signed
	noState        bool   // the start sends no state at all
	implicit       bool   // the start asks for a token and not a code
	otherReturn    bool   // the code would be returned to another host
	idpScheme      string // the scheme of the authorize address ("" is http, the fake's)
	idpUser        string // a user name put in the authorize address
	noRedirectURI  bool
	noClientID     bool
	loop           bool // the start redirects to itself, again and again
	afterElsewhere bool // the callback sends the browser to another host
	callbackStatus int  // the callback answers this status instead of a redirect and a session
	noCookies      bool // the callback issues no cookie
}

const (
	csrfCookie     = "oauth_csrf"
	sessionCookie  = "accessToken"
	startPath      = "/auth/google"
	callbackPath   = "/auth/google.callback"
	probePath      = "/api/auth.info"
	idpAuthorize   = "/o/oauth2/v2/auth"
	testClientID   = "client-id-123"
	siteSessionVal = "site-session-value-0123456789"
)

func newFakeDocs(t *testing.T, idpHost string) *fakeDocs {
	t.Helper()
	secret := make([]byte, 16)
	rand.Read(secret)
	d := &fakeDocs{idpHost: idpHost, secret: secret, codes: map[string]bool{}, sessions: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc(startPath, d.start)
	mux.HandleFunc(callbackPath, d.callback)
	mux.HandleFunc(probePath, d.probe)
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "home") })
	d.Server = httptest.NewServer(mux)
	t.Cleanup(d.Close)
	return d
}

// host is the site as a name that is not the provider's.
func (d *fakeDocs) base() string { return "http://127.0.0.1:" + portOf(d.URL) }

func portOf(raw string) string { u, _ := url.Parse(raw); return u.Port() }

func (d *fakeDocs) sign(nonceHash string) string {
	m := hmac.New(sha256.New, d.secret)
	m.Write([]byte(nonceHash))
	return nonceHash + "." + hex.EncodeToString(m.Sum(nil))
}

func hashNonce(n string) string { s := sha256.Sum256([]byte(n)); return hex.EncodeToString(s[:]) }

func (d *fakeDocs) start(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.starts++
	d.mu.Unlock()
	nonce := make([]byte, 8)
	rand.Read(nonce)
	n := hex.EncodeToString(nonce)
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: n, Path: "/", HttpOnly: true, MaxAge: 600})
	state := d.sign(hashNonce(n))
	if d.badState {
		state = "unsigned"
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {testClientID}, "state": {state}, "scope": {"profile email"},
		"redirect_uri": {d.base() + callbackPath}, "access_type": {"offline"},
	}
	if d.noState {
		q.Del("state")
	}
	if d.implicit {
		q.Set("response_type", "token")
	}
	if d.otherReturn {
		q.Set("redirect_uri", "https://evil.example"+callbackPath)
	}
	if d.pkce {
		q.Set("code_challenge", "abc")
		q.Set("code_challenge_method", "S256")
	}
	if d.noRedirectURI {
		q.Del("redirect_uri")
	}
	if d.noClientID {
		q.Del("client_id")
	}
	if d.loop {
		http.Redirect(w, r, startPath, http.StatusFound)
		return
	}
	scheme, user := "http://", ""
	if d.idpScheme != "" {
		scheme = d.idpScheme + "://"
	}
	if d.idpUser != "" {
		user = d.idpUser + "@"
	}
	http.Redirect(w, r, scheme+user+d.idpHost+idpAuthorize+"?"+q.Encode(), http.StatusFound)
}

// issue makes the code the provider would send back, for a state that this site made.
func (d *fakeDocs) issue() string {
	b := make([]byte, 8)
	rand.Read(b)
	c := "code-" + hex.EncodeToString(b)
	d.mu.Lock()
	d.codes[c] = true
	d.mu.Unlock()
	return c
}

func (d *fakeDocs) callback(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.callbacks++
	d.mu.Unlock()
	q := r.URL.Query()
	state, code := q.Get("state"), q.Get("code")
	parts := strings.SplitN(state, ".", 2)
	c, err := r.Cookie(csrfCookie)
	switch {
	case len(parts) != 2 || d.sign(parts[0]) != state:
		http.Error(w, "state is not signed", http.StatusBadRequest)
		return
	case err != nil || hashNonce(c.Value) != parts[0]:
		http.Error(w, "OAuth CSRF nonce mismatched", http.StatusBadRequest)
		return
	}
	d.mu.Lock()
	ok := d.codes[code]
	delete(d.codes, code)
	if ok {
		d.exchanged++
		d.sessions[siteSessionVal] = true
	}
	d.mu.Unlock()
	if !ok {
		http.Error(w, "bad code", http.StatusBadRequest)
		return
	}
	if d.callbackStatus != 0 {
		w.WriteHeader(d.callbackStatus)
		return
	}
	if d.afterElsewhere {
		http.Redirect(w, r, "http://other.localhost:"+portOf(d.URL)+"/home", http.StatusFound)
		return
	}
	if d.noCookies {
		http.Redirect(w, r, "/home", http.StatusFound)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: "", Path: "/", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: siteSessionVal, Path: "/", HttpOnly: true, MaxAge: 7 * 24 * 3600})
	http.Redirect(w, r, "/home", http.StatusFound)
}

func (d *fakeDocs) probe(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(sessionCookie)
	d.mu.Lock()
	ok := err == nil && d.sessions[c.Value]
	d.mu.Unlock()
	if !ok {
		http.Error(w, `{"ok":false}`, http.StatusUnauthorized)
		return
	}
	fmt.Fprint(w, `{"ok":true}`)
}

func (d *fakeDocs) counts() (starts, callbacks, exchanged int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.starts, d.callbacks, d.exchanged
}

// person plays the human: it is handed the authorize URL and the round the driver asks, and answers with the callback address the
// provider would have sent the browser to, or something else when a test wants the driver tried.
type person struct {
	docs *fakeDocs
	// answer builds what is pasted from the authorize URL the driver showed; nil means "the real callback, with a fresh code".
	answer func(authorize string) string
	asked  []string
	shown  []string // the authorize URL of each round
	hosts  []string // the host each round says the address must be at
	fields [][]site.Field
}

// Ask is here only so that a person is an Asker; a driver that asks this way (with no address to show) is refused, and a test says so.
func (p *person) Ask(_ context.Context, mode string, fields []site.Field) (site.Credentials, error) {
	p.asked = append(p.asked, mode)
	p.fields = append(p.fields, fields)
	p.shown = append(p.shown, "")
	return nil, fmt.Errorf("this asker was asked without an address to show")
}

// AskAddress is the round with an address: the driver hands over the address and the host it must be at, and the person answers with
// the address their browser ended on.
func (p *person) AskAddress(_ context.Context, mode string, addr site.OpenAddress, fields []site.Field) (site.Credentials, error) {
	p.asked = append(p.asked, mode)
	p.fields = append(p.fields, fields)
	p.shown = append(p.shown, addr.URL)
	p.hosts = append(p.hosts, addr.Host)
	if p.answer != nil {
		return site.Credentials{callbackField: p.answer(addr.URL)}, nil
	}
	return site.Credentials{callbackField: p.realCallback(addr.URL)}, nil
}

// realCallback is what the browser's address bar holds after the person signed in at the provider: the redirect_uri with the code
// and the state the authorize URL carried.
func (p *person) realCallback(authorize string) string {
	u, _ := url.Parse(authorize)
	q := u.Query()
	return q.Get("redirect_uri") + "?" + url.Values{"code": {p.docs.issue()}, "state": {q.Get("state")}}.Encode()
}

func spec(t *testing.T, docs *fakeDocs) Spec {
	t.Helper()
	return Spec{Name: "docs-test", MatchHost: "127.0.0.1", StartPath: startPath, IDP: IDP{Host: docs.idpHost},
		Probe: Probe{Path: probePath, Method: "GET"}}
}

func newDriver(t *testing.T, s Spec) site.Driver {
	t.Helper()
	d, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func baseURL(t *testing.T, docs *fakeDocs) *url.URL {
	t.Helper()
	u, err := url.Parse(docs.base())
	if err != nil {
		t.Fatal(err)
	}
	return u
}
