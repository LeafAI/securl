package mcpserver_test

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/browsertest"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
	"github.com/LeafAI/securl/internal/totp"
)

// docsSite is a site that is an OAuth 2.0 client of a provider, as Outline is: the start sets a CSRF cookie and sends the browser to the
// provider with a state that holds the hash of that cookie; the callback is answered only with that cookie, and a code is used once.
type docsSite struct {
	*httptest.Server
	secret []byte
	mu     sync.Mutex
	codes  map[string]bool
	ok     map[string]bool
	idp    string
}

func newDocsSite(t *testing.T, idpHost string) *docsSite {
	t.Helper()
	secret := make([]byte, 16)
	rand.Read(secret)
	d := &docsSite{secret: secret, codes: map[string]bool{}, ok: map[string]bool{}, idp: idpHost}
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	sign := func(n string) string {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(n))
		return n + "." + hex.EncodeToString(m.Sum(nil))
	}
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/auth/google", func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		rand.Read(b)
		n := hex.EncodeToString(b)
		http.SetCookie(w, &http.Cookie{Name: "oauth_csrf", Value: n, Path: "/", HttpOnly: true, MaxAge: 600})
		q := url.Values{"response_type": {"code"}, "client_id": {"cid-1"}, "state": {sign(hash(n))}, "redirect_uri": {base + "/auth/google.callback"}, "scope": {"profile"}}
		http.Redirect(w, r, "https://"+d.idp+"/o/oauth2/v2/auth?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/auth/google.callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		parts := strings.SplitN(q.Get("state"), ".", 2)
		c, err := r.Cookie("oauth_csrf")
		if len(parts) != 2 || sign(parts[0]) != q.Get("state") || err != nil || hash(c.Value) != parts[0] {
			http.Error(w, "OAuth CSRF nonce mismatched", 400)
			return
		}
		d.mu.Lock()
		good := d.codes[q.Get("code")]
		delete(d.codes, q.Get("code"))
		if good {
			d.ok["site-session-0123456789"] = true
		}
		d.mu.Unlock()
		if !good {
			http.Error(w, "bad code", 400)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "accessToken", Value: "site-session-0123456789", Path: "/", HttpOnly: true, MaxAge: 86400})
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "home") })
	mux.HandleFunc("/api/auth.info", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("accessToken")
		d.mu.Lock()
		ok := err == nil && d.ok[c.Value]
		d.mu.Unlock()
		if !ok {
			http.Error(w, "no", 401)
			return
		}
		fmt.Fprint(w, `{"data":{"user":"u"}}`)
	})
	mux.HandleFunc("/api/documents.list", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("accessToken")
		if err != nil || c.Value != "site-session-0123456789" {
			http.Error(w, "no", 401)
			return
		}
		fmt.Fprint(w, `{"data":[{"title":"Runbook"}],"cookie_echo":"`+c.Value+`"}`)
	})
	d.Server = httptest.NewServer(mux)
	base = "http://127.0.0.1:" + strings.TrimPrefix(d.URL, "http://127.0.0.1:")
	t.Cleanup(d.Close)
	return d
}

func (d *docsSite) issue() string {
	b := make([]byte, 8)
	rand.Read(b)
	c := "code-" + hex.EncodeToString(b)
	d.mu.Lock()
	d.codes[c] = true
	d.mu.Unlock()
	return c
}

// oauthEnv is the server with the real driver, the encrypted link (long-period code) switched on, and an authenticator played by the
// test: the person reads the unlock code from the secret exactly as an authenticator would.
func oauthEnv(t *testing.T, docs *docsSite, idp string, tweak func(*config.Config)) (*env, func() string) {
	t.Helper()
	browsertest.Require(t)
	secret, _ := totp.NewSecret()
	var cfgp *config.Config
	e := setupFullWithVault(t, docs.Client(), func(c *config.Config) {
		cfgp = c
		c.Security.LinkTOTP.Enabled = true
		c.OAuth2ManualSites = []oauth2manual.Spec{{Name: "outline", MatchHost: "127.0.0.1", StartPath: "/auth/google",
			IDP: oauth2manual.IDP{Host: idp}, Probe: oauth2manual.Probe{Path: "/api/auth.info", Method: "GET"}}}
		if tweak != nil {
			tweak(c)
		}
	}, config.LinkSecretName, totp.FormatSecret(secret))
	return e, func() string {
		return totp.Code(secret, time.Now(), cfgp.Security.LinkTOTP.Period, cfgp.Security.LinkTOTP.Digits)
	}
}

// linkOf is the link of the n-th message, and the parameters of its fragment.
func linkOf(t *testing.T, msg string) (string, url.Values) {
	t.Helper()
	i := strings.Index(msg, "](")
	if i < 0 {
		t.Fatalf("no link in the message:\n%s", msg)
	}
	link := msg[i+2 : i+strings.Index(msg[i:], ")")]
	v, _ := url.ParseQuery(browsertest.Fragment(link))
	return link, v
}

// The whole sign-in with the real driver in the real server, the real page in a real browser and an authenticator played by the test:
// securl starts the sign-in, the link (encrypted: the address is not in it) is unlocked with the long-period code, the page shows the
// whole address and one link, what is pasted back is sealed, and the session that comes out is the site's cookie and nothing of the
// callback. Then `request` reaches the site with that cookie, and the answer never holds it.
func TestTheOAuth2ManualSignInEndToEndInARealBrowser(t *testing.T) {
	const idp = "localhost:9443"
	docs := newDocsSite(t, idp)
	e, unlockCode := oauthEnv(t, docs, idp, nil)
	out, bad := e.call(t, "session_open", map[string]any{"url": docs.URL, "site": "outline", "max_block_seconds": 1})
	if bad || out["login_id"] == nil {
		t.Fatalf("session_open: %v", out)
	}
	msg := e.rec.wait(t, 1)
	link, frag := linkOf(t, msg)
	// The message says in securl's own words which hosts are involved (that is what the person agrees to, as for every driver). What it
	// never holds is the address: its path, its query, the state or the client id.
	for _, leak := range []string{"/o/oauth2", "oauth2/v2", "client_id", "cid-1", "state=", "response_type", "redirect_uri", "https://" + idp, "http://" + idp} {
		if strings.Contains(link, leak) || strings.Contains(msg, leak) {
			t.Errorf("the message or the link carries %q in the clear:\n%s", leak, msg)
		}
	}
	for _, leak := range []string{idp, "oauth2", "cid-1"} {
		if strings.Contains(link, leak) {
			t.Errorf("the link carries %q in the clear", leak)
		}
	}
	if frag.Get("mode") != "oauth_paste" || frag.Get("e") == "" || frag.Has("a") || frag.Has("h") || frag.Has("fields") {
		t.Errorf("the link: %v", frag)
	}
	if !strings.Contains(msg, "Unlock code") {
		t.Errorf("the message does not say the unlock code is needed:\n%s", msg)
	}

	// what the page shows after the unlock: the address, whole, and one link that opens exactly that address
	probe := browsertest.Drive(t, e.dir, browsertest.Fragment(link), "unlock-probe", `{"unlock":"`+unlockCode()+`"}`, "")
	if len(probe.Errors) > 0 {
		t.Fatalf("page errors: %v", probe.Errors)
	}
	u, err := url.Parse(probe.AuthorizeShown)
	if err != nil || u.Scheme != "https" || u.Host != idp || u.Path != "/o/oauth2/v2/auth" || u.Query().Get("state") == "" {
		t.Fatalf("the page shows %q", probe.AuthorizeShown)
	}
	var links []string
	for _, a := range probe.Anchors {
		if !a.Hidden {
			links = append(links, a.Href)
		}
	}
	if len(links) != 1 || links[0] != probe.AuthorizeShown {
		t.Fatalf("links on the page: %v, want exactly the address shown", links)
	}

	// the person signs in at the provider in their own browser, which then goes to the site's callback address: that is what they paste
	pasted := u.Query().Get("redirect_uri") + "?" + url.Values{"code": {docs.issue()}, "state": {u.Query().Get("state")}}.Encode()
	submit := browsertest.Drive(t, e.dir, browsertest.Fragment(link), "unlock-submit", `{"unlock":"`+unlockCode()+`","callback_url":"`+pasted+`"}`, "")
	if strings.Contains(submit.RequestBody, "code-") || strings.Contains(submit.RequestBody, "google.callback") {
		t.Errorf("the page posted the pasted address in the clear: %.100s", submit.RequestBody)
	}
	done, bad := e.call(t, "session_wait", map[string]any{"login_id": out["login_id"], "max_block_seconds": 30})
	if bad || done["status"] != "ok" || done["auth"] != "cookie" {
		t.Fatalf("the sign-in did not finish: %v", done)
	}
	if s := fmt.Sprint(done); strings.Contains(s, "site-session-0123456789") || strings.Contains(s, "accessToken") {
		t.Errorf("the answer holds the session: %v", done)
	}

	// the session is the site's cookie: request uses it, and what comes back never holds it
	res, bad := e.call(t, "request", map[string]any{"url": docs.URL, "method": "GET", "path": "/api/documents.list"})
	if bad || !strings.Contains(fmt.Sprint(res["body"]), "Runbook") {
		t.Fatalf("request with the session: %v", res)
	}
	if strings.Contains(fmt.Sprint(res), "site-session-0123456789") {
		t.Errorf("the answer holds the cookie value: %v", res)
	}
	// nothing was kept of the sign-in but the site's session: no code, no state, in the audit log
	if b, err := os.ReadFile(e.auditFile); err == nil {
		for _, leak := range []string{"code-", u.Query().Get("state"), "oauth_csrf", pasted} {
			if leak != "" && strings.Contains(string(b), leak) {
				t.Errorf("the audit log holds %q", leak)
			}
		}
	}
}

// A paste that is not this sign-in's (another state) is refused before the site is asked, and the same round is not spent: the page
// says so, and the person can try again with the right one.
func TestTheOAuth2ManualWrongPasteIsRefusedAndTheSiteIsNotSentACallback(t *testing.T) {
	const idp = "localhost:9443"
	docs := newDocsSite(t, idp)
	e, unlockCode := oauthEnv(t, docs, idp, nil)
	out, _ := e.call(t, "session_open", map[string]any{"url": docs.URL, "site": "outline", "max_block_seconds": 1})
	link, _ := linkOf(t, e.rec.wait(t, 1))
	pasted := docs.URL + "/auth/google.callback?code=" + docs.issue() + "&state=not-this-signin"
	browsertest.Drive(t, e.dir, browsertest.Fragment(link), "unlock-submit", `{"unlock":"`+unlockCode()+`","callback_url":"`+pasted+`"}`, "")
	done, bad := e.call(t, "session_wait", map[string]any{"login_id": out["login_id"], "max_block_seconds": 30})
	if !bad || done["code"] != "bad_credentials" {
		t.Fatalf("got %v", done)
	}
	if strings.Contains(fmt.Sprint(done), "not-this-signin") {
		t.Errorf("the answer repeats what was pasted: %v", done)
	}
	docs.mu.Lock()
	n := len(docs.ok)
	docs.mu.Unlock()
	if n != 0 {
		t.Errorf("the site made a session out of a paste that was refused")
	}
}

// Without the unlock factor the link is not made at all, and the agent is told what to switch on: a plain link would carry the address in
// the message in the clear.
func TestTheOAuth2ManualSignInIsRefusedWithoutTheUnlockFactor(t *testing.T) {
	const idp = "localhost:9443"
	docs := newDocsSite(t, idp)
	e, _ := oauthEnv(t, docs, idp, func(c *config.Config) { c.Security.LinkTOTP.Enabled = false })
	out, bad := e.call(t, "session_open", map[string]any{"url": docs.URL, "site": "outline", "max_block_seconds": 3})
	done := out
	if !bad && out["login_id"] != nil {
		done, bad = e.call(t, "session_wait", map[string]any{"login_id": out["login_id"], "max_block_seconds": 10})
	}
	if !bad {
		t.Fatalf("a sign-in was started without the unlock factor: %v", done)
	}
	if !strings.Contains(fmt.Sprint(done), "link_totp") {
		t.Errorf("the answer does not say what to switch on: %v", done)
	}
	for _, m := range e.rec.all() {
		if strings.Contains(m, "localhost:9443") || strings.Contains(m, "oauth2") {
			t.Errorf("a message carries the address: %s", m)
		}
	}
}

// site_list describes the site as a login site whose round is the paste step, not as the built-in "no login" one nor as a GitLab one.
func TestSiteListDescribesAnOAuth2ManualSiteByItsRound(t *testing.T) {
	const idp = "localhost:9443"
	docs := newDocsSite(t, idp)
	e, _ := oauthEnv(t, docs, idp, nil)
	sites, bad := e.call(t, "site_list", nil)
	if bad {
		t.Fatal(sites)
	}
	var found bool
	for _, s := range sites["sites"].([]any) {
		m := s.(map[string]any)
		if m["name"] != "outline" {
			continue
		}
		found = true
		rounds := fmt.Sprint(m["rounds"])
		if m["auth"] != "cookie" || m["needs_login"] != true || m["source"] != "config" || rounds != "[oauth_paste]" {
			t.Errorf("outline is described as %v", m)
		}
	}
	if !found {
		t.Errorf("outline is not in the site list: %v", sites)
	}
}

// A site that names only the app and the provider is a whole working site in the real server: the sign-in starts at the path the table
// gives, and the page shows an address at the host the table gives, with no start path, provider host or probe in the configuration.
// The site's own authorize redirect goes to the provider, whose host the table fixed (accounts.google.com): a site that sends the
// browser anywhere else is refused before anybody is asked, which the second half of this test holds.
func TestASiteThatNamesOnlyTheAppAndTheProviderSignsInAtTheTablesHost(t *testing.T) {
	docs := newDocsSite(t, "accounts.google.com")
	e, unlockCode := oauthEnv(t, docs, "accounts.google.com", func(c *config.Config) {
		c.OAuth2ManualSites = []oauth2manual.Spec{{Name: "outline", MatchHost: "127.0.0.1", App: "outline", Provider: "google"}}
	})
	out, bad := e.call(t, "session_open", map[string]any{"url": docs.URL, "site": "outline", "max_block_seconds": 1})
	if bad || out["login_id"] == nil {
		t.Fatalf("session_open: %v", out)
	}
	link, frag := linkOf(t, e.rec.wait(t, 1))
	if frag.Get("mode") != "oauth_paste" || frag.Get("e") == "" {
		t.Fatalf("the link: %v", frag)
	}
	probe := browsertest.Drive(t, e.dir, browsertest.Fragment(link), "unlock-probe", `{"unlock":"`+unlockCode()+`"}`, "")
	u, err := url.Parse(probe.AuthorizeShown)
	if err != nil || u.Host != "accounts.google.com" || u.Path != "/o/oauth2/v2/auth" {
		t.Fatalf("the page shows %q", probe.AuthorizeShown)
	}
	if probe.AuthorizeHost != "accounts.google.com" {
		t.Errorf("the host line is %q", probe.AuthorizeHost)
	}

	// a site that sends the browser to another provider than the table's is refused before anybody is asked
	evil := newDocsSite(t, "accounts.evil.example")
	e2, _ := oauthEnv(t, evil, "accounts.google.com", func(c *config.Config) {
		c.OAuth2ManualSites = []oauth2manual.Spec{{Name: "outline", MatchHost: "127.0.0.1", App: "outline", Provider: "google"}}
	})
	out, _ = e2.call(t, "session_open", map[string]any{"url": evil.URL, "site": "outline", "max_block_seconds": 5})
	if out["status"] == "pending" || out["login_id"] != nil {
		done, _ := e2.call(t, "session_wait", map[string]any{"login_id": out["login_id"], "max_block_seconds": 10})
		out = done
	}
	if out["code"] != "login_rejected" || !strings.Contains(fmt.Sprint(out), "not the configured provider") && !strings.Contains(fmt.Sprint(out), "login rejected") {
		t.Errorf("a site that sends the browser elsewhere: %v", out)
	}
	if n := len(e2.rec.all()); n != 0 {
		t.Errorf("a person was asked (%d messages) to open an address at a provider that is not the table's", n)
	}
}
