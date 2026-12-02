// Package oauth2manual logs in to a site whose sign-in is an OAuth 2.0 authorization-code flow that a person finishes in their own
// browser, at an identity provider (Google, GitHub, a company's single sign-on) that securl never gives a password to.
//
// The site is the OAuth client, and what it does at the start of a sign-in cannot be done by anyone else: it sets a cookie of its own
// (a CSRF nonce) and sends the browser to the provider with a signed state that holds the hash of that cookie's value. When the
// provider sends the browser back, the site answers the callback only if the cookie that comes with it is the one the state was made
// for. So the sign-in has to be started by the one who plays the callback. A sign-in that was started in the person's browser, and
// pasted back here, is refused by the site, and the order below is the way that works:
//
//  1. securl starts the sign-in itself, with a cookie jar of its own, and does not follow the redirect. It now holds the site's CSRF
//     cookie and knows where the site sent the browser;
//  2. it checks that address (the provider that the owner configured, a code request, a return to the site) and only then shows
//     it, whole, to the person, who opens it in their own browser and signs in;
//  3. the provider sends their browser to the site's callback address. That page may not open, and does not need to: the person
//     copies the address from the address bar and pastes it back;
//  4. securl checks what was pasted (the site, the path, the state of this sign-in, a code) and only then plays it, with the same jar,
//     follows the redirects that stay on the site, and keeps the site's cookies.
//
// No password is typed and none is kept. The code that was pasted is used once by the site and is never stored or put in a message.
//
// Only the code flow is supported. A provider that answers with the token after a # (the implicit flow) has nothing to paste back
// that this driver could play: the browser never sends the part after # to anyone.
package oauth2manual

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/oauthcore"
)

// Mode is the round the person is asked: the page shows the address to open and takes the address that is pasted back.
const Mode = "oauth_paste"

// The field of that round is the box for what is pasted, a secret because the address holds the code. The authorize address is not a
// field: it is handed over beside the fields (site.OpenAddress), which the page shows whole and links, after checking it.
const callbackField = "callback_url"

const maxHops = 10

type driver struct {
	spec Spec
	// app and filled say what a built-in app and provider gave this site (the app's name, and each value with the name it has in the
	// file), so that doctor can tell it from what the owner wrote. Both are empty for a site that names no app.
	app    string
	filled map[string]string
}

// New validates spec and returns the driver for it.
func New(spec Spec) (site.Driver, error) {
	app := spec.App
	resolved, filled, err := ResolveReport(spec)
	if err != nil {
		return nil, err
	}
	if err := resolved.Validate(); err != nil {
		return nil, err
	}
	return &driver{spec: resolved, app: app, filled: filled}, nil
}

// CSRFRule is the site's rule for the token of a write, or nil for a site that has none.
func (d *driver) CSRFRule() *site.CSRFRule {
	if d.spec.CSRF.isZero() {
		return nil
	}
	return &site.CSRFRule{Header: d.spec.CSRF.Header, Cookies: append([]string(nil), d.spec.CSRF.Cookies...), Prime: d.spec.CSRF.Prime}
}

func (d *driver) Name() string     { return d.spec.Name }
func (d *driver) NeedsLogin() bool { return true }
func (d *driver) Match(u *url.URL) bool {
	return d.spec.MatchHost != "" && strings.Contains(strings.ToLower(u.Hostname()), strings.ToLower(d.spec.MatchHost))
}

// Detail is securl's own account of what the person is about to do, in securl's words: the agent's reason is shown beside it.
func (d *driver) Detail(base *url.URL) string {
	return "securl will start a sign-in to " + base.Host + " and show you an address at " + d.spec.IDP.Host + ". Open it in your own browser " +
		"and sign in there; then copy the address your browser ends on and paste it back. No password is typed into securl, and none is kept."
}

// idpScheme is the scheme the provider is reached by. It is https and is never anything else in a build: the page shows a link only for
// https, so a provider over http could never be signed in to, and a configuration switch for it would only lower the guard. Tests of
// this package, whose provider is a server on this machine, set it to http through setIDPScheme, which is in a test file.
var idpScheme = "https"

func (d *driver) idpOK(u *url.URL) bool {
	return u.Scheme == idpScheme && oauthcore.HostPort(u) == oauthcore.HostPort(&url.URL{Scheme: idpScheme, Host: d.spec.IDP.Host})
}

func (d *driver) start(base *url.URL) *url.URL {
	u := *base
	u.Path = strings.TrimRight(base.Path, "/") + d.spec.startPath()
	u.RawQuery, u.Fragment = "", ""
	return &u
}

// started is what the site said when it was asked to start a sign-in.
type started struct {
	authorize *url.URL
	state     string
	redirect  *url.URL
	cookies   []string // the names of the cookies the site set (never their values)
}

// begin asks the site, through the jar, where it sends a sign-in. It does not follow the redirect to the provider, and it makes no
// request to any host but the site's. What it returns has been checked, so nothing that failed the check is ever shown.
func (d *driver) begin(ctx context.Context, nc *http.Client, base *url.URL) (started, error) {
	var res started
	cur := d.start(base)
	for hop := 0; hop < maxHops; hop++ {
		resp, _, err := oauthcore.Fetch(ctx, nc, http.MethodGet, cur, nil)
		if err != nil {
			return res, err
		}
		for _, c := range resp.Cookies() {
			res.cookies = append(res.cookies, c.Name)
		}
		next, ok := oauthcore.Location(resp, cur)
		if !ok {
			return res, oauthcore.Rejected("%s did not ask for a login (it answered HTTP %d without redirecting to an identity provider); it may need none, or use something other than OAuth 2.0", base.Host, resp.StatusCode)
		}
		if oauthcore.SameSite(base, next) {
			cur = next
			continue
		}
		if err := d.checkAuthorize(next, base); err != nil {
			return res, err
		}
		q := next.Query()
		ru, _ := url.Parse(q.Get("redirect_uri"))
		res.authorize, res.state, res.redirect = next, q.Get("state"), ru
		return res, nil
	}
	return res, oauthcore.Rejected("%s redirected %d times without reaching an identity provider", base.Host, maxHops)
}

// checkAuthorize accepts only an authorization-code request to the configured provider whose code returns to the site. It never
// puts a value of the request into its message: the address is not repeated, because it may be what an attacker wrote.
func (d *driver) checkAuthorize(u, base *url.URL) error {
	if !d.idpOK(u) {
		return oauthcore.Rejected("the site sends logins to %s, which is not the configured provider (%s): nobody is asked to open it", u.Host, d.spec.IDP.Host)
	}
	if u.User != nil || u.Fragment != "" {
		return oauthcore.Rejected("the site's authorization address has credentials or a fragment in it")
	}
	q := u.Query()
	if q.Get("response_type") != "code" {
		return oauthcore.Rejected("the site's authorization request does not ask for a code (response_type): only the authorization-code flow can be finished by pasting an address back")
	}
	for _, k := range []string{"client_id", "state", "redirect_uri"} {
		if q.Get(k) == "" {
			return oauthcore.Rejected("the site's authorization request has no %s", k)
		}
	}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !oauthcore.SameSite(base, ru) {
		return oauthcore.Rejected("the authorization request's redirect_uri does not return to the site: the code would go to another host")
	}
	if p := d.spec.CallbackPath; p != "" && ru.Path != p {
		return oauthcore.Rejected("the authorization request's redirect_uri is not the callback_path that was configured")
	}
	return nil
}

func (d *driver) Login(ctx context.Context, base *url.URL, ask site.Asker, hc *http.Client) (*site.Session, error) {
	if hc == nil {
		hc = &http.Client{}
	}
	if ask == nil {
		return nil, errors.New("oauth2manual: signing in needs a person to ask")
	}
	jar := site.NoRedirect(site.JarClient(hc))
	st, err := d.begin(ctx, jar, base)
	if err != nil {
		return nil, err
	}
	aa, ok := ask.(site.AddressAsker)
	if !ok {
		return nil, errors.New("oauth2manual: this way of asking cannot show a person an address to open, so nobody was asked")
	}
	creds, err := aa.AskAddress(ctx, Mode, site.OpenAddress{URL: st.authorize.String(), Host: d.spec.IDP.Host},
		[]site.Field{{Name: callbackField, Label: "The address your browser ended on", Secret: true}})
	if err != nil {
		return nil, err
	}
	cb, err := d.checkPaste(creds[callbackField], base, st)
	if err != nil {
		return nil, err
	}
	sess, err := d.play(ctx, jar, base, cb)
	if err != nil {
		return nil, err
	}
	if err := d.Probe(ctx, base, sess, hc); err != nil {
		if errors.Is(err, site.ErrUnreachable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: the site did not accept the session it had just issued (%v)", site.ErrLoginRejected, err)
	}
	return sess, nil
}

// checkPaste holds what the person pasted to what this sign-in started with, before anything is sent: the site, the callback path,
// the state, and a code. It does not repeat the address in an error: it holds the code.
func (d *driver) checkPaste(raw string, base *url.URL, st started) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: nothing was pasted", site.ErrBadCredentials)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: what was pasted is not an address", site.ErrBadCredentials)
	}
	switch {
	case u.User != nil:
		return nil, fmt.Errorf("%w: the address has a user name or a password in it", site.ErrBadCredentials)
	case !oauthcore.SameSite(base, u):
		return nil, fmt.Errorf("%w: the address is not the site's own (%s): paste the one your browser ended on after signing in", site.ErrBadCredentials, base.Host)
	case u.Path != st.redirect.Path:
		return nil, fmt.Errorf("%w: the address is not the site's callback address", site.ErrBadCredentials)
	case u.Fragment != "":
		return nil, fmt.Errorf("%w: the address has a # part, which is how a token is returned by the implicit flow; only the authorization-code flow is supported", site.ErrBadCredentials)
	}
	q := u.Query()
	if q.Get("error") != "" {
		return nil, fmt.Errorf("%w: the provider reported an error instead of a code; sign in again", site.ErrLoginRejected)
	}
	if q.Get("state") != st.state {
		return nil, fmt.Errorf("%w: the address is not from the sign-in that was just started (its state differs): open the address that was shown, in one browser, and paste what that browser ended on", site.ErrBadCredentials)
	}
	if q.Get("code") == "" {
		return nil, fmt.Errorf("%w: the address has no code in it: the sign-in at the provider did not finish", site.ErrBadCredentials)
	}
	return u, nil
}

// play makes the site's callback request with the jar that holds its cookies from the start, and follows the redirects that stay on
// the site. The cookies it keeps are the site's.
func (d *driver) play(ctx context.Context, nc *http.Client, base, cb *url.URL) (*site.Session, error) {
	// What is kept is what the site issues from the callback on. The cookie it set at the start (the CSRF nonce) is in the jar, which is
	// what the callback is checked against, and is spent by the callback: it is not a session and is not kept.
	rec := oauthcore.NewRecorder(base)
	cur := cb
	for hop := 0; hop < maxHops; hop++ {
		resp, _, err := oauthcore.Fetch(ctx, nc, http.MethodGet, cur, nil)
		if err != nil {
			return nil, err
		}
		rec.Add(resp.Cookies(), true)
		next, ok := oauthcore.Location(resp, cur)
		if !ok {
			return d.finish(resp.StatusCode, base, rec)
		}
		if !oauthcore.SameSite(base, next) {
			return nil, oauthcore.Rejected("after the callback the site sent the browser to %s, which is not the site: nothing was followed", next.Host)
		}
		cur = next
	}
	return nil, oauthcore.Rejected("the callback did not end after %d redirects", maxHops)
}

func (d *driver) finish(status int, base *url.URL, rec *oauthcore.Recorder) (*site.Session, error) {
	switch {
	case site.TemporaryStatus(status) || status >= 500:
		return nil, fmt.Errorf("%w: %s answered HTTP %d to the callback", site.ErrUnreachable, base.Host, status)
	case status < 200 || status >= 300:
		return nil, oauthcore.Rejected("%s answered HTTP %d to the callback: the code may have been used or may have expired; sign in again", base.Host, status)
	}
	s := rec.Session()
	if len(s.Cookies) == 0 {
		return nil, oauthcore.Rejected("%s did not issue a session cookie", base.Host)
	}
	return s, nil
}

// Probe asks the site, with the session's cookies and without following a redirect (to the sign-in), whether the session is good.
func (d *driver) Probe(ctx context.Context, base *url.URL, s *site.Session, hc *http.Client) error {
	if hc == nil {
		hc = &http.Client{}
	}
	target := strings.TrimRight(base.String(), "/") + "/"
	if p := d.spec.Probe.Path; p != "" {
		target = strings.TrimRight(base.String(), "/") + p
	}
	req, err := http.NewRequestWithContext(ctx, d.spec.probeMethod(), target, nil)
	if err != nil {
		return err
	}
	if c := site.CookieHeader(s.Cookies); c != "" {
		req.Header.Set("Cookie", c)
	}
	resp, err := site.NoRedirect(hc).Do(req)
	if err != nil {
		return site.Unreachable(err)
	}
	resp.Body.Close()
	want := d.spec.Probe.ExpectStatus
	switch {
	case want != 0 && resp.StatusCode == want, want == 0 && resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case site.TemporaryStatus(resp.StatusCode):
		return site.ProbeStatus(d.spec.Name, resp.StatusCode)
	}
	return fmt.Errorf("%s session invalid: HTTP %d", d.spec.Name, resp.StatusCode)
}

// Inspect describes, without asking anyone and without playing a callback, where the site sends a sign-in and whether securl would
// go along with it. It names parameters and cookies and never shows a value (state, client_id, a cookie's value).
func (d *driver) Inspect(ctx context.Context, base *url.URL, hc *http.Client) ([]string, error) {
	if hc == nil {
		hc = &http.Client{}
	}
	st, err := d.begin(ctx, site.NoRedirect(site.JarClient(hc)), base)
	out := d.presetLines()
	if len(st.cookies) > 0 {
		out = append(out, "cookies the site set when it started a sign-in: "+strings.Join(uniq(st.cookies), ", ")+" (the sign-in must be started by securl for the site to accept the callback)")
	}
	if st.authorize != nil {
		var names []string
		for k := range st.authorize.Query() {
			names = append(names, k)
		}
		sort.Strings(names)
		out = append(out, "the site sends its sign-in to "+st.authorize.Host+", which is the configured provider ("+d.spec.IDP.Host+")")
		out = append(out, "the authorization request carries "+strings.Join(names, ", ")+" (values not shown), and asks for a code")
		out = append(out, "its redirect_uri returns to "+st.redirect.Host+st.redirect.Path)
		out = append(out, "the check passes: securl would show the person the authorization address, and play the address they paste back")
		return out, nil
	}
	return out, err
}

// presetLines tells what a built-in app gave the site and what the owner wrote, so that nobody has to guess which value is whose.
func (d *driver) presetLines() []string {
	if d.app == "" {
		return nil
	}
	out := []string{"the built-in app " + d.app + " is used: values it gave are marked below, and the rest are written in the configuration"}
	own := map[string]string{"start_path": d.spec.StartPath, "callback_path": d.spec.CallbackPath, "idp.host": d.spec.IDP.Host,
		"probe.path": d.spec.Probe.Path, "probe.method": d.spec.Probe.Method,
		"csrf.header": d.spec.CSRF.Header, "csrf.cookies": strings.Join(d.spec.CSRF.Cookies, ", "), "csrf.prime": d.spec.CSRF.Prime}
	for _, k := range []string{"start_path", "callback_path", "idp.host", "probe.path", "probe.method", "probe.expect_status", "csrf.header", "csrf.cookies", "csrf.prime"} {
		if v, ok := d.filled[k]; ok {
			out = append(out, "  "+k+": "+v+" (from the built-in app)")
		} else if v := own[k]; v != "" {
			out = append(out, "  "+k+": written by the owner ("+v+")")
		} else if k == "probe.expect_status" && d.spec.Probe.ExpectStatus != 0 {
			out = append(out, "  "+k+": written by the owner ("+fmt.Sprint(d.spec.Probe.ExpectStatus)+")")
		}
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
