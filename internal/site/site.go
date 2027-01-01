// Package site defines the pluggable per-website login drivers.
package site

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Errors drivers wrap so callers can classify failures.
var (
	ErrBadCredentials = errors.New("bad credentials")
	ErrLoginRejected  = errors.New("login rejected by the site")
	ErrUnreachable    = errors.New("site unreachable")
)

// ErrBrowserCheck is a site that lets only a browser get as far as its sign-in page. Nothing that the person typed has reached it.
var ErrBrowserCheck = fmt.Errorf("%w: it asks for a check that only a browser can pass, so securl cannot sign in there (your account was not sent)", ErrLoginRejected)

// Unreachable marks a failure to ask a site at all (the connection was refused, timed out or could not be made) as
// ErrUnreachable, keeping what the transport said. A session probe that returns it tells the cache that nothing was learned
// about the session, so the session is kept; a probe that returns anything else means the site was asked and refused.
func Unreachable(err error) error {
	if err == nil || errors.Is(err, ErrUnreachable) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrUnreachable, err)
}

// TemporaryStatus reports whether an HTTP status says only that the site could not answer just now, which tells a session
// probe nothing about the session: 502 (the gateway in front of the site could not reach it), 503 (not available), 504 (it
// did not answer in time) and 429 (it asks to slow down).
//
// It is deliberately short. Every other status that is not a success counts as the site saying no, 500 included: some sites
// answer 500 for a session that has ended, and keeping such a session would hide the fact that it is dead. The list was
// checked against the real sites: with a session that is not valid GitLab, Kibana, Nightingale and KubeSphere answer 401,
// Archery 1.x answers a 302 to its login page, Jenkins answers 200 for an anonymous user; none of them uses one of these.
func TemporaryStatus(code int) bool {
	switch code {
	case 429, 502, 503, 504:
		return true
	}
	return false
}

// ProbeStatus is what a session probe answers for the status a site returned: nil for 200, a "could not ask" error for a
// temporary status (the session is kept) and a plain refusal for any other (the session is dropped). what names the
// driver, for the message.
func ProbeStatus(what string, code int) error {
	switch {
	case code == 200:
		return nil
	case TemporaryStatus(code):
		return fmt.Errorf("%w: %s answered HTTP %d, which says nothing about the session", ErrUnreachable, what, code)
	}
	return fmt.Errorf("%s session invalid: HTTP %d", what, code)
}

// Field describes one input the human is asked for in a round.
type Field struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Secret bool   `json:"secret,omitempty"`
	// Image is an optional data:image/(png|jpeg|gif);base64,... URL shown above the input (a captcha).
	Image string `json:"image,omitempty"`
	// Word is what has to be typed to agree. In the approver app, agreeing with a fingerprint stands for typing it.
	Word string `json:"-"`
}

// Credentials holds the decrypted values submitted in one round.
type Credentials map[string]string

// Session is the result handed back to the agent.
type Session struct {
	ApprovalDuration time.Duration     `json:"-"`
	ApprovalPeriod   string            `json:"-"` // the approval period of a session without remembered credentials
	ApprovalID       string            `json:"-"` // binds the session to an individual grant
	ApprovalAt       time.Time         `json:"-"` // internal binding to a remembered-credential authorization
	Cookies          []*http.Cookie    `json:"-"`
	Headers          map[string]string `json:"headers,omitempty"`
	Tokens           map[string]string `json:"tokens,omitempty"`
	ExpiresAt        time.Time         `json:"expires_at,omitempty"`
}

// Driver implements the login flow of one kind of website.
type Driver interface {
	Name() string
	Match(u *url.URL) bool
	// NeedsLogin is false for sites without authentication (e.g. SkyWalking).
	NeedsLogin() bool
	Login(ctx context.Context, base *url.URL, ask Asker, hc *http.Client) (*Session, error)
	Probe(ctx context.Context, base *url.URL, s *Session, hc *http.Client) error
}

// CredentialScope is implemented only by web drivers with supported reusable
// login fields. A nonempty binding identifies the configured authentication
// definition; an optional origin identifies a distinct identity provider.
type CredentialScope interface {
	RememberScope() (binding string, origin *url.URL)
}

// LoginExtras is implemented by a driver whose login takes more than a username and a password (a salt that is typed with the
// credentials, say). The fields are asked for in the same "login" round, on the same page and with the same care as the password:
// they are saved only if the person chooses to remember credentials, in the vault beside the password, and are given back to the
// driver in the same round on a later login. A driver without extras is unchanged.
//
// A name is lower-case letters, digits and underscores, starts with a letter, and is not one of the names securl uses itself.
// A field is always asked for and never empty. It is shown as a secret, because a driver asks for it with the credentials and the
// page cannot tell a salt from a password.
type LoginExtras interface {
	LoginExtraFields() []Field
}

// SecondFactor is implemented by a driver whose site wants a one-time code from an authenticator in the header of its requests, not
// only when logging in (an admin console that checks a code on the calls that matter, and ignores it on the others). The driver says
// which header and how many digits, and how to tell that the site refused the code; securl makes the code, from the seed the person
// chose to save with their credentials, and puts it on each request while the person's approval is in force. The driver never sees
// the seed or a code, and an agent can neither send one nor learn one: the header is refused in what an agent supplies, and a code
// is scrubbed from what the site answers.
//
// A code the site refused is not tried again and again: a site that locks an account after a few wrong codes would lock it. After
// one refusal securl sends nothing more with a code until the person approves again.
type SecondFactor interface {
	SecondFactorHeader() (name string, digits int)
	// CodeRefused says whether an answer (its HTTP status and the start of its body) is the site refusing the code.
	CodeRefused(status int, body []byte) bool
}

// CSRFRule says how a site wants a cookie's value copied into a header of the calls that change something (a double-submit check):
// the header, the cookies the value may be read from (in order of preference: a site that names its cookie by the scheme lists the
// host-bound one first), and, optionally, a page that makes the site issue the cookie when the session has none.
type CSRFRule struct {
	Header  string
	Cookies []string
	// Meta, when set, makes the value come from the page named by Prime instead of from a cookie: the content of the <meta> tag of that
	// name (GitLab's csrf-token). Such a token belongs to the session and may change with each page, so it is asked for again, with the
	// session, before every write, and is never kept. A rule with Meta names no cookie; Prime is then required.
	Meta string
	// Prime is a path under the site that answers a GET with the cookie (a page, never something that writes). It is asked, once, only
	// for a write that finds no cookie. Empty: nothing is asked, and the request goes as it is.
	Prime string
}

// CSRF is implemented by a driver whose site checks that a header of a write holds the value of a cookie it issued, as Outline does
// (a header named x-csrf-token must equal the __Host-csrfToken cookie). The cookie is in the session and the agent is never shown
// it, so only securl can make the copy: it reads the value from the jar at the moment each request goes out (the site renews it
// and clears it when a person signs in or out, so a value saved at login would be stale), puts it in the header the driver named,
// and takes it out of what the site answers. A request that only reads carries nothing. The header is refused in what an agent
// supplies, so it cannot be set to anything else.
//
// A site that gives the value in a header of its own after login (Archery, Jenkins) puts it in the session's Headers instead.
//
// CSRFRule returns nil for a site of this driver that has no rule (a driver that serves many sites, some of which do not check one).
type CSRF interface {
	CSRFRule() *CSRFRule
}

// RequestGuard is implemented by a driver whose site hands out things that an agent must not be able to ask for freely (the secrets of a
// vault), so that what a request may be is decided before it is sent and not left to the site's own permissions alone. securl asks it
// about each request, and again about every hop of a redirect that is followed: a site that redirects a path it does not like to another
// one must not be a way past the guard.
//
// The driver sees the method, the path as it will be sent, and the names (never the values) of the query parameters and headers. It
// answers with why not, in words that name no secret, or "" to let the request go. A request that is refused is never sent.
type RequestGuard interface {
	GuardRequest(method, path string, queryNames, headerNames []string) (refusal string)
}

// WebSocketCookies is implemented by a driver whose site reads the credential of a WebSocket handshake from a cookie, although its
// requests carry it in a header (a browser cannot set a header on a WebSocket, so a web console has to do this). The cookies are made
// from the session the driver created, are sent with the handshake only, to the session's own site, and are never stored or shown.
type WebSocketCookies interface {
	WebSocketCookies(s *Session) []*http.Cookie
}

// Revoker is implemented by a driver whose site keeps a session of its own that a client can end (a token that stays good until it
// expires, for days: a Vault token). When a person confirms closing a session, securl asks the driver to end it at the site, so that
// closing is not only forgetting: a token that was copied, or that an agent saw in a place it should not have, stops working.
//
// It is best effort and never blocks the close: a site that cannot be reached, or that refuses, leaves the session forgotten here and
// is said so, and the token expires on its own. The driver is given the session it created and only that, sends it to the site it
// belongs to and nowhere else (it does not follow a redirect), and never puts the token in what it returns as an error.
type Revoker interface {
	Revoke(ctx context.Context, base *url.URL, s *Session, hc *http.Client) error
}

// ReservedFieldNames are what securl's own pages and rounds use, and so what an extra field may not be called.
var ReservedFieldNames = map[string]bool{
	"username": true, "password": true, "remember": true, "remember_totp": true, "totp_secret": true, "code": true,
	"verifyvalue": true, "confirm": true, "login_action": true, "login_name": true,
}

// Configurable drivers accept per-site options from the `site_options:` config section.
type Configurable interface {
	Configure(opts map[string]string)
}

// Detailer is implemented by drivers whose human rounds need securl's own explanation: what the person is about to do or
// agree to, in securl's words and not the agent's. The text is shown in the message under the agent's reason.
type Detailer interface {
	Detail(base *url.URL) string
}

// Inspector is implemented by drivers that can describe, without any credentials, what they will do against a
// given server (login method, product generation, challenges). It powers `securl doctor -site`.
type Inspector interface {
	Inspect(ctx context.Context, base *url.URL, hc *http.Client) ([]string, error)
}

// Asker runs one human round (mode "login", "totp", ...) and returns the submitted fields.
type Asker interface {
	Ask(ctx context.Context, mode string, fields []Field) (Credentials, error)
}

// OpenAddress is what a round that sends the person to an address of their own browser shows: the address, and the host it has to be
// at (the identity provider the owner configured). It is handed over beside the fields, never inside one, so that nothing that reads
// a field (a log, a saved record, a label) can mistake an address for a field's text.
type OpenAddress struct {
	URL  string
	Host string
}

// AddressAsker is an Asker that can show an address. Only the step that finishes a sign-in in the person's own browser uses it.
type AddressAsker interface {
	AskAddress(ctx context.Context, mode string, addr OpenAddress, fields []Field) (Credentials, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Driver{}
)

// Register adds a driver; it panics on duplicate names (called from init()).
func Register(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[d.Name()]; dup {
		panic("site: duplicate driver " + d.Name())
	}
	registry[d.Name()] = d
}

// Key identifies a site instance: scheme://host[:port] plus its path prefix, if any.
func Key(u *url.URL) string { return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/") }

// Replace registers d, replacing any driver with the same name (used for config-defined sites).
func Replace(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	registry[d.Name()] = d
}

// Resolve picks a driver by explicit name, or by matching the URL.
func Resolve(name string, u *url.URL) (Driver, error) {
	mu.RLock()
	defer mu.RUnlock()
	if name != "" {
		if d, ok := registry[name]; ok {
			return d, nil
		}
		return nil, fmt.Errorf("unknown site %q (have %v)", name, namesLocked())
	}
	for _, n := range namesLocked() {
		if d := registry[n]; d.Match(u) {
			return d, nil
		}
	}
	return nil, fmt.Errorf("no driver matches %s; pass `site` explicitly (have %v)", u.Host, namesLocked())
}

// Names lists registered driver names.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	return namesLocked()
}

func namesLocked() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
