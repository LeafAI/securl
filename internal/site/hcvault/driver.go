package hcvault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/site"
)

// Spec is what the driver needs of one configured Vault site. config.VaultSite is checked and turned into it; the driver checks the
// parts that it depends on again, so that a Spec made any other way is held to the same rules.
type Spec struct {
	Name       string
	MatchHost  string
	AuthMount  string // "" is "ldap"
	Namespace  string
	MaxSession time.Duration // 0 is eight hours
	Policy     Policy
}

const (
	defaultMount   = "ldap"
	defaultSession = 8 * time.Hour
	tokenHeader    = "X-Vault-Token"
	nsHeader       = "X-Vault-Namespace"
	maxUserLen     = 128
	maxAnswerBytes = 64 << 10
)

type driver struct{ spec Spec }

// New returns the driver for a configured Vault site.
func New(spec Spec) (site.Driver, error) {
	if spec.Name == "" || spec.MatchHost == "" {
		return nil, errors.New("vault: a site needs a name and a match_host")
	}
	if len(spec.Policy.Allowed) == 0 {
		return nil, errors.New("vault: a site needs a list of paths an agent may reach")
	}
	for _, a := range spec.Policy.Allowed {
		if r, _ := RefusedPrefix(a); r || a == "" || strings.HasPrefix(a, "/") || strings.HasSuffix(a, "/") {
			return nil, fmt.Errorf("vault %s: %q cannot be in the list of paths", spec.Name, a)
		}
	}
	if spec.AuthMount != "" && !plainSegment(spec.AuthMount) {
		return nil, fmt.Errorf("vault %s: the auth mount is a name, with no slash", spec.Name)
	}
	return &driver{spec: spec}, nil
}

func (d *driver) Name() string     { return d.spec.Name }
func (d *driver) NeedsLogin() bool { return true }

// Match is by the configured host, as a whole: the host or a name under it is the site, and a name that merely contains it is not.
func (d *driver) Match(u *url.URL) bool {
	host, want := strings.ToLower(u.Hostname()), strings.ToLower(d.spec.MatchHost)
	return host == want
}

// RememberScope binds saved credentials to what this site is: its mount, namespace and policy. A change to any of them is a different
// authentication, and what was saved is not used for it.
func (d *driver) RememberScope() (string, *url.URL) {
	sum := sha256.Sum256([]byte(strings.Join([]string{d.mount(), d.spec.Namespace, strings.Join(d.spec.Policy.Allowed, ","), fmt.Sprint(d.spec.Policy.Writes)}, "\x00")))
	return fmt.Sprintf("vault:%x", sum[:8]), nil
}

func (d *driver) mount() string {
	if d.spec.AuthMount == "" {
		return defaultMount
	}
	return d.spec.AuthMount
}

func (d *driver) maxSession() time.Duration {
	if d.spec.MaxSession == 0 {
		return defaultSession
	}
	return d.spec.MaxSession
}

// Detail says, in securl's own words, what the person is agreeing to: who they are signing in as, and what an agent may then do.
func (d *driver) Detail(base *url.URL) string {
	what := "read only"
	if d.spec.Policy.Writes {
		what = "read and change"
	}
	return fmt.Sprintf("securl will sign in to %s with the LDAP account you type here. An agent may then %s only %s under %s, for at most %s; "+
		"it never sees the token, and it cannot make a token, change a policy or reach anything else.",
		base.Host, what, plural(len(d.spec.Policy.Allowed), "path"), strings.Join(d.spec.Policy.Allowed, ", "), d.maxSession())
}

func plural(n int, word string) string {
	if n == 1 {
		return "this " + word
	}
	return "these " + word + "s"
}

// plainSegment is a single path segment of letters, digits and a few signs: nothing that could make it more than one segment.
func plainSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > maxUserLen {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.', r == '@', r == '+':
		default:
			return false
		}
	}
	return true
}

func (d *driver) Login(ctx context.Context, base *url.URL, ask site.Asker, hc *http.Client) (*site.Session, error) {
	creds, err := ask.Ask(ctx, "login", site.LoginFields)
	if err != nil {
		return nil, err
	}
	user, pass := creds["username"], creds["password"]
	if !plainSegment(user) {
		return nil, fmt.Errorf("%w: that is not a user name an LDAP account can have", site.ErrBadCredentials)
	}
	if pass == "" {
		return nil, fmt.Errorf("%w: an empty password is never sent: some directories take it as an anonymous bind", site.ErrBadCredentials)
	}
	body, _ := json.Marshal(map[string]string{"password": pass})
	// plainSegment allows only letters, digits and "_-.@+", none of which PathEscape changes: the escape is a second guard, so that a
	// widening of what a user name may hold can never put a character in the path that would mean another path.
	u := strings.TrimRight(base.String(), "/") + "/v1/auth/" + d.mount() + "/login/" + url.PathEscape(user)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: the login could not be built", site.ErrLoginRejected)
	}
	req.Header.Set("Content-Type", "application/json")
	d.namespace(req)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, site.Unreachable(errors.New(redactURL(err)))
	}
	raw := site.ReadBody(resp)
	return d.sessionFrom(resp.StatusCode, raw)
}

func redactURL(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}

func (d *driver) namespace(req *http.Request) {
	if d.spec.Namespace != "" {
		req.Header.Set(nsHeader, d.spec.Namespace)
	}
}

// loginAnswer is the part of Vault's answer to a login that is used. A second step (MFA) is told from a token by the token being empty.
type loginAnswer struct {
	Auth *struct {
		ClientToken string `json:"client_token"`
		Lease       int64  `json:"lease_duration"`
		MFA         any    `json:"mfa_requirement"`
	} `json:"auth"`
	Errors []string `json:"errors"`
}

func (d *driver) sessionFrom(status int, raw string) (*site.Session, error) {
	var a loginAnswer
	json.Unmarshal([]byte(raw), &a)
	// Only a refusal that says "wrong account" is bad credentials: Vault answers 400 with an error for an LDAP bind that failed, and 401 or
	// 403 for a refusal. Anything else that is not a 200 (a 5xx, a 404 for a mount that is not there, a gateway) says nothing about what
	// the person typed, and must not tell them their password was wrong.
	switch {
	case status == http.StatusBadRequest && a.Auth == nil, status == http.StatusUnauthorized, status == http.StatusForbidden:
		return nil, fmt.Errorf("%w: Vault refused the login", site.ErrBadCredentials)
	case status != http.StatusOK:
		return nil, fmt.Errorf("%w: Vault answered %d", site.ErrLoginRejected, status)
	case a.Auth != nil && a.Auth.ClientToken == "" && a.Auth.MFA != nil:
		return nil, fmt.Errorf("%w: Vault wants a second step (MFA) after the password, which is not supported", site.ErrLoginRejected)
	case a.Auth == nil || a.Auth.ClientToken == "":
		return nil, fmt.Errorf("%w: Vault answered 200 with no token", site.ErrLoginRejected)
	}
	life := d.maxSession()
	if l := time.Duration(a.Auth.Lease) * time.Second; l > 0 && l < life {
		life = l
	}
	return &site.Session{Headers: map[string]string{tokenHeader: a.Auth.ClientToken}, ExpiresAt: time.Now().Add(life)}, nil
}

// Probe asks Vault who the token is, which any token may ask and which returns no secret.
func (d *driver) Probe(ctx context.Context, base *url.URL, s *site.Session, hc *http.Client) error {
	tok := s.Headers[tokenHeader]
	if tok == "" {
		return errors.New("vault session has no token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base.String(), "/")+"/v1/auth/token/lookup-self", nil)
	if err != nil {
		return err
	}
	req.Header.Set(tokenHeader, tok)
	d.namespace(req)
	resp, err := hc.Do(req)
	if err != nil {
		return site.Unreachable(errors.New(redactURL(err)))
	}
	site.ReadBody(resp)
	return site.ProbeStatus(d.spec.Name, resp.StatusCode)
}

// Revoke ends the token at Vault with auth/token/revoke-self, which any token may call on itself. A session with no token has nothing to
// end. A token that Vault already refuses (403) is as good as revoked, and is not an error. The call does not follow a redirect, so the
// token goes to the host it came from and to no other, and nothing in the error names the token or the address.
func (d *driver) Revoke(ctx context.Context, base *url.URL, s *site.Session, hc *http.Client) error {
	if s == nil || s.Headers[tokenHeader] == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base.String(), "/")+"/v1/auth/token/revoke-self", nil)
	if err != nil {
		return errors.New("the revoke request could not be built")
	}
	req.Header.Set(tokenHeader, s.Headers[tokenHeader])
	d.namespace(req)
	resp, err := site.NoRedirect(hc).Do(req)
	if err != nil {
		return site.Unreachable(errors.New(redactURL(err)))
	}
	site.ReadBody(resp)
	switch {
	case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusForbidden:
		return nil
	case site.TemporaryStatus(resp.StatusCode):
		return fmt.Errorf("%w: Vault answered %d, so the token was not revoked", site.ErrUnreachable, resp.StatusCode)
	}
	return fmt.Errorf("Vault answered %d, so the token was not revoked", resp.StatusCode)
}

// GuardRequest is what an agent may send to this site: only paths the owner listed, only reads unless the owner turned writes on, and
// nothing in a header or a query that makes Vault wrap an answer or act as another namespace.
func (d *driver) GuardRequest(method, path string, queryNames, headerNames []string) string {
	for _, h := range headerNames {
		if RefusedHeader(h) {
			return "the " + h + " header is Vault's own: securl sets the token and the namespace, and an agent cannot send one"
		}
	}
	for _, q := range queryNames {
		if RefusedQuery(q) {
			return "the " + q + " query parameter changes what Vault does with the answer and is not allowed"
		}
	}
	if !d.spec.Policy.PathAllowed(path) {
		return "that path is not one this Vault site lets an agent reach (the owner's allowed_paths decide; auth/, sys/, identity/ and cubbyhole/ never)"
	}
	if !d.spec.Policy.MethodAllowed(method, IsHelper(path)) {
		return "this Vault site is read-only for an agent: " + strings.ToUpper(method) + " is not allowed (allow_writes is off)"
	}
	return ""
}
