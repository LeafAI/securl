// Package oauthcore is what every OAuth 2.0 driver shares: comparing sites, making one request that does not follow a redirect,
// reading where a redirect goes, and keeping the cookies a site issued with their expiry. It knows no identity provider.
package oauthcore

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/site"
)

func HostPort(u *url.URL) string {
	p := u.Port()
	if p == "" {
		p = "80"
		if u.Scheme == "https" {
			p = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + p
}

func IsRedirect(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

func SameSite(base, u *url.URL) bool { return u.Scheme == base.Scheme && HostPort(u) == HostPort(base) }

// Explained is a refusal in securl's own words. They name hosts and HTTP statuses only, never a value that was sent or
// received, so they may be logged where an error from a site may not.
type Explained interface {
	error
	Explain() string
}

type refusal struct{ error }

func (r refusal) Explain() string { return r.Error() }
func (r refusal) Unwrap() error   { return r.error }

func Rejected(format string, a ...any) error {
	return refusal{fmt.Errorf("%w: "+format, append([]any{site.ErrLoginRejected}, a...)...)}
}

// Fetch makes one request through nc (which does not follow redirects) and returns the answer with its body read.
func Fetch(ctx context.Context, nc *http.Client, method string, u *url.URL, form url.Values) (*http.Response, string, error) {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), body)
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	}
	if err != nil {
		return nil, "", Rejected("the request could not be built")
	}
	resp, err := nc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", site.ErrUnreachable, err)
	}
	return resp, site.ReadBody(resp), nil
}

func Location(resp *http.Response, cur *url.URL) (*url.URL, bool) {
	if !IsRedirect(resp.StatusCode) {
		return nil, false
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil, false
	}
	next, err := cur.Parse(loc)
	if err != nil {
		return nil, false
	}
	next.Fragment = ""
	return next, true
}

// Recorder keeps the site's cookies from the Set-Cookie headers the chain saw, because the jar forgets their expiry.
type Recorder struct {
	host  string
	order []string
	m     map[string]*Recorded
	now   func() time.Time
}

type Recorded struct {
	c    http.Cookie
	post bool // set after GitLab was visited, i.e. at or after the callback
}

func NewRecorder(base *url.URL) *Recorder {
	return &Recorder{host: base.Hostname(), m: map[string]*Recorded{}, now: time.Now}
}

func (r *Recorder) Add(cs []*http.Cookie, afterIDP bool) {
	now := r.now()
	for _, c := range cs {
		if c.Name == "" || (c.Domain != "" && !DomainMatch(r.host, c.Domain)) {
			continue
		}
		key := c.Name + "\x00" + strings.ToLower(strings.TrimPrefix(c.Domain, ".")) + "\x00" + c.Path
		if c.MaxAge < 0 || (!c.Expires.IsZero() && !c.Expires.After(now)) {
			delete(r.m, key)
			continue
		}
		cp := *c
		if cp.MaxAge > 0 {
			cp.Expires = now.Add(time.Duration(cp.MaxAge) * time.Second)
		}
		cp.MaxAge, cp.Raw, cp.Unparsed = 0, "", nil
		if _, seen := r.m[key]; !seen {
			r.order = append(r.order, key)
		}
		r.m[key] = &Recorded{c: cp, post: afterIDP}
	}
}

func (r *Recorder) Session() *site.Session {
	s := &site.Session{}
	for _, k := range r.order {
		e, ok := r.m[k]
		if !ok {
			continue
		}
		c := e.c
		s.Cookies = append(s.Cookies, &c)
		if e.post && !c.Expires.IsZero() && (s.ExpiresAt.IsZero() || c.Expires.Before(s.ExpiresAt)) {
			s.ExpiresAt = c.Expires
		}
	}
	return s
}

func DomainMatch(host, domain string) bool {
	host, domain = strings.ToLower(host), strings.ToLower(strings.TrimPrefix(domain, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}
