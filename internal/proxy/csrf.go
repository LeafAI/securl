package proxy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/site"
)

const (
	maxCSRFCookies = 4
	maxPrimePath   = 256
)

// ValidateCSRF says whether a driver's rule can be applied: a header of its own, cookie names that are real names, and a page that is
// a path under the site. A driver is checked when it is built, so that a rule that can never work is an error at the start, not a
// request that quietly goes without its header.
func ValidateCSRF(r *site.CSRFRule) error {
	if r == nil {
		return nil
	}
	if !isToken(r.Header) || forbidden[strings.ToLower(r.Header)] { // isToken refuses an empty name too
		return invalid("the CSRF rule does not name a header of its own")
	}
	if len(r.Cookies) == 0 || len(r.Cookies) > maxCSRFCookies {
		return invalid("the CSRF rule needs between 1 and %d cookie names", maxCSRFCookies)
	}
	for _, c := range r.Cookies {
		if !isToken(c) {
			return invalid("the CSRF rule names a cookie that is not a cookie name")
		}
	}
	if r.Prime == "" {
		return nil
	}
	if len(r.Prime) > maxPrimePath {
		return invalid("the CSRF rule's page is too long")
	}
	if _, err := checkPath(r.Prime); err != nil {
		return invalid("the CSRF rule's page is not a path under the site")
	}
	return nil
}

// changes says whether a method changes something on the site, which is when a site wants the token.
func changes(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// csrfValue reads the value the rule names from the cookies a request to u would carry: the first cookie of the list that applies,
// and a value that can sit in a header. Empty when there is none.
func csrfValue(r *site.CSRFRule, cookies []*http.Cookie, u *url.URL, now time.Time) string {
	for _, name := range r.Cookies {
		for _, c := range cookies {
			if c.Name != name || selectCookies([]*http.Cookie{c}, u, now) == "" {
				continue
			}
			if c.Value != "" && validHeaderValue(c.Value) {
				return c.Value
			}
		}
	}
	return ""
}

// primeCSRF asks the site for the page its driver named, with the session, when a write finds no cookie to read, and keeps what the
// page sets. It asks once for the request, never for a read, and a failure here is not an error of the request: the write goes as it
// is and the site's own answer says what is missing.
func (p *Proxy) primeCSRF(ctx context.Context, client *http.Client, st *state, base *url.URL, prefix string, rule *site.CSRFRule) {
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, RawPath: prefix + rule.Prime}
	var err error
	if u.Path, err = url.PathUnescape(u.RawPath); err != nil {
		return
	}
	resp, err := p.send(ctx, client, st, http.MethodGet, u, http.Header{}, nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	st.apply(resp.Cookies(), u.Hostname(), time.Now())
}

// withCSRF puts the current value of the site's cookie on a copy of the headers, for a request that changes something. It never
// changes the headers it is given: the same ones are used again for the next request of a followed chain. The header is not in what it
// is given: an agent's is refused, and a session's is refused with the rule (checkCSRFRule), so nothing here has to clear it.
func (st *state) withCSRF(rule *site.CSRFRule, hdr http.Header, method string, u *url.URL) (http.Header, bool) {
	out := hdr.Clone()
	if !changes(method) {
		return out, false
	}
	v := csrfValue(rule, st.cookies, u, time.Now())
	if v == "" {
		return out, false
	}
	// v is one of st.cookies, and every value of those is already in what is scrubbed: the session's by secretsOf, a later one by apply.
	out.Set(rule.Header, v)
	return out, true
}
