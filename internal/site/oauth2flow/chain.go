package oauth2flow

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/oauthcore"
)

func (d *driver) isIDP(u *url.URL) bool {
	return u.Scheme == d.idp.Scheme && oauthcore.HostPort(u) == oauthcore.HostPort(d.idp)
}

func (d *driver) authorizePath() string {
	return strings.TrimRight(d.idp.Path, "/") + "/oauth/authorize"
}

// checkAuthorize accepts only an OAuth 2.0 authorization-code request to the configured idp whose code returns to the site. It
// never puts a query value into the message.
func (d *driver) checkAuthorize(u, base *url.URL) error {
	if !d.isIDP(u) {
		return oauthcore.Rejected("the site sends logins to %s, which is not the configured idp (%s)", u.Host, d.idp.Host)
	}
	if u.Path != d.authorizePath() {
		return oauthcore.Rejected("the site's redirect to %s is not an OAuth 2.0 authorization request", u.Host)
	}
	q := u.Query()
	if q.Get("response_type") != "code" {
		return oauthcore.Rejected("the authorization request does not ask for a code (response_type)")
	}
	for _, k := range []string{"client_id", "state", "redirect_uri"} {
		if q.Get(k) == "" {
			return oauthcore.Rejected("the authorization request has no %s", k)
		}
	}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !oauthcore.SameSite(base, ru) {
		return oauthcore.Rejected("the authorization request's redirect_uri does not return to the site: the code would go to another host")
	}
	return nil
}

// preflightResult is what the anonymous look at the site found; it is filled in as far as the walk got.
type preflightResult struct {
	hops      int
	cookies   []string // names of the cookies the site set (never values)
	idpHost   string
	redirect  string // host of the redirect_uri
	params    []string
	authorize *url.URL
}

// preflight asks the site anonymously where it sends a login, without following the redirect to the identity provider. It makes
// no request to any host but the site.
func (d *driver) preflight(ctx context.Context, nc *http.Client, base *url.URL) (preflightResult, error) {
	var res preflightResult
	cur := d.start(base)
	for res.hops < maxHops {
		res.hops++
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
		res.idpHost = next.Host
		if err := d.checkAuthorize(next, base); err != nil {
			return res, err
		}
		q := next.Query()
		for k := range q {
			res.params = append(res.params, k)
		}
		ru, _ := url.Parse(q.Get("redirect_uri"))
		res.redirect, res.authorize = ru.Host, next
		return res, nil
	}
	return res, oauthcore.Rejected("%s redirected %d times without reaching an identity provider", base.Host, maxHops)
}

// fresh runs the chain with the signed-in jar: site, authorize, callback, site. State, nonce and code are all new.
func (d *driver) fresh(ctx context.Context, nc *http.Client, base *url.URL) (*site.Session, error) {
	rec := oauthcore.NewRecorder(base)
	cur, afterIDP, consented := d.start(base), false, false
	method, form := http.MethodGet, url.Values(nil)
	state := "" // of the authorization request the chain is on: what GitLab hands back must carry it
	for hop := 0; hop < maxHops+2; hop++ {
		onSite := oauthcore.SameSite(base, cur)
		if d.isIDP(cur) && cur.Query().Get("state") != "" {
			state = cur.Query().Get("state")
		}
		if !onSite && !d.isIDP(cur) {
			return nil, oauthcore.Rejected("the login chain led to %s, which is neither the site nor the idp", cur.Host)
		}
		resp, body, err := oauthcore.Fetch(ctx, nc, method, cur, form)
		if err != nil {
			return nil, err
		}
		if onSite {
			rec.Add(resp.Cookies(), afterIDP)
		} else {
			afterIDP = true
		}
		if !onSite && resp.StatusCode == 200 && cur.Path == d.authorizePath() {
			if next := returnLink(cur, base, body, state); next != nil {
				method, form, cur = http.MethodGet, nil, next
				continue
			}
		}
		if !onSite && resp.StatusCode == 200 && cur.Path == d.authorizePath() && method == http.MethodGet {
			if consented {
				return nil, oauthcore.Rejected("GitLab asked for the authorisation of the application again after it was approved")
			}
			f, err := d.consent(cur, body)
			if err != nil {
				return nil, err
			}
			consented, method, form, cur = true, http.MethodPost, f.values, f.action
			continue
		}
		method, form = http.MethodGet, nil
		next, ok := oauthcore.Location(resp, cur)
		if !ok {
			return d.finish(resp.StatusCode, onSite, base, rec)
		}
		if onSite && !oauthcore.SameSite(base, next) {
			if err := d.checkAuthorize(next, base); err != nil {
				return nil, err
			}
		}
		cur = next
	}
	return nil, oauthcore.Rejected("the login chain did not end after %d redirects", maxHops)
}

func (d *driver) finish(status int, onSite bool, base *url.URL, rec *oauthcore.Recorder) (*site.Session, error) {
	switch {
	case !onSite:
		return nil, oauthcore.Rejected("GitLab did not send securl back to the site after the sign-in (HTTP %d at %s); the account may not be allowed to use this application", status, d.idp.Host)
	case site.TemporaryStatus(status) || status >= 500:
		return nil, fmt.Errorf("%w: %s answered HTTP %d after the sign-in", site.ErrUnreachable, base.Host, status)
	case status < 200 || status >= 300:
		return nil, oauthcore.Rejected("%s answered HTTP %d after the sign-in", base.Host, status)
	}
	s := rec.Session()
	if len(s.Cookies) == 0 {
		return nil, oauthcore.Rejected("%s did not issue a session cookie", base.Host)
	}
	return s, nil
}

var (
	linkRe        = regexp.MustCompile(`(?is)<a\b[^>]*>`)
	redirectingRe = regexp.MustCompile(`(?is)<h1[^>]*>\s*Redirecting\s*</h1>`)
)

// returnLink finds where GitLab's "Redirecting" page leads: newer versions hand the code back in a 200 page with a link and a
// script instead of a 302. Only a link back to the site that carries a code and the state of the request just made is taken.
func returnLink(cur, base *url.URL, page, state string) *url.URL {
	if state == "" || !redirectingRe.MatchString(page) {
		return nil
	}
	for _, tag := range linkRe.FindAllString(page, -1) {
		u, err := cur.Parse(attr(tag, "href"))
		if err != nil || !oauthcore.SameSite(base, u) {
			continue
		}
		if q := u.Query(); q.Get("code") != "" && q.Get("state") == state {
			return u
		}
	}
	return nil
}

type consentForm struct {
	action *url.URL
	values url.Values
}

var (
	formRe  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
)

func attr(tag, name string) string {
	m := regexp.MustCompile(`(?is)\b` + name + `\s*=\s*(?:"([^"]*)"|'([^']*)')`).FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1] + m[2])
}

// consent finds the "Authorize" form of GitLab's first-time authorisation page and decides whether securl may submit it. The
// "Deny" form carries _method=delete and is never used. The form is only approved when its hidden fields equal the request
// that was just made: a page that asks to authorise something else is not approved.
func (d *driver) consent(cur *url.URL, page string) (*consentForm, error) {
	if d.spec.consent() == ConsentFail {
		return nil, oauthcore.Rejected("GitLab asks to authorise the application for the first time. Open the site once in your own browser and press Authorize, then retry")
	}
	asked := cur.Query()
	for _, m := range formRe.FindAllStringSubmatch(page, -1) {
		action, err := cur.Parse(attr(m[1], "action"))
		if err != nil || !d.isIDP(action) || action.Path != d.authorizePath() || !strings.EqualFold(attr(m[1], "method"), "post") {
			continue
		}
		vals, deny := url.Values{}, false
		for _, in := range inputRe.FindAllString(m[2], -1) {
			name := attr(in, "name")
			if name == "" || !strings.EqualFold(attr(in, "type"), "hidden") {
				continue
			}
			if name == "_method" {
				deny = true
			}
			vals.Set(name, attr(in, "value"))
		}
		if deny {
			continue
		}
		for _, k := range []string{"client_id", "redirect_uri", "response_type", "state"} {
			if vals.Get(k) != asked.Get(k) {
				return nil, oauthcore.Rejected("GitLab's authorisation page does not match the request that was made; securl did not approve it")
			}
		}
		if asked.Get("scope") != "" && vals.Get("scope") != asked.Get("scope") {
			return nil, oauthcore.Rejected("GitLab's authorisation page does not match the request that was made; securl did not approve it")
		}
		return &consentForm{action: action, values: vals}, nil
	}
	return nil, oauthcore.Rejected("GitLab showed an authorisation page that securl could not read; open the site once in your own browser and press Authorize, then retry")
}
