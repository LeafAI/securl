package oauth2manual

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/LeafAI/securl/internal/proxy"
	"github.com/LeafAI/securl/internal/site"
)

// IDP names the identity provider the person signs in at. It is the only host the person is ever asked to open, and it comes from
// the owner's configuration and never from the site's redirect.
type IDP struct {
	// Host is the provider's host name (and port, if it is not the default): accounts.google.com, login.microsoftonline.com. It has
	// no scheme, no path and no user.
	Host string `yaml:"host"`
}

// Probe says how a session is checked: a request to Path (default "/") with the session's cookies. The answer must be ExpectStatus
// (default: any 2xx). Method is GET (default) or POST, and nothing that writes.
type Probe struct {
	Path         string `yaml:"path,omitempty"`
	Method       string `yaml:"method,omitempty"`
	ExpectStatus int    `yaml:"expect_status,omitempty"`
}

// CSRF says how a site wants a copy of one of its cookies in a header of the calls that change something (see site.CSRF). Header is
// the header's name, Cookies the cookies the value may come from in order of preference, and Prime a page that makes the site issue
// the cookie when the session has none. A site that checks nothing of the kind leaves all three out.
type CSRF struct {
	Header  string   `yaml:"header,omitempty"`
	Cookies []string `yaml:"cookies,omitempty"`
	Prime   string   `yaml:"prime,omitempty"`
}

func (c CSRF) isZero() bool { return c.Header == "" && len(c.Cookies) == 0 && c.Prime == "" }

// Spec describes one site whose login is an OAuth 2.0 authorization-code flow that the person finishes in their own browser, at a
// provider that securl never gives a password to.
type Spec struct {
	Name      string `yaml:"name"`
	MatchHost string `yaml:"match_host,omitempty"`
	// App and Provider name what securl knows (see builtin.go): the application and the identity provider it signs in at. They fill in
	// the start path, the callback path, the provider's host and the probe, for each the owner did not write.
	App      string `yaml:"app,omitempty"`
	Provider string `yaml:"provider,omitempty"`
	IDP      IDP    `yaml:"idp,omitempty"`
	// StartPath is where the site starts a sign-in: the path that answers with a redirect to the provider (default "/").
	StartPath string `yaml:"start_path,omitempty"`
	// CallbackPath is the path the provider sends the browser back to. It defaults to the path of the redirect_uri that the site's own
	// authorize request names, so it only needs to be set to hold the site to a path that the owner knows.
	CallbackPath string `yaml:"callback_path,omitempty"`
	Probe        Probe  `yaml:"probe,omitempty"`
	// CSRF is the header securl puts the site's token in on a write (default: the app's, or none).
	CSRF CSRF `yaml:"csrf,omitempty"`
}

// hostName is a bare host: letters, digits, dots, hyphens, and an optional :port.
func (i IDP) hostOK() bool {
	h := i.Host
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n/?#@\\%") || strings.Contains(h, "://") {
		return false
	}
	u, err := url.Parse("https://" + h)
	return err == nil && u.Host == h && u.Hostname() != "" && u.User == nil && u.Path == ""
}

func pathOK(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "?#\r\n\t \x00")
}

// Validate checks what can be checked without a network.
func (s Spec) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("oauth2_manual_sites: every site needs a name")
	}
	if !s.IDP.hostOK() {
		return fmt.Errorf("oauth2_manual_sites %s: idp.host must be a host name such as accounts.google.com: no scheme, path, user or space. It is the only host a person is ever asked to open", s.Name)
	}
	for what, p := range map[string]string{"start_path": s.StartPath, "callback_path": s.CallbackPath, "probe.path": s.Probe.Path} {
		if p != "" && !pathOK(p) {
			return fmt.Errorf("oauth2_manual_sites %s: %s must start with / and hold no query, fragment or space", s.Name, what)
		}
	}
	switch strings.ToUpper(s.Probe.Method) {
	case "", "GET", "POST":
	default:
		return fmt.Errorf("oauth2_manual_sites %s: probe.method must be GET or POST: a probe never writes", s.Name)
	}
	if s.Probe.ExpectStatus != 0 && (s.Probe.ExpectStatus < 100 || s.Probe.ExpectStatus > 599) {
		return fmt.Errorf("oauth2_manual_sites %s: probe.expect_status must be an HTTP status (100 to 599)", s.Name)
	}
	if !s.CSRF.isZero() {
		if err := proxy.ValidateCSRF(&site.CSRFRule{Header: s.CSRF.Header, Cookies: s.CSRF.Cookies, Prime: s.CSRF.Prime}); err != nil {
			return fmt.Errorf("oauth2_manual_sites %s: csrf: %w", s.Name, err)
		}
	}
	return nil
}

func (s Spec) startPath() string {
	if s.StartPath == "" {
		return "/"
	}
	return s.StartPath
}

func (s Spec) probeMethod() string {
	if s.Probe.Method == "" {
		return "GET"
	}
	return strings.ToUpper(s.Probe.Method)
}
