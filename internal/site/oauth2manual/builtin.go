package oauth2manual

import (
	"fmt"
	"sort"
	"strings"
)

// What securl knows about applications whose sign-in this driver can do, and about the identity providers they use. It is a table of
// values that were checked, each against the application's own source or an answer from a live site, and the tests hold every one.
// Nothing is in it that was not checked. A provider whose host depends on how the application is deployed (an OIDC provider) or that
// was not seen is not in it, and the owner gives idp.host themselves: a wrong host here would be a host that a person is told to open.
//
// A site names an app and a provider (oauth2_manual_sites: app, provider) and gets the rest filled in; anything the owner writes beats
// the table, field by field.

// appPreset is what an application needs whatever the provider.
type appPreset struct {
	// startPath is the path that starts a sign-in at a provider, given the provider's id as the application names it.
	startPath func(provider string) string
	// callbackPath is the path the provider sends the browser back to.
	callbackPath func(provider string) string
	// probe checks a session with a request that can never change anything.
	probe Probe
	// csrf is how the application wants the token of a write; the zero value is an application that wants none.
	csrf CSRF
	// providers are the identity providers whose host was checked, by the application's own id for them, with that host.
	providers map[string]string
}

// builtin is the table. Keep each entry's evidence next to it.
var builtin = map[string]appPreset{
	// Outline (getoutline.com), read from its source (plugins/<id>/server/auth/<id>.ts, server/routes/api/auth/auth.ts):
	//   - a sign-in starts at GET /auth/<id> and the provider sends the browser back to /auth/<id>.callback;
	//   - POST /api/auth.info answers who the session is, and is a read, so it needs no CSRF token (server/middlewares/csrf.ts skips
	//     the routes a read scope can reach). Every call of Outline's API is a POST;
	//   - a write made with the session cookie needs x-csrf-token equal to the csrf cookie (server/middlewares/csrf.ts verifyCSRFToken),
	//     which is __Host-csrfToken on https and csrfToken on http (shared/constants.ts CSRF, server/utils/csrf.ts getCookieName), is not
	//     HttpOnly, and is issued on any request that is not under /api and is a GET (attachCSRFToken, in server/services/web.ts);
	//   - google: accounts.google.com, seen on a live Outline (302 to https://accounts.google.com/o/oauth2/v2/auth, a CSRF cookie
	//     named oauth_csrf, no PKCE);
	//   - discord: discord.com, written in the source as https://discord.com/api/oauth2/authorize. Not seen on a live site.
	// Not in the table, on purpose: slack, azure (the host depends on the library and the tenant), github (its source was not read), and
	// oidc (the provider is the deployment's own: give idp.host).
	"outline": {
		startPath:    func(p string) string { return "/auth/" + p },
		callbackPath: func(p string) string { return "/auth/" + p + ".callback" },
		probe:        Probe{Path: "/api/auth.info", Method: "POST", ExpectStatus: 200},
		csrf:         CSRF{Header: "x-csrf-token", Cookies: []string{"__Host-csrfToken", "csrfToken"}, Prime: "/"},
		providers: map[string]string{
			"google":  "accounts.google.com",
			"discord": "discord.com",
		},
	},
}

// Apps lists the applications securl knows, sorted. The slice is a copy.
func Apps() []string {
	out := make([]string, 0, len(builtin))
	for name := range builtin {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Providers lists the identity providers securl knows for an application, sorted, or nil for an application it does not know. The
// slice is a copy.
func Providers(app string) []string {
	a, ok := builtin[app]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(a.providers))
	for name := range a.providers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Resolve fills in a spec from the table: the start path, the callback path, the provider's host and the probe that its application
// and provider give, for each of them the owner did not write. What the owner wrote is never replaced. The spec that comes back stands
// on its own (it validates, and names no preset), so nothing after this needs the table. A spec with no app and no provider is
// returned as it is.
func Resolve(s Spec) (Spec, error) {
	out, _, err := ResolveReport(s)
	return out, err
}

// ResolveReport is Resolve, and also says which values it filled in (by their name in the file, with the value it gave), so that
// doctor can tell what securl chose for a person from what they wrote.
func ResolveReport(s Spec) (Spec, map[string]string, error) {
	filled := map[string]string{}
	if s.App == "" && s.Provider == "" {
		return s, filled, nil
	}
	if s.App == "" {
		return Spec{}, nil, fmt.Errorf("oauth2_manual_sites %s: provider %q is a provider of an app: name the app too (known apps: %s)", s.Name, s.Provider, strings.Join(Apps(), ", "))
	}
	app, ok := builtin[s.App]
	if !ok {
		return Spec{}, nil, fmt.Errorf("oauth2_manual_sites %s: securl does not know the app %q (known apps: %s); leave app out and give start_path and idp.host", s.Name, s.App, strings.Join(Apps(), ", "))
	}
	out := s
	out.App, out.Provider = "", ""
	put := func(name string, dst *string, v string) {
		if *dst == "" {
			*dst = v
			filled[name] = v
		}
	}
	if s.Provider != "" {
		host, known := app.providers[s.Provider]
		if !known {
			return Spec{}, nil, fmt.Errorf("oauth2_manual_sites %s: securl does not know %q as a provider of %s (known: %s); give idp.host, and start_path if it differs", s.Name, s.Provider, s.App, strings.Join(Providers(s.App), ", "))
		}
		put("start_path", &out.StartPath, app.startPath(s.Provider))
		put("callback_path", &out.CallbackPath, app.callbackPath(s.Provider))
		put("idp.host", &out.IDP.Host, host)
	} else if s.IDP.Host == "" {
		return Spec{}, nil, fmt.Errorf("oauth2_manual_sites %s: %s needs a provider (known: %s) or idp.host", s.Name, s.App, strings.Join(Providers(s.App), ", "))
	}
	put("csrf.header", &out.CSRF.Header, app.csrf.Header)
	if len(out.CSRF.Cookies) == 0 && len(app.csrf.Cookies) > 0 {
		out.CSRF.Cookies = append([]string(nil), app.csrf.Cookies...)
		filled["csrf.cookies"] = strings.Join(app.csrf.Cookies, ", ")
	}
	put("csrf.prime", &out.CSRF.Prime, app.csrf.Prime)
	put("probe.path", &out.Probe.Path, app.probe.Path)
	put("probe.method", &out.Probe.Method, app.probe.Method)
	if out.Probe.ExpectStatus == 0 {
		out.Probe.ExpectStatus = app.probe.ExpectStatus
		filled["probe.expect_status"] = fmt.Sprint(app.probe.ExpectStatus)
	}
	return out, filled, nil
}
