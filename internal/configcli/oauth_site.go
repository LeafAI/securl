package configcli

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/configedit"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
)

const otherChoice = "other"

// siteOAuth adds a site that is signed in to at a provider the person opens in their own browser (oauth2_manual_sites), from answers,
// so that no YAML has to be written. It asks as little as it can: the address, the app, the provider and a name. A built-in app and
// provider give the rest, and the file gets only what was chosen. For an app or a provider that is not built in it asks for what the
// table would have given.
func siteOAuth(env Env, args []string) error {
	p := prompter(env)
	ed, err := openEditor(env)
	if err != nil {
		return err
	}
	raw := ""
	if len(args) > 0 {
		raw = args[0]
	}
	if raw == "" {
		if raw, err = p.Require("Website address (e.g. https://docs.corp.example)", "", validURL); err != nil {
			return err
		}
	}
	u, err := parseSiteURL(raw)
	if err != nil {
		return err
	}
	p.Say("No password is typed into securl for this site: you open an address at the provider in your own browser, sign in there, and")
	p.Say("paste back the address your browser ends on.\n")
	spec, err := askOAuthSpec(p, u)
	if err != nil {
		return err
	}
	resolved, err := oauth2manual.Resolve(spec)
	if err != nil {
		return err
	}
	if err := resolved.Validate(); err != nil {
		return err
	}
	replaced := hasOAuthSite(ed, spec.Name)
	if err := ed.SetOAuth2ManualSite(spec); err != nil {
		return err
	}
	if err := offerProviderHost(p, ed, resolved.IDP.Host); err != nil {
		return err
	}
	if err := commit(env, ed); err != nil {
		return err
	}
	if replaced {
		p.Say("(a site named %q was already there and has been replaced)", spec.Name)
	}
	p.Say("\nPeople are asked to open an address at %s, and nowhere else.", resolved.IDP.Host)
	sayUnlockFactor(env, p, ed)
	p.Say("Check what securl will do with this site (no credentials, nobody is asked): securl doctor -site %s", u.Scheme+"://"+u.Host)
	return nil
}

func hasOAuthSite(ed *configedit.Editor, name string) bool {
	cfg, err := parseEditor(ed)
	if err != nil {
		return false
	}
	for _, s := range cfg.OAuth2ManualSites {
		if s.Name == name {
			return true
		}
	}
	return false
}

// askOAuthSpec asks for the spec: the app and the provider from the table when they are in it, and the values themselves when not.
func askOAuthSpec(p *Prompter, u *url.URL) (oauth2manual.Spec, error) {
	var spec oauth2manual.Spec
	spec.MatchHost = u.Hostname()
	apps := append(oauth2manual.Apps(), otherChoice)
	app, err := p.Choose("Which application is it?", apps, apps[0])
	if err != nil {
		return spec, err
	}
	if app != otherChoice {
		spec.App = app
		providers := append(oauth2manual.Providers(app), otherChoice)
		def := providers[0]
		prov, err := p.Choose("Which provider does it sign you in with?", providers, def)
		if err != nil {
			return spec, err
		}
		if prov != otherChoice {
			spec.Provider = prov
		}
	}
	defName := firstLabel(u.Hostname())
	if spec.Name, err = p.Require("Name for this site", defName, validOAuthName); err != nil {
		return spec, err
	}
	if spec.Provider != "" {
		return spec, nil
	}
	return askWhatTheTableWouldGive(p, spec)
}

// askWhatTheTableWouldGive asks for the values a built-in app and provider would have filled in.
func askWhatTheTableWouldGive(p *Prompter, spec oauth2manual.Spec) (oauth2manual.Spec, error) {
	var err error
	if spec.StartPath, err = p.Require("Where does the site start a sign-in? (a path, e.g. /auth/google)", "/", validPath); err != nil {
		return spec, err
	}
	if spec.IDP.Host, err = p.Require("The provider's host (e.g. accounts.google.com): the only host you will be asked to open", "", validProviderHost); err != nil {
		return spec, err
	}
	if spec.App != "" {
		return spec, nil // the app gives the callback path and the probe
	}
	if spec.CallbackPath, err = p.Ask("The path the provider sends the browser back to (Enter: whatever the site's own request says)", "", validOptionalPath); err != nil {
		return spec, err
	}
	if spec.Probe.Path, err = p.Ask("A path to check a session with (Enter: the front page)", "", validOptionalPath); err != nil {
		return spec, err
	}
	if spec.Probe.Method, err = p.Choose("Method for that check (it never writes)", []string{"GET", "POST"}, "GET"); err != nil {
		return spec, err
	}
	if spec.Probe.Method == "GET" {
		spec.Probe.Method = "" // the default: not written
	}
	var status string
	if status, err = p.Ask("Status that means the session is good (Enter: any 2xx)", "", validOptionalStatus); err != nil {
		return spec, err
	}
	if status != "" {
		fmt.Sscanf(status, "%d", &spec.Probe.ExpectStatus)
	}
	return spec, nil
}

func firstLabel(host string) string {
	label := strings.ToLower(strings.SplitN(host, ".", 2)[0])
	if validName(label) == nil {
		return label
	}
	return ""
}

// validOAuthName is a name that a built-in driver does not have: a site of this kind replaces a driver of its name, and replacing a
// built-in one by accident would take a working site away.
func validOAuthName(v string) error {
	if err := validName(v); err != nil {
		return err
	}
	if isBuiltin(v) {
		return fmt.Errorf("%q is the name of a built-in driver; choose another name", v)
	}
	return nil
}

func validProviderHost(v string) error {
	if err := (oauth2manual.Spec{Name: "x", IDP: oauth2manual.IDP{Host: v}}).Validate(); err != nil {
		return errors.New("a host name such as accounts.google.com: no scheme, no path, no user, no space")
	}
	return nil
}

func validOptionalPath(v string) error {
	if v == "" {
		return nil
	}
	return validPath(v)
}

func validOptionalStatus(v string) error {
	if v == "" {
		return nil
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 100 || n > 599 || fmt.Sprint(n) != v {
		return errors.New("an HTTP status such as 200")
	}
	return nil
}

// offerProviderHost keeps an existing allow-list working for the provider the person will be asked to open: oauth2_manual_sites
// requires it to be in security.allowed_hosts when that is set, and a site that the config would refuse is not saved.
func offerProviderHost(p *Prompter, ed *configedit.Editor, host string) error {
	cur, ok, _ := ed.Get("security.allowed_hosts")
	if !ok || cur == "" {
		return nil
	}
	cfg, err := parseEditor(ed)
	if err != nil {
		return err
	}
	if hostListed(cfg, host) {
		return nil
	}
	yes, err := p.Confirm(fmt.Sprintf("security.allowed_hosts is set and does not include the provider's host %s, which a person is asked to open. Add it?", host), true)
	if err != nil {
		return err
	}
	if !yes {
		return fmt.Errorf("the provider's host %s must be in security.allowed_hosts for this site; nothing was saved", host)
	}
	return ed.Set("security.allowed_hosts", cur+","+host)
}

// hostListed applies security.allowed_hosts to the provider's host the way the tools do (an empty list allows every host).
func hostListed(cfg *config.Config, host string) bool {
	return mcpserver.HostAllowed(cfg, &url.URL{Scheme: "https", Host: host})
}

// sayUnlockFactor says whether security.link_totp is on, because without it the link for this kind of site is not made.
func sayUnlockFactor(env Env, p *Prompter, ed *configedit.Editor) {
	cfg, err := parseEditor(ed)
	if err != nil || cfg.Security.LinkTOTP.Enabled {
		return
	}
	p.Say("\nThis kind of site needs the unlock code: security.link_totp is off, so no link is made until it is on (the address would be in the")
	p.Say("message in the clear). Switch it on with:   securl config totp init link")
}
