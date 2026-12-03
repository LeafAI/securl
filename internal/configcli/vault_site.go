package configcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/configedit"
	"github.com/LeafAI/securl/internal/mcpserver"
)

// vaultFlags are the answers that can be given instead of asked. There is no flag for a password or a token of any kind: a person types
// the LDAP account on the login page, and the token is made at login and never written down.
type vaultFlags struct {
	scripted                                         bool
	rawURL, name, environment, paths, mount, ns, max string
	allowWrites, yesWrites, allowDynamic             bool
}

func parseVaultFlags(args []string) (vaultFlags, error) {
	var f vaultFlags
	fs := flag.NewFlagSet("site vault", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.rawURL, "url", "", "")
	fs.StringVar(&f.name, "name", "", "")
	fs.StringVar(&f.environment, "environment", "", "")
	fs.StringVar(&f.paths, "paths", "", "")
	fs.StringVar(&f.mount, "auth-mount", "", "")
	fs.StringVar(&f.ns, "namespace", "", "")
	fs.StringVar(&f.max, "max-session", "", "")
	fs.BoolVar(&f.allowWrites, "allow-writes", false, "")
	fs.BoolVar(&f.yesWrites, "yes-allow-writes", false, "")
	fs.BoolVar(&f.allowDynamic, "allow-dynamic-credentials", false, "")
	if err := fs.Parse(args); err != nil {
		return f, fmt.Errorf("%s (flags: --url --name --environment --paths --auth-mount --namespace --max-session --allow-writes --yes-allow-writes --allow-dynamic-credentials; a password or a token is never given here: a person types the LDAP account when an agent opens a session)", flagProblem(err))
	}
	if fs.NArg() > 0 {
		return f, fmt.Errorf("unexpected argument %q (give values with flags, or none to be asked)", fs.Arg(0))
	}
	fs.Visit(func(*flag.Flag) { f.scripted = true })
	return f, nil
}

// siteVault adds a Vault (vault_sites) from answers or flags, so that no YAML has to be written. It asks for the address, the name, the
// environment and the paths an agent may reach, and for nothing it can leave to a default. What it writes is only what was chosen.
func siteVault(env Env, args []string) error {
	f, err := parseVaultFlags(args)
	if err != nil {
		return err
	}
	p := prompter(env)
	ed, err := openEditor(env)
	if err != nil {
		return err
	}
	v, u, err := askVaultSite(p, f)
	if err != nil {
		return err
	}
	// A site that cannot work is refused three times over, each alone enough: at the question (validVaultName, validVaultPaths), here with
	// the loader's own rules, and in commit, which checks the whole file before it is saved. The three are kept so that a change to one
	// of them cannot leave a file that will not load; the tests hold what is left in the file, not which of the three said no.
	if err := (&config.Config{VaultSites: []config.VaultSite{v}}).Validate(); err != nil {
		return err
	}
	if err := offerVaultHost(p, ed, v.MatchHost, f.scripted); err != nil {
		return err
	}
	replaced := hasVaultSite(ed, v.Name)
	if err := ed.SetVaultSite(v); err != nil {
		return err
	}
	if err := commit(env, ed); err != nil {
		return err
	}
	sayVaultSite(p, v, u, replaced)
	return nil
}

func askVaultSite(p *Prompter, f vaultFlags) (config.VaultSite, *url.URL, error) {
	var v config.VaultSite
	raw := f.rawURL
	var err error
	if raw == "" {
		if f.scripted {
			return v, nil, errors.New("--url is required")
		}
		if raw, err = p.Require("Vault address (e.g. https://vault.dev.corp.example:8200)", "", validURL); err != nil {
			return v, nil, err
		}
	}
	u, err := parseVaultURL(raw)
	if err != nil {
		return v, nil, err
	}
	v.MatchHost = u.Hostname()
	if v.Name, err = valueOrAsk(p, f.scripted, f.name, "Name for this site", "vault-"+firstLabelAfter(u.Hostname()), validVaultName); err != nil {
		return v, nil, err
	}
	if v.Environment, err = askVaultEnvironment(p, f); err != nil {
		return v, nil, err
	}
	paths, err := valueOrAsk(p, f.scripted, f.paths, "Paths an agent may reach, separated by commas (e.g. secret/data/app, secret/metadata/app)", "", validVaultPaths(f.allowDynamic))
	if err != nil {
		return v, nil, err
	}
	v.AllowedPaths = splitList(paths)
	v.AuthMount, v.Namespace = f.mount, f.ns
	v.AllowDynamicCredentials = f.allowDynamic
	if f.max != "" {
		if v.MaxSession, err = time.ParseDuration(f.max); err != nil || v.MaxSession <= 0 {
			return v, nil, errors.New("--max-session: a length of time such as 4h or 90m")
		}
	}
	if v.AllowWrites, err = askVaultWrites(p, f); err != nil {
		return v, nil, err
	}
	return v, u, nil
}

func valueOrAsk(p *Prompter, scripted bool, given, label, def string, validate func(string) error) (string, error) {
	if given != "" {
		if err := validate(given); err != nil {
			return "", fmt.Errorf("%s: %w", strings.ToLower(strings.SplitN(label, " (", 2)[0]), err)
		}
		return given, nil
	}
	if scripted {
		if def != "" && validate(def) == nil && !strings.HasPrefix(label, "Paths") {
			return def, nil
		}
		return "", fmt.Errorf("%s is required", strings.ToLower(strings.SplitN(label, " (", 2)[0]))
	}
	return p.Require(label, def, validate)
}

func askVaultEnvironment(p *Prompter, f vaultFlags) (string, error) {
	if f.environment != "" {
		return f.environment, nil
	}
	if f.scripted {
		return "", errors.New("--environment is required: dev, test or staging")
	}
	return p.Choose("Which environment is it? (production is not offered: use Archery or the vault's own tools there)", []string{"dev", "test", "staging"}, "dev")
}

// askVaultWrites is a decision about risk, so it is confirmed, and a script has to say so on purpose, as for a database.
func askVaultWrites(p *Prompter, f vaultFlags) (bool, error) {
	if f.scripted {
		// The refusal above leaves two cases that reach the return: both flags, or --allow-writes not given. In both, the answer is
		// --allow-writes; "&& yes" states the rule at the place that grants it, so that a change to the refusal cannot grant writes alone.
		if f.allowWrites && !f.yesWrites {
			return false, errors.New("--allow-writes lets an agent change secrets in the listed paths: add --yes-allow-writes to say that is intended")
		}
		return f.allowWrites && f.yesWrites, nil
	}
	want, err := p.Confirm("Let an agent also change secrets in those paths? (Default no: it can only read.)", false)
	if err != nil || !want {
		return false, err
	}
	return p.Confirm("An agent will be able to create, change and delete secrets in those paths. Allow it?", false)
}

func parseVaultURL(raw string) (*url.URL, error) {
	u, err := parseSiteURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, errors.New("a Vault is reached over https only: an LDAP password and a token must not cross the network in the clear")
	}
	if p := strings.Trim(u.Path, "/"); p != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("give the address of the Vault without a path: https://vault.dev.corp.example:8200")
	}
	return u, nil
}

func validVaultName(v string) error {
	if err := (config.VaultSite{Name: v, MatchHost: "h.example", Environment: "dev", AllowedPaths: []string{"secret/data/x"}}).Check(); err != nil {
		return errors.New("1-64 letters, digits, '.', '_' or '-', and not the name of a built-in driver or another site")
	}
	if isBuiltin(v) {
		return fmt.Errorf("%q is the name of a built-in driver; choose another name", v)
	}
	return nil
}

// validVaultPaths checks a list of paths as it is given, with the owner's choice about engines that make a credential on a read.
func validVaultPaths(allowDynamic bool) func(string) error {
	return func(v string) error {
		list := splitList(v)
		if len(list) == 0 {
			return errors.New("at least one path, such as secret/data/app")
		}
		return (config.VaultSite{Name: "x", MatchHost: "h.example", Environment: "dev", AllowedPaths: list, AllowDynamicCredentials: allowDynamic}).Check()
	}
}

func firstLabelAfter(host string) string {
	l := firstLabel(host)
	if l == "" || l == "vault" {
		parts := strings.Split(host, ".")
		if len(parts) > 1 {
			return strings.ToLower(parts[1])
		}
		return "site"
	}
	return l
}

// offerVaultHost keeps an existing allow-list working for the host a person types a password for: vault_sites requires it to be in
// security.allowed_hosts when that is set. A person is asked; a script is told, and nothing is widened for it.
func offerVaultHost(p *Prompter, ed *configedit.Editor, host string, scripted bool) error {
	cur, ok, _ := ed.Get("security.allowed_hosts")
	if !ok || cur == "" {
		return nil
	}
	cfg, err := parseEditor(ed)
	if err != nil {
		return err
	}
	if mcpserver.HostAllowed(cfg, &url.URL{Scheme: "https", Host: host}) {
		return nil
	}
	if scripted {
		return fmt.Errorf("%s is not in security.allowed_hosts; add it first (securl config set security.allowed_hosts ...): a script does not widen a security setting", host)
	}
	yes, err := p.Confirm(fmt.Sprintf("security.allowed_hosts is set and does not include %s, where a password is typed. Add it?", host), true)
	if err != nil {
		return err
	}
	if !yes {
		return fmt.Errorf("%s must be in security.allowed_hosts for this site; nothing was saved", host)
	}
	return ed.Set("security.allowed_hosts", cur+","+host)
}

func hasVaultSite(ed *configedit.Editor, name string) bool {
	cfg, err := parseEditor(ed)
	if err != nil {
		return false
	}
	_, ok := cfg.VaultSiteNamed(name)
	return ok
}

func sayVaultSite(p *Prompter, v config.VaultSite, u *url.URL, replaced bool) {
	if replaced {
		p.Say("(a site named %q was already there and has been replaced)", v.Name)
	}
	what := "read only"
	if v.AllowWrites {
		what = "read and change"
	}
	p.Say("\nSaved. When an agent opens a session for %s, a person types an LDAP account on the page; securl signs in to Vault with it.", u.Host)
	p.Say("An agent may then %s under: %s", what, strings.Join(v.AllowedPaths, ", "))
	p.Say("It never sees the token, and it cannot make a token or reach auth/, sys/, identity/ or cubbyhole/, whatever is listed.")
	p.Say("A session is kept for at most %s. Check the site (no credentials, nobody is asked): securl doctor -site %s", v.MaxSessionOrDefault(), u.Scheme+"://"+u.Host)
}
