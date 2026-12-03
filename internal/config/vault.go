package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/site/hcvault"
)

// VaultSite is a HashiCorp Vault that an agent may read secrets from, signed in to with a person's LDAP account. Only a Vault the
// owner has written down here is ever matched: nothing is recognised by its name, so that a production Vault is not taken for one.
//
// The environment is a label that stops a slip of the pen. securl cannot tell whether a host really is production; the policy that the
// person's account has in Vault is the boundary that holds, and AllowedPaths is a second one that securl adds in front of it.
//
// No password and no token is ever here: the person types the password on a page and the token is made at login and kept in memory.
type VaultSite struct {
	Name        string `yaml:"name"`
	MatchHost   string `yaml:"match_host"`
	Environment string `yaml:"environment"` // dev | test | staging; production is refused
	// AuthMount is where the LDAP method is enabled in Vault (default "ldap").
	AuthMount string `yaml:"auth_mount,omitempty"`
	// Namespace is the Vault Enterprise namespace, sent by securl on every request; an agent cannot choose one.
	Namespace string `yaml:"namespace,omitempty"`
	// AllowedPaths are the path prefixes under /v1/ that an agent may reach, on segment boundaries. It is required.
	AllowedPaths []string `yaml:"allowed_paths"`
	// AllowWrites lets an agent change things inside AllowedPaths. Off by default: reading is all that is allowed.
	AllowWrites bool `yaml:"allow_writes,omitempty"`
	// AllowDynamicCredentials lets AllowedPaths name an engine that makes a new credential on a read (database/creds, aws/creds).
	AllowDynamicCredentials bool `yaml:"allow_dynamic_credentials,omitempty"`
	// MaxSession is the longest securl keeps a session, whatever Vault's own lifetime for the token is (default 8h).
	MaxSession time.Duration `yaml:"max_session,omitempty"`
}

const (
	vaultDefaultMount   = "ldap"
	vaultDefaultSession = 8 * time.Hour
	vaultHardSession    = 24 * time.Hour
	vaultMaxPaths       = 64
	vaultMaxPathLen     = 200
)

var (
	vaultMountPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	vaultPathPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9_.@=+,-]+)*$`)
	vaultNSPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_/-]{0,127}$`)
)

// dynamicEngines are the mounts (by their usual names) whose read makes a new credential. They are not forbidden: the owner may list one,
// with allow_dynamic_credentials, and then means it.
var dynamicEngines = []string{"aws", "azure", "gcp", "database", "ssh", "pki", "transit", "totp", "consul", "nomad", "rabbitmq", "ad", "ldap", "kubernetes", "terraform", "openldap"}

// AuthMountOrDefault is the mount of the LDAP method.
func (v VaultSite) AuthMountOrDefault() string {
	if v.AuthMount == "" {
		return vaultDefaultMount
	}
	return v.AuthMount
}

// MaxSessionOrDefault is the longest a session is kept.
func (v VaultSite) MaxSessionOrDefault() time.Duration {
	if v.MaxSession == 0 {
		return vaultDefaultSession
	}
	return v.MaxSession
}

// Writable reports whether an agent may change things.
func (v VaultSite) Writable() bool { return v.AllowWrites }

// Policy is what an agent may do at this site.
func (v VaultSite) Policy() hcvault.Policy {
	return hcvault.Policy{Allowed: append([]string(nil), v.AllowedPaths...), Writes: v.AllowWrites}
}

// Check says whether one entry is valid by itself (what a command can ask before it saves one). A name that another site already has, and
// security.allowed_hosts, depend on the rest of the configuration and are checked when it is loaded.
func (v VaultSite) Check() error { return v.validate() }

func (v VaultSite) validate() error {
	if !dbNamePattern.MatchString(v.Name) {
		return fmt.Errorf("name %q: use 1-64 letters, digits, '.', '_' or '-'", v.Name)
	}
	if v.MatchHost == "" || !plainHost(v.MatchHost) {
		return fmt.Errorf("match_host %q: give a host name only, with no scheme, path, port or user", v.MatchHost)
	}
	if err := validateEnvironment(v.Environment); err != nil {
		return err
	}
	if v.AuthMount != "" && !vaultMountPattern.MatchString(v.AuthMount) {
		return fmt.Errorf("auth_mount %q: the name of the mount, with no slash: letters, digits, '_' or '-'", v.AuthMount)
	}
	if v.Namespace != "" && !vaultNSPattern.MatchString(v.Namespace) {
		return fmt.Errorf("namespace: letters, digits, '_', '-' and '/', at most 128")
	}
	if v.MaxSession < 0 || v.MaxSession > vaultHardSession {
		return fmt.Errorf("max_session %s: use up to %s", v.MaxSession, vaultHardSession)
	}
	return v.validatePaths()
}

func (v VaultSite) validatePaths() error {
	if len(v.AllowedPaths) == 0 {
		return fmt.Errorf("allowed_paths is required: list the mounts an agent may reach, such as secret/data/app")
	}
	if len(v.AllowedPaths) > vaultMaxPaths {
		return fmt.Errorf("allowed_paths: at most %d entries", vaultMaxPaths)
	}
	seen := map[string]bool{}
	for _, p := range v.AllowedPaths {
		if err := v.validatePath(p); err != nil {
			return err
		}
		if seen[p] {
			return fmt.Errorf("allowed_paths: %q is listed twice", p)
		}
		seen[p] = true
	}
	return nil
}

func (v VaultSite) validatePath(p string) error {
	if len(p) > vaultMaxPathLen {
		return fmt.Errorf("allowed_paths: an entry is longer than %d characters", vaultMaxPathLen)
	}
	if !vaultPathPattern.MatchString(p) {
		return fmt.Errorf("allowed_paths: %q is not a plain path under /v1/: letters, digits and '_.-' in segments, with no leading or trailing slash, glob, escape or '..'", clip(p))
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("allowed_paths: %q has a dot segment", clip(p))
		}
	}
	if first, _, _ := strings.Cut(p, "/"); strings.EqualFold(first, "v1") {
		return fmt.Errorf("allowed_paths: %q starts with v1/: write the path as it is under /v1/ (secret/data/app)", clip(p))
	}
	if refused, prefix := hcvault.RefusedPrefix(strings.ToLower(p)); refused {
		return fmt.Errorf("allowed_paths: %q is under %s/, which no list can open (it makes tokens, changes what is allowed, or is Vault's own)", clip(p), prefix)
	}
	if !v.AllowDynamicCredentials && isDynamic(p) {
		return fmt.Errorf("allowed_paths: %q looks like a secrets engine that makes a new credential on every read; set allow_dynamic_credentials: true if you mean it", clip(p))
	}
	return nil
}

func isDynamic(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	for _, d := range dynamicEngines {
		if first == d {
			return true
		}
	}
	return false
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// validateVaultSites checks the vault_sites entries. The host a password is typed for has to satisfy security.allowed_hosts when that
// list is set, as a site does, and a name may be used once, by no other kind of site and by no driver that is built in.
func (c *Config) validateVaultSites() error {
	seen := map[string]bool{}
	for _, s := range c.OAuth2Sites {
		seen[s.Name] = true
	}
	for _, s := range c.OAuth2ManualSites {
		seen[s.Name] = true
	}
	for _, s := range c.Sites {
		seen[s.Name] = true
	}
	for _, v := range c.VaultSites {
		if err := v.validate(); err != nil {
			return fmt.Errorf("vault_sites %s: %w", v.Name, err)
		}
		if seen[v.Name] || reservedSiteNames[v.Name] {
			return fmt.Errorf("vault_sites: %q is already the name of another site or driver", v.Name)
		}
		seen[v.Name] = true
		if !c.hostListed(v.MatchHost) {
			return fmt.Errorf("vault_sites %s: %s is not in security.allowed_hosts", v.Name, v.MatchHost)
		}
	}
	return nil
}

// reservedSiteNames are the drivers that securl itself provides: a configured site may not take one of their names, whichever packages a
// build happens to link.
var reservedSiteNames = map[string]bool{
	"archery": true, "gitlab": true, "jenkins": true, "kibana": true, "kubesphere": true, "nightingale": true, "skywalking": true,
	"database": true, "redis": true, "rocketmq": true, "telegram": true, "zulip": true, "dingtalk": true, "vault": true,
}

// VaultSiteNamed finds a vault_sites entry by its exact name.
func (c *Config) VaultSiteNamed(name string) (VaultSite, bool) {
	for _, v := range c.VaultSites {
		if v.Name == name {
			return v, true
		}
	}
	return VaultSite{}, false
}
