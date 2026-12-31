// Package config loads ~/.config/securl/config.yaml with environment overrides.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/LeafAI/securl/internal/seal"
	"github.com/LeafAI/securl/internal/site/generic"
	"github.com/LeafAI/securl/internal/site/oauth2flow"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
	"github.com/LeafAI/securl/internal/totp"
	"github.com/LeafAI/securl/internal/tunnel"
	"github.com/LeafAI/securl/internal/vault"
)

type Config struct {
	DingTalk DingTalk `yaml:"dingtalk"`
	Tunnel   Tunnel   `yaml:"tunnel"`
	Keys     Keys     `yaml:"keys"`
	Web      Web      `yaml:"web"`
	MCP      MCP      `yaml:"mcp"`
	Sessions Sessions `yaml:"sessions"`
	Security Security `yaml:"security"`
	Vault    Vault    `yaml:"vault"`
	Audit    Audit    `yaml:"audit"`
	Limits   Limits   `yaml:"limits"`
	// Aliases maps a hostname (or host:port) to a site driver name, for sites whose hostname does not
	// hint at the product, e.g. "es.corp.example": kibana.
	Aliases map[string]string `yaml:"aliases"`
	// SiteOptions passes driver-specific settings by driver name, e.g. kubesphere: {identity_provider: ldap}.
	SiteOptions map[string]map[string]string `yaml:"site_options"`
	// Roots maps a hostname (or host:port) to the full base URL of a site served under a path prefix,
	// e.g. "elk.corp.example": "https://elk.corp.example/kibana".
	Roots   map[string]string `yaml:"roots"`
	Archery Archery           `yaml:"archery"`
	// Sites defines extra websites with the declarative generic driver.
	Sites []generic.Spec `yaml:"sites"`
	// OAuth2Sites defines sites behind an OAuth 2.0 front (an AWS ALB OIDC action, a proxy) with GitLab as the identity provider.
	OAuth2Sites []oauth2flow.Spec `yaml:"oauth2_sites"`
	// OAuth2ManualSites defines sites whose sign-in is an OAuth 2.0 authorization-code flow that a person finishes in their own browser, at any
	// identity provider (Google, GitHub, a company's single sign-on): securl is shown the address the browser ended on, and plays it.
	OAuth2ManualSites []oauth2manual.Spec `yaml:"oauth2_manual_sites"`
	// Databases lists the PostgreSQL and MySQL databases an agent may run SQL against (non-production only).
	Databases []Database `yaml:"databases"`
	// Redis lists the Redis servers an agent may use, by name. Their passwords are typed on a page and kept in the vault.
	Redis []Redis `yaml:"redis"`
	// RocketMQ lists the RocketMQ clusters an agent may read messages from, by name and by topic. Their keys are typed on a page and
	// kept in the vault.
	RocketMQ []RocketMQ `yaml:"rocketmq"`
	// VaultSites lists the HashiCorp Vault servers (non-production only) an agent may read secrets from, signed in to with a person's LDAP
	// account. Only the paths the owner lists are reachable.
	VaultSites []VaultSite `yaml:"vault_sites"`
	// Telegram lists the bots, and the chats of each, that an agent may send to and read from.
	Telegram Telegram `yaml:"telegram"`
	// ZulipLinks selects a dedicated direct-message bot for protected links.
	ZulipLinks *ZulipLinks `yaml:"zulip_links,omitempty"`
	// Zulip lists the Zulip servers, and the channels of each, that an agent may send to and read from, as one bot of each. A bot's
	// API key is typed on a page and kept in the vault.
	Zulip  []Zulip `yaml:"zulip"`
	Daemon Daemon  `yaml:"daemon"`
	// Approver lets paired phones connect to the daemon.
	Approver Approver `yaml:"approver"`
	// Identity labels this securl instance in link messages, chat headers, and origin metadata
	// instead of the machine's OS hostname. Empty means os.Hostname().
	Identity string `yaml:"identity"`
	// Account labels the account in origin metadata instead of the OS username. Empty means user.Current().
	Account string `yaml:"account"`
	// HideAccount omits the account/user field from origin metadata and link footers.
	HideAccount bool `yaml:"hide_account"`
}

// Daemon configures `securl daemon`, the long-running process the command-line commands talk to.
type Daemon struct {
	// Socket is the Unix socket the daemon listens on and the commands connect to. The default is "securl.sock" in the
	// user's runtime directory, or in a private directory under the temporary one; the file is made for the owner alone.
	Socket string `yaml:"socket"`
}

// Approver lets phones with the Securl Approver app connect, through this computer's SSH server: its address as the phones see it, and
// the account and key that they use there. securl opens no port. The key can do nothing but reach securl: see `securl approver
// relay-key`, which makes it and prints the line for authorized_keys. Without this the app is reached by links and tunnels only.
type Approver struct {
	Address string `yaml:"address"` // host:port
	User    string `yaml:"user"`
	// Key is the file with the private key (default: approver-relay.key next to the config file).
	Key string `yaml:"key"`
	// HostKey is the server's ssh-ed25519 key, as in known_hosts without the name (default: read from SystemHostKey).
	HostKey string `yaml:"host_key"`
	// Dir is where the daemon and that account meet, in a place that both reach (default: /tmp/securl-approver-<user id>).
	Dir string `yaml:"dir"`
}

// SystemHostKey is where an SSH server has its public key.
const SystemHostKey = "/etc/ssh/ssh_host_ed25519_key.pub"

// On says whether phones connect.
func (a Approver) On() bool { return a != Approver{} }

var (
	sshUser   = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	plainPath = regexp.MustCompile(`^/[A-Za-z0-9/_.-]{1,80}$`) // it goes into authorized_keys, and a socket's path is short
)

// Validate checks what is set.
func (a Approver) Validate() error {
	if !a.On() {
		return nil
	}
	host, port, err := net.SplitHostPort(a.Address)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || host == "" || n < 1 || n > 65535 {
		return fmt.Errorf("approver.address: %q is not host:port", a.Address)
	}
	if !sshUser.MatchString(a.User) || a.User == "root" {
		return fmt.Errorf("approver.user: %q is not an account for this; make one that can do nothing else", a.User)
	}
	if a.Dir != "" && !plainPath.MatchString(a.Dir) {
		return fmt.Errorf("approver.dir: %q is not a short, plain, absolute path", a.Dir)
	}
	return nil
}

// Vault configures the encrypted store that holds every secret login keeps (logged-in sessions, TOTP secrets). It is
// locked whenever the process starts and opens for the vault passphrase.
type Vault struct {
	// Dir holds the vault files (default: "vault" next to the config file).
	Dir string `yaml:"dir"`
	// IdleLock locks the vault again after this long without use (default 0: it stays open until the process ends).
	IdleLock time.Duration `yaml:"idle_lock"`
	// UnlockTTL is how long the protected link that unlocks the vault stays valid (default 10 minutes).
	UnlockTTL time.Duration `yaml:"unlock_ttl"`
}

// Sessions is kept so that existing config files still load. Logins are always stored in the vault now: a session
// is a credential, and credentials live nowhere else.
type Sessions struct {
	// Persist is ignored: sessions are always kept in the vault.
	Persist bool `yaml:"persist"`
	// Dir is ignored; it only names where an older version kept sessions, so that they can be moved into the vault.
	Dir string `yaml:"dir"`
}

const DefaultCredentialAuthorizationTTL = 24 * time.Hour

type Security struct {
	// CredentialAuthorizationTTL is the fixed lifetime of each new remembered-credential grant.
	CredentialAuthorizationTTL time.Duration `yaml:"credential_authorization_ttl"`

	// AllowedHosts, when non-empty, restricts which sites the agent may log in to. Entries are
	// glob patterns matched against "host" and "host:port", e.g. "*.corp.example".
	AllowedHosts []string `yaml:"allowed_hosts"`
	// AllowLocalAddresses lets the agent reach this machine's own addresses (loopback, link-local, the cloud
	// metadata endpoint). Off by default: an agent-chosen URL must not become a way to probe local services.
	AllowLocalAddresses bool `yaml:"allow_local_addresses"`
	// AllowArcheryRequests lets the request tool talk to Archery. Off by default: Archery has its own tools, where a
	// change waits for a person's approval, is checked for DDL, notifies the approvers and counts against the limits.
	// Through the request tool an agent could post or approve a workflow itself and skip all of that.
	AllowArcheryRequests bool `yaml:"allow_archery_requests"`
	// LinkViaAgent, with no delivery bot configured, returns the login link to the agent in the tool result for the
	// agent to show the person, instead of failing for want of a robot. Off by default. A configured delivery bot always wins.
	// The cost, stated plainly: the person no longer reads a message that securl itself wrote, so what the agent says
	// about the link is not checked by anything (see docs/OPERATING.md).
	LinkViaAgent bool `yaml:"link_via_agent"`

	// LinkTOTP is the unlock factor, a long-period TOTP: with it on, the site, the tunnel address and the one-shot
	// password are encrypted in the protected link and the person types its code in the page to read them. The default
	// period is 10 minutes, the longest period that 1Password supports.
	LinkTOTP TOTP `yaml:"link_totp"`
	// SealTOTP is the sealing factor, a 30 second TOTP: the page seals what the person types with its code before
	// anything leaves the browser, and the server opens it with the code it computes itself.
	SealTOTP TOTP `yaml:"seal_totp"`
}

// TOTP configures one time-based code factor. Each factor has its own secret file, so one leak does not open both.
type TOTP struct {
	Enabled    bool          `yaml:"enabled"`
	Period     time.Duration `yaml:"period"`
	Digits     int           `yaml:"digits"`
	SecretFile string        `yaml:"secret_file"` // where an older version kept the secret; only read to move it into the vault
}

// On reports whether the factor is switched on.
func (t TOTP) On() bool { return t.Enabled }

// Validate checks both factors.
func (s Security) AuthorizationTTL() time.Duration {
	if s.CredentialAuthorizationTTL == 0 {
		return DefaultCredentialAuthorizationTTL
	}
	return s.CredentialAuthorizationTTL
}

func (s Security) Validate() error {
	if s.CredentialAuthorizationTTL < 0 {
		return fmt.Errorf("security.credential_authorization_ttl must be positive")
	}

	for name, t := range map[string]TOTP{"link_totp": s.LinkTOTP, "seal_totp": s.SealTOTP} {
		if !t.Enabled {
			continue
		}
		if _, err := totp.ParseSettings(t.Period, t.Digits); err != nil {
			return fmt.Errorf("security.%s: %w", name, err)
		}
	}
	if s.LinkTOTP.Enabled && s.SealTOTP.Enabled && filepath.Clean(s.LinkTOTP.SecretFile) == filepath.Clean(s.SealTOTP.SecretFile) {
		return fmt.Errorf("security: link_totp and seal_totp use the same secret file %s; give each its own, so that one leak does not open both", s.LinkTOTP.SecretFile)
	}
	return nil
}

// The vault entries that hold the two factors' secrets.
const (
	LinkSecretName = "totp/link"
	SealSecretName = "totp/seal"
)

// SecretReader is where the factors' secrets are read from: the vault.
type SecretReader interface {
	Get(name string) ([]byte, error)
}

// Sources loads the secrets of the factors that are switched on from the vault. A factor that is on but whose secret
// cannot be read (it is missing, unreadable, or the vault is locked) is an error: starting without it would silently drop
// the protection the person asked for. A secret left in the legacy secret_file is never used; it is not protected by the
// vault, and `securl vault init` moves it in.
func (s Security) Sources(secrets SecretReader) (link, seal *totp.Source, err error) {
	load := func(name, entry string, t TOTP) (*totp.Source, error) {
		if !t.Enabled {
			return nil, nil
		}
		st, err := totp.ParseSettings(t.Period, t.Digits)
		if err != nil {
			return nil, fmt.Errorf("security.%s: %w", name, err)
		}
		raw, err := secrets.Get(entry)
		if err != nil {
			if errors.Is(err, vault.ErrLocked) || errors.Is(err, vault.ErrNotInitialized) {
				return nil, fmt.Errorf("security.%s is on but its secret cannot be read: %w", name, err)
			}
			return nil, fmt.Errorf("security.%s is on but its secret is not in the vault (run `securl config totp init`): %w", name, err)
		}
		secret, err := totp.ParseSecret(string(raw))
		if err != nil {
			return nil, fmt.Errorf("security.%s is on but its secret in the vault is unusable: %w", name, err)
		}
		return &totp.Source{Secret: secret, Settings: st}, nil
	}
	if link, err = load("link_totp", LinkSecretName, s.LinkTOTP); err != nil {
		return nil, nil, err
	}
	if seal, err = load("seal_totp", SealSecretName, s.SealTOTP); err != nil {
		return nil, nil, err
	}
	return link, seal, nil
}

// Validate checks the settings that depend on one another.
func (c *Config) Validate() error {
	if err := c.Security.Validate(); err != nil {
		return err
	}
	if err := c.Approver.Validate(); err != nil {
		return err
	}
	if err := validateDatabases(c.Databases); err != nil {
		return err
	}
	if err := c.validateOAuth2Sites(); err != nil {
		return err
	}
	if err := c.validateOAuth2ManualSites(); err != nil {
		return err
	}
	if err := c.validateVaultSites(); err != nil {
		return err
	}
	if _, err := tunnel.ParseProxy(c.Tunnel.Proxy); err != nil {
		return fmt.Errorf("tunnel.proxy: %w", err)
	}
	if err := c.Telegram.validate(); err != nil {
		return err
	}
	if c.ZulipLinks != nil {
		if err := c.ZulipLinks.Validate(); err != nil {
			return err
		}
	}
	if err := validateZulip(c.Zulip); err != nil {
		return err
	}
	if err := validateRedis(c.Redis); err != nil {
		return err
	}
	if err := validateRocketMQ(c.RocketMQ); err != nil {
		return err
	}
	if err := validateDingTalkGroups(c.DingTalk.Groups); err != nil {
		return err
	}
	if t := c.Security.LinkTOTP; t.Enabled {
		windows := int((c.Web.TTL+t.Period-1)/t.Period) + 1 // every window the link's life can touch
		if windows > totp.MaxCandidates || windows > seal.MaxLinkSlots {
			return fmt.Errorf("security.link_totp: a %s period over a link that lives %s touches %d windows, more than the %d the link can carry; use a longer period", t.Period, c.Web.TTL, windows, min(totp.MaxCandidates, seal.MaxLinkSlots))
		}
	}
	return nil
}

// Audit controls the append-only activity log (JSON lines, metadata only, no secrets).
type Audit struct {
	// Enabled is on by default; set it to false to turn the log off.
	Enabled *bool  `yaml:"enabled"`
	File    string `yaml:"file"`
}

// On reports whether auditing is enabled (default true).
func (a Audit) On() bool { return a.Enabled == nil || *a.Enabled }

// Limits protects people from being flooded with login requests by an agent. Only requests that
// reach a human count; a cached session never does. A negative value switches a rule off.
type Limits struct {
	PerSite        int           `yaml:"per_site"`        // requests to humans per site per window (default 6)
	Total          int           `yaml:"total"`           // requests to humans overall per window (default 20)
	Window         time.Duration `yaml:"window"`          // default 1h
	RejectCooldown time.Duration `yaml:"reject_cooldown"` // refuse a site after the human rejected it (default 10m)
}

type MCP struct {
	// MaxBlockSeconds is how long blocking tools wait before returning a "pending" result.
	MaxBlockSeconds int `yaml:"max_block_seconds"`
}

type DingTalk struct {
	Webhook string   `yaml:"webhook"`
	Secret  string   `yaml:"secret"`
	Keyword string   `yaml:"keyword"` // required keyword of the robot's security settings, if any
	Mobiles []string `yaml:"at_mobiles"`
	// Groups are the groups an agent may speak in (dingtalk_send), each through a custom robot of its own whose webhook a person types
	// on a page. They have nothing to do with the robot above, which carries login links to the person.
	Groups []DingTalkGroup `yaml:"groups"`
}

type Tunnel struct {
	Order   []string      `yaml:"order"`
	Timeout time.Duration `yaml:"timeout"`
	// Proxy (http://host:port or socks5://host:port) carries the tunnels' ssh connections and the check that a tunnel works.
	Proxy  string           `yaml:"proxy"`
	Custom []CustomProvider `yaml:"providers"`
}

type CustomProvider struct {
	Name     string `yaml:"name"`
	Command  string `yaml:"command"`
	URL      string `yaml:"url"`
	URLRegex string `yaml:"url_regex"`
}

type Keys struct {
	Dir     string        `yaml:"dir"`
	MaxUses int           `yaml:"max_uses"`
	MaxAge  time.Duration `yaml:"max_age"`
}

type Web struct {
	PageURL string        `yaml:"page_url"`
	TTL     time.Duration `yaml:"ttl"`
}

type Archery struct {
	AllowDDL     *bool         `yaml:"allow_ddl"`
	WaitTimeout  time.Duration `yaml:"wait_timeout"`  // default approval timeout
	DefaultGroup string        `yaml:"default_group"` // resource group used when the tool call gives none
	PollInterval time.Duration `yaml:"poll_interval"`
}

// DDLAllowed reports whether DDL statements may be submitted (default true).
func (a Archery) DDLAllowed() bool { return a.AllowDDL == nil || *a.AllowDDL }

// appName is the name of the program, and of its directory under the user's config directory.
const appName = "securl"

// DefaultPath returns the default config file location.
func DefaultPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return "config.yaml"
	}
	return filepath.Join(d, appName, "config.yaml")
}

// Load reads path (a missing file is not an error), rejects unknown keys, applies defaults and env overrides.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := ParseStrict(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return Parse(b, filepath.Dir(path))
}

// Parse decodes YAML text (empty is fine), applies env overrides and defaults; dir is where relative
// defaults (keys/, sessions/) live.
func Parse(b []byte, dir string) (*Config, error) {
	c := &Config{}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, err
	}
	c.applyEnv()
	c.applyDefaults(dir)
	return c, nil
}

// The environment variables that override the file.
const (
	envWebhook     = "SECURL_DINGTALK_WEBHOOK"
	envSecret      = "SECURL_DINGTALK_SECRET"
	envTunnelOrder = "SECURL_TUNNEL_ORDER"
	envIdentity    = "SECURL_IDENTITY"
	envAccount     = "SECURL_ACCOUNT"
	envHideAccount = "SECURL_HIDE_ACCOUNT"
)

func (c *Config) applyEnv() {
	if v := os.Getenv(envWebhook); v != "" {
		c.DingTalk.Webhook = v
	}
	if v := os.Getenv(envSecret); v != "" {
		c.DingTalk.Secret = v
	}
	if v := os.Getenv(envTunnelOrder); v != "" {
		c.Tunnel.Order = strings.Split(v, ",")
	}
	if v := os.Getenv(envIdentity); v != "" {
		c.Identity = v
	}
	if v := os.Getenv(envAccount); v != "" {
		c.Account = v
	}
	if v := os.Getenv(envHideAccount); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.HideAccount = b
		}
	}
	c.applyTelegramEnv(os.Getenv)
}

func (t *TOTP) applyDefaults(period time.Duration, secretFile string) {
	if t.Period == 0 {
		t.Period = period
	}
	if t.Digits == 0 {
		t.Digits = 8
	}
	if t.SecretFile == "" {
		t.SecretFile = secretFile
	}
}

func (c *Config) applyDefaults(dir string) {
	if z := c.ZulipLinks; z != nil && z.APIKeyFile != "" && !filepath.IsAbs(z.APIKeyFile) {
		z.APIKeyFile = filepath.Join(dir, z.APIKeyFile)
	}
	if z := c.ZulipLinks; z != nil && z.Answers != nil {
		if z.Answers.APIKeyFile == "" {
			z.Answers.APIKeyFile = "zulip-answers.key"
		}
		if !filepath.IsAbs(z.Answers.APIKeyFile) {
			z.Answers.APIKeyFile = filepath.Join(dir, z.Answers.APIKeyFile)
		}
	}
	if len(c.Tunnel.Order) == 0 {
		c.Tunnel.Order = []string{"pinggy", "localhost.run", "serveo", "tunnl"}
	}
	if c.Tunnel.Timeout == 0 {
		c.Tunnel.Timeout = 20 * time.Second
	}
	if c.Keys.Dir == "" {
		c.Keys.Dir = filepath.Join(dir, "keys")
	}
	if c.Keys.MaxUses == 0 {
		c.Keys.MaxUses = 8
	}
	if c.Keys.MaxAge == 0 {
		c.Keys.MaxAge = 24 * time.Hour
	}
	if c.Sessions.Dir == "" {
		c.Sessions.Dir = filepath.Join(dir, "sessions")
	}
	if c.Vault.Dir == "" {
		c.Vault.Dir = filepath.Join(dir, "vault")
	}
	if c.Vault.UnlockTTL == 0 {
		c.Vault.UnlockTTL = 10 * time.Minute
	}
	if c.Approver.On() {
		if c.Approver.Key == "" {
			c.Approver.Key = filepath.Join(dir, "approver-relay.key")
		}
		if c.Approver.Dir == "" {
			c.Approver.Dir = fmt.Sprintf("/tmp/securl-approver-%d", os.Getuid())
		}
	}
	if c.Web.PageURL == "" {
		c.Web.PageURL = "https://leafai.github.io/securl/"
	}
	if c.Web.TTL == 0 {
		c.Web.TTL = 10 * time.Minute
	}
	c.Databases = applyDatabaseDefaults(c.Databases)
	if c.Security.CredentialAuthorizationTTL == 0 {
		c.Security.CredentialAuthorizationTTL = DefaultCredentialAuthorizationTTL
	}
	c.Security.LinkTOTP.applyDefaults(10*time.Minute, filepath.Join(dir, "totp", "link.secret"))
	c.Security.SealTOTP.applyDefaults(30*time.Second, filepath.Join(dir, "totp", "seal.secret"))
	if c.Audit.File == "" {
		c.Audit.File = filepath.Join(dir, "audit.jsonl")
	}
	if c.Limits.PerSite == 0 {
		c.Limits.PerSite = 6
	}
	if c.Limits.Total == 0 {
		c.Limits.Total = 20
	}
	if c.Limits.Window == 0 {
		c.Limits.Window = time.Hour
	}
	if c.Limits.RejectCooldown == 0 {
		c.Limits.RejectCooldown = 10 * time.Minute
	}
	if c.MCP.MaxBlockSeconds == 0 {
		c.MCP.MaxBlockSeconds = 50
	}
	if c.Archery.PollInterval == 0 {
		c.Archery.PollInterval = 5 * time.Second
	}
	if c.Archery.WaitTimeout == 0 {
		c.Archery.WaitTimeout = 30 * time.Minute
	}
}
