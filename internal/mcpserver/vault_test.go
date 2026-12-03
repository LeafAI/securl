package mcpserver_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/hcvault"
)

const vaultTok = "hvs.CAESIE2E-TOKEN-0123456789abcdefghijklmnopqrstuv"

// vaultUp is a Vault as the real one answered (see the driver's own fake): enough to log in, say who the token is, and serve one secret.
type vaultUp struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
	hdrs []http.Header
}

func newVaultUp(t *testing.T) *vaultUp {
	v := &vaultUp{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		v.mu.Lock()
		v.seen = append(v.seen, r.Method+" "+r.URL.Path)
		v.hdrs = append(v.hdrs, r.Header.Clone())
		v.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/auth/ldap/login/"):
			fmt.Fprintf(w, `{"auth":{"client_token":%q,"lease_duration":2764800,"policies":["default"]}}`, vaultTok)
		case r.Header.Get("X-Vault-Token") != vaultTok:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"errors":["permission denied"]}`)
		case r.URL.Path == "/v1/auth/token/lookup-self":
			fmt.Fprintf(w, `{"data":{"id":%q,"display_name":"ldap-alice"}}`, vaultTok)
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/app/"):
			fmt.Fprint(w, `{"data":{"data":{"user":"demo","pass":"s3cr3t-value"}}}`)
		case r.URL.Path == "/v1/auth/token/create":
			fmt.Fprintf(w, `{"auth":{"client_token":"hvs.A-NEW-TOKEN-THAT-WOULD-ESCAPE-0123456789"}}`)
		default:
			fmt.Fprint(w, `{"data":{"reached":"`+r.URL.Path+`"}}`)
		}
	})
	v.Server = httptest.NewTLSServer(mux)
	t.Cleanup(v.Close)
	return v
}

func (v *vaultUp) paths() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.seen...)
}

func (v *vaultUp) reached(path string) bool {
	for _, p := range v.paths() {
		if strings.HasSuffix(p, " "+path) {
			return true
		}
	}
	return false
}

func registerVault(t *testing.T, up *vaultUp, mut func(*hcvault.Spec)) {
	t.Helper()
	u, _ := url.Parse(up.URL)
	spec := hcvault.Spec{Name: "vault-test", MatchHost: u.Hostname(), Policy: hcvault.Policy{Allowed: []string{"secret/data/app", "secret/metadata/app"}}}
	if mut != nil {
		mut(&spec)
	}
	d, err := hcvault.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	site.Replace(d)
	t.Cleanup(func() { site.Replace(gaDriver{}) })
}

func vaultReq(t *testing.T, e *env, up *vaultUp, method, path string, extra map[string]any) (map[string]any, bool) {
	t.Helper()
	args := map[string]any{"url": up.URL, "method": method, "path": path}
	for k, v := range extra {
		args[k] = v
	}
	return e.call(t, "request", args)
}

func setupVault(t *testing.T, up *vaultUp, mut func(*hcvault.Spec)) *env {
	t.Helper()
	registerVault(t, up, mut)
	var dir string
	e := setupWithClient(t, up.Client(), func(c *config.Config) { dir = c.Vault.Dir })
	u, _ := url.Parse(up.URL)
	enrolAsDriver(t, &gaSite{Server: up.Server}, false, dir, vaultDriverFor(t, u))
	// The first request signs in (securl's own call, made with the saved credentials, not an agent's); do it here so that what a test
	// counts afterwards is only what an agent asked for.
	if out, bad := vaultReq(t, e, up, "GET", "/v1/auth/token/lookup-self", nil); bad {
		t.Fatalf("the first request: %v", out)
	}
	return e
}

func vaultDriverFor(t *testing.T, u *url.URL) site.Driver {
	t.Helper()
	d, err := site.Resolve("vault-test", u)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAnAgentReadsASecretInsideTheListAndNeverSeesTheToken(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", nil)
	if bad || !strings.Contains(fmt.Sprint(out["body"]), "s3cr3t-value") {
		t.Fatalf("the read: %v", out)
	}
	if strings.Contains(fmt.Sprint(out), vaultTok) {
		t.Errorf("the agent was shown the token: %v", out)
	}
	last := up.hdrs[len(up.hdrs)-1]
	if last.Get("X-Vault-Token") != vaultTok {
		t.Errorf("the token was not sent: %v", last)
	}
}

func TestTheTokenIsScrubbedEvenWhenVaultEchoesItBack(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	out, bad := vaultReq(t, e, up, "GET", "/v1/auth/token/lookup-self", nil)
	if bad {
		t.Fatalf("the helper: %v", out)
	}
	if strings.Contains(fmt.Sprint(out), vaultTok) {
		t.Errorf("lookup-self answers with the token's own value, and the agent was shown it: %v", out)
	}
	if !strings.Contains(fmt.Sprint(out["body"]), "ldap-alice") {
		t.Errorf("the rest of the answer should survive: %v", out["body"])
	}
}

func TestARequestOutsideTheListIsRefusedBeforeItIsSent(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	before := len(up.paths())
	for _, path := range []string{"/v1/secret/data/other", "/v1/sys/mounts", "/v1/auth/token/create", "/v1/identity/entity", "/v1/cubbyhole/x", "/v1/secret/data/app/../x"} {
		out, bad := vaultReq(t, e, up, "GET", path, nil)
		if !bad || out["code"] != "invalid_argument" {
			t.Errorf("%s: %v", path, out)
		}
	}
	if got := len(up.paths()); got != before {
		t.Errorf("%d requests reached Vault for paths that are outside the list: %v", got-before, up.paths()[before:])
	}
}

func TestAWriteIsRefusedUnlessTheOwnerTurnedWritesOn(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	before := len(up.paths())
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if out, bad := vaultReq(t, e, up, m, "/v1/secret/data/app/demo", map[string]any{"json": map[string]any{"data": map[string]any{"a": "b"}}}); !bad || out["code"] != "invalid_argument" {
			t.Errorf("%s: %v", m, out)
		}
	}
	if len(up.paths()) != before {
		t.Error("a write reached Vault")
	}
	up2 := newVaultUp(t)
	e2 := setupVault(t, up2, func(s *hcvault.Spec) { s.Policy.Writes = true })
	if out, bad := vaultReq(t, e2, up2, "POST", "/v1/secret/data/app/demo", map[string]any{"json": map[string]any{"data": map[string]any{"a": "b"}}}); bad {
		t.Errorf("writes on: %v", out)
	}
	if out, bad := vaultReq(t, e2, up2, "POST", "/v1/secret/data/other", map[string]any{"json": map[string]any{}}); !bad {
		t.Errorf("writes on must not widen the list: %v", out)
	}
}

func TestAnAgentCannotWrapAnAnswerOrChangeTheNamespace(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	before := len(up.paths())
	if out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", map[string]any{"headers": map[string]any{"X-Vault-Wrap-TTL": "60"}}); !bad || out["code"] != "invalid_argument" {
		t.Errorf("wrap header: %v", out)
	}
	if out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", map[string]any{"query": map[string]any{"wrap-ttl": "60"}}); !bad || out["code"] != "invalid_argument" {
		t.Errorf("wrap query: %v", out)
	}
	if out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", map[string]any{"headers": map[string]any{"X-Vault-Namespace": "other"}}); !bad {
		t.Errorf("namespace header: %v", out)
	}
	if out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", map[string]any{"headers": map[string]any{"X-Vault-Token": "hvs.mine"}}); !bad {
		t.Errorf("token header: %v", out)
	}
	if len(up.paths()) != before {
		t.Error("one of them reached Vault")
	}
}

// A site that redirects an allowed path to one that is not must not be a way past the list.
func TestARedirectOutOfTheListIsNotFollowed(t *testing.T) {
	up := newVaultUp(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.seen = append(up.seen, r.Method+" "+r.URL.Path)
		up.mu.Unlock()
		if r.URL.Path == "/v1/secret/data/app/go" {
			http.Redirect(w, r, "/v1/auth/token/create", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, `{"auth":{"client_token":"`+vaultTok+`","lease_duration":3600}}`)
	})
	up.Config.Handler = mux
	e := setupVault(t, up, nil)
	out, bad := vaultReq(t, e, up, "GET", "/v1/secret/data/app/go", map[string]any{"follow_redirects": true})
	if !bad || out["code"] != "invalid_argument" {
		t.Errorf("the redirect was followed: %v", out)
	}
	if up.reached("/v1/auth/token/create") {
		t.Error("the redirected request reached Vault")
	}
}

func TestTheSiteIsListedAndTheAuditSaysOnlyWhatWasAsked(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	vaultReq(t, e, up, "GET", "/v1/secret/data/app/demo", nil)
	vaultReq(t, e, up, "GET", "/v1/sys/mounts", nil)
	var asked, refused int
	for _, ev := range readAudit(t, e.auditFile) {
		if ev.Event != "request" {
			continue
		}
		if strings.Contains(ev.Path, "s3cr3t") || strings.Contains(ev.Path, vaultTok) {
			t.Errorf("the audit holds a value: %+v", ev)
		}
		switch ev.Result {
		case "", "ok":
			asked++
		case "invalid_argument":
			refused++
		}
	}
	if asked < 1 || refused < 1 {
		t.Errorf("the audit has %d requests that went and %d that were refused", asked, refused)
	}
	raw, _ := json.Marshal(readAudit(t, e.auditFile))
	if strings.Contains(string(raw), vaultTok) || strings.Contains(string(raw), "s3cr3t-value") {
		t.Error("the audit log holds the token or the secret")
	}
	_ = mcpserver.Options{}
}

// A vault_sites entry of the configuration is a working site in the real server: it is registered as a driver at start, matched by its
// host, and listed with the login it needs.
func TestAVaultSiteOfTheConfigurationIsADriverAndIsListed(t *testing.T) {
	cfg := &config.Config{VaultSites: []config.VaultSite{{Name: "vault-dev", MatchHost: "vault.dev.corp.example", Environment: "dev",
		AllowedPaths: []string{"secret/data/app"}}}}
	if err := mcpserver.RegisterConfigSites(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { site.Replace(gaDriver{}) })
	u, _ := url.Parse("https://vault.dev.corp.example:8200")
	d, err := site.Resolve("", u)
	if err != nil || d.Name() != "vault-dev" {
		t.Fatalf("resolve by host: %v %v", d, err)
	}
	if _, ok := d.(site.RequestGuard); !ok {
		t.Error("the driver has no guard")
	}
	other, _ := url.Parse("https://vault.prod.corp.example")
	if d2, err := site.Resolve("", other); err == nil && d2.Name() == "vault-dev" {
		t.Error("another host was taken for the site")
	}
}

func TestSiteListDescribesAVaultSiteAsAPasswordLogin(t *testing.T) {
	up := newVaultUp(t)
	e := setupWithClient(t, up.Client(), func(c *config.Config) {
		c.VaultSites = []config.VaultSite{{Name: "vault-test", MatchHost: "x.example", Environment: "dev", AllowedPaths: []string{"secret/data/app"}}}
	})
	t.Cleanup(func() { site.Replace(gaDriver{}) })
	sites, bad := e.call(t, "site_list", nil)
	if bad {
		t.Fatal(sites)
	}
	var found bool
	for _, s := range sites["sites"].([]any) {
		m := s.(map[string]any)
		if m["name"] != "vault-test" {
			continue
		}
		found = true
		if m["auth"] != "bearer" || m["needs_login"] != true || m["source"] != "config" || fmt.Sprint(m["rounds"]) != "[login]" {
			t.Errorf("the vault site is described as %v", m)
		}
	}
	if !found {
		t.Errorf("the vault site is not in the list: %v", sites)
	}
}

// An escaped slash or dot in a path is refused for a Vault site, whatever the list says: Vault and a proxy in front of it may not agree on
// what it means.
func TestAnEscapedPathIsRefusedForAVaultSite(t *testing.T) {
	up := newVaultUp(t)
	e := setupVault(t, up, nil)
	before := len(up.paths())
	for _, path := range []string{"/v1/secret/data/app%2fx", "/v1/secret/data/app/a%2Fb", "/v1/secret/data/app/%41", "/v1/secret/data/app/a%20b"} {
		if out, bad := vaultReq(t, e, up, "GET", path, nil); !bad || out["code"] != "invalid_argument" {
			t.Errorf("%s: %v", path, out)
		}
	}
	if len(up.paths()) != before {
		t.Errorf("an escaped path reached Vault: %v", up.paths()[before:])
	}
}
