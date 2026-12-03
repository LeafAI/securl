package hcvault

import (
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

func guard(t *testing.T, s Spec) site.RequestGuard {
	t.Helper()
	g, ok := newDriver(t, s).(site.RequestGuard)
	if !ok {
		t.Fatal("the driver is not a site.RequestGuard")
	}
	return g
}

func TestTheGuardLetsAReadInsideTheListGo(t *testing.T) {
	g := guard(t, spec(nil))
	if why := g.GuardRequest("GET", "/v1/secret/data/app/demo", []string{"version"}, []string{"Accept", "X-Request-Id"}); why != "" {
		t.Errorf("refused: %s", why)
	}
	if why := g.GuardRequest("GET", "/v1/secret/metadata/app", []string{"list"}, nil); why != "" {
		t.Errorf("a list was refused: %s", why)
	}
}

func TestTheGuardRefusesWhatIsOutsideTheListAndSaysWhyWithoutNamingAnything(t *testing.T) {
	g := guard(t, spec(nil))
	for _, path := range []string{"/v1/secret/data/other", "/v1/secret/data/application", "/v1/sys/mounts", "/v1/auth/token/create", "/v1/identity/entity", "/v1/cubbyhole/x", "/secret/data/app", "/v1/secret/data/app/../x", "/v1/secret/data/app/%2e%2e/x"} {
		why := g.GuardRequest("GET", path, nil, nil)
		if why == "" {
			t.Errorf("%s was allowed", path)
			continue
		}
		if strings.Contains(why, "secret/data/app") {
			t.Errorf("%s: the refusal names the list: %s", path, why)
		}
	}
}

func TestTheGuardIsReadOnlyUnlessWritesAreOn(t *testing.T) {
	ro := guard(t, spec(nil))
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "post", "LIST", "TRACE"} {
		if why := ro.GuardRequest(m, "/v1/secret/data/app/demo", nil, nil); why == "" {
			t.Errorf("read-only: %s allowed", m)
		}
	}
	s := spec(nil)
	s.Policy.Writes = true
	rw := guard(t, s)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if why := rw.GuardRequest(m, "/v1/secret/data/app/demo", nil, nil); why != "" {
			t.Errorf("writes on: %s refused: %s", m, why)
		}
		if why := rw.GuardRequest(m, "/v1/secret/data/other", nil, nil); why == "" {
			t.Errorf("writes on: %s outside the list allowed", m)
		}
		if why := rw.GuardRequest(m, "/v1/auth/token/lookup-self", nil, nil); why == "" {
			t.Errorf("writes on: %s to the helper allowed", m)
		}
		if why := rw.GuardRequest(m, "/v1/sys/health", nil, nil); why == "" {
			t.Errorf("writes on: %s to health allowed", m)
		}
	}
}

func TestTheGuardRefusesTheHeadersAndQueriesThatChangeWhatVaultDoes(t *testing.T) {
	g := guard(t, spec(nil))
	for _, h := range []string{"X-Vault-Token", "x-vault-wrap-ttl", "X-Vault-Namespace", "X-Vault-MFA"} {
		if why := g.GuardRequest("GET", "/v1/secret/data/app/demo", nil, []string{h}); why == "" {
			t.Errorf("header %s allowed", h)
		}
	}
	for _, q := range []string{"wrap-ttl", "WRAP-TTL", "wrap-format", "namespace"} {
		if why := g.GuardRequest("GET", "/v1/secret/data/app/demo", []string{q}, nil); why == "" {
			t.Errorf("query %s allowed", q)
		}
	}
}

// The two helpers are reads that return nothing secret, so they need no entry; the token's own value comes back from lookup-self, and
// the scrubber in the proxy removes it.
func TestTheHelpersAreReachableByReadOnly(t *testing.T) {
	g := guard(t, spec(nil))
	for _, path := range []string{"/v1/sys/health", "/v1/auth/token/lookup-self"} {
		if why := g.GuardRequest("GET", path, nil, nil); why != "" {
			t.Errorf("%s: %s", path, why)
		}
	}
}

// Saved credentials are bound to what the site is, so a change that widens what an agent may do is not covered by an approval given for
// the narrower one.
func TestSavedCredentialsAreBoundToTheWholeDefinition(t *testing.T) {
	scope := func(s Spec) string {
		b, o := newDriver(t, s).(site.CredentialScope).RememberScope()
		if o != nil {
			t.Fatal("an origin was given")
		}
		return b
	}
	base := scope(spec(nil))
	if base == "" || !strings.HasPrefix(base, "vault:") {
		t.Fatalf("scope %q", base)
	}
	if scope(spec(nil)) != base {
		t.Error("the same definition gave a different scope")
	}
	for name, mut := range map[string]func(*Spec){
		"mount":     func(s *Spec) { s.AuthMount = "corp" },
		"namespace": func(s *Spec) { s.Namespace = "x" },
		"path":      func(s *Spec) { s.Policy.Allowed = append(s.Policy.Allowed, "kv/data/x") },
		"fewer":     func(s *Spec) { s.Policy.Allowed = s.Policy.Allowed[:1] },
		"writes":    func(s *Spec) { s.Policy.Writes = true },
	} {
		s := spec(nil)
		mut(&s)
		if scope(s) == base {
			t.Errorf("a change of the %s did not change the scope", name)
		}
	}
	// the session length and the name are not what is agreed to
	s := spec(nil)
	s.MaxSession = 1
	if scope(s) != base {
		t.Error("max_session changed the scope: it narrows nothing an agent may do")
	}
}

func TestADefinitionThatCouldNeverWorkIsRefusedWhenTheDriverIsMade(t *testing.T) {
	for name, mut := range map[string]func(*Spec){
		"no name":          func(s *Spec) { s.Name = "" },
		"no host":          func(s *Spec) { s.MatchHost = "" },
		"no paths":         func(s *Spec) { s.Policy.Allowed = nil },
		"auth path":        func(s *Spec) { s.Policy.Allowed = []string{"auth/token"} },
		"sys path":         func(s *Spec) { s.Policy.Allowed = []string{"sys"} },
		"helper path":      func(s *Spec) { s.Policy.Allowed = []string{"sys/health"} },
		"leading slash":    func(s *Spec) { s.Policy.Allowed = []string{"/secret/data"} },
		"trailing slash":   func(s *Spec) { s.Policy.Allowed = []string{"secret/data/"} },
		"empty entry":      func(s *Spec) { s.Policy.Allowed = []string{""} },
		"mount with slash": func(s *Spec) { s.AuthMount = "a/b" },
	} {
		s := spec(nil)
		mut(&s)
		if _, err := New(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheDetailSaysWhatAnAgentMayDoInSecurlsWords(t *testing.T) {
	d := newDriver(t, spec(nil)).(site.Detailer)
	u := base(t, newFakeVault(t))
	text := d.Detail(u)
	for _, want := range []string{u.Host, "read only", "secret/data/app", "secret/metadata/app", "never sees the token", "8h0m0s"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text does not say %q:\n%s", want, text)
		}
	}
	s := spec(nil)
	s.Policy.Writes = true
	s.Policy.Allowed = []string{"secret/data/app"}
	s.MaxSession = 0
	text = newDriver(t, s).(site.Detailer).Detail(u)
	if !strings.Contains(text, "read and change") || !strings.Contains(text, "this path") {
		t.Errorf("writes on:\n%s", text)
	}
}
