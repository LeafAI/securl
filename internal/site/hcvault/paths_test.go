package hcvault

import (
	"strings"
	"testing"
)

func TestAnAllowedPathIsAMountPrefixOnSegmentBoundaries(t *testing.T) {
	p := Policy{Allowed: []string{"secret/data/app", "secret/metadata/app"}}
	for path, want := range map[string]bool{
		"/v1/secret/data/app":              true,
		"/v1/secret/data/app/demo":         true,
		"/v1/secret/data/app/a/b/c":        true,
		"/v1/secret/metadata/app":          true,
		"/v1/secret/data/application":      false, // a sibling, not a child
		"/v1/secret/data/ap":               false,
		"/v1/secret/data":                  false,
		"/v1/secret/data/other":            false,
		"/v1/secret/destroy/app/demo":      false,
		"/v1/secret/delete/app/demo":       false,
		"/v1/secret/undelete/app/demo":     false,
		"/v1/secret/config":                false,
		"/v1/Secret/data/app":              false, // Vault paths are case-sensitive; so is this
		"/secret/data/app":                 false, // not under /v1
		"/v2/secret/data/app":              false,
		"/v1/":                             false,
		"/v1":                              false,
		"":                                 false,
		"/v1/secret/data/app/../other":     false,
		"/v1/secret/data/app/%2e%2e/other": false,
		"/v1/secret/data/app//demo":        false,
		"/v1/secret//data/app":             false,
		"/v1/secret/data/app/demo/":        true, // a trailing slash is a path of its own for Vault, still inside
	} {
		if got := p.PathAllowed(path); got != want {
			t.Errorf("%q: allowed %v, want %v", path, got, want)
		}
	}
}

// Whatever the owner lists, these are never reachable through the request tool: they create credentials, change what is allowed,
// or show what belongs to somebody else.
func TestTheRefusedPrefixesAreRefusedWhateverIsListed(t *testing.T) {
	// the list is built by hand here, past every check a configuration gets, and names the refused prefixes themselves: the policy must
	// still refuse them, because it is the last thing before a request goes out
	p := Policy{Allowed: []string{"secret/data/app", "auth", "auth/token", "sys", "sys/mounts", "identity", "cubbyhole", "auth/token/create"}}
	for _, path := range []string{
		"/v1/auth/token/create", "/v1/auth/token/create-orphan", "/v1/auth/token/renew-self", "/v1/auth/token/revoke-self",
		"/v1/auth/token/lookup", "/v1/auth/token/lookup-accessor", "/v1/auth/ldap/login/alice", "/v1/auth/ldap/config",
		"/v1/sys/mounts", "/v1/sys/policies/acl/root", "/v1/sys/raw/secret", "/v1/sys/wrapping/unwrap", "/v1/sys/wrapping/lookup",
		"/v1/sys/leases/lookup", "/v1/sys/capabilities", "/v1/sys/seal", "/v1/sys/generate-root", "/v1/sys/rotate",
		"/v1/identity/entity/id", "/v1/identity/oidc/token/role", "/v1/cubbyhole/x",
	} {
		if p.PathAllowed(path) {
			t.Errorf("%s was allowed", path)
		}
		if !strings.HasPrefix(path, "/v1/") {
			t.Fatalf("test path %q", path)
		}
		if ok, _ := RefusedPrefix(strings.TrimPrefix(path, "/v1/")); !ok {
			t.Errorf("%s: RefusedPrefix does not say it is refused", path)
		}
	}
}

func TestTheTwoReadOnlyHelpersAreTheOnlyThingsOutsideTheList(t *testing.T) {
	p := Policy{Allowed: []string{"secret/data/app"}}
	for path, want := range map[string]bool{
		"/v1/sys/health":                true,
		"/v1/auth/token/lookup-self":    true,
		"/v1/sys/health/x":              false,
		"/v1/auth/token/lookup-self/x":  false,
		"/v1/sys/capabilities-self":     false, // not needed, and it names paths
		"/v1/sys/internal/ui/mounts":    false,
		"/v1/sys/leader":                false,
		"/v1/sys/seal-status":           false,
		"/v1/sys/healthz":               false,
		"/v1/auth/token/lookup-self2":   false,
		"/v1/auth/token/lookup-selfish": false,
	} {
		if got := p.PathAllowed(path); got != want {
			t.Errorf("%q: allowed %v, want %v", path, got, want)
		}
	}
}

func TestAMethodIsReadOnlyUnlessWritesAreOn(t *testing.T) {
	ro, rw := Policy{Allowed: []string{"secret/data/app"}}, Policy{Allowed: []string{"secret/data/app"}, Writes: true}
	for m, wantRO := range map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "POST": false, "PUT": false, "PATCH": false, "DELETE": false, "LIST": false, "get": true} {
		if got := ro.MethodAllowed(m, false); got != wantRO {
			t.Errorf("read-only %s: %v", m, got)
		}
	}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
		if !rw.MethodAllowed(m, false) {
			t.Errorf("writes on, %s refused", m)
		}
	}
	if rw.MethodAllowed("TRACE", false) || rw.MethodAllowed("CONNECT", false) || rw.MethodAllowed("", false) {
		t.Error("an unknown method was allowed")
	}
}

// Writing is allowed only inside the list too: the two helpers are reads.
func TestWritesAreStillHeldToTheList(t *testing.T) {
	p := Policy{Allowed: []string{"secret/data/app"}, Writes: true}
	if !p.PathAllowed("/v1/secret/data/app/x") || p.PathAllowed("/v1/secret/data/other") || p.PathAllowed("/v1/sys/mounts") {
		t.Error("writes on must not widen the list")
	}
	if p.MethodAllowed("POST", true) {
		t.Error("a write to the helper paths must be refused even with writes on")
	}
}

// What a request may carry in its query and headers: these make Vault wrap the answer in a token that the scrubber could not know, or act
// as another namespace or with an MFA that securl does not have.
func TestRequestHeadersAndQueriesThatChangeWhatVaultDoesAreRefused(t *testing.T) {
	for _, h := range []string{"X-Vault-Token", "x-vault-token", "X-Vault-Wrap-TTL", "x-vault-wrap-ttl", "X-Vault-Wrap-Format", "X-Vault-Namespace",
		"X-Vault-MFA", "X-Vault-AWS-IAM-Server-ID", "X-Vault-Policy-Override", "X-Vault-Index", "X-Vault-Inconsistent", "X-Vault-Forward",
		"X-Vault-Anything-Else", "X-VAULT-NEW"} {
		if !RefusedHeader(h) {
			t.Errorf("header %q is allowed", h)
		}
	}
	for _, h := range []string{"Accept", "Content-Type", "X-Request-Id", "If-None-Match", "Vault-Token", "X-Vaulty"} {
		if RefusedHeader(h) {
			t.Errorf("header %q is refused", h)
		}
	}
	for _, q := range []string{"wrap-ttl", "Wrap-TTL", "WRAP-TTL", "wrap-format", "namespace"} {
		if !RefusedQuery(q) {
			t.Errorf("query %q is allowed", q)
		}
	}
	for _, q := range []string{"list", "version", "recurse", "Version"} {
		if RefusedQuery(q) {
			t.Errorf("query %q is refused", q)
		}
	}
}

// A path with anything in it that a proxy or Vault could read as another path is refused outright, each character on its own.
func TestACharacterThatCouldMeanAnotherPathIsRefusedOnItsOwn(t *testing.T) {
	p := Policy{Allowed: []string{"secret/data/app"}}
	for name, path := range map[string]string{
		"backslash":     "/v1/secret/data/app/a\\b",
		"percent":       "/v1/secret/data/app/a%2fb",
		"percent alone": "/v1/secret/data/app/a%",
		"nul":           "/v1/secret/data/app/a\x00b",
		"tab":           "/v1/secret/data/app/a\tb",
		"newline":       "/v1/secret/data/app/a\nb",
		"unit sep":      "/v1/secret/data/app/a\x1fb",
		"del":           "/v1/secret/data/app/a\x7fb",
		"query":         "/v1/secret/data/app/a?b",
		"fragment":      "/v1/secret/data/app/a#b",
		"dot segment":   "/v1/secret/data/app/./x",
		"dot at end":    "/v1/secret/data/app/.",
		"dot dot":       "/v1/secret/data/app/../x",
		"dot dot end":   "/v1/secret/data/app/..",
		"empty segment": "/v1/secret/data/app//x",
		"only the root": "/v1/",
		"no root":       "/v1",
	} {
		if p.PathAllowed(path) {
			t.Errorf("%s: %q was allowed", name, path)
		}
	}
	// a name that merely contains dots or other signs is a name
	for _, ok := range []string{"/v1/secret/data/app/a.b", "/v1/secret/data/app/..a", "/v1/secret/data/app/a..", "/v1/secret/data/app/.hidden", "/v1/secret/data/app/a@b", "/v1/secret/data/app/a+b=c"} {
		if !p.PathAllowed(ok) {
			t.Errorf("%q was refused", ok)
		}
	}
}

// The two helpers are exact: a slash after them is another path.
func TestTheHelpersAreExactPaths(t *testing.T) {
	p := Policy{Allowed: []string{"secret/data/app"}}
	for _, path := range []string{"/v1/sys/health/", "/v1/auth/token/lookup-self/", "/v1/sys/health//", "/v1/sys/health/."} {
		if p.PathAllowed(path) {
			t.Errorf("%q was allowed", path)
		}
		if IsHelper(path) {
			t.Errorf("IsHelper(%q)", path)
		}
	}
	for _, path := range []string{"/v1/sys/health", "/v1/auth/token/lookup-self"} {
		if !p.PathAllowed(path) || !IsHelper(path) {
			t.Errorf("%q: allowed %v, helper %v", path, p.PathAllowed(path), IsHelper(path))
		}
	}
	if IsHelper("/v1/secret/data/app/x") || IsHelper("") || IsHelper("/v1/") {
		t.Error("a path that is not a helper is one")
	}
}

// "/v1/" and a lone escape are each refused by two rules at once, so removing either rule alone changes nothing: this holds the result,
// and the comment in clean says why there are two.
func TestTheRootAndALoneEscapeAreRefusedWhichEverRuleSeesThemFirst(t *testing.T) {
	for _, path := range []string{"/v1/", "/v1/%", "/v1/%2e%2e", "/v1/secret/data/app/%2e", "/v1/secret/data/app/%2E%2E/x", "/v1/secret/data/app/a%20b"} {
		if _, ok := clean(path); ok {
			t.Errorf("%q was taken for a plain path", path)
		}
	}
}
