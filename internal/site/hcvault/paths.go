// Package hcvault is the driver for HashiCorp Vault, signed in to with a person's LDAP account.
//
// What makes it different from the other drivers is not the login: it is that the site hands out secrets. So the driver also says,
// before each request goes out, which requests an agent may make (see Policy): a list of mounts the owner wrote, read-only unless the
// owner turned writes on, and never anything that makes a token or changes what is allowed.
package hcvault

import (
	"net/url"
	"strings"
)

// Policy is what an agent may do through the request tool at one Vault site. It is the owner's configuration and nothing the agent
// can change.
type Policy struct {
	// Allowed are the path prefixes (under /v1/) an agent may reach, on segment boundaries: "secret/data/app" is "secret/data/app" and
	// everything under it, and is not "secret/data/application".
	Allowed []string
	// Writes lets POST, PUT, PATCH and DELETE through, inside Allowed. Without it only reads go.
	Writes bool
}

// The two paths outside the list that an agent may read: whether Vault is up, and who the token is (what the session probe asks).
// Neither returns a secret. The token's own value comes back in the second one and is scrubbed like any other.
const (
	healthPath = "sys/health"
	selfPath   = "auth/token/lookup-self"
)

// refused are prefixes that no list can open: they create a token (whose value would be in the answer, where nothing knows to scrub
// it), change what a token may do, show what belongs to someone else, or reach what Vault keeps for itself.
var refused = []string{"auth", "sys", "identity", "cubbyhole"}

// RefusedPrefix says whether a path (without /v1/) is under a prefix that no list can open, and which.
func RefusedPrefix(path string) (bool, string) {
	first, _, _ := strings.Cut(path, "/")
	for _, r := range refused {
		if first == r {
			return true, r
		}
	}
	return false, ""
}

// clean returns the path under /v1/ when the request path is a plain one: nothing that Vault or a proxy in front of it could read as
// another path (an empty segment, a dot segment, an escape, a backslash).
func clean(requestPath string) (string, bool) {
	rest, ok := strings.CutPrefix(requestPath, "/v1/")
	// "/v1/" alone leaves an empty rest, which the empty-segment rule below refuses as well; and "%" is refused here and again by the
	// unescape check at the end. Each of these is enough alone: they are kept as two, so that a change to one cannot open a path.
	if !ok || rest == "" {
		return "", false
	}
	if strings.ContainsAny(rest, "%\\?#") {
		return "", false
	}
	for _, r := range rest {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	segs := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return "", false
		}
	}
	if u, err := url.PathUnescape(rest); err != nil || u != rest {
		return "", false
	}
	return rest, true
}

// PathAllowed says whether a request path (as sent, starting with /v1/) may be reached.
func (p Policy) PathAllowed(requestPath string) bool {
	rest, ok := clean(requestPath)
	if !ok {
		return false
	}
	trimmed := strings.TrimSuffix(rest, "/")
	if trimmed == healthPath || trimmed == selfPath {
		return rest == trimmed
	}
	if r, _ := RefusedPrefix(rest); r {
		return false
	}
	for _, a := range p.Allowed {
		if trimmed == a || strings.HasPrefix(trimmed, a+"/") {
			return true
		}
	}
	return false
}

// MethodAllowed says whether a method may be used. isHelper is true for the two paths outside the list, which are only ever read.
func (p Policy) MethodAllowed(method string, isHelper bool) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return true
	case "POST", "PUT", "PATCH", "DELETE":
		return p.Writes && !isHelper
	}
	return false
}

// IsHelper says whether a request path is one of the two read-only helpers.
func IsHelper(requestPath string) bool {
	rest, ok := clean(requestPath)
	return ok && (rest == healthPath || rest == selfPath)
}

// RefusedHeader says whether an agent may not send a header: every X-Vault-* one. Some wrap the answer in a token that the scrubber
// could not know (X-Vault-Wrap-TTL), some act as another namespace or carry an MFA securl does not have, and the token is securl's.
func RefusedHeader(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "x-vault-")
}

// RefusedQuery says whether an agent may not put a query parameter on a request: the two that do what the headers do.
func RefusedQuery(name string) bool {
	switch strings.ToLower(name) {
	case "wrap-ttl", "wrap-format", "namespace":
		return true
	}
	return false
}
