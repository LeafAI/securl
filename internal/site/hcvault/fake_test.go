package hcvault

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeVault answers the way a real Vault answered when it was asked (a dev server with the LDAP method and a KV v2 mount): the same
// status codes, the same shape of the login and lookup-self answers, and the token's own value inside the lookup-self body.
type fakeVault struct {
	*httptest.Server
	mu         sync.Mutex
	users      map[string]string // username -> password
	tokens     map[string]string // token -> username
	ttl        int               // lease_duration given at login, seconds
	mfa        bool              // the login asks for a second step
	noToken    bool              // the login answers 200 with no client_token
	status     int               // when non-zero, every call answers this
	seen       []string          // method + path of every call
	headers    []http.Header
	loginAs    string // the user name the last login used, as the path carried it
	renew      bool
	serverErr  bool
	emptyTok   bool   // 200 with an auth block whose client_token is empty and no MFA
	redirectTo string // when set, a revoke is answered with a redirect to this address
}

const (
	goodUser = "alice"
	goodPass = "alice-pw-1"
	tokenVal = "hvs.CAESIFAKE-TOKEN-0123456789abcdefghijklmnopqrstuv"
)

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	f := &fakeVault{users: map[string]string{goodUser: goodPass}, tokens: map[string]string{}, ttl: 2764800}
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.serve)
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, r.Method+" "+r.URL.EscapedPath())
	f.headers = append(f.headers, r.Header.Clone())
	status, serverErr := f.status, f.serverErr
	f.mu.Unlock()
	if serverErr {
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	path := r.URL.EscapedPath()
	if f.redirectTo != "" && path == "/v1/auth/token/revoke-self" {
		http.Redirect(w, r, f.redirectTo+path, http.StatusTemporaryRedirect)
		return
	}
	switch {
	case strings.HasPrefix(path, "/v1/auth/") && strings.Contains(path, "/login/"):
		f.login(w, r, path, b)
	case path == "/v1/auth/token/lookup-self":
		f.lookupSelf(w, r)
	case path == "/v1/auth/token/revoke-self":
		f.revokeSelf(w, r)
	default:
		f.kv(w, r)
	}
}

func (f *fakeVault) login(w http.ResponseWriter, r *http.Request, path string, body []byte) {
	i := strings.Index(path, "/login/")
	user := path[i+len("/login/"):]
	var in struct {
		Password string `json:"password"`
	}
	json.Unmarshal(body, &in)
	f.mu.Lock()
	f.loginAs = user
	pw, ok := f.users[user]
	f.mu.Unlock()
	if r.Method != http.MethodPut && r.Method != http.MethodPost || !ok || in.Password != pw || in.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"errors":["ldap operation failed: failed to bind as user"]}`)
		return
	}
	if f.noToken {
		fmt.Fprint(w, `{"auth":null}`)
		return
	}
	if f.emptyTok {
		fmt.Fprint(w, `{"auth":{"client_token":"","lease_duration":60,"mfa_requirement":null}}`)
		return
	}
	if f.mfa {
		fmt.Fprint(w, `{"auth":{"client_token":"","mfa_requirement":{"mfa_request_id":"abc"}}}`)
		return
	}
	f.mu.Lock()
	f.tokens[tokenVal] = user
	f.mu.Unlock()
	fmt.Fprintf(w, `{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":%q,"accessor":"acc","policies":["default","readers"],"token_policies":["default","readers"],"metadata":{"username":%q},"lease_duration":%d,"renewable":true,"entity_id":"e","token_type":"service","orphan":true,"mfa_requirement":null}}`, tokenVal, user, f.ttl)
}

func (f *fakeVault) who(r *http.Request) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.tokens[r.Header.Get("X-Vault-Token")]
	return u, ok
}

func (f *fakeVault) lookupSelf(w http.ResponseWriter, r *http.Request) {
	u, ok := f.who(r)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
		return
	}
	fmt.Fprintf(w, `{"data":{"id":%q,"display_name":"ldap-%s","policies":["default","readers"],"ttl":%d,"renewable":true,"type":"service"}}`, r.Header.Get("X-Vault-Token"), u, f.ttl-24)
}

func (f *fakeVault) kv(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.who(r); !ok {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/secret/data/app/") {
		fmt.Fprint(w, `{"data":{"data":{"user":"demo","pass":"s3cr3t-value"},"metadata":{"version":1}}}`)
		return
	}
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprint(w, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`)
}

func (f *fakeVault) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

// revokeSelf is what the real Vault did: 204 and the token is dead; a token it does not know is answered 403, as for any call.
func (f *fakeVault) revokeSelf(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("X-Vault-Token")
	f.mu.Lock()
	_, ok := f.tokens[tok]
	delete(f.tokens, tok)
	f.mu.Unlock()
	if !ok || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
