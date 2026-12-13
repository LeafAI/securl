package mcpserver_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/hcvault"
)

// revokeSite is a Vault that records what it was asked and ends a token when it is told to.
type revokeSite struct {
	*httptest.Server
	mu      sync.Mutex
	alive   map[string]bool
	revoked []string // the paths of the calls that revoked, with the token they carried
	status  int      // when non-zero, a revoke is answered with it
}

const closeTok = "hvs.CLOSE-TEST-TOKEN-0123456789abcdefghijklmnopqrstuvwx"

func newRevokeSite(t *testing.T) *revokeSite {
	r := &revokeSite{alive: map[string]bool{closeTok: true}}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		io.Copy(io.Discard, q.Body)
		tok := q.Header.Get("X-Vault-Token")
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case q.URL.Path == "/v1/auth/token/revoke-self":
			if r.status != 0 {
				w.WriteHeader(r.status)
				return
			}
			r.revoked = append(r.revoked, tok)
			delete(r.alive, tok)
			w.WriteHeader(http.StatusNoContent)
		case !r.alive[tok]:
			w.WriteHeader(http.StatusForbidden)
		default:
			fmt.Fprint(w, `{"data":{"ok":true}}`)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *revokeSite) wasRevoked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.revoked...)
}

// closeWithVault sets up the close flow with a Vault session in the cache (the token is what a login made).
func closeWithVault(t *testing.T, up *revokeSite) (*closeEnv, string) {
	t.Helper()
	u, _ := url.Parse(up.URL)
	d, err := hcvault.New(hcvault.Spec{Name: "vault-test", MatchHost: u.Hostname(), Policy: hcvault.Policy{Allowed: []string{"secret/data/app"}}})
	if err != nil {
		t.Fatal(err)
	}
	site.Replace(d)
	t.Cleanup(func() { site.Replace(gaDriver{}) })
	e := closeSetupWithClient(t, up.Client(), nil)
	if err := e.app.SeedVaultSession(up.URL, "vault-test", closeTok, nil); err != nil {
		t.Fatal(err)
	}
	return e, up.URL
}

func confirmClose(t *testing.T, e *closeEnv, args map[string]any) map[string]any {
	t.Helper()
	out, _ := e.call(t, "session_close", args)
	if out["status"] != "pending" {
		t.Fatalf("%v", out)
	}
	e.answer(t, 1, "DELETE")
	args["close_id"], args["max_block_seconds"] = out["login_id"], 20
	done, isErr := e.call(t, "session_close", args)
	if isErr {
		t.Fatalf("after the confirmation: %v", done)
	}
	return done
}

func TestClosingAVaultSessionEndsTheTokenAtVaultAndNotBefore(t *testing.T) {
	up := newRevokeSite(t)
	e, addr := closeWithVault(t, up)
	out, _ := e.call(t, "session_close", map[string]any{"url": addr})
	if out["status"] != "pending" {
		t.Fatalf("%v", out)
	}
	if got := up.wasRevoked(); len(got) != 0 {
		t.Fatalf("the token was revoked before anybody confirmed: %v", got)
	}
	e.answer(t, 1, "DELETE")
	done, isErr := e.call(t, "session_close", map[string]any{"url": addr, "close_id": out["login_id"], "max_block_seconds": 20})
	if isErr || done["status"] != "closed" || done["removed"] != float64(1) {
		t.Fatalf("%v %v", isErr, done)
	}
	if got := up.wasRevoked(); len(got) != 1 || got[0] != closeTok {
		t.Errorf("the site was told to revoke %v", got)
	}
	if up.alive[closeTok] {
		t.Error("the token still works at Vault after its session was closed")
	}
}

func TestConfirmedCloseRevokesVaultTokenAndRememberedGrant(t *testing.T) {
	up := newRevokeSite(t)
	e, addr := closeWithVault(t, up)
	u, _ := url.Parse(addr)
	d := vaultDriverFor(t, u)
	binding, err := remember.BindingOf(d)
	if err != nil {
		t.Fatal(err)
	}
	rec := remember.Record{Site: d.Name(), Binding: binding, Username: "alice", Password: "test-only"}
	grant, err := remember.EnrollApproved(e.v, addr, rec, nil, false, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.app.SeedVaultSession(addr, d.Name(), closeTok, grant); err != nil {
		t.Fatal(err)
	}
	done := confirmClose(t, e, map[string]any{"url": addr})
	if done["removed"] != float64(1) || done["not_revoked"] != nil || len(up.wasRevoked()) != 1 {
		t.Error("confirmed close must revoke the token and remove the local session")
	}
	saved, err := remember.Load(e.v, addr)
	if err != nil || saved.Valid(time.Now()) {
		t.Error("the credential must remain saved with its grant revoked")
	}
}

func TestRejectingTheCloseEndsNoVaultToken(t *testing.T) {
	up := newRevokeSite(t)
	e, _ := closeWithVault(t, up)
	out, _ := e.call(t, "session_close", map[string]any{"all": true})
	if out["status"] != "pending" {
		t.Fatal(out)
	}
	human(t, e.rec.wait(t, 1), e.dir, "reject", "", "no")
	e.call(t, "session_close", map[string]any{"all": true, "close_id": out["login_id"], "max_block_seconds": 10})
	if got := up.wasRevoked(); len(got) != 0 {
		t.Errorf("a rejection revoked %v", got)
	}
	if len(e.names(t)) == 0 {
		t.Error("a rejection closed the session")
	}
	up.mu.Lock()
	alive := up.alive[closeTok]
	up.mu.Unlock()
	if !alive {
		t.Error("the token no longer works after a rejection")
	}
}

func TestClosingAllEndsTheVaultTokenToo(t *testing.T) {
	up := newRevokeSite(t)
	e, _ := closeWithVault(t, up)
	done := confirmClose(t, e, map[string]any{"all": true})
	if done["status"] != "closed" || len(up.wasRevoked()) != 1 {
		t.Errorf("%v, revoked %v", done, up.wasRevoked())
	}
}

// A site that cannot be reached, or that refuses, never stops a person from closing: the session is forgotten here and the answer says
// that the token was not ended at the site, so that nobody believes it was.
func TestAFailedRevokeStillClosesTheSessionAndSaysTheTokenWasNotEnded(t *testing.T) {
	up := newRevokeSite(t)
	up.status = http.StatusInternalServerError
	e, addr := closeWithVault(t, up)
	done := confirmClose(t, e, map[string]any{"url": addr})
	if done["status"] != "closed" || done["removed"] != float64(1) {
		t.Fatalf("a failed revoke stopped the close: %v", done)
	}
	for _, n := range e.names(t) {
		if strings.Contains(n, strings.TrimPrefix(addr, "https://")) {
			t.Errorf("the session is still there: %v", e.names(t))
		}
	}
	if note, _ := done["not_revoked"].([]any); len(note) != 1 || note[0] != strings.TrimPrefix(addr, "https://") {
		t.Errorf("the answer does not say which token was not ended: %v", done)
	}
	if strings.Contains(fmt.Sprint(done), closeTok) {
		t.Error("the token is in the answer")
	}
}

func TestTheAuditRecordsARevokeWithoutTheToken(t *testing.T) {
	up := newRevokeSite(t)
	e, addr := closeWithVault(t, up)
	confirmClose(t, e, map[string]any{"url": addr})
	raw := readFileString(t, e.audit)
	for _, want := range []string{"session_revoked"} {
		if !strings.Contains(raw, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, closeTok) {
		t.Error("the audit log holds the token")
	}
	up2 := newRevokeSite(t)
	up2.status = http.StatusBadGateway
	e2, addr2 := closeWithVault(t, up2)
	confirmClose(t, e2, map[string]any{"url": addr2})
	if raw := readFileString(t, e2.audit); !strings.Contains(raw, "session_revoke_failed") || strings.Contains(raw, closeTok) {
		t.Errorf("a failure is recorded, without the token:\n%s", raw)
	}
}

// A session of a site whose driver does not end sessions is closed as it always was: nothing is sent, and the answer has no note.
func TestASessionOfADriverThatCannotRevokeIsClosedAsBefore(t *testing.T) {
	e := closeSetup(t, nil)
	e.seed(t)
	done := confirmClose(t, e, map[string]any{"url": "https://gitlab.corp.example"})
	if done["status"] != "closed" || done["removed"] != float64(1) {
		t.Errorf("%v", done)
	}
	if done["not_revoked"] != nil {
		t.Errorf("a note about a revoke that was never due: %v", done)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
