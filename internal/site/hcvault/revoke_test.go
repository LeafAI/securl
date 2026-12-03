package hcvault

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/site"
)

func revoker(t *testing.T, s Spec) site.Revoker {
	t.Helper()
	r, ok := newDriver(t, s).(site.Revoker)
	if !ok {
		t.Fatal("the driver is not a site.Revoker")
	}
	return r
}

// What the real Vault did: POST /v1/auth/token/revoke-self answers 204, and the token is dead after it.
func TestRevokingASessionEndsTheTokenAtVault(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	s, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Probe(context.Background(), base(t, f), s, f.Client()); err != nil {
		t.Fatalf("before: %v", err)
	}
	if err := revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client()); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := d.Probe(context.Background(), base(t, f), s, f.Client()); err == nil || errors.Is(err, site.ErrUnreachable) {
		t.Errorf("the token still works after it was revoked: %v", err)
	}
	last := f.calls()[len(f.calls())-2]
	if last != "POST /v1/auth/token/revoke-self" {
		t.Errorf("the call was %q", last)
	}
}

func TestTheRevokeCallCarriesTheTokenAndTheNamespaceAndNothingElse(t *testing.T) {
	f := newFakeVault(t)
	sp := spec(f)
	sp.Namespace = "team-a"
	s, err := login(t, newDriver(t, sp), f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := revoker(t, sp).Revoke(context.Background(), base(t, f), s, f.Client()); err != nil {
		t.Fatal(err)
	}
	h := f.headers[len(f.headers)-1]
	if h.Get("X-Vault-Token") != tokenVal || h.Get("X-Vault-Namespace") != "team-a" {
		t.Errorf("headers: %v", h)
	}
	for k := range h {
		if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Authorization") {
			t.Errorf("an unrelated credential was sent: %s", k)
		}
	}
}

// A session with no token has nothing to revoke: nothing is sent, and that is not an error (there is nothing at Vault to end).
func TestASessionWithNoTokenIsNotRevokedAndIsNotAnError(t *testing.T) {
	f := newFakeVault(t)
	for _, s := range []*site.Session{nil, {}, {Headers: map[string]string{"X-Vault-Token": ""}}} {
		if err := revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client()); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	if n := len(f.calls()); n != 0 {
		t.Errorf("%d requests were sent for sessions with no token: %v", n, f.calls())
	}
}

// What Vault says about a token that is already gone is not a failure of the person's request: the token is dead, which is what was asked.
func TestATokenThatIsAlreadyGoneIsRevokedAsFarAsAnyoneCanTell(t *testing.T) {
	f := newFakeVault(t)
	dead := &site.Session{Headers: map[string]string{"X-Vault-Token": "hvs.already-dead"}}
	if err := revoker(t, spec(f)).Revoke(context.Background(), base(t, f), dead, f.Client()); err != nil {
		t.Errorf("a token that was already refused (403): %v", err)
	}
}

func TestARevokeThatCouldNotBeMadeIsReportedWithoutTheToken(t *testing.T) {
	for name, status := range map[string]int{"a server error": 500, "a gateway": 502, "not found": 404, "too many": 429} {
		f := newFakeVault(t)
		s, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
		if err != nil {
			t.Fatal(err)
		}
		f.status = status
		err = revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), tokenVal) || strings.Contains(err.Error(), "hvs.") {
			t.Errorf("%s: the error holds the token: %v", name, err)
		}
	}
	f := newFakeVault(t)
	s, _ := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
	u := base(t, f)
	f.Close()
	err := revoker(t, spec(f)).Revoke(context.Background(), u, s, &http.Client{Timeout: time.Second})
	if err == nil || strings.Contains(err.Error(), tokenVal) || strings.Contains(err.Error(), u.String()) {
		t.Errorf("an unreachable Vault: %v", err)
	}
	if !errors.Is(err, site.ErrUnreachable) {
		t.Errorf("an unreachable Vault is told apart from a refusal: %v", err)
	}
}

// Revoking never follows a redirect: the token must go to the host it belongs to and nowhere else.
func TestARevokeDoesNotFollowARedirect(t *testing.T) {
	f := newFakeVault(t)
	s, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	other := newFakeVault(t)
	f.redirectTo = other.URL
	_ = revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client())
	if n := len(other.calls()); n != 0 {
		t.Errorf("the token was sent to another host: %v", other.calls())
	}
	if len(other.headers) != 0 {
		t.Errorf("the other host saw headers: %v", other.headers)
	}
}

// A gateway that cannot answer is told apart from a refusal: the first is "try again", the second is "this will not work".
func TestAGatewayErrorIsUnreachableAndARefusalIsNot(t *testing.T) {
	for _, code := range []int{502, 503, 504, 429} {
		f := newFakeVault(t)
		s, _ := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
		f.status = code
		if err := revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client()); !errors.Is(err, site.ErrUnreachable) {
			t.Errorf("%d: %v", code, err)
		}
	}
	for _, code := range []int{400, 404, 500} {
		f := newFakeVault(t)
		s, _ := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
		f.status = code
		err := revoker(t, spec(f)).Revoke(context.Background(), base(t, f), s, f.Client())
		if err == nil || errors.Is(err, site.ErrUnreachable) {
			t.Errorf("%d: %v", code, err)
		}
	}
}
