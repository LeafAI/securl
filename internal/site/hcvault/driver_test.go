package hcvault

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/sitetest"
)

func spec(f *fakeVault) Spec {
	return Spec{Name: "vault-dev", MatchHost: "127.0.0.1", Policy: Policy{Allowed: []string{"secret/data/app", "secret/metadata/app"}}}
}

func newDriver(t *testing.T, s Spec) site.Driver {
	t.Helper()
	d, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func base(t *testing.T, f *fakeVault) *url.URL {
	t.Helper()
	u, err := url.Parse(f.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func login(t *testing.T, d site.Driver, f *fakeVault, user, pass string) (*site.Session, error) {
	t.Helper()
	ask := &sitetest.Asker{Answers: map[string]site.Credentials{"login": {"username": user, "password": pass}}}
	return d.Login(context.Background(), base(t, f), ask, f.Client())
}

func TestTheDriverIsTheConfiguredSiteAndMatchesOnlyItsHost(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	if d.Name() != "vault-dev" || !d.NeedsLogin() {
		t.Errorf("%s %v", d.Name(), d.NeedsLogin())
	}
	for u, want := range map[string]bool{"https://127.0.0.1:8200": true, "https://127.0.0.1": true, "https://vault.example": false, "https://127.0.0.10": false, "https://other.example": false} {
		pu, _ := url.Parse(u)
		if got := d.Match(pu); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
	s := spec(f)
	s.MatchHost = "vault.dev.corp.example"
	d = newDriver(t, s)
	for u, want := range map[string]bool{"https://vault.dev.corp.example:8200": true, "https://VAULT.DEV.CORP.EXAMPLE": true, "https://vault.prod.corp.example": false,
		"https://vault.dev.corp.example.evil.example": false, "https://xvault.dev.corp.example": false, "https://sub.vault.dev.corp.example": false} {
		pu, _ := url.Parse(u)
		if got := d.Match(pu); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
}

// What the real Vault answered: the token is in auth.client_token, the lease in auth.lease_duration. The token goes in the session's
// header, where the proxy sends it and scrubs it, and the session is kept for no longer than max_session.
func TestALoginGivesASessionThatHoldsTheTokenInTheVaultHeader(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	s, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if s.Headers["X-Vault-Token"] != tokenVal {
		t.Errorf("headers: %v", s.Headers)
	}
	if len(s.Cookies) != 0 {
		t.Errorf("cookies: %v", s.Cookies)
	}
	if s.ExpiresAt.IsZero() || time.Until(s.ExpiresAt) > 8*time.Hour+time.Minute || time.Until(s.ExpiresAt) < 8*time.Hour-time.Minute {
		t.Errorf("the lease is 32 days, so max_session (8h) decides: expires %s", s.ExpiresAt)
	}
	if got := f.calls(); len(got) != 1 || got[0] != "PUT /v1/auth/ldap/login/alice" && got[0] != "POST /v1/auth/ldap/login/alice" {
		t.Errorf("calls: %v", got)
	}
}

func TestAShorterLeaseThanMaxSessionWins(t *testing.T) {
	f := newFakeVault(t)
	f.ttl = 600
	d := newDriver(t, spec(f))
	s, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(s.ExpiresAt); left > 10*time.Minute+time.Second || left < 9*time.Minute {
		t.Errorf("the session outlives the lease: %s", left)
	}
	f.ttl = 0 // a token with no expiry (a root-like one): max_session is all there is
	s, err = login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(s.ExpiresAt); left > 8*time.Hour+time.Minute || left < 7*time.Hour {
		t.Errorf("no lease: %s", left)
	}
}

func TestMaxSessionIsTheOwners(t *testing.T) {
	f := newFakeVault(t)
	s := spec(f)
	s.MaxSession = 30 * time.Minute
	got, err := login(t, newDriver(t, s), f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(got.ExpiresAt); left > 31*time.Minute || left < 29*time.Minute {
		t.Errorf("expires in %s", left)
	}
}

// The password is only ever the body of the login. It is not in the path, a header, or what the driver returns.
func TestThePasswordIsOnlyEverTheBodyOfTheLogin(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	s, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls() {
		if strings.Contains(c, goodPass) {
			t.Errorf("the password is in a path: %s", c)
		}
	}
	for _, h := range f.headers {
		for k, v := range h {
			if strings.Contains(strings.Join(v, ""), goodPass) {
				t.Errorf("the password is in the %s header", k)
			}
		}
	}
	for k, v := range s.Headers {
		if strings.Contains(v, goodPass) {
			t.Errorf("the password is in the session's %s", k)
		}
	}
	for k, v := range s.Tokens {
		if strings.Contains(v, goodPass) {
			t.Errorf("the password is in the session's token %s", k)
		}
	}
}

func TestAWrongPasswordIsBadCredentialsAndTheSiteIsNotToldTwice(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	_, err := login(t, d, f, goodUser, "wrong")
	if !errors.Is(err, site.ErrBadCredentials) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "wrong") && strings.Contains(err.Error(), "password") && strings.Contains(err.Error(), goodPass) {
		t.Errorf("the error repeats a password: %v", err)
	}
	if n := len(f.calls()); n != 1 {
		t.Errorf("%d login attempts for one wrong password: a directory that locks accounts would lock this one", n)
	}
	if _, err := login(t, d, f, "nobody", "x"); !errors.Is(err, site.ErrBadCredentials) {
		t.Errorf("an unknown user: %v", err)
	}
}

// What the person types is put in the path of the login. Nothing that could make it a different path may get there.
func TestAUsernameThatCouldChangeThePathIsRefusedBeforeAnythingIsSent(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	for _, u := range []string{"", " ", "a/b", "../sys/seal", "a?x=1", "a#b", "a%2fb", "a\\b", "a\nb", "a\x00b", "a b", strings.Repeat("a", 129), "..", ".", "a/../b"} {
		_, err := login(t, d, f, u, goodPass)
		if err == nil || !errors.Is(err, site.ErrBadCredentials) && !errors.Is(err, site.ErrLoginRejected) {
			t.Errorf("%q: err = %v", u, err)
		}
	}
	if n := len(f.calls()); n != 0 {
		t.Errorf("%d requests were sent for names that could not be a user: %v", n, f.calls())
	}
	for _, ok := range []string{"alice", "alice.smith", "alice_smith", "alice-smith", "alice@corp.example", "Alice", "a1"} {
		f.users[ok] = goodPass
		if _, err := login(t, d, f, ok, goodPass); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

// A user name is put in the path as it is typed, escaped, so that a name with an '@' reaches Vault as the name and not as a different path.
func TestTheUsernameIsEscapedInThePath(t *testing.T) {
	f := newFakeVault(t)
	f.users["a+b@corp.example"] = goodPass
	d := newDriver(t, spec(f))
	if _, err := login(t, d, f, "a+b@corp.example", goodPass); err != nil {
		t.Fatal(err)
	}
	if f.loginAs != "a+b@corp.example" {
		t.Errorf("Vault was given the user %q", f.loginAs)
	}
}

func TestAnEmptyPasswordIsRefusedBeforeAnythingIsSent(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	_, err := login(t, d, f, goodUser, "")
	if !errors.Is(err, site.ErrBadCredentials) || len(f.calls()) != 0 {
		t.Errorf("err %v, calls %v: an empty password makes some directories bind anonymously", err, f.calls())
	}
}

func TestTheLoginUsesTheConfiguredMountAndNamespace(t *testing.T) {
	f := newFakeVault(t)
	s := spec(f)
	s.AuthMount, s.Namespace = "corp-ldap", "team-a"
	d := newDriver(t, s)
	if _, err := login(t, d, f, goodUser, goodPass); err != nil {
		t.Fatal(err)
	}
	if got := f.calls()[0]; !strings.HasSuffix(got, "/v1/auth/corp-ldap/login/alice") {
		t.Errorf("call: %s", got)
	}
	if got := f.headers[0].Get("X-Vault-Namespace"); got != "team-a" {
		t.Errorf("namespace header: %q", got)
	}
	s.Namespace = ""
	f2 := newFakeVault(t)
	if _, err := login(t, newDriver(t, s), f2, goodUser, goodPass); err != nil {
		t.Fatal(err)
	}
	if got := f2.headers[0].Get("X-Vault-Namespace"); got != "" {
		t.Errorf("a site with no namespace sent one: %q", got)
	}
}

// Anything but a token is a failed login, and the person is told which kind of failure it was.
func TestALoginThatGivesNoTokenIsRejectedNotSuccessful(t *testing.T) {
	f := newFakeVault(t)
	f.noToken = true
	if _, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass); !errors.Is(err, site.ErrLoginRejected) {
		t.Errorf("no token: %v", err)
	}
	f = newFakeVault(t)
	f.mfa = true
	_, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
	if !errors.Is(err, site.ErrLoginRejected) || !strings.Contains(strings.ToLower(err.Error()), "mfa") {
		t.Errorf("a login that asks for a second step is not supported, and says so: %v", err)
	}
}

func TestAServerErrorAndAnUnreachableServerAreNotBadCredentials(t *testing.T) {
	f := newFakeVault(t)
	f.serverErr = true
	_, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
	if err == nil || errors.Is(err, site.ErrBadCredentials) || !errors.Is(err, site.ErrLoginRejected) {
		t.Errorf("a 500: %v", err)
	}
	f2 := newFakeVault(t)
	d := newDriver(t, spec(f2))
	u := base(t, f2)
	f2.Close()
	ask := &sitetest.Asker{Answers: map[string]site.Credentials{"login": {"username": goodUser, "password": goodPass}}}
	if _, err := d.Login(context.Background(), u, ask, &http.Client{Timeout: time.Second}); !errors.Is(err, site.ErrUnreachable) {
		t.Errorf("unreachable: %v", err)
	}
}

func TestTheProbeAcceptsALiveTokenAndRejectsADeadOne(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	s, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Probe(context.Background(), base(t, f), s, f.Client()); err != nil {
		t.Errorf("a live token: %v", err)
	}
	dead := &site.Session{Headers: map[string]string{"X-Vault-Token": "hvs.dead"}}
	err = d.Probe(context.Background(), base(t, f), dead, f.Client())
	if err == nil || errors.Is(err, site.ErrUnreachable) {
		t.Errorf("a dead token must be refused, not 'could not ask': %v", err)
	}
	if err := d.Probe(context.Background(), base(t, f), &site.Session{}, f.Client()); err == nil {
		t.Error("a session with no token")
	}
}

// A gateway that cannot answer says nothing about the token: the session is kept.
func TestTheProbeTreatsAGatewayErrorAsNotKnowing(t *testing.T) {
	for _, code := range []int{502, 503, 504, 429} {
		f := newFakeVault(t)
		d := newDriver(t, spec(f))
		s, err := login(t, d, f, goodUser, goodPass)
		if err != nil {
			t.Fatal(err)
		}
		f.status = code
		if err := d.Probe(context.Background(), base(t, f), s, f.Client()); !errors.Is(err, site.ErrUnreachable) {
			t.Errorf("%d: %v", code, err)
		}
	}
}

func TestTheProbeSendsTheNamespace(t *testing.T) {
	f := newFakeVault(t)
	s := spec(f)
	s.Namespace = "team-a"
	d := newDriver(t, s)
	sess, err := login(t, d, f, goodUser, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Probe(context.Background(), base(t, f), sess, f.Client()); err != nil {
		t.Fatal(err)
	}
	last := f.headers[len(f.headers)-1]
	if last.Get("X-Vault-Namespace") != "team-a" || last.Get("X-Vault-Token") != tokenVal {
		t.Errorf("probe headers: %v", last)
	}
}

// An answer with an auth block and no token is not a login, whatever else it says, and it is not taken for the MFA step either.
func TestAnAuthBlockWithAnEmptyTokenAndNoMFAIsNotALogin(t *testing.T) {
	f := newFakeVault(t)
	f.emptyTok = true
	s, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
	if s != nil || !errors.Is(err, site.ErrLoginRejected) || strings.Contains(strings.ToLower(err.Error()), "mfa") {
		t.Errorf("session %v, err %v", s, err)
	}
}

// Every 5xx is the site failing, not the person being wrong: a person who types the right password must not be told it was wrong.
func TestEveryServerErrorIsALoginThatWasRejectedNotBadCredentials(t *testing.T) {
	for _, code := range []int{500, 501, 502, 503, 504, 599} {
		f := newFakeVault(t)
		f.status = code
		_, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass)
		if errors.Is(err, site.ErrBadCredentials) || !errors.Is(err, site.ErrLoginRejected) {
			t.Errorf("%d: %v", code, err)
		}
	}
	for _, code := range []int{401, 403} {
		f := newFakeVault(t)
		f.status = code
		if _, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass); !errors.Is(err, site.ErrBadCredentials) {
			t.Errorf("%d: %v", code, err)
		}
	}
	f := newFakeVault(t)
	f.status = 404 // the LDAP method is not enabled at this mount, or the address is not a Vault
	if _, err := login(t, newDriver(t, spec(f)), f, goodUser, goodPass); errors.Is(err, site.ErrBadCredentials) || !errors.Is(err, site.ErrLoginRejected) {
		t.Errorf("404 is not a wrong password: %v", err)
	}
}

// A session with no token is not probed: nothing is sent, because there is nothing to say who it is.
func TestAProbeOfASessionWithNoTokenSendsNothing(t *testing.T) {
	f := newFakeVault(t)
	d := newDriver(t, spec(f))
	for _, s := range []*site.Session{{}, {Headers: map[string]string{}}, {Headers: map[string]string{"X-Vault-Token": ""}}, {Headers: map[string]string{"x-vault-token": "hvs.lower-case"}}} {
		if err := d.Probe(context.Background(), base(t, f), s, f.Client()); err == nil {
			t.Errorf("%+v: probed fine", s)
		}
	}
	if n := len(f.calls()); n != 0 {
		t.Errorf("%d requests for sessions with no token: %v", n, f.calls())
	}
}

// A status that is not a success never gives a session, even when its body looks like one: a proxy in front of Vault, or a Vault that
// answered another way, must not hand over a token by accident.
func TestAnAnswerThatIsNotA200NeverGivesASessionEvenWithATokenInTheBody(t *testing.T) {
	d := newDriver(t, spec(nil)).(*driver)
	body := `{"auth":{"client_token":"hvs.in-a-failed-answer","lease_duration":60}}`
	for _, code := range []int{201, 202, 204, 301, 302, 400, 404, 429, 500, 503} {
		if s, err := d.sessionFrom(code, body); s != nil || err == nil {
			t.Errorf("%d with a token in the body gave a session: %v %v", code, s, err)
		}
	}
	if s, err := d.sessionFrom(200, body); err != nil || s.Headers[tokenHeader] != "hvs.in-a-failed-answer" {
		t.Errorf("200: %v %v", s, err)
	}
	// 400 with a block that holds a token is not a wrong password either: only an answer with no auth block is
	if _, err := d.sessionFrom(400, body); errors.Is(err, site.ErrBadCredentials) {
		t.Errorf("a 400 with an auth block is not a wrong password: %v", err)
	}
}
