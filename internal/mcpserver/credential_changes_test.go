package mcpserver

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/session"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/totp"
)

// This driver has no network transport. It checks exactly what a login driver
// receives, including the code derived from this destination's own seed.
type localLogin struct {
	unitGA
	password string
	seed     []byte
	reject   bool
}

func (d localLogin) Login(ctx context.Context, _ *url.URL, a site.Asker, _ *http.Client) (*site.Session, error) {
	pair, err := a.Ask(ctx, "login", nil)
	if err != nil {
		return nil, err
	}
	if len(pair) != 2 || pair["username"] != "alice" || pair["password"] != d.password {
		return nil, site.ErrBadCredentials
	}
	if len(d.seed) > 0 {
		code, err := a.Ask(ctx, "totp", nil)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		if len(code) != 1 || (code["code"] != totp.Code(d.seed, now, 30*time.Second, 6) && code["code"] != totp.Code(d.seed, now.Add(-30*time.Second), 30*time.Second, 6)) {
			return nil, site.ErrBadCredentials
		}
	}
	if d.reject {
		return nil, site.ErrBadCredentials
	}
	return &site.Session{}, nil
}

func TestSharedLoginManagement(t *testing.T) {
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString
	g := gateServer(t, "open", func(c *config.Config) { c.Limits.PerSite = 20 })
	d := rememberedDriver{s: g.s, cache: session.New(), manage: true}
	a, _ := url.Parse("https://localhost/a")
	b, _ := url.Parse("https://localhost/b")
	seedA, seedB := []byte("12345678901234567890"), []byte("abcdefghijklmnopqrst")
	run := func(u *url.URL, password string, seed []byte, mode string, answer site.Credentials, fail bool) *remember.Record {
		t.Helper()
		d.Driver = localLogin{password: password, seed: seed, reject: fail}
		human := &scripted{answer: answer}
		_, err := d.Login(context.Background(), u, human, nil)
		if human.mode != mode || (fail && !errors.Is(err, site.ErrBadCredentials)) || (!fail && err != nil) {
			t.Fatalf("%s: asked %s, error %v", mode, human.mode, err)
		}
		r, err := remember.Load(g.v, site.Key(u))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	run(a, "old", seedA, "credential_setup", site.Credentials{"username": "alice", "password": "old", "remember": "yes", "remember_totp": "yes", "totp_secret": b32(seedA)}, false)
	run(a, "old", seedA, "daily_approval", site.Credentials{"confirm": "SHARE", "login_name": "office"}, false)
	before := run(b, "old", seedB, "credential_setup", site.Credentials{"login_action": "JOIN", "login_name": "office", "remember": "yes", "remember_totp": "yes", "totp_secret": b32(seedB)}, false)
	wrong := run(b, "old", seedB, "shared_approval", site.Credentials{"confirm": "ROTATE", "username": "alice", "password": "wrong"}, true)
	if wrong.Revision != before.Revision || wrong.Password != "old" {
		t.Fatal("failed rotation was committed")
	}
	after := run(a, "new", seedA, "shared_approval", site.Credentials{"confirm": "ROTATE", "username": "alice", "password": "new"}, false)
	other, err := remember.Load(g.v, site.Key(b))
	if err != nil || other.Valid(time.Now()) || !bytes.Equal(other.Secret, seedB) {
		t.Fatal("rotation crossed site boundaries", err)
	}
	wrong = run(b, "new", seedB, "shared_approval", site.Credentials{"confirm": "SET_TOTP", "remember_totp": "yes", "totp_secret": b32(seedA)}, true)
	if !bytes.Equal(wrong.Secret, seedB) {
		t.Fatal("failed TOTP change was committed")
	}
	run(b, "new", seedA, "shared_approval", site.Credentials{"confirm": "SET_TOTP", "remember_totp": "yes", "totp_secret": b32(seedA)}, false)
	cleared := run(b, "new", nil, "shared_approval", site.Credentials{"confirm": "CLEAR_TOTP"}, false)
	if cleared.Password != "new" || cleared.Group != "office" || len(cleared.Secret) != 0 {
		t.Fatal("clear changed shared login")
	}
	origin, err := remember.Load(g.v, site.Key(a))
	if err != nil || origin.Revision != after.Revision || !bytes.Equal(origin.Secret, seedA) || !origin.Valid(time.Now()) {
		t.Fatal("TOTP change affected another site")
	}
}

func TestSharedLoginConsent(t *testing.T) {
	for _, values := range []site.Credentials{
		{"login_action": "JOIN", "login_name": "office"},
		{"login_action": "JOIN", "login_name": "office", "remember": "yes", "username": "alice", "password": "pw"},
		{"login_action": "SHARE", "username": "alice", "password": "pw", "login_name": "office"},
		{"login_name": "office", "remember": "yes", "username": "alice", "password": "pw"},
	} {
		a := setupAsker{human: &scripted{answer: values}, mode: "credential_setup"}
		if _, err := a.Ask(context.Background(), "login", nil); err == nil {
			t.Fatal("accepted ambiguous sharing or missing consent")
		}
	}
	for _, values := range []site.Credentials{
		{"confirm": "SET_TOTP", "totp_secret": "GEZDGNBVGY3TQOJQ"},
		{"confirm": "CLEAR_TOTP", "remember_totp": "yes"},
		{"confirm": "ROTATE", "username": "alice", "password": "pw"},
	} {
		if _, err := changeCredential(nil, &remember.Record{}, values); err == nil {
			t.Fatal("invalid credential update accepted")
		}
	}
}
