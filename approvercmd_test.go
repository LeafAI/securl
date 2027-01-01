package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/vault"
)

func approverRig(t *testing.T) (*approverCmd, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "none.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.File = filepath.Join(dir, "audit.log")
	v := vault.NewWithCost(filepath.Join(dir, "vault"), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	out := &bytes.Buffer{}
	return &approverCmd{cfg: cfg, v: v, out: out, errOut: out, secret: func() (string, error) { return "correct horse battery staple", nil }}, out
}

func aPhone(t *testing.T) approver.Phone {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return approver.Phone{ID: approver.PhoneID(b), Name: "Pixel", Key: b, Paired: time.Now()}
}

func TestApproverPairsOnlyWhenThePersonConfirmsTheNumber(t *testing.T) {
	for typed, paired := range map[string]bool{"y\n": true, "n\n": false, "\n": false} {
		c, out := approverRig(t)
		ph := aPhone(t)
		c.in = strings.NewReader(typed)
		var finished *bool
		c.invite = func(_ context.Context, _ []byte) (approver.Joined, func(bool), error) {
			return approver.Joined{Phone: ph, Check: "123456"}, func(ok bool) { finished = &ok }, nil
		}
		code := c.run(t.Context(), []string{"pair"})
		if (code == 0) != paired || finished == nil || *finished != paired || !strings.Contains(out.String(), "123 456") {
			t.Errorf("%q: exit %d, told the phone %v:\n%s", typed, code, finished, out)
		}
		if c.v.State() != vault.Locked {
			t.Error("the vault was left open")
		}
		c.v.Unlock("correct horse battery staple")
		if p, err := approver.Load(c.v); err != nil || p.Active() != paired {
			t.Errorf("%q: %+v %v", typed, p, err)
		}
	}
}

func TestApproverListWebAndRemove(t *testing.T) {
	c, out := approverRig(t)
	ph := aPhone(t)
	c.v.Unlock("correct horse battery staple")
	p, _ := approver.New()
	if err := approver.Add(c.v, p.Seed, ph); err != nil {
		t.Fatal(err)
	}
	c.v.Lock()
	for _, s := range []struct {
		args string
		code int
		says string
	}{
		{"", 2, "usage"}, {"nope", 2, "usage"}, {"web maybe", 2, "usage"},
		{"list", 0, "Pixel"}, {"list", 0, "only in the app"},
		{"web on", 0, ""}, {"list", 0, "web page too"}, {"web off", 0, ""},
		{"remove 0000", 1, "no phone"}, {"remove " + ph.ID, 0, "Pixel"}, {"list", 0, "No phone"},
	} {
		out.Reset()
		if code := c.run(t.Context(), strings.Fields(s.args)); code != s.code || !strings.Contains(out.String(), s.says) {
			t.Errorf("%q: exit %d, want %d and %q:\n%s", s.args, code, s.code, s.says, out)
		}
	}
	b, _ := os.ReadFile(c.cfg.Audit.File)
	for _, e := range []string{`"phone_page"`, `"phone_removed"`} {
		if !strings.Contains(string(b), e) {
			t.Errorf("the audit log lacks %s: %s", e, b)
		}
	}
	c.secret = nil
	if code := c.run(t.Context(), []string{"list"}); code != 1 {
		t.Error("it ran without a terminal")
	}
}
