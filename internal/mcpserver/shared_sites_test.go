package mcpserver

import (
	"bytes"
	"context"
	"encoding/base32"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/generic"
	"github.com/LeafAI/securl/internal/site/hcvault"
	"github.com/LeafAI/securl/internal/site/oauth2flow"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
)

// Exercise real driver scopes and page choices without making network requests.
// Every root must retain its own grant and optional seed across rotation.
func TestOneLoginAcrossWebsiteDrivers(t *testing.T) {
	g := gateServer(t, "open", nil)
	var drivers []site.Driver
	add := func(d site.Driver, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		drivers = append(drivers, d)
	}
	for _, name := range []string{"gitlab", "archery", "kubesphere", "jenkins", "kibana", "nightingale"} {
		add(site.Resolve(name, nil))
	}
	add(generic.New(generic.Spec{Name: "portal", Steps: []generic.Step{{Method: "POST", Path: "/login"}}}))
	add(hcvault.New(hcvault.Spec{Name: "vault", MatchHost: "localhost", Policy: hcvault.Policy{Allowed: []string{"secret/data/app"}}}))
	add(oauth2flow.New(oauth2flow.Spec{Name: "oauth", IDP: oauth2flow.IDP{Type: "gitlab", URL: "https://localhost:7443"}}))
	rotateAt := len(drivers) - 1
	drivers = append(drivers, drivers[0]) // another instance of the same driver

	now := time.Now()
	roots := make([]string, len(drivers))
	seeds := make([][]byte, len(drivers))
	for i, d := range drivers {
		root := &url.URL{Scheme: "https", Host: fmt.Sprintf("localhost:%d", 8000+i)}
		roots[i] = site.Key(root)
		if !g.s.enrollmentAllowed(root, d) {
			t.Fatalf("%s cannot enroll", d.Name())
		}
		binding, err := remember.BindingOf(d)
		if err != nil {
			t.Fatal(err)
		}
		answer := site.Credentials{"login_action": "JOIN", "login_name": "team", "remember": "yes"}
		if i == 0 {
			answer["login_action"] = "SHARE"
			answer["username"], answer["password"] = "alice", "before"
		}
		if i%2 == 0 {
			seeds[i] = bytes.Repeat([]byte{byte(i + 1)}, 20)
			answer["remember_totp"] = "yes"
			answer["totp_secret"] = base32.StdEncoding.EncodeToString(seeds[i])
		}
		a := setupAsker{vault: g.v, human: &scripted{answer: answer}, mode: "credential_setup", record: remember.Record{Site: d.Name(), Binding: binding}}
		pair, err := a.Ask(context.Background(), "login", site.LoginFields)
		if err != nil || len(pair) != 2 || pair["username"] != "alice" || pair["password"] != "before" || !bytes.Equal(a.record.Secret, seeds[i]) {
			t.Fatalf("%s did not receive just the shared pair: %v", d.Name(), err)
		}
		if _, err := remember.EnrollApproved(g.v, roots[i], a.record, nil, false, now, remember.Lifetime); err != nil {
			t.Fatal(err)
		}
	}

	// Rotate from a different driver than the one that created the login.
	old, err := remember.Load(g.v, roots[rotateAt])
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := changeCredential(g.v, old, site.Credentials{"confirm": "ROTATE", "username": "alice", "password": "after"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remember.EnrollApproved(g.v, roots[rotateAt], *rotated, old, false, now, remember.Lifetime); err != nil {
		t.Fatal(err)
	}
	for i, d := range drivers {
		r, err := remember.Load(g.v, roots[i])
		if err != nil || !r.Matches(d) || r.Password != "after" || r.Valid(now) != (i == rotateAt) || !bytes.Equal(r.Secret, seeds[i]) {
			t.Fatalf("%s lost its scope, site seed or grant isolation: %v", d.Name(), err)
		}
	}
}

func TestSiteListReportsSharingWithoutVaultAccess(t *testing.T) {
	g := gateServer(t, "locked", nil)
	out, bad := g.call(t, "site_list", map[string]any{})
	if bad {
		t.Fatal(out)
	}
	want := map[string]bool{"gitlab": true, "archery": true, "kubesphere": true, "jenkins": true, "kibana": true, "nightingale": true, "skywalking": false}
	for _, entry := range out["sites"].([]any) {
		row := entry.(map[string]any)
		name := row["name"].(string)
		if supported, ok := want[name]; ok {
			if row["supports_shared_login"] != supported {
				t.Errorf("wrong sharing capability for %s", name)
			}
			delete(want, name)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing drivers: %v", want)
	}
	manual, err := oauth2manual.New(oauth2manual.Spec{Name: "manual", IDP: oauth2manual.IDP{Host: "localhost"}})
	if err != nil || remember.Supports(manual) {
		t.Fatalf("manual OAuth cannot use a password pair: %v", err)
	}
}
