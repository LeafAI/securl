package mcpserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/sshagent"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

// testPhone is the approver app without a screen.
type testPhone struct {
	*device.Pairing
	d    device.Device
	ch   devicechannel.Channel
	sign device.Signer
	seen int64
}

type deviceEnv struct {
	*gateEnv
	chat *chatfake.Server
	old  chan string // the bot of links
	reg  *devicehub.Registry
}

var deviceChannel = device.Channel{Type: "zulip", Site: "https://chat.example.invalid", Email: "bot@example.invalid",
	Key: "key-for-a-test-0123456789abcdefg", Requests: "private/securl requests", Answers: "private/securl answers"}

// deviceServer is a daemon that was opened by a person, with n registered devices.
func deviceServer(t *testing.T, n int, idle time.Duration) (*deviceEnv, []*testPhone) {
	t.Helper()
	dir := t.TempDir()
	cfg := testConfig(t, dir)
	cfg.Vault.Dir, cfg.Vault.IdleLock, cfg.Vault.UnlockTTL = dir+"/vault", idle, 5*time.Second
	cfg.Web.TTL = 5 * time.Second
	cfg.Security.LinkViaAgent = true // the worst case: links would go to the agent
	cfg.DingTalk.Webhook = ""
	v := vault.NewWithCost(cfg.Vault.Dir, 1, 8, 1)
	if err := v.Init(gatePass); err != nil {
		t.Fatal(err)
	}
	reg := devicehub.New()
	reg.Channel = deviceChannel
	c, _ := device.NewComputer(reg.Seed)
	chat := &chatfake.Server{}
	hc := &http.Client{Transport: chat}
	var phones []*testPhone
	for range n {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		priv, pub, _ := device.NewBox()
		p, err := device.NewPairing(c.Public(), spki, priv)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := devicechannel.Open(deviceChannel, devicechannel.App, hc)
		if err != nil {
			t.Fatal(err)
		}
		ph := &testPhone{Pairing: p, ch: ch, d: device.Device{ID: p.ID(), Name: "phone", Sign: spki, Box: pub},
			sign: func(b []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, k, b) }}
		phones = append(phones, ph)
		reg = reg.With(ph.d)
	}
	if err := reg.Save(v); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	old := make(chan string, 100)
	srv, s, err := New(cfg, Options{Notifier: counting{old}, Tunnels: noTunnels{}, Log: t.Logf, Vault: v, ZulipHTTP: hc, TypedFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	s.deviceEvery = 10 * time.Millisecond
	t.Cleanup(s.Close)
	if err := s.UnlockTyped(gatePass); err != nil {
		t.Fatal(err)
	}
	return &deviceEnv{&gateEnv{s: s, cs: connect(t, s, srv), v: v, cfg: cfg, dir: dir}, chat, old, reg}, phones
}

// next waits for a request to this phone.
func (p *testPhone) next(t *testing.T) device.Request {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		msgs, _ := p.ch.Read(context.Background(), p.seen)
		for _, m := range msgs {
			p.seen = m.ID
			if r, err := p.OpenRequest(m.Text); err == nil {
				return r
			}
		}
	}
	t.Fatal("no request came to the device")
	return device.Request{}
}

func (p *testPhone) answer(t *testing.T, r device.Request, a device.Answer) {
	t.Helper()
	if a.Action == "" {
		a.Action = device.Approve
	}
	if len(r.Wake) > 0 && a.Action == device.Approve {
		a.Wake, _ = p.OpenSealed(wakePurpose, r.Wake)
	}
	text, err := p.Answer(r, a, p.sign, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ch.Send(context.Background(), text); err != nil {
		t.Fatal(err)
	}
}

// noLinks fails when anything a person could open left securl, by any way.
func (e *deviceEnv) noLinks(t *testing.T, answers ...map[string]any) {
	t.Helper()
	if len(e.old) != 0 {
		t.Errorf("%d messages went to the bot of links", len(e.old))
	}
	for _, m := range e.chat.Sent() {
		if strings.Contains(m.Content, "http") || strings.Contains(m.Content, "gitlab") || strings.HasPrefix(m.To, "[") {
			t.Errorf("a link or a name can be read in the channel: %.120s", m.Content)
		}
	}
	for _, a := range answers {
		if a["link"] != nil {
			t.Errorf("the agent was given a link: %v", a)
		}
	}
}

// askingDriver asks for what it is told to and returns what came.
type askingDriver struct {
	mode   string
	fields []site.Field
	got    chan site.Credentials
}

func (askingDriver) Name() string                                                       { return "asking" }
func (askingDriver) Match(*url.URL) bool                                                { return false }
func (askingDriver) NeedsLogin() bool                                                   { return true }
func (askingDriver) Probe(context.Context, *url.URL, *site.Session, *http.Client) error { return nil }
func (d askingDriver) Login(ctx context.Context, _ *url.URL, ask site.Asker, _ *http.Client) (*site.Session, error) {
	c, err := ask.Ask(ctx, d.mode, d.fields)
	if err != nil {
		return nil, err
	}
	d.got <- c
	return &site.Session{}, nil
}

func (e *deviceEnv) start(mode string, fields ...site.Field) (*flow.Flow, chan site.Credentials) {
	d := askingDriver{mode, fields, make(chan site.Credentials, 1)}
	base, _ := url.Parse("https://gitlab.corp.example")
	return e.s.core.mgr.Start(d, base, "read an issue", e.s.hc, nil), d.got
}

func TestALoginGoesToTheDevicesAndTheFirstAnswerCounts(t *testing.T) {
	e, phones := deviceServer(t, 2, 0)
	f, got := e.start("login")
	r0, r1 := phones[0].next(t), phones[1].next(t)
	if r0.ID != r1.ID || r0.Site != "https://gitlab.corp.example" || r0.Reason != "read an issue" || len(r0.Fields) != 2 {
		t.Errorf("%+v", r0)
	}
	phones[1].answer(t, r1, device.Answer{Fields: map[string]string{"username": "alice", "password": "pw", "confirm": "FORGET"}})
	if c := <-got; c["username"] != "alice" || c["password"] != "pw" || c["confirm"] != "" {
		t.Errorf("%v: only what was asked for is taken", c)
	}
	<-f.Done()
	phones[0].answer(t, r0, device.Answer{Fields: map[string]string{"username": "mallory"}}) // too late, and harmless
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		over := false
		msgs, _ := phones[0].ch.Read(context.Background(), 0)
		for _, m := range msgs {
			id, ok := phones[0].IsDone(m.Text)
			over = over || ok && id == r0.ID
		}
		if over {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the other device is not told")
		}
	}
	e.noLinks(t)
}

func TestTheWordsOfAnApprovalAreNotTypedInTheApp(t *testing.T) {
	e, phones := deviceServer(t, 1, 0)
	f, got := e.start("custom", site.Field{Name: "confirm_word", Label: "Type APPROVE for SSH key work", Word: "APPROVE"}, site.Field{Name: "note", Label: "Note"})
	r := phones[0].next(t)
	if len(r.Fields) != 1 || r.Fields[0].Name != "note" || !strings.Contains(r.Detail, "SSH key work") {
		t.Errorf("%+v", r)
	}
	phones[0].answer(t, r, device.Answer{Fields: map[string]string{"note": "x"}})
	if c := <-got; c["confirm_word"] != "APPROVE" {
		t.Errorf("%v", c)
	}
	<-f.Done() // a request for a site joins one that is still under way

	f, got = e.start("daily_approval", site.Field{Name: "confirm"})
	r = phones[0].next(t)
	phones[0].answer(t, r, device.Answer{Choice: "SHARE", Fields: map[string]string{"login_name": "corp", "password": "not asked for"}})
	if c := <-got; c["confirm"] != "SHARE" || c["login_name"] != "corp" || c["password"] != "" {
		t.Errorf("%v", c)
	}
	<-f.Done()
	f, _ = e.start("daily_approval", site.Field{Name: "confirm"})
	phones[0].answer(t, phones[0].next(t), device.Answer{Choice: "ERASE"})
	if <-f.Done(); f.Result().Err == nil {
		t.Error("a choice that was not offered was taken")
	}
}

func TestARejectionAndAnExpiryNeverBecomeALink(t *testing.T) {
	e, phones := deviceServer(t, 1, 0)
	f, _ := e.start("login")
	phones[0].answer(t, phones[0].next(t), device.Answer{Action: device.Reject, Reason: "not me"})
	<-f.Done()
	if err := f.Result().Err; err == nil || !strings.Contains(err.Error(), "not me") {
		t.Errorf("%v", err)
	}
	f, _ = e.start("totp")
	<-f.Done() // nobody answers
	if f.Result().Err != flow.ErrHumanTimeout {
		t.Errorf("%v", f.Result().Err)
	}
	e.chat.SetDown(true)
	f, _ = e.start("login")
	<-f.Done()
	if f.Result().Err == nil {
		t.Error("a request that could not be delivered did not fail")
	}
	e.chat.SetDown(false)
	out, _ := e.call(t, "session_open", map[string]any{"url": "https://gitlab.corp.example", "site": "gitlab", "max_block_seconds": 1})
	e.noLinks(t, out)
}

func TestARemovedDeviceIsNotHeard(t *testing.T) {
	e, phones := deviceServer(t, 2, 0)
	f, got := e.start("login")
	r := phones[0].next(t)
	next, _ := e.reg.Without(phones[0].d.ID)
	if err := next.Save(e.v); err != nil {
		t.Fatal(err)
	}
	phones[0].answer(t, r, device.Answer{Fields: map[string]string{"username": "u", "password": "p"}})
	select {
	case <-got:
		t.Error("the answer of a removed device was taken")
	case <-f.Done():
	}
	e.noLinks(t)
}

func TestADeviceWakesAnIdleVault(t *testing.T) {
	e, phones := deviceServer(t, 2, 300*time.Millisecond)
	for round := range 2 { // the one-time key is new each time
		for end := time.Now().Add(10 * time.Second); !e.v.Wiped(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the vault did not lock")
			}
		}
		out := make(chan map[string]any, 1)
		go func() { m, _ := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 10}); out <- m }()
		r := phones[round].next(t)
		if len(r.Fields) != 0 || len(r.Wake) == 0 || strings.Contains(strings.ToLower(r.Title+r.Detail), "passphrase") {
			t.Fatalf("the app must not ask for the passphrase: %+v", r)
		}
		phones[round].answer(t, r, device.Answer{})
		if m := <-out; m["status"] != "unlocked" {
			t.Fatalf("%v", m)
		}
	}
	e.noLinks(t)
}

func TestAnIdleVaultIsNotOpenedByAnAnswerWithoutItsKey(t *testing.T) {
	e, phones := deviceServer(t, 1, 300*time.Millisecond)
	for !e.v.Wiped() {
		time.Sleep(10 * time.Millisecond)
	}
	out := make(chan map[string]any, 1)
	go func() { m, _ := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 10}); out <- m }()
	r := phones[0].next(t)
	r.Wake = nil
	phones[0].answer(t, r, device.Answer{Wake: make([]byte, 32)})
	if m := <-out; m["code"] != "vault_locked" || !e.v.Wiped() {
		t.Errorf("%v", m)
	}
	e.noLinks(t)
}

// While the vault is idle another process may add or remove a device. What was kept is then out of date, and only a terminal is left.
func TestAnIdleVaultThatWasChangedNeedsATerminal(t *testing.T) {
	e, _ := deviceServer(t, 1, 300*time.Millisecond)
	for !e.v.Wiped() {
		time.Sleep(10 * time.Millisecond)
	}
	other := vault.New(e.cfg.Vault.Dir)
	if err := other.Unlock(gatePass); err != nil {
		t.Fatal(err)
	}
	if err := devicehub.New().Save(other); err != nil {
		t.Fatal(err)
	}
	other.Lock()
	n := len(e.chat.Sent())
	out, isErr := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 1})
	if !isErr || out["code"] != codeTypedUnlock || len(e.chat.Sent()) != n {
		t.Errorf("%v", out)
	}
	e.noLinks(t, out)
}

func TestAnSSHSignatureIsApprovedInTheApp(t *testing.T) {
	e, phones := deviceServer(t, 1, 0)
	if _, err := sshkeys.Generate(e.v, "work", "", ""); err != nil {
		t.Fatal(err)
	}
	ids, _ := e.s.Identities()
	done := make(chan error, 1)
	go func() {
		_, err := e.s.Sign(context.Background(), ids[0].Public.Marshal(), []byte("data"), sshagent.Caller{})
		done <- err
	}()
	r := phones[0].next(t)
	if !strings.Contains(r.Title, "SSH") || !strings.Contains(r.Detail, "work") || len(r.Fields) != 0 {
		t.Errorf("%+v", r)
	}
	phones[0].answer(t, r, device.Answer{})
	if err := <-done; err != nil {
		t.Errorf("%v", err)
	}
	e.noLinks(t)
}

// The idle time does not run while a person is answering, and runs again afterwards.
func TestTheVaultStaysOpenWhileAPersonAnswers(t *testing.T) {
	e, phones := deviceServer(t, 1, 300*time.Millisecond)
	_, got := e.start("login")
	r := phones[0].next(t)
	time.Sleep(900 * time.Millisecond)
	if e.v.Wiped() {
		t.Fatal("the vault was locked under the person who was answering")
	}
	phones[0].answer(t, r, device.Answer{Fields: map[string]string{"username": "alice", "password": "pw"}})
	if c := <-got; c["username"] != "alice" {
		t.Errorf("%v", c)
	}
	for end := time.Now().Add(10 * time.Second); !e.v.Wiped(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the idle time does not run any more")
		}
	}
}
