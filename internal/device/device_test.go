package device

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

type phone struct {
	*Pairing
	d    Device
	sign Signer
	box  []byte
}

func newKeys(t *testing.T) (spki []byte, sign Signer) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ = x509.MarshalPKIXPublicKey(&k.PublicKey)
	return spki, func(b []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, k, b) }
}

func newPhone(t *testing.T, c *Computer) phone {
	t.Helper()
	spki, sign := newKeys(t)
	priv, pub, err := NewBox()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPairing(c.Public(), spki, priv)
	if err != nil {
		t.Fatal(err)
	}
	return phone{p, Device{ID: p.ID(), Name: "phone", Sign: spki, Box: pub}, sign, priv}
}

func newComputer(t *testing.T) *Computer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	c, err := NewComputer(seed)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var now = time.Unix(1_800_000_000, 0)

func ask(t *testing.T, c *Computer) *Pending {
	t.Helper()
	p, err := c.Ask(Request{Host: "laptop", Title: "Login", Site: "gitlab.corp.example", Mode: "login", Reason: "read an issue",
		Fields: []Field{{Name: "password", Label: "Password", Secret: true}}}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestARequestIsAnsweredOnceAndTheChannelReadsNothing(t *testing.T) {
	c := newComputer(t)
	a, b := newPhone(t, c), newPhone(t, c)
	p := ask(t, c)
	text, err := p.For(a.d, []byte("wake-secret"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := a.OpenRequest(text)
	if err != nil || r.Site != "gitlab.corp.example" || string(r.Wake) != "wake-secret" || r.Fields[0].Name != "password" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := b.OpenRequest(text); !errors.Is(err, ErrNotForUs) {
		t.Errorf("another device: %v", err)
	}
	first, err := a.Answer(r, Answer{Action: Approve, Fields: map[string]string{"password": "hunter2-hunter2"}}, a.sign, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{text, first} {
		for _, w := range []string{"gitlab", "issue", "hunter2", "wake-secret"} {
			if strings.Contains(s, w) {
				t.Errorf("%q can be read", w)
			}
		}
	}
	devices := []Device{a.d, b.d}
	got, from, err := p.Take(first, devices, now)
	if err != nil || got.Fields["password"] != "hunter2-hunter2" || from.ID != a.d.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if _, _, err := p.Take(first, devices, now); !errors.Is(err, ErrAnswered) {
		t.Errorf("a second time: %v", err)
	}
	if id, ok := b.IsDone(p.Done()); !ok || id != r.ID {
		t.Error("the other device is not told")
	}
}

func TestAnswersThatAreRefused(t *testing.T) {
	c := newComputer(t)
	a, stranger := newPhone(t, c), newPhone(t, c)
	p, other := ask(t, c), ask(t, c)
	open := func(p *Pending, ph phone) Request {
		text, _ := p.For(ph.d, nil)
		r, err := ph.OpenRequest(text)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	yes := Answer{Action: Approve}
	good, _ := a.Answer(open(p, a), yes, a.sign, now)
	foreign, _ := a.Answer(open(other, a), yes, a.sign, now)
	unknown, _ := stranger.Answer(open(p, stranger), yes, stranger.sign, now)
	stolen, _ := a.Answer(open(p, a), yes, stranger.sign, now) // the encryption key without the signing key
	h, ct, _ := Parse(good)
	ct[len(ct)-1] ^= 1
	relabelled, _, _ := Parse(foreign)
	relabelled.ID = p.Request.ID
	_, fct, _ := Parse(foreign)
	badAction, _ := a.Answer(open(p, a), Answer{Action: "maybe"}, a.sign, now)
	for name, text := range map[string]string{"for another request": foreign, "a removed or unknown device": unknown, "another's signature": stolen,
		"changed": h.text(ct), "relabelled": relabelled.text(fct), "no action": badAction, "nonsense": "hello", "a request": func() string { s, _ := p.For(a.d, nil); return s }()} {
		if _, _, err := p.Take(text, []Device{a.d}, now); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, _, err := p.Take(good, []Device{a.d}, now.Add(10*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Errorf("late: %v", err)
	}
	if _, err := a.Answer(open(p, a), yes, a.sign, now.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Errorf("the app answers an expired request: %v", err)
	}
	if _, _, err := p.Take(good, []Device{a.d}, now); err != nil {
		t.Errorf("a refused answer spoiled the request: %v", err)
	}
}

func TestADeviceTakesRequestsOnlyFromItsComputer(t *testing.T) {
	c, evil := newComputer(t), newComputer(t)
	a := newPhone(t, c)
	text, _ := ask(t, evil).For(a.d, nil)
	if _, err := a.OpenRequest(text); err == nil {
		t.Error("a request of a stranger was shown")
	}
	h, ct, _ := Parse(text)
	h.Computer = c.ID()
	if _, err := a.OpenRequest(h.text(ct)); err == nil {
		t.Error("a request under a borrowed name was shown")
	}
	done, _, _ := Parse(ask(t, evil).Done())
	done.Computer = c.ID()
	if _, ok := a.IsDone(done.text(make([]byte, 64))); ok {
		t.Error("a stranger can make a request disappear")
	}
}

func TestARequestThatIsTooLongIsNotCut(t *testing.T) {
	c := newComputer(t)
	a := newPhone(t, c)
	p, _ := c.Ask(Request{Detail: strings.Repeat("x", 9000)}, now, time.Minute)
	if _, err := p.For(a.d, nil); !errors.Is(err, ErrTooLong) {
		t.Errorf("%v", err)
	}
}

func TestSecretsSealedToADevice(t *testing.T) {
	c := newComputer(t)
	a, b := newPhone(t, c), newPhone(t, c)
	ct, err := c.SealTo(a.d, "idle", []byte("one-time key"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.OpenSealed("idle", ct); err != nil || string(got) != "one-time key" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := a.OpenSealed("other", ct); err == nil {
		t.Error("opened for another purpose")
	}
	if _, err := b.OpenSealed("idle", ct); err == nil {
		t.Error("opened by another device")
	}
}

func newOffer(c *Computer) Offer {
	o := Offer{Computer: c.Public(), Host: "laptop", Secret: make([]byte, 32), Expires: now.Add(OfferTTL).Unix(),
		Channel: Channel{Type: "zulip", Site: "https://chat.example", Email: "bot@chat.example", Key: "k", Requests: "securl/requests", Answers: "securl/answers"}}
	rand.Read(o.Secret)
	return o
}

func TestPairing(t *testing.T) {
	c := newComputer(t)
	o := newOffer(c)
	scanned, err := ParseOffer(o.Code(), now)
	if err != nil || scanned.Channel != o.Channel {
		t.Fatalf("%+v %v", scanned, err)
	}
	a := newPhone(t, c)
	text, err := scanned.Hello("Rick's phone\x1b[2J", a.d.Sign, a.d.Box, a.sign)
	if err != nil {
		t.Fatal(err)
	}
	j, err := c.Join(o, text, now)
	if err != nil || j.Device.ID != a.d.ID || strings.ContainsRune(j.Device.Name, 0x1b) || len(j.Digits) != 6 {
		t.Fatalf("%+v %v", j, err)
	}
	if got, err := scanned.Digits(a.d.ID, j.Welcome); err != nil || got != j.Digits {
		t.Errorf("the digits differ: %q %q %v", got, j.Digits, err)
	}
	// The number is new each time, so nobody can choose keys for digits that are already on the other screen.
	if k, _ := c.Join(o, text, now); k.Welcome == j.Welcome {
		t.Error("the same number twice")
	}
	if _, err := c.Join(o, text, now.Add(OfferTTL)); !errors.Is(err, ErrExpired) {
		t.Errorf("late: %v", err)
	}
	if _, err := ParseOffer(o.Code(), now.Add(OfferTTL)); err == nil {
		t.Error("an old code was read")
	}
	if len(o.Code()) > 700 {
		t.Errorf("a code of %d characters is hard to scan", len(o.Code()))
	}
}

func TestPairingRefusesWhoDoesNotKnowTheCodeOrHoldTheKey(t *testing.T) {
	c := newComputer(t)
	o, guess := newOffer(c), newOffer(c)
	a, b := newPhone(t, c), newPhone(t, c)
	wrongSecret, _ := guess.Hello("x", a.d.Sign, a.d.Box, a.sign)
	h, ct, _ := Parse(wrongSecret)
	h.ID = o.id()
	borrowed, _ := o.Hello("x", a.d.Sign, a.d.Box, b.sign)
	for name, text := range map[string]string{"another code": wrongSecret, "a relabelled one": h.text(ct), "a key it does not hold": borrowed} {
		if _, err := c.Join(o, text, now); err == nil {
			t.Errorf("%s: joined", name)
		}
	}
	text, _ := o.Hello("x", a.d.Sign, a.d.Box, a.sign)
	j, _ := c.Join(o, text, now)
	evil := newComputer(t)
	eo := o
	eo.Computer = evil.Public()
	et, _ := eo.Hello("x", a.d.Sign, a.d.Box, a.sign)
	ej, _ := evil.Join(eo, et, now)
	if _, err := o.Digits(a.d.ID, ej.Welcome); err == nil {
		t.Error("digits from a computer that is not in the code")
	}
	if _, err := o.Digits(b.d.ID, j.Welcome); err == nil {
		t.Error("the welcome of another device")
	}
}
