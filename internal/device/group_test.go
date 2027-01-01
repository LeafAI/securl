package device

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestOneCodePairsSeveralComputers(t *testing.T) {
	lead, peer, stranger := newComputer(t), newComputer(t), newComputer(t)
	o := newOffer(lead)
	o.Peers = []Peer{{peer.Public(), "server"}}
	scanned, err := ParseOffer(o.Code(), now)
	if err != nil || len(scanned.Peers) != 1 || !bytes.Equal(scanned.Peers[0].Computer, peer.Public()) {
		t.Fatalf("%+v %v", scanned, err)
	}
	a, b := newPhone(t, lead), newPhone(t, lead)
	text, _ := scanned.Hello("Pixel", a.d.Sign, a.d.Box, a.sign)
	j, err := lead.Join(o, text, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := scanned.Digits(a.d.ID, j.Welcome); err != nil || got != j.Digits {
		t.Errorf("%q %q %v", got, j.Digits, err)
	}
	g, err := lead.Grant(o, j.Device)
	if err != nil {
		t.Fatal(err)
	}
	d, err := peer.Accept(o, g, now)
	if err != nil || d.ID != a.d.ID {
		t.Fatalf("%+v %v", d, err)
	}
	// The device talks to the peer with the keys it has.
	p, _ := NewPairing(peer.Public(), a.d.Sign, a.box)
	ask, _ := peer.Ask(Request{Title: "x"}, now, time.Minute)
	m, _ := ask.For(d, nil)
	if _, err := p.OpenRequest(m); err != nil {
		t.Errorf("a request of the peer: %v", err)
	}

	if _, err := stranger.Accept(o, g, now); !errors.Is(err, ErrNotForUs) {
		t.Errorf("a computer that is not in the code: %v", err)
	}
	if _, err := peer.Accept(o, g, now.Add(OfferTTL)); !errors.Is(err, ErrExpired) {
		t.Errorf("late: %v", err)
	}
	if _, err := stranger.Grant(o, j.Device); err == nil {
		t.Error("a stranger granted")
	}
	swapped := g
	swapped.Device = b.d
	other := newOffer(lead)
	other.Peers = o.Peers
	elsewhere, _ := lead.Grant(other, j.Device)
	renamed := g
	renamed.Device.Name = "another"
	for name, bad := range map[string]Grant{"another device": swapped, "another code": elsewhere, "another name": renamed, "nothing": {}} {
		if _, err := peer.Accept(o, bad, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Who changes the list of computers changes the digits, and cannot make the device take a wrong list.
func TestTheDigitsCoverEveryComputer(t *testing.T) {
	lead, peer, evil := newComputer(t), newComputer(t), newComputer(t)
	o := newOffer(lead)
	o.Peers = []Peer{{peer.Public(), "server"}}
	forged := o
	forged.Peers = []Peer{{evil.Public(), "server"}}
	a := newPhone(t, lead)
	text, _ := forged.Hello("Pixel", a.d.Sign, a.d.Box, a.sign)
	if _, err := lead.Join(o, text, now); err == nil {
		t.Error("the lead took a device that saw another list")
	}
	good, _ := o.Hello("Pixel", a.d.Sign, a.d.Box, a.sign)
	j, _ := lead.Join(o, good, now)
	if got, err := forged.Digits(a.d.ID, j.Welcome); err == nil && got == j.Digits {
		t.Error("the same digits for another list")
	}
}

func TestBadListsOfComputers(t *testing.T) {
	lead := newComputer(t)
	for name, peers := range map[string][]Peer{"itself": {{lead.Public(), "x"}}, "a short key": {{[]byte("x"), "x"}}, "too many": func() (p []Peer) {
		for range MaxPeers + 1 {
			p = append(p, Peer{newComputer(t).Public(), "x"})
		}
		return
	}()} {
		o := newOffer(lead)
		o.Peers = peers
		if _, err := ParseOffer(o.Code(), now); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	o := newOffer(lead)
	for range MaxPeers {
		o.Peers = append(o.Peers, Peer{newComputer(t).Public(), "a-host-with-a-usual-name"})
	}
	t.Logf("a full code has %d characters", len(o.Code()))
	if len(o.Code()) > 2300 {
		t.Errorf("%d characters do not fit a code that a phone scans from a screen", len(o.Code()))
	}
}
