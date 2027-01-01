package device

import (
	"crypto/ed25519"
	"errors"
	"time"
)

// One code can pair a device with several computers. The computer that shows it, the lead, has the others in the code as peers. The digits
// cover all of them, and the person compares them once, at the lead. The lead then signs a grant for the device, and each peer takes it
// because it was told beforehand, over a way that it trusts, whose code this is.

// MaxPeers is how many other computers a code can hold and still be scanned well.
const MaxPeers = 8

// Peer is another computer of a code.
type Peer struct {
	Computer ed25519.PublicKey `json:"c"`
	Host     string            `json:"h"`
}

// peers is what signatures and digits cover of the other computers.
func (o Offer) peers() []byte {
	parts := [][]byte{[]byte("peers")}
	for _, p := range o.Peers {
		parts = append(parts, p.Computer, []byte(p.Host))
	}
	return bind(parts...)
}

func (o Offer) checkPeers() error {
	if len(o.Peers) > MaxPeers {
		return errors.New("the pairing code names too many computers")
	}
	seen := map[string]bool{string(o.Computer): true}
	for _, p := range o.Peers {
		if len(p.Computer) != ed25519.PublicKeySize || seen[string(p.Computer)] {
			return errors.New("the pairing code names a computer twice, or a bad key")
		}
		seen[string(p.Computer)] = true
	}
	return nil
}

// Grant says to the peers of a code that the person confirmed this device at the lead.
type Grant struct {
	Device Device `json:"device"`
	Sig    []byte `json:"sig"`
}

func (o Offer) grantText(d Device) []byte {
	return bind([]byte("grant"), []byte(o.id()), o.peers(), []byte(d.Name), d.Sign, d.Box)
}

// Grant is for the lead, after the person has confirmed the digits.
func (c *Computer) Grant(o Offer, d Device) (Grant, error) {
	if !c.Public().Equal(o.Computer) {
		return Grant{}, errors.New("device: only the computer that showed the code can grant")
	}
	return Grant{Device: d, Sig: ed25519.Sign(c.key, o.grantText(d))}, nil
}

// Accept is for a peer: it returns the device of a grant that the lead of this code signed.
func (c *Computer) Accept(o Offer, g Grant, now time.Time) (Device, error) {
	named := false
	for _, p := range o.Peers {
		named = named || c.Public().Equal(p.Computer)
	}
	if !named {
		return Device{}, ErrNotForUs
	}
	if now.Unix() >= o.Expires {
		return Device{}, ErrExpired
	}
	d := g.Device
	if len(o.Computer) != ed25519.PublicKeySize || d.check() != nil || d.Name != cleanName(d.Name) || !ed25519.Verify(o.Computer, o.grantText(d), g.Sig) {
		return Device{}, ErrRefused
	}
	d.Paired = now.UTC().Truncate(time.Second)
	return d, nil
}
