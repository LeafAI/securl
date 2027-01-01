package devicehub

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
)

// ErrNobody is a code that no device answered in time.
var ErrNobody = errors.New("no device answered; nothing was registered")

// Pairing is one showing of a code.
type Pairing struct {
	Registry *Registry
	ForApp   device.Channel // the channel as the app uses it
	Host     string
	Peers    []device.Peer
	HTTP     *http.Client
	Every    time.Duration
	Show     func(device.Offer) error // shows the code
	Trouble  func(error)
}

// Run shows a code and returns the first device that answers it. The person still has to compare the digits before it is registered.
func (p Pairing) Run(ctx context.Context) (device.Offer, device.Joined, error) {
	var j device.Joined
	fail := func(err error) (device.Offer, device.Joined, error) { return device.Offer{}, device.Joined{}, err }
	c, err := device.NewComputer(p.Registry.Seed)
	if err != nil {
		return fail(err)
	}
	ch, err := devicechannel.Open(p.Registry.Channel, devicechannel.Computer, p.HTTP)
	if err != nil {
		return fail(err)
	}
	old, err := ch.Read(ctx, 0)
	if err != nil {
		return fail(err)
	}
	var after int64
	if len(old) > 0 {
		after = old[len(old)-1].ID
	}
	o := device.Offer{Computer: c.Public(), Host: p.Host, Secret: make([]byte, 32), Expires: time.Now().Add(device.OfferTTL).Unix(), Channel: p.ForApp, Peers: p.Peers}
	rand.Read(o.Secret)
	if err := p.Show(o); err != nil {
		return fail(err)
	}
	wait, cancel := context.WithTimeout(ctx, device.OfferTTL)
	defer cancel()
	devicechannel.Follow(wait, ch, after, max(p.Every, time.Millisecond), func(m devicechannel.Message) bool {
		got, err := c.Join(o, m.Text, time.Now())
		if err != nil {
			return false
		}
		j = got
		ch.Remove(wait, m.ID)
		return true
	}, func(err error) {
		if err != nil && p.Trouble != nil {
			p.Trouble(err)
		}
	})
	if j.Digits == "" {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		return fail(ErrNobody)
	}
	if _, err := ch.Send(wait, j.Welcome); err != nil {
		return fail(err)
	}
	return o, j, nil
}
