// Package devicehub is securl's side of its registered devices: which there are, and asking them.
package devicehub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/vault"
)

// Entry is the vault entry that holds the registry.
const Entry = "devices/registry"

// Registry is this securl's signing key, its devices and the channel to them.
type Registry struct {
	Seed    []byte          `json:"seed"`
	Devices []device.Device `json:"devices"`
	Channel device.Channel  `json:"channel"`           // as securl uses it
	Mention int64           `json:"mention,omitempty"` // the Zulip user whose attention a request asks for
}

// New makes a registry with a signing key and no device.
func New() *Registry {
	r := &Registry{Seed: make([]byte, ed25519.SeedSize)}
	rand.Read(r.Seed)
	return r
}

// Active says whether a device is registered.
func (r *Registry) Active() bool { return r != nil && len(r.Devices) > 0 }

// Decode reads a registry; no bytes are no registry.
func Decode(b []byte) (*Registry, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var r Registry
	if json.Unmarshal(b, &r) != nil || len(r.Seed) != ed25519.SeedSize {
		return nil, errors.New("the list of devices in the vault cannot be read")
	}
	return &r, nil
}

// Load reads the registry from the vault, nil when there is none.
func Load(get func(string) ([]byte, error)) (*Registry, error) {
	b, err := get(Entry)
	if errors.Is(err, vault.ErrNoEntry) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// Save writes the registry to the vault.
func (r *Registry) Save(v *vault.Vault) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return v.Put(Entry, b)
}

// With returns the registry with a device added.
func (r Registry) With(d device.Device) *Registry {
	r.Devices = append(slices.Clone(r.Devices), d)
	return &r
}

// Without returns the registry without a device, and whether it was there.
func (r Registry) Without(id string) (*Registry, bool) {
	n := len(r.Devices)
	r.Devices = slices.DeleteFunc(slices.Clone(r.Devices), func(d device.Device) bool { return d.ID == id })
	return &r, len(r.Devices) < n
}

// Asker asks the devices of a registry.
type Asker struct {
	Registry *Registry
	HTTP     *http.Client
	Every    time.Duration     // how often answers are looked for (default 2 s)
	Wakes    map[string][]byte // for each device, what opens the idle vault
	Log      func(string, ...any)
	// Still, when set, reads the registry again when an answer has come: a device that was removed meanwhile is not heard.
	Still func() (*Registry, error)
}

// Ask sends the request to every device and returns the first valid answer. A deadline that passes is context.DeadlineExceeded.
func (a *Asker) Ask(ctx context.Context, r device.Request, ttl time.Duration) (device.Answer, device.Device, error) {
	var none device.Answer
	c, err := device.NewComputer(a.Registry.Seed)
	if err != nil {
		return none, device.Device{}, err
	}
	ch, err := devicechannel.Open(a.Registry.Channel, devicechannel.Computer, a.HTTP)
	if err != nil {
		return none, device.Device{}, err
	}
	p, err := c.Ask(r, time.Now(), ttl)
	if err != nil {
		return none, device.Device{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	var sent []int64
	var last error
	for _, d := range a.Registry.Devices {
		text, err := p.For(d, a.Wakes[d.ID])
		if err == nil {
			var id int64
			if id, err = ch.Send(ctx, a.mention()+text); err == nil {
				sent = append(sent, id)
				continue
			}
		}
		last = err
		a.log("the request could not be sent to the device %q: %v", d.Name, err)
	}
	if len(sent) == 0 {
		return none, device.Device{}, fmt.Errorf("no device could be asked: %w", last)
	}
	var got device.Answer
	var from device.Device
	var answerID int64
	devicechannel.Follow(ctx, ch, sent[0], max(a.Every, time.Millisecond), func(m devicechannel.Message) bool {
		devices := a.Registry.Devices
		if a.Still != nil {
			now, err := a.Still()
			if err != nil {
				a.log("an answer was not taken: %v", err)
				return false
			}
			if now == nil {
				return false
			}
			devices = now.Devices
		}
		ans, d, err := p.Take(m.Text, devices, time.Now())
		if err != nil {
			if !errors.Is(err, device.ErrNotForUs) {
				a.log("an answer was refused: %v", err)
			}
			return false
		}
		got, from, answerID = ans, d, m.ID
		return true
	}, func(err error) {
		if err != nil {
			a.log("the device channel cannot be read (%v); trying again", err)
		} else {
			a.log("the device channel can be read again")
		}
	})
	done := from.ID != ""
	if done || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		go a.tidy(ch, p, append(sent, answerID))
	}
	if !done {
		return none, device.Device{}, ctx.Err()
	}
	return got, from, nil
}

func (a *Asker) mention() string {
	if a.Registry.Mention <= 0 {
		return ""
	}
	return fmt.Sprintf("@**|%d** ", a.Registry.Mention)
}

func (a *Asker) log(format string, args ...any) {
	if a.Log != nil {
		a.Log(format, args...)
	}
}

// tidy tells the devices that the request is over and removes its messages, where the bot may.
func (a *Asker) tidy(ch devicechannel.Channel, p *device.Pending, ids []int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := ch.Send(ctx, p.Done()); err != nil {
		a.log("the devices could not be told that a request is over: %v", err)
	}
	for _, id := range ids {
		if id > 0 {
			ch.Remove(ctx, id)
		}
	}
}
