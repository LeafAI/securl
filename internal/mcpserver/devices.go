package mcpserver

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"crypto/aes"
	"crypto/cipher"

	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/vault"
)

// deviceState is what is kept of the devices while the vault is locked after its idle time: enough to ask them, and the vault's key
// encrypted with a one-time key that only they can give back.
type deviceState struct {
	mu       sync.Mutex
	registry *devicehub.Registry
	wakes    map[string][]byte // the one-time key, encrypted to each device
	sealed   []byte            // the vault's key under the one-time key
	http     *http.Client
}

var errVaultChanged = errors.New("the vault was changed by another process while it was locked: unlock it in a terminal")

const wakePurpose = "idle"

// registry is the list of devices as it is now, nil when there is none. An error is never "no device".
func (s *Server) registry() (*devicehub.Registry, error) {
	if s.vault.State() == vault.Unlocked {
		return devicehub.Load(s.vault.GetCurrent)
	}
	if s.vault.ChangedSinceIdle() {
		if s.typedFirst {
			return nil, errVaultChanged
		}
		return nil, nil // it was never open in this process: a server that is unlocked by link
	}
	s.idleDevices.mu.Lock()
	defer s.idleDevices.mu.Unlock()
	return s.idleDevices.registry, nil
}

// deviceHTTP is one client for all requests to devices, so that connections are used again.
func (s *Server) deviceHTTP(proxy string) (*http.Client, error) {
	s.idleDevices.mu.Lock()
	defer s.idleDevices.mu.Unlock()
	var err error
	if s.idleDevices.http == nil {
		s.idleDevices.http, err = proxyurl.Client(proxy)
	}
	return s.idleDevices.http, err
}

// askDevices is flow.Config.Devices.
func (s *Server) askDevices() (flow.Devices, error) {
	r, err := s.registry()
	if err != nil {
		return nil, err
	}
	if !r.Active() {
		return nil, nil
	}
	s.idleDevices.mu.Lock()
	wakes := s.idleDevices.wakes
	s.idleDevices.mu.Unlock()
	if s.vault.State() == vault.Unlocked {
		wakes = nil
	}
	hc := s.zulipHTTP
	if z := s.cfg.ZulipLinks; hc == nil && z != nil {
		if hc, err = s.deviceHTTP(z.Proxy); err != nil {
			return nil, err
		}
	}
	return &devicehub.Asker{Registry: r, HTTP: hc, Every: s.deviceEvery, Wakes: wakes, Log: s.log, Still: s.registry}, nil
}

func (s *Server) onDevice(f *flow.Flow, d device.Device, mode string, round int) {
	s.audit.Record(audit.Event{Event: "device_answer", Site: f.Site, Host: f.Base.Host, Round: round, Delivery: "device " + d.ID})
}

// sealForDevices runs as the idle time ends, with the vault still open.
func (s *Server) sealForDevices(master []byte, get func(string) []byte) {
	st := &s.idleDevices
	st.mu.Lock()
	defer st.mu.Unlock()
	st.registry, st.wakes, st.sealed = nil, nil, nil
	r, err := devicehub.Decode(get(devicehub.Entry))
	if err != nil {
		s.log("%v", err)
		return
	}
	if st.registry = r; !r.Active() {
		return
	}
	c, err := device.NewComputer(r.Seed)
	if err != nil {
		s.log("%v", err)
		return
	}
	once := make([]byte, 32)
	defer clear(once)
	rand.Read(once)
	g, err := onceCipher(once)
	if err != nil {
		s.log("%v", err)
		return
	}
	// The key is used for one message, so its nonce can be fixed.
	st.sealed = g.Seal(nil, make([]byte, g.NonceSize()), master, []byte(wakePurpose))
	st.wakes = map[string][]byte{}
	for _, d := range r.Devices {
		if ct, err := c.SealTo(d, wakePurpose, once); err != nil {
			s.log("the device %q cannot wake securl: %v", d.Name, err)
		} else {
			st.wakes[d.ID] = ct
		}
	}
}

func onceCipher(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// cannotWake says why the vault cannot be opened from a device although there is one: then only a terminal is left.
func (s *Server) cannotWake() *ToolError {
	r, err := s.registry()
	if err == nil && !r.Active() {
		return nil
	}
	s.idleDevices.mu.Lock()
	ready := s.idleDevices.sealed != nil
	s.idleDevices.mu.Unlock()
	if err == nil && ready {
		return nil
	}
	if err == nil {
		err = errors.New("the vault was locked by hand")
	}
	e := errf(codeTypedUnlock, false, "%v", err)
	e.Hint = unlockHintTyped
	return e
}

// wake opens the vault with the one-time key that a device gave back. The key serves once.
func (u *unlocker) wake(answer string) (*site.Session, error) {
	s := u.s
	once, err := base64.StdEncoding.DecodeString(answer)
	if err != nil {
		return nil, site.ErrLoginRejected
	}
	defer clear(once)
	s.idleDevices.mu.Lock()
	sealed := s.idleDevices.sealed
	s.idleDevices.mu.Unlock()
	g, err := onceCipher(once)
	if err != nil || sealed == nil {
		return nil, fmt.Errorf("%w: the device gave no key", site.ErrLoginRejected)
	}
	master, err := g.Open(nil, make([]byte, g.NonceSize()), sealed, []byte(wakePurpose))
	if err != nil {
		return nil, fmt.Errorf("%w: the key of the device does not open the vault", site.ErrLoginRejected)
	}
	defer clear(master)
	if err := s.vault.UnlockMaster(master); err != nil {
		return nil, fmt.Errorf("%w: %v", site.ErrLoginRejected, err)
	}
	if err := s.openCore(); err != nil {
		s.vault.Lock()
		return nil, fmt.Errorf("%w: %v", site.ErrLoginRejected, err)
	}
	s.idleDevices.mu.Lock()
	s.idleDevices.sealed, s.idleDevices.wakes = nil, nil
	s.idleDevices.mu.Unlock()
	s.audit.Record(audit.Event{Event: "vault_unlock", Result: "ok", Delivery: "device"})
	return &site.Session{}, nil
}

// hasDevice says whether a device answers now, so that no link goes to an agent.
func (s *Server) hasDevice() bool {
	r, err := s.registry()
	return err == nil && r.Active()
}

// asked says, for a progress message, how the person was asked.
func (s *Server) asked() string {
	if s.hasDevice() {
		return "the request is on their registered devices"
	}
	return "protected link sent"
}
