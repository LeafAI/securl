package devicecli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/vault"
)

const pass = "a passphrase long enough to use"

type screen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *screen) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type rig struct {
	env      Env
	chat     *chatfake.Server
	out, err *screen
}

func newRig(t *testing.T) *rig {
	t.Helper()
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", "key-for-a-test-0123456789abcdefg")
	v := vault.NewWithCost(filepath.Join(t.TempDir(), "vault"), 1, 8, 1)
	if err := v.Init(pass); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	r := &rig{chat: &chatfake.Server{}, out: &screen{}, err: &screen{}}
	r.env = Env{Config: &config.Config{ZulipLinks: &config.ZulipLinks{Site: "https://chat.example.invalid", Email: "bot@example.invalid", UserID: 7}},
		Vault: v, Host: "laptop", Out: r.out, Err: r.err, HTTP: &http.Client{Transport: r.chat}, Every: 5 * time.Millisecond,
		Secret: func() (string, error) { return pass, nil }}
	return r
}

func (r *rig) registry(t *testing.T) *devicehub.Registry {
	t.Helper()
	if err := r.env.Vault.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	defer r.env.Vault.Lock()
	reg, err := devicehub.Load(r.env.Vault.Get)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// scan is the app: it reads the code from the screen, answers it and returns the digits it would show.
func (r *rig) scan(t *testing.T, digits chan<- string) {
	code := regexp.MustCompile(`securl-pair:\S+`)
	var text string
	for end := time.Now().Add(10 * time.Second); text == "" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		text = code.FindString(r.err.String())
	}
	o, err := device.ParseOffer(text, time.Now())
	if err != nil {
		t.Error(err)
		return
	}
	ch, err := devicechannel.Open(o.Channel, devicechannel.App, r.env.HTTP)
	if err != nil {
		t.Error(err)
		return
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	_, box, _ := device.NewBox()
	hello, err := o.Hello("Pixel", spki, box, func(b []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, k, b) })
	if err != nil {
		t.Error(err)
		return
	}
	ch.Send(context.Background(), hello)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	devicechannel.Follow(ctx, ch, 0, 5*time.Millisecond, func(m devicechannel.Message) bool {
		d, err := o.Digits(device.DeviceID(spki, box), m.Text)
		if err == nil {
			digits <- d
		}
		return err == nil
	}, func(error) {})
}

func (r *rig) add(t *testing.T, say bool, args ...string) (code int) {
	t.Helper()
	digits := make(chan string, 1)
	go r.scan(t, digits)
	r.env.Confirm = func(string) bool {
		select {
		case d := <-digits:
			if !strings.Contains(r.err.String(), d[:3]+" "+d[3:]) {
				t.Errorf("the terminal does not show the digits of the app, %s", d)
			}
		case <-time.After(10 * time.Second):
			t.Error("the app has no digits")
		}
		return say
	}
	return Run(t.Context(), append([]string{"add", "--text"}, args...), r.env)
}

func TestAddListAndRemove(t *testing.T) {
	r := newRig(t)
	if code := r.add(t, true, "--channel", "private"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.err)
	}
	reg := r.registry(t)
	if len(reg.Devices) != 1 || reg.Devices[0].Name != "Pixel" || reg.Mention != 7 || reg.Channel.Requests != "private/securl requests" {
		t.Fatalf("%+v", reg.Devices)
	}
	if !strings.Contains(r.err.String(), "█") {
		t.Error("no code was drawn")
	}
	seed, id := reg.Seed, reg.Devices[0].ID
	r.err = &screen{}
	r.env.Err = r.err
	if code := r.add(t, true); code != 0 {
		t.Fatalf("a second device needs no channel: %s", r.err)
	}
	if reg = r.registry(t); len(reg.Devices) != 2 || !bytes.Equal(seed, reg.Seed) {
		t.Errorf("the first device must stay paired: %+v", reg.Devices)
	}
	Run(t.Context(), []string{"list"}, r.env)
	if !strings.Contains(r.out.String(), id) {
		t.Errorf("%s", r.out)
	}
	if Run(t.Context(), []string{"remove", "nonsense"}, r.env) == 0 {
		t.Error("removed nothing and said nothing")
	}
	if code := Run(t.Context(), []string{"remove", id}, r.env); code != 0 || len(r.registry(t).Devices) != 1 {
		t.Errorf("exit %d: %s", code, r.err)
	}
	for _, m := range r.chat.Sent() {
		if strings.Contains(m.Content, "Pixel") || strings.Contains(m.Content, "laptop") {
			t.Errorf("names can be read in the channel: %s", m.Content)
		}
	}
}

func TestADeviceThatIsNotConfirmedIsNotRegistered(t *testing.T) {
	r := newRig(t)
	if code := r.add(t, false, "--channel", "private"); code == 0 || r.registry(t).Active() {
		t.Errorf("exit %d", code)
	}
}

func TestNothingIsChangedWithoutThePassphrase(t *testing.T) {
	r := newRig(t)
	for name, secret := range map[string]func() (string, error){"no terminal": nil, "a wrong one": func() (string, error) { return "not the passphrase at all", nil }} {
		r.env.Secret = secret
		for _, args := range [][]string{{"add", "--channel", "private"}, {"list"}, {"remove", "x"}} {
			if Run(t.Context(), args, r.env) == 0 {
				t.Errorf("%s: %v worked", name, args)
			}
		}
	}
	if len(r.chat.Sent()) != 0 {
		t.Error("something was sent")
	}
}
