package flow

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/LeafAI/securl/internal/api"
	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/keyring"
	"github.com/LeafAI/securl/internal/seal"
)

// localTunnels gives the API's own address, so that a test can answer a link.
type localTunnels struct{}
type localTunnel struct{ url string }

func (l localTunnel) PublicURL() string   { return l.url }
func (localTunnel) Done() <-chan struct{} { return nil }
func (localTunnel) Close()                {}
func (localTunnels) Start(_ context.Context, port int) (Tunnel, error) {
	return localTunnel{fmt.Sprintf("http://127.0.0.1:%d", port)}, nil
}

type linkNotifier chan string

func (n linkNotifier) Markdown(_ context.Context, _, text string) error { n <- text; return nil }

type testPhone struct {
	key *ecdsa.PrivateKey
	approver.Phone
}

func newTestPhone(t *testing.T) testPhone {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return testPhone{k, approver.Phone{ID: approver.PhoneID(b), Name: "Pixel", Key: b}}
}

// post answers the link as the page does, signed by ph unless that is nil, and returns the status and the refusal.
func post(t *testing.T, frag string, ph *testPhone) (int, string) {
	t.Helper()
	q, err := url.ParseQuery(frag)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	pw, _ := enc.DecodeString(q.Get("s"))
	k, _ := enc.DecodeString(q.Get("k"))
	plain, _ := json.Marshal(api.Submission{Action: "submit", Fields: map[string]string{"username": "u"}, Nonce: rand.Text(), TS: time.Now().Unix(), Mode: "login", Round: 1})
	env := api.Envelope{Nonce: "n" + rand.Text()}
	if env.Sealed, err = seal.Seal(pw, seal.Context{Site: q.Get("site"), Mode: "login", Round: 1, Nonce: env.Nonce}, plain); err != nil {
		t.Fatal(err)
	}
	if ph != nil {
		site := sha256.Sum256([]byte(q.Get("site")))
		sum := sha256.Sum256([]byte("securl/approver/answer/v1\n" + strings.Join([]string{q.Get("ac"), q.Get("f"), "login", "1", hex.EncodeToString(site[:]), env.Nonce, env.Sealed}, "\n")))
		s, _ := ecdsa.SignASN1(rand.Reader, ph.key, sum[:])
		env.Phone, env.Signature = ph.ID, enc.EncodeToString(s)
	}
	ents, err := openpgp.ReadKeyRing(bytes.NewReader(k))
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	aw, _ := armor.Encode(&body, "PGP MESSAGE", nil)
	w, err := openpgp.Encrypt(aw, ents, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	json.NewEncoder(w).Encode(env)
	w.Close()
	aw.Close()
	resp, err := http.Post(q.Get("u")+"/submit?mode=login&round=1", "text/plain", &body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type pairings struct {
	mu  sync.Mutex
	p   *approver.Pairing
	err error
}

func (p *pairings) get() (*approver.Pairing, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.p, p.err
}

func (p *pairings) set(x *approver.Pairing) { p.mu.Lock(); p.p = x; p.mu.Unlock() }

func startPaired(t *testing.T, ps *pairings, onPhone func(string)) (*Flow, string, string) {
	t.Helper()
	n := linkNotifier(make(chan string, 4))
	m := NewManager(Config{Keys: keyring.NewMemoryPool(8, time.Hour), Notifier: n, Tunnels: localTunnels{}, PageURL: "https://page.example/",
		TTL: waitLimit, OutcomeCap: 3 * time.Second, Approver: ps.get,
		OnPhone: func(_ *Flow, ph approver.Phone, _ string, _ int) { onPhone(ph.Name) }})
	u, _ := url.Parse("http://site.example/x")
	f := m.Start(stubDriver{}, u, "read the build log", http.DefaultClient, nil)
	t.Cleanup(m.Close)
	select {
	case msg := <-n:
		_, l, _ := strings.Cut(msg, "](https://page.example/#")
		l, _, _ = strings.Cut(l, ")")
		return f, msg, l
	case <-f.Done():
		t.Fatalf("no link: %v", f.Result().Err)
	}
	return nil, "", ""
}

func TestWithAPairedPhoneOnlyItsSignedAnswerIsTaken(t *testing.T) {
	ph, stranger := newTestPhone(t), newTestPhone(t)
	p, _ := approver.New()
	p.Phones = []approver.Phone{ph.Phone}
	var by string
	f, msg, frag := startPaired(t, &pairings{p: p}, func(n string) { by = n })
	q, _ := url.ParseQuery(frag)
	if q.Get("v") != "3" || q.Get("ao") != "http://site.example" || q.Get("ar") != "read the build log" || q.Get("as") == "" {
		t.Errorf("the link: %v", q)
	}
	if !strings.Contains(msg, "Open in the Securl Approver app") || strings.Contains(msg, "on the page") {
		t.Errorf("the message:\n%s", msg)
	}
	if c, b := post(t, frag, nil); c != http.StatusForbidden || !strings.Contains(b, "paired app only") {
		t.Errorf("the web page's answer: %d %s", c, b)
	}
	if c, _ := post(t, frag, &stranger); c != http.StatusForbidden {
		t.Errorf("another phone's answer: %d", c)
	}
	if c, b := post(t, frag, &ph); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := post(t, frag, &ph); c != http.StatusConflict {
		t.Errorf("the second answer: %d", c)
	}
	<-f.Done()
	if err := f.Result().Err; err != nil || by != "Pixel" {
		t.Errorf("%v %q", err, by)
	}
}

func TestThePageMayAnswerWhenTheOwnerAllowsIt(t *testing.T) {
	ph := newTestPhone(t)
	p, _ := approver.New()
	p.Phones, p.Web = []approver.Phone{ph.Phone}, true
	_, _, frag := startPaired(t, &pairings{p: p}, func(string) { t.Error("no phone answered") })
	if q, _ := url.ParseQuery(frag); q.Get("v") != "2" || q.Get("as") == "" {
		t.Errorf("%v", q)
	}
	if c, b := post(t, frag, nil); c != 200 {
		t.Errorf("%d %s", c, b)
	}
}

func TestAPhoneThatIsRemovedIsOutAtOnce(t *testing.T) {
	ph, other := newTestPhone(t), newTestPhone(t)
	p, _ := approver.New()
	p.Phones = []approver.Phone{ph.Phone, other.Phone}
	ps := &pairings{p: p}
	_, _, frag := startPaired(t, ps, func(string) {})
	ps.set(&approver.Pairing{Seed: p.Seed, Phones: []approver.Phone{other.Phone}})
	if c, _ := post(t, frag, &ph); c != http.StatusForbidden {
		t.Errorf("%d", c)
	}
	ps.set(nil)
	if c, _ := post(t, frag, &ph); c != http.StatusForbidden {
		t.Errorf("no phone is paired: %d", c)
	}
}

func TestPairedPhonesThatCannotBeReadStopTheRequest(t *testing.T) {
	m := manager(t, okNotifier{}, fakeTunnels{}, time.Minute)
	m.cfg.Approver = (&pairings{err: errors.New("locked")}).get
	if err := run(t, m).Err; !errors.Is(err, ErrFactor) {
		t.Errorf("%v", err)
	}
}

func TestWithNoPhoneTheLinkIsAsItWas(t *testing.T) {
	_, msg, frag := startPaired(t, &pairings{}, func(string) {})
	for k := range func() url.Values { q, _ := url.ParseQuery(frag); return q }() {
		if len(k) == 2 {
			t.Errorf("the link has %q", k)
		}
	}
	if !strings.Contains(msg, "(compare it with the page)") || strings.Contains(msg, "app") {
		t.Errorf("the message:\n%s", msg)
	}
}

// With an unlock code the link hides which site it is for. What the app shows names the site too, so it is hidden with it.
func TestWithTheUnlockCodeTheAppsTextIsHiddenToo(t *testing.T) {
	ph := newTestPhone(t)
	p, _ := approver.New()
	p.Phones = []approver.Phone{ph.Phone}
	sent := make(linkNotifier, 1)
	m := NewManager(Config{Tunnels: localTunnels{}, Notifier: sent, Keys: keyring.NewMemoryPool(5, time.Hour), PageURL: "https://page.example/", TTL: time.Minute,
		Unlock: &codeSource{codes: []string{"11111111"}, digits: 8}, Approver: func() (*approver.Pairing, error) { return p, nil }})
	u, _ := url.Parse("https://secret-site.example")
	t.Cleanup(m.Close)
	m.Start(stubDriver{}, u, "the agent's words", http.DefaultClient, nil)
	_, frag, _ := strings.Cut(<-sent, "](https://page.example/#")
	frag, _, _ = strings.Cut(frag, ")")
	q, _ := url.ParseQuery(frag)
	if q.Get("ac") == "" || q.Get("ax") == "" || q.Get("as") == "" {
		t.Errorf("%v", q)
	}
	for _, name := range []string{"ao", "ar", "ad", "ah", "aw", "site", "u", "s"} {
		if q.Has(name) {
			t.Errorf("%s is in the clear: %q", name, q.Get(name))
		}
	}
	got, err := seal.OpenLink("11111111", seal.LinkContext{Fingerprint: q.Get("f"), Mode: q.Get("mode"), Round: 1}, q.Get("e"))
	if err != nil || got.About["ao"] != "https://secret-site.example" || got.About["ar"] != "the agent's words" {
		t.Errorf("%+v %v", got, err)
	}
}
