package approver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/vault"
)

// phone is what the app is, for the tests: a P-256 key and a name.
type phone struct {
	key  *ecdsa.PrivateKey
	spki []byte
	name string
}

func newPhone(t *testing.T, name string) *phone {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &phone{k, b, name}
}

func (p *phone) sign(t *testing.T, text string) string {
	t.Helper()
	d := sha256.Sum256([]byte(text))
	s, err := ecdsa.SignASN1(rand.Reader, p.key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(s)
}

func (p *phone) phone() Phone {
	return Phone{ID: PhoneID(p.spki), Name: p.name, Key: p.spki, Paired: time.Unix(1, 0).UTC()}
}

func pairing(t *testing.T, ps ...*phone) *Pairing {
	t.Helper()
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ps {
		p.Phones = append(p.Phones, x.phone())
	}
	return p
}

func answer() Answer {
	return Answer{Fingerprint: "ABCD", Site: "https://site.example | Grant: 24h0m0s", Mode: "daily_approval", Round: 2, Nonce: "n1", Sealed: "v1.xyz"}
}

func signed(t *testing.T, p *Pairing, ph *phone, a Answer) Answer {
	a.Phone = PhoneID(ph.spki)
	a.Signature = ph.sign(t, a.text(p.ComputerID()))
	return a
}

func TestAnAnswerIsAcceptedOnlyFromAPairedPhoneAndOnlyForWhatItSigned(t *testing.T) {
	mine, other := newPhone(t, "mine"), newPhone(t, "other")
	p := pairing(t, mine)
	good := signed(t, p, mine, answer())
	if ph, err := p.Check(good); err != nil || ph.Name != "mine" {
		t.Fatalf("%v %v", ph, err)
	}
	if _, err := p.Check(signed(t, p, other, answer())); !errors.Is(err, ErrUnknownPhone) {
		t.Errorf("an unpaired phone: %v", err)
	}
	for name, change := range map[string]func(*Answer){
		"fingerprint": func(a *Answer) { a.Fingerprint = "ABCE" },
		"site":        func(a *Answer) { a.Site = "https://site.example | Grant: 48h0m0s" },
		"mode":        func(a *Answer) { a.Mode = "login" },
		"round":       func(a *Answer) { a.Round = 3 },
		"nonce":       func(a *Answer) { a.Nonce = "n2" },
		"sealed":      func(a *Answer) { a.Sealed = "v1.xyy" },
		"signature":   func(a *Answer) { a.Signature = "AAAA" },
	} {
		a := good
		change(&a)
		if _, err := p.Check(a); !errors.Is(err, ErrBadSignature) {
			t.Errorf("a changed %s: %v", name, err)
		}
	}
	// the same phone, paired with another computer, signs for that one only
	if _, err := pairing(t, mine).Check(good); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another computer: %v", err)
	}
}

func TestAnUnsignedAnswerIsRefusedUnlessThePageIsAllowed(t *testing.T) {
	mine := newPhone(t, "mine")
	p := pairing(t, mine)
	if _, err := p.Check(answer()); !errors.Is(err, ErrNotSigned) {
		t.Errorf("unsigned: %v", err)
	}
	p.Web = true
	if _, err := p.Check(answer()); err != nil {
		t.Errorf("the page is allowed: %v", err)
	}
	bad := signed(t, p, mine, answer())
	bad.Sealed = "v1.other"
	if _, err := p.Check(bad); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a bad signature is refused also when the page is allowed: %v", err)
	}
	var none *Pairing
	if none.Active() || (&Pairing{}).Active() {
		t.Error("no phone is no pairing")
	}
}

func TestALinkIsSignedWhole(t *testing.T) {
	p := pairing(t, newPhone(t, "mine"))
	clear, about := p.Describe(Request{Origin: "http://site.example", Reason: "read & write", Detail: "d", Heading: "h", Warning: "w", Expires: time.Unix(99, 0)})
	v := url.Values{"v": {"3"}, "site": {"site.example"}, "ac": clear["ac"], "ax": clear["ax"]}
	for k, s := range about {
		v.Set(k, s)
	}
	link := p.Sign("https://page.example/#" + v.Encode())
	frag := link[strings.Index(link, "#")+1:]
	i := strings.LastIndex(frag, "&as=")
	sig, err := base64.RawURLEncoding.DecodeString(frag[i+4:])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(p.Public(), []byte("securl/approver/request/v1\n"+frag[:i]), sig) {
		t.Fatal("the signature does not cover the link")
	}
	q, _ := url.ParseQuery(frag)
	for k, want := range map[string]string{"ac": p.ComputerID(), "ao": "http://site.example", "ar": "read & write", "ad": "d", "ah": "h", "aw": "w", "ax": "99"} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
}

func testVault(t *testing.T) *vault.Vault {
	t.Helper()
	v := vault.NewWithCost(filepath.Join(t.TempDir(), "vault"), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestThePairingIsKeptInTheVaultAndACopyIsReadableWhileItIsLocked(t *testing.T) {
	v := testVault(t)
	if p, err := Load(v); err != nil || p != nil {
		t.Fatalf("no pairing yet: %v %v", p, err)
	}
	a, b := newPhone(t, "a"), newPhone(t, "b")
	if err := Add(v, pairing(t).Seed, a.phone()); err != nil {
		t.Fatal(err)
	}
	p, err := Load(v)
	if err != nil || len(p.Phones) != 1 || p.Web {
		t.Fatalf("%+v %v", p, err)
	}
	if err := Add(v, p.Seed, b.phone()); err != nil {
		t.Fatal(err)
	}
	if err := Add(v, pairing(t).Seed, b.phone()); err == nil {
		t.Error("a phone paired with another key of this computer was added")
	}
	if err := Add(v, p.Seed, b.phone()); err != nil {
		t.Error("pairing the same phone again replaces it:", err)
	}
	st, err := os.Stat(MirrorPath(v.Dir()))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the copy: %v %v", st, err)
	}
	v.Lock()
	m, err := ReadMirror(v.Dir())
	if err != nil || len(m.Phones) != 2 || !bytes.Equal(m.Seed, p.Seed) {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := Load(v); err == nil {
		t.Error("a locked vault has no answer, which is not the same as no pairing")
	}
}

func TestACopyThatWasChangedIsPutRight(t *testing.T) {
	v := testVault(t)
	a := newPhone(t, "a")
	seed := pairing(t).Seed
	if err := Add(v, seed, a.phone()); err != nil {
		t.Fatal(err)
	}
	if changed, err := Restore(v); err != nil || changed {
		t.Fatalf("nothing was changed: %v %v", changed, err)
	}
	for name, spoil := range map[string]func(){
		"edited":  func() { os.WriteFile(MirrorPath(v.Dir()), []byte(`{"web":true}`), 0o600) },
		"removed": func() { os.Remove(MirrorPath(v.Dir())) },
	} {
		spoil()
		if changed, err := Restore(v); err != nil || !changed {
			t.Errorf("%s: %v %v", name, changed, err)
		}
		if m, err := ReadMirror(v.Dir()); err != nil || !m.Active() || m.Web {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
	os.WriteFile(MirrorPath(v.Dir()), []byte("junk"), 0o600)
	if _, err := ReadMirror(v.Dir()); err == nil {
		t.Error("a copy that cannot be read is an error, not no pairing")
	}
}

func TestRemovingTheLastPhoneEndsThePairing(t *testing.T) {
	v := testVault(t)
	a := newPhone(t, "a")
	if err := Add(v, pairing(t).Seed, a.phone()); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(v, "nope"); err == nil {
		t.Error("an unknown phone was removed")
	}
	if err := SetWeb(v, true); err != nil {
		t.Fatal(err)
	}
	if p, _ := Load(v); !p.Web {
		t.Error("the page was not allowed")
	}
	if ph, err := Remove(v, PhoneID(a.spki)); err != nil || ph.Name != "a" {
		t.Fatalf("%v %v", ph, err)
	}
	if p, err := Load(v); err != nil || p != nil {
		t.Errorf("%+v %v", p, err)
	}
	if m, err := ReadMirror(v.Dir()); err != nil || m != nil {
		t.Errorf("%+v %v", m, err)
	}
	if err := SetWeb(v, false); err == nil {
		t.Error("with no phone there is nothing to set")
	}
}

// ---- pairing ----

func post(t *testing.T, u string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	raw, _ := io.ReadAll(resp.Body)
	json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (p *phone) hello(t *testing.T, code string) (string, Hello) {
	t.Helper()
	q, err := url.ParseQuery(strings.TrimPrefix(code, PairScheme))
	if err != nil || !strings.HasPrefix(code, PairScheme) {
		t.Fatalf("code %q: %v", code, err)
	}
	secret, _ := base64.RawURLEncoding.DecodeString(q.Get("s"))
	pub, _ := base64.RawURLEncoding.DecodeString(q.Get("k"))
	h := Hello{Key: base64.RawURLEncoding.EncodeToString(p.spki), Name: p.name}
	h.MAC = mac(secret, helloText(pub, h.Key, h.Link, h.Name))
	h.Signature = p.sign(t, helloText(pub, h.Key, h.Link, h.Name))
	return q.Get("u"), h
}

func TestPairingBringsThePhonesKeyAndBothSidesShowTheSameCode(t *testing.T) {
	seed := pairing(t).Seed
	o, err := NewOffer(seed, "laptop", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(o)
	defer srv.Close()
	ph := newPhone(t, "Pixel")
	u, h := ph.hello(t, o.Code(srv.URL))

	wrong := h
	wrong.Name = "Other"
	if c, _ := post(t, u, wrong); c != http.StatusForbidden {
		t.Errorf("a changed name: %d", c)
	}
	unproven := h
	unproven.Signature = newPhone(t, "x").sign(t, "x")
	if c, _ := post(t, u, unproven); c != http.StatusForbidden {
		t.Errorf("a key that the phone does not hold: %d", c)
	}
	if c, _ := post(t, srv.URL+"/other", h); c != http.StatusNotFound {
		t.Errorf("another path: %d", c)
	}
	c, out := post(t, u, h)
	if c != 200 || out["state"] != "waiting" {
		t.Fatalf("%d %v", c, out)
	}
	got := <-o.Phones()
	if got.Phone.ID != PhoneID(ph.spki) || got.Phone.Name != "Pixel" || len(got.Check) != 6 || got.Check != CheckCode(o.secret, o.pub, h.Key) {
		t.Errorf("%+v", got)
	}
	if c, _ := post(t, u, h); c != http.StatusConflict {
		t.Errorf("a second phone: %d", c)
	}
	state := func() string {
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var s struct{ State string }
		json.NewDecoder(resp.Body).Decode(&s)
		return s.State
	}
	if s := state(); s != "waiting" {
		t.Error(s)
	}
	o.Finish(true)
	if s := state(); s != "done" {
		t.Error(s)
	}
}

func TestAnOfferThatIsOverPairsNobody(t *testing.T) {
	o, _ := NewOffer(pairing(t).Seed, "laptop", time.Now().Add(-time.Second))
	srv := httptest.NewServer(o)
	defer srv.Close()
	u, h := newPhone(t, "p").hello(t, o.Code(srv.URL))
	if c, _ := post(t, u, h); c != http.StatusGone {
		t.Errorf("%d", c)
	}
}

func TestAPhonesNameIsPlainText(t *testing.T) {
	for in, want := range map[string]string{"Pixel 8": "Pixel 8", "a\x1b[2Jb\nc": "a[2Jbc", "": "phone", strings.Repeat("x", 99): strings.Repeat("x", 40)} {
		if got := cleanName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestTheCodeIsDrawnForATerminal(t *testing.T) {
	s, err := QR("securl-pair:1?u=https://x.example/abc")
	if err != nil || strings.Count(s, "\n") < 15 || !strings.Contains(s, "\x1b[0m") {
		t.Errorf("%v\n%s", err, s)
	}
	// where a character is lower than its line, a dot that is drawn with one has a stripe through it: the background draws them
	if strings.ContainsAny(s, "█▀") || !strings.Contains(s, "\x1b[38;5;16;48;5;16m ") {
		t.Errorf("dots are drawn with characters:\n%s", s)
	}
}

func TestAPhoneThatConnectsHasASecondKey(t *testing.T) {
	p := pairing(t)
	o, _ := NewOffer(p.Seed, "laptop", time.Now().Add(time.Minute))
	ph, other := newPhone(t, "Pixel"), newPhone(t, "x")
	relay, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	code := o.CodeFor("securl-approver://direct/pair", Connection{Address: "10.0.0.1:22", User: "x", ServerKey: p.Public(), Key: relay, HostKey: p.HostKey().Public().(ed25519.PublicKey)})
	srv := httptest.NewServer(o)
	defer srv.Close()
	_, h := ph.hello(t, code)
	sign := func(link []byte) Hello {
		x := h
		x.Link = b64.EncodeToString(link)
		text := helloText(o.pub, x.Key, x.Link, x.Name)
		x.MAC, x.Signature = mac(o.secret, text), ph.sign(t, text)
		return x
	}
	swapped := sign(other.spki)
	swapped.Link = b64.EncodeToString(newPhone(t, "y").spki)
	for name, x := range map[string]Hello{"another key than was signed": swapped, "the same key for both": sign(ph.spki), "no key": sign([]byte("x"))} {
		if c, _ := post(t, srv.URL+o.Path(), x); c != http.StatusForbidden {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c, _ := post(t, srv.URL+o.Path(), sign(other.spki)); c != http.StatusOK {
		t.Fatal(c)
	}
	got := (<-o.Phones()).Phone
	p.Phones = []Phone{got}
	if x, ok := p.Connecting(other.spki); !ok || x.ID != PhoneID(ph.spki) || !p.Connects() {
		t.Errorf("%+v", x)
	}
	if _, ok := p.Connecting(ph.spki); ok {
		t.Error("the key that approves also connects")
	}
	if _, ok := p.Connecting(nil); ok {
		t.Error("no key connects")
	}
	p.Phones = append(p.Phones, Phone{ID: "old"})
	if _, ok := p.Connecting(nil); ok || p.Connects() {
		t.Error("a phone with no such key connects")
	}
	if p.HostKey().Equal(p.private()) || !p.HostKey().Equal(p.HostKey()) {
		t.Error("the host key")
	}
}
