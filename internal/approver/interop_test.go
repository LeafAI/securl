package approver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/api"
	"github.com/LeafAI/securl/internal/keyring"
	"github.com/LeafAI/securl/internal/seal"
	"github.com/LeafAI/securl/internal/web"
)

// The app's unit tests read links and a pairing code that this package made, and write the answers it gives to them; the
// tests here read those. So the two sides are held together without a phone. To make both files again:
//
//	SECURL_WRITE_FIXTURES=1 go test -run WritesWhatTheAppReads ./internal/approver
//	(cd android && SECURL_WRITE_FIXTURES=1 ./gradlew testDebugUnitTest)
const (
	fromSecurl = "../../android/app/src/test/resources/from-securl.json"
	fromApp    = "../../android/app/src/test/resources/from-app.json"
)

type fixture struct {
	Seed     []byte `json:"seed"`     // the computer's key, made for this file
	Computer string `json:"computer"` // its public key, base64url
	Link     string `json:"link"`
	Hidden   string `json:"hidden"` // the same request with its details encrypted
	Code     string `json:"code"`   // opens them
	Factor   string `json:"factor"` // the sealing code of the hidden one
	PageOnly string `json:"unsigned"`
	Offer    string `json:"offer"`
	Direct   string `json:"direct"` // the same offer, reached through a connection
	Secret   []byte `json:"secret"` // of the offer
	Site     string `json:"site"`
	Address  string `json:"address"`
	Password []byte `json:"password"`
	Key      []byte `json:"key"` // the private OpenPGP key of the round
	// The same request for an answer through Zulip, which has a post-quantum key.
	PostQuantum    string `json:"postQuantum"`
	PostQuantumKey []byte `json:"postQuantumKey"`
}

func TestWritesWhatTheAppReads(t *testing.T) {
	if os.Getenv("SECURL_WRITE_FIXTURES") == "" {
		t.Skip("only on request")
	}
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	key, pub, private := newKey(t, false)
	pqKey, pqPub, pqPrivate := newKey(t, true)
	pw, _ := seal.NewPassword()
	f := fixture{Seed: p.Seed, Computer: b64.EncodeToString(p.Public()), Code: "12345678", Factor: "654321", Password: pw, Key: private, PostQuantumKey: pqPrivate,
		Site: "https://build.example | Identity provider: https://id.example | Grant: 24h0m0s", Address: "https://tunnel.example/abc"}
	far := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	r := web.Round{Site: f.Site, Mode: "credential_setup", N: 2, APIBase: f.Address, PublicKey: pub, Fingerprint: key.Fingerprint(), Password: pw, AppOnly: true}
	r.Extra, r.About = p.Describe(Request{Origin: "https://build.example", Reason: "读取构建日志 & 100% + \"x\"", Detail: "nothing else", Expires: far})
	plain := web.Link("https://page.example/", r)
	f.Link, f.PageOnly = p.Sign(plain), plain
	r.PublicKey, r.Fingerprint, r.APIBase = pqPub, pqKey.Fingerprint(), "https://chat.example/api/v1/external/json?api_key=k&stream=1&topic=t"
	f.PostQuantum = p.Sign(web.Link("https://page.example/", r))
	r.PublicKey, r.Fingerprint, r.APIBase = pub, key.Fingerprint(), f.Address
	r.LinkCodes, r.LinkDigits, r.FactorDigits = []string{"11111111", f.Code}, 8, 6
	f.Hidden = p.Sign(web.Link("https://page.example/", r))
	o, err := NewOffer(p.Seed, "laptop", far)
	if err != nil {
		t.Fatal(err)
	}
	f.Offer, f.Secret = o.Code("https://tunnel.example"), o.secret
	relay, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.Direct = o.CodeFor("securl-approver://direct/pair", Connection{Address: "10.0.0.1:22", User: "securl-phone", ServerKey: p.Public(), Key: relay,
		HostKey: p.HostKey().Public().(ed25519.PublicKey)})
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(fromSecurl, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readKey(t *testing.T, private []byte) *keyring.Key {
	t.Helper()
	ents, err := openpgp.ReadKeyRing(bytes.NewReader(private))
	if err != nil {
		t.Fatal(err)
	}
	return &keyring.Key{Entity: ents[0]}
}

func newKey(t *testing.T, postQuantum bool) (key *keyring.Key, public, private []byte) {
	t.Helper()
	pool := keyring.NewMemoryPool(1, time.Hour)
	pool.PostQuantum = postQuantum
	key, err := pool.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := key.Entity.SerializePrivateWithoutSigning(&b, nil); err != nil {
		t.Fatal(err)
	}
	if public, err = key.PublicKeyBinary(); err != nil {
		t.Fatal(err)
	}
	return key, public, b.Bytes()
}

func TestTheAppsAnswersAreTaken(t *testing.T) {
	var f fixture
	var a struct {
		PhoneKey string `json:"phoneKey"`
		Link     string `json:"link"`
		Hidden   string `json:"hidden"`
		Reject   string `json:"reject"`
		PQ       string `json:"postQuantum"`
		Hello    Hello  `json:"hello"`
		Check    string `json:"check"`
		SSHKey   string `json:"sshKey"`
		Signed   string `json:"sshSigned"`
		SSHSig   string `json:"sshSignature"`
	}
	for name, into := range map[string]any{fromSecurl: &f, fromApp: &a} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, into); err != nil {
			t.Fatal(err)
		}
	}
	spki, err := base64.RawURLEncoding.DecodeString(a.PhoneKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &Pairing{Seed: f.Seed, Phones: []Phone{{ID: PhoneID(spki), Name: "app", Key: spki}}}
	key, postQuantum := readKey(t, f.Key), readKey(t, f.PostQuantumKey)
	for name, c := range map[string]struct {
		key                     *keyring.Key
		message, factor, action string
	}{"plain": {key, a.Link, "", "submit"}, "hidden": {key, a.Hidden, f.Factor, "submit"}, "reject": {key, a.Reject, "", "reject"},
		"post-quantum": {postQuantum, a.PQ, "", "submit"}} {
		outer, err := c.key.Decrypt([]byte(c.message))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var env api.Envelope
		if err := json.Unmarshal(outer, &env); err != nil {
			t.Fatal(err)
		}
		ans := Answer{Fingerprint: c.key.Fingerprint(), Site: f.Site, Mode: "credential_setup", Round: 2, Nonce: env.Nonce, Sealed: env.Sealed, Phone: env.Phone, Signature: env.Signature}
		if _, err := p.Check(ans); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		sc := seal.Context{Site: f.Site, Mode: "credential_setup", Round: 2, Nonce: env.Nonce}
		plain, err := seal.Open(f.Password, sc, env.Sealed)
		if c.factor != "" {
			plain, err = seal.OpenWithFactor(f.Password, []string{c.factor}, sc, env.Sealed)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var s api.Submission
		if err := json.Unmarshal(plain, &s); err != nil || s.Action != c.action || s.Mode != "credential_setup" || s.Round != 2 || s.Nonce == "" || s.TS == 0 {
			t.Errorf("%s: %+v %v", name, s, err)
		}
		if c.action == "submit" && (s.Fields["password"] != "密码 pw" || s.Fields["remember"] != "yes") {
			t.Errorf("%s: %v", name, s.Fields)
		}
		if c.action == "reject" && s.Reason != "not me" {
			t.Errorf("%q", s.Reason)
		}
	}

	blob, _ := b64.DecodeString(a.SSHKey)
	signed, _ := b64.DecodeString(a.Signed)
	sigBlob, _ := b64.DecodeString(a.SSHSig)
	var sig ssh.Signature
	if k, err := ssh.ParsePublicKey(blob); err != nil {
		t.Error(err)
	} else if err := ssh.Unmarshal(sigBlob, &sig); err != nil {
		t.Error(err)
	} else if err := k.Verify(signed, &sig); err != nil {
		t.Error(err)
	} else if got, _ := x509.MarshalPKIXPublicKey(k.(ssh.CryptoPublicKey).CryptoPublicKey()); !bytes.Equal(got, spki) {
		t.Error("the key the app shows is another one")
	}

	q, _ := url.ParseQuery(strings.TrimPrefix(f.Offer, PairScheme))
	at, _ := url.Parse(q.Get("u"))
	o := &Offer{secret: f.Secret, path: at.Path, pub: p.Public(), expires: time.Now().Add(time.Hour), joined: make(chan Joined, 1), state: "waiting"}
	srv := httptest.NewServer(o)
	defer srv.Close()
	if c, _ := post(t, srv.URL+at.Path, a.Hello); c != http.StatusOK {
		t.Fatalf("the app's pairing: %d", c)
	}
	if j := <-o.Phones(); j.Check != a.Check || j.Phone.ID != PhoneID(spki) {
		t.Errorf("%+v, the app shows %s", j, a.Check)
	}
}
