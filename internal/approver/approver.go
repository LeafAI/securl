// Package approver pairs securl with the Securl Approver app on a person's phone.
//
// The computer has a signing key and the phone has one. Each learns the other's public key once, side by side, by a code
// that the phone scans (see Offer). From then on securl signs every request, so that the app shows nothing that this
// computer did not ask for, and the app signs every answer, so that securl accepts none that the person did not give on
// that phone. The app draws the form and does the encryption itself: no web page is involved.
//
// The formats are in docs/APPROVER.md.
package approver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	requestLabel = "securl/approver/request/v1\n"
	answerLabel  = "securl/approver/answer/v1\n"
)

var (
	// ErrNotSigned is an answer from the web page while only the app may answer.
	ErrNotSigned = errors.New("this request is answered in the paired app only")
	// ErrUnknownPhone is an answer from a phone that is not paired, or not any more.
	ErrUnknownPhone = errors.New("the phone is not paired with this computer")
	// ErrBadSignature is an answer that the phone did not sign, or that was changed after it did.
	ErrBadSignature = errors.New("the phone's signature is not valid")
)

var b64 = base64.RawURLEncoding

// Phone is one paired phone.
type Phone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Key  []byte `json:"key"` // its P-256 public key, as SubjectPublicKeyInfo
	// Link is a second P-256 key, that the phone connects with (see internal/phonelink). It approves nothing: the phone uses it
	// without asking for a fingerprint. A phone that was paired without a connection has none.
	Link   []byte    `json:"link,omitempty"`
	Paired time.Time `json:"paired"`
}

// Pairing is this computer's key and the phones that may answer. With no phone there is no pairing: links are made and
// answers are taken exactly as without this package.
type Pairing struct {
	Seed   []byte  `json:"seed"` // of the computer's Ed25519 key
	Phones []Phone `json:"phones"`
	// Web lets the web page answer too. Off, which it is when the first phone is paired, only a paired phone can.
	Web bool `json:"web,omitempty"`
}

// New returns a pairing with a fresh key and no phone.
func New() (*Pairing, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return &Pairing{Seed: seed}, nil
}

// Active says whether a phone is paired.
func (p *Pairing) Active() bool { return p != nil && len(p.Phones) > 0 }

func (p *Pairing) private() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(p.Seed) }

// Public is the computer's public key.
func (p *Pairing) Public() ed25519.PublicKey { return p.private().Public().(ed25519.PublicKey) }

// ComputerID names the computer's key; a phone that is paired with several finds the right one by it.
func (p *Pairing) ComputerID() string { return shortHash(p.Public()) }

// HostKey is what securl shows itself with when a phone connects. It is made from the computer's key and is not that key, so
// nothing signed for one use can stand for the other.
func (p *Pairing) HostKey() ed25519.PrivateKey {
	m := hmac.New(sha256.New, p.Seed)
	m.Write([]byte("securl/approver/connection/v1"))
	return ed25519.NewKeyFromSeed(m.Sum(nil))
}

// Connects says whether every paired phone can keep a connection, so that a request may go there and nowhere else.
func (p *Pairing) Connects() bool {
	return p.Active() && !slices.ContainsFunc(p.Phones, func(ph Phone) bool { return len(ph.Link) == 0 })
}

// Connecting gives the phone that connects with this key.
func (p *Pairing) Connecting(spki []byte) (Phone, bool) {
	for _, ph := range p.Phones {
		if len(ph.Link) > 0 && bytes.Equal(ph.Link, spki) {
			return ph, true
		}
	}
	return Phone{}, false
}

// PhoneID names a phone's key.
func PhoneID(spki []byte) string { return shortHash(spki) }

func shortHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func parsePhoneKey(spki []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return pub, nil
}

func decode(b []byte) (*Pairing, error) {
	var p Pairing
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("the phone pairing cannot be read: %w", err)
	}
	if len(p.Seed) != ed25519.SeedSize || len(p.Phones) == 0 {
		return nil, errors.New("the phone pairing cannot be read: it has no key or no phone")
	}
	for _, ph := range p.Phones {
		if _, err := parsePhoneKey(ph.Key); err != nil || ph.ID != PhoneID(ph.Key) {
			return nil, fmt.Errorf("the phone pairing cannot be read: bad key of phone %q", ph.ID)
		}
		if _, err := parsePhoneKey(ph.Link); err != nil && len(ph.Link) > 0 {
			return nil, fmt.Errorf("the phone pairing cannot be read: bad key of phone %q", ph.ID)
		}
	}
	return &p, nil
}

// Request is what the app shows of a request beside what every link says.
type Request struct {
	Heading string // what is asked for, when it is not a login to a site
	Warning string // when to say no, for the same
	Origin  string // the site with its scheme, so that the app can warn about http
	Reason  string // the agent's reason: not to be trusted, and shown as such
	Detail  string // what securl will do, in its own words
	Expires time.Time
}

// Describe gives the parameters of a link that say who asks and until when, and those that say what for (they name the site, so they
// are for the encrypted part of a link that has one).
func (p *Pairing) Describe(r Request) (clear url.Values, about map[string]string) {
	about = map[string]string{"ah": r.Heading, "aw": r.Warning, "ao": r.Origin, "ar": r.Reason, "ad": r.Detail}
	maps.DeleteFunc(about, func(_, s string) bool { return s == "" })
	return url.Values{"ac": {p.ComputerID()}, "ax": {strconv.FormatInt(r.Expires.Unix(), 10)}}, about
}

// Sign signs everything after the first '#' of a link and appends the signature.
func (p *Pairing) Sign(link string) string {
	_, fragment, _ := strings.Cut(link, "#")
	return link + "&as=" + b64.EncodeToString(ed25519.Sign(p.private(), []byte(requestLabel+fragment)))
}

// Answer is the outside of an answer, and the round it was given to.
type Answer struct {
	Fingerprint string // of the round's encryption key, which is new for every login
	Site        string
	Mode        string
	Round       int
	Nonce       string
	Sealed      string
	Phone       string // who signed it; empty from the web page
	Signature   string
}

func (a Answer) text(computer string) string {
	site := sha256.Sum256([]byte(a.Site))
	return answerLabel + strings.Join([]string{computer, a.Fingerprint, a.Mode, strconv.Itoa(a.Round), hex.EncodeToString(site[:]), a.Nonce, a.Sealed}, "\n")
}

// Check says which phone gave an answer, or why the answer is not taken. The phone is empty for an answer of the web page.
func (p *Pairing) Check(a Answer) (Phone, error) {
	if a.Phone == "" && a.Signature == "" {
		if p.Web {
			return Phone{}, nil
		}
		return Phone{}, ErrNotSigned
	}
	for _, ph := range p.Phones {
		if ph.ID != a.Phone {
			continue
		}
		pub, err := parsePhoneKey(ph.Key)
		if err != nil {
			return Phone{}, err
		}
		sig, err := b64.DecodeString(a.Signature)
		sum := sha256.Sum256([]byte(a.text(p.ComputerID())))
		if err != nil || !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return Phone{}, ErrBadSignature
		}
		return ph, nil
	}
	return Phone{}, ErrUnknownPhone
}
