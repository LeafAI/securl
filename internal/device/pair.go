package device

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Pairing goes in three steps. The code on securl's screen holds a secret. The device answers with its keys (hello), and only then does
// securl choose a random number and send it (welcome). Both show six digits made from everything, and the person compares them.
//
// Somebody who photographed the code knows the secret and may answer first. The digits then differ: the keys were fixed before the number
// was known, so keys that give the right digits cannot be searched for.

// OfferTTL is how long a code can be used.
const OfferTTL = 5 * time.Minute

const (
	offerScheme = "securl-pair:"
	kindHello   = "hello"
	kindWelcome = "welcome"
)

// Channel is how the app reaches securl.
type Channel struct {
	Type     string `json:"t"` // "zulip"
	Site     string `json:"s"`
	Email    string `json:"e"` // the app's bot
	Key      string `json:"k"`
	Requests string `json:"r"` // the channel and topic that requests come in, as "channel/topic"
	Answers  string `json:"a"`
}

// Offer is what the code holds.
type Offer struct {
	Computer ed25519.PublicKey `json:"c"`
	Host     string            `json:"h"`
	Secret   []byte            `json:"x"`
	Expires  int64             `json:"u"`
	Channel  Channel           `json:"n"`
	Peers    []Peer            `json:"p,omitempty"` // other computers that the same code pairs (see group.go)
}

// Code is the text of the QR code.
func (o Offer) Code() string {
	b, _ := json.Marshal(o)
	return offerScheme + b64.EncodeToString(b)
}

// ParseOffer reads a scanned code.
func ParseOffer(code string, now time.Time) (Offer, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(code), offerScheme)
	b, err := b64.DecodeString(rest)
	var o Offer
	if !ok || err != nil || json.Unmarshal(b, &o) != nil || len(o.Computer) != ed25519.PublicKeySize || len(o.Secret) != 32 {
		return Offer{}, errors.New("this is not a pairing code of securl")
	}
	if err := o.checkPeers(); err != nil {
		return Offer{}, err
	}
	if now.Unix() >= o.Expires {
		return Offer{}, errors.New("the pairing code has expired: make a new one")
	}
	return o, nil
}

func (o Offer) id() string {
	m := hmac.New(sha256.New, o.Secret)
	m.Write(bind([]byte("offer")))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (o Offer) seal(h Header, plain []byte) ([]byte, error) {
	g, err := o.gcm(h)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	return g.Seal(nonce, nonce, plain, h.info()), nil
}

func (o Offer) open(h Header, ct []byte) ([]byte, error) {
	g, err := o.gcm(h)
	if err != nil {
		return nil, err
	}
	if len(ct) < g.NonceSize() {
		return nil, ErrRefused
	}
	b, err := g.Open(nil, ct[:g.NonceSize()], ct[g.NonceSize():], h.info())
	if err != nil {
		return nil, ErrRefused
	}
	return b, nil
}

func (o Offer) gcm(h Header) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, o.Secret, nil, string(bind([]byte("pair"), []byte(h.Kind))), 32)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

type hello struct {
	Name string `json:"name"`
	Sign []byte `json:"sign"`
	Box  []byte `json:"box"`
	Sig  []byte `json:"sig"` // of the signing key, which shows that the device has it
}

func helloDigest(o Offer, x hello) [32]byte {
	return sha256.Sum256(bind([]byte(kindHello), o.Computer, o.peers(), []byte(o.id()), []byte(x.Name), x.Sign, x.Box))
}

// Hello is the device's message with its keys.
func (o Offer) Hello(name string, sign, box []byte, signer Signer) (string, error) {
	x := hello{Name: cleanName(name), Sign: sign, Box: box}
	digest := helloDigest(o, x)
	var err error
	if x.Sig, err = signer(digest[:]); err != nil {
		return "", fmt.Errorf("device: signing: %w", err)
	}
	b, err := json.Marshal(x)
	if err != nil {
		return "", err
	}
	h := Header{kindHello, ComputerID(o.Computer), DeviceID(sign, box), o.id()}
	ct, err := o.seal(h, b)
	if err != nil {
		return "", err
	}
	return h.text(ct), nil
}

// Joined is a device that answered a code and still has to be confirmed by the person.
type Joined struct {
	Device  Device
	Digits  string
	Welcome string // the message that lets the device show the same digits
}

// Join takes the message of a device. Only the first valid one may be used for an offer.
func (c *Computer) Join(o Offer, text string, now time.Time) (Joined, error) {
	h, ct, err := Parse(text)
	if err != nil {
		return Joined{}, err
	}
	if h.Kind != kindHello || h.Computer != c.ID() || h.ID != o.id() {
		return Joined{}, ErrNotForUs
	}
	if now.Unix() >= o.Expires {
		return Joined{}, ErrExpired
	}
	b, err := o.open(h, ct)
	if err != nil {
		return Joined{}, err
	}
	var x hello
	if json.Unmarshal(b, &x) != nil {
		return Joined{}, ErrRefused
	}
	d := Device{ID: DeviceID(x.Sign, x.Box), Name: cleanName(x.Name), Sign: x.Sign, Box: x.Box, Paired: now.UTC().Truncate(time.Second)}
	if d.check() != nil || d.ID != h.Device {
		return Joined{}, ErrRefused
	}
	digest := helloDigest(o, x)
	if pub, err := signKey(x.Sign); err != nil || !verify(pub, digest[:], x.Sig) {
		return Joined{}, ErrRefused
	}
	number := make([]byte, 32)
	rand.Read(number)
	w := Header{kindWelcome, c.ID(), d.ID, o.id()}
	ct, err = o.seal(w, append(ed25519.Sign(c.key, bind(w.info(), number)), number...))
	if err != nil {
		return Joined{}, err
	}
	return Joined{Device: d, Digits: digits(o, d.ID, number), Welcome: w.text(ct)}, nil
}

// Digits reads securl's welcome to this device and gives the digits to compare.
func (o Offer) Digits(deviceID, text string) (string, error) {
	h, ct, err := Parse(text)
	if err != nil {
		return "", err
	}
	if h.Kind != kindWelcome || h.Computer != ComputerID(o.Computer) || h.Device != deviceID || h.ID != o.id() {
		return "", ErrNotForUs
	}
	b, err := o.open(h, ct)
	if err != nil || len(b) != ed25519.SignatureSize+32 {
		return "", ErrRefused
	}
	sig, number := b[:ed25519.SignatureSize], b[ed25519.SignatureSize:]
	if !ed25519.Verify(o.Computer, bind(h.info(), number), sig) {
		return "", ErrRefused
	}
	return digits(o, deviceID, number), nil
}

func digits(o Offer, deviceID string, number []byte) string {
	m := hmac.New(sha256.New, number)
	m.Write(bind([]byte("digits"), o.Secret, o.Computer, o.peers(), []byte(deviceID)))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(m.Sum(nil))%1_000_000)
}

// cleanName makes a name safe to print on a terminal.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(strings.TrimSpace(s)); len(r) > 40 {
		s = string(r[:40])
	}
	if s = strings.TrimSpace(s); s == "" {
		return "device"
	}
	return s
}
