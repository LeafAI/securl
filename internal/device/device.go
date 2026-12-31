// Package device is what securl and the approver app say to each other: requests that securl signs and encrypts to one registered
// device, and answers that the device signs and encrypts to the request. It is used by both sides and knows nothing of what carries the
// messages. See docs/APPROVER-DESIGN.md.
package device

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Errors of a message that is not taken.
var (
	ErrNotForUs = errors.New("the message is not one of this pairing")
	ErrRefused  = errors.New("the message is not valid")
	ErrExpired  = errors.New("the request has expired")
	ErrAnswered = errors.New("the request was answered already")
	ErrTooLong  = errors.New("the request is too long for one message")
)

const (
	// MaxText is the longest message: Zulip cuts at 10000 characters by default.
	MaxText = 9800

	label   = "securl/device/v1"
	mark    = "securl1."
	padding = 512
	notice  = "A request is waiting in the Securl Approver app.\n\n"
)

var b64 = base64.RawURLEncoding

func kem() hpke.KEM   { return hpke.MLKEM768X25519() }
func kdf() hpke.KDF   { return hpke.HKDFSHA256() }
func aead() hpke.AEAD { return hpke.AES256GCM() }

// Device is a registered device, as securl knows it.
type Device struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Sign   []byte    `json:"sign"` // P-256, SubjectPublicKeyInfo: signs answers
	Box    []byte    `json:"box"`  // ML-KEM-768 with X25519: requests are encrypted to it
	Paired time.Time `json:"paired"`
}

// DeviceID names a device by both of its keys.
func DeviceID(sign, box []byte) string { return shortHash([]byte("device"), sign, box) }

// ComputerID names a securl by its signing key.
func ComputerID(pub ed25519.PublicKey) string { return shortHash([]byte("computer"), pub) }

func shortHash(parts ...[]byte) string {
	sum := sha256.Sum256(bind(parts...))
	return hex.EncodeToString(sum[:12])
}

// bind joins parts so that no two different lists give the same bytes.
func bind(parts ...[]byte) []byte {
	b := []byte(label)
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func (d Device) check() error {
	if _, err := signKey(d.Sign); err != nil {
		return err
	}
	if _, err := kem().NewPublicKey(d.Box); err != nil {
		return fmt.Errorf("device: bad encryption key: %w", err)
	}
	if d.ID != DeviceID(d.Sign, d.Box) {
		return errors.New("device: the id is not that of its keys")
	}
	return nil
}

func signKey(spki []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("device: bad signing key: %w", err)
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("device: the signing key is not P-256")
	}
	return pub, nil
}

// Field is one value that a request asks for.
type Field struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret,omitempty"`
	Optional bool   `json:"optional,omitempty"`
	Image    string `json:"image,omitempty"`    // a picture to read the value from, as a data: address
	Check    bool   `json:"check,omitempty"`    // yes or no
	Requires string `json:"requires,omitempty"` // shown only while this check is on
	Unless   string `json:"unless,omitempty"`   // shown only while this check is off
}

// Choice is one of several things that a person can agree to.
type Choice struct {
	Value   string  `json:"value"`
	Label   string  `json:"label"`
	Warning string  `json:"warning,omitempty"`
	Fields  []Field `json:"fields,omitempty"`
}

// Request is what a person is asked.
type Request struct {
	ID      string   `json:"id"`
	Host    string   `json:"host"` // the computer that asks
	Title   string   `json:"title"`
	Site    string   `json:"site,omitempty"`
	Mode    string   `json:"mode"`
	Round   int      `json:"round"`
	Reason  string   `json:"reason,omitempty"` // the agent's words, not to be trusted
	Detail  string   `json:"detail,omitempty"` // securl's own words: what it will do
	Warning string   `json:"warning,omitempty"`
	Note    string   `json:"note,omitempty"` // why this is asked again
	Fields  []Field  `json:"fields,omitempty"`
	Choices []Choice `json:"choices,omitempty"`
	Open    string   `json:"open,omitempty"` // an address to open in a browser, which must be at OpenHost
	OpenAt  string   `json:"open_host,omitempty"`
	Created int64    `json:"created"`
	Expires int64    `json:"expires"`
	Key     []byte   `json:"key"`            // the one-time key that the answer is encrypted to
	Wake    []byte   `json:"wake,omitempty"` // for this device: what opens a vault that has gone idle
}

// Actions of an answer.
const (
	Approve = "submit"
	Reject  = "reject"
)

// Answer is what the person decided.
type Answer struct {
	Action string            `json:"action"`
	Choice string            `json:"choice,omitempty"`
	Reason string            `json:"reason,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
	Wake   []byte            `json:"wake,omitempty"`
}

// Kinds of message.
const (
	kindRequest = "request"
	kindAnswer  = "answer"
	kindDone    = "done"
)

// Header is what everybody who reads the channel can see of a message.
type Header struct{ Kind, Computer, Device, ID string }

func (h Header) info() []byte {
	return bind([]byte(h.Kind), []byte(h.Computer), []byte(h.Device), []byte(h.ID))
}

func (h Header) text(payload []byte) string {
	return mark + strings.Join([]string{h.Kind, h.Computer, h.Device, h.ID, b64.EncodeToString(payload)}, ".")
}

// Parse finds securl's message in a text of the channel.
func Parse(text string) (Header, []byte, error) {
	for _, w := range strings.Fields(text) {
		rest, ok := strings.CutPrefix(w, mark)
		if !ok {
			continue
		}
		p := strings.Split(rest, ".")
		if len(p) != 5 || len(w) > MaxText {
			return Header{}, nil, ErrRefused
		}
		b, err := b64.DecodeString(p[4])
		if err != nil {
			return Header{}, nil, ErrRefused
		}
		return Header{p[0], p[1], p[2], p[3]}, b, nil
	}
	return Header{}, nil, ErrNotForUs
}

// pack puts a signature before a body and pads both, so that the length says little.
func pack(sig, body []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(sig)))
	b = binary.BigEndian.AppendUint32(append(b, sig...), uint32(len(body)))
	b = append(b, body...)
	return append(b, make([]byte, (padding-len(b)%padding)%padding)...)
}

func unpack(b []byte) (sig, body []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if b = b[2:]; len(b) < n+4 {
		return nil, nil, false
	}
	sig, b = b[:n], b[n:]
	m := int(binary.BigEndian.Uint32(b))
	if b = b[4:]; m > len(b) {
		return nil, nil, false
	}
	return sig, b[:m], true
}

// Computer is securl's side of all its pairings.
type Computer struct{ key ed25519.PrivateKey }

// NewComputer makes the side of the securl with this seed.
func NewComputer(seed []byte) (*Computer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("device: bad signing seed")
	}
	return &Computer{ed25519.NewKeyFromSeed(seed)}, nil
}

// Public is the key that a device checks requests with.
func (c *Computer) Public() ed25519.PublicKey { return c.key.Public().(ed25519.PublicKey) }

// ID names this securl.
func (c *Computer) ID() string { return ComputerID(c.Public()) }

// Pending is a request that waits for its answer.
type Pending struct {
	Request Request

	c    *Computer
	key  hpke.PrivateKey
	mu   sync.Mutex
	done bool
}

// Ask prepares a request: it gets an id and a one-time key.
func (c *Computer) Ask(r Request, now time.Time, ttl time.Duration) (*Pending, error) {
	key, err := kem().GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("device: one-time key: %w", err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	r.ID, r.Created, r.Expires, r.Key = hex.EncodeToString(id), now.Unix(), now.Add(ttl).Unix(), key.PublicKey().Bytes()
	return &Pending{Request: r, c: c, key: key}, nil
}

// For is the message that brings the request to one device. wake is for that device alone.
func (p *Pending) For(d Device, wake []byte) (string, error) {
	r := p.Request
	r.Wake = wake
	body, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("device: encoding the request: %w", err)
	}
	pub, err := kem().NewPublicKey(d.Box)
	if err != nil {
		return "", fmt.Errorf("device: bad encryption key: %w", err)
	}
	h := Header{kindRequest, p.c.ID(), d.ID, r.ID}
	ct, err := hpke.Seal(pub, kdf(), aead(), h.info(), pack(ed25519.Sign(p.c.key, bind(h.info(), body)), body))
	if err != nil {
		return "", fmt.Errorf("device: encrypting the request: %w", err)
	}
	text := notice + h.text(ct)
	if len(text) > MaxText {
		return "", ErrTooLong
	}
	return text, nil
}

// Take opens an answer. The first valid one of a registered device is taken, and no other after it.
func (p *Pending) Take(text string, devices []Device, now time.Time) (Answer, Device, error) {
	h, ct, err := Parse(text)
	if err != nil {
		return Answer{}, Device{}, err
	}
	if h.Kind != kindAnswer || h.Computer != p.c.ID() || h.ID != p.Request.ID {
		return Answer{}, Device{}, ErrNotForUs
	}
	if now.Unix() >= p.Request.Expires {
		return Answer{}, Device{}, ErrExpired
	}
	var from *Device
	for i := range devices {
		if devices[i].ID == h.Device {
			from = &devices[i]
		}
	}
	if from == nil {
		return Answer{}, Device{}, ErrRefused
	}
	plain, err := hpke.Open(p.key, kdf(), aead(), h.info(), ct)
	if err != nil {
		return Answer{}, Device{}, ErrRefused
	}
	defer clear(plain)
	sig, body, ok := unpack(plain)
	pub, err := signKey(from.Sign)
	if !ok || err != nil {
		return Answer{}, Device{}, ErrRefused
	}
	digest := answerDigest(h, p.Request.Key, body)
	if !verify(pub, digest[:], sig) {
		return Answer{}, Device{}, ErrRefused
	}
	var a Answer
	if json.Unmarshal(body, &a) != nil || (a.Action != Approve && a.Action != Reject) {
		return Answer{}, Device{}, ErrRefused
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return Answer{}, Device{}, ErrAnswered
	}
	p.done = true
	return a, *from, nil
}

// Done is the message that tells every device that the request needs no answer any more.
func (p *Pending) Done() string {
	h := Header{kindDone, p.c.ID(), "all", p.Request.ID}
	return h.text(ed25519.Sign(p.c.key, h.info()))
}

func answerDigest(h Header, key, body []byte) [32]byte {
	return sha256.Sum256(bind(h.info(), key, body))
}

// Signer signs a SHA-256 digest with the device's P-256 key and returns an ASN.1 signature. On a phone it is the hardware, after the
// person has shown a finger.
type Signer func(digest []byte) ([]byte, error)

// Pairing is a device's side of its pairing with one securl.
type Pairing struct {
	Computer ed25519.PublicKey
	Sign     []byte // the device's own signing key, public
	box      hpke.PrivateKey
}

// NewPairing makes the device's side. box is what NewBox returned.
func NewPairing(computer ed25519.PublicKey, sign, box []byte) (*Pairing, error) {
	if len(computer) != ed25519.PublicKeySize {
		return nil, errors.New("device: bad key of the computer")
	}
	k, err := kem().NewPrivateKey(box)
	if err != nil {
		return nil, fmt.Errorf("device: bad encryption key: %w", err)
	}
	return &Pairing{bytes.Clone(computer), bytes.Clone(sign), k}, nil
}

// NewBox makes a device's encryption key.
func NewBox() (private, public []byte, err error) {
	k, err := kem().GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("device: encryption key: %w", err)
	}
	b, err := k.Bytes()
	return b, k.PublicKey().Bytes(), err
}

// ID is the device's own id.
func (p *Pairing) ID() string { return DeviceID(p.Sign, p.box.PublicKey().Bytes()) }

// OpenRequest checks and opens a request to this device.
func (p *Pairing) OpenRequest(text string) (Request, error) {
	h, ct, err := Parse(text)
	if err != nil {
		return Request{}, err
	}
	if h.Kind != kindRequest || h.Computer != ComputerID(p.Computer) || h.Device != p.ID() {
		return Request{}, ErrNotForUs
	}
	plain, err := hpke.Open(p.box, kdf(), aead(), h.info(), ct)
	if err != nil {
		return Request{}, ErrRefused
	}
	sig, body, ok := unpack(plain)
	if !ok || !ed25519.Verify(p.Computer, bind(h.info(), body), sig) {
		return Request{}, ErrRefused
	}
	var r Request
	if json.Unmarshal(body, &r) != nil || r.ID != h.ID {
		return Request{}, ErrRefused
	}
	return r, nil
}

// IsDone says which request a message of securl closes.
func (p *Pairing) IsDone(text string) (id string, ok bool) {
	h, sig, err := Parse(text)
	if err != nil || h.Kind != kindDone || h.Computer != ComputerID(p.Computer) || !ed25519.Verify(p.Computer, h.info(), sig) {
		return "", false
	}
	return h.ID, true
}

// Answer is the message that answers a request.
func (p *Pairing) Answer(r Request, a Answer, sign Signer, now time.Time) (string, error) {
	if now.Unix() >= r.Expires {
		return "", ErrExpired
	}
	body, err := json.Marshal(a)
	if err != nil {
		return "", fmt.Errorf("device: encoding the answer: %w", err)
	}
	defer clear(body)
	pub, err := kem().NewPublicKey(r.Key)
	if err != nil {
		return "", ErrRefused
	}
	h := Header{kindAnswer, ComputerID(p.Computer), p.ID(), r.ID}
	digest := answerDigest(h, r.Key, body)
	sig, err := sign(digest[:])
	if err != nil {
		return "", fmt.Errorf("device: signing the answer: %w", err)
	}
	plain := pack(sig, body)
	defer clear(plain)
	ct, err := hpke.Seal(pub, kdf(), aead(), h.info(), plain)
	if err != nil {
		return "", fmt.Errorf("device: encrypting the answer: %w", err)
	}
	text := h.text(ct)
	if len(text) > MaxText {
		return "", ErrTooLong
	}
	return text, nil
}

// SealTo encrypts a secret to one device; only it can open it, with OpenSealed.
func (c *Computer) SealTo(d Device, purpose string, secret []byte) ([]byte, error) {
	pub, err := kem().NewPublicKey(d.Box)
	if err != nil {
		return nil, fmt.Errorf("device: bad encryption key: %w", err)
	}
	return hpke.Seal(pub, kdf(), aead(), bind([]byte("secret"), []byte(purpose), []byte(c.ID()), []byte(d.ID)), secret)
}

// OpenSealed opens what SealTo made for this device.
func (p *Pairing) OpenSealed(purpose string, ct []byte) ([]byte, error) {
	b, err := hpke.Open(p.box, kdf(), aead(), bind([]byte("secret"), []byte(purpose), []byte(ComputerID(p.Computer)), []byte(p.ID())), ct)
	if err != nil {
		return nil, ErrRefused
	}
	return b, nil
}

func verify(pub *ecdsa.PublicKey, digest, sig []byte) bool { return ecdsa.VerifyASN1(pub, digest, sig) }
