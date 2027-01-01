package approver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"rsc.io/qr"
)

// PairScheme opens a pairing code.
const PairScheme = "securl-pair:1?"

const (
	pairLabel  = "securl/approver/pair/v1\n"
	checkLabel = "securl/approver/check/v1\n"
)

// Offer is one invitation to pair, shown on this computer's screen for a phone to scan. The code holds a secret that only
// who sees the screen has; the phone proves with it that it saw the screen, and proves that it holds the key it sends. Who
// photographed the screen could still be first, so both sides then show a number made from the two keys and the person says
// on the computer that it is the same (Joined.Check). Only then is the phone paired.
type Offer struct {
	secret  []byte
	path    string
	pub     ed25519.PublicKey
	name    string
	expires time.Time
	joined  chan Joined

	mu    sync.Mutex
	taken bool
	state string // waiting | done | refused
}

// Joined is a phone that answered the offer.
type Joined struct {
	Phone Phone
	Check string // six digits, the same as on the phone
}

// Hello is what the phone sends.
type Hello struct {
	Key       string `json:"key"`
	Link      string `json:"link,omitempty"` // the key it connects with, when it was offered a connection
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Signature string `json:"sig"`
}

// NewOffer makes an offer for the computer's key with this seed. name is how the phone will call this computer.
func NewOffer(seed []byte, name string, expires time.Time) (*Offer, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Offer{secret: b[:16], path: "/" + hex.EncodeToString(b[16:]), pub: (&Pairing{Seed: seed}).Public(), name: cleanName(name),
		expires: expires, joined: make(chan Joined, 1), state: "waiting"}, nil
}

// Code is the text of the code to scan; base is where the phone reaches this offer.
func (o *Offer) Code(base string) string {
	v := url.Values{"u": {strings.TrimRight(base, "/") + o.path}, "s": {b64.EncodeToString(o.secret)}, "k": {b64.EncodeToString(o.pub)},
		"n": {o.name}, "x": {strconv.FormatInt(o.expires.Unix(), 10)}}
	return PairScheme + v.Encode()
}

// Path is where the offer is served.
func (o *Offer) Path() string { return o.path }

// Connection is how a phone reaches securl from then on: through the SSH server at Address, as User, with a key that is the same for
// every phone. That key opens the way to securl and nothing else; securl then shows HostKey, and asks for the phone's own key.
type Connection struct {
	Address, User string
	ServerKey     ed25519.PublicKey
	Key           *ecdsa.PrivateKey
	HostKey       ed25519.PublicKey
}

// CodeFor is Code for an offer that is reached through a connection (see internal/phonelink) at base.
func (o *Offer) CodeFor(base string, c Connection) string {
	k, _ := c.Key.ECDH() // a P-256 key always has one
	v := url.Values{"h": {b64.EncodeToString(c.HostKey)}, "ra": {c.Address}, "ru": {c.User}, "rh": {b64.EncodeToString(c.ServerKey)},
		"rk": {b64.EncodeToString(append(k.Bytes(), k.PublicKey().Bytes()...))}} // the number and the point
	return o.Code(base) + "&" + v.Encode()
}

// Phones gives the phone that answered; there is one at most.
func (o *Offer) Phones() <-chan Joined { return o.joined }

// Finish tells the phone how it ended.
func (o *Offer) Finish(paired bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state = "refused"; paired {
		o.state = "done"
	}
}

func helloText(pub ed25519.PublicKey, key, link, name string) string {
	return pairLabel + b64.EncodeToString(pub) + "\n" + key + "\n" + link + "\n" + name
}

func mac(secret []byte, text string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(text))
	return b64.EncodeToString(m.Sum(nil))
}

// CheckCode is the number that both sides show.
func CheckCode(secret []byte, pub ed25519.PublicKey, key string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(checkLabel + b64.EncodeToString(pub) + "\n" + key))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(m.Sum(nil))%1000000)
}

func (o *Offer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !hmac.Equal([]byte(r.URL.Path), []byte(o.path)) {
		http.NotFound(w, r)
		return
	}
	code := http.StatusOK
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		code = o.join(io.LimitReader(r.Body, 8<<10))
	default:
		code = http.StatusMethodNotAllowed
	}
	o.mu.Lock()
	state := o.state
	o.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"state": state})
}

func (o *Offer) join(body io.Reader) int {
	if time.Now().After(o.expires) {
		return http.StatusGone
	}
	var h Hello
	if json.NewDecoder(body).Decode(&h) != nil {
		return http.StatusBadRequest
	}
	text := helloText(o.pub, h.Key, h.Link, h.Name)
	if !hmac.Equal([]byte(mac(o.secret, text)), []byte(h.MAC)) {
		return http.StatusForbidden
	}
	spki, err := b64.DecodeString(h.Key)
	if err != nil {
		return http.StatusForbidden
	}
	pub, err := parsePhoneKey(spki)
	if err != nil {
		return http.StatusForbidden
	}
	sum := sha256.Sum256([]byte(text))
	if sig, err := b64.DecodeString(h.Signature); err != nil || !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return http.StatusForbidden
	}
	link, err := b64.DecodeString(h.Link)
	if err != nil {
		return http.StatusForbidden
	}
	if _, err := parsePhoneKey(link); len(link) > 0 && (err != nil || bytes.Equal(link, spki)) {
		return http.StatusForbidden // one key for both would sign answers without a fingerprint
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.taken {
		return http.StatusConflict
	}
	o.taken = true
	o.joined <- Joined{Check: CheckCode(o.secret, o.pub, h.Key),
		Phone: Phone{ID: PhoneID(spki), Name: cleanName(h.Name), Key: spki, Link: link, Paired: time.Now().UTC().Truncate(time.Second)}}
	return http.StatusOK
}

// cleanName makes a name that a phone or a computer gave itself safe to print.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(strings.TrimSpace(s)); len(r) > 40 {
		s = string(r[:40])
	} else {
		s = string(r)
	}
	if s == "" {
		return "phone"
	}
	return s
}

// QR draws a code for a terminal, two rows of dots a line. It sets both colours, so that it can be scanned on a dark
// terminal too. In many terminals a block character is lower than its line, which leaves a stripe that a camera stumbles over. So the
// dots are the background, which fills the line, and a character is used only where the lower dot differs from the upper.
func QR(text string) (string, error) {
	c, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}
	const quiet = 4 // what the standard asks for
	colour := func(x, y int) int {
		if x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y) {
			return 16
		}
		return 231
	}
	var b strings.Builder
	for y := -quiet; y < c.Size+quiet; y += 2 {
		last := ""
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bottom := colour(x, y), colour(x, y+1)
			if paint := fmt.Sprintf("\x1b[38;5;%d;48;5;%dm", bottom, top); paint != last {
				b.WriteString(paint)
				last = paint
			}
			if top == bottom {
				b.WriteString(" ")
			} else {
				b.WriteString("▄")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String(), nil
}
