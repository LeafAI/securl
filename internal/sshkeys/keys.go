// Package sshkeys keeps SSH private keys in the vault: Ed25519, or ML-DSA-44 and Ed25519 together (post-quantum).
//
// A private key leaves this package in two ways only: as a signature, and as a file the owner exports.
package sshkeys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/vault"
)

// Prefix is where the keys are in the vault.
const Prefix = "sshkey/"

// The two types of key.
const (
	TypeEd25519 = ssh.KeyAlgoED25519
	TypeHybrid  = ssh.KeyAlgoMLDSA44Ed25519
)

// Policy says when a key may sign.
type Policy string

const (
	Ask       Policy = "ask"        // a person approves the key; it signs until the approvals expire
	AlwaysAsk Policy = "always-ask" // a person approves every signature
	Allow     Policy = "allow"      // no question
)

// ParsePolicy reads a policy by its name.
func ParsePolicy(s string) (Policy, error) {
	switch p := Policy(s); p {
	case Ask, AlwaysAsk, Allow:
		return p, nil
	}
	return "", fmt.Errorf("unknown policy %q: it is ask, always-ask or allow", s)
}

var (
	ErrNotFound        = errors.New("there is no SSH key of that name")
	ErrExists          = errors.New("there is already an SSH key of that name")
	ErrType            = errors.New("only Ed25519 and ssh-mldsa44-ed25519 keys are kept")
	ErrNeedsPassphrase = errors.New("the key file is protected by a passphrase")
	ErrWrongPassphrase = errors.New("the passphrase does not open the key file")
	ErrChanged         = errors.New("the key was changed while it was being used")
	errName            = errors.New("a key name is 1 to 64 letters, digits, dots, dashes or underscores, starting with a letter or a digit")
	namePattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

type record struct {
	Name    string    `json:"name"`
	Private []byte    `json:"private"` // OpenSSH format, unencrypted: the vault encrypts it
	Comment string    `json:"comment,omitempty"`
	Policy  Policy    `json:"policy"`
	Created time.Time `json:"created"`
	Period  string    `json:"period,omitempty"` // the approval period in which a person approved the key
}

// Key is what may be told about a key.
type Key struct {
	Name        string
	Type        string
	Comment     string
	Policy      Policy
	Created     time.Time
	Public      ssh.PublicKey
	Fingerprint string
	Approved    bool // approved now, under the running period
}

// AuthorizedKey is the line for authorized_keys and for Git hosting services.
func (k Key) AuthorizedKey() string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public)))
	if k.Comment != "" {
		line += " " + k.Comment
	}
	return line
}

func (r *record) signer() (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey(r.Private)
	if err != nil {
		return nil, errors.New("the saved SSH key cannot be read")
	}
	return s, nil
}

func (r *record) key(p approval.Period, now time.Time) (Key, error) {
	s, err := r.signer()
	if err != nil {
		return Key{}, err
	}
	pub := s.PublicKey()
	return Key{Name: r.Name, Type: pub.Type(), Comment: r.Comment, Policy: r.Policy, Created: r.Created, Public: pub,
		Fingerprint: ssh.FingerprintSHA256(pub), Approved: r.Period != "" && r.Period == p.ID && p.Active(now)}, nil
}

func cleanComment(c string) string {
	c = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, c))
	if len(c) > 200 {
		c = strings.ToValidUTF8(c[:200], "")
	}
	return c
}

func add(v *vault.Vault, name, comment string, private crypto.PrivateKey) (Key, error) {
	if !namePattern.MatchString(name) {
		return Key{}, errName
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return Key{}, ErrType
	}
	if t := signer.PublicKey().Type(); t != TypeEd25519 && t != TypeHybrid {
		return Key{}, fmt.Errorf("%w, not %s", ErrType, t)
	}
	comment = cleanComment(comment)
	block, err := ssh.MarshalPrivateKey(private, comment)
	if err != nil {
		return Key{}, err
	}
	r := record{Name: name, Private: pem.EncodeToMemory(block), Comment: comment, Policy: Ask, Created: time.Now().UTC()}
	defer clear(r.Private)
	b, err := json.Marshal(r)
	if err != nil {
		return Key{}, err
	}
	defer clear(b)
	if err := v.PutNew(Prefix+name, b); errors.Is(err, vault.ErrExists) {
		return Key{}, ErrExists
	} else if err != nil {
		return Key{}, err
	}
	return r.key(approval.Period{}, time.Now())
}

// Generate makes a new key of the given type and saves it.
func Generate(v *vault.Vault, name, keyType, comment string) (Key, error) {
	var private crypto.PrivateKey
	var err error
	switch keyType {
	case TypeEd25519, "ed25519", "":
		_, private, err = ed25519.GenerateKey(rand.Reader)
	case TypeHybrid, "mldsa44-ed25519":
		private, err = ssh.GenerateCompositeKey(TypeHybrid)
	default:
		return Key{}, fmt.Errorf("%w: ask for ed25519 or mldsa44-ed25519", ErrType)
	}
	if err != nil {
		return Key{}, err
	}
	return add(v, name, comment, private)
}

// Import saves a private key read from a file. passphrase is nil until the file is found to need one.
func Import(v *vault.Vault, name, comment string, file, passphrase []byte) (Key, error) {
	var private any
	var err error
	if passphrase == nil {
		private, err = ssh.ParseRawPrivateKey(file)
	} else {
		private, err = ssh.ParseRawPrivateKeyWithPassphrase(file, passphrase)
	}
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		return Key{}, ErrNeedsPassphrase
	case err != nil && passphrase != nil:
		return Key{}, ErrWrongPassphrase
	case err != nil:
		return Key{}, fmt.Errorf("not a private key that can be read: %w", err)
	}
	return add(v, name, comment, private)
}

// Export gives the private key as an OpenSSH key file, encrypted under passphrase unless it is nil.
func Export(v *vault.Vault, name string, passphrase []byte) ([]byte, Key, error) {
	r, p, err := load(v, name)
	if err != nil {
		return nil, Key{}, err
	}
	defer clear(r.Private)
	k, err := r.key(p, time.Now())
	if err != nil {
		return nil, Key{}, err
	}
	private, err := ssh.ParseRawPrivateKey(r.Private)
	if err != nil {
		return nil, Key{}, errors.New("the saved SSH key cannot be read")
	}
	var block *pem.Block
	if passphrase == nil {
		block, err = ssh.MarshalPrivateKey(private, r.Comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, r.Comment, passphrase)
	}
	if err != nil {
		return nil, Key{}, err
	}
	return pem.EncodeToMemory(block), k, nil
}

func decode(b []byte, name string) (*record, error) {
	if b == nil {
		return nil, ErrNotFound
	}
	var r record
	if json.Unmarshal(b, &r) != nil || r.Name != name {
		return nil, errors.New("the saved SSH key cannot be read")
	}
	if _, err := ParsePolicy(string(r.Policy)); err != nil {
		return nil, errors.New("the saved SSH key has no usable policy")
	}
	return &r, nil
}

func load(v *vault.Vault, name string) (*record, approval.Period, error) {
	var r *record
	var p approval.Period
	if !namePattern.MatchString(name) {
		return nil, p, ErrNotFound
	}
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		// A period that cannot be read is no period, which approves nothing.
		p, _ = approval.Current(get, approval.SSH)
		var err error
		r, err = decode(get(Prefix+name), name)
		return nil, err
	})
	return r, p, err
}

// Get describes one key.
func Get(v *vault.Vault, name string) (Key, error) {
	r, p, err := load(v, name)
	if err != nil {
		return Key{}, err
	}
	defer clear(r.Private)
	return r.key(p, time.Now())
}

// List describes every key, by name.
func List(v *vault.Vault) ([]Key, error) {
	var out []Key
	for _, entry := range v.Keys(Prefix) {
		k, err := Get(v, strings.TrimPrefix(entry, Prefix))
		if errors.Is(err, ErrNotFound) {
			continue // deleted since the names were read
		}
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// change replaces one record in a transaction. edit answers with the further entries to write.
func change(v *vault.Vault, name string, edit func(r *record, get func(string) []byte, changes map[string][]byte) error) error {
	if !namePattern.MatchString(name) {
		return ErrNotFound
	}
	return v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		r, err := decode(get(Prefix+name), name)
		if err != nil {
			return nil, err
		}
		defer clear(r.Private)
		changes := map[string][]byte{}
		if err := edit(r, get, changes); err != nil {
			return nil, err
		}
		changes[Prefix+name], err = json.Marshal(r)
		return changes, err
	})
}

// SetPolicy changes when a key may sign. An approval given under the old policy does not carry over.
func SetPolicy(v *vault.Vault, name string, p Policy) error {
	if _, err := ParsePolicy(string(p)); err != nil {
		return err
	}
	return change(v, name, func(r *record, _ func(string) []byte, _ map[string][]byte) error {
		r.Policy, r.Period = p, ""
		return nil
	})
}

// Approve records that a person approved the key at t: it joins the approval period, or starts one.
func Approve(v *vault.Vault, name, fingerprint string, t time.Time, lifetime time.Duration) (approval.Period, error) {
	var period approval.Period
	err := change(v, name, func(r *record, get func(string) []byte, changes map[string][]byte) error {
		k, err := r.key(approval.Period{}, t)
		if err != nil {
			return err
		}
		if k.Fingerprint != fingerprint || r.Policy != Ask {
			return ErrChanged
		}
		if period, err = approval.Join(approval.SSH, get, changes, t, lifetime); err != nil {
			return err
		}
		r.Period = period.ID
		return nil
	})
	return period, err
}

// Delete forgets a key.
func Delete(v *vault.Vault, name string) error {
	if _, _, err := load(v, name); err != nil {
		return err
	}
	return v.Delete(Prefix + name)
}

// Sign signs data with the key, if it is still the key that was approved.
func Sign(v *vault.Vault, name, fingerprint string, data []byte) (*ssh.Signature, error) {
	r, _, err := load(v, name)
	if err != nil {
		return nil, err
	}
	defer clear(r.Private)
	s, err := r.signer()
	if err != nil {
		return nil, err
	}
	if ssh.FingerprintSHA256(s.PublicKey()) != fingerprint {
		return nil, ErrChanged
	}
	return s.Sign(rand.Reader, data)
}
