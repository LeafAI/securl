package approver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/LeafAI/securl/internal/vault"
)

// Key is the vault entry of the pairing.
const Key = "approver/pairing"

// The pairing is in the vault, and that is the one that counts. But the request to unlock the vault has to be signed, and
// its answer checked, while the vault is shut, so there is a copy beside it that only the owner can read. It is used for
// nothing but unlocking, and is put right from the vault as soon as that is open (Restore).

// MirrorPath is the file of the copy, in the vault's directory.
func MirrorPath(dir string) string { return filepath.Join(dir, "approver.json") }

// Load returns the pairing, or nil when there is none. An error is not "none": a caller must not go on without it.
func Load(v *vault.Vault) (*Pairing, error) {
	b, err := v.GetCurrent(Key)
	if errors.Is(err, vault.ErrNoEntry) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decode(b)
}

// ReadMirror returns the copy, or nil when there is none.
func ReadMirror(dir string) (*Pairing, error) {
	b, err := os.ReadFile(MirrorPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decode(b)
}

// Restore makes the copy equal to the vault's and says whether it was not.
func Restore(v *vault.Vault) (changed bool, err error) {
	want, err := v.GetCurrent(Key)
	if err != nil && !errors.Is(err, vault.ErrNoEntry) {
		return false, err
	}
	got, rerr := os.ReadFile(MirrorPath(v.Dir()))
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return false, rerr
	}
	if bytes.Equal(got, want) && (rerr == nil) == (err == nil) {
		return false, nil
	}
	if err != nil {
		return true, os.Remove(MirrorPath(v.Dir()))
	}
	return true, writeMirror(v.Dir(), want)
}

func writeMirror(dir string, b []byte) error {
	f, err := os.CreateTemp(dir, ".approver-*") // made for the owner alone
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), MirrorPath(dir))
}

// change applies fn to the pairing (nil when there is none) and stores what it returns (nil for none).
func change(v *vault.Vault, fn func(*Pairing) (*Pairing, error)) error {
	old, err := v.GetCurrent(Key)
	had := err == nil
	if err != nil && !errors.Is(err, vault.ErrNoEntry) {
		return err
	}
	var p *Pairing
	if had {
		if p, err = decode(old); err != nil {
			return err
		}
	}
	if p, err = fn(p); err != nil {
		return err
	}
	switch {
	case p == nil:
		err = v.Delete(Key)
	default:
		b, merr := json.Marshal(p)
		if merr != nil {
			return merr
		}
		if had {
			err = v.CompareAndSwap(Key, old, b)
		} else {
			err = v.PutNew(Key, b)
		}
	}
	if err != nil {
		return err
	}
	_, err = Restore(v)
	return err
}

// Add pairs a phone. seed is the computer's key that the phone was shown.
func Add(v *vault.Vault, seed []byte, ph Phone) error {
	return change(v, func(p *Pairing) (*Pairing, error) {
		if p == nil {
			p = &Pairing{Seed: seed}
		}
		if !bytes.Equal(p.Seed, seed) {
			return nil, errors.New("the pairing changed meanwhile: pair the phone again")
		}
		p.Phones = slices.DeleteFunc(p.Phones, func(x Phone) bool { return x.ID == ph.ID })
		p.Phones = append(p.Phones, ph)
		return p, nil
	})
}

// Remove ends the pairing with a phone: its answers are refused from now on, also to requests that are out. With the last
// phone the computer's key goes too, and the web page answers again.
func Remove(v *vault.Vault, id string) (Phone, error) {
	var gone Phone
	err := change(v, func(p *Pairing) (*Pairing, error) {
		if p != nil {
			if i := slices.IndexFunc(p.Phones, func(x Phone) bool { return x.ID == id }); i >= 0 {
				gone = p.Phones[i]
				if p.Phones = slices.Delete(p.Phones, i, i+1); len(p.Phones) == 0 {
					return nil, nil
				}
				return p, nil
			}
		}
		return nil, fmt.Errorf("no phone %q is paired (see securl approver list)", id)
	})
	return gone, err
}

// SetWeb says whether the web page may answer beside the paired phones.
func SetWeb(v *vault.Vault, on bool) error {
	return change(v, func(p *Pairing) (*Pairing, error) {
		if p == nil {
			return nil, errors.New("no phone is paired, so the web page is the only way to answer")
		}
		p.Web = on
		return p, nil
	})
}
