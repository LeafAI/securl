// Package approval holds the one period that every approval belongs to. The first approval starts it, whatever is
// approved while it runs ends when it ends, and the next approval after that starts a new one. So there is one time a
// person has to know, instead of one per site.
//
// The period is one vault entry, changed in the same transaction as the approval that joins it, so that several
// processes cannot start two.
package approval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/LeafAI/securl/internal/vault"
)

// Key is the vault entry of the period.
const Key = "approval/period"

// Lifetime is how long a period lasts when none is configured.
const Lifetime = 24 * time.Hour

// ErrEnded is returned for an approval that was given before the owner ended the approvals: it does not count.
var ErrEnded = errors.New("the approvals were ended after this one was given")

// Period is the current approval period, or the last one.
type Period struct {
	ID    string    `json:"id"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Ended time.Time `json:"ended,omitzero"` // set when the owner ended it early
}

// Active says whether the period runs at t.
func (p Period) Active(t time.Time) bool { return p.ID != "" && t.Before(p.End) }

// Decode reads a stored period. Anything that cannot be read is no period, which approves nothing.
func Decode(b []byte) Period {
	var p Period
	if json.Unmarshal(b, &p) != nil {
		return Period{}
	}
	return p
}

// Encode is the stored form of the period.
func (p Period) Encode() ([]byte, error) { return json.Marshal(p) }

// Start returns a new period that begins at t.
func Start(t time.Time, lifetime time.Duration) (Period, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Period{}, err
	}
	if lifetime <= 0 {
		lifetime = Lifetime
	}
	return Period{ID: hex.EncodeToString(id[:]), Start: t.UTC(), End: t.UTC().Add(lifetime)}, nil
}

// Load returns the period stored in v. It is the zero Period when there is none.
func Load(v *vault.Vault) (Period, error) {
	var p Period
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		p = Decode(get(Key))
		return nil, nil
	})
	return p, err
}

// Join is for an approval a person gave at t, inside a vault transaction: it returns the period that runs at t and, when
// none does, starts one and adds it to changes. An approval never makes a period longer.
func Join(get func(string) []byte, changes map[string][]byte, t time.Time, lifetime time.Duration) (Period, error) {
	p := Decode(get(Key))
	if !p.Ended.IsZero() && !t.After(p.Ended) {
		return Period{}, ErrEnded
	}
	if lifetime <= 0 {
		lifetime = Lifetime
	}
	if p.Active(t) {
		// An approval that has run out by now is not brought back by a period that is running, and does not replace it: it
		// is given a period of its own that is stored nowhere, so it approves nothing.
		if !t.Add(lifetime).After(time.Now()) {
			return Start(t, lifetime)
		}
		return p, nil
	}
	p, err := Start(t, lifetime)
	if err != nil {
		return Period{}, err
	}
	changes[Key], err = p.Encode()
	return p, err
}

// JoinVault is Join in a transaction of its own.
func JoinVault(v *vault.Vault, t time.Time, lifetime time.Duration) (Period, error) {
	var p Period
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		changes := map[string][]byte{}
		var err error
		p, err = Join(get, changes, t, lifetime)
		return changes, err
	})
	return p, err
}

// End ends the period at t, and so every approval in it.
func End(v *vault.Vault, t time.Time) error {
	return v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		p := Decode(get(Key))
		if p.Active(t) {
			p.End = t.UTC()
		}
		p.Ended = t.UTC()
		b, err := p.Encode()
		return map[string][]byte{Key: b}, err
	})
}
