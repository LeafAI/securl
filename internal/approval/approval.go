// Package approval holds the periods that approvals belong to. The first approval starts one, whatever is approved while it
// runs ends when it ends, and the next approval after that starts a new one. So there is one time a person has to know,
// instead of one per site. A kind of approval (see Kind) shares the common period or has one of its own.
//
// A period is a vault entry, changed in the same transaction as the approval that joins it, so that several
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

// Key is the vault entry of the shared period.
const Key = "approval/period"

// Lifetime is how long a period lasts when none is configured.
const Lifetime = 24 * time.Hour

// ErrEnded is returned for an approval that was given before the owner ended the approvals: it does not count.
var ErrEnded = errors.New("the approvals were ended after this one was given")

// ErrNotKept is returned for an approval of a kind that is asked for every time: there is nothing for it to join.
var ErrNotKept = errors.New("approvals of this kind are not kept")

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

// Load returns the period that approvals of the kind belong to. It is the zero Period when there is none.
func Load(v *vault.Vault, kind Kind) (Period, error) {
	var p Period
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		var err error
		p, err = Current(get, kind)
		return nil, err
	})
	return p, err
}

// Join is for an approval of the kind that a person gave at t, inside a vault transaction: it returns the period that runs
// at t and, when none does, starts one and adds it to changes. An approval never makes a period longer.
func Join(kind Kind, get func(string) []byte, changes map[string][]byte, t time.Time, lifetime time.Duration) (Period, error) {
	st, err := decodeState(kind, get)
	if err != nil {
		return Period{}, err
	}
	if st.Mode == AlwaysAsk {
		return Period{}, ErrNotKept
	}
	p := st.period(get)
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
	p, err = Start(t, lifetime)
	if err != nil {
		return Period{}, err
	}
	if st.Mode == Separate {
		st.Own = p
		changes[stateKey(kind)], err = json.Marshal(st)
		return p, err
	}
	changes[Key], err = p.Encode()
	return st.seen(p), err
}

// JoinVault is Join in a transaction of its own.
func JoinVault(v *vault.Vault, kind Kind, t time.Time, lifetime time.Duration) (Period, error) {
	var p Period
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		changes := map[string][]byte{}
		var err error
		p, err = Join(kind, get, changes, t, lifetime)
		return changes, err
	})
	return p, err
}

// End ends every approval of the kinds at t. With no kind it ends all of them. The shared period ends too when no other kind
// is in it, so that the next approval has a whole one.
func End(v *vault.Vault, t time.Time, kinds ...Kind) error {
	return v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		changes := map[string][]byte{}
		if len(kinds) == 0 || onlyShared(get, kinds) {
			p := Decode(get(Key))
			if p.Active(t) {
				p.End = t.UTC()
			}
			p.Ended = t.UTC()
			var err error
			if changes[Key], err = p.Encode(); err != nil {
				return nil, err
			}
		}
		each := kinds
		if len(each) == 0 {
			each = Kinds
		}
		for _, kind := range each {
			st, err := decodeState(kind, get)
			if err != nil {
				if len(kinds) == 0 {
					continue // it approves nothing already, and must not keep the others from ending
				}
				return nil, err
			}
			if changes[stateKey(kind)], err = st.ended(t); err != nil {
				return nil, err
			}
		}
		return changes, nil
	})
}
