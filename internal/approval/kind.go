package approval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/LeafAI/securl/internal/vault"
)

// Kind is what an approval is for.
type Kind string

const (
	Web Kind = "web" // a website
	SSH Kind = "ssh" // an SSH key
)

// Kinds are all of them.
var Kinds = []Kind{Web, SSH}

// Mode is how the approvals of a kind last.
type Mode string

const (
	Shared    Mode = "shared"     // until the period common to every shared kind ends
	Separate  Mode = "separate"   // until the period of this kind ends
	AlwaysAsk Mode = "always-ask" // they do not last: every use is asked for
)

// ParseKind reads the name of a kind.
func ParseKind(s string) (Kind, error) {
	for _, k := range Kinds {
		if string(k) == s {
			return k, nil
		}
	}
	return "", fmt.Errorf("%q is not a kind of approval: use web or ssh", s)
}

// ParseMode reads a mode for the kind.
func ParseMode(kind Kind, s string) (Mode, error) {
	switch m := Mode(s); {
	case m == AlwaysAsk && kind == Web:
		// One task on a website is many requests, and a request never asks a person.
		return "", fmt.Errorf("always-ask is for ssh only: use shared or separate for %s", kind)
	case m == Shared, m == Separate, m == AlwaysAsk:
		return m, nil
	}
	return "", fmt.Errorf("%q is not a mode: use shared, separate or always-ask", s)
}

func defaultMode(kind Kind) Mode {
	if kind == SSH {
		return Separate
	}
	return Shared
}

// state is the vault entry of a kind.
type state struct {
	Mode Mode `json:"mode"`
	// Mark is new each time the approvals of the kind end. It is part of the id of the shared period as the kind sees it, so
	// that an approval that was ended is not valid again when the next one joins the same period.
	Mark  string    `json:"mark,omitempty"`
	Ended time.Time `json:"ended,omitzero"`
	Own   Period    `json:"own,omitzero"` // the period of a separate kind
}

func stateKey(kind Kind) string { return "approval/kind/" + string(kind) }

// decodeState reads the state of a kind. One that cannot be read is an error, so that nothing falls back to a looser mode.
func decodeState(kind Kind, get func(string) []byte) (state, error) {
	b := get(stateKey(kind))
	if b == nil {
		return state{Mode: defaultMode(kind)}, nil
	}
	var st state
	if json.Unmarshal(b, &st) != nil {
		return state{}, fmt.Errorf("the saved approval policy of %s cannot be read", kind)
	}
	if _, err := ParseMode(kind, string(st.Mode)); err != nil {
		return state{}, fmt.Errorf("the saved approval policy of %s cannot be read", kind)
	}
	return st, nil
}

// seen is the shared period as this kind sees it.
func (st state) seen(p Period) Period {
	if p.ID != "" && st.Mark != "" {
		p.ID += "." + st.Mark
	}
	if st.Ended.After(p.Ended) {
		p.Ended = st.Ended
	}
	return p
}

func (st state) period(get func(string) []byte) Period {
	switch st.Mode {
	case Shared:
		return st.seen(Decode(get(Key)))
	case Separate:
		p := st.Own
		p.Ended = st.Ended
		return p
	}
	return Period{Ended: st.Ended}
}

// ended is the stored form of the state after every approval of the kind ended at t.
func (st state) ended(t time.Time) ([]byte, error) {
	var mark [8]byte
	if _, err := rand.Read(mark[:]); err != nil {
		return nil, err
	}
	st.Mark, st.Ended, st.Own = hex.EncodeToString(mark[:]), t.UTC(), Period{}
	return json.Marshal(st)
}

// Current is the period approvals of the kind belong to, inside a vault transaction.
func Current(get func(string) []byte, kind Kind) (Period, error) {
	st, err := decodeState(kind, get)
	if err != nil {
		return Period{}, err
	}
	return st.period(get), nil
}

// ModeOf returns the mode of the kind.
func ModeOf(v *vault.Vault, kind Kind) (Mode, error) {
	var m Mode
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		st, err := decodeState(kind, get)
		m = st.Mode
		return nil, err
	})
	return m, err
}

// SetMode changes the mode of the kind at t. Its approvals end: they were given under the old one. It also replaces a state
// that cannot be read.
func SetMode(v *vault.Vault, kind Kind, m Mode, t time.Time) error {
	if _, err := ParseMode(kind, string(m)); err != nil {
		return err
	}
	return v.Transaction(func(func(string) []byte) (map[string][]byte, error) {
		b, err := state{Mode: m}.ended(t)
		return map[string][]byte{stateKey(kind): b}, err
	})
}

// onlyShared says whether the shared period is used by one of the kinds and by no other.
func onlyShared(get func(string) []byte, kinds []Kind) bool {
	used := false
	for _, kind := range Kinds {
		st, err := decodeState(kind, get)
		if err != nil || st.Mode != Shared {
			continue
		}
		if !slices.Contains(kinds, kind) {
			return false
		}
		used = true
	}
	return used
}
