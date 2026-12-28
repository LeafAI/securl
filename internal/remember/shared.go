package remember

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/vault"
)

const sharedPrefix = "shared-login/"

var groupName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var errChanged = errors.New("saved login changed during authorization")
var errGroup = errors.New("shared login unavailable")

// A group contains only the password pair. No site can inherit another site's
// grant, driver fields, or authenticator. Last unlink erases the pair.
type sharedLogin struct {
	Username string
	Password string
	Revision string
	Members  int
}

func decodeShared(b []byte) (sharedLogin, error) {
	var g sharedLogin
	if json.Unmarshal(b, &g) != nil || g.Username == "" || g.Password == "" || len(g.Revision) != 32 || g.Members < 1 {
		return sharedLogin{}, errGroup
	}
	return g, nil
}

// Share stages creation. Never silently join or replace a name already in use.
func (r *Record) Share(name string) error {
	if !groupName.MatchString(name) || r.Group != "" {
		return errGroup
	}
	r.Group = name
	return nil
}

// Join resolves only a name entered by the human on the protected page.
// Membership is committed after authentication, checking this exact version.
func (r *Record) Join(v *vault.Vault, name string) error {
	if !groupName.MatchString(name) || r.Group != "" {
		return errGroup
	}
	b, err := v.GetCurrent(sharedPrefix + name)
	if errors.Is(err, vault.ErrNoEntry) {
		return errGroup
	}
	if err != nil {
		return err
	}
	defer clear(b)
	g, err := decodeShared(b)
	if err != nil {
		return err
	}
	r.Group, r.current, r.Username, r.Password = name, g.Revision, g.Username, g.Password
	return nil
}

func Load(v *vault.Vault, key string) (*Record, error) {
	var r Record
	err := v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		b := get(Prefix + key)
		// A period that cannot be read is no period, which approves nothing.
		r.window, _ = approval.Current(get, approval.Web)
		if b == nil {
			return nil, vault.ErrNoEntry
		}
		if string(b) == "removed" {
			return nil, ErrRemoved
		}
		if json.Unmarshal(b, &r) != nil {
			return nil, errors.New("invalid saved credential")
		}
		if r.Group != "" {
			if !groupName.MatchString(r.Group) || len(r.GrantVersion) != 32 || r.Username != "" || r.Password != "" {
				return nil, errGroup
			}
			g, err := decodeShared(get(sharedPrefix + r.Group))
			if err != nil {
				return nil, err
			}
			r.Username, r.Password, r.current = g.Username, g.Password, g.Revision
		} else if r.GrantVersion != "" {
			return nil, errGroup
		}
		return nil, r.validate()
	})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (r Record) encode() ([]byte, error) {
	if r.Group != "" {
		r.Username, r.Password = "", ""
	}
	return json.Marshal(r)
}

// commit checks both the offered site record and the login used upstream.
// All changes, including last-member deletion, reach disk in one vault write.
// A grant that is not zero is a new approval: it joins the approval period in the same write, and ends with it.
func commit(v *vault.Vault, key string, old, next *Record, removed bool, grant time.Duration) error {
	return v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		raw := get(Prefix + key)
		switch {
		case old != nil:
			expected, err := old.encode()
			if err != nil {
				return nil, err
			}
			defer clear(expected)
			if !hmac.Equal(raw, expected) {
				return nil, errChanged
			}
		case removed:
			if string(raw) != "removed" {
				return nil, errChanged
			}
		case raw != nil:
			return nil, vault.ErrExists
		}
		changes := map[string][]byte{}
		if grant > 0 {
			p, err := approval.Join(approval.Web, get, changes, next.ApprovedAt, grant)
			if err != nil {
				return nil, err
			}
			next.Period, next.Duration, next.window = p.ID, p.End.Sub(next.ApprovedAt), p
		}
		if err := updateShared(get, changes, old, next); err != nil {
			return changes, err
		}
		if next == nil {
			changes[Prefix+key] = []byte("removed")
			return changes, nil
		}
		b, err := next.encode()
		if err != nil {
			return changes, err
		}
		changes[Prefix+key] = b
		return changes, nil
	})
}

// updateShared runs inside commit. Check the observed version even for a
// site-only change so a pending approval cannot authorize a different pair.
func updateShared(get func(string) []byte, changes map[string][]byte, old, next *Record) error {
	if old != nil && old.Group != "" {
		key := sharedPrefix + old.Group
		g, err := decodeShared(get(key))
		if err != nil || g.Revision != old.current || g.Username != old.Username || g.Password != old.Password {
			return errChanged
		}
		if next != nil && next.Group == old.Group {
			if next.current != g.Revision {
				return errChanged
			}
			next.GrantVersion = g.Revision
			if next.Username == g.Username && next.Password == g.Password {
				return nil
			}
			g.Username, g.Password, g.Revision = next.Username, next.Password, next.Revision
			next.current, next.GrantVersion = g.Revision, g.Revision
			changes[key], err = json.Marshal(g)
			return err
		}
		g.Members--
		if g.Members == 0 {
			changes[key] = nil
		} else if changes[key], err = json.Marshal(g); err != nil {
			return err
		}
	}
	if next == nil || next.Group == "" {
		return nil
	}
	if !groupName.MatchString(next.Group) {
		return errGroup
	}
	key := sharedPrefix + next.Group
	raw := get(key)
	var g sharedLogin
	if next.current == "" {
		if raw != nil {
			return errGroup
		}
		g = sharedLogin{Username: next.Username, Password: next.Password, Revision: next.Revision, Members: 1}
	} else {
		existing, err := decodeShared(raw)
		if err != nil || existing.Revision != next.current || existing.Username != next.Username || existing.Password != next.Password {
			return errChanged
		}
		g = existing
		g.Members++
	}
	next.current, next.GrantVersion = g.Revision, g.Revision
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	changes[key] = b
	return nil
}
