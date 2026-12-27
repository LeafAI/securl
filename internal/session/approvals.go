package session

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/vault"
)

// website says whether a session is one of a website. Database, Redis, chat and other tool credentials have addresses of
// their own schemes and no approval that expires.
func website(base string) bool {
	return strings.HasPrefix(base, "https://") || strings.HasPrefix(base, "http://")
}

// Migrate brings the approvals made before there was a shared period into one. It does something only while no period has
// ever been stored.
//
// The period ends at the earliest time any approval still valid would have ended, so none lasts longer than what the person
// agreed to. A saved website session without remembered credentials counts as approved when it was obtained; one that
// is already older than the lifetime ends here.
func Migrate(v *vault.Vault, lifetime time.Duration, now time.Time) error {
	if lifetime <= 0 {
		lifetime = approval.Lifetime
	}
	grants, sessions := v.Keys(remember.Prefix), v.Keys(prefix)
	return v.Transaction(func(get func(string) []byte) (map[string][]byte, error) {
		if get(approval.Key) != nil {
			return nil, nil
		}
		p, err := approval.Start(now, lifetime)
		if err != nil {
			return nil, err
		}
		records, saved := map[string]remember.Record{}, map[string]record{}
		earliest := p.End
		sooner := func(t time.Time) {
			if t.After(now) && t.Before(earliest) {
				earliest = t
			}
		}
		for _, name := range grants {
			var r remember.Record
			if json.Unmarshal(get(name), &r) != nil || r.ApprovedAt.IsZero() || !remember.Deadline(r.ApprovedAt, r.Duration).After(now) {
				continue
			}
			records[name] = r
			sooner(remember.Deadline(r.ApprovedAt, r.Duration))
		}
		for _, name := range sessions {
			var r record
			if json.Unmarshal(get(name), &r) != nil || !website(r.Base) || r.ApprovalID != "" || !r.ObtainedAt.Add(lifetime).After(now) {
				continue
			}
			saved[name] = r
			sooner(r.ObtainedAt.Add(lifetime))
		}
		p.End = earliest.UTC()
		if len(records)+len(saved) == 0 {
			p.End = p.Start // nothing is approved: the next approval starts a whole period
		}
		changes := map[string][]byte{}
		if changes[approval.Key], err = p.Encode(); err != nil {
			return nil, err
		}
		// Sessions of remembered sites carry their grant's duration, which changes with it.
		durations := map[string]time.Duration{}
		for name, r := range records {
			r.Period, r.Duration = p.ID, p.End.Sub(r.ApprovedAt)
			durations[strings.TrimPrefix(name, remember.Prefix)] = r.Duration
			if changes[name], err = json.Marshal(r); err != nil {
				return nil, err
			}
		}
		for _, name := range sessions {
			var r record
			if json.Unmarshal(get(name), &r) != nil {
				continue
			}
			if _, ok := saved[name]; ok {
				r.ApprovalPeriod, r.ApprovalAt, r.ApprovalDuration = p.ID, r.ObtainedAt, p.End.Sub(r.ObtainedAt)
			} else if d, ok := durations[r.Base]; ok && r.ApprovalID != "" {
				r.ApprovalDuration = d
			} else {
				continue
			}
			if changes[name], err = json.Marshal(r); err != nil {
				return nil, err
			}
		}
		return changes, nil
	})
}
