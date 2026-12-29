// Package session caches logged-in sessions in memory and revalidates them before reuse.
package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/vault"
)

type Entry struct {
	Site        string
	Base        string
	Driver      site.Driver
	Session     *site.Session
	ObtainedAt  time.Time
	ValidatedAt time.Time
}

type Cache struct {
	mu    sync.Mutex
	m     map[string]*Entry
	store *Store
	// Lifetime is the length of an approval period that a login starts (zero: the default).
	Lifetime time.Duration
	// Log receives persistence problems (never secrets).
	Log func(format string, args ...any)
	// OnDrop, when set, is told every time the cache itself ends a session, and why (one of the Drop* values). An explicit
	// Delete is the caller's own decision and is not reported here.
	OnDrop func(key, reason string)
}

// The reasons a session is ended by the cache.
const (
	DropExpired  = "expired"  // its own expiry time has passed
	DropRejected = "rejected" // the site (or the database) said the session or the account is not accepted
)

// Why Lookup found no usable session.
var (
	// ErrNoSession: nothing is stored for the site.
	ErrNoSession = errors.New("no session")
	// ErrExpired: the session was past its own expiry and has been dropped.
	ErrExpired = errors.New("session expired")
	// ErrRejected: the site refused the session when it was checked, and it has been dropped.
	ErrRejected = errors.New("session rejected")
)

func New() *Cache { return &Cache{m: map[string]*Entry{}} }

// NewPersistent returns a cache backed by an encrypted file store.
func NewPersistent(s *Store) *Cache { c := New(); c.store = s; return c }

func (c *Cache) logf(f string, a ...any) {
	if c.Log != nil {
		c.Log(f, a...)
	}
}

func (c *Cache) persist(fn func(map[string]record)) {
	if c.store == nil {
		return
	}
	if err := c.store.update(fn); err != nil {
		c.logf("session store: %v", err)
	}
}

// Key returns the cache key (scheme://host[:port]) for a URL.
func Key(u *url.URL) string { return site.Key(u) }

func (c *Cache) Put(u *url.URL, d site.Driver, s *site.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	s = c.approve(Key(u), d, s, now)
	e := &Entry{Site: d.Name(), Base: Key(u), Driver: d, Session: s, ObtainedAt: now, ValidatedAt: now}
	c.m[e.Base] = e
	c.persist(func(m map[string]record) { m[e.Base] = toRecord(e) })
}

// Lookup is GetWithin that says why there is no usable session, and that does not treat "could not check" as "no longer
// valid". The difference is the whole point: a probe that fails because the network is down, a VPN is off, a gateway answers
// 502 or a service is restarting says nothing about the session, and dropping it (and, with it, the copy in the vault) made
// a person type a login again for a problem that was not theirs. So:
//
//   - nothing stored: ErrNoSession;
//   - past its own expiry: dropped, ErrExpired;
//   - the probe says the site cannot be reached (site.ErrUnreachable): the session is KEPT, in memory and in the vault, and
//     the error is returned for the caller to report as a retryable failure;
//   - the probe says anything else, or that the credentials are bad (site.ErrBadCredentials): dropped, ErrRejected. An
//     error that has not been classified is a rejection, as it always was: a driver is taught the difference one at a time.
func (c *Cache) Lookup(ctx context.Context, u *url.URL, hc *http.Client, fresh time.Duration) (*Entry, error) {
	k := Key(u)
	c.mu.Lock()
	e := c.m[k]
	c.mu.Unlock()
	if e == nil {
		e = c.fromStore(k)
	}
	if e == nil {
		return nil, ErrNoSession
	}
	if err := c.authorized(k, e); err != nil {
		return nil, err
	}
	if !e.Session.ExpiresAt.IsZero() && time.Now().After(e.Session.ExpiresAt) {
		if !c.dropEntry(k, e, DropExpired) {
			return c.Lookup(ctx, u, hc, fresh)
		}
		return nil, ErrExpired
	}
	c.mu.Lock()
	recent := fresh > 0 && time.Since(e.ValidatedAt) < fresh
	c.mu.Unlock()
	if recent {
		return e, nil
	}
	base, _ := url.Parse(e.Base)
	if err := e.Driver.Probe(ctx, base, e.Session, hc); err != nil {
		if cannotTell(err) {
			return nil, err
		}
		// A login may have replaced the session while it was being checked: the answer is about the old one.
		if !c.dropEntry(k, e, DropRejected) {
			return c.Lookup(ctx, u, hc, fresh)
		}
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	c.mu.Lock()
	e.ValidatedAt = time.Now()
	c.mu.Unlock()
	if err := c.authorized(k, e); err != nil {
		return nil, err
	}
	return e, nil
}

// approve records the login a person typed for a website whose credentials are not remembered: it is an approval, and
// joins the shared period. It answers with a copy that carries the approval, since the caller's session may be in use
// elsewhere. A session that could not be recorded is not usable.
func (c *Cache) approve(key string, d site.Driver, s *site.Session, now time.Time) *site.Session {
	if c.store == nil || s.ApprovalID != "" || !website(key) || !d.NeedsLogin() || c.store.v.State() != vault.Unlocked {
		return s
	}
	p, err := approval.JoinVault(c.store.v, approval.Web, now, c.Lifetime)
	if err != nil {
		c.logf("approval: %v", err)
		return s
	}
	approved := *s
	approved.ApprovalPeriod, approved.ApprovalAt, approved.ApprovalDuration = p.ID, now.UTC(), p.End.Sub(now)
	return &approved
}

// Authorized says whether an entry may be used now: ErrExpired when its approval has ended.
func (c *Cache) Authorized(e *Entry) error { return c.authorized(e.Base, e) }

// approved is the check for a session without remembered credentials.
func (c *Cache) approved(key string, e *Entry) error {
	if !website(key) || !e.Driver.NeedsLogin() || c.store.v.State() != vault.Unlocked {
		return nil
	}
	p, err := approval.Load(c.store.v, approval.Web)
	if err != nil || !p.Active(time.Now()) || e.Session.ApprovalPeriod != p.ID {
		return ErrExpired
	}
	return nil
}

// authorized binds cookies to the current persisted authorization, including across daemon processes.
func (c *Cache) authorized(key string, e *Entry) error {
	if c.store == nil || (!remember.Supports(e.Driver) && e.Session.ApprovalID == "" && c.store.v.State() != vault.Unlocked) {
		return nil
	}
	if !remember.Supports(e.Driver) && e.Session.ApprovalID == "" {
		return c.approved(key, e)
	}
	r, err := remember.Load(c.store.v, key)
	if errors.Is(err, vault.ErrNoEntry) && e.Session.ApprovalID == "" {
		return c.approved(key, e)
	}
	if err != nil || !r.Valid(time.Now()) || !r.Matches(e.Driver) || r.Site != e.Site || r.Revision != e.Session.ApprovalID || !r.ApprovedAt.Equal(e.Session.ApprovalAt) || r.Duration != e.Session.ApprovalDuration {
		return ErrExpired
	}
	if d, err := site.Resolve(e.Site, nil); err != nil || !r.Matches(d) {
		return ErrExpired
	}
	return nil
}

// cannotTell reports whether a probe failed without learning anything about the session. Credentials that were refused are
// a rejection even if the same error also mentions the network.
func cannotTell(err error) bool {
	return errors.Is(err, site.ErrUnreachable) && !errors.Is(err, site.ErrBadCredentials)
}

// Peek says whether a session is stored for key, in memory or in the vault, without probing it and without touching it. It
// answers "is there an account to use", which is not the same as "does the site still accept it".
func (c *Cache) Peek(key string) (*Entry, bool) {
	c.mu.Lock()
	e := c.m[key]
	c.mu.Unlock()
	if e == nil {
		e = c.fromStore(key)
	}
	if e == nil || c.authorized(key, e) != nil {
		return nil, false
	}
	cp := *e
	return &cp, true
}

// MarkStale makes the next use of a session ask the site again, as it would after enough time has passed. It exists for
// tests and returns whether there was a session.
func (c *Cache) MarkStale(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	if e == nil {
		return false
	}
	e.ValidatedAt = time.Time{}
	return true
}

// dropEntry drops the session e, unless another has taken its place, which it reports by false.
func (c *Cache) dropEntry(key string, e *Entry, reason string) bool {
	c.mu.Lock()
	if now, ok := c.m[key]; ok && now != e {
		c.mu.Unlock()
		return false
	}
	delete(c.m, key)
	// Still locked, as in Put: a session put meanwhile must not be the one removed from the vault.
	c.persist(func(m map[string]record) { delete(m, key) })
	c.mu.Unlock()
	if c.OnDrop != nil {
		c.OnDrop(key, reason)
	}
	return true
}

// Get returns a cached session after probing it; invalid or expired entries are dropped.
func (c *Cache) Get(ctx context.Context, u *url.URL, hc *http.Client) (*Entry, bool) {
	return c.GetWithin(ctx, u, hc, 0)
}

// GetWithin is Get for callers that use a session many times in a row (a proxied request is not a login): a session
// that was validated less than fresh ago is returned without asking the site again. fresh == 0 always probes. An expired
// session is never returned, however recently it was validated. It is Lookup without the reason, so a session that could not
// be checked because the site cannot be reached is not returned either, and is not dropped.
func (c *Cache) GetWithin(ctx context.Context, u *url.URL, hc *http.Client, fresh time.Duration) (*Entry, bool) {
	e, err := c.Lookup(ctx, u, hc, fresh)
	return e, err == nil
}

// Update replaces the credentials of a session that is already cached (the site rotated a cookie during a proxied
// request) and stores the result. Only the credentials change: the site, the driver and the time of the login stay. It
// does nothing, and returns false, for a site nobody is logged in to, and for a nil session.
func (c *Cache) Update(u *url.URL, s *site.Session) bool {
	if s == nil {
		return false
	}
	k := Key(u)
	c.mu.Lock()
	old := c.m[k]
	c.mu.Unlock()
	if old == nil {
		old = c.fromStore(k)
	}
	if old == nil {
		return false
	}
	c.mu.Lock()
	ne := *old // a copy: a reader that already holds the old entry keeps a consistent view
	if old.Session.ApprovalID != s.ApprovalID || c.authorized(k, old) != nil {
		c.mu.Unlock()
		return false
	}
	// Only the credentials change: the approval stays the one the session was given.
	next := *s
	next.ApprovalPeriod, next.ApprovalAt, next.ApprovalDuration = old.Session.ApprovalPeriod, old.Session.ApprovalAt, old.Session.ApprovalDuration
	ne.Session = &next
	c.m[k] = &ne
	c.mu.Unlock()
	c.persist(func(m map[string]record) { m[ne.Base] = toRecord(&ne) })
	return true
}

// fromStore adopts a session another process (or an earlier run) stored.
func (c *Cache) fromStore(key string) *Entry {
	if c.store == nil {
		return nil
	}
	r, ok := c.store.load()[key]
	if !ok {
		return nil
	}
	base, _ := url.Parse(r.Base)
	d, err := site.Resolve(r.Site, base)
	if err != nil {
		return nil
	}
	e := &Entry{Site: r.Site, Base: r.Base, Driver: d, Session: r.session(), ObtainedAt: r.ObtainedAt}
	c.mu.Lock()
	defer c.mu.Unlock()
	if now, ok := c.m[key]; ok {
		return now // put while this was being read, and newer
	}
	c.m[key] = e
	return e
}

func (c *Cache) Delete(key string) bool {
	c.mu.Lock()
	_, ok := c.m[key]
	delete(c.m, key)
	c.mu.Unlock()
	if c.store != nil {
		c.persist(func(m map[string]record) {
			if _, has := m[key]; has {
				ok = true
			}
			delete(m, key)
		})
	}
	return ok
}

// Keys are the names of the sessions that exist, in order: those in memory and those that another process stored in the vault. They are
// the keys of the cache (a site's address, or db://<target>), never anything a session holds, so they may be shown to a person and
// written in a message. The order is fixed so that what a person is shown does not change between two looks.
func (c *Cache) Keys() []string {
	seen := map[string]bool{}
	c.mu.Lock()
	for k := range c.m {
		seen[k] = true
	}
	c.mu.Unlock()
	if c.store != nil {
		for k := range c.store.load() {
			seen[k] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RemoveKeys removes the named sessions, from memory and from the vault, and returns how many sessions that was (a session named
// twice, or held in memory and in the vault both, is one). It removes those names and no others: a session that was made after the
// names were taken is not among them, which is what lets a person agree to a list and have that list, and not more, go.
func (c *Cache) RemoveKeys(keys []string) int {
	want := map[string]bool{}
	for _, k := range keys {
		if k != "" {
			want[k] = true
		}
	}
	if len(want) == 0 {
		return 0
	}
	removed := map[string]bool{}
	c.mu.Lock()
	for k := range want {
		if _, ok := c.m[k]; ok {
			removed[k] = true
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
	c.persist(func(m map[string]record) {
		for k := range want {
			if _, ok := m[k]; ok {
				removed[k] = true
				delete(m, k)
			}
		}
	})
	return len(removed)
}

func (c *Cache) Clear() int {
	c.mu.Lock()
	n := len(c.m)
	c.m = map[string]*Entry{}
	c.mu.Unlock()
	c.persist(func(m map[string]record) {
		if len(m) > n {
			n = len(m)
		}
		for k := range m {
			delete(m, k)
		}
	})
	return n
}

// List returns copies of the entries (the caller must not expose Session secrets).
func (c *Cache) List() []Entry {
	if c.store != nil { // pick up sessions stored by other processes
		for k := range c.store.load() {
			c.mu.Lock()
			_, have := c.m[k]
			c.mu.Unlock()
			if !have {
				c.fromStore(k)
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Entry, 0, len(c.m))
	for _, e := range c.m {
		out = append(out, *e)
	}
	return out
}
