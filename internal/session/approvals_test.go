package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/vault"
)

const day = 24 * time.Hour

func period(t *testing.T, v *vault.Vault) approval.Period {
	t.Helper()
	p, err := approval.Load(v, approval.Web)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func oldGrant(t *testing.T, v *vault.Vault, key string, approvedAt time.Time, duration time.Duration) {
	t.Helper()
	b, err := json.Marshal(remember.Record{Site: "archery", Username: "u", Password: "p", Revision: "0123456789abcdef0123456789abcdef", ApprovedAt: approvedAt, Duration: duration})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(remember.Prefix+key, b); err != nil {
		t.Fatal(err)
	}
}

func oldSession(t *testing.T, v *vault.Vault, base string, obtained time.Time) {
	t.Helper()
	b, err := json.Marshal(record{Site: "probe", Base: base, ObtainedAt: obtained})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(entryName(base), b); err != nil {
		t.Fatal(err)
	}
}

func TestTwoSitesApprovedAtDifferentTimesExpireTogether(t *testing.T) {
	v := openVault(t, t.TempDir())
	c := NewPersistent(NewStore(v))
	first, second := sample("good"), sample("good")
	a, _ := url.Parse("https://a.example")
	b, _ := url.Parse("https://b.example")
	c.Put(a, probeDriver{}, first)
	time.Sleep(10 * time.Millisecond)
	c.Put(b, probeDriver{}, second)
	if first.ApprovalPeriod != "" {
		t.Error("the caller's session was changed")
	}
	given := func(u *url.URL) *Entry {
		e, ok := c.Peek(Key(u))
		if !ok {
			t.Fatalf("%s: no usable session", u)
		}
		return e
	}
	one, two := given(a).Session, given(b).Session
	if one.ApprovalPeriod == "" || one.ApprovalPeriod != two.ApprovalPeriod {
		t.Fatalf("two periods: %q %q", one.ApprovalPeriod, two.ApprovalPeriod)
	}
	if !one.ApprovalAt.Add(one.ApprovalDuration).Equal(two.ApprovalAt.Add(two.ApprovalDuration)) {
		t.Fatal("the two do not end at the same time")
	}
	if err := approval.End(v, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*url.URL{a, b} {
		if _, err := c.Lookup(context.Background(), u, http.DefaultClient, time.Hour); !errors.Is(err, ErrExpired) {
			t.Errorf("%s: a session is used after the approvals ended: %v", u, err)
		}
	}
	c.Put(a, probeDriver{}, sample("good"))
	if given(a).Session.ApprovalPeriod == one.ApprovalPeriod {
		t.Error("a login after the end joins the ended period")
	}
	if _, err := c.Lookup(context.Background(), a, http.DefaultClient, time.Hour); err != nil {
		t.Errorf("a new login is usable: %v", err)
	}
	if _, err := c.Lookup(context.Background(), b, http.DefaultClient, time.Hour); !errors.Is(err, ErrExpired) {
		t.Errorf("nothing carries over to the new period: %v", err)
	}
}

func TestMigrationShortensEveryApprovalToTheEarliestAndExtendsNone(t *testing.T) {
	v := openVault(t, t.TempDir())
	now := time.Now().UTC()
	oldGrant(t, v, "https://soon.example", now.Add(-20*time.Hour), day) // ends in 4h: the earliest
	oldGrant(t, v, "https://late.example", now.Add(-time.Hour), day)
	oldGrant(t, v, "https://long.example", now.Add(-time.Hour), 72*time.Hour)
	oldGrant(t, v, "https://gone.example", now.Add(-48*time.Hour), day)
	oldSession(t, v, "https://plain.example", now.Add(-2*time.Hour))
	oldSession(t, v, "https://stale.example", now.Add(-30*time.Hour))
	oldSession(t, v, "db://pg", now.Add(-30*time.Hour))
	granted, _ := json.Marshal(record{Site: "archery", Base: "https://late.example", ApprovalID: "0123456789abcdef0123456789abcdef", ApprovalAt: now.Add(-time.Hour), ApprovalDuration: day, ObtainedAt: now})
	if err := v.Put(entryName("https://late.example"), granted); err != nil {
		t.Fatal(err)
	}

	if err := Migrate(v, day, now); err != nil {
		t.Fatal(err)
	}
	p := period(t, v)
	if want := now.Add(4 * time.Hour); !p.End.Equal(want) {
		t.Fatalf("the period ends at %v, want %v", p.End, want)
	}
	for _, key := range []string{"https://soon.example", "https://late.example", "https://long.example"} {
		r, err := remember.Load(v, key)
		if err != nil || !r.Valid(now.Add(4*time.Hour-time.Second)) || r.Valid(now.Add(4*time.Hour)) {
			t.Errorf("%s does not end with the period: %v", key, err)
		}
	}
	if r, err := remember.Load(v, "https://gone.example"); err != nil || r.Valid(now) {
		t.Errorf("an approval that had run out came back: %v", err)
	}
	store := NewStore(v).load()
	if got := store["https://plain.example"]; got.ApprovalPeriod != p.ID {
		t.Error("a recent session without remembered credentials is part of the period")
	}
	if store["https://stale.example"].ApprovalPeriod != "" {
		t.Error("a session older than the lifetime was approved again")
	}
	if got := store["https://late.example"]; !got.ApprovalAt.Add(got.ApprovalDuration).Equal(p.End) {
		t.Error("the session of a remembered site does not carry its shortened grant")
	}
	if store["db://pg"].ApprovalPeriod != "" {
		t.Error("a database target has no approval")
	}

	if err := Migrate(v, day, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if again := period(t, v); again.ID != p.ID || !again.End.Equal(p.End) {
		t.Error("the second unlock changed the period")
	}
}

func TestMigrationWithNothingApprovedStartsNoPeriod(t *testing.T) {
	v := openVault(t, t.TempDir())
	now := time.Now().UTC()
	if err := Migrate(v, day, now); err != nil {
		t.Fatal(err)
	}
	if p := period(t, v); p.Active(now) {
		t.Fatal("an empty vault has a running period")
	}
}

func TestApprovalsAtOnceEndUpInOnePeriod(t *testing.T) {
	dir := t.TempDir()
	v := openVault(t, dir)
	other := vault.NewWithCost(v.Dir(), 1, 8, 1)
	if err := other.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	ids := make(chan string, 8)
	for i := range 8 {
		go func() {
			p, err := approval.JoinVault([]*vault.Vault{v, other}[i%2], approval.Web, time.Now(), day)
			if err != nil {
				t.Error(err)
			}
			ids <- p.ID
		}()
	}
	first := <-ids
	for range 7 {
		if id := <-ids; id != first {
			t.Fatal("two periods were started")
		}
	}
}

func TestAnApprovalThatHasRunOutIsNotRevivedByARunningPeriod(t *testing.T) {
	v := openVault(t, t.TempDir())
	now := time.Now()
	running, err := approval.JoinVault(v, approval.Web, now, day)
	if err != nil {
		t.Fatal(err)
	}
	old, err := approval.JoinVault(v, approval.Web, now.Add(-day), day)
	if err != nil || old.ID == running.ID || old.Active(time.Now()) {
		t.Fatalf("an approval a day old joined the running period: %v", err)
	}
	if period(t, v).ID != running.ID {
		t.Error("it replaced the running period")
	}
}
