package remember

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/vault"
)

func TestSharedLoginAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	const pass = "correct horse battery staple"
	v := vault.NewWithCost(dir, 1, 8, 1)
	if err := v.Init(pass); err != nil {
		t.Fatal(err)
	}
	other := vault.NewWithCost(dir, 1, 8, 1)
	if err := other.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	const git = "https://localhost/gitlab"
	const db = "https://localhost/archery"
	const kube = "https://localhost/kubesphere"
	store := func(key string, r Record, old *Record) *Record {
		t.Helper()
		saved, err := EnrollApproved(v, key, r, old, false, now, Lifetime)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	load := func(key string) *Record {
		t.Helper()
		r, err := Load(other, key)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	seedA, seedB := []byte("12345678901234567890"), []byte("abcdefghijklmnopqrst")
	first := store(git, Record{Site: "gitlab", Username: "alice", Password: "initial-login", Secret: seedA, Extras: map[string]string{"salt": "private"}}, nil)
	shared := *first
	if err := shared.Share("work"); err != nil {
		t.Fatal(err)
	}
	first = store(git, shared, first)
	second := Record{Site: "archery", Secret: seedB}
	if err := second.Join(other, "work"); err != nil {
		t.Fatal(err)
	}
	sessionB := store(db, second, nil)
	for _, key := range []string{git, db} {
		raw, err := v.GetCurrent(Prefix + key)
		if err != nil || bytes.Contains(raw, []byte("initial-login")) || bytes.Contains(raw, []byte("alice")) {
			t.Fatal("site retained a copy of the shared pair")
		}
	}
	pending := Record{Site: "kubesphere"}
	if err := pending.Join(other, "work"); err != nil {
		t.Fatal(err)
	}
	changed := *first
	changed.Username, changed.Password = "alice2", "changed-login"
	first = store(git, changed, first)
	if _, err := Approve(other, db, sessionB, now, Lifetime); err == nil {
		t.Fatal("stale approval survived rotation")
	}
	if err := RemoveExpected(other, db, sessionB); err == nil {
		t.Fatal("stale removal survived rotation")
	}
	if _, err := EnrollApproved(other, kube, pending, nil, false, now, Lifetime); err == nil {
		t.Fatal("stale join succeeded")
	}
	b := load(db)
	if b.Valid(now) || b.Username != "alice2" || b.Password != "changed-login" || !bytes.Equal(b.Secret, seedB) || len(b.Extras) != 0 {
		t.Fatal("shared rotation leaked site data or left old grant active")
	}
	if !first.Valid(now) || !bytes.Equal(load(git).Secret, seedA) {
		t.Fatal("origin lost its approval or seed")
	}
	b, err := Approve(other, db, b, now, Lifetime)
	if err != nil || !b.Valid(now) || b.Revision == sessionB.Revision {
		t.Fatal("fresh approval failed", err)
	}
	third := Record{Site: "kubesphere"}
	if err := third.Join(v, "work"); err != nil {
		t.Fatal(err)
	}
	store(kube, third, nil)
	if len(load(kube).Secret) != 0 {
		t.Fatal("password-only site inherited TOTP")
	}
	if err := Revoke(v, git); err != nil || !load(db).Valid(now) {
		t.Fatal("revoke crossed sites", err)
	}
	for _, key := range []string{git, kube} {
		if err := Remove(other, key); err != nil {
			t.Fatal(err)
		}
	}
	if load(db).Password != "changed-login" {
		t.Fatal("removal lost shared credential")
	}
	if err := Remove(v, db); err != nil {
		t.Fatal(err)
	}
	if _, err := other.GetCurrent(sharedPrefix + "work"); !errors.Is(err, vault.ErrNoEntry) {
		t.Fatal("orphaned shared login", err)
	}
}

func TestSharedLoginNamesAndMissingProfile(t *testing.T) {
	v := vault.NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "../bad", "a/b", "name with space"} {
		var r Record
		if r.Share(name) == nil || r.Join(v, name) == nil {
			t.Fatal("accepted invalid name")
		}
	}
	r := Record{Site: "example", Username: "a", Password: "b"}
	if err := r.Share("work"); err != nil {
		t.Fatal(err)
	}
	if err := Enroll(v, "one", r); err != nil {
		t.Fatal(err)
	}
	if err := Enroll(v, "two", r); err == nil {
		t.Fatal("duplicate name silently overwrote a shared login")
	}
	if _, err := Load(v, "two"); !errors.Is(err, vault.ErrNoEntry) {
		t.Fatal("half-enrolled site")
	}
	if err := v.Delete(sharedPrefix + "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(v, "one"); !errors.Is(err, errGroup) {
		t.Fatal("dangling reference did not fail closed")
	}
}
