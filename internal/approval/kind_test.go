package approval

import (
	"errors"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/vault"
)

func open(t *testing.T) *vault.Vault {
	t.Helper()
	v := vault.NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	return v
}

func join(t *testing.T, v *vault.Vault, kind Kind, at time.Time) Period {
	t.Helper()
	p, err := JoinVault(v, kind, at, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// valid says whether an approval that joined p still counts at t, the way a grant or a key is checked.
func valid(t *testing.T, v *vault.Vault, kind Kind, p Period, at time.Time) bool {
	t.Helper()
	now, err := Load(v, kind)
	if err != nil {
		t.Fatal(err)
	}
	return p.ID != "" && now.ID == p.ID && now.Active(at)
}

func mode(t *testing.T, v *vault.Vault, kind Kind, m Mode, at time.Time) {
	t.Helper()
	if err := SetMode(v, kind, m, at); err != nil {
		t.Fatal(err)
	}
}

func end(t *testing.T, v *vault.Vault, at time.Time, kinds ...Kind) {
	t.Helper()
	if err := End(v, at, kinds...); err != nil {
		t.Fatal(err)
	}
}

func TestSSHHasAPeriodOfItsOwnByDefault(t *testing.T) {
	v, now := open(t), time.Now()
	web := join(t, v, Web, now)
	ssh := join(t, v, SSH, now.Add(10*time.Minute))
	if web.ID == ssh.ID || !ssh.End.Equal(now.Add(70*time.Minute).UTC()) {
		t.Fatalf("web %+v, ssh %+v", web, ssh)
	}
	later := now.Add(20 * time.Minute)
	end(t, v, later, SSH)
	if valid(t, v, SSH, ssh, later) || !valid(t, v, Web, web, later) {
		t.Fatal("ending ssh ended something else, or did not end ssh")
	}
	ssh = join(t, v, SSH, later.Add(time.Second))
	end(t, v, later.Add(2*time.Second), Web)
	if valid(t, v, Web, web, later.Add(2*time.Second)) || !valid(t, v, SSH, ssh, later.Add(2*time.Second)) {
		t.Fatal("ending web ended something else, or did not end web")
	}
	end(t, v, later.Add(3*time.Second))
	if valid(t, v, SSH, ssh, later.Add(3*time.Second)) {
		t.Fatal("ending all left ssh")
	}
}

func TestTheNextApprovalAfterEndingTheOnlySharedKindHasAWholePeriod(t *testing.T) {
	v, now := open(t), time.Now()
	join(t, v, Web, now)
	end(t, v, now.Add(30*time.Minute), Web)
	at := now.Add(31 * time.Minute)
	if p := join(t, v, Web, at); !p.End.Equal(at.Add(time.Hour).UTC()) {
		t.Fatalf("it ends at %v", p.End)
	}
}

// An approval that was ended must stay ended when the next one joins the period the other kind still runs.
func TestAnEndedApprovalIsNotRevivedByTheSharedPeriod(t *testing.T) {
	v, now := open(t), time.Now()
	mode(t, v, SSH, Shared, now.Add(-time.Minute))
	web, old := join(t, v, Web, now), join(t, v, SSH, now)
	if !web.End.Equal(old.End) {
		t.Fatal("shared kinds end at different times")
	}
	end(t, v, now.Add(time.Minute), SSH)
	at := now.Add(2 * time.Minute)
	again := join(t, v, SSH, at)
	if valid(t, v, SSH, old, at) {
		t.Error("the ended approval counts again")
	}
	if !valid(t, v, SSH, again, at) || !valid(t, v, Web, web, at) || !again.End.Equal(web.End) {
		t.Errorf("web %+v, again %+v", web, again)
	}
	if _, err := JoinVault(v, SSH, now, time.Hour); !errors.Is(err, ErrEnded) {
		t.Errorf("an approval given before the end was accepted: %v", err)
	}
}

func TestChangingTheModeEndsTheApprovalsOfTheKindOnly(t *testing.T) {
	for _, m := range []Mode{Shared, Separate, AlwaysAsk} {
		v, now := open(t), time.Now()
		web, ssh := join(t, v, Web, now), join(t, v, SSH, now)
		at := now.Add(time.Minute)
		mode(t, v, SSH, m, at)
		if valid(t, v, SSH, ssh, at) || !valid(t, v, Web, web, at) {
			t.Errorf("%s: wrong approvals ended", m)
		}
		_, err := JoinVault(v, SSH, at.Add(time.Second), time.Hour)
		if errors.Is(err, ErrNotKept) != (m == AlwaysAsk) {
			t.Errorf("%s: %v", m, err)
		}
	}
}

func TestAStateThatCannotBeReadApprovesNothingAndCanBeSetAgain(t *testing.T) {
	v, now := open(t), time.Now()
	web := join(t, v, Web, now)
	for _, bad := range []string{"{", `{"mode":"allow"}`, `{}`} {
		if err := v.Transaction(func(func(string) []byte) (map[string][]byte, error) {
			return map[string][]byte{stateKey(SSH): []byte(bad)}, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(v, SSH); err == nil {
			t.Errorf("%s was read", bad)
		}
		if _, err := JoinVault(v, SSH, now, time.Hour); err == nil {
			t.Errorf("%s was joined", bad)
		}
	}
	end(t, v, now.Add(time.Second)) // must not keep the rest from ending
	if valid(t, v, Web, web, now.Add(time.Second)) {
		t.Error("web did not end")
	}
	mode(t, v, SSH, Separate, now)
	join(t, v, SSH, now.Add(time.Second))
}

func TestModesAndKindsAreChecked(t *testing.T) {
	if _, err := ParseKind("db"); err == nil {
		t.Error("db is a kind")
	}
	if _, err := ParseMode(Web, "always-ask"); err == nil {
		t.Error("a website can be always-ask")
	}
	if _, err := ParseMode(SSH, "allow"); err == nil {
		t.Error("allow is a mode")
	}
}
