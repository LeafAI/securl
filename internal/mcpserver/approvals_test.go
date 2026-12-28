package mcpserver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/vault"
)

// A person who was shown how much of a period is left must not, by answering late, start a whole new one.
func TestAnAnswerIsRefusedWhenThePeriodThePersonWasShownNoLongerRuns(t *testing.T) {
	v := vault.NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p, err := approval.JoinVault(v, approval.Web, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if outlasted(v, approval.Web, p.ID, now.Add(time.Minute)) || outlasted(v, approval.Web, "", now) {
		t.Fatal("an answer in time, or one that starts a period, was refused")
	}
	if !outlasted(v, approval.Web, p.ID, now.Add(time.Hour)) {
		t.Error("the period ran out while the page was open")
	}
	if err := approval.End(v, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !outlasted(v, approval.Web, p.ID, now.Add(2*time.Minute)) {
		t.Error("the approvals were ended while the page was open")
	}
}

func TestASessionWithoutSavedCredentialsSendsNothingAfterTheApprovalsEnd(t *testing.T) {
	v := vault.NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	p, err := approval.JoinVault(v, approval.Web, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }))
	defer ts.Close()
	base, _ := url.Parse(ts.URL)
	hc := (&Server{vault: v}).sessionClient(ts.Client(), base, &site.Session{ApprovalPeriod: p.ID})

	res, err := hc.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if err := approval.End(v, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := hc.Get(ts.URL); !errors.Is(err, remember.ErrApprovalRequired) || sent != 1 {
		t.Fatalf("sent %d requests, %v", sent, err)
	}
}
