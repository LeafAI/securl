package gitlab

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

func TestASiteThatLetsOnlyBrowsersInSaysSo(t *testing.T) {
	posted := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted = posted || r.Method == http.MethodPost
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer s.Close()
	base, _ := url.Parse(s.URL)
	_, err := get(context.Background(), s.Client(), base, "/users/sign_in")
	if !errors.Is(err, site.ErrBrowserCheck) || !errors.Is(err, site.ErrLoginRejected) || posted {
		t.Errorf("%v %v", err, posted)
	}
}
