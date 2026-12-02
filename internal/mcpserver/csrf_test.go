package mcpserver_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/site"
)

const csrfValueOnTheSite = "TOKEN-0a1b2c3d4e5f60718293a4b5c6d7e8f9"

// csrfDriver is a site that logs a person in with a password and then wants, on a write, a header that equals a cookie it issued: the
// way Outline does, and a way no value saved at login can follow, because the site renews it.
type csrfDriver struct{ rule *site.CSRFRule }

func (csrfDriver) Name() string                      { return "csrf-test" }
func (csrfDriver) Match(*url.URL) bool               { return false }
func (csrfDriver) NeedsLogin() bool                  { return true }
func (csrfDriver) RememberScope() (string, *url.URL) { return "", nil }
func (d csrfDriver) CSRFRule() *site.CSRFRule        { return d.rule }
func (csrfDriver) Login(ctx context.Context, base *url.URL, ask site.Asker, hc *http.Client) (*site.Session, error) {
	got, err := ask.Ask(ctx, "login", site.LoginFields)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base.String()+"/login", strings.NewReader(got["password"]))
	resp, err := hc.Do(req)
	if err != nil {
		return nil, site.Unreachable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, site.ErrBadCredentials
	}
	return &site.Session{Cookies: resp.Cookies()}, nil
}
func (csrfDriver) Probe(ctx context.Context, base *url.URL, s *site.Session, hc *http.Client) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+"/me", nil)
	req.Header.Set("Cookie", site.CookieHeader(s.Cookies))
	resp, err := hc.Do(req)
	if err != nil {
		return site.Unreachable(err)
	}
	resp.Body.Close()
	return site.ProbeStatus("csrf-test", resp.StatusCode)
}

type csrfSite struct {
	*httptest.Server
	mu     sync.Mutex
	writes []string // the header each write carried, in order
}

func newCSRFSite(t *testing.T) *csrfSite {
	s := &csrfSite{}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "SESSION-0123456789abcdef", Path: "/", HttpOnly: true, Secure: true})
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value == "" {
			http.Error(w, "no", http.StatusUnauthorized)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "csrfToken", Value: csrfValueOnTheSite, Path: "/", Secure: true})
			return
		}
		got := r.Header.Get("x-csrf-token")
		s.mu.Lock()
		s.writes = append(s.writes, got)
		s.mu.Unlock()
		c, err := r.Cookie("csrfToken")
		if err != nil || got == "" || got != c.Value {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"csrf","you_sent":"`+got+`"}`)
			return
		}
		fmt.Fprint(w, `{"ok":true,"echo":"`+got+`"}`)
	})
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	return s
}

func registerCSRF(t *testing.T, rule *site.CSRFRule) {
	t.Helper()
	site.Replace(csrfDriver{rule: rule})
	t.Cleanup(func() { site.Replace(gaDriver{}) })
}

func csrfWrite(t *testing.T, e *env, up *csrfSite) (map[string]any, bool) {
	t.Helper()
	return e.call(t, "request", map[string]any{"url": up.URL, "method": "POST", "path": "/api/documents.create", "json": map[string]any{"title": "x"}})
}

// The thing Outline needs: the session has no token (the site issues it on a page, not at login), a write asks for it, securl gets it
// and puts it in the header, and the agent sees a success and never the value.
func TestAWriteToASiteThatWantsAnTokenGetsOneAndTheAgentNeverSeesIt(t *testing.T) {
	up := newCSRFSite(t)
	registerCSRF(t, &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken"}, Prime: "/"})
	var dir string
	e := setupWithClient(t, up.Client(), func(c *config.Config) { dir = c.Vault.Dir })
	enrolAsDriver(t, &gaSite{Server: up.Server}, false, dir, csrfDriver{})
	out, bad := csrfWrite(t, e, up)
	if bad || !strings.Contains(fmt.Sprint(out["body"]), `"ok":true`) {
		t.Fatalf("the write: %v", out)
	}
	if strings.Contains(fmt.Sprint(out), csrfValueOnTheSite) {
		t.Errorf("the agent was shown the token: %v", out)
	}
	raw, err := os.ReadFile(e.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), csrfValueOnTheSite) {
		t.Error("the token is in the audit log")
	}
	var requests, withToken int
	for _, ev := range readAudit(t, e.auditFile) {
		if ev.Event == "request" && ev.Method == "POST" {
			requests++
			if ev.CSRF {
				withToken++
			}
		}
	}
	if requests != 1 || withToken != 1 {
		t.Errorf("the audit log has %d write requests, %d of them marked as carrying a token: it must say so, so that the call can be told from one without", requests, withToken)
	}
	if _, bad := csrfWrite(t, e, up); bad {
		t.Error("the second write")
	}
	if w := up.writesSeen(); len(w) != 2 || w[0] != csrfValueOnTheSite || w[1] != csrfValueOnTheSite {
		t.Errorf("the site saw %v", w)
	}
}

func (s *csrfSite) writesSeen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.writes...)
}

func TestAnAgentCannotSendTheTokenHeaderToASiteThatHasARule(t *testing.T) {
	up := newCSRFSite(t)
	registerCSRF(t, &site.CSRFRule{Header: "x-csrf-token", Cookies: []string{"csrfToken"}, Prime: "/"})
	var dir string
	e := setupWithClient(t, up.Client(), func(c *config.Config) { dir = c.Vault.Dir })
	enrolAsDriver(t, &gaSite{Server: up.Server}, false, dir, csrfDriver{})
	out, bad := e.call(t, "request", map[string]any{"url": up.URL, "method": "POST", "path": "/api/x",
		"headers": map[string]any{"X-CSRF-Token": "forged"}})
	if !bad || out["code"] != "invalid_argument" {
		t.Errorf("%v", out)
	}
	for _, v := range up.writesSeen() {
		if v == "forged" {
			t.Error("the forged header reached the site")
		}
	}
}

// A rule that cannot work is an error where the request is made, and nothing is sent.
func TestARuleThatCannotWorkIsRefusedAndNothingIsSent(t *testing.T) {
	up := newCSRFSite(t)
	registerCSRF(t, &site.CSRFRule{Header: "Cookie", Cookies: []string{"csrfToken"}})
	var dir string
	e := setupWithClient(t, up.Client(), func(c *config.Config) { dir = c.Vault.Dir })
	enrolAsDriver(t, &gaSite{Server: up.Server}, false, dir, csrfDriver{})
	if out, bad := csrfWrite(t, e, up); !bad || out["code"] != "invalid_argument" {
		t.Errorf("%v", out)
	}
	if len(up.writesSeen()) != 0 {
		t.Error("a request went out under a rule that is not valid")
	}
}
