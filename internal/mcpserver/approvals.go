package mcpserver

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

type ApprovalsOutput struct {
	Active   bool     `json:"active" jsonschema:"Whether an approval period is running."`
	EndsAt   string   `json:"ends_at,omitempty" jsonschema:"When every approval ends."`
	Approved []string `json:"approved" jsonschema:"The sites, and SSH keys as ssh:name, that are approved until then."`
}

// grantLeft is how long an approval given now would last: what is left of the running period, or a whole one. It is what
// the person is shown before agreeing, so it is rounded down.
func (s *Server) grantLeft() time.Duration {
	now := time.Now()
	if p, err := approval.Load(s.vault); err == nil && p.Active(now) {
		left := p.End.Sub(now)
		if left > time.Minute {
			return left.Truncate(time.Minute)
		}
		return max(left.Truncate(time.Second), time.Second)
	}
	return s.cfg.Security.AuthorizationTTL()
}

// shownPeriod names the period a person is about to be asked to join, or is empty when their approval would start one.
func (s *Server) shownPeriod() string {
	if p, err := approval.Load(s.vault); err == nil && p.Active(time.Now()) {
		return p.ID
	}
	return ""
}

// outlasted says whether the period a person was shown no longer runs at t, because its time came or the approvals were
// ended. Accepting the answer then would start a whole new period, longer than what they agreed to.
func outlasted(v *vault.Vault, shown string, t time.Time) bool {
	if shown == "" {
		return false
	}
	p, err := approval.Load(v)
	return err != nil || p.ID != shown || !p.Active(t)
}

// sessionClient returns hc held to the approval the session was given: it is checked before every outbound request,
// redirects and workflow polling included.
func (s *Server) sessionClient(hc *http.Client, base *url.URL, sess *site.Session) *http.Client {
	if sess.ApprovalID != "" || sess.ApprovalPeriod == "" {
		return s.grantClient(hc, base, sess.ApprovalID)
	}
	c := *hc
	next := c.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	c.Transport = periodTransport{next: next, v: s.vault, period: sess.ApprovalPeriod}
	return &c
}

// periodTransport is grantTransport for a session without remembered credentials.
type periodTransport struct {
	next   http.RoundTripper
	v      *vault.Vault
	period string
}

func (p periodTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	now, err := approval.Load(p.v)
	if err != nil || now.ID != p.period || !now.Active(time.Now()) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, remember.ErrApprovalRequired
	}
	return p.next.RoundTrip(req)
}

func (s *Server) approvalsStatus(_ context.Context, _ *mcp.CallToolRequest, _ Empty) (any, *ToolError) {
	c, terr := s.gate()
	if terr != nil {
		return nil, terr
	}
	now := time.Now()
	out := ApprovalsOutput{Approved: []string{}}
	p, err := approval.Load(s.vault)
	if err != nil {
		return nil, classify(err)
	}
	if !p.Active(now) {
		return out, nil
	}
	out.Active, out.EndsAt = true, fmtTime(p.End)
	approved := map[string]bool{}
	for _, name := range s.vault.Keys(remember.Prefix) {
		key := strings.TrimPrefix(name, remember.Prefix)
		if r, err := remember.Load(s.vault, key); err == nil && r.Valid(now) {
			approved[key] = true
		}
	}
	for _, e := range c.cache.List() {
		if !e.Session.ApprovalAt.IsZero() && c.cache.Authorized(&e) == nil {
			approved[e.Base] = true
		}
	}
	keys, err := sshkeys.List(s.vault)
	if err != nil {
		return nil, classify(err)
	}
	for _, k := range keys {
		if k.Approved {
			approved["ssh:"+k.Name] = true
		}
	}
	for key := range approved {
		out.Approved = append(out.Approved, key)
	}
	sort.Strings(out.Approved)
	return out, nil
}

// approvalsEnd only takes access away, so it asks nobody.
func (s *Server) approvalsEnd(_ context.Context, _ *mcp.CallToolRequest, _ Empty) (any, *ToolError) {
	if _, terr := s.gate(); terr != nil {
		return nil, terr
	}
	if err := approval.End(s.vault, time.Now()); err != nil {
		return nil, classify(err)
	}
	s.audit.Record(audit.Event{Event: "approvals_ended"})
	return ApprovalsOutput{Approved: []string{}}, nil
}
