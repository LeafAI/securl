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
	Active   bool           `json:"active" jsonschema:"Whether an approval period of any kind is running."`
	EndsAt   string         `json:"ends_at,omitempty" jsonschema:"When the last running period ends: nothing is approved after it. See kinds for each."`
	Approved []string       `json:"approved" jsonschema:"The sites, and SSH keys as ssh:name, that are approved now."`
	Kinds    []ApprovalKind `json:"kinds" jsonschema:"The approvals of each kind: web (websites) and ssh (SSH keys)."`
	SSHAgent *SSHAgentInfo  `json:"ssh_agent,omitempty" jsonschema:"The socket of the SSH agent, when this process serves one."`
}

type ApprovalKind struct {
	Kind     string   `json:"kind"`
	Mode     string   `json:"mode" jsonschema:"shared: ends with every other shared kind; separate: has a period of its own; always-ask: every use is asked for. Only the owner changes it, in a terminal."`
	Active   bool     `json:"active"`
	EndsAt   string   `json:"ends_at,omitempty"`
	Approved []string `json:"approved"`
}

type SSHAgentInfo struct {
	Socket    string `json:"socket"`
	Listening bool   `json:"listening"`
	Problem   string `json:"problem,omitempty"`
}

type ApprovalsEndInput struct {
	Kind string `json:"kind,omitempty" jsonschema:"web or ssh: end only the approvals of that kind. Left out: end all of them."`
}

// ReportSSHAgent sets where the state of the SSH agent's socket is asked for. It is called before anything is served.
func (s *Server) ReportSSHAgent(state func() SSHAgentInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sshAgent = state
}

// grantLeft is how long an approval given now would last: what is left of the running period, or a whole one. It is what
// the person is shown before agreeing, so it is rounded down.
func (s *Server) grantLeft() time.Duration {
	now := time.Now()
	if p, err := approval.Load(s.vault, approval.Web); err == nil && p.Active(now) {
		left := p.End.Sub(now)
		if left > time.Minute {
			return left.Truncate(time.Minute)
		}
		return max(left.Truncate(time.Second), time.Second)
	}
	return s.cfg.Security.AuthorizationTTL()
}

// shownPeriod names the period a person is about to be asked to join, or is empty when their approval would start one.
func (s *Server) shownPeriod(kind approval.Kind) string {
	if p, err := approval.Load(s.vault, kind); err == nil && p.Active(time.Now()) {
		return p.ID
	}
	return ""
}

// outlasted says whether the period a person was shown no longer runs at t, because its time came or the approvals were
// ended. Accepting the answer then would start a whole new period, longer than what they agreed to.
func outlasted(v *vault.Vault, kind approval.Kind, shown string, t time.Time) bool {
	if shown == "" {
		return false
	}
	p, err := approval.Load(v, kind)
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
	now, err := approval.Load(p.v, approval.Web)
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
	out, err := s.approvals(c)
	if err != nil {
		return nil, classify(err)
	}
	return out, nil
}

func (s *Server) approvals(c *core) (*ApprovalsOutput, error) {
	now := time.Now()
	out := &ApprovalsOutput{Approved: []string{}}
	var last time.Time
	for _, kind := range approval.Kinds {
		mode, err := approval.ModeOf(s.vault, kind)
		if err != nil {
			return nil, err
		}
		p, err := approval.Load(s.vault, kind)
		if err != nil {
			return nil, err
		}
		k := ApprovalKind{Kind: string(kind), Mode: string(mode), Approved: []string{}}
		if p.Active(now) {
			k.Active, k.EndsAt = true, fmtTime(p.End)
			if p.End.After(last) {
				last = p.End
			}
			if k.Approved, err = s.approvedNow(c, kind, now); err != nil {
				return nil, err
			}
		}
		out.Kinds = append(out.Kinds, k)
		out.Approved = append(out.Approved, k.Approved...)
	}
	if !last.IsZero() {
		out.Active, out.EndsAt = true, fmtTime(last)
	}
	sort.Strings(out.Approved)
	s.mu.Lock()
	state := s.sshAgent
	s.mu.Unlock()
	if state != nil {
		info := state()
		out.SSHAgent = &info
	}
	return out, nil
}

// approvedNow names what is approved of one kind.
func (s *Server) approvedNow(c *core, kind approval.Kind, now time.Time) ([]string, error) {
	approved := map[string]bool{}
	switch kind {
	case approval.Web:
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
	case approval.SSH:
		keys, err := sshkeys.List(s.vault)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if k.Approved {
				approved["ssh:"+k.Name] = true
			}
		}
	}
	names := make([]string, 0, len(approved))
	for name := range approved {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// approvalsEnd only takes access away, so it asks nobody.
func (s *Server) approvalsEnd(_ context.Context, _ *mcp.CallToolRequest, in ApprovalsEndInput) (any, *ToolError) {
	c, terr := s.gate()
	if terr != nil {
		return nil, terr
	}
	var kinds []approval.Kind
	if in.Kind != "" {
		kind, err := approval.ParseKind(in.Kind)
		if err != nil {
			return nil, errf("invalid_argument", false, "%v", err)
		}
		kinds = []approval.Kind{kind}
	}
	if err := approval.End(s.vault, time.Now(), kinds...); err != nil {
		return nil, classify(err)
	}
	ended := in.Kind
	if ended == "" {
		ended = "all"
	}
	s.audit.Record(audit.Event{Event: "approvals_ended", Arguments: map[string]any{"kind": ended}})
	out, err := s.approvals(c)
	if err != nil {
		return nil, classify(err)
	}
	return out, nil
}
