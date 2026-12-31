package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/sshagent"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

const (
	// sshWord is what the person types to let a key sign.
	sshWord  = "APPROVE"
	sshField = "confirm"
	// sshAskTTL is how long a question about a signature waits: a program is waiting at the other end.
	sshAskTTL = 5 * time.Minute
	sshTries  = 3
)

var errSSHRefused = errors.New("securl: the signature was refused")

// sshApprover asks people whether an SSH key may sign. It has its own flow manager, like the closer, and lives in the core,
// so that a question that is out ends when the vault locks.
type sshApprover struct {
	mgr *flow.Manager

	mu    sync.Mutex
	turns map[string]chan struct{} // one question per key at a time
}

func newSSHApprover(s *Server, c *core, unlock, seal flow.CodeSource) *sshApprover {
	ttl := s.cfg.Web.TTL
	if ttl <= 0 || ttl > sshAskTTL {
		ttl = sshAskTTL
	}
	cfg := flow.Config{
		Keys:     s.transportKeys(),
		Notifier: s.links, Origin: s.origin, Tunnels: s.tunnels, Answers: s.answers, Devices: s.askDevices, Hold: s.vault.Hold, OnDevice: s.onDevice, PageURL: s.cfg.Web.PageURL, TTL: ttl, Log: s.log,
		Admit: func(_ site.Driver, base *url.URL, _ string) error {
			if lim := s.limiter.Allow(site.Key(base)); lim != nil {
				s.audit.Record(audit.Event{Event: "rate_limited", Site: "ssh_sign", Result: lim.Reason})
				return lim
			}
			return nil
		},
		OnTunnel: func(f *flow.Flow, provider string, attempts int) {
			s.audit.Record(audit.Event{Event: "tunnel", Site: "ssh_sign", Tunnel: provider, Attempts: attempts})
		},
		OnRound: func(f *flow.Flow, mode string, round int) {
			s.audit.Record(audit.Event{Event: "ssh_approval_round", Round: round, Delivery: s.delivery()})
		},
		Purpose: &flow.Purpose{
			Title:   "SSH signature",
			Heading: "Approve an SSH signature",
			Step:    "type " + sshWord + " to let the key sign",
			Warning: "If you did not just start something that uses this key, press Reject.",
		},
	}
	if unlock != nil {
		cfg.Unlock = unlock
	}
	if seal != nil {
		cfg.Seal = seal
	}
	return &sshApprover{mgr: flow.NewManager(cfg), turns: map[string]chan struct{}{}}
}

// turn waits until no other question about the key is out.
func (a *sshApprover) turn(ctx context.Context, name string) (func(), error) {
	a.mu.Lock()
	ch := a.turns[name]
	if ch == nil {
		ch = make(chan struct{}, 1)
		a.turns[name] = ch
	}
	a.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type sshDriver struct {
	s    *Server
	name string
}

func (sshDriver) Name() string                                                       { return "ssh_sign" }
func (sshDriver) Match(*url.URL) bool                                                { return false }
func (sshDriver) NeedsLogin() bool                                                   { return true }
func (sshDriver) Probe(context.Context, *url.URL, *site.Session, *http.Client) error { return nil }

func (d sshDriver) Login(ctx context.Context, _ *url.URL, ask site.Asker, _ *http.Client) (*site.Session, error) {
	label := "Type " + sshWord + " for SSH key " + d.name
	if len(label) > closeLabelMax {
		label = label[:closeLabelMax]
	}
	for try := 1; try <= sshTries; try++ {
		creds, err := ask.Ask(ctx, "custom", []site.Field{{Name: sshField, Label: label, Word: sshWord}})
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(creds[sshField]) == sshWord {
			return &site.Session{}, nil
		}
	}
	return nil, fmt.Errorf("%w: the confirmation word was wrong %d times", site.ErrBadCredentials, sshTries)
}

// sshBase is the address a key's questions are counted and shown under: readable, and one per key.
func sshBase(k sshkeys.Key) *url.URL {
	slug := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(k.Name))
	if len(slug) > 30 {
		slug = slug[:30]
	}
	sum := sha256.Sum256([]byte(k.Fingerprint))
	return &url.URL{Scheme: "https", Host: slug + "-" + hex.EncodeToString(sum[:4]) + ".ssh.invalid"}
}

// askSSH asks a person whether the key may sign, and records the approval when the policy lets one last.
func (s *Server) askSSH(ctx context.Context, c *core, k sshkeys.Key, what string, from sshagent.Caller) error {
	// A link handed to an agent is not evidence that a person agreed, and a program waiting at a socket has nobody to hand it to.
	if s.linkViaAgent() && !s.hasDevice() {
		return errors.New("approving an SSH signature needs a link bot (DingTalk or Zulip)")
	}
	shown := s.shownPeriod(approval.SSH)
	until := "this one signature"
	if k.Policy == sshkeys.Ask {
		end := time.Now().Add(s.cfg.Security.AuthorizationTTL())
		if p, err := approval.Load(s.vault, approval.SSH); err == nil && p.Active(time.Now()) {
			end = p.End
		}
		until = "signatures by this key until " + end.Local().Format("2006-01-02 15:04 MST") + ", by any program of your user"
	}
	detail := fmt.Sprintf("SSH key %s (%s): %s. Asked for by %s (process %d). Approving allows %s.",
		k.Name, k.Fingerprint, what, orUnknown(from.Program), from.PID, until)
	f := c.ssh.mgr.StartDetailed(sshDriver{s: s, name: k.Name}, sshBase(k), "a program asked securl's SSH agent for a signature", detail, s.hc, nil)
	select {
	case <-f.Done():
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := f.Result().Err; err != nil {
		var rj *flow.RejectedError
		if errors.As(err, &rj) {
			s.limiter.Rejected(site.Key(sshBase(k)))
		}
		return err
	}
	if k.Policy != sshkeys.Ask {
		return nil
	}
	now := time.Now()
	if outlasted(s.vault, approval.SSH, shown, now) {
		return errors.New("the approval period ended while the question was open; try again")
	}
	_, err := sshkeys.Approve(s.vault, k.Name, k.Fingerprint, now, s.cfg.Security.AuthorizationTTL())
	return err
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown program"
	}
	return s
}

// Identities are the public keys the SSH agent offers: none while the vault is not open.
func (s *Server) Identities() []sshagent.Identity {
	if s.vault.State() != vault.Unlocked {
		return nil
	}
	keys, err := sshkeys.List(s.vault)
	if err != nil {
		s.log("ssh agent: the keys cannot be read: %v", err)
		return nil
	}
	out := make([]sshagent.Identity, 0, len(keys))
	for _, k := range keys {
		comment := k.Comment
		if comment == "" {
			comment = k.Name
		}
		out = append(out, sshagent.Identity{Public: k.Public, Comment: comment})
	}
	return out
}

// strictest is the name of the key with this public part whose policy asks the most: the same key saved twice must not be
// reachable under the looser of the two.
func strictest(keys []sshkeys.Key, blob []byte) string {
	rank := map[sshkeys.Policy]int{sshkeys.Allow: 1, sshkeys.Ask: 2, sshkeys.AlwaysAsk: 3}
	name, best := "", 0
	for _, k := range keys {
		if bytes.Equal(k.Public.Marshal(), blob) && rank[k.Policy] > best {
			name, best = k.Name, rank[k.Policy]
		}
	}
	return name
}

// Sign makes the signature the SSH agent was asked for, when the key's policy lets it.
func (s *Server) Sign(ctx context.Context, blob, data []byte, from sshagent.Caller) (*ssh.Signature, error) {
	c, terr := s.gate()
	if terr != nil {
		return nil, fmt.Errorf("%w: %s", errSSHRefused, terr.Code)
	}
	keys, err := sshkeys.List(s.vault)
	if err != nil {
		return nil, fmt.Errorf("%w: the keys cannot be read", errSSHRefused)
	}
	name := strictest(keys, blob)
	if name == "" {
		return nil, fmt.Errorf("%w: no such key", errSSHRefused)
	}
	release, err := c.ssh.turn(ctx, name)
	if err != nil {
		return nil, err
	}
	defer release()
	k, err := sshkeys.Get(s.vault, name) // as it is now: it may have been approved while this waited its turn
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSSHRefused, err)
	}
	mode, err := approval.ModeOf(s.vault, approval.SSH)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSSHRefused, err)
	}
	if mode == approval.AlwaysAsk {
		k.Policy = sshkeys.AlwaysAsk // the stricter of the two: not even a key set to allow signs unasked
	}
	kind, detail := sshagent.Purpose(data)
	event := audit.Event{Event: "ssh_sign", Site: k.Name, Result: "ok", Arguments: map[string]any{
		"fingerprint": k.Fingerprint, "kind": kind, "detail": detail, "program": from.Program, "pid": from.PID, "policy": string(k.Policy)}}
	var sig *ssh.Signature
	if k.Policy != sshkeys.Allow && !(k.Policy == sshkeys.Ask && k.Approved) {
		err = s.askSSH(ctx, c, k, sshagent.Describe(data), from)
	}
	if err == nil {
		sig, err = sshkeys.Sign(s.vault, k.Name, k.Fingerprint, data)
	}
	if err != nil {
		event.Result = "refused"
		s.audit.Record(event)
		s.log("ssh agent: %s was not signed with: %v", k.Name, err)
		return nil, fmt.Errorf("%w: %v", errSSHRefused, err)
	}
	s.audit.Record(event)
	return sig, nil
}

type SSHKeyInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Policy      string `json:"policy" jsonschema:"ask: a person approves the key until the approvals expire; always-ask: every signature; allow: no question."`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	Approved    bool   `json:"approved"`
}

type SSHKeysOutput struct {
	Keys   []SSHKeyInfo `json:"keys"`
	EndsAt string       `json:"approvals_end_at,omitempty"`
}

func (s *Server) sshKeyList(_ context.Context, _ *mcp.CallToolRequest, _ Empty) (any, *ToolError) {
	if _, terr := s.gate(); terr != nil {
		return nil, terr
	}
	keys, err := sshkeys.List(s.vault)
	if err != nil {
		return nil, classify(err)
	}
	out := SSHKeysOutput{Keys: []SSHKeyInfo{}}
	for _, k := range keys {
		out.Keys = append(out.Keys, SSHKeyInfo{Name: k.Name, Type: k.Type, Policy: string(k.Policy), Fingerprint: k.Fingerprint,
			PublicKey: k.AuthorizedKey(), Approved: k.Approved})
	}
	if p, err := approval.Load(s.vault, approval.SSH); err == nil && p.Active(time.Now()) {
		out.EndsAt = fmtTime(p.End)
	}
	return out, nil
}
