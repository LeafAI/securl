package mcpserver

import (
	"context"
	"errors"
	"net"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/daemon"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/phonelink"
	"github.com/LeafAI/securl/internal/vault"
)

// phones returns the paired phones while the vault is open. The unlock flow, which runs while it is shut, reads the copy.
func (s *Server) phones() (*approver.Pairing, error) { return approver.Load(s.vault) }

// direct is the way to connected phones, or nil.
func (s *Server) direct() flow.Direct {
	if s.hub == nil {
		return nil
	}
	return s.hub
}

// ServePhones takes the connections of paired phones until ctx ends, when the configuration lets them connect. Only the daemon
// calls it: the socket is one, and other securl processes of the user may be running beside it.
func (s *Server) ServePhones(ctx context.Context) {
	if s.hub == nil {
		return
	}
	a := s.cfg.Approver
	s.hub.Listen(ctx, func() (net.Listener, error) { return daemon.ListenPhones(a.Dir, phonelink.Connect, a.User) }, func() (*phonelink.Access, error) {
		p, err := s.phones()
		if errors.Is(err, vault.ErrLocked) {
			p, err = approver.ReadMirror(s.vault.Dir()) // so that the request to open the vault can be shown
		}
		if err != nil || !p.Active() {
			return nil, err
		}
		return &phonelink.Access{HostKey: p.HostKey(), Allow: func(spki []byte) (string, bool) {
			ph, ok := p.Connecting(spki)
			return ph.ID, ok
		}}, nil
	}, s.log)
}

// whereAsked tells the agent where the person finds what they are asked.
func (s *Server) whereAsked(f *flow.Flow) string {
	switch {
	case !f.Direct():
		return "protected link sent"
	case s.hub.Connected() == 0:
		return "in the Securl Approver app, which is not open: they can open it, or the link they get"
	}
	return "shown in the Securl Approver app on their phone"
}

// onPhone writes down which phone gave an answer.
func (s *Server) onPhone(f *flow.Flow, ph approver.Phone, mode string, round int) {
	s.audit.Record(audit.Event{Event: "phone_answer", Site: f.Site, Mode: mode, Round: round, Outcome: map[string]any{"phone": ph.ID, "name": ph.Name}})
}

// restorePhones puts the copy of the pairing right. A copy that differs was changed by something other than securl (or a
// write was cut short), and the unlock that just ended may have been answered under it, so it is said and written down.
func (s *Server) restorePhones() {
	changed, err := approver.Restore(s.vault)
	switch {
	case err != nil:
		s.log("the copy of the phone pairing could not be checked: %v", err)
	case changed:
		s.log("the copy of the phone pairing beside the vault was not what the vault says; it was put right")
		s.audit.Record(audit.Event{Event: "phone_pairing_restored"})
	}
}

// Tunnels opens the configured tunnels, for a command that needs one of its own.
func Tunnels(cfg *config.Config, log func(string, ...any)) (flow.TunnelStarter, error) {
	return newTunnelStarter(cfg, log)
}
