package mcpserver

import (
	"context"

	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/session"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/archery"
	"github.com/LeafAI/securl/internal/vault"
	"time"
)

// useLinkBot makes the Zulip bots that carry links and answers. They stay when the vault locks itself, to ask for it to be opened again.
func (s *Server) useLinkBot(secrets notify.Secrets) error {
	z := s.cfg.ZulipLinks
	sender, err := notify.NewZulipLinks(*z, s.zulipHTTP, secrets)
	if err != nil {
		s.links = brokenSender{err}
		return err
	}
	s.links = notify.WithOrigin(sender, s.origin)
	if z.Answers != nil {
		a, err := notify.NewZulipAnswers(*z, s.zulipHTTP, secrets, s.log)
		if err != nil {
			if secrets != nil || !s.typedFirst {
				s.log("%v; answers come back through a tunnel", err)
			}
			return nil
		}
		s.answers = a
	}
	return nil
}

// brokenSender stands for a link bot that cannot be used, so that each request says why and none goes another way.
type brokenSender struct{ err error }

func (b brokenSender) Markdown(context.Context, string, string) error { return b.err }

// openCore builds everything that handles a secret. It needs the vault open, because the TOTP secrets and the stored
// sessions are in it. A factor that is switched on but has no usable secret is an error: opening anyway would hand out
// plain links to people who switched the protection on.
func (s *Server) openCore() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.core != nil {
		s.watchIdle()
		return nil
	}
	// Approvals made before they shared one period are brought into one, once.
	if err := session.Migrate(s.vault, s.cfg.Security.AuthorizationTTL(), time.Now()); err != nil {
		return err
	}
	linkSrc, sealSrc, err := s.cfg.Security.Sources(s.vault)
	if err != nil {
		return err
	}
	if s.cfg.ZulipLinks != nil && s.typedFirst {
		if err := s.useLinkBot(s.vault.Get); err != nil {
			s.log("%v; no link can be sent until then", err)
		}
	}
	c := &core{linkTOTP: linkSrc != nil, sealTOTP: sealSrc != nil,
		keys: s.transportKeys()}
	var unlock, sealing flow.CodeSource
	if linkSrc != nil {
		unlock = linkSrc
	}
	if sealSrc != nil {
		sealing = sealSrc
	}
	// The driver of the database targets is found by name when a stored session is brought back, so it is registered
	// like any site driver. It matches no URL: only the database tools and db:// reach it.
	if len(s.cfg.Databases) > 0 {
		site.Replace(s.openDriver())
	}
	// Likewise a Telegram bot's session is brought back through its driver, which is chosen by name and matches no URL.
	if len(s.cfg.Telegram.Bots) > 0 {
		site.Replace(s.telegramDriver())
	}
	// A Redis target's session is brought back through its driver in the same way.
	if len(s.cfg.Redis) > 0 {
		site.Replace(s.redisDriver())
	}
	// And a RocketMQ cluster's.
	if len(s.cfg.RocketMQ) > 0 {
		site.Replace(s.rocketmqDriver())
	}
	// And a Zulip server's.
	if len(s.cfg.Zulip) > 0 {
		site.Replace(s.zulipDriver())
	}
	// And a DingTalk group's, in the same way.
	if len(s.cfg.DingTalk.Groups) > 0 {
		site.Replace(s.dingtalkDriver())
	}
	if s.typedFirst {
		s.unlocker.renew(unlock, sealing)
	}
	c.cache = session.NewPersistent(session.NewStore(s.vault))
	c.cache.Log = s.log
	c.cache.Lifetime = s.cfg.Security.AuthorizationTTL()
	// A session the cache drops on its own (it expired, or the site refused it) is a decision the person did not make and
	// would not otherwise hear of: the next call just finds no session. So it is written down, with the reason. Never the
	// account: the key is a site or a database target name.
	c.cache.OnDrop = func(key, reason string) {
		s.audit.Record(audit.Event{Event: "session_dropped", Host: key, Result: reason})
	}
	c.mgr = flow.NewManager(flow.Config{
		AuthorizationTTL: s.cfg.Security.AuthorizationTTL(),
		Grant:            s.grantLeft,
		Keys:             c.keys,
		Notifier:         s.links, Origin: s.origin, LinkViaAgent: s.linkViaAgent(), Tunnels: s.tunnels, Answers: s.answers, Devices: s.askDevices, Hold: s.vault.Hold, OnDevice: s.onDevice, PageURL: s.cfg.Web.PageURL, TTL: s.cfg.Web.TTL, Log: s.log,
		Admit: s.admit, OnRound: s.onRound, OnTunnel: s.onTunnel, Unlock: unlock, Seal: sealing,
	})
	c.closer = newCloser(s, c, unlock, sealing)
	c.ssh = newSSHApprover(s, c, unlock, sealing)
	c.telegram = newTelegramBots()
	c.dingtalk = newDingTalkGroups()
	c.zulip = newZulipServers()
	c.refused = newRefusedGrants()
	c.tracker = archery.NewTracker(s.cfg.Archery.DDLAllowed(), s.cfg.Archery.WaitTimeout)
	c.tracker.Poll = s.cfg.Archery.PollInterval
	s.core = c
	s.opened = true
	s.Identities() // keeps the public keys for when the vault is locked
	s.watchIdle()
	return nil
}

// watchIdle ends the vault being open when its idle time is over, also when nobody asks for anything. s.mu is held.
func (s *Server) watchIdle() {
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	if left, open := s.vault.IdleLeft(); open && left > 0 {
		s.idle = time.AfterFunc(left, s.idleCheck)
	}
}

func (s *Server) idleCheck() {
	// The look at the vault and the taking of the core are one step, so that an unlock at this moment is not left without a timer.
	s.mu.Lock()
	if _, open := s.vault.IdleLeft(); open {
		s.watchIdle()
		s.mu.Unlock()
		return
	}
	c := s.takeCore()
	s.mu.Unlock()
	c.close()
	s.audit.Record(audit.Event{Event: "vault_idle_locked"})
	s.log("the vault was not used for %s and is locked again", s.cfg.Vault.IdleLock)
}

// needsTyping reports whether only a person at a terminal may open the vault now.
func (s *Server) needsTyping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.typedFirst && !s.opened
}

// closeCore drops everything that handles a secret: pending logins and their tunnels are ended, and the transport
// keys are forgotten.
func (s *Server) closeCore() {
	s.mu.Lock()
	c := s.takeCore()
	s.mu.Unlock()
	c.close()
}

// takeCore leaves the server without a core and returns it, to be closed. s.mu is held.
func (s *Server) takeCore() *core {
	c := s.core
	s.core = nil
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	return c
}

func (c *core) close() {
	if c == nil {
		return
	}
	c.mgr.Close()
	c.closer.mgr.Close()
	c.ssh.mgr.Close()
	c.keys.Forget()
}

// UnlockWith opens the vault with the passphrase and builds the parts that need it. A failure at any point leaves the
// vault locked: the server is never half open.
func (s *Server) UnlockWith(passphrase string) error {
	if err := s.vault.Unlock(passphrase); err != nil {
		return err
	}
	if err := s.openCore(); err != nil {
		s.vault.Lock()
		return err
	}
	return nil
}

// Lock closes the vault and drops everything that handles a secret.
func (s *Server) Lock() {
	s.closeCore()
	s.vault.Lock()
}

// VaultState reports whether the vault exists and whether it is open.
func (s *Server) VaultState() vault.State { return s.vault.State() }

// gate returns the live core, or the error a tool answers with while the vault is closed. The core is dropped the
// moment the vault is found locked (an idle timeout, or `securl vault lock` from another process of the same user),
// so a tool can never use a credential that the vault no longer guards.
func (s *Server) gate() (*core, *ToolError) {
	switch s.vault.State() {
	case vault.NotInitialized:
		e := errf("vault_not_initialized", false, "the vault has not been set up yet, so there are no credentials to use")
		e.Hint = unlockHintNone
		return nil, e
	case vault.Locked:
		s.closeCore()
		e := errf("vault_locked", true, "the vault is locked: every secret is unavailable until the user unlocks it")
		e.Hint = unlockHintLocked
		if s.needsTyping() {
			e.Hint = unlockHintTyped
		}
		return nil, e
	}
	s.mu.Lock()
	c := s.core
	s.mu.Unlock()
	if c == nil { // unlocked by someone else (another path opened the vault): build what is needed
		if err := s.openCore(); err != nil {
			e := errf("vault_locked", false, "the vault is open but cannot be used: %v", err)
			e.Hint = "Ask the user to run `securl doctor`."
			return nil, e
		}
		s.mu.Lock()
		c = s.core
		s.mu.Unlock()
	}
	return c, nil
}
