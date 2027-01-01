package setup

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/vault"
)

// noSettings is also what a securl that cannot go on with its own channel answers when it is asked to.
const noSettings = "no settings came"

// Own says what this computer is set up with: the site and the bot, or nothing when it has no vault or no bot yet.
func Own(configPath string) (site, email string) {
	cfg, err := config.Load(configPath)
	if err != nil || cfg.ZulipLinks == nil || vault.New(cfg.Vault.Dir).State() == vault.NotInitialized {
		return "", ""
	}
	return cfg.ZulipLinks.Site, cfg.ZulipLinks.Email
}

// ownSettings are those of a machine that is set up: what the devices use and, without any, the channel of the answers.
func ownSettings(z config.ZulipLinks, reg *devicehub.Registry, secrets notify.Secrets) (Settings, error) {
	s := Settings{Site: z.Site, Email: z.Email, UserID: z.UserID}
	switch {
	case reg != nil && reg.Channel.Requests != "":
		s.Channel = strings.TrimSuffix(reg.Channel.Requests, "/securl requests")
		if ch := s.channel(); ch.Requests != reg.Channel.Requests || ch.Answers != reg.Channel.Answers {
			return s, errors.New("its devices use one channel for requests and another for answers: add machines to those with `securl device add`")
		}
	case z.Answers != nil:
		s.Channel = z.Answers.Channel
	default:
		return s, errors.New("its Zulip bot has no private channel yet: go back and choose another Zulip bot, which makes one")
	}
	var err error
	if s.Key, err = notify.LinkBotKey(z, secrets); err != nil {
		return s, err
	}
	return s, s.Validate()
}

// joinWithOwn is the side of a machine that is set up and lends its channel to others. Its configuration stays as it is and its daemon
// goes on running; only the device is added.
func (m Machine) joinWithOwn(ctx context.Context, w *wire) error {
	cfg, err := config.Load(m.ConfigPath)
	if err != nil {
		return err
	}
	if cfg.ZulipLinks == nil {
		return errors.New("it has no Zulip bot yet")
	}
	if m.HTTP == nil {
		if m.HTTP, err = proxyurl.Client(cfg.ZulipLinks.Proxy); err != nil {
			return fmt.Errorf("zulip_links.proxy: %w", err)
		}
	}
	open := vault.New
	if m.Vault != nil {
		open = m.Vault
	}
	v := open(cfg.Vault.Dir)
	defer v.Lock()
	if v.State() == vault.NotInitialized {
		return errors.New("it has no vault yet")
	}
	pass, err := m.unlock(v)
	if err != nil {
		return err
	}
	reg, err := devicehub.Load(v.GetCurrent)
	if err != nil {
		return err
	}
	if reg == nil {
		reg = devicehub.New()
	}
	s, err := ownSettings(*cfg.ZulipLinks, reg, v.Get)
	if err != nil {
		return err
	}
	reg.Channel, reg.Mention = s.channel(), s.UserID
	c, err := device.NewComputer(reg.Seed)
	if err != nil {
		return err
	}
	if err := w.send(message{Settings: &s, Computer: c.Public(), Host: m.Host}); err != nil {
		return err
	}
	m.say("The vault is open. Waiting for the other machines and your phone...")
	next, err := w.next()
	if err != nil {
		return err
	}
	if !next.Lead {
		return errors.New("the app did not ask for a code")
	}
	before := reg.Devices
	devices, err := m.pairAll(ctx, w, c, reg, next)
	if err != nil {
		return err
	}
	// A device that is paired again has new keys, and can no longer answer under its old ones.
	for _, d := range devices {
		for _, old := range before {
			if old.Name == d.Name && old.ID != d.ID && m.Confirm(fmt.Sprintf("A device named %q is registered already. Is this the same one, paired again? [y/N] ", old.Name)) {
				reg, _ = reg.Without(old.ID)
			}
		}
		reg, _ = reg.Without(d.ID)
		reg = reg.With(d)
	}
	if reg.Save(v) != nil {
		return errors.New("the device could not be saved in the vault")
	}
	m.say("%s registered. The configuration of this machine was not changed.", names(devices))
	if err := m.Open(ctx, pass); err != nil {
		return fmt.Errorf("opening the vault of the daemon: %w", err)
	}
	return m.try(ctx, w, reg)
}
