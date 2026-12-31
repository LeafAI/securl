package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/vault"
)

// doctorZulip says what is configured, by name. It never prints a site, an email or a channel's name in Zulip, and it says nothing at
// all when no server is configured. It makes no request: a key cannot be checked without opening the vault, and doctor does not.
func doctorZulip(cfg *config.Config, report func(bool, string, string)) {
	for _, z := range cfg.Zulip {
		n := "channels"
		if len(z.Channels) == 1 {
			n = "channel"
		}
		report(true, "zulip "+z.Name, fmt.Sprintf("%d %s; at most %d messages per %s; a person types the bot's key at the first session_open", len(z.Channels), n, z.SendLimit(), z.SendWindow()))
	}
}

// reportKeyInVault is for a bot without a key file: its key can only be in the vault, which doctor does not open.
func reportKeyInVault(cfg *config.Config, what, detail string, send bool, report func(bool, string, string)) {
	switch {
	case !climode.DaemonSupported || vault.New(cfg.Vault.Dir).State() == vault.NotInitialized:
		report(false, what, notify.ErrNoKey.Error())
	case send:
		report(false, what, "there is no key file, and doctor does not open the vault, so nothing can be sent: test before `securl vault migrate`")
	default:
		report(true, what, detail+"; there is no key file, so the bot's key has to be in the vault, which doctor does not open")
	}
}

// doctorZulipAnswers checks the channel that brings answers back. With send it posts a harmless message as the page would, and reads it.
func doctorZulipAnswers(cfg *config.Config, send bool, report func(bool, string, string)) {
	if cfg.ZulipLinks.Answers == nil {
		return
	}
	a, err := notify.NewZulipAnswers(*cfg.ZulipLinks, nil, nil, func(string, ...any) {})
	if errors.Is(err, notify.ErrNoKey) {
		reportKeyInVault(cfg, "zulip answers", "configured", send, report)
		return
	}
	if err != nil {
		report(false, "zulip answers", err.Error())
		return
	}
	if !send {
		report(true, "zulip answers", "configured; add -send to try it")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := a.Try(ctx, "securl doctor"); err != nil {
		report(false, "zulip answers", err.Error())
		return
	}
	report(true, "zulip answers", "a test message was posted and read back")
}
