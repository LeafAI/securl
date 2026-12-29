package main

import (
	"context"
	"fmt"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/notify"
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

// doctorZulipAnswers checks the channel that brings answers back. With send it posts a harmless message as the page would, and reads it.
func doctorZulipAnswers(cfg *config.Config, send bool, report func(bool, string, string)) {
	if cfg.ZulipLinks.Answers == nil {
		return
	}
	a, err := notify.NewZulipAnswers(*cfg.ZulipLinks, nil, func(string, ...any) {})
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
