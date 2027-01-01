// Package setup takes a person from nothing to a securl that runs on their machines. The desktop app and `securl setup` are its screens.
// See docs/SETUP-DESIGN.md.
package setup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/zulip"
)

// Settings is the channel that every machine and device of a person shares. It holds the key of the bot.
type Settings struct {
	Site    string `json:"site"`
	Email   string `json:"email"`
	Key     string `json:"key"`
	UserID  int64  `json:"user_id"` // who is told of a request
	Channel string `json:"channel"`
	Proxy   string `json:"proxy,omitempty"` // how the machine that gets these settings reaches the site
}

// Links is the part of the settings that belongs in the configuration. The key does not.
func (s Settings) Links() config.ZulipLinks {
	return config.ZulipLinks{Site: s.Site, Email: s.Email, UserID: s.UserID, Proxy: s.Proxy}
}

// Validate checks the shape of the settings, and nothing at Zulip.
func (s Settings) Validate() error {
	if err := s.Links().Validate(); err != nil {
		return err
	}
	if !zulip.ValidAPIKey(s.Key) {
		return errors.New("that is not the API key of a bot")
	}
	if s.Channel == "" || len(s.Channel) > 60 {
		return errors.New("give the name of a private channel (at most 60 characters)")
	}
	return nil
}

// AskAdmin is an organization that does not let this person make what securl needs. What says what to ask an administrator for.
type AskAdmin struct{ What string }

func (e *AskAdmin) Error() string { return "your Zulip organization does not allow this: " + e.What }

// Connect signs in once as the person, makes a bot and a private channel for it, and checks that the bot works there. Nothing of the
// person's login is kept or returned.
func Connect(ctx context.Context, site, email, password string, hc *http.Client) (Settings, error) {
	var none Settings
	site, err := zulip.ParseSite(site, false)
	if err != nil {
		return none, err
	}
	me, err := zulip.SignIn(ctx, site, email, password, zulip.Options{HTTP: hc})
	if err != nil {
		return none, err
	}
	who, err := me.Me(ctx)
	if err != nil {
		return none, err
	}
	tag := make([]byte, 3)
	rand.Read(tag)
	name := "securl-" + hex.EncodeToString(tag)
	bot, err := me.CreateBot(ctx, name, name)
	done := false
	defer func() {
		if !done && bot.ID != 0 { // a bot that nobody uses must not stay behind
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			me.RemoveBot(ctx, bot.ID)
		}
	}()
	if errors.Is(err, zulip.ErrDenied) {
		return none, &AskAdmin{"ask an administrator for a generic bot, its email and its API key"}
	}
	if err != nil {
		return none, fmt.Errorf("making the bot: %w", err)
	}
	err = me.CreatePrivateChannel(ctx, name, "securl asks here. Its messages are encrypted.", who.ID, bot.ID)
	if errors.Is(err, zulip.ErrDenied) {
		return none, &AskAdmin{"ask an administrator for a private channel with you and a generic bot in it, and for the bot's email and API key"}
	}
	if err != nil {
		return none, fmt.Errorf("making the private channel: %w", err)
	}
	s := Settings{Site: site, Email: bot.Email, Key: bot.Key, UserID: who.ID, Channel: name}
	if err := Check(ctx, s, hc); err != nil {
		return none, err
	}
	done = true
	return s, nil
}

// Check has the bot write to the channel and read it back. It is also for settings that a person typed.
func Check(ctx context.Context, s Settings, hc *http.Client) error {
	if err := s.Validate(); err != nil {
		return err
	}
	bot, err := zulip.New(s.Site, s.Email, s.Key, zulip.Options{HTTP: hc})
	if err != nil {
		return err
	}
	const topic = "securl setup"
	id, err := bot.Send(ctx, s.Channel, topic, "securl is being set up. This message can be deleted.")
	if err != nil {
		return fmt.Errorf("the bot cannot write to the channel: %w", err)
	}
	defer bot.Delete(context.WithoutCancel(ctx), id) // where the organization lets a bot do that
	res, err := bot.Read(ctx, zulip.ReadQuery{Channel: s.Channel, Topic: topic, Limit: 20})
	if err != nil {
		return fmt.Errorf("the bot cannot read the channel: %w", err)
	}
	for _, m := range res.Messages {
		if m.ID == id {
			return nil
		}
	}
	return errors.New("the bot wrote to the channel and cannot see its own message: is it a generic bot, and subscribed?")
}
