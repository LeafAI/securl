package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/zulip"
)

// ZulipAnswers carries what a person types on the page back through a Zulip channel, with no tunnel. The page posts the encrypted
// answer with the key of an incoming webhook bot, which can send and not read; the link bot reads it.
type ZulipAnswers struct {
	client  *zulip.Client
	hook    string // the address the page posts to, without the topic
	channel string
	every   time.Duration
	log     func(string, ...any)
}

// NewZulipAnswers uses the link bot of z to read the channel z.Answers names.
func NewZulipAnswers(z config.ZulipLinks, hc *http.Client, secrets Secrets, log func(string, ...any)) (*ZulipAnswers, error) {
	if err := z.Validate(); err != nil {
		return nil, err
	}
	if z.Answers == nil {
		return nil, errors.New("zulip_links.answers: not configured")
	}
	key, err := linkBotKey(z.APIKeyFile, secrets)
	if err != nil {
		return nil, err
	}
	proxy, _ := proxyurl.Parse(z.Proxy) // Validate has looked at it
	hookKey, err := botKey("zulip_links.answers.api_key_file", z.Answers.APIKeyFile, config.ZulipAnswersKeyName, secrets)
	if err != nil {
		return nil, err
	}
	client, err := zulip.New(z.Site, z.Email, key, zulip.Options{HTTP: hc, Proxy: proxy})
	if err != nil {
		return nil, err
	}
	return &ZulipAnswers{client: client, channel: z.Answers.Channel, every: 2 * time.Second, log: log,
		hook: strings.TrimRight(z.Site, "/") + "/api/v1/external/json?" + url.Values{"api_key": {hookKey}, "stream": {z.Answers.Channel}}.Encode()}, nil
}

// Check says whether the link bot can read the channel now.
func (a *ZulipAnswers) Check(ctx context.Context) error {
	_, err := a.client.Read(ctx, zulip.ReadQuery{Channel: a.channel, Limit: 1})
	return err
}

// Address is where the page posts the answer of the round that has this topic to itself.
func (a *ZulipAnswers) Address(topic string) string {
	return a.hook + "&topic=" + url.QueryEscape(topic)
}

// Listen gives take each message of the topic, until take accepts one or ctx ends. The accepted message is deleted if Zulip lets the
// bot do that, which depends on the organization's settings.
func (a *ZulipAnswers) Listen(ctx context.Context, topic string, take func(answer []byte) bool) {
	var after int64
	failing := false
	for {
		wait := a.every
		res, err := a.client.Read(ctx, zulip.ReadQuery{Channel: a.channel, Topic: topic, Limit: 20, AfterID: after})
		if ctx.Err() != nil {
			return
		}
		if (err != nil) != failing {
			failing = err != nil
			if failing {
				a.log("answers: Zulip cannot be read (%v); trying again", err)
			} else {
				a.log("answers: Zulip can be read again")
			}
		}
		var limited *zulip.RateLimitedError
		if errors.As(err, &limited) {
			wait = max(wait, limited.RetryAfter)
		}
		for _, m := range res.Messages {
			after = max(after, m.ID)
			if b := answerIn(m.Content); b != nil && take(b) {
				// Taking the answer ends the round, and ctx with it.
				dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				err := a.client.Delete(dctx, m.ID)
				cancel()
				if err != nil {
					a.log("answers: the encrypted answer stays in the channel: Zulip did not let the bot delete it (%v)", err)
				}
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// answerIn takes the answer out of a message as Zulip's JSON webhook writes one: the posted object, indented, in a code block.
func answerIn(content string) []byte {
	s := strings.TrimSpace(content)
	s = strings.TrimSuffix(strings.TrimPrefix(s, "```json"), "```")
	var v struct {
		Answer string `json:"securl"`
	}
	if json.Unmarshal([]byte(s), &v) != nil || v.Answer == "" {
		return nil
	}
	return []byte(v.Answer)
}

// Try posts a harmless message the way the page does and reads it back, to test the whole route.
func (a *ZulipAnswers) Try(ctx context.Context, topic string) error {
	if err := a.Check(ctx); err != nil {
		return fmt.Errorf("the link bot cannot read the channel: %w", err)
	}
	if err := a.client.PostWebhook(ctx, a.Address(topic), `{"securl":"test"}`); err != nil {
		return fmt.Errorf("the webhook bot cannot post: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	got := false
	a.Listen(ctx, topic, func(b []byte) bool { got = string(b) == "test"; return got })
	if !got {
		return errors.New("the test message was accepted and did not arrive: is the webhook bot in the channel, and is the channel's name right?")
	}
	return nil
}
