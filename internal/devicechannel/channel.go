// Package devicechannel carries the messages of package device between securl and the approver app through a messaging service. Both sides
// only make outgoing requests. The service is trusted with nothing: it can see, delay and drop messages, and no more.
package devicechannel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/zulip"
)

// Message is one text of the channel. Later messages have higher ids, in every topic.
type Message struct {
	ID   int64
	Text string
}

// Channel is one side's view: it sends to the other side and reads what the other side sent.
type Channel interface {
	Send(ctx context.Context, text string) (id int64, err error)
	// Read returns what came after the message with this id, oldest first. With 0 it returns the newest messages.
	Read(ctx context.Context, after int64) ([]Message, error)
	// Remove deletes a message that is no longer needed, where the service allows it.
	Remove(ctx context.Context, id int64) error
}

// Side says who uses the channel.
type Side int

const (
	Computer Side = iota // sends requests, reads answers
	App                  // sends answers, reads requests
)

// Open makes a side of the channel that c describes.
func Open(c device.Channel, side Side, hc *http.Client) (Channel, error) {
	if c.Type != "zulip" {
		return nil, fmt.Errorf("device channel: %q is not supported by this version", c.Type)
	}
	requests, err := parsePlace(c.Requests)
	if err != nil {
		return nil, fmt.Errorf("device channel: requests: %w", err)
	}
	answers, err := parsePlace(c.Answers)
	if err != nil {
		return nil, fmt.Errorf("device channel: answers: %w", err)
	}
	if requests == answers {
		return nil, errors.New("device channel: requests and answers need a topic each")
	}
	client, err := zulip.New(c.Site, c.Email, c.Key, zulip.Options{HTTP: hc})
	if err != nil {
		return nil, err
	}
	if side == App {
		return &zulipChannel{client: client, in: requests, out: answers}, nil
	}
	return &zulipChannel{client: client, in: answers, out: requests}, nil
}

type place struct{ channel, topic string }

// parsePlace reads "channel/topic". The name of a channel may hold a slash; a topic of securl's does not.
func parsePlace(s string) (place, error) {
	i := strings.LastIndexByte(s, '/')
	if i <= 0 || i == len(s)-1 {
		return place{}, fmt.Errorf("%q is not channel/topic", s)
	}
	return place{s[:i], s[i+1:]}, nil
}

const page = 100

type zulipChannel struct {
	client  *zulip.Client
	in, out place
}

func (z *zulipChannel) Send(ctx context.Context, text string) (int64, error) {
	if len(text) > device.MaxText {
		return 0, device.ErrTooLong
	}
	return z.client.Send(ctx, z.out.channel, z.out.topic, text)
}

func (z *zulipChannel) Read(ctx context.Context, after int64) ([]Message, error) {
	var out []Message
	for {
		res, err := z.client.Read(ctx, zulip.ReadQuery{Channel: z.in.channel, Topic: z.in.topic, Limit: page, AfterID: after})
		if err != nil {
			return out, err
		}
		for _, m := range res.Messages {
			out = append(out, Message{ID: m.ID, Text: m.Content})
		}
		if after == 0 || !res.More || len(res.Messages) == 0 {
			return out, nil
		}
		after = res.Messages[len(res.Messages)-1].ID
	}
}

func (z *zulipChannel) Remove(ctx context.Context, id int64) error { return z.client.Delete(ctx, id) }

// Follow gives take every message after the one with this id, until take says that it is done or ctx ends. Trouble with the service is
// reported to problem once when it starts and once, as nil, when it is over; Follow goes on trying.
func Follow(ctx context.Context, c Channel, after int64, every time.Duration, take func(Message) (done bool), problem func(error)) {
	failing := false
	for {
		msgs, err := c.Read(ctx, after)
		if ctx.Err() != nil {
			return
		}
		for _, m := range msgs {
			after = max(after, m.ID)
			if take(m) {
				return
			}
		}
		if (err != nil) != failing {
			failing = err != nil
			problem(err)
		}
		wait := every
		var limited *zulip.RateLimitedError
		if errors.As(err, &limited) {
			wait = max(wait, limited.RetryAfter)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
