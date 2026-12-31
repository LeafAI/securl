package devicechannel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
)

func config() device.Channel {
	return device.Channel{Type: "zulip", Site: "https://chat.example.invalid", Email: "bot@example.invalid", Key: "key-for-a-test-0123456789abcdefg",
		Requests: "securl/requests", Answers: "securl/answers"}
}

func both(t *testing.T) (*chatfake.Server, Channel, Channel) {
	t.Helper()
	f := &chatfake.Server{}
	hc := &http.Client{Transport: f}
	c, err := Open(config(), Computer, hc)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(config(), App, hc)
	if err != nil {
		t.Fatal(err)
	}
	return f, c, a
}

func TestEachSideReadsWhatTheOtherSent(t *testing.T) {
	_, c, a := both(t)
	id, err := c.Send(t.Context(), "request")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.Read(t.Context(), 0); err != nil || len(got) != 1 || got[0] != (Message{id, "request"}) {
		t.Errorf("%v %v", got, err)
	}
	if got, _ := c.Read(t.Context(), 0); len(got) != 0 {
		t.Errorf("securl reads its own requests: %v", got)
	}
	aid, _ := a.Send(t.Context(), "answer")
	if got, _ := c.Read(t.Context(), id); len(got) != 1 || got[0].Text != "answer" {
		t.Errorf("%v", got)
	}
	if err := c.Remove(t.Context(), aid); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Read(t.Context(), id); len(got) != 0 {
		t.Errorf("a removed message is still there: %v", got)
	}
}

func TestNothingIsLostWhenMoreCameThanOnePage(t *testing.T) {
	_, c, a := both(t)
	first, _ := a.Send(t.Context(), "0")
	for i := 1; i <= 2*page+50; i++ {
		a.Send(t.Context(), fmt.Sprint(i))
	}
	got, err := c.Read(t.Context(), first)
	if err != nil || len(got) != 2*page+50 || got[0].Text != "1" || got[len(got)-1].Text != fmt.Sprint(2*page+50) {
		t.Errorf("%d messages, %v", len(got), err)
	}
}

func TestFollowGoesOnAfterTroubleAndSaysItOnce(t *testing.T) {
	f, c, a := both(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	set := f.SetDown
	set(true)
	var said []bool
	var got []string
	Follow(ctx, c, 0, 5*time.Millisecond, func(m Message) bool { got = append(got, m.Text); return m.Text == "last" }, func(err error) {
		said = append(said, err != nil)
		if err != nil {
			go func() {
				time.Sleep(30 * time.Millisecond)
				set(false)
				a.Send(ctx, "other")
				time.Sleep(30 * time.Millisecond)
				a.Send(ctx, "last")
			}()
		}
	})
	if ctx.Err() != nil || strings.Join(got, " ") != "other last" || fmt.Sprint(said) != "[true false]" {
		t.Errorf("%v %v %v", got, said, ctx.Err())
	}
}

func TestChannelsThatCannotWorkAreRefused(t *testing.T) {
	for name, change := range map[string]func(*device.Channel){
		"another service": func(c *device.Channel) { c.Type = "pigeon" },
		"no topic":        func(c *device.Channel) { c.Requests = "securl" },
		"one topic":       func(c *device.Channel) { c.Answers = c.Requests },
		"http":            func(c *device.Channel) { c.Site = "http://chat.example.invalid" },
	} {
		c := config()
		change(&c)
		if _, err := Open(c, App, nil); err == nil || strings.Contains(err.Error(), c.Key) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, c, _ := both(t)
	if _, err := c.Send(t.Context(), strings.Repeat("x", device.MaxText+1)); !errors.Is(err, device.ErrTooLong) {
		t.Errorf("a message that Zulip would cut: %v", err)
	}
}
