package climode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// channel is a channel as zulip_read shows it, and a clock that moves only when the follower sleeps.
type channel struct {
	ids    []int64
	own    map[int64]bool
	fail   []any // what the next reads answer instead: an error, or a code
	before func(n int)
	reads  []map[string]any
	clock  time.Time
}

func (c *channel) read(_ context.Context, in map[string]any) (map[string]any, bool, error) {
	c.reads = append(c.reads, in)
	if c.before != nil {
		c.before(len(c.reads))
	}
	if len(c.fail) > 0 {
		f := c.fail[0]
		c.fail = c.fail[1:]
		if err, ok := f.(error); ok {
			return nil, false, err
		}
		return map[string]any{"code": f, "message": "m", "retryable": f != "no_session"}, true, nil
	}
	after, _ := in["after_message_id"].(int64)
	limit := in["limit"].(int)
	var found []any
	for _, id := range c.ids {
		if id > after {
			found = append(found, map[string]any{"message_id": float64(id), "text": fmt.Sprintf("<%d>\nx", id), "own": c.own[id]})
		}
	}
	if len(found) > limit {
		if after > 0 {
			found = found[:limit]
		} else {
			found = found[len(found)-limit:]
		}
	}
	return map[string]any{"messages": found}, false, nil
}

// follow runs a follower for the given number of reads and returns the lines it printed.
func (c *channel) follow(t *testing.T, reads int, own bool, after int64) (lines []map[string]any, code int) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	hook := c.before
	c.before = func(n int) {
		if hook != nil {
			hook(n)
		}
		if n > reads {
			stop()
		}
	}
	c.clock = time.Unix(1000, 0)
	var out, errw bytes.Buffer
	f := &follower{input: map[string]any{"server": "s", "channel": "c"}, own: own, last: after, out: &out, errw: &errw, read: c.read,
		now: func() time.Time { return c.clock }, sleep: func(_ context.Context, d time.Duration) { c.clock = c.clock.Add(d) }}
	code = f.run(ctx)
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("not one object per line: %q", l)
		}
		lines = append(lines, v)
	}
	return lines, code
}

func ids(lines []map[string]any) string {
	var s []string
	for _, l := range lines {
		if st, ok := l["status"]; ok {
			s = append(s, fmt.Sprint(st))
		} else {
			s = append(s, fmt.Sprint(l["message_id"]))
		}
	}
	return strings.Join(s, " ")
}

func TestFollowPrintsOnlyWhatIsNewAndNotItsOwn(t *testing.T) {
	c := &channel{ids: []int64{1, 2}, own: map[int64]bool{4: true}}
	c.before = func(n int) {
		switch n {
		case 2:
			c.ids = append(c.ids, 3, 4)
		case 4:
			c.ids = append(c.ids, 5)
		}
	}
	if lines, _ := c.follow(t, 5, false, 0); ids(lines) != "3 5" {
		t.Errorf("printed %s", ids(lines))
	}
	if c.reads[4]["after_message_id"] != int64(5) || c.reads[2]["after_message_id"] != int64(4) {
		t.Errorf("a message of its own must move it on: %v", c.reads)
	}
}

func TestFollowGoesOnAfterTheMessageItIsGiven(t *testing.T) {
	c := &channel{own: map[int64]bool{250: true}}
	for id := int64(1); id <= 250; id++ {
		c.ids = append(c.ids, id)
	}
	lines, _ := c.follow(t, 4, true, 10)
	if len(lines) != 240 || lines[0]["message_id"] != float64(11) || lines[239]["message_id"] != float64(250) {
		t.Errorf("%d lines: %s", len(lines), ids(lines))
	}
}

func TestFollowMissesNothingInAChannelThatWasEmpty(t *testing.T) {
	c := &channel{}
	c.before = func(n int) {
		if n == 3 {
			c.ids = []int64{7, 8}
		}
	}
	if lines, _ := c.follow(t, 4, false, 0); ids(lines) != "7 8" {
		t.Errorf("printed %s", ids(lines))
	}
	if _, waits := c.reads[1]["wait"]; waits {
		t.Error("a wait without a message to start after skips what comes between two calls")
	}
}

func TestFollowKeepsTryingAndSaysOnceThatItIsStalled(t *testing.T) {
	c := &channel{ids: []int64{1}}
	c.before = func(n int) {
		if n == 2 {
			for i := range 12 {
				c.fail = append(c.fail, []any{errors.New("gone"), "vault_locked", "no_session"}[i%3])
			}
			c.ids = append(c.ids, 2)
		}
	}
	lines, code := c.follow(t, 16, false, 0)
	if ids(lines) != "stalled recovered 2" || code != 0 {
		t.Errorf("printed %s, exit %d", ids(lines), code)
	}
	if lines[0]["last_message_id"] != float64(1) || lines[0]["code"] == "" {
		t.Errorf("%v", lines[0])
	}
}

func TestAShortFailureIsNotReported(t *testing.T) {
	c := &channel{ids: []int64{1}, fail: []any{errors.New("gone"), "site_unreachable"}}
	if lines, _ := c.follow(t, 5, false, 0); len(lines) != 0 {
		t.Errorf("%v", lines)
	}
}

func TestFollowEndsWhenTryingAgainIsNoUse(t *testing.T) {
	for _, code := range []string{"unknown_target", "channel_not_readable", "no_session"} {
		c := &channel{fail: []any{code}}
		lines, exit := c.follow(t, 5, false, 0)
		if exit != exitToolError || len(lines) != 1 || lines[0]["code"] != code || len(c.reads) != 1 {
			t.Errorf("%s: exit %d, %v", code, exit, lines)
		}
	}
}

func TestFollowNeedsAServerAChannelAndTheDaemon(t *testing.T) {
	for _, args := range [][]string{{}, {"--server", "s"}, {"--server", "s", "--channel", "c", "extra"}, {"--server", "s", "--channel", "c", "--nope"}} {
		var out, errw bytes.Buffer
		if code := Follow(context.Background(), args, Env{Out: &out, Err: &errw}); code != exitUsage || out.Len() > 0 {
			t.Errorf("%v: exit %d, %q", args, code, out.String())
		}
	}
}
