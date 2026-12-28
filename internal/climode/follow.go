package climode

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

// FollowUsage is the help of `securl zulip follow`.
const FollowUsage = `usage: securl zulip follow --server <name> --channel <name> [--topic <topic>] [--after-message-id <id>] [--include-own]

Print every new message of a channel (or of one topic) as it is written, one JSON object per line, until it is stopped.

  --after-message-id  start after this message; without it, only what is written from now on. To go on after a stop,
                      give the last message_id you have seen.
  --include-own       also the messages this bot sent, which are left out otherwise. Every agent that uses the bot
                      sends as the bot.

It needs the daemon. While Zulip or the daemon cannot be reached, or the vault is locked, it keeps trying; after a
minute it prints one line with "status":"stalled" and the reason, and "status":"recovered" when it goes on. No
message is missed meanwhile. It ends with exit code 1 when the owner's configuration does not allow the read.
`

const (
	followLimit    = 100
	followWait     = 25 // seconds: the most zulip_read waits
	followMaxDelay = 30 * time.Second
	followStalled  = time.Minute
	followEmpty    = 5 * time.Second // between reads of a channel in which nothing was ever said
)

// followFatal are the answers that trying again does not change.
var followFatal = map[string]bool{"unknown_target": true, "channel_not_readable": true, "channel_not_reachable": true, "invalid_argument": true}

// follower prints the new messages of a channel. Its fields are what a test replaces.
type follower struct {
	input map[string]any // server, channel, topic
	own   bool
	last  int64 // the newest message that was seen
	out   io.Writer
	errw  io.Writer
	// read calls zulip_read. An error is a daemon that could not be asked.
	read  func(ctx context.Context, input map[string]any) (map[string]any, bool, error)
	sleep func(ctx context.Context, d time.Duration)
	now   func() time.Time
}

// Follow runs `securl zulip follow` and returns the exit code.
func Follow(ctx context.Context, args []string, env Env) int {
	fs := flag.NewFlagSet("zulip follow", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server, channel, topic := fs.String("server", "", ""), fs.String("channel", "", ""), fs.String("topic", "", "")
	after, own := fs.Int64("after-message-id", 0, ""), fs.Bool("include-own", false, "")
	if wantsHelp(args) {
		fmt.Fprint(env.Out, FollowUsage)
		return 0
	}
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *server == "" || *channel == "" || *after < 0 {
		fmt.Fprint(env.Err, FollowUsage)
		return exitUsage
	}
	input := map[string]any{"server": *server, "channel": *channel}
	if *topic != "" {
		input["topic"] = *topic
	}
	b, err := dialDaemon(ctx, env)
	if err != nil {
		fmt.Fprintf(env.Err, "securl zulip follow: it needs the daemon: %v\n", err)
		return exitSetup
	}
	if code := openVault(ctx, env, b); code != 0 {
		b.close()
		return code
	}
	f := &follower{input: input, own: *own, last: *after, out: env.Out, errw: env.Err, now: time.Now, sleep: sleepFor}
	f.read = func(ctx context.Context, input map[string]any) (map[string]any, bool, error) {
		if b == nil { // the daemon went away, and may be back
			if b, err = dialDaemon(ctx, env); err != nil {
				return nil, false, err
			}
		}
		out, isErr, err := callTool(ctx, b.cs, "zulip_read", input)
		if err != nil {
			b.close()
			b = nil
		}
		return out, isErr, err
	}
	defer func() {
		if b != nil {
			b.close()
		}
	}()
	return f.run(ctx)
}

func sleepFor(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (f *follower) run(ctx context.Context) int {
	var (
		started = f.last > 0 // whether last says where to begin
		worked  bool
		failing time.Time
		told    bool
		delay   = time.Second
	)
	for ctx.Err() == nil {
		input := map[string]any{"limit": followLimit}
		for k, v := range f.input {
			input[k] = v
		}
		switch {
		case !started:
			input["limit"] = 1
		case f.last > 0:
			input["after_message_id"], input["wait"] = f.last, followWait
		}
		out, isErr, err := f.read(ctx, input)
		if ctx.Err() != nil {
			break
		}
		if err != nil || isErr {
			code, message := "daemon_unreachable", "the securl daemon does not answer"
			if err == nil {
				code, _ = out["code"].(string)
				message, _ = out["message"].(string)
				retry, _ := out["retryable"].(bool)
				if followFatal[code] || (!worked && !retry) {
					f.print(out)
					return exitToolError
				}
			}
			if failing.IsZero() {
				failing = f.now()
				fmt.Fprintf(f.errw, "securl zulip follow: %s: %s; trying again\n", code, message)
			}
			if !told && f.now().Sub(failing) >= followStalled {
				told = true
				f.print(map[string]any{"status": "stalled", "since": failing.UTC().Format(time.RFC3339), "code": code, "message": message, "last_message_id": f.last})
			}
			f.sleep(ctx, delay)
			delay = min(2*delay, followMaxDelay)
			continue
		}
		if told {
			f.print(map[string]any{"status": "recovered"})
		}
		worked, failing, told, delay = true, time.Time{}, false, time.Second
		messages, _ := out["messages"].([]any)
		for _, m := range messages {
			m, _ := m.(map[string]any)
			id, _ := m["message_id"].(float64)
			f.last = max(f.last, int64(id))
			if mine, _ := m["own"].(bool); started && (f.own || !mine) {
				f.print(m)
			}
		}
		if started && f.last == 0 {
			// Without a message to start after, waiting would take what comes between two calls for old.
			f.sleep(ctx, followEmpty)
		}
		started = true
	}
	return 0
}

// print writes one object as one line.
func (f *follower) print(v map[string]any) {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) == nil {
		io.WriteString(f.out, b.String())
	}
}
