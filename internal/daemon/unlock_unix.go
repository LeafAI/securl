//go:build unix

package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// A person at a terminal opens the vault of a daemon with an exchange of its own, beside MCP on the same socket. It is no tool, so no
// MCP client can carry a passphrase. An MCP message starts with '{', so the first byte tells the two apart.
//
// The daemon says that it knows the exchange before the passphrase is sent: an older one never gets it.
const (
	unlockHello = "securl-unlock 1"
	unlockReady = "ready"
	unlockLimit = 8 << 10
	unlockWait  = 30 * time.Second
)

// Answers of an unlock that failed.
var (
	ErrWrongPassphrase = errors.New("wrong passphrase")
	ErrNoTypedUnlock   = errors.New("the daemon is an older version that cannot be unlocked from a terminal: restart it")
)

type unlockAsk struct {
	Passphrase string `json:"passphrase"`
}

type unlockAnswer struct {
	OK    bool   `json:"ok"`
	Wrong bool   `json:"wrong,omitempty"`
	Error string `json:"error,omitempty"`
}

func serveUnlock(c net.Conn, r *bufio.Reader, unlock func(string) error) {
	c.SetDeadline(time.Now().Add(unlockWait))
	lines := bufio.NewReader(io.LimitReader(r, unlockLimit))
	if hello, err := lines.ReadString('\n'); err != nil || hello != unlockHello+"\n" || unlock == nil {
		return
	}
	if _, err := io.WriteString(c, unlockReady+"\n"); err != nil {
		return
	}
	line, err := lines.ReadBytes('\n')
	if err != nil {
		return
	}
	var ask unlockAsk
	ans := unlockAnswer{Error: "malformed request"}
	if json.Unmarshal(line, &ask) == nil {
		ans = unlockAnswer{OK: true}
		if err := unlock(ask.Passphrase); err != nil {
			ans = unlockAnswer{Wrong: errors.Is(err, ErrWrongPassphrase), Error: err.Error()}
		}
	}
	clear(line)
	json.NewEncoder(c).Encode(ans)
}

// Unlock opens the vault of the daemon on the socket with a passphrase that a person typed.
func Unlock(ctx context.Context, path, passphrase string) error {
	c, err := Dial(ctx, path)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(unlockWait))
	r := bufio.NewReader(c)
	if _, err := io.WriteString(c, unlockHello+"\n"); err != nil {
		return fmt.Errorf("talking to the daemon: %w", err)
	}
	if got, err := r.ReadString('\n'); err != nil || got != unlockReady+"\n" {
		return ErrNoTypedUnlock
	}
	if err := json.NewEncoder(c).Encode(unlockAsk{passphrase}); err != nil {
		return fmt.Errorf("talking to the daemon: %w", err)
	}
	var ans unlockAnswer
	if err := json.NewDecoder(r).Decode(&ans); err != nil {
		return fmt.Errorf("talking to the daemon: %w", err)
	}
	switch {
	case ans.OK:
		return nil
	case ans.Wrong:
		return ErrWrongPassphrase
	}
	return errors.New(ans.Error)
}
