//go:build unix

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
)

// ErrDaemonLeft is a relay that ended because the daemon did, not the client.
var ErrDaemonLeft = errors.New("the daemon closed the connection")

// Relay passes an MCP client's stdio to the daemon and back until the client is done. It looks at nothing that goes through it: the
// daemon is the server. It connects when the client says something, because the daemon drops a connection that stays silent.
func Relay(ctx context.Context, path string, in io.Reader, out io.Writer) error {
	first := make([]byte, 32<<10)
	n, err := in.Read(first)
	if n == 0 {
		if err == nil || errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("reading from the client: %w", err)
	}
	c, err := Dial(ctx, path)
	if err != nil {
		return err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()

	clientDone := make(chan struct{})
	go func() {
		if _, err := c.Write(first[:n]); err == nil {
			if _, err = io.Copy(c, in); err != nil {
				return // the daemon went away, which the other direction reports
			}
			close(clientDone)
			if u, ok := c.(*net.UnixConn); ok {
				u.CloseWrite() // what was asked is still answered
			}
		}
	}()
	_, err = io.Copy(out, c)
	select {
	case <-clientDone:
		return nil
	default:
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDaemonLeft, err)
	}
	return ErrDaemonLeft
}
