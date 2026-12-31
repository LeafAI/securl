//go:build unix && !linux && !darwin

package daemon

import (
	"fmt"
	"net"
)

// peerUID on a system where the peer's user cannot be read: every connection is refused. A daemon that cannot tell who is calling is
// not started (see Supported).
func peerUID(net.Conn) (uint32, error) {
	return 0, fmt.Errorf("daemon: this system cannot report who is on the other end of a socket")
}
