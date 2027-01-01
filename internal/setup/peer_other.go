//go:build !unix

package setup

import (
	"errors"
	"net"
)

// peerCheck: this system cannot say who is on the other end of a socket, so nobody is let in.
var peerCheck = func(net.Conn) error { return errors.New("setup is not available on this system yet") }
