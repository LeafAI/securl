//go:build !unix

package daemon

import (
	"errors"
	"net"
)

// ListenPhones needs a system that says who is on the other end of a socket.
func ListenPhones(dir, name, account string) (net.Listener, error) {
	return nil, errors.New("phones cannot connect on this system")
}
