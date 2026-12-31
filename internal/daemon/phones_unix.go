//go:build unix

package daemon

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// ListenPhones makes the socket called name in dir, for the account that phones come in with (see config.Approver), and gives only
// the connections of that account. The directory is in a place that both accounts reach, so it must be this user's own.
func ListenPhones(dir, name, account string) (net.Listener, error) {
	u, err := user.Lookup(account)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o711); err != nil && !os.IsExist(err) {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !st.IsDir() || !ok || s.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("%s is not a directory of this user", dir)
	}
	if err := os.Chmod(dir, 0o711); err != nil { // the other account passes through and sees nothing; umask may have taken that away
		return nil, err
	}
	path := filepath.Join(dir, name)
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("%s is in use by another securl", path)
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is not a socket", path)
		}
		os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil { // who it is, the kernel says below
		l.Close()
		return nil, err
	}
	return &only{l, uint32(uid)}, nil
}

type only struct {
	net.Listener
	uid uint32
}

func (l *only) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uid, err := peerUID(c); err == nil && uid == l.uid {
			return c, nil
		}
		c.Close()
	}
}
