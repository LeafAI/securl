//go:build unix

package daemon

import (
	"net"
	"os"
	"sync"
	"time"
)

// keepEvery is how often a socket's file is looked at.
var keepEvery = 2 * time.Second

// Socket is a listener on a socket file. A socket whose file was deleted, or replaced by one that nobody listens on, can be
// reached by nobody although its process is well; so the file is looked at, and made again.
type Socket struct {
	path string
	done chan struct{}

	mu     sync.Mutex
	cur    *net.UnixListener
	info   os.FileInfo // of the file that cur listens on
	err    error       // why it cannot be reached now
	closed bool
}

func (s *Socket) keep() {
	t := time.NewTicker(keepEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.restore()
		}
	}
}

// ours says whether the file on the path is the one cur listens on. The caller holds mu.
func (s *Socket) ours() bool {
	st, err := os.Lstat(s.path)
	return err == nil && os.SameFile(st, s.info)
}

func (s *Socket) restore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.ours() {
		s.err = nil
		return
	}
	l, info, err := bind(s.path) // refuses when another process is alive on the path, and leaves its socket alone
	if s.err = err; err != nil {
		return
	}
	old := s.cur
	s.cur, s.info = l, info
	old.Close()
}

// Err says why nobody can reach the socket now, or nil.
func (s *Socket) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Socket) Accept() (net.Conn, error) {
	for {
		s.mu.Lock()
		l := s.cur
		s.mu.Unlock()
		c, err := l.Accept()
		if err == nil {
			return c, nil
		}
		s.mu.Lock()
		replaced := s.cur != l && !s.closed
		s.mu.Unlock()
		if !replaced {
			return nil, err
		}
	}
}

func (s *Socket) Addr() net.Addr { return &net.UnixAddr{Name: s.path, Net: "unix"} }

// Close stops listening and removes the file, unless it is another process's by now.
func (s *Socket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	s.closed = true
	close(s.done)
	if s.ours() {
		os.Remove(s.path)
	}
	return s.cur.Close()
}
