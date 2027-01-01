// Package sshagent speaks the ssh-agent protocol on a socket. It lists keys and signs, and refuses everything else: no key
// is added, removed or read through it, and it has no extensions. Whether a signature may be made is the Signer's to say.
package sshagent

import (
	"context"
	"errors"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Identity is one public key that is offered.
type Identity struct {
	Public  ssh.PublicKey
	Comment string
}

// Caller says which program is on the other end of a connection. The name is what the program calls itself.
type Caller struct {
	PID     int
	Program string
}

// Signer holds the keys.
type Signer interface {
	// Identities are the keys on offer. An error tells the program that there is a reason for having none.
	Identities() ([]Identity, error)
	// Sign signs data with the key whose public part is blob, or refuses.
	Sign(ctx context.Context, blob, data []byte, from Caller) (*ssh.Signature, error)
}

var errRefused = errors.New("securl: not available on this socket")

type session struct {
	ctx    context.Context
	signer Signer
	from   Caller
}

func (s *session) List() ([]*agent.Key, error) {
	var out []*agent.Key
	ids, err := s.signer.Identities()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		out = append(out, &agent.Key{Format: id.Public.Type(), Blob: id.Public.Marshal(), Comment: id.Comment})
	}
	return out, nil
}

func (s *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.signer.Sign(s.ctx, key.Marshal(), data, s.from)
}

// SignWithFlags ignores the flags, which choose among RSA hashes only.
func (s *session) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	return s.Sign(key, data)
}

func (s *session) Add(agent.AddedKey) error       { return errRefused }
func (s *session) Remove(ssh.PublicKey) error     { return errRefused }
func (s *session) RemoveAll() error               { return errRefused }
func (s *session) Lock([]byte) error              { return errRefused }
func (s *session) Unlock([]byte) error            { return errRefused }
func (s *session) Signers() ([]ssh.Signer, error) { return nil, errRefused }
func (s *session) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// Options tune Serve. Zero values take safe defaults.
type Options struct {
	MaxConns  int
	CheckPeer func(net.Conn) error // required: a connection is served only when it says so
	Log       func(format string, args ...any)
}

// Serve answers connections on l until ctx ends, and closes the listener and every connection before it returns.
func Serve(ctx context.Context, l net.Listener, signer Signer, opt Options) {
	if opt.MaxConns <= 0 {
		opt.MaxConns = 32
	}
	if opt.Log == nil {
		opt.Log = func(string, ...any) {}
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns = map[net.Conn]struct{}{}
		slots = make(chan struct{}, opt.MaxConns)
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		l.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				opt.Log("ssh agent: accept: %v", err)
			}
			break
		}
		if err := opt.CheckPeer(c); err != nil {
			opt.Log("%v", err)
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			opt.Log("ssh agent: refusing a connection: %d are being served", opt.MaxConns)
			c.Close()
			continue
		}
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer func() { mu.Lock(); delete(conns, c); mu.Unlock(); c.Close() }()
			// ServeAgent returns when the other end is done.
			_ = agent.ServeAgent(&session{ctx: ctx, signer: signer, from: callerOf(c)}, c)
		}()
	}
	cancel()
	wg.Wait()
}
