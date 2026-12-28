//go:build unix

package main

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/daemon"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/sshagent"
)

// sshSocketPath is the socket of the SSH agent: beside the daemon's own, in the same private directory.
func sshSocketPath(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(climode.SocketPath(climode.Env{Config: cfg})), "ssh.sock")
}

// sshRetry is how long to wait before the socket is tried again.
const sshRetry = 5 * time.Second

// serveSSH runs the SSH agent of the daemon until ctx ends; the function it returns waits for that. A socket that cannot be
// made is said, shown by `approvals status` and tried again, and is not fatal: the rest of the daemon works without it.
func serveSSH(ctx context.Context, cfg *config.Config, app *mcpserver.Server, logf func(string, ...any)) func() {
	path := sshSocketPath(cfg)
	var (
		mu   sync.Mutex
		sock *daemon.Socket
		last error
	)
	listen := func() *daemon.Socket {
		l, err := daemon.Listen(path)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			if last == nil || last.Error() != err.Error() {
				logf("no SSH agent, trying again: %v", err)
			}
			sock, last = nil, err
			return nil
		}
		logf("SSH agent on %s", path)
		sock, last = l, nil
		return l
	}
	app.ReportSSHAgent(func() mcpserver.SSHAgentInfo {
		mu.Lock()
		defer mu.Unlock()
		err := last
		if sock != nil {
			err = sock.Err()
		}
		info := mcpserver.SSHAgentInfo{Socket: path, Listening: err == nil}
		if err != nil {
			info.Problem = err.Error()
		}
		return info
	})
	l := listen()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if l != nil {
				sshagent.Serve(ctx, l, app, sshagent.Options{CheckPeer: daemon.CheckPeer, Log: logf})
				mu.Lock()
				sock, last = nil, errors.New("the socket stopped listening")
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(sshRetry):
			}
			l = listen()
		}
	}()
	return func() { <-done }
}
