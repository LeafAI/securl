//go:build unix

package main

import (
	"context"
	"path/filepath"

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

// serveSSH runs the SSH agent of the daemon until ctx ends; the function it returns waits for that. A socket that cannot be
// made is said and not fatal: the rest of the daemon works without it.
func serveSSH(ctx context.Context, cfg *config.Config, app *mcpserver.Server, logf func(string, ...any)) func() {
	path := sshSocketPath(cfg)
	l, err := daemon.Listen(path)
	if err != nil {
		logf("no SSH agent: %v", err)
		return func() {}
	}
	logf("SSH agent on %s", path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sshagent.Serve(ctx, l, app, sshagent.Options{CheckPeer: daemon.CheckPeer, Log: logf})
	}()
	return func() { <-done }
}
