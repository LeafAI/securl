package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"golang.org/x/term"

	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/vault"
)

// runTool runs `securl <group> <command> --flags`: one MCP tool, from the command line. -config may stand anywhere.
func runTool(args []string) int {
	args, path, noDaemon, err := climode.Prepare(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl: %v\n", err)
		return 3
	}
	if path == "" {
		path = config.DefaultPath()
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl: config: %v\n", err)
		return 3
	}
	env := climode.Env{Config: cfg, Vault: vault.New(cfg.Vault.Dir), In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Server: mcpserver.Options{TypedFirst: climode.DaemonSupported}, NoDaemon: noDaemon}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env.Secret = typedPassphrase(ctx)
	return climode.Run(ctx, args, env)
}

// typedPassphrase reads a line without echo, or is nil when there is no terminal to read it from. The passphrase is read here and
// nowhere else: a pipe, an argument or an environment variable is never a source of it.
func typedPassphrase(ctx context.Context) func() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil
	}
	return func() (string, error) {
		before, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		type line struct {
			text []byte
			err  error
		}
		got := make(chan line, 1)
		go func() { b, err := term.ReadPassword(fd); got <- line{b, err} }()
		select {
		case l := <-got:
			return string(l.text), l.err
		case <-ctx.Done():
			// Interrupted: the read goes on, so the echo it has switched off is switched on here.
			term.Restore(fd, before)
			return "", ctx.Err()
		}
	}
}

// runZulipFollow runs `securl zulip follow ...`. It is no tool: a tool answers once.
func runZulipFollow(args []string) int {
	rest, path := withoutConfig(args)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl: config: %v\n", err)
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return climode.Follow(ctx, rest, climode.Env{Config: cfg, In: os.Stdin, Out: os.Stdout, Err: os.Stderr})
}

// runUnlock runs `securl unlock [-config file]`: the person is asked to open the running daemon's vault, by link.
func runUnlock(args []string) int {
	here := false
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool {
		here = here || a == "--terminal"
		return a == "--terminal"
	})
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fmt.Println("usage: securl unlock [--terminal] [-config file]\n\nOpen the vault of the running daemon. On a terminal it asks for the passphrase here, never from a pipe. Without a terminal the daemon\nsends the person a link (to DingTalk or Zulip, or to this output with security.link_via_agent) and this waits; but the first time after\nthe daemon started it sends nothing, and only a terminal will do. --terminal refuses to go on without one. Exit 0 when the vault is\nopen, 1 when it was not opened, 3 when there is no daemon, 4 when nobody answered in time.")
			return 0
		}
	}
	args, path, noDaemon, err := climode.Prepare(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl: %v\n", err)
		return 3
	}
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "securl unlock: unexpected argument %q (see securl unlock --help)\n", args[0])
		return 2
	}
	if path == "" {
		path = config.DefaultPath()
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl: config: %v\n", err)
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return climode.Unlock(ctx, climode.Env{Secret: typedPassphrase(ctx), TypeHere: here, Config: cfg, Vault: vault.New(cfg.Vault.Dir), In: os.Stdin, Out: os.Stdout, Err: os.Stderr, NoDaemon: noDaemon})
}
