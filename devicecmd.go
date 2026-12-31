package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/devicecli"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/vault"
)

// runDevice runs `securl device ...`. Only a person at a terminal can add or remove a device: it takes the vault passphrase.
func runDevice(args []string) int {
	rest, path := withoutConfig(args)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl device: config: %v\n", err)
		return 3
	}
	if !climode.DaemonSupported {
		fmt.Fprintln(os.Stderr, "securl device: this system cannot have the securl daemon, which devices need")
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env := devicecli.Env{Config: cfg, Vault: vault.New(cfg.Vault.Dir), Out: os.Stdout, Err: os.Stderr, Secret: typedPassphrase(ctx)}
	if o, err := notify.LocalOriginWith(notify.OriginOptions{Hostname: cfg.Identity}); err == nil {
		env.Host = o.Hostname
	}
	in := bufio.NewReader(os.Stdin)
	env.Confirm = func(q string) bool {
		fmt.Fprint(os.Stderr, q)
		s, _ := in.ReadString('\n')
		return strings.EqualFold(strings.TrimSpace(s), "y")
	}
	if cfg.Audit.On() {
		if a, err := audit.Open(cfg.Audit.File, func(f string, v ...any) { fmt.Fprintf(os.Stderr, "securl: "+f+"\n", v...) }); err == nil {
			env.Audit = func(event, id string) { a.Record(audit.Event{Event: event, Result: id}) }
		}
	}
	return devicecli.Run(ctx, rest, env)
}
