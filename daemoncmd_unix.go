//go:build unix

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/daemon"
	"github.com/LeafAI/securl/internal/daemonlog"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/vault"
)

// runDaemon runs `securl daemon [-config file]` (the daemon) and `securl daemon status` (is one running).
func runDaemon(args []string) int {
	if !daemon.Supported {
		fmt.Fprintln(os.Stderr, "securl daemon: this system cannot tell who is on the other end of a socket, which a daemon needs; run the commands without it")
		return 3
	}
	if len(args) > 0 && args[0] == "status" {
		return daemonStatus(args[1:])
	}
	if len(args) > 0 {
		if handled, code := daemonAgent(args[0], args[1:]); handled {
			return code
		}
	}
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultPath(), "config file")
	logSpec := fs.String("log", "", `where to write the log instead of standard error: an absolute path, or "default" for Library/Logs/securl-daemon.log in the home of the user who runs it (what the login agent uses: launchd gives a job no terminal)`)
	inApp := fs.Bool("app", false, "answer in the Securl Approver app: when no phone is paired yet, set that up and show the code first (needs a terminal)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logOut, closeLog, err := openDaemonLog(*logSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl daemon: %v\n", err)
		return 3
	}
	defer closeLog()
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(logOut, "securl daemon: config: %v\n", err)
		return 3
	}
	// The handler for a stop is in place before the socket exists. The socket's appearing is what tells a supervisor (and a test) that the
	// daemon is up, and a stop that comes straight after must be an orderly one: with the handler installed later, a SIGTERM in that gap
	// killed the process by default and left the socket file behind.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sock := climode.SocketPath(climode.Env{Config: cfg})
	typed := ""
	if *inApp {
		if _, _, err := climode.DaemonState(ctx, climode.Env{Config: cfg, Err: io.Discard}); err == nil {
			fmt.Fprintln(os.Stderr, "securl daemon: one is running already. Stop it first, or run: securl approver activate")
			return 3
		}
		if cfg, typed, err = startInApp(ctx, cfg, *cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "securl daemon: %v\n", err)
			return 3
		}
	}
	l, err := daemon.Listen(sock)
	if err != nil {
		fmt.Fprintf(logOut, "securl: %v\n", err)
		return 3
	}
	logf := func(format string, a ...any) { fmt.Fprintf(logOut, "securl daemon: "+format+"\n", a...) }
	srv, app, err := mcpserver.New(cfg, mcpserver.Options{Log: logf, Vault: vault.New(cfg.Vault.Dir)})
	if err != nil {
		l.Close()
		fmt.Fprintf(logOut, "securl daemon: setup: %v\n", err)
		return 3
	}
	if typed != "" {
		if err := app.UnlockTyped(typed); err != nil {
			logf("the vault stays locked: %v", err)
		}
	}
	logf("listening on %s (the vault is %s)", sock, app.VaultState())
	sshDone := serveSSH(ctx, cfg, app, logf)
	phones := servePhones(ctx, app)
	daemon.Serve(ctx, l, srv, daemon.Options{Log: logf, Unlock: typedUnlock(app)})
	sshDone()
	phones()
	app.Lock() // the passphrase is not kept past the daemon
	app.Close()
	logf("stopped")
	return 0
}

// servePhones takes the connections of paired phones beside the socket. It returns a function that ends that.
func servePhones(ctx context.Context, app *mcpserver.Server) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); app.ServePhones(ctx) }()
	return func() { cancel(); <-done }
}

// typedUnlock opens the vault with a passphrase from a terminal.
func typedUnlock(app *mcpserver.Server) func(string) error {
	return func(pass string) error {
		err := app.UnlockTyped(pass)
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return daemon.ErrWrongPassphrase
		}
		return err
	}
}

// daemonStatus says whether a daemon is running on the socket, and what state its vault is in.
func daemonStatus(args []string) int {
	args, path := climode.SplitConfig(args)
	if path == "" {
		path = config.DefaultPath()
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl daemon: config: %v\n", err)
		return 3
	}
	_ = args
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	state, version, err := climode.DaemonState(ctx, climode.Env{Config: cfg, Err: os.Stderr})
	line := agentStatusLine(path)
	switch {
	case err == nil:
		fmt.Printf("daemon: running (version %s, vault %s) on %s\n", version, state, climode.SocketPath(climode.Env{Config: cfg}))
		if line != "" {
			fmt.Println(line)
		}
		return 0
	case climode.IsNotRunning(err):
		fmt.Printf("daemon: not running (%s)\n", climode.SocketPath(climode.Env{Config: cfg}))
		if line != "" {
			fmt.Println(line)
		}
		return 1
	}
	fmt.Fprintf(os.Stderr, "securl daemon: %v\n", err)
	return 3
}

// openDaemonLog is where the daemon's messages go: standard error, or the file that -log names. A log that cannot be opened stops the
// daemon with the reason: started by launchd with nowhere to say it, it would otherwise run and tell nobody anything.
func openDaemonLog(spec string) (io.Writer, func(), error) {
	home, _ := os.UserHomeDir()
	path, err := daemonlog.Resolve(spec, home)
	if err != nil {
		return nil, nil, err
	}
	if path == "" {
		return os.Stderr, func() {}, nil
	}
	l, err := daemonlog.New(path)
	if err != nil {
		return nil, nil, err
	}
	if spec == daemonlog.Default && runtime.GOOS == "darwin" {
		l.Copy(daemonlog.SystemLogger)
	}
	// What other packages log goes to the same place, not to a standard error that launchd throws away.
	log.SetOutput(l)
	log.SetFlags(0)
	return l, func() { l.Close() }, nil
}
