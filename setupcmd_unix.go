//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/LeafAI/securl/internal/climode"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/daemon"
	"github.com/LeafAI/securl/internal/devicecli"
	"github.com/LeafAI/securl/internal/hidden"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/setup"
)

const setupUsage = `usage: securl setup [--proxy <address>]

Sets securl up on this machine: the Zulip bot and channel, the vault, the daemon and your phone. The Securl app on a desktop
does the same for several machines at once. Everything secret is typed here, in this terminal.

--proxy is for a machine that reaches Zulip only through a proxy, for example http://127.0.0.1:1080 or socks5://127.0.0.1:1080. It is kept
as zulip_links.proxy.`

// setupHTTP is nil, except in the end-to-end test (setup_e2e.go).
var setupHTTP *http.Client

// runSetup runs "securl setup" (this machine alone, in this terminal) and "securl setup join --socket <path>", which the desktop app runs in
// a terminal window of each machine.
func runSetup(args []string) int {
	rest, path := withoutConfig(args)
	if !climode.DaemonSupported {
		fmt.Fprintln(os.Stderr, "securl setup: this system cannot have the securl daemon")
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	secret := typedPassphrase(ctx)
	if secret == nil {
		fmt.Fprintln(os.Stderr, "securl setup: this needs a terminal: nothing secret is read from a pipe")
		return 2
	}
	in := bufio.NewReader(os.Stdin)
	m := setup.Machine{ConfigPath: path, Say: os.Stdout, Every: 2 * time.Second, TestTTL: 10 * time.Minute, HTTP: setupHTTP,
		Passphrase: func(label string) (string, error) {
			hidden.Ask(os.Stdout, label+": ")
			s, err := secret()
			fmt.Println()
			return s, err
		},
		Confirm: func(q string) bool {
			fmt.Print(q)
			s, _ := in.ReadString('\n')
			return strings.EqualFold(strings.TrimSpace(s), "y")
		},
		Start: func(ctx context.Context, pass string) error { return startAndUnlock(ctx, path, pass) },
		Open:  func(ctx context.Context, pass string) error { return openDaemon(ctx, path, pass) }}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "securl setup: config: %v\n", err)
		return 3
	}
	if o, err := notify.LocalOriginWith(notify.OriginOptions{Hostname: cfg.Identity}); err == nil {
		m.Host = o.Hostname
	}
	switch {
	case len(rest) == 0, len(rest) == 2 && rest[0] == "--proxy":
		proxy := ""
		if len(rest) == 2 {
			proxy = rest[1]
		} else if cfg.ZulipLinks != nil {
			proxy = cfg.ZulipLinks.Proxy
		}
		err = setupHere(ctx, m, in, proxy)
	case len(rest) == 3 && rest[0] == "join" && rest[1] == "--socket":
		var c net.Conn
		if c, err = (&net.Dialer{}).DialContext(ctx, "unix", rest[2]); err == nil {
			defer c.Close()
			stopped := context.AfterFunc(ctx, func() { c.Close() })
			defer stopped()
			err = m.Join(ctx, c)
		}
	default:
		fmt.Fprintln(os.Stderr, setupUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nsecurl setup: %v\n", err)
		return 1
	}
	return 0
}

// startAndUnlock starts the daemon of this user anew and opens its vault with the passphrase that was just typed.
func startAndUnlock(ctx context.Context, path, pass string) error {
	if err := setup.RestartDaemon(ctx); err != nil {
		return err
	}
	return openDaemon(ctx, path, pass)
}

// openDaemon opens the vault of the daemon of this user over its socket. A daemon that is starting is waited for.
func openDaemon(ctx context.Context, path, pass string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	sock := climode.SocketPath(climode.Env{Config: cfg})
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for {
		err = daemon.Unlock(ctx, sock, pass)
		if err == nil || errors.Is(err, daemon.ErrWrongPassphrase) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the daemon does not answer: %w", err)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// setupHere is the whole set-up of this machine in one terminal.
func setupHere(ctx context.Context, m setup.Machine, in *bufio.Reader, proxy string) error {
	hc := setupHTTP
	if hc == nil {
		var err error
		if hc, err = proxyurl.Client(proxy); err != nil {
			return fmt.Errorf("--proxy: %w", err)
		}
	}
	ask := func(q string) string {
		fmt.Print(q)
		s, _ := in.ReadString('\n')
		return strings.TrimSpace(s)
	}
	fmt.Println("securl asks you for approvals through a private channel in Zulip.")
	fmt.Println("No Zulip organization yet? Make one at https://zulip.com/new/ with an email and a password, then come back.")
	site := ask("Address of your organization (https://...): ")
	email := ask("Your email there (empty: you already have a bot): ")
	var s setup.Settings
	var err error
	if email != "" {
		pass, perr := m.Passphrase("Your Zulip password (used once, not kept)")
		if perr != nil {
			return perr
		}
		s, err = setup.Connect(ctx, site, email, pass, hc)
	} else {
		s = setup.Settings{Site: strings.TrimRight(site, "/"), Email: ask("Email of the bot: "), Channel: ask("Name of the private channel: ")}
		fmt.Sscan(ask("Your own numeric user ID: "), &s.UserID)
		if s.Key, err = m.Passphrase("API key of the bot"); err == nil {
			err = setup.Check(ctx, s, hc)
		}
	}
	if err != nil {
		return err
	}
	here, there := net.Pipe()
	stopped := context.AfterFunc(ctx, func() { here.Close(); there.Close() })
	defer stopped()
	joined := make(chan error, 1)
	go func() { joined <- m.Join(ctx, there); there.Close() }()
	err = setup.Gather(s, []string{proxy}, []setup.Conn{here}, func(p setup.Progress) {
		if p.Code != "" {
			if q, qerr := devicecli.DrawQR(p.Code); qerr == nil {
				fmt.Printf("%s\nScan this with the Securl app. It holds the key of the bot: let nobody photograph it.\n", q)
			}
		}
	})
	here.Close()
	if jerr := <-joined; jerr != nil {
		return jerr
	}
	return err
}
