package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
	"time"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/daemon"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/phonelink"
	"github.com/LeafAI/securl/internal/vault"
)

const approverUsage = `usage: securl approver <command>

  activate [host:port]
                answer in the app from now on: phones connect through this computer's SSH server. Adds the settings and
                the key for that, and pairs the first phone. Until then, requests go out as links
                (securl daemon -app does this and starts the daemon)
  pair          pair a phone: shows a code for the Securl Approver app to scan. From then on every request is signed for
                the app and answered in it, and the web page is not accepted any more
  list          show the paired phones
  remove <id>   end the pairing with a phone; with the last one, the web page answers again
  relay-key     make the key that phones pass the SSH server with, and print its line for authorized_keys
  web on|off    accept answers from the web page beside the app (off when the first phone is paired)

All but relay-key ask for the passphrase of the vault and need a terminal.`

// pairFor is how long a pairing code is good.
const pairFor = 5 * time.Minute

type approverCmd struct {
	cfg         *config.Config
	v           *vault.Vault
	in          io.Reader
	out, errOut io.Writer
	secret      func() (string, error) // nil without a terminal
	// invite shows the code and waits for a phone; what it returns tells the phone how it ended.
	invite func(ctx context.Context, seed []byte) (approver.Joined, func(paired bool), error)
}

// runApprover is a command of its own and not a tool: who pairs a phone decides who can approve, so it needs a person.
func runApprover(args []string) int {
	if len(args) > 0 && args[0] == "relay" {
		return runRelay(args[1:], os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdin, os.Stdout, os.Stderr)
	}
	rest, path := withoutConfig(args)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "securl approver: "+err.Error())
		return 1
	}
	if len(rest) == 1 && rest[0] == "relay-key" {
		program, err := os.Executable()
		line := ""
		if err == nil {
			line, err = relayKeyLine(cfg, program)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "securl approver: "+err.Error())
			return 1
		}
		if me, err := user.Current(); err == nil && me.Username == cfg.Approver.User {
			fmt.Fprintf(os.Stderr, "securl approver: %s is your own account. Never put the line there without what comes before the key; an account for this alone is safer.\n", me.Username)
		}
		fmt.Println(line)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := &approverCmd{cfg: cfg, v: vault.New(cfg.Vault.Dir), in: os.Stdin, out: os.Stdout, errOut: os.Stderr, secret: terminalSecret()}
	if n := len(rest); (n == 1 || n == 2) && rest[0] == "activate" {
		address := ""
		if n == 2 {
			address = rest[1]
		}
		if path == "" {
			path = config.DefaultPath()
		}
		a, err := thisActivation(path, address)
		if err == nil {
			err = c.activate(ctx, a)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "securl approver: "+err.Error())
			return 1
		}
		fmt.Println("Restart the daemon (securl daemon) if it was running: it takes the phones from then on.")
		return 0
	}
	c.invite = c.inviteByTunnel
	if cfg.Approver.On() {
		c.invite = c.inviteDirect
	}
	return c.run(ctx, rest)
}

func (c *approverCmd) run(ctx context.Context, args []string) int {
	var do func() error
	switch {
	case len(args) == 1 && args[0] == "pair":
		do = func() error { return c.pair(ctx) }
	case len(args) == 1 && args[0] == "list":
		do = c.list
	case len(args) == 2 && args[0] == "remove":
		do = func() error { return c.remove(args[1]) }
	case len(args) == 2 && args[0] == "web" && (args[1] == "on" || args[1] == "off"):
		do = func() error { return c.web(args[1] == "on") }
	default:
		fmt.Fprintln(c.errOut, approverUsage)
		return 2
	}
	if err := c.open(); err != nil {
		fmt.Fprintf(c.errOut, "securl approver: %v\n", err)
		return 1
	}
	defer c.v.Lock()
	if err := do(); err != nil {
		fmt.Fprintf(c.errOut, "securl approver: %v\n", err)
		return 1
	}
	return 0
}

func (c *approverCmd) open() error {
	if c.secret == nil {
		return errors.New("this command needs a terminal: a person types the passphrase")
	}
	fmt.Fprint(c.errOut, "Vault passphrase: ")
	pass, err := c.secret()
	fmt.Fprintln(c.errOut)
	if err != nil {
		return err
	}
	return c.v.Unlock(pass)
}

func (c *approverCmd) pair(ctx context.Context) error {
	p, err := approver.Load(c.v)
	if err != nil {
		return err
	}
	if p == nil {
		if p, err = approver.New(); err != nil {
			return err
		}
	}
	joined, finish, err := c.invite(ctx, p.Seed)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\n%s answered. The phone shows a number. Is it  %s %s ? [y/N] ", joined.Phone.Name, joined.Check[:3], joined.Check[3:])
	line, _ := bufio.NewReader(c.in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		finish(false)
		return errors.New("not paired")
	}
	if err := approver.Add(c.v, p.Seed, joined.Phone); err != nil {
		finish(false)
		return err
	}
	finish(true)
	c.record("phone_paired", map[string]any{"phone": joined.Phone.ID, "name": joined.Phone.Name})
	fmt.Fprintf(c.out, "Paired with %s (%s).\n", joined.Phone.Name, joined.Phone.ID)
	if !p.Web {
		fmt.Fprintln(c.out, "Requests are now answered only in the app. To accept the web page too: securl approver web on")
	}
	return nil
}

// inviteDirect shows the code and lets the phone connect here, through the SSH server, as it will from then on.
func (c *approverCmd) inviteDirect(ctx context.Context, seed []byte) (approver.Joined, func(bool), error) {
	none := approver.Joined{}
	o, _ := notify.LocalOriginWith(notify.OriginOptions{Hostname: c.cfg.Identity, HideAccount: true})
	offer, err := approver.NewOffer(seed, o.Hostname, time.Now().Add(pairFor))
	if err != nil {
		return none, nil, err
	}
	at := c.cfg.Approver
	host := (&approver.Pairing{Seed: seed}).HostKey()
	way, err := connection(at, host.Public().(ed25519.PublicKey))
	if err != nil {
		return none, nil, err
	}
	ln, err := daemon.ListenPhones(at.Dir, phonelink.Pair, at.User)
	if err != nil {
		return none, nil, err
	}
	hub := phonelink.NewHub()
	hub.Route("pair", offer)
	ctx, cancel := context.WithCancel(ctx)
	// Whoever connects reaches the offer and nothing else, and that wants the secret of the code.
	go hub.Serve(ctx, ln, func() (*phonelink.Access, error) {
		return &phonelink.Access{HostKey: host, Allow: func(spki []byte) (string, bool) { return approver.PhoneID(spki), true }}, nil
	}, func(string, ...any) {})
	code := offer.CodeFor(phonelink.Base+"pair", way)
	drawn, err := approver.QR(code)
	if err != nil {
		cancel()
		return none, nil, err
	}
	fmt.Fprintf(c.out, "\n%s\nScan this in the Securl Approver app. The phone must be in a network that reaches %s.\nIt is good for %s. Do not send it to anyone.\n", drawn, at.Address, pairFor)
	return c.awaitPhone(ctx, offer, nil, cancel)
}

// inviteByTunnel shows the code on the terminal and takes the phone's answer through a tunnel, as a login does.
func (c *approverCmd) inviteByTunnel(ctx context.Context, seed []byte) (approver.Joined, func(bool), error) {
	none := approver.Joined{}
	o, _ := notify.LocalOriginWith(notify.OriginOptions{Hostname: c.cfg.Identity, HideAccount: true})
	offer, err := approver.NewOffer(seed, o.Hostname, time.Now().Add(pairFor))
	if err != nil {
		return none, nil, err
	}
	tunnels, err := mcpserver.Tunnels(c.cfg, func(string, ...any) {})
	if err != nil {
		return none, nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return none, nil, err
	}
	srv := &http.Server{Handler: offer, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	go srv.Serve(ln)
	fmt.Fprintln(c.errOut, "Opening a tunnel for the phone...")
	tn, err := tunnels.Start(ctx, ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		srv.Close()
		return none, nil, err
	}
	closeAll := func() { tn.Close(); srv.Close() }
	code := offer.Code(tn.PublicURL())
	drawn, err := approver.QR(code)
	if err != nil {
		closeAll()
		return none, nil, err
	}
	fmt.Fprintf(c.out, "\n%s\nScan this in the Securl Approver app (Pair a computer), or paste this text there:\n\n%s\n\nIt is good for %s. Do not send it to anyone.\n", drawn, code, pairFor)
	return c.awaitPhone(ctx, offer, tn.Done(), closeAll)
}

// awaitPhone waits for a phone to answer the offer. gone is the end of the way to it, if that can end by itself.
func (c *approverCmd) awaitPhone(ctx context.Context, offer *approver.Offer, gone <-chan struct{}, closeAll func()) (approver.Joined, func(bool), error) {
	var err error
	select {
	case j := <-offer.Phones():
		return j, func(ok bool) {
			offer.Finish(ok)
			time.Sleep(3 * time.Second) // the phone asks how it ended every second
			closeAll()
		}, nil
	case <-time.After(pairFor):
		err = errors.New("no phone answered in time")
	case <-gone:
		err = errors.New("the tunnel ended; run it again")
	case <-ctx.Done():
		err = ctx.Err()
	}
	closeAll()
	return approver.Joined{}, nil, err
}

func (c *approverCmd) list() error {
	p, err := approver.Load(c.v)
	if err != nil {
		return err
	}
	if !p.Active() {
		fmt.Fprintln(c.out, "No phone is paired: requests are answered on the web page.")
		return nil
	}
	for _, ph := range p.Phones {
		fmt.Fprintf(c.out, "%s  %s  paired %s\n", ph.ID, ph.Name, ph.Paired.Local().Format("2006-01-02 15:04"))
	}
	if p.Web {
		fmt.Fprintln(c.out, "Requests are answered in the app, and on the web page too.")
	} else {
		fmt.Fprintln(c.out, "Requests are answered only in the app.")
	}
	return nil
}

func (c *approverCmd) remove(id string) error {
	ph, err := approver.Remove(c.v, id)
	if err != nil {
		return err
	}
	c.record("phone_removed", map[string]any{"phone": ph.ID, "name": ph.Name})
	fmt.Fprintf(c.out, "%s is not paired any more.\n", ph.Name)
	return nil
}

func (c *approverCmd) web(on bool) error {
	if err := approver.SetWeb(c.v, on); err != nil {
		return err
	}
	c.record("phone_page", map[string]any{"web_page": on})
	fmt.Fprintf(c.out, "The web page is accepted: %v\n", on)
	return nil
}

func (c *approverCmd) record(event string, args map[string]any) {
	if !c.cfg.Audit.On() {
		return
	}
	log, err := audit.Open(c.cfg.Audit.File, func(f string, a ...any) { fmt.Fprintf(c.errOut, f+"\n", a...) })
	if err != nil {
		fmt.Fprintf(c.errOut, "securl approver: the audit log could not be opened: %v\n", err)
		return
	}
	log.Record(audit.Event{Event: event, Arguments: args})
}
