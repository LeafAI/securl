package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/vault"
)

// activation is what `securl approver activate` works with, apart from the command's own terminal and vault.
type activation struct {
	config        string // the configuration file
	keys          string // authorized_keys of the person who runs it
	account       string // the person who runs it
	program       string // this binary
	address       string // where phones find the SSH server; empty: as the person came in
	sshConnection string // SSH_CONNECTION
}

func thisActivation(path, address string) (activation, error) {
	me, err := user.Current()
	if err != nil {
		return activation{}, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return activation{}, err
	}
	program, err := os.Executable()
	if err != nil {
		return activation{}, err
	}
	return activation{config: path, keys: filepath.Join(home, ".ssh", "authorized_keys"), account: me.Username, program: program,
		address: address, sshConnection: os.Getenv("SSH_CONNECTION")}, nil
}

// activate turns the connection for phones on and pairs the first one: the settings, the relay key and its line, then the code. It says
// what it is about to change and asks first. What is there already is left as it is, so it can be run again.
func (c *approverCmd) activate(ctx context.Context, a activation) error {
	if c.secret == nil {
		return errors.New("this command needs a terminal: a person decides about it")
	}
	in := bufio.NewReader(c.in)
	c.in = in
	configured := c.cfg.Approver.On()
	if configured && a.address != "" && a.address != c.cfg.Approver.Address {
		return fmt.Errorf("approver.address is %s already: change it in %s", c.cfg.Approver.Address, a.config)
	}
	if !configured {
		if a.address == "" {
			f := strings.Fields(a.sshConnection) // the client's address and port, then the server's
			if len(f) != 4 {
				return errors.New("say where phones find the SSH server of this computer: securl approver activate <host:port>")
			}
			a.address = net.JoinHostPort(f[2], f[3])
		}
		if err := (config.Approver{Address: a.address, User: a.account}).Validate(); err != nil {
			return err
		}
	} else {
		a.address = c.cfg.Approver.Address
	}
	account := a.account
	if configured {
		account = c.cfg.Approver.User
	}
	fmt.Fprintf(c.out, "Phones will connect to %s as %s, and securl opens no port. This\n", a.address, account)
	if !configured {
		fmt.Fprintf(c.out, "  - adds the approver settings to %s\n", a.config)
	}
	if account == a.account {
		fmt.Fprintf(c.out, "  - adds a key to %s that can do nothing but reach securl\n", a.keys)
	}
	fmt.Fprint(c.out, "  - pairs a phone: from then on requests are answered in the app, and not on the web page\nGo on? [y/N] ")
	line, _ := in.ReadString('\n')
	if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
		return errors.New("nothing was changed")
	}
	if err := c.open(); err != nil { // before anything is written
		return err
	}
	defer c.v.Lock()
	if !configured {
		cfg, err := addApprover(a.config, a.address, a.account)
		if err != nil {
			return err
		}
		c.cfg = cfg
	}
	key, err := relayKeyLine(c.cfg, a.program)
	if err != nil {
		return err
	}
	if account == a.account {
		if err := addKey(a.keys, key); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(c.out, "\nPut this line into authorized_keys of %s, if it is not there:\n%s\n", account, key)
	}
	c.invite = c.inviteDirect
	return c.pair(ctx)
}

// startInApp is `securl daemon -app`: it activates the app before the daemon starts, unless a phone is paired already. It returns the
// configuration as it is then, and the passphrase that was typed, which opens the daemon's vault too.
func startInApp(ctx context.Context, cfg *config.Config, path string) (*config.Config, string, error) {
	p, err := approver.ReadMirror(cfg.Vault.Dir)
	if err != nil {
		return nil, "", err
	}
	if cfg.Approver.On() && p.Connects() {
		_, err := readRelayKey(cfg.Approver.Key) // without it the phones were paired for another way here
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			return cfg, "", err
		}
	}
	a, err := thisActivation(path, "")
	if err != nil {
		return nil, "", err
	}
	typed := ""
	c := &approverCmd{cfg: cfg, v: vault.New(cfg.Vault.Dir), in: os.Stdin, out: os.Stdout, errOut: os.Stderr}
	if ask := terminalSecret(); ask != nil {
		c.secret = func() (string, error) {
			pass, err := ask()
			typed = pass
			return pass, err
		}
	}
	if err := c.activate(ctx, a); err != nil {
		return nil, "", err
	}
	return c.cfg, typed, nil
}

// addApprover adds the settings at the end of the configuration, and returns what it then says. A text that would not be read as before is
// not written.
func addApprover(path, address, account string) (*config.Config, error) {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	text := string(old)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += fmt.Sprintf("approver: # phones connect through the SSH server (securl approver activate)\n  address: %q\n  user: %q\n", address, account)
	dir := filepath.Dir(path)
	err = config.ParseStrict([]byte(text))
	var cfg *config.Config
	if err == nil {
		cfg, err = config.Parse([]byte(text), dir)
	}
	if err != nil || cfg.Approver.Address != address {
		return nil, fmt.Errorf("the approver settings cannot be added to %s: add them by hand (%v)", path, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return cfg, appendTo(path, text[len(old):])
}

// addKey adds a line to authorized_keys, once. The same key in another line may be one without the restrictions, so that is an error.
func addKey(path, line string) error {
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return err
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for l := range strings.Lines(string(old)) {
		l = strings.TrimSpace(l)
		if l == line {
			return nil
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil && string(k.Marshal()) == string(want.Marshal()) {
			return fmt.Errorf("%s has the relay key in another line: take that line out", path)
		}
	}
	if len(old) > 0 && old[len(old)-1] != '\n' {
		line = "\n" + line
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return appendTo(path, line+"\n")
}

func appendTo(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}
