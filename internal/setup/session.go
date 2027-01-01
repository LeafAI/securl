package setup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Choice is a machine that the person chose. The first of a session is always this computer, with Host "".
type Choice struct {
	Host    string `json:"host"`
	Package string `json:"package,omitempty"` // a package file to install instead of what the app brings
	Remote  bool   `json:"remote,omitempty"`  // Package is a file of that machine, and not of this computer
	Proxy   string `json:"proxy,omitempty"`   // how this machine reaches Zulip
}

// Session is one setup, as the app runs it.
type Session struct {
	Settings Settings
	Own      bool                                                  // go on with the channel that this computer has, instead of Settings
	Rounds   []string                                              // what is paired (see Gather)
	Files    string                                                // the directory of what the app brings: securl_macos.pkg, securl_linux_<arch>
	Run      Runner                                                // ssh
	Window   func(ctx context.Context, title, script string) error // opens a terminal window that runs a shell script
	Binary   string                                                // securl on this computer, once it is installed
	Peer     func(net.Conn) error                                  // refuses a connection of another user
	HTTP     *http.Client
	Wait     time.Duration // for the windows to answer (default 15 minutes: people type passphrases, and packages take time)
}

// Event is what the app shows while a session runs.
type Event struct {
	Step string `json:"step"` // installing, window, ready, code, digits, appcode, paired, done
	Host string `json:"host,omitempty"`
	Text string `json:"text,omitempty"` // the code, or the digits
}

// Start installs securl on the machines, opens a terminal window for each, and brings them together under one code.
func (s Session) Start(ctx context.Context, chosen []Choice, show func(Event)) error {
	if len(chosen) == 0 || chosen[0].Host != "" {
		return errors.New("this computer has to be the first machine")
	}
	if s.Wait <= 0 {
		s.Wait = 15 * time.Minute
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Unix sockets have short names, and $TMPDIR of a Mac is long.
	dir, err := os.MkdirTemp("/tmp", "securl-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	conns := make([]Conn, len(chosen))
	var wg sync.WaitGroup
	errs := make([]error, len(chosen))
	for i, c := range chosen {
		wg.Go(func() {
			conn, err := s.reach(ctx, filepath.Join(dir, fmt.Sprintf("%d.sock", i)), c, show)
			if err != nil {
				errs[i] = err
				cancel() // the other windows need not go on
				return
			}
			conns[i] = conn
		})
	}
	wg.Wait()
	defer func() {
		for _, c := range conns {
			if c != nil {
				c.(net.Conn).Close()
			}
		}
	}()
	for _, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		for _, c := range conns {
			c.(net.Conn).Close()
		}
	})
	defer stop()
	proxies := make([]string, len(chosen))
	for i, c := range chosen {
		proxies[i] = c.Proxy
	}
	gather := func(show func(Progress)) error { return Gather(s.Settings, proxies, conns, show, s.Rounds...) }
	if s.Own {
		gather = func(show func(Progress)) error { return GatherOwn(proxies, conns, show, s.Rounds...) }
	}
	return gather(func(p Progress) {
		switch {
		case p.Paired:
			show(Event{Step: "paired"})
		case p.App && p.Code != "":
			show(Event{Step: "appcode", Text: p.Code})
		case p.App: // the app shows the digits that it made itself
		case p.Code != "":
			show(Event{Step: "code", Text: p.Code})
		case p.Digits != "":
			show(Event{Step: "digits", Text: p.Digits})
		case p.Done:
			show(Event{Step: "done", Host: p.Host})
		case p.Ready:
			show(Event{Step: "ready", Host: p.Host})
		}
	})
}

// reach makes one machine ready and returns the connection of its `securl setup join`.
func (s Session) reach(ctx context.Context, sock string, c Choice, show func(Event)) (net.Conn, error) {
	show(Event{Step: "installing", Host: c.Host})
	script, title, err := s.prepare(ctx, sock, c)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	if err := s.Window(ctx, title, script); err != nil {
		return nil, fmt.Errorf("opening a terminal window: %w", err)
	}
	show(Event{Step: "window", Host: c.Host})
	l.(*net.UnixListener).SetDeadline(time.Now().Add(s.Wait))
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("the terminal window of %s did not go on in time", title)
		}
		if s.Peer != nil && s.Peer(conn) != nil {
			conn.Close()
			continue
		}
		return conn, nil
	}
}

// prepare installs what needs no password and returns what the terminal window runs. Nothing secret is in it.
func (s Session) prepare(ctx context.Context, sock string, c Choice) (script, title string, err error) {
	if c.Host == "" && c.Package == "" && s.Own {
		return "exec " + quote(s.Binary) + " setup join --socket " + quote(sock) + "\n", "this computer", nil
	}
	if c.Host == "" {
		pkg := c.Package
		if pkg == "" {
			pkg = filepath.Join(s.Files, "securl_macos.pkg")
		}
		if _, err := os.Stat(pkg); err != nil {
			return "", "", fmt.Errorf("the package for this Mac is missing: %w", err)
		}
		return "echo 'Installing securl on this Mac. macOS asks for the password of your account.'\n" +
			"sudo installer -pkg " + quote(pkg) + " -target / || exit 1\n" +
			"exec " + quote(s.Binary) + " setup join --socket " + quote(sock) + "\n", "this computer", nil
	}
	t, err := Probe(ctx, s.Run, c.Host)
	if err != nil {
		return "", "", err
	}
	if _, err := t.Plan(c.Package); err != nil {
		return "", "", err
	}
	if c.Remote {
		if _, err := inspect(ctx, s.Run, t, c.Package); err != nil {
			return "", "", err
		}
	}
	// The socket of this machine appears over there, in a directory that only its user can enter.
	b, err := s.Run(ctx, c.Host, `umask 077; mktemp -d /tmp/securl-setup-XXXXXX`, nil)
	remote := strings.TrimSpace(string(b))
	if err != nil || !remoteDir.MatchString(remote) {
		return "", "", fmt.Errorf("%s: no directory for the setup could be made", c.Host)
	}
	there := `"$HOME/.local/bin/securl"`
	first := ""
	if c.Package == "" {
		bin, err := os.ReadFile(filepath.Join(s.Files, "securl_linux_"+t.Arch))
		if err != nil {
			return "", "", fmt.Errorf("securl for %s is missing: %w", c.Host, err)
		}
		if err := Install(ctx, s.Run, t, bin); err != nil {
			return "", "", err
		}
	} else {
		file := remote + "/securl" + filepath.Ext(c.Package)
		copying, data := remoteFile(c.Package)+`; cp -- "$f" `+file, []byte(nil)
		if !c.Remote {
			copying = "cat > " + file
			if data, err = os.ReadFile(c.Package); err != nil {
				return "", "", err
			}
		}
		if _, err := s.Run(ctx, c.Host, copying, data); err != nil {
			return "", "", fmt.Errorf("copying the package: %w", err)
		}
		there = "/usr/bin/securl"
		first = "echo 'Installing the package with sudo.'; if command -v apt-get >/dev/null; then sudo apt-get install -y " + file +
			"; elif command -v dnf >/dev/null; then sudo dnf install -y " + file + "; else sudo rpm -U " + file + "; fi || exit 1; "
	}
	run := first + there + " setup join --socket " + remote + "/s; r=$?; rm -rf " + remote + "; exit $r"
	return "exec ssh -t -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -R " + quote(remote+"/s:"+sock) + " -- " + quote(c.Host) + " " + quote("sh -c "+quote(run)) + "\n",
		c.Host, nil
}
