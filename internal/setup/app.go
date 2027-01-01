package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/proxyurl"
	"rsc.io/qr"
)

// App is setup as the desktop app calls it: JSON in, JSON out. The key of the bot stays here: the app sees it only in the code of
// its own pairing, as a device does, and everything else it may see.
type App struct {
	HTTP   *http.Client
	Files  string // what the app brings (see Session.Files)
	Binary string
	Run    Runner
	Window func(ctx context.Context, title, script string) error
	Config string // the ssh configuration of the person
	Mine   string // the configuration of securl on this computer

	mu       sync.Mutex
	settings *Settings
	stop     context.CancelFunc
	events   []Event
	picture  []byte // the code, as a PNG
	running  bool
	failed   string
}

type appIn struct {
	Method   string   `json:"method"`
	Site     string   `json:"site"`
	Email    string   `json:"email"`
	Password string   `json:"password"`
	Key      string   `json:"key"`
	UserID   int64    `json:"user_id"`
	Channel  string   `json:"channel"`
	Host     string   `json:"host"`
	Package  string   `json:"package"`
	Remote   bool     `json:"remote"` // the package is a file of the host
	Machines []Choice `json:"machines"`
	After    int      `json:"after"`
	Own      bool     `json:"own"`    // go on with what this computer is set up with
	Rounds   []string `json:"rounds"` // what is paired: "phone", "app"
	Proxy    string   `json:"proxy"`  // how the app itself reaches Zulip
}

type appOut struct {
	Error    string   `json:"error,omitempty"`
	AskAdmin bool     `json:"ask_admin,omitempty"` // the person can still give a bot that an administrator made
	Hosts    []string `json:"hosts,omitempty"`
	Packages []string `json:"packages,omitempty"`
	Email    string   `json:"email,omitempty"`
	Channel  string   `json:"channel,omitempty"`
	Site     string   `json:"site,omitempty"`
	Target   *Target  `json:"target,omitempty"`
	Plan     []string `json:"plan,omitempty"`
	Events   []Event  `json:"events,omitempty"`
	Picture  []byte   `json:"picture,omitempty"`
	Running  bool     `json:"running,omitempty"`
}

// Handles says whether a method is one of setup.
func Handles(in []byte) bool {
	var x appIn
	return json.Unmarshal(in, &x) == nil && strings.HasPrefix(x.Method, "setup.")
}

// Call runs one method.
func (a *App) Call(in []byte) []byte {
	var x appIn
	var out appOut
	err := json.Unmarshal(in, &x)
	if err == nil {
		out, err = a.call(x)
	}
	if err != nil {
		var ask *AskAdmin
		out = appOut{Error: err.Error(), AskAdmin: errors.As(err, &ask)}
	}
	b, _ := json.Marshal(out)
	return b
}

func (a *App) call(x appIn) (appOut, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch x.Method {
	case "setup.connect":
		hc, err := a.client(x.Proxy)
		if err != nil {
			return appOut{}, err
		}
		s, err := Connect(ctx, x.Site, x.Email, x.Password, hc)
		if err != nil {
			return appOut{}, err
		}
		return a.keep(s), nil
	case "setup.bot":
		s := Settings{Site: strings.TrimRight(strings.TrimSpace(x.Site), "/"), Email: strings.TrimSpace(x.Email), Key: strings.TrimSpace(x.Key), UserID: x.UserID, Channel: strings.TrimSpace(x.Channel)}
		hc, err := a.client(x.Proxy)
		if err != nil {
			return appOut{}, err
		}
		if err := Check(ctx, s, hc); err != nil {
			return appOut{}, err
		}
		return a.keep(s), nil
	case "setup.own":
		site, email := Own(a.Mine)
		return appOut{Site: site, Email: email}, nil
	case "setup.hosts":
		return appOut{Hosts: Hosts(a.Config)}, nil
	case "setup.packages":
		if err := ValidHost(x.Host); err != nil {
			return appOut{}, err
		}
		found, err := Packages(ctx, a.Run, x.Host)
		return appOut{Packages: found}, err
	case "setup.probe":
		if err := ValidHost(x.Host); err != nil {
			return appOut{}, err
		}
		t, err := Probe(ctx, a.Run, x.Host)
		if err != nil {
			return appOut{}, err
		}
		plan, err := t.Plan(x.Package)
		if err != nil {
			return appOut{Target: &t, Error: err.Error()}, nil
		}
		if x.Remote && x.Package != "" {
			version, err := inspect(ctx, a.Run, t, x.Package)
			if err != nil {
				return appOut{Target: &t, Error: err.Error()}, nil
			}
			plan[0] = "install securl " + version + " from " + x.Package + " on " + x.Host + " with sudo, which asks you in the terminal window"
		}
		return appOut{Target: &t, Plan: plan}, nil
	case "setup.start":
		return appOut{Running: true}, a.start(x.Machines, x.Own, x.Rounds...)
	case "setup.events":
		return a.since(x.After), nil
	case "setup.stop":
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.stop != nil {
			a.stop()
		}
		return appOut{}, nil
	}
	return appOut{}, fmt.Errorf("unknown method %q", x.Method)
}

func (a *App) client(proxy string) (*http.Client, error) {
	if a.HTTP != nil {
		return a.HTTP, nil
	}
	hc, err := proxyurl.Client(proxy)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	return hc, nil
}

func (a *App) keep(s Settings) appOut {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings = &s
	return appOut{Email: s.Email, Channel: s.Channel}
}

func (a *App) start(machines []Choice, own bool, pair ...string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.settings == nil && !own:
		return errors.New("connect to Zulip first")
	case a.running:
		return errors.New("a setup is running already")
	}
	for i, k := range pair {
		if k != phoneRound && k != appRound || slices.Contains(pair[:i], k) {
			return fmt.Errorf("%q cannot be paired", k)
		}
	}
	seen := map[string]bool{}
	for i, m := range machines {
		if seen[m.Host] {
			return fmt.Errorf("%s was chosen twice", m.Host)
		}
		seen[m.Host] = true
		if _, err := proxyurl.Parse(m.Proxy); err != nil {
			name := m.Host
			if name == "" {
				name = "this computer"
			}
			return fmt.Errorf("the proxy of %s: %w", name, err)
		}
		if i > 0 {
			if err := ValidHost(m.Host); err != nil {
				return err
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.stop, a.events, a.picture, a.failed, a.running = cancel, nil, nil, "", true
	var settings Settings
	if !own {
		settings = *a.settings
	}
	s := Session{Settings: settings, Own: own, Rounds: pair, Files: a.Files, Run: a.Run, Window: a.Window, Binary: a.Binary, Peer: peerCheck, HTTP: a.HTTP}
	go func() {
		defer cancel()
		err := s.Start(ctx, machines, a.note)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.running, a.picture = false, nil
		if err != nil {
			a.failed = err.Error()
		}
	}()
	return nil
}

// note keeps what happened for the app to fetch. The code is kept as a picture only, and only while it is needed.
func (a *App) note(e Event) {
	var png []byte
	if e.Step == "code" {
		if c, err := qr.Encode(e.Text, qr.L); err == nil {
			c.Scale = 6
			png = c.PNG()
		}
		e.Text = ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	switch e.Step {
	case "code":
		a.picture = png
	case "digits", "appcode":
		a.picture = nil
	}
}

func (a *App) since(n int) appOut {
	a.mu.Lock()
	defer a.mu.Unlock()
	return appOut{Events: a.events[min(max(n, 0), len(a.events)):], Picture: a.picture, Running: a.running, Error: a.failed}
}

// Desktop is the App of the program that runs: what it brings is beside it, in its bundle.
func Desktop() *App {
	a := &App{Run: SSH, Window: Window, Binary: "/usr/local/bin/securl", Mine: config.DefaultPath()}
	if exe, err := os.Executable(); err == nil {
		a.Files = filepath.Join(filepath.Dir(exe), "..", "Resources", "setup")
	}
	if home, err := os.UserHomeDir(); err == nil {
		a.Config = filepath.Join(home, ".ssh", "config")
	}
	return a
}
