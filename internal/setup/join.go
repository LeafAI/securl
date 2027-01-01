package setup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/configedit"
	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/vault"
)

// Every machine runs `securl setup join` in a terminal window, where its person types the passphrase of its vault. The desktop app talks to
// all of them: here over a socket, and elsewhere over ssh. The key of the bot goes only through these connections.

// message is one line between the app and a machine.
type message struct {
	Error    string        `json:"error,omitempty"`
	Settings *Settings     `json:"settings,omitempty"` // app: the channel to use; a machine that was asked for its own: that
	Own      bool          `json:"own,omitempty"`      // app: go on with the channel that this machine has
	Computer []byte        `json:"computer,omitempty"` // machine: its public key, when its vault is open
	Host     string        `json:"host,omitempty"`
	Lead     bool          `json:"lead,omitempty"` // app: show a code for these peers
	Peers    []device.Peer `json:"peers,omitempty"`
	Code     string        `json:"code,omitempty"`   // lead: its code; app to a peer: the code of the lead
	Digits   string        `json:"digits,omitempty"` // lead: what both screens show
	Grant    *device.Grant `json:"grant,omitempty"`  // lead: the person confirmed; app to a peer: that
	Done     bool          `json:"done,omitempty"`   // machine: everything is in place and a test request was answered
	Rounds   []string      `json:"rounds,omitempty"` // app: what is paired, one code each (none: a phone)
}

// Conn is a connection between the app and a machine.
type Conn = io.ReadWriter

const maxLine = 64 << 10

// wire sends and receives messages. Receiving ends with ctx when the connection is closed by its owner.
type wire struct {
	mu sync.Mutex
	w  io.Writer
	r  *bufio.Scanner
}

func newWire(c io.ReadWriter) *wire {
	r := bufio.NewScanner(c)
	r.Buffer(make([]byte, 4096), maxLine)
	return &wire{w: c, r: r}
}

func (c *wire) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

// tryToSay tells the other side why this one stops. The other side may have stopped reading, so it waits only a moment.
func (c *wire) tryToSay(why string) {
	said := make(chan struct{})
	go func() { c.send(message{Error: why}); close(said) }()
	select {
	case <-said:
	case <-time.After(partingWait):
	}
}

// partingWait bounds the last words of a side that stops.
const partingWait = 2 * time.Second

func (c *wire) next() (message, error) {
	var m message
	if !c.r.Scan() {
		if err := c.r.Err(); err != nil {
			return m, fmt.Errorf("the connection broke: %w", err)
		}
		return m, errors.New("the other side closed the connection")
	}
	if json.Unmarshal(c.r.Bytes(), &m) != nil {
		return m, errors.New("the other side does not speak securl's setup")
	}
	if m.Error != "" {
		return m, errors.New(m.Error)
	}
	return m, nil
}

// Machine is what Join needs of the machine it runs on.
type Machine struct {
	ConfigPath string
	Host       string
	Say        io.Writer                                          // the terminal
	Passphrase func(label string) (string, error)                 // without echo
	Confirm    func(question string) bool                         // y or not
	Start      func(ctx context.Context, passphrase string) error // starts the daemon anew and opens its vault
	Open       func(ctx context.Context, passphrase string) error // opens the vault of the daemon as it runs
	HTTP       *http.Client
	Every      time.Duration
	TestTTL    time.Duration
	Vault      func(dir string) *vault.Vault // a test's cheaper one
}

// Join is a machine's side, in its terminal window.
func (m Machine) Join(ctx context.Context, conn io.ReadWriter) error {
	w := newWire(conn)
	err := m.join(ctx, w)
	if err != nil {
		w.tryToSay(m.Host + ": " + err.Error())
	}
	return err
}

func (m Machine) say(format string, a ...any) { fmt.Fprintf(m.Say, format+"\n", a...) }

func (m Machine) join(ctx context.Context, w *wire) error {
	first, err := w.next()
	if err != nil {
		return err
	}
	if first.Own {
		return m.joinWithOwn(ctx, w)
	}
	if first.Settings == nil {
		return errors.New(noSettings)
	}
	s := *first.Settings
	if err := s.Validate(); err != nil {
		return err
	}
	ed, err := m.configure(s)
	if err != nil {
		return err
	}
	if m.HTTP == nil {
		proxy, _, err := ed.Get("zulip_links.proxy") // from the app, or one that this machine has already
		if err != nil {
			return err
		}
		if m.HTTP, err = proxyurl.Client(proxy); err != nil {
			return fmt.Errorf("zulip_links.proxy: %w", err)
		}
	}
	cfg, err := config.Load(m.ConfigPath)
	if err != nil {
		return err
	}
	open := vault.New
	if m.Vault != nil {
		open = m.Vault
	}
	v := open(cfg.Vault.Dir)
	defer v.Lock()
	pass, err := m.unlock(v)
	if err != nil {
		return err
	}
	reg, err := devicehub.Load(v.GetCurrent)
	if err != nil {
		return err
	}
	if reg == nil {
		reg = devicehub.New()
	}
	ch := s.channel()
	if reg.Active() && (reg.Channel.Site != ch.Site || reg.Channel.Requests != ch.Requests) {
		return errors.New("its registered devices use another channel: remove them first with `securl device remove`")
	}
	reg.Channel, reg.Mention = ch, s.UserID
	c, err := device.NewComputer(reg.Seed)
	if err != nil {
		return err
	}
	if err := w.send(message{Computer: c.Public(), Host: m.Host}); err != nil {
		return err
	}
	m.say("The vault is open. Waiting for the other machines and your phone...")

	next, err := w.next()
	if err != nil {
		return err
	}
	devices, err := m.pairAll(ctx, w, c, reg, next)
	if err != nil {
		return err
	}
	// Everything is written only now: a setup that was given up changes nothing.
	if err := v.Put(config.ZulipLinkKeyName, []byte(s.Key)); err != nil {
		return err
	}
	for _, d := range devices {
		reg, _ = reg.Without(d.ID)
		reg = reg.With(d)
	}
	if reg.Save(v) != nil {
		return errors.New("the device could not be saved in the vault")
	}
	if err := m.keepCopy(); err != nil {
		return fmt.Errorf("copying the old configuration: %w", err)
	}
	if err := ed.Save(); err != nil {
		return err
	}
	m.say("%s registered. Starting securl...", names(devices))
	if err := m.Start(ctx, pass); err != nil {
		return fmt.Errorf("starting the daemon: %w", err)
	}
	return m.try(ctx, w, reg)
}

// try sends a test request to the devices, which ends the setup of this machine.
func (m Machine) try(ctx context.Context, w *wire, reg *devicehub.Registry) error {
	m.say("Sent a test request: approve it on your phone, or in the app on this Mac.")
	asker := devicehub.Asker{Registry: reg, HTTP: m.HTTP, Every: m.Every}
	if _, _, err := asker.Ask(ctx, device.Request{Host: m.Host, Title: "Test of " + m.Host, Mode: "test", Round: 1,
		Detail: "securl is set up on this machine. Approving or rejecting this changes nothing."}, m.TestTTL); err != nil {
		return fmt.Errorf("the test request was not answered (everything else is in place): %w", err)
	}
	m.say("Done. securl is ready on %s.", m.Host)
	return w.send(message{Done: true})
}

func (s Settings) channel() device.Channel {
	return device.Channel{Type: "zulip", Site: s.Site, Email: s.Email, Key: s.Key, Requests: s.Channel + "/securl requests", Answers: s.Channel + "/securl answers"}
}

// configure prepares the configuration without saving it. Another Zulip bot in it is replaced only when the person agrees.
func (m Machine) configure(s Settings) (*configedit.Editor, error) {
	ed, err := configedit.Open(m.ConfigPath)
	if err != nil {
		return nil, err
	}
	old, had, err := ed.Get("zulip_links.email")
	if err != nil {
		return nil, err
	}
	another := had && old != s.Email
	if another {
		for _, k := range []string{"zulip_links.answers.channel", "zulip_links.answers.api_key_file"} {
			if _, err := ed.Unset(k); err != nil {
				return nil, err
			}
		}
	}
	// A key file goes before the vault, and the key is in the vault from now on.
	if _, err := ed.Unset("zulip_links.api_key_file"); err != nil {
		return nil, err
	}
	for _, kv := range [][2]string{{"zulip_links.site", s.Site}, {"zulip_links.email", s.Email}, {"zulip_links.user_id", fmt.Sprint(s.UserID)}} {
		if err := ed.Set(kv[0], kv[1]); err != nil {
			return nil, err
		}
	}
	if s.Proxy != "" {
		if err := ed.Set("zulip_links.proxy", s.Proxy); err != nil {
			return nil, err
		}
	}
	before, err := os.ReadFile(m.ConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		if err := ed.Set("vault.idle_lock", "30m"); err != nil { // a new machine; one that is configured keeps its own choice
			return nil, err
		}
		return ed, ed.Validate()
	}
	if err != nil {
		return nil, err
	}
	after, err := ed.Bytes()
	if err != nil {
		return nil, err
	}
	if diff := changed(string(before), string(after)); len(diff) > 0 {
		m.say("These lines of %s will change, and no others:\n", m.ConfigPath)
		for _, l := range diff {
			m.say("    %s", proxyurl.Hide(l))
		}
		m.say("")
	}
	if another && !m.Confirm(fmt.Sprintf("This machine already uses the Zulip bot %s. Use %s instead? The old configuration is kept as a copy. [y/N] ", old, s.Email)) {
		return nil, errors.New("the person kept the present Zulip bot")
	}
	return ed, ed.Validate()
}

// changed lists the lines that go, with "-", and the lines that come, with "+".
func changed(before, after string) []string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	common := make([][]int, len(a)+1) // how many lines the rests have in common
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if common[i][j] = max(common[i+1][j], common[i][j+1]); a[i] == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j == len(b) || i < len(a) && common[i+1][j] >= common[i][j+1]:
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	return out
}

// keepCopy copies the configuration under a name that no later command writes to. The copy beside it, .bak, is replaced by every change.
func (m Machine) keepCopy() error {
	b, err := os.ReadFile(m.ConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	name := m.ConfigPath + ".before-setup-" + time.Now().Format("20060102-150405")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		return err
	}
	m.say("The old configuration is in %s", name)
	return nil
}

const tries = 3

// unlock opens the vault of this machine, or makes it.
func (m Machine) unlock(v *vault.Vault) (string, error) {
	if v.State() != vault.NotInitialized {
		for range tries {
			pass, err := m.Passphrase("Vault passphrase of " + m.Host)
			if err != nil {
				return "", err
			}
			if err = v.Unlock(pass); err == nil {
				return pass, nil
			}
			if !errors.Is(err, vault.ErrWrongPassphrase) {
				return "", err
			}
			m.say("That is not the passphrase.")
		}
		return "", vault.ErrWrongPassphrase
	}
	m.say("Choose a passphrase for the vault of %s: at least %d characters, for example a sentence. It cannot be recovered.", m.Host, vault.MinPassphraseRunes)
	for range tries {
		pass, err := m.Passphrase("New vault passphrase")
		if err != nil {
			return "", err
		}
		if err := vault.CheckPassphrase(pass); err != nil {
			m.say("%v", err)
			continue
		}
		again, err := m.Passphrase("Repeat it")
		if err != nil {
			return "", err
		}
		if again != pass {
			m.say("The two differ.")
			continue
		}
		return pass, v.Init(pass)
	}
	return "", errors.New("no passphrase was chosen")
}

// appRound is a code that the desktop app pairs itself with. The other kind is shown to a phone.
const appRound, phoneRound = "app", "phone"

func rounds(r []string) []string {
	if len(r) == 0 {
		return []string{phoneRound}
	}
	return r
}

func names(devices []device.Device) string {
	var n []string
	for _, d := range devices {
		n = append(n, fmt.Sprintf("%q", d.Name))
	}
	if len(n) == 1 {
		return n[0] + " is"
	}
	return strings.Join(n, " and ") + " are"
}

// pairAll takes part in the pairing of every device of this setup. The first machine shows the codes, and the others follow it.
func (m Machine) pairAll(ctx context.Context, w *wire, c *device.Computer, reg *devicehub.Registry, next message) ([]device.Device, error) {
	var out []device.Device
	lead := next.Lead
	for i, kind := range rounds(next.Rounds) {
		var d device.Device
		var err error
		if lead {
			d, err = m.lead(ctx, w, c, reg, next.Peers, kind)
		} else {
			if i > 0 {
				if next, err = w.next(); err != nil {
					return nil, err
				}
			}
			d, err = m.follow(w, c, next)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func (m Machine) lead(ctx context.Context, w *wire, c *device.Computer, reg *devicehub.Registry, peers []device.Peer, kind string) (device.Device, error) {
	p := devicehub.Pairing{Registry: reg, ForApp: reg.Channel, Host: m.Host, Peers: peers, HTTP: m.HTTP, Every: m.Every,
		Show: func(o device.Offer) error {
			if kind == appRound {
				m.say("The desktop app is pairing this computer...")
			} else {
				m.say("Scan the code in the desktop app with your phone.")
			}
			return w.send(message{Code: o.Code()})
		},
		Trouble: func(err error) { m.say("%v; trying again", err) }}
	o, j, err := p.Run(ctx)
	if err != nil {
		return device.Device{}, err
	}
	if err := w.send(message{Digits: j.Digits}); err != nil {
		return device.Device{}, err
	}
	m.say("\n%q answered. It must show these digits:\n\n    %s %s\n", j.Device.Name, j.Digits[:3], j.Digits[3:])
	if !m.Confirm("Does it show exactly these? [y/N] ") {
		return device.Device{}, errors.New("the digits were not confirmed, so nothing was set up. If they differed, somebody else used the code: start again with a new bot")
	}
	g, err := c.Grant(o, j.Device)
	if err != nil {
		return device.Device{}, err
	}
	return j.Device, w.send(message{Grant: &g})
}

func (m Machine) follow(w *wire, c *device.Computer, next message) (device.Device, error) {
	o, err := device.ParseOffer(next.Code, time.Now())
	if err != nil {
		return device.Device{}, err
	}
	m.say("The pairing is confirmed in the window of %q.", o.Host)
	got, err := w.next()
	if err != nil {
		return device.Device{}, err
	}
	if got.Grant == nil {
		return device.Device{}, errors.New("no device was granted")
	}
	return c.Accept(o, *got.Grant, time.Now())
}

// Progress is what the app shows while the machines join.
type Progress struct {
	Host   string // a machine whose vault is open, or that is done
	Ready  bool
	Done   bool
	Code   string // to show as a QR code
	Digits string
	App    bool // the code and the digits are for the desktop app itself
	Paired bool // the person confirmed the digits of the app
}

// Gather is the app's side: it brings the machines together under one code. The first connection is of this computer, whose window asks
// the person to compare the digits. proxies has the proxy of each machine that needs one, in the same order. The caller closes the connections, which also ends a Gather that waits.
func Gather(s Settings, proxies []string, conns []Conn, show func(Progress), pair ...string) error {
	return gather(&s, proxies, conns, show, pair)
}

// GatherOwn is Gather with the channel that this computer has already. Its person types the passphrase of its vault, and no account.
func GatherOwn(proxies []string, conns []Conn, show func(Progress), pair ...string) error {
	return gather(nil, proxies, conns, show, pair)
}

func gather(s *Settings, proxies []string, conns []Conn, show func(Progress), pair []string) error {
	if len(conns) == 0 || len(conns) > device.MaxPeers+1 {
		return fmt.Errorf("choose between 1 and %d machines", device.MaxPeers+1)
	}
	wires := make([]*wire, len(conns))
	hosts := make([]device.Peer, len(conns))
	var mu sync.Mutex
	tell := func(p Progress) { mu.Lock(); defer mu.Unlock(); show(p) }
	abort := func(err error) error {
		var wg sync.WaitGroup
		for _, w := range wires {
			wg.Go(func() { w.tryToSay("setup was stopped: " + err.Error()) })
		}
		wg.Wait()
		return err
	}
	each := func(fn func(i int, w *wire) error) error {
		errs := make(chan error, len(wires))
		for i, w := range wires {
			go func() { errs <- fn(i, w) }()
		}
		for range wires {
			if err := <-errs; err != nil {
				return err
			}
		}
		return nil
	}
	for i, c := range conns {
		wires[i] = newWire(c)
	}
	own := s == nil
	if own {
		if err := wires[0].send(message{Own: true}); err != nil {
			return abort(err)
		}
		m, err := wires[0].next()
		if err != nil && strings.Contains(err.Error(), noSettings) {
			err = errors.New("securl on this computer is older than this app: choose its new package")
		}
		if err == nil && (m.Settings == nil || len(m.Computer) == 0) {
			err = errors.New("this computer did not say what it uses")
		}
		if err != nil {
			return abort(err)
		}
		s, hosts[0] = m.Settings, device.Peer{Computer: m.Computer, Host: m.Host}
		tell(Progress{Host: m.Host, Ready: true})
	}
	if err := each(func(i int, w *wire) error {
		if i == 0 && own { // it came first, with its own channel
			return nil
		}
		mine := *s
		mine.Proxy = ""
		if i < len(proxies) {
			mine.Proxy = proxies[i]
		}
		if err := w.send(message{Settings: &mine}); err != nil {
			return err
		}
		m, err := w.next()
		if err != nil {
			return err
		}
		if len(m.Computer) == 0 {
			return errors.New("a machine did not say who it is")
		}
		hosts[i] = device.Peer{Computer: m.Computer, Host: m.Host}
		tell(Progress{Host: m.Host, Ready: true})
		return nil
	}); err != nil {
		return abort(err)
	}
	lead := wires[0]
	pair = rounds(pair)
	if err := lead.send(message{Lead: true, Peers: hosts[1:], Rounds: pair}); err != nil {
		return abort(err)
	}
	for _, kind := range pair {
		app := kind == appRound
		code, err := lead.next()
		if err == nil && code.Code == "" {
			err = errors.New("securl on this computer is older than this app: choose its new package")
		}
		if err != nil {
			return abort(err)
		}
		tell(Progress{Code: code.Code, App: app})
		for _, w := range wires[1:] {
			if err := w.send(message{Code: code.Code, Rounds: pair}); err != nil {
				return abort(err)
			}
		}
		digits, err := lead.next()
		if err != nil {
			return abort(err)
		}
		tell(Progress{Digits: digits.Digits, App: app})
		grant, err := lead.next()
		if err != nil {
			return abort(err)
		}
		for _, w := range wires[1:] {
			if err := w.send(message{Grant: grant.Grant}); err != nil {
				return abort(err)
			}
		}
		if app {
			tell(Progress{Paired: true})
		}
	}
	return each(func(i int, w *wire) error {
		m, err := w.next()
		if err != nil {
			return err
		}
		if !m.Done {
			return fmt.Errorf("%s did not finish", hosts[i].Host)
		}
		tell(Progress{Host: hosts[i].Host, Done: true})
		return nil
	})
}
