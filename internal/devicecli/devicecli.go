// Package devicecli implements `securl device`: registering the approver app, listing devices and removing them.
package devicecli

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/devicehub"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/vault"
	"github.com/LeafAI/securl/internal/zulip"
)

// Env is what the commands need from their surroundings.
type Env struct {
	Config   *config.Config
	Vault    *vault.Vault
	Host     string
	Out, Err io.Writer
	Secret   func() (string, error) // reads the passphrase on a terminal; nil without one
	Confirm  func(question string) bool
	Audit    func(event, id string)
	HTTP     *http.Client  // a test's
	Every    time.Duration // how often the channel is read (default 2 s)
}

const usage = `usage: securl device <command>

  add [--channel <channel>] [--text]   show a code for the Securl Approver app to scan, and register that device
  list                                 the registered devices
  remove <id>                          forget a device

Each asks for the vault passphrase on the terminal. While a device is registered, requests go to the devices and no link is sent.

The first "add" also chooses the Zulip channel, a private one that the bot of zulip_links is subscribed to (default: that of
zulip_links.answers). For two bots and two channels, also give --app-email, --app-key-file and --answers-channel.
--text also prints the code as text, for an app on a computer. Whoever sees the code sees the key of the app's bot.`

// Run executes one command and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(env.Err, usage)
		return 2
	}
	run, ok := map[string]func(context.Context, []string, *Env) error{"add": add, "list": list, "remove": remove}[args[0]]
	if !ok {
		fmt.Fprintf(env.Err, "securl device: unknown command %q\n\n%s\n", args[0], usage)
		return 2
	}
	if env.Every <= 0 {
		env.Every = 2 * time.Second
	}
	if env.Audit == nil {
		env.Audit = func(string, string) {}
	}
	defer env.Vault.Lock()
	if err := run(ctx, args[1:], &env); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintf(env.Err, "securl device: %v\n", err)
		return 1
	}
	return 0
}

func (e *Env) open() (*devicehub.Registry, error) {
	if e.Secret == nil {
		return nil, errors.New("this needs a terminal: the vault passphrase is never read from a pipe")
	}
	fmt.Fprint(e.Err, "Vault passphrase: ")
	pass, err := e.Secret()
	fmt.Fprintln(e.Err)
	if err != nil {
		return nil, err
	}
	if err := e.Vault.Unlock(pass); err != nil {
		return nil, err
	}
	return devicehub.Load(e.Vault.GetCurrent)
}

func add(ctx context.Context, args []string, e *Env) error {
	fs := flag.NewFlagSet("device add", flag.ContinueOnError)
	fs.SetOutput(e.Err)
	channel := fs.String("channel", "", "private Zulip channel for requests (and answers)")
	answers := fs.String("answers-channel", "", "another channel for the answers")
	email := fs.String("app-email", "", "email of a second bot, for the app")
	keyFile := fs.String("app-key-file", "", "private file with the API key of that bot")
	text := fs.Bool("text", false, "also print the code as text")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	z := e.Config.ZulipLinks
	if z == nil {
		return errors.New("devices are reached through Zulip: configure zulip_links first")
	}
	reg, err := e.open()
	if err != nil {
		return err
	}
	if reg == nil {
		reg = devicehub.New()
	}
	key, err := notify.LinkBotKey(*z, e.Vault.Get)
	if err != nil {
		return err
	}
	if *channel == "" && reg.Channel.Requests != "" {
		*channel, *answers = channelOf(reg.Channel.Requests), channelOf(reg.Channel.Answers)
	}
	if *channel == "" && z.Answers != nil {
		*channel = z.Answers.Channel
	}
	if *channel == "" {
		return errors.New("give the private Zulip channel with --channel")
	}
	if *answers == "" {
		*answers = *channel
	}
	next := device.Channel{Type: "zulip", Site: z.Site, Email: z.Email, Key: key,
		Requests: *channel + "/securl requests", Answers: *answers + "/securl answers"}
	if reg.Active() && (next.Requests != reg.Channel.Requests || next.Answers != reg.Channel.Answers) {
		return errors.New("the registered devices use other channels: remove them first")
	}
	reg.Channel, reg.Mention = next, z.UserID
	forApp := next
	if (*email == "") != (*keyFile == "") {
		return errors.New("--app-email and --app-key-file belong together")
	}
	if *email != "" {
		if forApp.Key, err = notify.ReadBotKey("--app-key-file", *keyFile); err != nil {
			return err
		}
		forApp.Email = *email
	}
	d, err := pair(ctx, e, reg, forApp, *text)
	if err != nil {
		return err
	}
	// Read again: another `device` command may have changed the list while the person was busy with the phone.
	now, err := devicehub.Load(e.Vault.GetCurrent)
	if err != nil {
		return err
	}
	if now != nil {
		reg.Seed, reg.Devices = now.Seed, now.Devices
	}
	if err := reg.With(d).Save(e.Vault); err != nil {
		return err
	}
	e.Audit("device_added", d.ID)
	fmt.Fprintf(e.Out, "Registered %q (%s). Requests now go to the app, and securl sends no link any more.\n", d.Name, d.ID)
	return nil
}

func channelOf(place string) string {
	if i := strings.LastIndexByte(place, '/'); i > 0 {
		return place[:i]
	}
	return ""
}

func pair(ctx context.Context, e *Env, reg *devicehub.Registry, forApp device.Channel, text bool) (device.Device, error) {
	var none device.Device
	c, err := device.NewComputer(reg.Seed)
	if err != nil {
		return none, err
	}
	ch, err := devicechannel.Open(reg.Channel, devicechannel.Computer, e.HTTP)
	if err != nil {
		return none, err
	}
	old, err := ch.Read(ctx, 0)
	if err != nil {
		return none, explain(err)
	}
	var after int64
	if len(old) > 0 {
		after = old[len(old)-1].ID
	}
	o := device.Offer{Computer: c.Public(), Host: e.Host, Secret: make([]byte, 32), Expires: time.Now().Add(device.OfferTTL).Unix(), Channel: forApp}
	rand.Read(o.Secret)
	picture, err := drawQR(o.Code())
	if err != nil {
		return none, err
	}
	fmt.Fprintf(e.Err, "%s\nScan this with the Securl Approver app within %.0f minutes. It holds the key of the app's bot: let nobody photograph it.\n", picture, device.OfferTTL.Minutes())
	if text {
		fmt.Fprintf(e.Err, "\nOr paste this into the app:\n%s\n", o.Code())
	}
	ctx, cancel := context.WithTimeout(ctx, device.OfferTTL)
	defer cancel()
	var j device.Joined
	devicechannel.Follow(ctx, ch, after, e.Every, func(m devicechannel.Message) bool {
		got, err := c.Join(o, m.Text, time.Now())
		if err != nil {
			return false
		}
		j = got
		ch.Remove(ctx, m.ID)
		return true
	}, func(err error) {
		if err != nil {
			fmt.Fprintf(e.Err, "securl device: %v; trying again\n", explain(err))
		}
	})
	if j.Digits == "" {
		return none, errors.New("no device answered; nothing was registered")
	}
	if _, err := ch.Send(ctx, j.Welcome); err != nil {
		return none, explain(err)
	}
	fmt.Fprintf(e.Err, "\nThe device %q answered. The app must show these digits:\n\n    %s %s\n\n", j.Device.Name, j.Digits[:3], j.Digits[3:])
	if e.Confirm == nil || !e.Confirm("Does it show exactly these? [y/N] ") {
		return none, errors.New("not confirmed; nothing was registered. If the digits were different, somebody else used the code: make a new key for the bot")
	}
	return j.Device, nil
}

func explain(err error) error {
	switch {
	case errors.Is(err, zulip.ErrBadKey):
		return fmt.Errorf("Zulip does not accept the bot's key: %w", err)
	case errors.Is(err, zulip.ErrRefused):
		return fmt.Errorf("Zulip refused the request: %w", err)
	}
	return err
}

func list(_ context.Context, _ []string, e *Env) error {
	reg, err := e.open()
	if err != nil {
		return err
	}
	if !reg.Active() {
		fmt.Fprintln(e.Out, "no device is registered: requests are sent as links")
		return nil
	}
	for _, d := range reg.Devices {
		fmt.Fprintf(e.Out, "%s  %s  %s\n", d.ID, d.Paired.Local().Format("2006-01-02 15:04"), d.Name)
	}
	return nil
}

func remove(_ context.Context, args []string, e *Env) error {
	if len(args) != 1 {
		return errors.New("give the id of one device (see `securl device list`)")
	}
	reg, err := e.open()
	if err != nil {
		return err
	}
	if reg == nil {
		return errors.New("no device is registered")
	}
	next, ok := reg.Without(args[0])
	if !ok {
		return fmt.Errorf("there is no device %q", args[0])
	}
	if err := next.Save(e.Vault); err != nil {
		return err
	}
	e.Audit("device_removed", args[0])
	fmt.Fprintf(e.Out, "Removed %s. If it was lost, also make a new key for its bot in Zulip.\n", args[0])
	if !next.Active() {
		fmt.Fprintln(e.Out, "It was the last device: requests are sent as links again.")
	}
	return nil
}

// drawQR draws a code with two rows of modules in each line, dark on light whatever the colours of the terminal.
func drawQR(text string) (string, error) {
	c, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", fmt.Errorf("making the code: %w", err)
	}
	const border = 3
	dark := func(x, y int) bool { return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y) }
	var b strings.Builder
	for y := -border; y < c.Size+border; y += 2 {
		b.WriteString("\x1b[30;107m")
		for x := -border; x < c.Size+border; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String(), nil
}
