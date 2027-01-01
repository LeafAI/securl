package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicehub"
)

// configured is a machine that somebody set up by hand: its bot is in the configuration, the key in the vault, and no device yet.
func configured(t *testing.T, chat *chatfake.Server, channel string) (*box, string) {
	t.Helper()
	b := newBox(t, "mac", chat)
	text := "# mine\nzulip_links:\n  site: " + joinSettings.Site + "\n  email: " + joinSettings.Email + "\n  user_id: 7\n"
	if channel != "" {
		text += "  answers:\n    channel: " + channel + "\n"
	}
	if err := os.WriteFile(b.ConfigPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(b.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	v := cheap(cfg.Vault.Dir)
	if err := v.Init(joinPass); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(config.ZulipLinkKeyName, []byte(newBotKey)); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	b.Start = func(context.Context, string) error { return errors.New("the daemon of this machine was restarted") }
	b.Open = func(_ context.Context, pass string) error { b.started = pass; return nil }
	return b, text
}

func TestMachinesAreAddedWithWhatThisComputerHas(t *testing.T) {
	chat := &chatfake.Server{}
	mac, before := configured(t, chat, "securl-abc")
	if site, email := Own(mac.ConfigPath); site != joinSettings.Site || email != joinSettings.Email {
		t.Errorf("%q %q", site, email)
	}
	first, second := newBox(t, "server", chat), newBox(t, "build", chat)
	for i, added := range []*box{first, second} {
		err, joins := runOwn(t, chat, nil, func(Progress) {}, mac, added)
		if err != nil || errors.Join(joins...) != nil {
			t.Fatalf("%d: %v, %v", i, err, joins)
		}
		here, _ := mac.registry(t)
		there, cfg := added.registry(t)
		if len(here.Devices) != 1 || len(there.Devices) != 1 || here.Devices[0].ID != there.Devices[0].ID {
			t.Errorf("%d: %d devices here and %d there: the phone was paired again and is one device", i, len(here.Devices), len(there.Devices))
		}
		if cfg.ZulipLinks.Email != joinSettings.Email || there.Channel.Requests != "securl-abc/securl requests" {
			t.Errorf("%+v %+v", cfg.ZulipLinks, there.Channel)
		}
	}
	if now, _ := os.ReadFile(mac.ConfigPath); string(now) != before {
		t.Errorf("the configuration of this computer changed:\n%s", now)
	}
	if mac.started != joinPass {
		t.Error("the vault of the daemon was not opened")
	}
}

func TestAnotherPhoneOfTheSameNameStays(t *testing.T) {
	chat := &chatfake.Server{}
	mac, _ := configured(t, chat, "securl-abc")
	mac.Confirm = func(q string) bool { return !strings.Contains(q, "registered already") }
	for range 2 {
		if err, joins := runOwn(t, chat, nil, func(Progress) {}, mac); err != nil || errors.Join(joins...) != nil {
			t.Fatalf("%v, %v", err, joins)
		}
	}
	if r, _ := mac.registry(t); len(r.Devices) != 2 {
		t.Errorf("%d devices", len(r.Devices))
	}
}

func TestWhyThisComputerCannotLendItsChannel(t *testing.T) {
	chat := &chatfake.Server{}
	mac, _ := configured(t, chat, "")
	if err, _ := runOwn(t, chat, nil, func(Progress) {}, mac); err == nil || !strings.Contains(err.Error(), "no private channel yet") {
		t.Error(err)
	}
	if site, _ := Own(newBox(t, "new", chat).ConfigPath); site != "" {
		t.Error("a machine without a configuration is not set up")
	}
	z := config.ZulipLinks{Site: joinSettings.Site, Email: joinSettings.Email, UserID: 7}
	two := devicehub.New()
	two.Channel = joinSettings.channel()
	two.Channel.Answers = "another/securl answers"
	if _, err := ownSettings(z, two, nil); err == nil || !strings.Contains(err.Error(), "another for answers") {
		t.Error(err)
	}
}

func TestTheAppPairsItsOwnComputerInTheSameSetup(t *testing.T) {
	chat := &chatfake.Server{}
	mac, _ := configured(t, chat, "securl-abc")
	mac.Confirm = func(q string) bool { return !strings.Contains(q, "registered already") }
	server := newBox(t, "server", chat)
	var mu sync.Mutex
	var seen []string
	err, joins := runBy(t, chat, func(conns []Conn, show func(Progress)) error {
		return GatherOwn(nil, conns, show, phoneRound, appRound)
	}, func(p Progress) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case p.Paired:
			seen = append(seen, "paired")
		case p.Code != "":
			seen = append(seen, fmt.Sprint("code ", p.App))
		}
	}, mac, server)
	if err != nil || errors.Join(joins...) != nil {
		t.Fatalf("%v, %v", err, joins)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(seen, ", "); got != "code false, code true, paired" {
		t.Error(got)
	}
	here, _ := mac.registry(t)
	there, _ := server.registry(t)
	if len(here.Devices) != 2 || len(there.Devices) != 2 {
		t.Errorf("%d and %d devices", len(here.Devices), len(there.Devices))
	}
	if err := (&App{}).start([]Choice{{}}, true, "app", "app"); err == nil {
		t.Error("two rounds of one kind")
	}
}
