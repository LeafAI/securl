package setup

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
)

func TestEachMachineGetsItsOwnProxy(t *testing.T) {
	chat := &chatfake.Server{}
	mac, server, old := newBox(t, "mac", chat), newBox(t, "server", chat), newBox(t, "old", chat)
	if err := os.WriteFile(old.ConfigPath, []byte("zulip_links:\n  proxy: http://10.0.0.1:3128 # the office\n  site: https://chat.example.invalid\n  email: securl-bot@example.invalid\n  user_id: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const secret = "http://me:SECRET@127.0.0.1:1080"
	code := ""
	err, joins := runWith(t, chat, []string{secret}, func(p Progress) {
		if p.Code != "" {
			code = p.Code
		}
	}, mac, server, old)
	if err != nil || errors.Join(joins...) != nil {
		t.Fatalf("%v, %v", err, joins)
	}
	for b, want := range map[*box]string{mac: secret, server: "", old: "http://10.0.0.1:3128"} {
		if _, cfg := b.registry(t); cfg.ZulipLinks.Proxy != want {
			t.Errorf("%s: %q", b.Host, cfg.ZulipLinks.Proxy)
		}
		if strings.Contains(b.text(), "SECRET") {
			t.Errorf("%s shows the password: %s", b.Host, b.text())
		}
	}
	if b, _ := os.ReadFile(old.ConfigPath); !strings.Contains(string(b), "proxy: http://10.0.0.1:3128 # the office") {
		t.Errorf("the proxy that was there changed:\n%s", b)
	}
	if strings.Contains(code, "1080") {
		t.Error("the code for the phone has a proxy")
	}
}

func TestThePasswordOfAProxyIsNotShownInTheTerminal(t *testing.T) {
	chat := &chatfake.Server{}
	b := newBox(t, "mac", chat)
	if err := os.WriteFile(b.ConfigPath, []byte("identity: mac\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := joinSettings
	s.Proxy = "http://me:SECRET@127.0.0.1:1080"
	if _, err := b.configure(s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.text(), "me:****@127.0.0.1:1080") || strings.Contains(b.text(), "SECRET") {
		t.Error(b.text())
	}
}

func TestTheAppReachesZulipThroughTheProxy(t *testing.T) {
	asked := make(chan string, 8)
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer p.Close()
	a := &App{}
	for _, in := range []map[string]any{
		{"method": "setup.connect", "site": "https://chat.example.invalid", "email": "me@example.invalid", "password": "pw", "proxy": p.URL},
		{"method": "setup.bot", "site": "https://chat.example.invalid", "email": "bot@example.invalid", "key": newBotKey, "user_id": 7, "channel": "c", "proxy": p.URL},
	} {
		if _, e := appCall(t, a, in); !strings.Contains(e, "reach") && e == "" {
			t.Errorf("%v: %q", in["method"], e)
		}
		if g := <-asked; g != "CONNECT chat.example.invalid:443" {
			t.Error(g)
		}
		in["proxy"] = "http://me:SECRET@nowhere"
		if _, e := appCall(t, a, in); !strings.Contains(e, "proxy") || strings.Contains(e, "SECRET") {
			t.Errorf("%q", e)
		}
	}
	a.keep(joinSettings)
	if err := a.start([]Choice{{Proxy: "ftp://x:1"}}, false); err == nil || !strings.Contains(err.Error(), "this computer") {
		t.Error(err)
	}
}
