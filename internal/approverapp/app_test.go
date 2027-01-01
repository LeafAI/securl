package approverapp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
	"github.com/LeafAI/securl/internal/devicehub"
)

func call(t *testing.T, a *App, in map[string]any) output {
	t.Helper()
	b, _ := json.Marshal(in)
	var out output
	if err := json.Unmarshal(a.Call(b), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The whole life of a pairing through the calls that the screen makes.
func TestPairReadAndAnswer(t *testing.T) {
	chat := &chatfake.Server{}
	hc := &http.Client{Transport: chat}
	app := &App{HTTP: hc}
	reg := devicehub.New()
	reg.Channel = device.Channel{Type: "zulip", Site: "https://chat.example.invalid", Email: "bot@example.invalid",
		Key: "key-for-a-test-0123456789abcdefg", Requests: "private/securl requests", Answers: "private/securl answers"}
	c, _ := device.NewComputer(reg.Seed)
	ch, _ := devicechannel.Open(reg.Channel, devicechannel.Computer, hc)
	offer := device.Offer{Computer: c.Public(), Host: "laptop", Secret: make([]byte, 32), Expires: time.Now().Add(time.Minute).Unix(), Channel: reg.Channel}
	rand.Read(offer.Secret)
	peer, _ := device.NewComputer(devicehub.New().Seed)
	offer.Peers = []device.Peer{{Computer: peer.Public(), Host: "server"}}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sign := func(d []byte) []byte { s, _ := ecdsa.SignASN1(rand.Reader, k, d); return s }

	held := call(t, app, map[string]any{"method": "pair", "code": offer.Code(), "name": "Pixel", "sign": spki})
	if held.Error != "" || len(held.Digest) != 32 {
		t.Fatalf("%+v", held)
	}
	if out := call(t, app, map[string]any{"method": "send", "handle": held.Handle, "signature": sign(held.Digest)}); out.Error != "" {
		t.Fatal(out.Error)
	}
	if out := call(t, app, map[string]any{"method": "paired", "handle": held.Handle}); out.Digits != "" || out.Error != "" {
		t.Errorf("before the computer answered: %+v", out)
	}
	msgs, _ := ch.Read(context.Background(), 0)
	j, err := c.Join(offer, msgs[0].Text, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ch.Send(context.Background(), j.Welcome)
	out := call(t, app, map[string]any{"method": "paired", "handle": held.Handle})
	if out.Digits != j.Digits || len(out.Pairings) != 2 || out.Pairings[1].Host != "server" {
		t.Fatalf("%+v, want %s", out, j.Digits)
	}
	reg = reg.With(j.Device)
	pairing := out.Pairings[0]

	wake, _ := c.SealTo(j.Device, "idle", []byte("one-time key"))
	ask := func(ttl time.Duration) chan error {
		done := make(chan error, 1)
		go func() {
			a := &devicehub.Asker{Registry: reg, HTTP: hc, Every: 5 * time.Millisecond, Wakes: map[string][]byte{j.Device.ID: wake}, Log: t.Logf}
			got, _, err := a.Ask(context.Background(), device.Request{Title: "Login", Mode: "login"}, ttl)
			if err == nil && (string(got.Wake) != "one-time key" || got.Fields["username"] != "alice") {
				t.Errorf("%+v", got)
			}
			done <- err
		}()
		return done
	}
	read := func() output {
		for range 1000 {
			if out := call(t, app, map[string]any{"method": "read", "pairing": pairing}); len(out.Requests) > 0 {
				return out
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("no request")
		return output{}
	}
	done := ask(10 * time.Second)
	r := read().Requests[0]
	held = call(t, app, map[string]any{"method": "answer", "pairing": pairing, "request": r,
		"answer": map[string]any{"action": "submit", "fields": map[string]string{"username": "alice"}}})
	if out := call(t, app, map[string]any{"method": "send", "handle": held.Handle, "signature": sign(held.Digest)}); out.Error != "" {
		t.Fatal(out.Error)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if out := call(t, app, map[string]any{"method": "send", "handle": held.Handle, "signature": sign(held.Digest)}); out.Error == "" {
		t.Error("an answer was sent twice")
	}

	// An expired request stays readable, so that the app can show it as missed, and cannot be answered.
	if err := <-ask(time.Second); err != context.DeadlineExceeded {
		t.Errorf("%v", err)
	}
	time.Sleep(time.Second)
	r = read().Requests[0]
	if out := call(t, app, map[string]any{"method": "answer", "pairing": pairing, "request": r, "answer": map[string]any{"action": "submit"}}); !strings.Contains(out.Error, "expired") {
		t.Errorf("%+v", out)
	}
	for _, bad := range []map[string]any{{"method": "nothing"}, {"method": "read"}, {"method": "answer"}, {"method": "send"}, {"method": "pair", "code": "x"}} {
		if call(t, app, bad).Error == "" {
			t.Errorf("%v worked", bad)
		}
	}
}

func TestTheAppReadsAndPairsThroughTheProxy(t *testing.T) {
	asked := make(chan string, 8)
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer p.Close()
	a := &App{}
	for range 2 {
		ch, err := a.open(device.Channel{Type: "zulip", Site: "https://chat.example.invalid", Email: "bot@example.invalid", Key: "key-for-a-test-0123456789abcdefg",
			Requests: "private/r", Answers: "private/a"}, p.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ch.Read(t.Context(), 0); err == nil {
			t.Error("the proxy refused, and the request went another way")
		}
		if g := <-asked; g != "CONNECT chat.example.invalid:443" {
			t.Error(g)
		}
	}
	for proxy, bad := range map[string]bool{"": false, "socks5://127.0.0.1:1": false, "127.0.0.1:1080": true, "http://u:SECRET@h": true} {
		b, _ := json.Marshal(map[string]string{"method": "proxy", "proxy": proxy})
		if out := string(a.Call(b)); strings.Contains(out, "error") != bad || strings.Contains(out, "SECRET") {
			t.Errorf("%q: %s", proxy, out)
		}
	}
}
