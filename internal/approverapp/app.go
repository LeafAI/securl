// Package approverapp is the approver app without its screen: what the Flutter app calls. Every call takes and returns JSON. The device's
// signing key is in the hardware of the phone, so whatever needs a signature takes two calls: the first returns a digest, the second
// takes its signature.
package approverapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/devicechannel"
	"github.com/LeafAI/securl/internal/proxyurl"
)

// Pairing is what the app keeps, in its secure storage, for each computer.
type Pairing struct {
	Computer []byte         `json:"computer"`
	Host     string         `json:"host"`
	Sign     []byte         `json:"sign"` // the public signing key
	Box      []byte         `json:"box"`  // the private encryption key
	Channel  device.Channel `json:"channel"`
}

type input struct {
	Method    string         `json:"method"`
	Code      string         `json:"code"`
	Name      string         `json:"name"`
	Sign      []byte         `json:"sign"`
	Pairing   *Pairing       `json:"pairing"`
	After     int64          `json:"after"`
	Request   device.Request `json:"request"`
	Answer    device.Answer  `json:"answer"`
	Handle    string         `json:"handle"`
	Signature []byte         `json:"signature"`
	Proxy     string         `json:"proxy"` // how this device reaches the channel
}

type output struct {
	Error    string           `json:"error,omitempty"`
	Handle   string           `json:"handle,omitempty"`
	Digest   []byte           `json:"digest,omitempty"`
	Host     string           `json:"host,omitempty"`
	Site     string           `json:"site,omitempty"`
	Digits   string           `json:"digits,omitempty"`
	Pairings []*Pairing       `json:"pairings,omitempty"` // one for each computer of the code
	Peers    []string         `json:"peers,omitempty"`
	Requests []device.Request `json:"requests,omitempty"`
	Done     []string         `json:"done,omitempty"`
	Last     int64            `json:"last,omitempty"`
}

// waiting is something that waits for a signature, or for securl after it.
type waiting struct {
	made   time.Time
	digest []byte
	finish func(sig []byte) (string, error)
	ch     devicechannel.Channel
	offer  device.Offer
	pair   *Pairing
	id     string
}

// App holds what is under way.
type App struct {
	HTTP *http.Client
	Now  func() time.Time

	mu   sync.Mutex
	next int
	held map[string]*waiting
	via  string       // the proxy of hc
	hc   *http.Client // kept, so that connections are used again
}

// Call runs one method.
func (a *App) Call(in []byte) []byte {
	var x input
	var out output
	err := json.Unmarshal(in, &x)
	if err == nil {
		out, err = a.run(x)
	}
	if err != nil {
		out = output{Error: err.Error()}
	}
	b, _ := json.Marshal(out)
	return b
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) run(x input) (output, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch x.Method {
	case "proxy": // is this one that could be used?
		_, err := proxyurl.Parse(x.Proxy)
		return output{}, err
	case "offer":
		o, err := device.ParseOffer(x.Code, a.now())
		out := output{Host: o.Host, Site: o.Channel.Site}
		for _, p := range o.Peers {
			out.Peers = append(out.Peers, p.Host)
		}
		return out, err
	case "pair":
		return a.pair(x)
	case "paired":
		return a.paired(ctx, x)
	case "read":
		return a.read(ctx, x)
	case "answer":
		return a.answer(x)
	case "send":
		return a.send(ctx, x)
	}
	return output{}, fmt.Errorf("unknown method %q", x.Method)
}

// open makes the app's side of a channel.
func (a *App) open(c device.Channel, proxy string) (devicechannel.Channel, error) {
	if a.HTTP != nil {
		return devicechannel.Open(c, devicechannel.App, a.HTTP)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hc == nil || a.via != proxy {
		hc, err := proxyurl.Client(proxy)
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		if a.hc != nil {
			a.hc.CloseIdleConnections()
		}
		a.hc, a.via = hc, proxy
	}
	return devicechannel.Open(c, devicechannel.App, a.hc)
}

func (a *App) hold(w *waiting) output {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		a.held = map[string]*waiting{}
	}
	for k, old := range a.held {
		if a.now().Sub(old.made) > 15*time.Minute {
			delete(a.held, k)
		}
	}
	a.next++
	h := strconv.Itoa(a.next)
	w.made, a.held[h] = a.now(), w
	return output{Handle: h, Digest: w.digest}
}

func (a *App) take(h string) (*waiting, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if w := a.held[h]; w != nil {
		return w, nil
	}
	return nil, errors.New("this is not under way any more")
}

// digestOf runs fn with a signer that only notes what is to be signed. What is signed does not depend on the signature, so fn can be run
// again with the real one.
func digestOf(fn func(device.Signer) (string, error)) ([]byte, error) {
	var digest []byte
	stop := errors.New("not yet")
	if _, err := fn(func(d []byte) ([]byte, error) { digest = append(digest, d...); return nil, stop }); !errors.Is(err, stop) {
		return nil, err
	}
	return digest, nil
}

func finishWith(fn func(device.Signer) (string, error)) func([]byte) (string, error) {
	return func(sig []byte) (string, error) { return fn(func([]byte) ([]byte, error) { return sig, nil }) }
}

func (a *App) pair(x input) (output, error) {
	o, err := device.ParseOffer(x.Code, a.now())
	if err != nil {
		return output{}, err
	}
	ch, err := a.open(o.Channel, x.Proxy)
	if err != nil {
		return output{}, err
	}
	priv, pub, err := device.NewBox()
	if err != nil {
		return output{}, err
	}
	hello := func(s device.Signer) (string, error) { return o.Hello(x.Name, x.Sign, pub, s) }
	digest, err := digestOf(hello)
	if err != nil {
		return output{}, err
	}
	return a.hold(&waiting{digest: digest, finish: finishWith(hello), ch: ch, offer: o, id: device.DeviceID(x.Sign, pub),
		pair: &Pairing{Computer: o.Computer, Host: o.Host, Sign: x.Sign, Box: priv, Channel: o.Channel}}), nil
}

// paired looks for securl's part of the pairing. Without digits in the answer it has not come yet.
func (a *App) paired(ctx context.Context, x input) (output, error) {
	w, err := a.take(x.Handle)
	if err != nil || w.pair == nil {
		return output{}, errors.New("no pairing is under way")
	}
	msgs, err := w.ch.Read(ctx, 0)
	if err != nil {
		return output{}, err
	}
	for _, m := range msgs {
		if d, err := w.offer.Digits(w.id, m.Text); err == nil {
			all := []*Pairing{w.pair}
			for _, p := range w.offer.Peers {
				next := *w.pair
				next.Computer, next.Host = p.Computer, p.Host
				all = append(all, &next)
			}
			return output{Digits: d, Pairings: all, Last: m.ID}, nil
		}
	}
	return output{}, nil
}

func (p *Pairing) open() (*device.Pairing, error) {
	if p == nil {
		return nil, errors.New("no pairing was given")
	}
	return device.NewPairing(p.Computer, p.Sign, p.Box)
}

func (a *App) read(ctx context.Context, x input) (output, error) {
	p, err := x.Pairing.open()
	if err != nil {
		return output{}, err
	}
	ch, err := a.open(x.Pairing.Channel, x.Proxy)
	if err != nil {
		return output{}, err
	}
	msgs, err := ch.Read(ctx, x.After)
	if err != nil {
		return output{}, err
	}
	out := output{Last: x.After}
	for _, m := range msgs {
		out.Last = max(out.Last, m.ID)
		if id, ok := p.IsDone(m.Text); ok {
			out.Done = append(out.Done, id)
		} else if r, err := p.OpenRequest(m.Text); err == nil {
			out.Requests = append(out.Requests, r)
		}
	}
	return out, nil
}

func (a *App) answer(x input) (output, error) {
	p, err := x.Pairing.open()
	if err != nil {
		return output{}, err
	}
	ch, err := a.open(x.Pairing.Channel, x.Proxy)
	if err != nil {
		return output{}, err
	}
	ans := x.Answer
	ans.Wake = nil
	if ans.Action == device.Approve && len(x.Request.Wake) > 0 {
		if ans.Wake, err = p.OpenSealed("idle", x.Request.Wake); err != nil {
			return output{}, err
		}
	}
	text := func(s device.Signer) (string, error) { return p.Answer(x.Request, ans, s, a.now()) }
	digest, err := digestOf(text)
	if err != nil {
		return output{}, err
	}
	return a.hold(&waiting{digest: digest, finish: finishWith(text), ch: ch}), nil
}

// send finishes what waited for a signature and sends it.
func (a *App) send(ctx context.Context, x input) (output, error) {
	w, err := a.take(x.Handle)
	if err != nil {
		return output{}, err
	}
	text, err := w.finish(x.Signature)
	if err != nil {
		return output{}, err
	}
	if _, err := w.ch.Send(ctx, text); err != nil {
		return output{}, err
	}
	if w.pair == nil {
		a.mu.Lock()
		delete(a.held, x.Handle)
		a.mu.Unlock()
	}
	return output{}, nil
}
