// Package phonelink is the way to a paired phone that needs no tunnel and no message: the app keeps a connection to securl,
// requests appear in it, and answers come back on it.
//
// It speaks SSH, with keys that both sides learned when they were paired, and nothing else of SSH: there is no user, no
// shell, no command, no file and no forwarding, only one subsystem that carries requests and answers. Being connected is
// not consent: every answer still has to be signed by the phone's other key, which it releases for a fingerprint.
//
// The format is in docs/APPROVER.md.
package phonelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// Subsystem is the only thing a phone can ask for.
	Subsystem = "securl-approver"
	// Base opens every address that is reached through the connection.
	Base = "securl-approver://direct/"
	// Connect and Pair are the two things a phone asks the relay for (securl approver relay), and the names of the sockets behind them.
	Connect = "connect"
	Pair    = "pair"

	maxLine       = 128 << 10
	maxHandshakes = 16
	maxCalls      = 4096 // on one connection
	idle          = 70 * time.Second
	handshake     = 10 * time.Second
)

// Access says who may connect now, and with which key this side shows itself. It is asked for every connection, and every few
// seconds for those that are open, so a phone that was removed is out at once.
type Access struct {
	HostKey ed25519.PrivateKey
	// Allow gives the name of who holds this key (SubjectPublicKeyInfo), or false.
	Allow func(spki []byte) (id string, ok bool)
}

// Hub holds what is asked of the phones, and the phones that are connected.
type Hub struct {
	recheck time.Duration

	mu     sync.Mutex
	routes map[string]http.Handler
	order  []string
	links  map[string]string
	got    map[string]bool   // the requests that a phone said it has
	phones map[string]*phone // by id
	up     bool
}

func NewHub() *Hub {
	return &Hub{recheck: 5 * time.Second, routes: map[string]http.Handler{}, links: map[string]string{}, got: map[string]bool{}, phones: map[string]*phone{}}
}

// Ready says whether phones can connect.
func (h *Hub) Ready() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.up
}

// Connected is how many phones are.
func (h *Hub) Connected() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.phones)
}

// Open lets connected phones reach a handler, at the address it returns, until it is closed.
func (h *Hub) Open(to http.Handler) (address string, closeIt func()) {
	var b [8]byte
	rand.Read(b[:])
	name := hex.EncodeToString(b[:])
	h.Route(name, to)
	return Base + name, func() {
		h.mu.Lock()
		delete(h.routes, name)
		h.mu.Unlock()
	}
}

// Route is Open under a name that is known already.
func (h *Hub) Route(name string, to http.Handler) {
	h.mu.Lock()
	h.routes[name] = to
	h.mu.Unlock()
}

type message struct {
	// from securl
	Show   string `json:"show,omitempty"`
	Link   string `json:"link,omitempty"`
	Gone   string `json:"gone,omitempty"`
	Status int    `json:"status,omitempty"`
	All    bool   `json:"all,omitempty"` // that was everything that is open now; what the phone still has besides is over
	// from the phone
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Query  string `json:"query,omitempty"`
	Got    string `json:"got,omitempty"` // the request with this id is on the screen, or waits to be
	// both: a call and its answer
	ID   int64  `json:"id,omitempty"`
	Body string `json:"body,omitempty"`
}

// Show gives a request to every phone that is connected, and to those that connect while it is open. The same id again
// replaces it.
func (h *Hub) Show(id, link string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.links[id]; !ok {
		h.order = append(h.order, id)
	}
	h.links[id] = link
	delete(h.got, id)
	for _, p := range h.phones {
		p.send(message{Show: id, Link: link})
	}
}

// Reached says whether a phone has the request. A connection that is there proves little: the phone at its other end may be asleep.
func (h *Hub) Reached(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.got[id]
}

// Withdraw takes a request back: it was answered, or is over.
func (h *Hub) Withdraw(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.links[id]; !ok {
		return
	}
	delete(h.links, id)
	delete(h.got, id)
	for i, x := range h.order {
		if x == id {
			h.order = append(h.order[:i:i], h.order[i+1:]...)
			break
		}
	}
	for _, p := range h.phones {
		p.send(message{Gone: id})
	}
}

// Listen serves what listen makes until ctx ends. When it cannot be made (another daemon has it), it is tried again.
func (h *Hub) Listen(ctx context.Context, listen func() (net.Listener, error), access func() (*Access, error), log func(string, ...any)) {
	for said := false; ; {
		ln, err := listen()
		if err == nil {
			log("phones can connect, through the SSH server")
			said = false
			h.Serve(ctx, ln, access, log)
		} else if !said && ctx.Err() == nil {
			log("phones cannot connect: %v (it is tried again)", err)
			said = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// Serve takes connections until ctx ends or the listener fails, and closes them all.
func (h *Hub) Serve(ctx context.Context, ln net.Listener, access func() (*Access, error), log func(string, ...any)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	h.mu.Lock()
	h.up = true
	h.mu.Unlock()
	var all sync.WaitGroup
	defer func() {
		h.mu.Lock()
		h.up = false
		h.mu.Unlock()
		cancel()
		all.Wait()
	}()
	slots := make(chan struct{}, maxHandshakes)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
					continue
				}
			}
			return
		}
		select {
		case slots <- struct{}{}:
		default: // somebody opens connections and says nothing
			c.Close()
			continue
		}
		all.Go(func() { h.serve(ctx, c, access, log, func() { <-slots }) })
	}
}

// quiet closes a connection that says nothing: the app sends a sign of life every 20 seconds.
type quiet struct{ net.Conn }

func (q quiet) Read(b []byte) (int, error) {
	q.SetReadDeadline(time.Now().Add(idle))
	return q.Conn.Read(b)
}

func (q quiet) Write(b []byte) (int, error) {
	q.SetWriteDeadline(time.Now().Add(20 * time.Second))
	return q.Conn.Write(b)
}

func (h *Hub) serve(ctx context.Context, c net.Conn, access func() (*Access, error), log func(string, ...any), admitted func()) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	admitted = sync.OnceFunc(admitted)
	defer admitted()
	a, err := access()
	if err != nil || a == nil {
		return
	}
	host, err := ssh.NewSignerFromSigner(a.HostKey)
	if err != nil {
		return
	}
	var spki []byte
	var id string
	conf := &ssh.ServerConfig{MaxAuthTries: 2, ServerVersion: "SSH-2.0-securl", PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoECDSA256},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			b, err := marshal(k)
			if err != nil {
				return nil, err
			}
			who, ok := a.Allow(b)
			if !ok {
				return nil, errors.New("not a paired phone")
			}
			return &ssh.Permissions{ExtraData: map[any]any{"id": who, "key": b}}, nil
		}}
	conf.AddHostKey(host)
	// the handshake as a whole has a deadline, which a peer that sends a byte now and then cannot put off
	late := time.AfterFunc(handshake, func() { c.Close() })
	sc, channels, globals, err := ssh.NewServerConn(quiet{c}, conf)
	late.Stop()
	if err != nil {
		return
	}
	admitted()
	defer sc.Close()
	// what the callback was last asked about need not be what was signed with: only the permissions say that
	id, _ = sc.Permissions.ExtraData["id"].(string)
	spki, _ = sc.Permissions.ExtraData["key"].([]byte)
	go ssh.DiscardRequests(globals) // forwarding is asked for here; the keep-alive too, which only needs an answer

	open := false
	check := time.NewTicker(h.recheck)
	defer check.Stop()
	for {
		select {
		case <-check.C:
			now, err := access()
			if err != nil || now == nil {
				return
			}
			if who, ok := now.Allow(spki); !ok || who != id || !now.HostKey.Equal(a.HostKey) {
				log("a phone was disconnected: it is not paired any more")
				return
			}
		case nc, ok := <-channels:
			if !ok {
				return
			}
			if nc.ChannelType() != "session" || open {
				nc.Reject(ssh.Prohibited, "not here")
				continue
			}
			ch, reqs, err := nc.Accept()
			if err != nil {
				return
			}
			open = true
			go func() {
				defer sc.Close()
				h.session(id, ch, reqs, func() { sc.Close() })
			}()
		}
	}
}

func marshal(k ssh.PublicKey) ([]byte, error) {
	ck, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("not a key of a phone")
	}
	pub, ok := ck.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("not a key of a phone")
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// phone is one that is connected.
type phone struct {
	out  chan message
	stop func()
}

// send never waits: a phone that does not read is cut off.
func (p *phone) send(m message) {
	select {
	case p.out <- m:
	default:
		p.stop()
	}
}

func (h *Hub) session(id string, ch ssh.Channel, reqs <-chan *ssh.Request, stop func()) {
	for r := range reqs {
		var x struct{ Name string }
		ok := r.Type == "subsystem" && ssh.Unmarshal(r.Payload, &x) == nil && x.Name == Subsystem
		r.Reply(ok, nil)
		if ok {
			break
		}
		if r.Type == "shell" || r.Type == "exec" || r.Type == "subsystem" {
			return
		}
	}
	go ssh.DiscardRequests(reqs)

	p := &phone{out: make(chan message, 256), stop: stop}
	h.mu.Lock()
	if old := h.phones[id]; old != nil {
		old.stop() // the phone came back before its old connection was seen to be dead
	}
	h.phones[id] = p
	for _, x := range h.order {
		p.send(message{Show: x, Link: h.links[x]})
	}
	p.send(message{All: true})
	h.mu.Unlock()
	done := make(chan struct{})
	defer func() {
		close(done)
		h.mu.Lock()
		if h.phones[id] == p {
			delete(h.phones, id)
		}
		h.mu.Unlock()
	}()
	go func() {
		defer stop()
		enc := json.NewEncoder(ch)
		for {
			select {
			case m := <-p.out:
				if enc.Encode(m) != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()

	in := bufio.NewScanner(ch)
	in.Buffer(make([]byte, 4096), maxLine)
	for n := 0; n < maxCalls && in.Scan(); n++ {
		var m message
		if json.Unmarshal(in.Bytes(), &m) != nil {
			return
		}
		if m.Got != "" {
			h.mu.Lock()
			if _, open := h.links[m.Got]; open {
				h.got[m.Got] = true
			}
			h.mu.Unlock()
			continue
		}
		p.send(h.call(m))
	}
}

// call hands what a phone asks to the handler that has the first part of the path.
func (h *Hub) call(m message) message {
	name, rest, _ := strings.Cut(strings.TrimPrefix(m.Path, "/"), "/")
	h.mu.Lock()
	to := h.routes[name]
	h.mu.Unlock()
	if to == nil || (m.Method != http.MethodGet && m.Method != http.MethodPost) {
		return message{ID: m.ID, Status: http.StatusNotFound}
	}
	r := &http.Request{Method: m.Method, URL: &url.URL{Path: "/" + rest, RawQuery: m.Query}, Header: http.Header{}, Body: body{strings.NewReader(m.Body)}}
	w := &recorder{h: http.Header{}, code: http.StatusOK}
	to.ServeHTTP(w, r)
	return message{ID: m.ID, Status: w.code, Body: w.b.String()}
}

type body struct{ *strings.Reader }

func (body) Close() error { return nil }

type recorder struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) WriteHeader(code int)        { r.code = code }
func (r *recorder) Write(b []byte) (int, error) { return r.b.Write(b) }
