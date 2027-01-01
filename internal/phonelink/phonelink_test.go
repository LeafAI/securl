package phonelink

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type rig struct {
	hub  *Hub
	at   string
	host ed25519.PublicKey
	key  *ecdsa.PrivateKey
	out  atomic.Bool // the phone was removed
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := &rig{hub: NewHub(), host: pub, key: k}
	r.hub.recheck = 20 * time.Millisecond
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.at = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.hub.Serve(ctx, ln, func() (*Access, error) {
			return &Access{HostKey: priv, Allow: func(b []byte) (string, bool) { return "p1", !r.out.Load() && string(b) == string(spki) }}, nil
		}, t.Logf)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not end")
		}
	})
	return r
}

func (r *rig) dial(key any, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	if key != nil {
		s, err := ssh.NewSignerFromKey(key)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(s))
	}
	return ssh.Dial("tcp", r.at, &ssh.ClientConfig{User: "phone", Auth: auth, Timeout: 5 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if !r.host.Equal(k.(ssh.CryptoPublicKey).CryptoPublicKey()) {
				return errors.New("another host key")
			}
			return nil
		}})
}

type client struct {
	t  *testing.T
	in io.Writer
	ch chan message
}

func (r *rig) connect(t *testing.T) *client {
	t.Helper()
	c, err := r.dial(r.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestSubsystem(Subsystem); err != nil {
		t.Fatal(err)
	}
	x := &client{t, in, make(chan message, 16)}
	go func() {
		defer close(x.ch)
		for sc := bufio.NewScanner(out); sc.Scan(); {
			var m message
			json.Unmarshal(sc.Bytes(), &m)
			x.ch <- m
		}
	}()
	return x
}

func (c *client) next() (message, bool) {
	c.t.Helper()
	select {
	case m, ok := <-c.ch:
		return m, ok
	case <-time.After(5 * time.Second):
		c.t.Fatal("nothing came")
	}
	return message{}, false
}

func TestRequestsAppearAndAnswersComeBack(t *testing.T) {
	r := newRig(t)
	at, closeIt := r.hub.Open(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "%s %s %s %s", q.Method, q.URL.Path, q.URL.Query().Get("mode"), b)
	}))
	r.hub.Show("a", "link-a")
	c := r.connect(t)
	if m, _ := c.next(); m.Show != "a" || m.Link != "link-a" {
		t.Errorf("one that was open: %+v", m)
	}
	if m, _ := c.next(); !m.All {
		t.Errorf("the end of what is open: %+v", m)
	}
	r.hub.Show("b", "link-b")
	if m, _ := c.next(); m.Show != "b" || m.Link != "link-b" {
		t.Errorf("a new one: %+v", m)
	}
	if r.hub.Reached("a") || r.hub.Reached("b") {
		t.Error("nobody said that they have it")
	}
	json.NewEncoder(c.in).Encode(message{Got: "b"})
	for i := 0; !r.hub.Reached("b"); i++ {
		if i > 200 {
			t.Fatal("the phone has it, and that is not known")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.hub.Show("b", "link-b") // asked again: it counts anew
	if m, _ := c.next(); m.Show != "b" || r.hub.Reached("b") {
		t.Errorf("%+v", m)
	}
	r.hub.Withdraw("a")
	if m, _ := c.next(); m.Gone != "a" {
		t.Errorf("one that is over: %+v", m)
	}
	path := "/" + strings.TrimPrefix(at, Base) + "/tok/submit"
	call := func(id int64, method, path string) message {
		json.NewEncoder(c.in).Encode(message{ID: id, Method: method, Path: path, Query: "mode=login", Body: "secret"})
		m, _ := c.next()
		return m
	}
	if m := call(7, "POST", path); m.ID != 7 || m.Status != 403 || m.Body != "POST /tok/submit login secret" {
		t.Errorf("%+v", m)
	}
	if m := call(8, "DELETE", path); m.Status != 404 {
		t.Errorf("another method: %+v", m)
	}
	if m := call(9, "GET", "/nope/x"); m.Status != 404 {
		t.Errorf("another path: %+v", m)
	}
	closeIt()
	if m := call(10, "POST", path); m.Status != 404 {
		t.Errorf("after the end: %+v", m)
	}
	// a phone that connects now sees what is open, and only that
	again := r.connect(t)
	if m, _ := again.next(); m.Show != "b" {
		t.Errorf("%+v", m)
	}
	if _, ok := c.next(); ok {
		t.Error("the old connection of the same phone is still there")
	}
}

func TestOnlyAPairedPhoneConnects(t *testing.T) {
	r := newRig(t)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		key  any
		auth []ssh.AuthMethod
	}{"a stranger": {key: stranger}, "another kind of key": {key: ed}, "nobody": {}, "a password": {auth: []ssh.AuthMethod{ssh.Password("x")}}} {
		if x, err := r.dial(c.key, c.auth...); err == nil {
			x.Close()
			t.Errorf("%s was let in", name)
		}
	}
	c := r.connect(t)
	if m, _ := c.next(); !m.All {
		t.Errorf("%+v", m)
	}
	r.out.Store(true)
	if _, ok := c.next(); ok {
		t.Error("a phone that was removed is still connected")
	}
	if x, err := r.dial(r.key); err == nil {
		x.Close()
		t.Error("a phone that was removed was let in")
	}
}

// What SSH can do otherwise is not here, also for a paired phone.
func TestThereIsNoShellAndNoForwarding(t *testing.T) {
	r := newRig(t)
	try := func(name string, f func(c *ssh.Client) error) {
		c, err := r.dial(r.key)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if f(c) == nil {
			t.Errorf("%s works", name)
		}
	}
	session := func(f func(s *ssh.Session) error) func(c *ssh.Client) error {
		return func(c *ssh.Client) error {
			s, err := c.NewSession()
			if err != nil {
				return err
			}
			return f(s)
		}
	}
	try("a command", session(func(s *ssh.Session) error { return s.Run("id") }))
	try("a shell", session(func(s *ssh.Session) error { return s.Shell() }))
	try("sftp", session(func(s *ssh.Session) error { return s.RequestSubsystem("sftp") }))
	try("a terminal", session(func(s *ssh.Session) error { return s.RequestPty("xterm", 1, 1, nil) }))
	try("a variable", session(func(s *ssh.Session) error { return s.Setenv("A", "b") }))
	try("a connection outwards", func(c *ssh.Client) error { _, err := c.Dial("tcp", r.at); return err })
	try("a port here", func(c *ssh.Client) error { _, err := c.Listen("tcp", "127.0.0.1:0"); return err })
	try("a second channel", func(c *ssh.Client) error {
		if _, _, err := c.OpenChannel("session", nil); err != nil {
			return nil
		}
		_, _, err := c.OpenChannel("session", nil)
		return err
	})
}

func TestTheHubSaysWhetherPhonesCanConnect(t *testing.T) {
	h := NewHub()
	if h.Ready() || h.Connected() != 0 {
		t.Error("ready before it serves")
	}
	r := newRig(t)
	r.connect(t)
	for i := 0; r.hub.Connected() != 1 || !r.hub.Ready(); i++ {
		if i > 200 {
			t.Fatal("the phone is not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
