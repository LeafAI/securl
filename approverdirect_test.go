package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/phonelink"
	"github.com/LeafAI/securl/internal/vault"
)

func phoneKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, b
}

func dialPhone(socket string, host []byte, k *ecdsa.PrivateKey) (*ssh.Client, error) {
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	conn, chans, reqs, err := ssh.NewClientConn(c, "securl", &ssh.ClientConfig{User: "phone", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyCallback: func(_ string, _ net.Addr, got ssh.PublicKey) error {
			if !ed25519.PublicKey(host).Equal(got.(ssh.CryptoPublicKey).CryptoPublicKey()) {
				return errors.New("another host key")
			}
			return nil
		}})
	if err != nil {
		c.Close()
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

// approverHere is the configuration for phones that come in as this user, with a directory that is short enough for a socket.
func approverHere(t *testing.T) config.Approver {
	t.Helper()
	me, err := user.Current()
	if err != nil || me.Uid == "0" {
		t.Skip("needs an account that is not root")
	}
	base, err := os.MkdirTemp("/tmp", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewPublicKey(pub)
	return config.Approver{Address: "10.0.0.5:22", User: me.Username, Key: filepath.Join(base, "relay.key"), HostKey: string(ssh.MarshalAuthorizedKey(host)), Dir: filepath.Join(base, "d")}
}

// A phone does here what the app does: it reads the code, pairs through the connection, and connects to the daemon from then on.
func TestAPhonePairsAndStaysConnectedWithoutATunnel(t *testing.T) {
	c, _ := approverRig(t)
	c.cfg.Approver = approverHere(t)
	if _, err := relayKeyLine(c.cfg, "/usr/bin/securl"); err != nil {
		t.Fatal(err)
	}
	c.v.Unlock("correct horse battery staple")
	p, err := approver.New()
	if err != nil {
		t.Fatal(err)
	}

	codes := make(chan string, 1)
	c.out = codeWriter(codes)
	type joined struct {
		approver.Joined
		finish func(bool)
		err    error
	}
	done := make(chan joined, 1)
	go func() {
		j, finish, err := c.inviteDirect(t.Context(), p.Seed)
		done <- joined{j, finish, err}
	}()
	<-codes // it listens

	key, spki := phoneKey(t)
	link, linkSPKI := phoneKey(t)
	host := p.HostKey().Public().(ed25519.PublicKey)
	conn, err := dialPhone(filepath.Join(c.cfg.Approver.Dir, phonelink.Pair), host, link)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// without the secret of the code, being connected is worth nothing
	enc := base64.RawURLEncoding
	hello := approver.Hello{Key: enc.EncodeToString(spki), Link: enc.EncodeToString(linkSPKI), Name: "Pixel"}
	text := "securl/approver/pair/v1\n" + enc.EncodeToString(p.Public()) + "\n" + hello.Key + "\n" + hello.Link + "\n" + hello.Name
	m := hmac.New(sha256.New, make([]byte, 16))
	m.Write([]byte(text))
	hello.MAC = enc.EncodeToString(m.Sum(nil))
	sum := sha256.Sum256([]byte(text))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
	hello.Signature = enc.EncodeToString(sig)
	s, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestSubsystem(phonelink.Subsystem); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(hello)
	json.NewEncoder(in).Encode(map[string]any{"id": 1, "method": "POST", "path": "/pair/x", "body": string(b)})
	lines := bufio.NewReader(out)
	lines.ReadString('\n') // what is open: nothing
	line, _ := lines.ReadString('\n')
	var got struct{ Status int }
	json.Unmarshal([]byte(line), &got)
	if got.Status == 200 || got.Status == 0 {
		t.Errorf("a stranger's hello: %s", line)
	}
	select {
	case j := <-done:
		t.Fatalf("somebody was paired: %+v", j)
	default:
	}

	// paired: the daemon lets it in, also while the vault is locked, and nobody else
	if err := approver.Add(c.v, p.Seed, approver.Phone{ID: approver.PhoneID(spki), Name: "Pixel", Key: spki, Link: linkSPKI, Paired: time.Now()}); err != nil {
		t.Fatal(err)
	}
	c.v.Lock()
	v := vault.NewWithCost(filepath.Join(c.v.Dir()), 1, 8, 1)
	_, app, err := mcpserver.New(c.cfg, mcpserver.Options{Vault: v, Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go app.ServePhones(ctx)
	try := func(k *ecdsa.PrivateKey) error {
		x, err := dialPhone(filepath.Join(c.cfg.Approver.Dir, phonelink.Connect), host, k)
		if err == nil {
			x.Close()
		}
		return err
	}
	for i := 0; try(link) != nil; i++ {
		if i > 100 {
			t.Fatal(try(link))
		}
		time.Sleep(20 * time.Millisecond)
	}
	stranger, _ := phoneKey(t)
	for name, k := range map[string]*ecdsa.PrivateKey{"a phone that was not paired": stranger, "the key that approves": key} {
		if try(k) == nil {
			t.Errorf("%s was let in", name)
		}
	}
	c.v.Unlock("correct horse battery staple")
	if _, err := approver.Remove(c.v, approver.PhoneID(spki)); err != nil {
		t.Fatal(err)
	}
	c.v.Lock()
	if try(link) == nil {
		t.Error("a phone that was removed was let in")
	}
}

type codeWriter chan string

func (w codeWriter) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("Scan this")) {
		w <- string(b)
	}
	return len(b), nil
}

func TestTheCodeSaysWhereToConnect(t *testing.T) {
	p, _ := approver.New()
	o, _ := approver.NewOffer(p.Seed, "laptop", time.Now().Add(time.Minute))
	key, _ := phoneKey(t)
	host := p.HostKey().Public().(ed25519.PublicKey)
	code := o.CodeFor(phonelink.Base+"pair", approver.Connection{Address: "10.0.0.5:22", User: "securl-phone", ServerKey: p.Public(), Key: key, HostKey: host})
	q, err := url.ParseQuery(strings.TrimPrefix(code, approver.PairScheme))
	if err != nil || q.Get("ra") != "10.0.0.5:22" || q.Get("ru") != "securl-phone" || len(q.Get("rh")) != 43 || len(q.Get("rk")) != 130 || len(q.Get("h")) != 43 ||
		q.Get("u") != fmt.Sprint(phonelink.Base, "pair", o.Path()) || q.Has("at") || q.Has("l") {
		t.Errorf("%v %v", q, err)
	}
}
