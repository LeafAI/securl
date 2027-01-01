package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/phonelink"
)

// runRelay is what the computer's SSH server runs for the relay key, whatever the client asked for (command= in authorized_keys). It
// joins the client to one of the two sockets that securl has for phones in dir, and does nothing else: it reads no configuration, and
// takes from the client one of two words. Anything else that a client asks sshd to run ends up here too, and is refused.
func runRelay(args []string, asked string, in io.Reader, out, errOut io.Writer) int {
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		fmt.Fprintln(errOut, "usage: securl approver relay <directory>   (for command= in authorized_keys)")
		return 2
	}
	if asked != phonelink.Connect && asked != phonelink.Pair {
		fmt.Fprintln(errOut, "securl approver relay: this key only connects the Securl Approver app")
		return 2
	}
	c, err := net.DialTimeout("unix", filepath.Join(args[0], asked), 5*time.Second)
	if err != nil {
		fmt.Fprintln(errOut, "securl approver relay: securl takes no connections now")
		return 1
	}
	defer c.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(c, in); done <- struct{}{} }()
	go func() { io.Copy(out, c); done <- struct{}{} }()
	<-done // either side hung up
	return 0
}

// relayKeyLine makes the relay key if there is none, and returns the line for authorized_keys.
func relayKeyLine(cfg *config.Config, program string) (string, error) {
	if !cfg.Approver.On() {
		return "", errors.New("the approver settings (address, user) are not set")
	}
	if strings.ContainsAny(program, "\"\\' \t\n$`") {
		return "", fmt.Errorf("%s: install securl at a path without spaces or quotes", program)
	}
	path := cfg.Approver.Key
	key, err := readRelayKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := errors.Join(err, f.Close()); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`restrict,command="%s approver relay %s" %s securl-approver-relay`, program, cfg.Approver.Dir,
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))), nil
}

func readRelayKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s is not a key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s is not an ECDSA P-256 key", path)
	}
	return key, nil
}

// connection is what the pairing code tells a phone about the way here; hostKey is securl's own.
func connection(a config.Approver, hostKey ed25519.PublicKey) (approver.Connection, error) {
	none := approver.Connection{}
	key, err := readRelayKey(a.Key)
	if errors.Is(err, os.ErrNotExist) {
		return none, errors.New("there is no relay key yet: run `securl approver relay-key` and put the line it prints in authorized_keys")
	} else if err != nil {
		return none, err
	}
	line := []byte(a.HostKey)
	if len(line) == 0 {
		if line, err = os.ReadFile(config.SystemHostKey); err != nil {
			return none, fmt.Errorf("the host key of the SSH server (set approver.host_key): %w", err)
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return none, fmt.Errorf("the host key of the SSH server: %w", err)
	}
	c, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return none, errors.New("the host key of the SSH server is not an ssh-ed25519 key")
	}
	host, ok := c.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return none, errors.New("the host key of the SSH server is not an ssh-ed25519 key")
	}
	return approver.Connection{Address: a.Address, User: a.User, ServerKey: host, Key: key, HostKey: hostKey}, nil
}
