package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ssh runs this program again as its ProxyCommand: in the tests that is the test binary.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == ConnectCommand {
		if err := Connect(os.Args[2], os.Args[3], os.Stdin, os.Stdout); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return l.Addr().String()
}

func through(t *testing.T, proxy string) (string, error) {
	t.Helper()
	u, err := ParseProxy(proxy)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, r, err := dialThrough(ctx, u, "relay.example", "22")
	if err != nil {
		return "", err
	}
	defer c.Close()
	b, err := io.ReadAll(r)
	return string(b), err
}

func TestHTTPProxy(t *testing.T) {
	addr := listen(t, func(c net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		if req.Method != "CONNECT" || req.Host != "relay.example:22" || req.Header.Get("Proxy-Authorization") != "Basic dTpw" {
			io.WriteString(c, "HTTP/1.1 407 No\r\n\r\n")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\nSSH-2.0-x") // the server's first bytes come with the head
	})
	if got, err := through(t, "http://u:p@"+addr); err != nil || got != "SSH-2.0-x" {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := through(t, "http://"+addr); err == nil || !strings.Contains(err.Error(), "407") {
		t.Errorf("a refusal: %v", err)
	}
}

func TestSOCKS5Proxy(t *testing.T) {
	addr := listen(t, func(c net.Conn) {
		b := make([]byte, 3)
		io.ReadFull(c, b)
		c.Write([]byte{5, 2})
		b = make([]byte, 5)
		io.ReadFull(c, b)
		if !bytes.Equal(b, []byte{1, 1, 'u', 1, 'p'}) {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
		want := append([]byte{5, 1, 0, 3, 13}, "relay.example\x00\x16"...)
		b = make([]byte, len(want))
		io.ReadFull(c, b)
		if !bytes.Equal(b, want) {
			c.Write([]byte{5, 1, 0, 1})
			return
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		io.WriteString(c, "SSH-2.0-x")
	})
	if got, err := through(t, "socks5://u:p@"+addr); err != nil || got != "SSH-2.0-x" {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := through(t, "socks5://u:wrong@"+addr); err == nil {
		t.Error("a refused password")
	}
}

func TestParseProxyRefusesWhatIsNoProxyAndNeverRepeatsThePassword(t *testing.T) {
	for _, s := range []string{"127.0.0.1:1080", "ftp://u:pa55@h:1", "http://u:pa55@h", "http://u:pa55@h:1/x", "http://u:pa55@h:bad"} {
		if _, err := ParseProxy(s); err == nil || strings.Contains(err.Error(), "pa55") {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// The real ssh, so that what it does with the command is part of the test.
func TestRealSSHGoesThroughTheProxy(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not available")
	}
	asked := make(chan string, 8)
	addr := listen(t, func(c net.Conn) {
		if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			asked <- req.Host
			io.WriteString(c, "HTTP/1.1 502 No\r\n\r\n")
		}
	})
	// No configuration of whoever runs the test.
	wrapper := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec "+ssh+" -F /dev/null \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://" + addr)
	r := &Runner{SSH: wrapper, Timeout: 10 * time.Second, Proxy: u}
	if tn, err := r.Start(context.Background(), []*Provider{Builtins()["localhost.run"]}, 1); err == nil {
		tn.Close()
		t.Fatal("the proxy refuses everything")
	}
	select {
	case got := <-asked:
		if got != "localhost.run:22" {
			t.Errorf("asked for %s", got)
		}
	default:
		t.Error("ssh did not go through the proxy")
	}
}
