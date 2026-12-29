package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ConnectCommand is the word by which this program is run as ssh's ProxyCommand.
const ConnectCommand = "tunnel-connect"

// proxyVar gives that program the proxy. It is not an argument, because the address can hold a password and arguments are
// in every process listing.
const proxyVar = "SECURL_SSH_PROXY"

const connectTimeout = 15 * time.Second

// ParseProxy reads a tunnel.proxy setting; an empty one is no proxy. Its errors never repeat the address, which can hold a password.
func ParseProxy(s string) (*url.URL, error) {
	if s == "" {
		return nil, nil
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Hostname() == "" || u.Port() == "":
		return nil, errors.New("give an address like http://127.0.0.1:1080 or socks5://127.0.0.1:1080")
	case u.Scheme != "http" && u.Scheme != "socks5":
		return nil, errors.New("the scheme is http or socks5")
	case u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("give the address only, with no path or query")
	}
	return u, nil
}

// proxyCommand is the value of ssh's ProxyCommand. ssh puts an "exec" in front of it itself.
func proxyCommand() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe = strings.TrimSuffix(exe, " (deleted)") // what Linux adds once an upgrade has replaced the file
	exe = strings.ReplaceAll(strings.ReplaceAll(exe, "%", "%%"), "'", `'\''`)
	return "'" + exe + "' " + ConnectCommand + " %h %p", nil
}

// Connect is what runs as ssh's ProxyCommand: it joins in and out to host:port, through the proxy.
func Connect(host, port string, in io.Reader, out io.Writer) error {
	proxy, err := ParseProxy(os.Getenv(proxyVar))
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	if proxy == nil {
		return errors.New("no proxy was given (ssh runs this command by itself)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	conn, r, err := dialThrough(ctx, proxy, host, port)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		io.Copy(conn, in)
		conn.Close()
	}()
	if n, _ := io.Copy(out, r); n == 0 {
		// Many proxies accept first and connect afterwards, so this is how a refusal looks.
		return fmt.Errorf("the proxy closed the connection before %s:%s answered", host, port)
	}
	return nil
}

// dialThrough returns a connection to host:port and the reader to read it with, which may hold bytes already received.
func dialThrough(ctx context.Context, proxy *url.URL, host, port string) (net.Conn, io.Reader, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot connect to the proxy: %w", err)
	}
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	r := bufio.NewReader(conn)
	if proxy.Scheme == "http" {
		err = httpConnect(conn, r, proxy, net.JoinHostPort(host, port))
	} else {
		err = socks5(conn, r, proxy, host, port)
	}
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("the proxy: %w", err)
	}
	conn.SetDeadline(time.Time{})
	return conn, r, nil
}

func httpConnect(w io.Writer, r *bufio.Reader, proxy *url.URL, addr string) error {
	head := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if proxy.User != nil {
		pass, _ := proxy.User.Password()
		head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+pass)) + "\r\n"
	}
	if _, err := io.WriteString(w, head+"\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("answered %d", resp.StatusCode)
	}
	return nil
}

func socks5(w io.Writer, r io.Reader, proxy *url.URL, host, port string) error {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || len(host) > 255 {
		return errors.New("bad address")
	}
	method := byte(0)
	if proxy.User != nil {
		method = 2
	}
	if _, err := w.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	var two [2]byte
	if _, err := io.ReadFull(r, two[:]); err != nil {
		return err
	}
	if two[0] != 5 || two[1] != method {
		return errors.New("no way to sign in that both sides accept")
	}
	if method == 2 {
		user := proxy.User.Username()
		pass, _ := proxy.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("the user name or password is too long")
		}
		ask := append([]byte{1, byte(len(user))}, user...)
		ask = append(append(ask, byte(len(pass))), pass...)
		if _, err := w.Write(ask); err != nil {
			return err
		}
		if _, err := io.ReadFull(r, two[:]); err != nil {
			return err
		}
		if two[1] != 0 {
			return errors.New("the user name or password was refused")
		}
	}
	// The name is sent as it is: the proxy looks it up, which is part of what it is there for.
	ask := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if _, err := w.Write(binary.BigEndian.AppendUint16(ask, uint16(p))); err != nil {
		return err
	}
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("could not connect to %s (SOCKS answer %d)", host, head[1])
	}
	var n int64
	switch head[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		n = int64(l[0])
	default:
		return errors.New("an answer that makes no sense")
	}
	_, err = io.CopyN(io.Discard, r, n+2)
	return err
}
