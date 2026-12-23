package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/LeafAI/securl/internal/site"
)

const (
	wsCookie = "WS-COOKIE-VALUE-0123456789"
	wsBearer = "WS-BEARER-VALUE-9876543210"
)

// wsSite runs one handler for each connection it upgrades, and counts every request that reached it.
func wsSite(t *testing.T, opts *websocket.AcceptOptions, h func(ctx context.Context, c *websocket.Conn, r *http.Request)) (*url.URL, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		c, err := websocket.Accept(w, r, opts)
		if err != nil {
			return
		}
		defer c.CloseNow()
		h(r.Context(), c, r)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return u, &hits
}

func wsSession() *site.Session {
	return &site.Session{
		Cookies: []*http.Cookie{{Name: "sid", Value: wsCookie, Path: "/"}},
		Headers: map[string]string{"Authorization": "Bearer " + wsBearer},
	}
}

func wsProxy() *Proxy { return &Proxy{HC: &http.Client{Timeout: 5 * time.Second}} }

func wsRequest(base *url.URL, messages ...string) Request {
	return Request{Base: base, Method: "GET", Path: "/term", Messages: messages, Timeout: 5 * time.Second}
}

func wsEcho(ctx context.Context, c *websocket.Conn, _ *http.Request) {
	for {
		typ, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		if c.Write(ctx, typ, append([]byte("echo:"), b...)) != nil {
			return
		}
	}
}

func TestWebSocketSendsTheCredentialsAndScrubsWhatComesBack(t *testing.T) {
	base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, r *http.Request) {
		c.Write(ctx, websocket.MessageText, []byte(r.Header.Get("Cookie")+" "+r.Header.Get("Authorization")+" "+r.Header.Get("Origin")+" "+r.URL.RawQuery))
		c.Close(websocket.StatusNormalClosure, "bye "+wsCookie)
	})
	r := wsRequest(base)
	r.Query = map[string][]string{"shell": {"sh"}}
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 101 || res.Ended != EndedClosed || res.CloseCode != 1000 || len(res.Messages) != 1 {
		t.Fatalf("%+v", res)
	}
	got := res.Messages[0].Text
	if strings.Contains(got+res.CloseReason, wsCookie) || strings.Contains(got, wsBearer) {
		t.Errorf("a credential came back: %+v", res)
	}
	if !strings.Contains(got, "sid=") || res.Redactions < 3 {
		t.Errorf("the credentials must have been sent and removed: %+v", res)
	}
	if !strings.Contains(got, base.Scheme+"://"+base.Host) || !strings.Contains(got, "shell=sh") {
		t.Errorf("origin and query: %q", got)
	}
}

func TestWebSocketSendsTheMessagesInOrderAndStopsAtUntil(t *testing.T) {
	base, _ := wsSite(t, nil, wsEcho)
	r := wsRequest(base, "one", "two", "three")
	r.Until = "echo:three"
	start := time.Now()
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ended != EndedUntil || len(res.Messages) != 3 || res.Messages[0].Text != "echo:one" || res.Messages[2].Text != "echo:three" {
		t.Errorf("%+v", res)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("until must end the wait early")
	}
}

func TestWebSocketFindsUntilAcrossTwoMessages(t *testing.T) {
	base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, _ *http.Request) {
		c.Write(ctx, websocket.MessageText, []byte("FIN"))
		c.Write(ctx, websocket.MessageText, []byte("ISHED"))
		<-ctx.Done()
	})
	r := wsRequest(base)
	r.Until = "FINISHED"
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil || res.Ended != EndedUntil {
		t.Errorf("%+v %v", res, err)
	}
}

func TestWebSocketTimeoutReturnsWhatArrived(t *testing.T) {
	base, _ := wsSite(t, nil, wsEcho)
	r := wsRequest(base, "hello")
	r.Timeout = 300 * time.Millisecond
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ended != EndedTimeout || len(res.Messages) != 1 || res.Messages[0].Text != "echo:hello" {
		t.Errorf("%+v", res)
	}
}

func TestWebSocketWithholdsACredentialSplitAcrossMessages(t *testing.T) {
	base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, _ *http.Request) {
		c.Write(ctx, websocket.MessageText, []byte("x "+wsCookie[:12]))
		c.Write(ctx, websocket.MessageText, []byte(wsCookie[12:]+" y"))
		c.Close(websocket.StatusNormalClosure, "")
	})
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), wsRequest(base))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Withheld || len(res.Messages) != 0 {
		t.Errorf("%+v", res)
	}
}

func TestWebSocketBinaryMessages(t *testing.T) {
	base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, _ *http.Request) {
		c.Write(ctx, websocket.MessageBinary, []byte{0, 1, 0xff})
		c.Write(ctx, websocket.MessageBinary, append([]byte{0, 0xff}, wsCookie...))
		c.Close(websocket.StatusNormalClosure, "")
	})
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), wsRequest(base))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Withheld || len(res.Messages) != 1 || !res.Messages[0].IsBase64 || res.Messages[0].Text != base64.StdEncoding.EncodeToString([]byte{0, 1, 0xff}) {
		t.Errorf("%+v", res)
	}
}

func TestWebSocketStopsAtTheSizeLimit(t *testing.T) {
	for name, size := range map[string]int{"many small messages": 40, "one message past the limit": 5000} {
		base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, _ *http.Request) {
			for c.Write(ctx, websocket.MessageText, []byte(strings.Repeat("a", size))) == nil {
			}
		})
		p := wsProxy()
		p.MaxResponseBytes = 100
		res, err := p.WebSocket(context.Background(), wsSession(), wsRequest(base))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n := 0
		for _, m := range res.Messages {
			n += len(m.Text)
		}
		if res.Ended != EndedLimit || !res.Truncated || n > 100 {
			t.Errorf("%s: %d bytes, %+v", name, n, res)
		}
	}
}

func TestWebSocketRefusedHandshakeIsAnAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not for "+wsBearer, 403)
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), wsRequest(base, "never sent"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 403 || !strings.Contains(res.Body, "not for") || strings.Contains(res.Body, wsBearer) || res.Ended != "" {
		t.Errorf("%+v", res)
	}
}

func TestWebSocketDoesNotFollowARedirect(t *testing.T) {
	other, hits := wsSite(t, nil, wsEcho)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.String()+"/term", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), wsRequest(base))
	if err != nil || res.Status != 307 || hits.Load() != 0 {
		t.Errorf("%+v %v, the other site was asked %d times", res, err, hits.Load())
	}
}

func TestWebSocketSubprotocol(t *testing.T) {
	base, _ := wsSite(t, &websocket.AcceptOptions{Subprotocols: []string{"v4.channel.k8s.io"}}, func(ctx context.Context, c *websocket.Conn, _ *http.Request) {
		c.Write(ctx, websocket.MessageText, []byte(c.Subprotocol()))
		c.Close(websocket.StatusNormalClosure, "")
	})
	r := wsRequest(base)
	r.Headers = map[string]string{"sec-websocket-protocol": "v5.channel.k8s.io, v4.channel.k8s.io"}
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil || len(res.Messages) != 1 || res.Messages[0].Text != "v4.channel.k8s.io" {
		t.Errorf("%+v %v", res, err)
	}
}

func TestWebSocketRefusesBeforeAnythingIsSent(t *testing.T) {
	base, hits := wsSite(t, nil, wsEcho)
	for name, change := range map[string]func(*Request){
		"method":           func(r *Request) { r.Method = "POST" },
		"json body":        func(r *Request) { r.JSON = []byte(`{}`) },
		"text body":        func(r *Request) { r.Text = "x" },
		"follow redirects": func(r *Request) { r.FollowRedirects = true },
		"cookie":           func(r *Request) { r.Headers = map[string]string{"Cookie": "a=b"} },
		"authorization":    func(r *Request) { r.Headers = map[string]string{"Authorization": "Bearer x"} },
		"upgrade":          func(r *Request) { r.Headers = map[string]string{"Upgrade": "websocket"} },
		"handshake key":    func(r *Request) { r.Headers = map[string]string{"Sec-WebSocket-Key": "x"} },
		"extensions":       func(r *Request) { r.Headers = map[string]string{"Sec-WebSocket-Extensions": "x"} },
		"a token as a subprotocol": func(r *Request) {
			r.Headers = map[string]string{"Sec-WebSocket-Protocol": "base64url.bearer.authorization.k8s.io.eA"}
		},
		"a malformed subprotocol":    func(r *Request) { r.Headers = map[string]string{"Sec-WebSocket-Protocol": "a b"} },
		"another host in the path":   func(r *Request) { r.Path = "//evil.example/x" },
		"a message that is not text": func(r *Request) { r.Messages = []string{"\xff"} },
		"too many messages":          func(r *Request) { r.Messages = make([]string, maxMessages+1) },
		"too much to send":           func(r *Request) { r.Messages = []string{strings.Repeat("a", defaultMaxRequest+1)} },
		"a site with a guard":        func(r *Request) { r.Guard = func(string, string, []string, []string) string { return "" } },
	} {
		r := wsRequest(base, "x")
		change(&r)
		if _, err := wsProxy().WebSocket(context.Background(), wsSession(), r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the site", hits.Load())
	}
}

func TestWebSocketHandshakeCookiesAreSentScrubbedAndNotKept(t *testing.T) {
	const extra = "HANDSHAKE-ONLY-VALUE-55555"
	base, _ := wsSite(t, nil, func(ctx context.Context, c *websocket.Conn, r *http.Request) {
		got, _ := r.Cookie("token")
		c.Write(ctx, websocket.MessageText, []byte(fmt.Sprint(got != nil && got.Value == extra)+" "+r.Header.Get("Cookie")))
		c.Close(websocket.StatusNormalClosure, "")
	})
	r := wsRequest(base)
	r.HandshakeCookies = []*http.Cookie{{Name: "token", Value: extra, Path: "/"}}
	res, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if err != nil || len(res.Messages) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := res.Messages[0].Text; !strings.HasPrefix(got, "true ") || strings.Contains(got, extra) || strings.Contains(got, wsCookie) {
		t.Errorf("%q", got)
	}
	if res.NewSession != nil {
		t.Errorf("the session must not take the handshake's cookie: %+v", res.NewSession.Cookies)
	}
}

func TestWebSocketExpiredSessionAndUnreachableSite(t *testing.T) {
	base, hits := wsSite(t, nil, wsEcho)
	s := wsSession()
	s.ExpiresAt = time.Now().Add(-time.Second)
	if _, err := wsProxy().WebSocket(context.Background(), s, wsRequest(base)); !errors.Is(err, ErrSessionExpired) || hits.Load() != 0 {
		t.Errorf("%v", err)
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	dead, _ := url.Parse(gone.URL)
	gone.Close()
	r := wsRequest(dead)
	r.Query = map[string][]string{"q": {"QUERY-VALUE"}}
	_, err := wsProxy().WebSocket(context.Background(), wsSession(), r)
	if !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), "QUERY-VALUE") {
		t.Errorf("%v", err)
	}
}

func TestDoRefusesTheWebSocketFields(t *testing.T) {
	base, hits := wsSite(t, nil, wsEcho)
	for _, r := range []Request{{Messages: []string{"x"}}, {Until: "x"}} {
		r.Base, r.Method, r.Path = base, "GET", "/"
		if _, err := wsProxy().Do(context.Background(), wsSession(), r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v", err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the site", hits.Load())
	}
}
