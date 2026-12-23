package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/LeafAI/securl/internal/site"
)

// wsRqSite is a site with a terminal: it checks the session's cookie and repeats what it is sent.
func wsRqSite(t *testing.T) *rqSite {
	t.Helper()
	rs := &rqSite{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		rs.seen = append(rs.seen, rqSeen{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Cookie: r.Header.Get("Cookie"), Auth: r.Header.Get("Authorization")})
		rs.mu.Unlock()
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.Write(r.Context(), websocket.MessageText, []byte("hello "+r.Header.Get("Cookie")))
		for {
			_, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			c.Write(r.Context(), websocket.MessageText, []byte("got:"+string(b)))
		}
	}))
	t.Cleanup(rs.Close)
	return rs
}

func TestRequestOpensAWebSocketWithTheSessionOfTheSite(t *testing.T) {
	rs := wsRqSite(t)
	g := withSession(t, rs, nil)
	out, isErr := g.call(t, toolRequest, map[string]any{"url": "ws" + strings.TrimPrefix(rs.URL, "http"), "method": "GET", "path": "/term",
		"query": map[string]any{"shell": "sh"}, "messages": []string{"SECRET-COMMAND", "last"}, "until": "got:last"})
	if isErr {
		t.Fatalf("%v", out)
	}
	seen := rs.last()
	if !strings.Contains(seen.Cookie, rqCookie) || seen.Auth != "Bearer "+rqBearer || seen.Query != "shell=sh" {
		t.Errorf("%+v", seen)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), rqCookie) || !strings.Contains(string(raw), "got:SECRET-COMMAND") {
		t.Errorf("%s", raw)
	}
	if out["status"] != float64(101) || out["ended"] != "until" || out["messages_sent"] != float64(2) {
		t.Errorf("%s", raw)
	}
}

func TestKubeSphereWebSocketCarriesTheTokenAsACookieAndARequestDoesNot(t *testing.T) {
	rs := wsRqSite(t)
	g := withSessionAs(t, rs, "kubesphere", nil)
	d, _ := site.Resolve("kubesphere", nil)
	g.s.core.cache.Put(mustURL(t, rs.URL), d, &site.Session{Headers: map[string]string{"Authorization": "Bearer " + rqBearer}, Tokens: map[string]string{"access_token": rqBearer}})
	out, isErr := g.call(t, toolRequest, map[string]any{"url": "ws" + strings.TrimPrefix(rs.URL, "http"), "method": "GET", "path": "/term", "messages": []string{"x"}, "until": "got:x"})
	raw, _ := json.Marshal(out)
	if isErr || rs.last().Cookie != "token="+rqBearer || strings.Contains(string(raw), rqBearer) {
		t.Errorf("%+v %s", rs.last(), raw)
	}
	g.call(t, toolRequest, map[string]any{"url": rs.URL, "method": "GET", "path": "/plain"})
	if rs.last().Path != "/plain" || rs.last().Cookie != "" {
		t.Errorf("a plain request is unchanged: %+v", rs.last())
	}
}

func TestRequestWebSocketRefusals(t *testing.T) {
	rs := wsRqSite(t)
	ws := "ws" + strings.TrimPrefix(rs.URL, "http")
	g := withSession(t, rs, nil)
	for name, args := range map[string]map[string]any{
		"messages on a plain request": {"url": rs.URL, "method": "GET", "path": "/", "messages": []string{"x"}},
		"until on a plain request":    {"url": rs.URL, "method": "GET", "path": "/", "until": "x"},
		"a body":                      {"url": ws, "method": "GET", "path": "/", "text": "x"},
		"another method":              {"url": ws, "method": "POST", "path": "/"},
	} {
		if out, isErr := g.call(t, toolRequest, args); !isErr || out["code"] != "invalid_argument" {
			t.Errorf("%s: %v", name, out)
		}
	}
	if out, isErr := g.call(t, toolSessionOpen, map[string]any{"url": ws}); !isErr || out["code"] != "invalid_argument" {
		t.Errorf("only request takes ws://: %v", out)
	}
	if out, isErr := withSessionAs(t, rs, "archery", nil).call(t, toolRequest, map[string]any{"url": ws, "method": "GET", "path": "/"}); !isErr || out["code"] != "request_not_allowed" {
		t.Errorf("archery: %v", out)
	}
	if rs.count() != 0 {
		t.Errorf("%d requests reached the site", rs.count())
	}
}

func TestAuditNeverHoldsTheTextOfWebSocketMessages(t *testing.T) {
	m := auditArguments(RequestInput{URL: "wss://ks.example/x?y=z", Method: "GET", Path: "/t", Messages: []string{"SECRET", "ab"}, Until: "SECRET"})
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "SECRET") || m["message_count"] != 2 || m["message_bytes"] != 8 || m["origin"] != "wss://ks.example" {
		t.Errorf("%s", raw)
	}
}
