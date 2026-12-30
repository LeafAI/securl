package mcpserver_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/browsertest"
	"github.com/LeafAI/securl/internal/config"
)

const (
	linkBotKey = "dedicated-link-bot-test-key-12345"
	hookBotKey = "incoming-webhook-bot-test-key-678"
)

// chat is a Zulip server with a link bot, that reads the channel and writes to one person, and an incoming webhook bot.
type chat struct {
	t    *testing.T
	dms  *recorder
	mu   sync.Mutex
	next int
	msgs map[int][2]string // topic, content
	// what the server was asked
	deleted  int
	posted   []string
	noRead   bool
	failHook int // this many posts are answered with 502
}

func newChat(t *testing.T) *chat {
	return &chat{t: t, dms: &recorder{}, msgs: map[int][2]string{}, next: 100}
}

func (c *chat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	answer := func(status int, v any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/api/v1/external/json" {
		q := r.URL.Query()
		if q.Get("api_key") != hookBotKey || q.Get("stream") != "securl answers" || r.Method != "POST" {
			answer(401, map[string]string{"result": "error", "msg": "Invalid API key"})
			return
		}
		if c.failHook > 0 {
			c.failHook--
			answer(502, map[string]string{})
			return
		}
		b, _ := io.ReadAll(r.Body)
		c.posted = append(c.posted, string(b))
		var v map[string]any
		if json.Unmarshal(b, &v) != nil {
			answer(400, map[string]string{"result": "error", "msg": "Malformed payload"})
			return
		}
		pretty, _ := json.MarshalIndent(v, "", "  ")
		c.next++
		c.msgs[c.next] = [2]string{q.Get("topic"), "```json\n" + string(pretty) + "\n```"}
		answer(200, map[string]string{"result": "success", "msg": ""})
		return
	}
	if _, key, _ := r.BasicAuth(); key != linkBotKey {
		c.t.Errorf("%s %s with another key", r.Method, r.URL.Path)
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/v1/messages":
		if c.noRead {
			answer(400, map[string]string{"result": "error", "msg": "Invalid channel name"})
			return
		}
		var narrow []map[string]string
		json.Unmarshal([]byte(r.URL.Query().Get("narrow")), &narrow)
		topic := ""
		for _, n := range narrow {
			if n["operator"] == "topic" {
				topic = n["operand"]
			}
		}
		after, _ := strconv.Atoi(r.URL.Query().Get("anchor"))
		list := []map[string]any{}
		for id := 100; id <= c.next; id++ {
			if m, ok := c.msgs[id]; ok && m[0] == topic && id > after {
				list = append(list, map[string]any{"id": id, "content": m[1], "subject": m[0], "display_recipient": "securl answers"})
			}
		}
		answer(200, map[string]any{"result": "success", "messages": list})
	case r.Method == "POST" && r.URL.Path == "/api/v1/messages":
		r.ParseForm()
		c.dms.Markdown(r.Context(), "", r.PostForm.Get("content"))
		answer(200, map[string]any{"result": "success", "id": 42})
	case r.Method == "DELETE":
		id, _ := strconv.Atoi(filepath.Base(r.URL.Path))
		delete(c.msgs, id)
		c.deleted++
		answer(200, map[string]string{"result": "success"})
	default:
		c.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
	}
}

func (c *chat) say(topic, content string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	c.msgs[c.next] = [2]string{topic, content}
}

func chatServer(t *testing.T) (*unlockEnv, *chat) {
	t.Helper()
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", linkBotKey)
	keyFile := filepath.Join(t.TempDir(), "answers.key")
	if err := os.WriteFile(keyFile, []byte(hookBotKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newChat(t)
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	t.Setenv("PAGE_ZULIP_STAND_IN", srv.URL)
	hc := &http.Client{Transport: dmTransport(func(r *http.Request) (*http.Response, error) {
		u, _ := url.Parse(srv.URL)
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = u.Scheme, u.Host
		return http.DefaultTransport.RoundTrip(r)
	})}
	e := lockedServer(t, func(cfg *config.Config) {
		cfg.ZulipLinks = &config.ZulipLinks{Site: "https://chat.example.invalid", Email: "links-bot@example.invalid", UserID: 123,
			Answers: &config.ZulipAnswers{Channel: "securl answers", APIKeyFile: keyFile}}
	}, hc)
	return e, c
}

func fragmentOf(t *testing.T, msg string) string {
	t.Helper()
	_, rest, ok := strings.Cut(msg, "index.html#")
	link, _, end := strings.Cut(rest, ")")
	if !ok || !end {
		t.Fatalf("no link in: %s", msg)
	}
	return link
}

// The real page in a real browser: a wrong passphrase, then the right one, and nothing goes through a tunnel.
func TestAnswersComeBackThroughZulip(t *testing.T) {
	browsertest.Require(t)
	e, c := chatServer(t)
	out, _ := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 1})
	id := out["login_id"]

	first := fragmentOf(t, c.dms.wait(t, 1))
	q, _ := url.ParseQuery(first)
	hook, _ := url.Parse(q.Get("u"))
	if hook.Host != "chat.example.invalid" || strings.Contains(first, linkBotKey) {
		t.Fatalf("the link must lead to Zulip and never carry the key of the bot that reads: %s", first)
	}
	// Anybody who has the link can post there.
	c.say(hook.Query().Get("topic"), "hello")
	c.say(hook.Query().Get("topic"), "```json\n{\n  \"securl\": \"junk\"\n}\n```")
	c.mu.Lock()
	c.failHook = 1
	c.mu.Unlock()

	res := browsertest.Drive(t, e.dir, first, "submit", `{"passphrase":"not the right passphrase"}`, "")
	if !strings.Contains(res.Msg, "You can close this page") {
		t.Fatalf("the page said %q, errors %v", res.Msg, res.Errors)
	}
	second := c.dms.wait(t, 2)
	if !strings.Contains(second, "asked for again") {
		t.Errorf("the second message says why there is one:\n%s", second)
	}
	browsertest.Drive(t, e.dir, fragmentOf(t, second), "submit", fmt.Sprintf(`{"passphrase":%q}`, e2ePass), "")
	if out, bad := e.call(t, "vault_unlock", map[string]any{"unlock_id": id, "max_block_seconds": 20}); bad || out["status"] != "unlocked" {
		t.Fatalf("%v", out)
	}
	if last := c.dms.wait(t, 3); !strings.Contains(last, "**Vault unlock**: done.") {
		t.Errorf("the person is told how it ended: %s", last)
	}
	e.app.Drain(15 * time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted != 2 || len(c.posted) != 2 {
		t.Errorf("%d posted, %d deleted", len(c.posted), c.deleted)
	}
	for _, p := range c.posted {
		var sent struct {
			Answer string `json:"securl"`
		}
		json.Unmarshal([]byte(p), &sent)
		browsertest.RequireAES256GCM(t, sent.Answer)
		if strings.Contains(p, "passphrase") || !strings.Contains(p, "BEGIN PGP MESSAGE") {
			t.Errorf("posted in the clear: %.80s", p)
		}
	}
	if log, _ := os.ReadFile(e.audit); strings.Contains(string(log), hookBotKey) || !strings.Contains(string(log), `"tunnel":"zulip"`) {
		t.Error("the audit log names the route and never a key")
	}
}

func TestRejectingThroughZulipIsHeard(t *testing.T) {
	browsertest.Require(t)
	e, c := chatServer(t)
	out, _ := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 1})
	browsertest.Drive(t, e.dir, fragmentOf(t, c.dms.wait(t, 1)), "reject", "", "not now")
	got, bad := e.call(t, "vault_unlock", map[string]any{"unlock_id": out["login_id"], "max_block_seconds": 20})
	if !bad || got["code"] != "user_rejected" {
		t.Fatalf("%v", got)
	}
	if last := c.dms.wait(t, 2); !strings.Contains(last, "rejected") {
		t.Errorf("%s", last)
	}
}

func TestATunnelIsUsedWhenTheChannelCannotBeRead(t *testing.T) {
	e, c := chatServer(t)
	c.noRead = true
	out, _ := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 1})
	msg := c.dms.wait(t, 1)
	if strings.Contains(msg, "chat.example.invalid") {
		t.Fatal("the link leads to a channel that nobody reads")
	}
	answerRound(t, msg, map[string]string{"passphrase": e2ePass})
	if got, bad := e.call(t, "vault_unlock", map[string]any{"unlock_id": out["login_id"], "max_block_seconds": 20}); bad || got["status"] != "unlocked" {
		t.Fatalf("%v", got)
	}
}
