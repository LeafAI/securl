package mcpserver_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/config"
)

type dmTransport func(*http.Request) (*http.Response, error)

func (f dmTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func zulipLinkServer(t *testing.T, reject bool) (*unlockEnv, *recorder) {
	t.Helper()
	const key = "dedicated-link-bot-test-key-12345"
	const email = "links-bot@example.invalid"
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", key)
	dm := &recorder{}
	hc := &http.Client{Transport: dmTransport(func(r *http.Request) (*http.Response, error) {
		name, pass, ok := r.BasicAuth()
		if !ok || name != email || pass != key || r.Method != "POST" || r.URL.String() != "https://chat.example.invalid/api/v1/messages" {
			t.Error("wrong link bot or endpoint")
		}
		if r.ParseForm() != nil || len(r.PostForm) != 3 || r.PostForm.Get("type") != "direct" || r.PostForm.Get("to") != "[123]" {
			t.Error("expected only one DM recipient")
		}
		msg := r.PostForm.Get("content")
		dm.Markdown(r.Context(), "", msg)
		reply := `{"result":"success","id":42}`
		status := http.StatusOK
		if reject {
			status = http.StatusBadRequest
			data, _ := json.Marshal(map[string]string{"result": "error", "msg": "private error " + key + msg})
			reply = string(data)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(reply)), Header: http.Header{}}, nil
	})}
	e := lockedServer(t, func(c *config.Config) {
		c.ZulipLinks = &config.ZulipLinks{Site: "https://chat.example.invalid", Email: email, UserID: 123}
		c.Security.LinkViaAgent = true
		c.DingTalk.Webhook = ""
		if !reject {
			c.DingTalk.Webhook = "https://robot.example.invalid"
		}
	}, hc)
	return e, dm
}

func TestZulipLinksUnlockLoginTOTPAndClose(t *testing.T) {
	e, dm := zulipLinkServer(t, false)
	call := func(tool string, args map[string]any, status string) any {
		t.Helper()
		out, bad := e.call(t, tool, args)
		if bad || out["status"] != status || out["link"] != nil || out["key_code"] != nil || out["instruction"] != nil {
			t.Fatalf("%s: status %v, error %v, code %v, expected %s without a link", tool, out["status"], bad, out["code"], status)
		}
		return out["login_id"]
	}
	answer := func(n int, fields map[string]string) {
		t.Helper()
		msg := dm.wait(t, n)
		if !strings.Contains(msg, "Key code") || !strings.Contains(msg, "Request origin") || !strings.Contains(msg, "](") || !strings.Contains(msg, "#") {
			t.Fatal("incomplete DM")
		}
		answerRound(t, msg, fields)
	}
	unlock := call("vault_unlock", map[string]any{"max_block_seconds": 1}, "pending")
	answer(1, map[string]string{"passphrase": e2ePass})
	call("vault_unlock", map[string]any{"unlock_id": unlock, "max_block_seconds": 10}, "unlocked")
	site := fakeGitLab()
	defer site.Close()
	login := call("session_open", map[string]any{"url": site.URL, "site": "gitlab", "max_block_seconds": 1}, "pending")
	answer(2, map[string]string{"username": "alice", "password": "pw"})
	answer(3, map[string]string{"code": "123456"})
	call("session_wait", map[string]any{"login_id": login, "max_block_seconds": 10}, "ok")
	closeID := call("session_close", map[string]any{"url": site.URL, "max_block_seconds": 1}, "pending")
	answer(4, map[string]string{"confirm": "DELETE"})
	call("session_close", map[string]any{"url": site.URL, "close_id": closeID, "max_block_seconds": 10}, "closed")
	if len(dm.all()) != 4 || len(e.rec.all()) != 0 {
		t.Fatal("unexpected duplicate or DingTalk delivery")
	}
	log, err := os.ReadFile(e.audit)
	if err != nil || strings.Contains(string(log), "index.html#") {
		t.Fatal("missing audit log or leaked link")
	}
	rounds := 0
	for line := range strings.Lines(string(log)) {
		var event audit.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(event.Event, "_round") {
			rounds++
			if event.Delivery != "zulip" {
				t.Errorf("wrong delivery on %s", event.Event)
			}
		}
	}
	if rounds != 4 {
		t.Errorf("got %d audited rounds, want 4", rounds)
	}
}

func TestZulipLinksRefusalNeverFallsBackOrExposesTheBody(t *testing.T) {
	e, dm := zulipLinkServer(t, true)
	out, bad := e.call(t, "vault_unlock", map[string]any{"max_block_seconds": 10})
	data, _ := json.Marshal(out)
	if !bad || out["code"] != "notify_failed" || len(dm.all()) != 1 || len(e.rec.all()) != 0 {
		t.Fatalf("expected one failed DM, got %v", out["code"])
	}
	log, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private error", "dedicated-link-bot", "index.html#", "Key code"} {
		if strings.Contains(string(data)+string(log), secret) {
			t.Error("private message or server response escaped")
		}
	}
}
