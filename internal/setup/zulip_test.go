package setup

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/zulip"
)

// org is a Zulip organization with one person in it, as far as setup uses one.
type org struct {
	t          *testing.T
	deny       string // the path that an administrator has forbidden
	blind      bool   // the bot cannot see messages
	bots       map[string]string
	removed    int
	private    bool
	principals string
	sent       string
}

const (
	personKey  = "key-of-the-person-0123456789abcd"
	newBotKey  = "key-of-the-new-bot-0123456789abc"
	personPass = "the password of the person"
)

func (o *org) RoundTrip(r *http.Request) (*http.Response, error) {
	reply := func(code int, v map[string]any) (*http.Response, error) {
		v["msg"], _ = v["msg"].(string)
		if v["result"] = "success"; code != 200 {
			v["result"] = "error"
		}
		b, _ := json.Marshal(v)
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	}
	var form url.Values
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(b))
	}
	who, key, auth := r.BasicAuth()
	path := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1/")
	if path == "POST fetch_api_key" {
		if auth {
			o.t.Error("the sign-in carries a key")
		}
		if form.Get("password") != personPass {
			return reply(403, map[string]any{"msg": "Your username or password is incorrect"})
		}
		return reply(200, map[string]any{"api_key": personKey, "email": "me@example.invalid"})
	}
	want := personKey
	if strings.HasSuffix(path, "messages") || strings.Contains(path, "messages/") {
		want = newBotKey
	}
	if key != want {
		o.t.Errorf("%s as %s with the wrong key", path, who)
	}
	if o.deny != "" && path == o.deny {
		return reply(400, map[string]any{"msg": "Insufficient permission"})
	}
	switch {
	case path == "GET users/me":
		return reply(200, map[string]any{"user_id": 7, "email": who})
	case path == "POST bots":
		o.bots[form.Get("full_name")] = form.Get("short_name") + "-bot@example.invalid"
		return reply(200, map[string]any{"user_id": 9, "api_key": newBotKey})
	case path == "GET bots":
		list := []map[string]any{{"username": "other@example.invalid", "api_key": "another"}}
		for n, e := range o.bots {
			list = append(list, map[string]any{"full_name": n, "username": e, "api_key": newBotKey})
		}
		return reply(200, map[string]any{"bots": list})
	case path == "DELETE bots/9":
		o.removed++
		return reply(200, map[string]any{})
	case path == "POST users/me/subscriptions":
		o.private, o.principals = form.Get("invite_only") == "true", form.Get("principals")
		return reply(200, map[string]any{})
	case path == "POST messages":
		o.sent = form.Get("content")
		return reply(200, map[string]any{"id": 42})
	case path == "GET messages":
		if o.blind {
			return reply(200, map[string]any{"messages": []any{}})
		}
		return reply(200, map[string]any{"messages": []map[string]any{{"id": 42, "content": o.sent}}})
	case path == "DELETE messages/42":
		return reply(200, map[string]any{})
	}
	o.t.Errorf("unexpected %s", path)
	return reply(404, map[string]any{})
}

func connect(t *testing.T, o *org, pass string) (Settings, error) {
	t.Helper()
	o.t, o.bots = t, map[string]string{}
	return Connect(t.Context(), "https://chat.example.invalid/", "me@example.invalid", pass, &http.Client{Transport: o})
}

func TestConnectMakesABotAndAPrivateChannel(t *testing.T) {
	o := &org{}
	s, err := connect(t, o, personPass)
	if err != nil {
		t.Fatal(err)
	}
	if s.Key != newBotKey || s.Email != s.Channel+"-bot@example.invalid" || s.UserID != 7 || !o.private || o.principals != "[7,9]" || o.removed != 0 {
		t.Errorf("%+v, private %v, members %s, removed %d", s, o.private, o.principals, o.removed)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), personKey) || strings.Contains(string(b), personPass) {
		t.Error("the login of the person is kept")
	}
	if again, _ := connect(t, &org{}, personPass); again.Channel == s.Channel {
		t.Error("the same name twice: Zulip would join a channel that exists")
	}
}

func TestConnectSaysWhatIsMissingAndLeavesNoBot(t *testing.T) {
	_, err := connect(t, &org{}, "wrong")
	if !errors.Is(err, zulip.ErrSignIn) || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a wrong password: %v", err)
	}
	for deny, removed := range map[string]int{"POST bots": 0, "POST users/me/subscriptions": 1} {
		o := &org{deny: deny}
		var ask *AskAdmin
		if _, err := connect(t, o, personPass); !errors.As(err, &ask) || o.removed != removed {
			t.Errorf("%s: %v, %d bots removed", deny, err, o.removed)
		}
	}
	o := &org{blind: true}
	if _, err := connect(t, o, personPass); err == nil || o.removed != 1 {
		t.Errorf("a bot that cannot read: %v, %d removed", err, o.removed)
	}
}

func TestSettingsThatSomebodyTyped(t *testing.T) {
	good := Settings{Site: "https://chat.example.invalid", Email: "b@example.invalid", Key: newBotKey, UserID: 7, Channel: "c"}
	if err := Check(t.Context(), good, &http.Client{Transport: &org{t: t}}); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Settings){"no key": func(s *Settings) { s.Key = "" }, "http": func(s *Settings) { s.Site = "http://x.example" },
		"no user": func(s *Settings) { s.UserID = 0 }, "no channel": func(s *Settings) { s.Channel = "" }} {
		s := good
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
