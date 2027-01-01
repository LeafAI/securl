package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appCall(t *testing.T, a *App, in map[string]any) (appOut, string) {
	t.Helper()
	b, _ := json.Marshal(in)
	if !Handles(b) {
		t.Errorf("%v is not taken for setup", in["method"])
	}
	raw := a.Call(b)
	var out appOut
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out, string(raw)
}

func TestTheAppNeverSeesTheKeyOfTheBot(t *testing.T) {
	a := &App{HTTP: &http.Client{Transport: &org{t: t, bots: map[string]string{}}}}
	if out, _ := appCall(t, a, map[string]any{"method": "setup.start", "machines": []Choice{{}}}); out.Error == "" {
		t.Error("started without Zulip")
	}
	out, raw := appCall(t, a, map[string]any{"method": "setup.connect", "site": "https://chat.example.invalid", "email": "me@example.invalid", "password": personPass})
	if out.Error != "" || out.Channel == "" || strings.Contains(raw, newBotKey) || strings.Contains(raw, personKey) {
		t.Errorf("%s", raw)
	}
	a.note(Event{Step: "code", Text: "securl-pair:SECRET"})
	out, raw = appCall(t, a, map[string]any{"method": "setup.events"})
	if !bytes.HasPrefix(out.Picture, []byte("\x89PNG")) || strings.Contains(raw, "SECRET") {
		t.Errorf("the code must come as a picture: %.80s", raw)
	}
	a.note(Event{Step: "digits", Text: "123456"})
	if out, _ = appCall(t, a, map[string]any{"method": "setup.events", "after": 1}); out.Picture != nil || len(out.Events) != 1 || out.Events[0].Text != "123456" {
		t.Errorf("%+v", out)
	}
}

func TestTheAppIsToldWhatAnAdministratorHasToDo(t *testing.T) {
	a := &App{HTTP: &http.Client{Transport: &org{t: t, bots: map[string]string{}, deny: "POST bots"}}}
	if out, raw := appCall(t, a, map[string]any{"method": "setup.connect", "site": "https://chat.example.invalid", "email": "me@example.invalid", "password": personPass}); !out.AskAdmin {
		t.Errorf("%s", raw)
	}
}

func TestASetupOfTheAppCanBeStopped(t *testing.T) {
	files := t.TempDir()
	os.WriteFile(filepath.Join(files, "securl_macos.pkg"), nil, 0o600)
	a := &App{Files: files, settings: &joinSettings, Window: func(context.Context, string, string) error { return nil }}
	for _, bad := range [][]Choice{{{}, {Host: "-oX"}}, {{}, {Host: "a"}, {Host: "a"}}} {
		if out, _ := appCall(t, a, map[string]any{"method": "setup.start", "machines": bad}); out.Error == "" {
			t.Errorf("%v was started", bad)
		}
	}
	appCall(t, a, map[string]any{"method": "setup.start", "machines": []Choice{{}}})
	if out, _ := appCall(t, a, map[string]any{"method": "setup.start", "machines": []Choice{{}}}); out.Error == "" {
		t.Error("two at once")
	}
	appCall(t, a, map[string]any{"method": "setup.stop"})
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if out, _ := appCall(t, a, map[string]any{"method": "setup.events"}); !out.Running {
			break
		}
		if time.Now().After(end) {
			t.Fatal("it goes on")
		}
	}
}
