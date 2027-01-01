package setup

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/devicechannel/chatfake"
)

// A whole session: this computer, a server and a server with a package. Windows and ssh are stand-ins; the sockets are real.
func TestASessionFromTheChoiceToTheLastTest(t *testing.T) {
	chat := &chatfake.Server{}
	files := t.TempDir()
	for _, n := range []string{"securl_macos.pkg", "securl_linux_amd64", "new.rpm"} {
		os.WriteFile(filepath.Join(files, n), []byte("#!/bin/sh\n"), 0o755)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var mu sync.Mutex
	var asked []string
	var scripts []string
	s := Session{Settings: joinSettings, Files: files, Binary: "/usr/local/bin/securl", HTTP: &http.Client{Transport: chat}, Wait: 10 * time.Second,
		Run: func(_ context.Context, host, script string, input []byte) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, script+string(input))
			switch {
			case script == probe && host == "packaged":
				return []byte("os=Linux\narch=x86_64\nsystemd=yes\npackage=rpm\n"), nil
			case script == probe:
				return []byte("os=Linux\narch=x86_64\nsystemd=yes\n"), nil
			case strings.Contains(script, "mktemp"):
				return []byte("/tmp/securl-setup-abc123\n"), nil
			}
			return nil, nil
		}}
	local := regexp.MustCompile(`/tmp/securl-setup-\d+/\d\.sock`)
	s.Window = func(_ context.Context, title, script string) error {
		mu.Lock()
		scripts = append(scripts, script)
		mu.Unlock()
		sock := local.FindString(script)
		if sock == "" {
			t.Errorf("no socket in %s", script)
		}
		b := newBox(t, title, chat)
		go func() {
			c, err := net.Dial("unix", sock)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if err := b.Join(ctx, c); err != nil {
				t.Errorf("%s: %v", title, err)
			}
		}()
		return nil
	}
	steps := map[string]int{}
	err := s.Start(ctx, []Choice{{}, {Host: "server"}, {Host: "packaged", Package: filepath.Join(files, "new.rpm")}}, func(e Event) {
		mu.Lock()
		steps[e.Step]++
		mu.Unlock()
		if e.Step == "code" {
			go scan(ctx, t, chat, e.Text)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if steps["installing"] != 3 || steps["window"] != 3 || steps["ready"] != 3 || steps["done"] != 3 || steps["code"] != 1 || steps["digits"] != 1 {
		b, _ := json.Marshal(steps)
		t.Errorf("%s", b)
	}
	all := strings.Join(append(scripts, asked...), "\n")
	if strings.Contains(all, newBotKey) || strings.Contains(all, joinPass) {
		t.Error("a secret is on a command line")
	}
	if !strings.Contains(all, "sudo installer -pkg") || !strings.Contains(all, "sudo dnf install") || !strings.Contains(all, "ssh -t") {
		t.Errorf("%s", all)
	}
}

func TestASessionEndsWhenOneMachineCannotBeDone(t *testing.T) {
	files := t.TempDir()
	os.WriteFile(filepath.Join(files, "securl_macos.pkg"), nil, 0o600)
	s := Session{Settings: joinSettings, Files: files, Wait: 20 * time.Second, Window: func(context.Context, string, string) error { return nil },
		Run: func(context.Context, string, string, []byte) ([]byte, error) { return nil, ErrNeedsTerminal }}
	start := time.Now()
	if err := s.Start(t.Context(), []Choice{{}, {Host: "server"}}, func(Event) {}); err == nil || !strings.Contains(err.Error(), "terminal") || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	if left, _ := filepath.Glob("/tmp/securl-setup-*"); len(left) > 0 {
		t.Logf("directories there: %v", left)
	}
}
