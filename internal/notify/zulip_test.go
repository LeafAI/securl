package notify

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/config"
)

func TestZulipLinksKeySources(t *testing.T) {
	const key = "only-for-this-test-0123456789abcd"
	const env = "SECURL_ZULIP_LINK_API_KEY"
	t.Setenv(env, "")
	z := config.ZulipLinks{Site: "https://chat.example.invalid", Email: "bot@example.invalid", UserID: 15}
	if _, err := NewZulipLinks(z, nil); err == nil {
		t.Fatal("missing key allowed")
	}
	t.Setenv(env, key)
	if _, err := NewZulipLinks(z, nil); err != nil {
		t.Fatal(err)
	}
	z.APIKeyFile = filepath.Join(t.TempDir(), "bot.key")
	if _, err := NewZulipLinks(z, nil); err == nil {
		t.Fatal("missing key file silently used environment")
	}
	for _, bad := range []string{"", key + "\nsecond-line", key + " ", strings.Repeat("a", 256)} {
		if err := os.WriteFile(z.APIKeyFile, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewZulipLinks(z, nil); err == nil || strings.Contains(err.Error(), key) {
			t.Fatal("accepted or revealed a bad key")
		}
	}
	t.Setenv(env, "")
	if err := os.WriteFile(z.APIKeyFile, []byte(key+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewZulipLinks(z, nil); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(z.APIKeyFile, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewZulipLinks(z, nil); err == nil {
			t.Fatal("read a group-readable key")
		}
	}
}

func TestALinkThatZulipWouldCutIsNotSent(t *testing.T) {
	d := &zulipDM{userID: 1} // no client: nothing may be sent
	if err := d.Markdown(t.Context(), "", strings.Repeat("x", zulipLongest+1)); err == nil {
		t.Error("the person would get a link that does not work")
	}
}
