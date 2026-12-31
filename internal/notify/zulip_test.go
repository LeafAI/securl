package notify

import (
	"errors"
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
	if _, err := NewZulipLinks(z, nil, nil); err == nil {
		t.Fatal("missing key allowed")
	}
	t.Setenv(env, key)
	if _, err := NewZulipLinks(z, nil, nil); err != nil {
		t.Fatal(err)
	}
	z.APIKeyFile = filepath.Join(t.TempDir(), "bot.key")
	if _, err := NewZulipLinks(z, nil, nil); err == nil {
		t.Fatal("missing key file silently used environment")
	}
	for _, bad := range []string{"", key + "\nsecond-line", key + " ", strings.Repeat("a", 256)} {
		if err := os.WriteFile(z.APIKeyFile, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewZulipLinks(z, nil, nil); err == nil || strings.Contains(err.Error(), key) {
			t.Fatal("accepted or revealed a bad key")
		}
	}
	t.Setenv(env, "")
	if err := os.WriteFile(z.APIKeyFile, []byte(key+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewZulipLinks(z, nil, nil); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(z.APIKeyFile, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewZulipLinks(z, nil, nil); err == nil {
			t.Fatal("read a group-readable key")
		}
	}
}

func TestABotKeyIsReadFromTheVaultWhenNoFileReplacesIt(t *testing.T) {
	const inVault, inFile = "key-in-the-vault-0123456789abcdef", "key-in-the-file-0123456789abcdefg"
	t.Setenv("SECURL_ZULIP_LINK_API_KEY", "")
	secrets := func(name string) ([]byte, error) {
		if name != config.ZulipLinkKeyName {
			return nil, os.ErrNotExist
		}
		return []byte(inVault), nil
	}
	path := filepath.Join(t.TempDir(), "bot.key")
	for _, p := range []string{"", path} {
		if key, err := linkBotKey(p, secrets); err != nil || key != inVault {
			t.Errorf("file %q: %v", p, err)
		}
	}
	if _, err := linkBotKey(path, nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("no vault and no file: %v", err)
	}
	if err := os.WriteFile(path, []byte(inFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if key, err := linkBotKey(path, secrets); err != nil || key != inFile {
		t.Errorf("a new file replaces the key in the vault: %v", err)
	}
	if err := os.WriteFile(path, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := linkBotKey(path, secrets); err == nil {
		t.Error("a bad file was passed over in silence")
	}
}

func TestALinkThatZulipWouldCutIsNotSent(t *testing.T) {
	d := &zulipDM{userID: 1} // no client: nothing may be sent
	if err := d.Markdown(t.Context(), "", strings.Repeat("x", zulipLongest+1)); err == nil {
		t.Error("the person would get a link that does not work")
	}
}
