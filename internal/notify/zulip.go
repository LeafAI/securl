package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/proxyurl"
	"github.com/LeafAI/securl/internal/zulip"
)

// zulipLongest is where Zulip cuts a message, without an error.
const zulipLongest = 10000

type zulipDM struct {
	client *zulip.Client
	userID int64
}

// Secrets reads an entry of the vault. Nil: the vault is not open.
type Secrets func(name string) ([]byte, error)

// ErrNoKey is a bot whose key is neither in a file, nor in the environment, nor in a vault that could be read.
var ErrNoKey = errors.New("no bot API key was found")

// NewZulipLinks makes the sender of protected links, independently of the vault-backed channel sessions.
func NewZulipLinks(z config.ZulipLinks, hc *http.Client, secrets Secrets) (Sender, error) {
	if err := z.Validate(); err != nil {
		return nil, err
	}
	key, err := linkBotKey(z.APIKeyFile, secrets)
	if err != nil {
		return nil, err
	}
	proxy, _ := proxyurl.Parse(z.Proxy) // Validate has looked at it
	client, err := zulip.New(z.Site, z.Email, key, zulip.Options{HTTP: hc, Proxy: proxy})
	if err != nil {
		return nil, err
	}
	return &zulipDM{client: client, userID: z.UserID}, nil
}

// LinkBotKey is the API key of the link bot: from its file, the environment or the vault.
func LinkBotKey(z config.ZulipLinks, secrets Secrets) (string, error) {
	return linkBotKey(z.APIKeyFile, secrets)
}

func linkBotKey(path string, secrets Secrets) (string, error) {
	if key := os.Getenv("SECURL_ZULIP_LINK_API_KEY"); path == "" && key != "" {
		if !zulip.ValidAPIKey(key) {
			return "", errors.New("zulip_links: invalid bot API key")
		}
		return key, nil
	}
	return botKey("zulip_links.api_key_file", path, config.ZulipLinkKeyName, secrets)
}

// botKey reads a bot's key. A file goes before the vault: `securl vault migrate` removes the file, so one that is there was put there
// since, to replace the key.
func botKey(setting, path, entry string, secrets Secrets) (string, error) {
	if path != "" {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return ReadBotKey(setting, path)
		}
	}
	if secrets != nil {
		if b, err := secrets(entry); err == nil && zulip.ValidAPIKey(string(b)) {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("%s: %w: save it in that file (chmod 600), then run `securl vault migrate`", setting, ErrNoKey)
}

// ReadBotKey reads a bot's API key from a private file. setting names the file in errors, which never show the key.
func ReadBotKey(setting, path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New(setting + ": expected a readable regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New(setting + ": cannot open file")
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", errors.New(setting + ": use a private regular file (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return "", errors.New(setting + ": cannot read file")
	}
	key := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if !zulip.ValidAPIKey(key) {
		return "", errors.New(setting + ": invalid bot API key")
	}
	return key, nil
}

// The flow already includes its heading and the full one-time link in the body.
func (d *zulipDM) Markdown(ctx context.Context, _ string, body string) error {
	if utf8.RuneCountInString(body) > zulipLongest {
		return errors.New("the message is longer than Zulip carries, which would cut the link (a captcha picture can do that)")
	}
	_, err := d.client.SendDirect(ctx, d.userID, body)
	return err
}
