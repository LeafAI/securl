package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/zulip"
)

// zulipLongest is where Zulip cuts a message, without an error.
const zulipLongest = 10000

type zulipDM struct {
	client *zulip.Client
	userID int64
}

// NewZulipLinks resolves the link bot at startup, independently of vault-backed channel sessions.
func NewZulipLinks(z config.ZulipLinks, hc *http.Client) (Sender, error) {
	if err := z.Validate(); err != nil {
		return nil, err
	}
	key, err := linkBotKey(z.APIKeyFile)
	if err != nil {
		return nil, err
	}
	client, err := zulip.New(z.Site, z.Email, key, zulip.Options{HTTP: hc})
	if err != nil {
		return nil, err
	}
	return &zulipDM{client: client, userID: z.UserID}, nil
}

func linkBotKey(path string) (string, error) {
	if path == "" {
		key := os.Getenv("SECURL_ZULIP_LINK_API_KEY")
		if key == "" {
			return "", errors.New("zulip_links: set api_key_file or SECURL_ZULIP_LINK_API_KEY")
		}
		if !zulip.ValidAPIKey(key) {
			return "", errors.New("zulip_links: invalid bot API key")
		}
		return key, nil
	}
	return keyFrom("zulip_links.api_key_file", path)
}

// keyFrom reads a bot's API key from a private file. setting names the file in errors, which never show the key.
func keyFrom(setting, path string) (string, error) {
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
