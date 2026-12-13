package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/zulip"
)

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
	var key string
	if path == "" {
		key = os.Getenv("SECURL_ZULIP_LINK_API_KEY")
		if key == "" {
			return "", errors.New("zulip_links: set api_key_file or SECURL_ZULIP_LINK_API_KEY")
		}
	} else {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return "", errors.New("zulip_links.api_key_file: expected a readable regular file")
		}
		f, err := os.Open(path)
		if err != nil {
			return "", errors.New("zulip_links.api_key_file: cannot open file")
		}
		defer f.Close()
		info, err = f.Stat()
		if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			return "", errors.New("zulip_links.api_key_file: use a private regular file (chmod 600)")
		}
		data, err := io.ReadAll(io.LimitReader(f, 256))
		if err != nil {
			return "", errors.New("zulip_links.api_key_file: cannot read file")
		}
		key = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	}
	if !zulip.ValidAPIKey(key) {
		return "", errors.New("zulip_links: invalid bot API key")
	}
	return key, nil
}

// The flow already includes its heading and the full one-time link in the body.
func (d *zulipDM) Markdown(ctx context.Context, _ string, body string) error {
	_, err := d.client.SendDirect(ctx, d.userID, body)
	return err
}
