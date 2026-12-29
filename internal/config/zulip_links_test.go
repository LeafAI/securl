package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZulipAnswersConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(answers string) (*Config, error) {
		p := filepath.Join(dir, "config.yaml")
		body := "zulip_links:\n  site: https://chat.example.org\n  email: bot@example.org\n  user_id: 1\n  answers:" + answers + "\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err == nil {
			err = c.Validate()
		}
		return c, err
	}
	c, err := load(" {channel: securl-answers}")
	if err != nil || c.ZulipLinks.Answers.APIKeyFile != filepath.Join(dir, "zulip-answers.key") {
		t.Fatalf("%+v, %v", c, err)
	}
	if _, err := load(" {channel: ' '}"); err == nil {
		t.Error("a channel without a name")
	}
}

func TestZulipLinksConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const block = "zulip_links:\n  site: https://chat.example.invalid\n  email: bot@example.invalid\n  user_id: 123\n  api_key_file: link.key\n"
	if err := os.WriteFile(path, []byte(block), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.ZulipLinks == nil || c.ZulipLinks.APIKeyFile != filepath.Join(dir, "link.key") || c.ZulipLinks.UserID != 123 || len(c.Zulip) != 0 {
		t.Fatal("bad link bot configuration")
	}
	for _, bad := range []string{"zulip_links: {}", strings.Replace(block, "https:", "http:", 1), strings.Replace(block, "bot@", "", 1), strings.Replace(block, "123", "0", 1), strings.Replace(block, "123", "-1", 1)} {
		cfg, err := Parse([]byte(bad), dir)
		if err == nil && cfg.Validate() == nil {
			t.Error("accepted invalid link configuration")
		}
	}
	for _, extra := range []string{"  api_key: inline-secret", "  channel: secret", "  user_ids: [1,2]"} {
		if err := ParseStrict([]byte(block + extra)); err == nil || strings.Contains(err.Error(), "inline-secret") {
			t.Error("accepted or disclosed an unsupported field")
		}
	}
}
