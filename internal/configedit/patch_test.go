package configedit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const odd = "# top comment\nlimits:\n    per_site:   3   # odd spacing\n\n\nidentity: 'my server'\nzulip_links:\n  site: https://old.example.invalid # the chat\n  email: \"old@example.invalid\"\n  user_id: 1\n\n  # where the key is\n  api_key_file: zulip-links.key\n  answers:\n    channel: old\n\n# about the vault\nvault: {idle_lock: 2h}   # short\nsecurity:\n  allowed_hosts:\n  - a.example\n  - 'b.example'\n"

func open(t *testing.T, text string) *Editor {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestOnlyTheLinesOfAChangeAreDifferent(t *testing.T) {
	set := func(k, v string) func(*Editor) error { return func(e *Editor) error { return e.Set(k, v) } }
	unset := func(k string) func(*Editor) error { return func(e *Editor) error { _, err := e.Unset(k); return err } }
	for name, c := range map[string]struct {
		do       func(*Editor) error
		from, to string
	}{
		"nothing":                       {func(*Editor) error { return nil }, "", ""},
		"the value that is there":       {set("limits.per_site", "3"), "", ""},
		"a value, its comment stays":    {set("zulip_links.site", "https://new.example.invalid"), "https://old.example.invalid # the chat", "https://new.example.invalid # the chat"},
		"a value in odd spacing":        {set("limits.per_site", "12"), "per_site:   3   #", "per_site:   12   #"},
		"a quoted value":                {set("zulip_links.email", "new@example.invalid"), "\"old@example.invalid\"", "new@example.invalid"},
		"a key that goes":               {unset("zulip_links.user_id"), "  user_id: 1\n", ""},
		"a section that goes":           {unset("zulip_links.answers.channel"), "  answers:\n    channel: old\n", ""},
		"a new key in a section":        {set("limits.total", "9"), "# odd spacing\n", "# odd spacing\n    total: 9\n"},
		"a new section":                 {set("audit.file", "/x/audit.jsonl"), "  - 'b.example'\n", "  - 'b.example'\naudit:\n  file: /x/audit.jsonl\n"},
		"a new key in an inner section": {set("zulip_links.answers.api_key_file", "k"), "    channel: old\n", "    channel: old\n    api_key_file: k\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := open(t, odd)
			if err := c.do(e); err != nil {
				t.Fatal(err)
			}
			b, err := e.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			want := odd
			if c.from != "" {
				if strings.Count(odd, c.from) != 1 {
					t.Fatalf("the test is wrong: %q", c.from)
				}
				want = strings.Replace(odd, c.from, c.to, 1)
			}
			if string(b) != want {
				t.Errorf("got:\n%s\nwant:\n%s", b, want)
			}
		})
	}
}

// Whatever the text looks like, what is written means what was asked for.
func TestWhatIsWrittenAlwaysMeansTheTree(t *testing.T) {
	for name, text := range map[string]string{
		"empty": "", "a comment": "# only this\n", "no newline at the end": "limits:\n  per_site: 3", "one flow line": "{limits: {per_site: 3}}\n",
		"windows lines": "limits:\r\n  per_site: 3\r\nidentity: x\r\n", "an anchor": "account: &a x\nidentity: *a\n", "a block text": "identity: |-\n  two\n  lines\nlimits:\n  per_site: 1\n",
		"a document mark": "---\nlimits:\n  per_site: 3\n...\n", "wide letters": "identity: \"日本\" # 日本\nlimits: {per_site: 1}\n", "odd": odd,
	} {
		for _, kv := range [][2]string{{"identity", "a: b # c"}, {"limits.per_site", "7"}, {"zulip_links.user_id", "5"}, {"vault.idle_lock", "9m"}} {
			e := open(t, text)
			if err := e.Set(kv[0], kv[1]); err != nil {
				t.Fatal(err)
			}
			b, err := e.Bytes()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var doc yaml.Node
			if err := yaml.Unmarshal(b, &doc); err != nil || !same(doc.Content[0], e.root) {
				t.Errorf("%s, %s: %v\n%s", name, kv[0], err, b)
			}
			if got, _, _ := open(t, string(b)).Get(kv[0]); got != kv[1] && kv[0] != "vault.idle_lock" {
				t.Errorf("%s, %s: %q", name, kv[0], got)
			}
		}
	}
}

// A value that is used again elsewhere in the file cannot be changed alone: the file stays as it is.
func TestAChangeThatWouldBreakTheFileIsRefused(t *testing.T) {
	const text = "identity: &a x\naccount: *a\n"
	e := open(t, text)
	if err := e.Set("identity", "y"); err != nil {
		t.Fatal(err)
	}
	if e.Save() == nil {
		t.Error("saved")
	}
	if b, _ := os.ReadFile(e.Path()); string(b) != text {
		t.Errorf("the file was changed: %s", b)
	}
}
