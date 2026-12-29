package configedit

import (
	"github.com/LeafAI/securl/internal/site/oauth2manual"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/site/generic"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "login", "config.yaml")
	if content != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func reload(t *testing.T, p string) *config.Config {
	t.Helper()
	c, err := config.Load(p)
	if err != nil {
		t.Fatalf("saved file does not load: %v", err)
	}
	return c
}

func TestSetKeepsCommentsAndOtherKeys(t *testing.T) {
	p := write(t, "# my securl config\ndingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc # robot\nmcp: {max_block_seconds: 30}\n")
	e, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Set("dingtalk.secret", "SEC123"); err != nil {
		t.Fatal(err)
	}
	if err := e.Set("keys.max_age", "12h"); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	for _, want := range []string{"# my securl config", "# robot", "max_block_seconds: 30", "SEC123", "max_age: 12h"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("saved file lost %q:\n%s", want, raw)
		}
	}
	c := reload(t, p)
	if c.DingTalk.Secret != "SEC123" || c.MCP.MaxBlockSeconds != 30 || c.Keys.MaxAge.Hours() != 12 {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestSaveCreatesPrivateFileAndBackup(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	if err := e.Set("dingtalk.keyword", "login"); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode: %v %v", st, err)
	}
	if _, err := os.Stat(p + ".bak"); err == nil {
		t.Fatal("no backup expected for a brand new file")
	}
	e2, _ := Open(p)
	_ = e2.Set("dingtalk.keyword", "other")
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	bak, err := os.ReadFile(p + ".bak")
	if err != nil || !strings.Contains(string(bak), "keyword: login") {
		t.Fatalf("backup should hold the previous version, got %q (%v)", bak, err)
	}
}

func TestSetRejectsBadInput(t *testing.T) {
	e, _ := Open(write(t, ""))
	cases := map[string][2]string{
		"unknown":       {"dingtalk.webhok", "x"},
		"section":       {"dingtalk", "x"},
		"bad bool":      {"sessions.persist", "maybe"},
		"bad int":       {"mcp.max_block_seconds", "fifty"},
		"bad duration":  {"keys.max_age", "tomorrow"},
		"sub key":       {"mcp.max_block_seconds.x", "1"},
		"entry list":    {"sites", "x"},
		"map w/o key":   {"aliases", "kibana"},
		"empty setting": {"", "x"},
	}
	for name, c := range cases {
		if err := e.Set(c[0], c[1]); err == nil {
			t.Errorf("%s: Set(%q,%q) should fail", name, c[0], c[1])
		}
	}
	if err := e.Set("dingtalk.webhok", "x"); err == nil || !strings.Contains(err.Error(), "dingtalk.webhook") {
		t.Errorf("a typo should suggest the right key, got %v", err)
	}
}

func TestMapsAndListsAndNestedOptions(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	for k, v := range map[string]string{
		"aliases.es.corp.example":                   "kibana", // host names contain dots
		"roots.elk.corp.example":                    "https://elk.corp.example/kibana",
		"site_options.gitlab.login_method":          "ldap",
		"security.allowed_hosts":                    "*.corp.example, 10.0.0.1",
		"tunnel.proxy":                              "socks5://127.0.0.1:1080",
		"tunnel.order":                              "pinggy,serveo",
		"archery.allow_ddl":                         "false",
		"dingtalk.at_mobiles":                       "13800000000",
		"site_options.kubesphere.identity_provider": "corp-ldap",
	} {
		if err := e.Set(k, v); err != nil {
			t.Fatalf("Set(%s): %v", k, err)
		}
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if c.Aliases["es.corp.example"] != "kibana" || c.Roots["elk.corp.example"] == "" ||
		c.SiteOptions["gitlab"]["login_method"] != "ldap" || c.SiteOptions["kubesphere"]["identity_provider"] != "corp-ldap" ||
		len(c.Security.AllowedHosts) != 2 || c.Security.AllowedHosts[1] != "10.0.0.1" ||
		len(c.Tunnel.Order) != 2 || c.Archery.DDLAllowed() || len(c.DingTalk.Mobiles) != 1 {
		t.Fatalf("round trip lost data: %+v", c)
	}
	if v, ok, _ := e.Get("security.allowed_hosts"); !ok || v != "*.corp.example,10.0.0.1" {
		t.Fatalf("Get list = %q %v", v, ok)
	}
}

func TestUnsetRemovesEmptySections(t *testing.T) {
	p := write(t, "site_options:\n  gitlab:\n    login_method: ldap\nmcp: {max_block_seconds: 30}\n")
	e, _ := Open(p)
	if ok, err := e.Unset("site_options.gitlab.login_method"); !ok || err != nil {
		t.Fatalf("Unset = %v %v", ok, err)
	}
	if ok, _ := e.Unset("site_options.gitlab.login_method"); ok {
		t.Fatal("second Unset must report nothing removed")
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "site_options") || !strings.Contains(string(raw), "max_block_seconds") {
		t.Fatalf("empty section should vanish, others stay:\n%s", raw)
	}
}

func TestSaveRefusesInvalidConfig(t *testing.T) {
	p := write(t, "dingtalk:\n  webhok: typo\n")
	e, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err == nil || !strings.Contains(err.Error(), "webhok") {
		t.Fatalf("a file with an unknown key must not be re-saved silently: %v", err)
	}
}

func TestOpenRejectsBrokenFiles(t *testing.T) {
	if _, err := Open(write(t, "dingtalk: [unclosed\n")); err == nil {
		t.Error("invalid YAML accepted")
	}
	if _, err := Open(write(t, "- a\n- b\n")); err == nil {
		t.Error("a top-level list accepted")
	}
}

func TestSites(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	spec := generic.Spec{Name: "grafana", MatchHost: "grafana",
		Steps: []generic.Step{{Method: "POST", Path: "/login", JSON: map[string]any{"user": "{{username}}", "password": "{{password}}"}}},
		Probe: generic.Probe{Path: "/api/user"}}
	if err := e.SetSite(spec); err != nil {
		t.Fatal(err)
	}
	spec.MatchHost = "graf"
	if err := e.SetSite(spec); err != nil { // same name: replaced, not duplicated
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if len(c.Sites) != 1 || c.Sites[0].MatchHost != "graf" || c.Sites[0].Probe.Path != "/api/user" {
		t.Fatalf("sites = %+v", c.Sites)
	}
	e2, _ := Open(p)
	if !e2.RemoveSite("grafana") || e2.RemoveSite("grafana") {
		t.Fatal("RemoveSite should succeed once")
	}
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	if len(reload(t, p).Sites) != 0 {
		t.Fatal("site not removed")
	}
	bad := generic.Spec{Name: "x"} // no steps
	if err := e2.SetSite(bad); err != nil {
		t.Fatal(err)
	}
	if err := e2.Save(); err == nil {
		t.Fatal("an unbuildable site must be refused at save time")
	}
}

func TestRedactedHidesSecrets(t *testing.T) {
	p := write(t, "dingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=0123456789abcdef\n  secret: SECabcdefghijkl\n")
	e, _ := Open(p)
	out, err := e.Redacted()
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, leak := range []string{"0123456789abcdef", "SECabcdefghijkl"} {
		if strings.Contains(s, leak) {
			t.Errorf("secret %q leaked:\n%s", leak, s)
		}
	}
	if !strings.Contains(s, "oapi.dingtalk.com") || !strings.Contains(s, "cdef") {
		t.Errorf("the host and the last 4 characters should stay for recognition:\n%s", s)
	}
	raw, _ := e.Bytes()
	if !strings.Contains(string(raw), "0123456789abcdef") {
		t.Error("Redacted must not alter the editor's own document")
	}
	if Mask("short") != "****" || Mask("") != "" || !IsSecret("dingtalk.secret") || IsSecret("dingtalk.keyword") {
		t.Error("Mask/IsSecret behave unexpectedly")
	}
}

func TestSettingsCoverTheSchema(t *testing.T) {
	have := map[string]string{}
	for _, s := range Settings() {
		have[s.Path] = s.Type
	}
	for path, typ := range map[string]string{
		"dingtalk.webhook": "string", "keys.max_age": "duration", "sessions.persist": "bool",
		"mcp.max_block_seconds": "int", "security.allowed_hosts": "list", "archery.allow_ddl": "bool",
		"site_options.<name>.<key>": "string", "aliases.<host>": "string",
		"identity": "string", "account": "string", "hide_account": "bool",
	} {
		if have[path] != typ {
			t.Errorf("setting %s: got type %q, want %q", path, have[path], typ)
		}
	}
	if _, ok := have["sites"]; ok {
		t.Error("lists of entries are not settable as plain values")
	}
}

func TestTOTPSettingsAreKnownAndTyped(t *testing.T) {
	have := map[string]string{}
	for _, s := range Settings() {
		have[s.Path] = s.Type
	}
	for path, typ := range map[string]string{
		"security.link_totp.enabled": "bool", "security.link_totp.period": "duration", "security.link_totp.digits": "int", "security.link_totp.secret_file": "string",
		"security.seal_totp.enabled": "bool", "security.seal_totp.period": "duration", "security.seal_totp.digits": "int", "security.seal_totp.secret_file": "string",
	} {
		if have[path] != typ {
			t.Errorf("setting %s: got type %q, want %q", path, have[path], typ)
		}
	}
	p := write(t, "")
	e, _ := Open(p)
	if err := e.Set("security.link_totp.period", "10m"); err != nil {
		t.Fatal(err)
	}
	if err := e.Set("security.link_totp.period", "tomorrow"); err == nil {
		t.Error("a period that is not a duration was accepted")
	}
	if err := e.Set("security.link_totp.digits", "eight"); err == nil {
		t.Error("digits that are not a number were accepted")
	}
}

func TestAllowLocalAddressesIsASettableBoolean(t *testing.T) {
	ed, err := Open(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ed.Set("security.allow_local_addresses", "true"); err != nil {
		t.Fatalf("the wizard must be able to set the new key: %v", err)
	}
	if err := ed.Set("security.allow_local_addresses", "maybe"); err == nil {
		t.Error("a non-boolean must be rejected")
	}
}

func TestDatabases(t *testing.T) {
	p := write(t, "# my config\ndingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc # robot\n")
	e, _ := Open(p)
	d := config.Database{Name: "gm-dev-pg", Driver: "postgres", Host: "pg.dev.corp.example", Environment: "dev", Databases: []string{"appdb"}}
	if err := e.SetDatabase(d); err != nil {
		t.Fatal(err)
	}
	d.Host = "pg2.dev.corp.example"
	if err := e.SetDatabase(d); err != nil { // same name: replaced, not duplicated
		t.Fatal(err)
	}
	if err := e.SetDatabase(config.Database{Name: "gm-dev-my", Driver: "mysql", Host: "my.dev.corp.example", Environment: "test", Mode: "read_write", AllowDDL: true, MaxChangedRows: 20}); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if len(c.Databases) != 2 || c.Databases[0].Host != "pg2.dev.corp.example" || c.Databases[0].Port != 5432 || c.Databases[0].Mode != "read_only" {
		t.Fatalf("databases = %+v", c.Databases)
	}
	if !c.Databases[1].AllowsDDL() || c.Databases[1].ChangedRowsLimit() != 20 {
		t.Fatalf("second target = %+v", c.Databases[1])
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), "# my config") || !strings.Contains(string(raw), "# robot") {
		t.Errorf("comments must survive:\n%s", raw)
	}
	for _, key := range []string{"password", "passwd", "username"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("the file must hold no account (%s):\n%s", key, raw)
		}
	}
	got, err := e.Databases()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	e2, _ := Open(p)
	if !e2.RemoveDatabase("gm-dev-pg") || e2.RemoveDatabase("gm-dev-pg") {
		t.Fatal("RemoveDatabase should succeed once")
	}
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "mode: read_only") {
		t.Errorf("the default mode is not written:\n%s", raw)
	}
	if c := reload(t, p); len(c.Databases) != 1 || c.Databases[0].Name != "gm-dev-my" {
		t.Fatalf("%+v", c.Databases)
	}
	e3, _ := Open(p)
	e3.RemoveDatabase("gm-dev-my")
	if err := e3.Save(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "databases") {
		t.Errorf("an empty list must not be left behind:\n%s", raw)
	}
}

func TestADatabaseThatWouldBeRefusedAtStartupIsRefusedAtSave(t *testing.T) {
	for name, d := range map[string]config.Database{
		"production": {Name: "a", Driver: "postgres", Host: "db.corp.example", Environment: "prod"},
		"no env":     {Name: "a", Driver: "postgres", Host: "db.corp.example"},
		"host:port":  {Name: "a", Driver: "postgres", Host: "db.corp.example:5432", Environment: "dev"},
		"ddl on ro":  {Name: "a", Driver: "postgres", Host: "db.corp.example", Environment: "dev", AllowDDL: true},
		"driver":     {Name: "a", Driver: "oracle", Host: "db.corp.example", Environment: "dev"},
	} {
		p := write(t, "")
		e, _ := Open(p)
		if err := e.SetDatabase(d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := e.Save(); err == nil {
			t.Errorf("%s: must be refused when saved", name)
		}
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s: nothing may be written", name)
		}
	}
}

func TestDatabasesAreNotSettableAsPlainValues(t *testing.T) {
	for _, s := range Settings() {
		if strings.HasPrefix(s.Path, "databases") {
			t.Errorf("%s: a list of entries is set with `securl config db`", s.Path)
		}
	}
}

func TestLinkViaAgentIsASettableBoolean(t *testing.T) {
	ed, err := Open(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ed.Set("security.link_via_agent", "true"); err != nil {
		t.Fatalf("the owner must be able to set the switch from the command line: %v", err)
	}
	if v, ok, _ := ed.Get("security.link_via_agent"); !ok || v != "true" {
		t.Errorf("got %q %v", v, ok)
	}
	if err := ed.Set("security.link_via_agent", "maybe"); err == nil {
		t.Error("a non-boolean must be rejected")
	}
}

func TestValidateBuildsOAuth2Sites(t *testing.T) {
	good := "oauth2_sites:\n  - name: skywalking\n    idp: {type: gitlab, url: 'https://gitlab.corp.example'}\n"
	e, err := Open(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Validate(); err != nil {
		t.Errorf("valid: %v", err)
	}
	bad := "oauth2_sites:\n  - name: skywalking\n    idp: {type: gitlab, url: 'http://gitlab.corp.example'}\n"
	e, err = Open(write(t, bad))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("an idp over http must be refused before saving: %v", err)
	}
}

func TestValidateBuildsOAuth2ManualSites(t *testing.T) {
	good := "oauth2_manual_sites:\n  - name: outline\n    idp: {host: accounts.google.com}\n"
	e, err := Open(write(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Validate(); err != nil {
		t.Errorf("valid: %v", err)
	}
	// a site that cannot work is refused before it is saved, by the driver's own rules and not only by the file's shape
	for name, bad := range map[string]string{
		"a provider with a scheme":         "oauth2_manual_sites:\n  - name: outline\n    idp: {host: 'https://accounts.google.com'}\n",
		"a probe that writes":              "oauth2_manual_sites:\n  - name: outline\n    idp: {host: accounts.google.com}\n    probe: {method: DELETE}\n",
		"a path with no slash":             "oauth2_manual_sites:\n  - name: outline\n    idp: {host: accounts.google.com}\n    start_path: auth\n",
		"a csrf header that is the cookie": "oauth2_manual_sites:\n  - name: outline\n    idp: {host: accounts.google.com}\n    csrf: {header: Cookie, cookies: [c]}\n",
		"a csrf rule with no cookies":      "oauth2_manual_sites:\n  - name: outline\n    idp: {host: accounts.google.com}\n    csrf: {header: x-csrf-token}\n",
	} {
		e, err = Open(write(t, bad))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Validate(); err == nil {
			t.Errorf("%s: must be refused before saving", name)
		}
	}
}

func TestTelegramBotsAreWrittenReplacedAndRemovedKeepingComments(t *testing.T) {
	p := write(t, "# my config\ndingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc # robot\n")
	e, _ := Open(p)
	f := false
	b := config.TelegramBot{Name: "ops", Chats: []config.TelegramChat{
		{Name: "alerts", ChatID: -1001234567890},
		{Name: "dev", ChatID: -1009876543210, Read: &f},
	}}
	if err := e.SetTelegramBot(b); err != nil {
		t.Fatal(err)
	}
	b.Chats = append(b.Chats, config.TelegramChat{Name: "me", ChatID: 123456789, Send: &f})
	if err := e.SetTelegramBot(b); err != nil { // same name: replaced, not duplicated
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if len(c.Telegram.Bots) != 1 || len(c.Telegram.Bots[0].Chats) != 3 {
		t.Fatalf("%+v", c.Telegram)
	}
	got := c.Telegram.Bots[0].Chats
	if got[0].ChatID != -1001234567890 || got[1].CanRead() || !got[1].CanSend() || got[2].CanSend() || !got[2].CanRead() {
		t.Errorf("read and send survive a round trip: %+v", got)
	}
	raw, _ := os.ReadFile(p)
	s := string(raw)
	if !strings.Contains(s, "# my config") || !strings.Contains(s, "# robot") {
		t.Errorf("comments must survive:\n%s", s)
	}
	if strings.Contains(s, "send_limit") || strings.Contains(s, "read_messages") || strings.Contains(s, "send_window") {
		t.Errorf("defaults are not written, so the program can change them later:\n%s", s)
	}
	// the fixture's own DingTalk webhook has an access_token; what is checked is the telegram section
	tg := s[strings.Index(s, "telegram:"):]
	for _, key := range []string{"token", "secret", "password", "bot_token"} {
		if strings.Contains(tg, key) {
			t.Errorf("the telegram section must hold no token (%s):\n%s", key, tg)
		}
	}
	e2, _ := Open(p)
	got2, err := e2.TelegramBots()
	if err != nil || len(got2) != 1 {
		t.Fatalf("%v %v", got2, err)
	}
	if !e2.RemoveTelegramBot("ops") || e2.RemoveTelegramBot("ops") {
		t.Fatal("RemoveTelegramBot should succeed once")
	}
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "telegram:") {
		t.Errorf("an empty telegram section is not left behind:\n%s", raw)
	}
}

func TestTheTelegramProxyIsASettingLikeAnyOtherAndItsCredentialIsMasked(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	if err := e.Set("telegram.proxy", "http://user:pa55word@127.0.0.1:1080"); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	if c := reload(t, p); c.Telegram.Proxy != "http://user:pa55word@127.0.0.1:1080" {
		t.Errorf("%q", c.Telegram.Proxy)
	}
	shown, err := e2show(t, p)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSecret("telegram.proxy") {
		t.Error("the proxy may carry a credential, so it is a secret setting: config get and config set do not echo it")
	}
	if got := Mask("http://user:pa55word@127.0.0.1:1080"); strings.Contains(got, "pa55word") {
		t.Errorf("Mask leaks the proxy's credential: %q", got)
	}
	if strings.Contains(shown, "pa55word") {
		t.Errorf("config show prints the proxy's credential:\n%s", shown)
	}
	if !strings.Contains(shown, "127.0.0.1:1080") {
		t.Errorf("but still says which proxy:\n%s", shown)
	}
	e3, _ := Open(p)
	if err := e3.Set("telegram.proxy", "ftp://x"); err == nil {
		if err := e3.Save(); err == nil {
			t.Error("a proxy that is not http, https or socks5 is refused, at the latest when it is saved")
		}
	}
	if c := reload(t, p); c.Telegram.Proxy != "http://user:pa55word@127.0.0.1:1080" {
		t.Errorf("the refused value did not reach the file: %q", c.Telegram.Proxy)
	}
}

func e2show(t *testing.T, path string) (string, error) {
	t.Helper()
	e, err := Open(path)
	if err != nil {
		return "", err
	}
	b, err := e.Redacted()
	return string(b), err
}

func TestAProxyCredentialIsMaskedWhateverTheSchemeAndAHostOnlyProxyIsLeftAlone(t *testing.T) {
	for _, in := range []string{"http://user:pa55word@127.0.0.1:1080", "socks5://u:pa55word@proxy.example:1080", "https://u:pa55word@p.example"} {
		got := Mask(in)
		if strings.Contains(got, "pa55word") {
			t.Errorf("%q leaks: %q", in, got)
		}
		if !strings.Contains(got, "@") || !strings.Contains(got, "u") {
			t.Errorf("what is shown still says which proxy and which user: %q", got)
		}
	}
	for _, in := range []string{"http://127.0.0.1:1080", "http://onlyuser@127.0.0.1:1080", ""} {
		if got := Mask(in); got != in && in != "" && !strings.Contains(got, "****") {
			t.Errorf("a proxy with no password has nothing to hide: %q -> %q", in, got)
		}
	}
	if Mask("https://x.example/send?access_token=abcdefgh1234") == "https://x.example/send?access_token=abcdefgh1234" {
		t.Error("the existing masking still works")
	}
}

// The groups live in the same dingtalk: section as the robot that carries login links. Editing the one must never touch the other,
// and removing the last group must leave that robot exactly where it was.
func TestDingTalkGroupsAreWrittenReplacedAndRemovedWithoutTouchingTheLoginRobot(t *testing.T) {
	const login = "# my config\ndingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc # login robot\n  secret: SECxyz\n  keyword: login\n"
	p := write(t, login)
	e, _ := Open(p)
	g := config.DingTalkGroup{Name: "ops"}
	if err := e.SetDingTalkGroup(g); err != nil {
		t.Fatal(err)
	}
	g.Sign, g.Keyword = true, "deploy"
	if err := e.SetDingTalkGroup(g); err != nil { // same name: replaced, not duplicated
		t.Fatal(err)
	}
	if err := e.SetDingTalkGroup(config.DingTalkGroup{Name: "alerts", SendMax: 5, SendPeriod: 2 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if len(c.DingTalk.Groups) != 2 {
		t.Fatalf("%+v", c.DingTalk.Groups)
	}
	ops, _ := c.DingTalkGroup("ops")
	al, _ := c.DingTalkGroup("alerts")
	if !ops.Sign || ops.Keyword != "deploy" || al.SendLimit() != 5 || al.SendWindow() != 2*time.Minute || al.Sign {
		t.Errorf("%+v %+v", ops, al)
	}
	if c.DingTalk.Webhook == "" || c.DingTalk.Secret != "SECxyz" || c.DingTalk.Keyword != "login" {
		t.Errorf("the login robot was touched: %+v", c.DingTalk)
	}
	raw, _ := os.ReadFile(p)
	s := string(raw)
	if !strings.Contains(s, "# my config") || !strings.Contains(s, "# login robot") {
		t.Errorf("comments must survive:\n%s", s)
	}
	groups := s[strings.Index(s, "groups:"):]
	for _, key := range []string{"webhook", "access_token", "secret", "token"} {
		if strings.Contains(groups, key) {
			t.Errorf("the groups hold no credential (%s):\n%s", key, groups)
		}
	}
	if strings.Contains(groups, "send_limit: 0") || strings.Contains(groups, "sign: false") {
		t.Errorf("defaults are not written:\n%s", groups)
	}
	e2, _ := Open(p)
	got, err := e2.DingTalkGroups()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if !e2.RemoveDingTalkGroup("ops") || e2.RemoveDingTalkGroup("ops") {
		t.Fatal("RemoveDingTalkGroup should succeed once")
	}
	if !e2.RemoveDingTalkGroup("alerts") {
		t.Fatal("alerts")
	}
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	if strings.Contains(string(after), "groups") {
		t.Errorf("an empty groups list is not left behind:\n%s", after)
	}
	if !strings.Contains(string(after), "access_token=abc") || !strings.Contains(string(after), "SECxyz") || !strings.Contains(string(after), "# login robot") {
		t.Errorf("the login robot must be exactly where it was:\n%s", after)
	}
}

func TestRemovingTheLastGroupOfAFileThatHasNothingElseRemovesTheSection(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	e.SetDingTalkGroup(config.DingTalkGroup{Name: "ops"})
	e.Save()
	e2, _ := Open(p)
	if !e2.RemoveDingTalkGroup("ops") {
		t.Fatal("remove")
	}
	e2.Save()
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "dingtalk:") {
		t.Errorf("an empty dingtalk section is not left behind:\n%s", raw)
	}
}

func TestRemovingAGroupThatIsNotThereChangesNothing(t *testing.T) {
	p := write(t, "dingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc\n")
	e, _ := Open(p)
	if e.RemoveDingTalkGroup("nope") {
		t.Error("nothing to remove")
	}
	e.SetDingTalkGroup(config.DingTalkGroup{Name: "a"})
	if e.RemoveDingTalkGroup("") || e.RemoveDingTalkGroup("A") || e.RemoveDingTalkGroup("a ") {
		t.Error("only an exact name removes a group")
	}
}

// A comment the owner wrote above a group is theirs: replacing the group (to change its limits) must not lose it.
func TestReplacingAGroupKeepsTheCommentAboveIt(t *testing.T) {
	p := write(t, "dingtalk:\n  groups:\n    # the on-call channel, ask Dana before changing\n    - name: ops\n")
	e, _ := Open(p)
	if err := e.SetDingTalkGroup(config.DingTalkGroup{Name: "ops", Sign: true}); err != nil {
		t.Fatal(err)
	}
	e.Save()
	if raw, _ := os.ReadFile(p); !strings.Contains(string(raw), "ask Dana before changing") {
		t.Errorf("the comment was lost:\n%s", raw)
	}
}

// groups are a list of mappings, not a setting `config set` can write as one value: they have their own command, which checks them.
func TestDingTalkGroupsAreNotASettingThatConfigSetCanWrite(t *testing.T) {
	for _, s := range Settings() {
		if strings.HasPrefix(s.Path, "dingtalk.groups") {
			t.Errorf("%s is listed as a setting", s.Path)
		}
	}
	p := write(t, "")
	e, _ := Open(p)
	if err := e.Set("dingtalk.groups", "x"); err == nil {
		t.Error("dingtalk.groups cannot be set as one value")
	}
}

func TestZulipServersAreWrittenReplacedAndRemovedWithoutAKeyOrADefault(t *testing.T) {
	p := write(t, "# my config\ntelegram:\n  bots: []\n# mine\nmcp: {max_block_seconds: 30}\n")
	e, _ := Open(p)
	no := false
	z := config.Zulip{Name: "team", Site: "https://x.example.com", Email: "bot@x.example.com",
		Channels: []config.ZulipChannel{{Name: "dev", Channel: "Dev Team"}, {Name: "news", Channel: "announce", Send: &no}}}
	if err := e.SetZulip(z); err != nil {
		t.Fatal(err)
	}
	z.Channels = append(z.Channels, config.ZulipChannel{Name: "ops", Channel: "ops", Read: &no})
	z.SendMax = 5
	if err := e.SetZulip(z); err != nil { // same name: replaced, not duplicated
		t.Fatal(err)
	}
	if err := e.SetZulip(config.Zulip{Name: "other", Site: "https://y.example.com", Email: "b@y.example.com", ReadCount: 10, SendPeriod: 2 * time.Minute,
		Channels: []config.ZulipChannel{{Name: "a", Channel: "a"}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	c := reload(t, p)
	if len(c.Zulip) != 2 {
		t.Fatalf("%+v", c.Zulip)
	}
	got, _ := c.ZulipServer("team")
	if got.Email != "bot@x.example.com" || got.SendLimit() != 5 || len(got.Channels) != 3 {
		t.Errorf("%+v", got)
	}
	if n, _ := got.Channel("news"); n.CanSend() || !n.CanRead() {
		t.Errorf("%+v", n)
	}
	if o, _ := got.Channel("ops"); o.CanRead() || !o.CanSend() {
		t.Errorf("a channel the agent may not read stays unreadable: %+v", o)
	}
	if o, _ := c.ZulipServer("other"); o.ReadMessages() != 10 || o.SendWindow() != 2*time.Minute {
		t.Errorf("%+v", o)
	}
	raw, _ := os.ReadFile(p)
	s := string(raw)
	if !strings.Contains(s, "# my config") || !strings.Contains(s, "# mine") {
		t.Errorf("comments must survive:\n%s", s)
	}
	zs := s[strings.Index(s, "zulip:"):]
	for _, bad := range []string{"key", "api_key", "password", "topic", "send_limit: 0", "read: true", "send: true", "read_messages: 0"} {
		if strings.Contains(zs, bad) {
			t.Errorf("%q is written:\n%s", bad, zs)
		}
	}
	if !strings.Contains(zs, "send_window: 2m0s") || !strings.Contains(zs, "send_limit: 5") || !strings.Contains(zs, "read_messages: 10") {
		t.Errorf("what the owner chose is written:\n%s", zs)
	}
	e2, _ := Open(p)
	have, err := e2.ZulipServers()
	if err != nil || len(have) != 2 {
		t.Fatalf("%v %v", have, err)
	}
	if !e2.RemoveZulip("team") || e2.RemoveZulip("team") {
		t.Fatal("RemoveZulip should succeed once")
	}
	if !e2.RemoveZulip("other") {
		t.Fatal("other")
	}
	if err := e2.Save(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	if strings.Contains(string(after), "zulip") {
		t.Errorf("an empty zulip list is not left behind:\n%s", after)
	}
	if !strings.Contains(string(after), "# my config") || !strings.Contains(string(after), "max_block_seconds") {
		t.Errorf("the rest of the file is untouched:\n%s", after)
	}
}

func TestEverythingAZulipEntryWritesIsAKeyTheConfigurationReadsBack(t *testing.T) {
	p := write(t, "")
	e, _ := Open(p)
	if err := e.SetZulip(config.Zulip{Name: "t", Site: "https://x.example.com", Email: "b@x.example.com", SendMax: 7, SendPeriod: 90 * time.Second, ReadCount: 12,
		Channels: []config.ZulipChannel{{Name: "a", Channel: "开发 Team #1"}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	z, ok := reload(t, p).ZulipServer("t")
	if !ok || z.SendLimit() != 7 || z.SendWindow() != 90*time.Second || z.ReadMessages() != 12 || z.Channels[0].Channel != "开发 Team #1" || z.Site != "https://x.example.com" {
		t.Errorf("%+v", z)
	}
}

// A channel that says yes explicitly is the same as one that says nothing, so the file does not say it: a default that was written
// would stop the program from changing it later.
func TestAZulipChannelThatSaysYesIsWrittenWithoutSayingIt(t *testing.T) {
	yes := true
	p := write(t, "")
	e, _ := Open(p)
	if err := e.SetZulip(config.Zulip{Name: "t", Site: "https://x.example.com", Email: "b@x.example.com",
		Channels: []config.ZulipChannel{{Name: "a", Channel: "a", Read: &yes, Send: &yes}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "read:") || strings.Contains(string(raw), "send:") {
		t.Errorf("%s", raw)
	}
}

// A site that is signed in to in the person's own browser is written with only what the owner chose (the app and the provider are
// enough), in place by name, keeping a comment above it, and removed by name.
func TestOAuth2ManualSitesAreWrittenReplacedAndRemovedKeepingComments(t *testing.T) {
	p := write(t, "# my config\noauth2_manual_sites:\n  # the wiki\n  - name: docs\n    app: outline\n    provider: google\n")
	e, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "docs", MatchHost: "docs.corp.example", App: "outline", Provider: "discord"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "other", IDP: oauth2manual.IDP{Host: "sso.corp.example"}, StartPath: "/auth/oidc"}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.Bytes()
	text := string(b)
	for _, want := range []string{"# my config", "# the wiki", "provider: discord", "match_host: docs.corp.example", "name: other", "host: sso.corp.example", "start_path: /auth/oidc"} {
		if !strings.Contains(text, want) {
			t.Errorf("the file lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "name: docs") != 1 {
		t.Errorf("the site was written twice instead of replaced:\n%s", text)
	}
	if strings.Contains(text, "provider: google") {
		t.Errorf("the old provider was kept:\n%s", text)
	}
	// only what the owner chose is written: nothing the table fills in
	for _, never := range []string{"accounts.google.com", "/api/auth.info", "callback_path", "expect_status"} {
		if strings.Contains(text, never) {
			t.Errorf("the file holds %q, which the table gives and the owner did not choose:\n%s", never, text)
		}
	}
	if !e.RemoveOAuth2ManualSite("docs") || e.RemoveOAuth2ManualSite("docs") {
		t.Error("remove by name: true once, then false")
	}
	b, _ = e.Bytes()
	if strings.Contains(string(b), "name: docs") || !strings.Contains(string(b), "name: other") {
		t.Errorf("the wrong site was removed:\n%s", b)
	}
	e.RemoveOAuth2ManualSite("other")
	b, _ = e.Bytes()
	if strings.Contains(string(b), "oauth2_manual_sites") {
		t.Errorf("the empty list was left in the file:\n%s", b)
	}
}

// Setting a site that is there replaces it where it stands: the same number of entries, in the same order, the one that was there
// first still first, and the others untouched. A site that is not there is added at the end.
func TestSetOAuth2ManualSiteReplacesInPlaceAndAddsAtTheEnd(t *testing.T) {
	p := write(t, "oauth2_manual_sites:\n  - {name: a, app: outline, provider: google}\n  - {name: b, app: outline, provider: google}\n  - {name: c, app: outline, provider: google}\n")
	e, _ := Open(p)
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "b", App: "outline", Provider: "discord"}); err != nil {
		t.Fatal(err)
	}
	names := func() (out []string, providers map[string]string) {
		b, _ := e.Bytes()
		var doc struct {
			Sites []struct{ Name, Provider string } `yaml:"oauth2_manual_sites"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		providers = map[string]string{}
		for _, s := range doc.Sites {
			out = append(out, s.Name)
			providers[s.Name] = s.Provider
		}
		return
	}
	got, prov := names()
	if strings.Join(got, ",") != "a,b,c" || prov["b"] != "discord" || prov["a"] != "google" || prov["c"] != "google" {
		t.Errorf("after replacing b: %v %v", got, prov)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "d", App: "outline", Provider: "google"}); err != nil {
		t.Fatal(err)
	}
	if got, _ = names(); strings.Join(got, ",") != "a,b,c,d" {
		t.Errorf("after adding d: %v", got)
	}
	// removing one in the middle keeps the order of the others
	if !e.RemoveOAuth2ManualSite("b") {
		t.Fatal("b was not removed")
	}
	if got, _ = names(); strings.Join(got, ",") != "a,c,d" {
		t.Errorf("after removing b: %v", got)
	}
}

// A site is written into a file that has no list yet: the list is made and kept, and a second site goes into the same list.
func TestSetOAuth2ManualSiteMakesTheListInAFileThatHasNone(t *testing.T) {
	e, _ := Open(write(t, "dingtalk:\n  webhook: https://oapi.dingtalk.com/robot/send?access_token=abc\n"))
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "docs", App: "outline", Provider: "google"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "wiki", App: "outline", Provider: "discord"}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.Bytes()
	text := string(b)
	if strings.Count(text, "oauth2_manual_sites:") != 1 || !strings.Contains(text, "name: docs") || !strings.Contains(text, "name: wiki") || !strings.Contains(text, "dingtalk:") {
		t.Errorf("the list was not made once and kept:\n%s", text)
	}
	// and a value in that place that is not a list is replaced by one, not appended to
	e, _ = Open(write(t, "oauth2_manual_sites: nonsense\n"))
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "docs", App: "outline", Provider: "google"}); err != nil {
		t.Fatal(err)
	}
	b, _ = e.Bytes()
	if strings.Contains(string(b), "nonsense") || !strings.Contains(string(b), "name: docs") {
		t.Errorf("%s", b)
	}
}

// The owner's own csrf rule is written as written, and the table's (which securl may correct later) is never copied into the file.
func TestACSRFRuleIsWrittenOnlyWhenTheOwnerChoseIt(t *testing.T) {
	e, err := Open(write(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "docs", App: "outline", Provider: "google"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetOAuth2ManualSite(oauth2manual.Spec{Name: "wiki", IDP: oauth2manual.IDP{Host: "sso.corp.example"},
		CSRF: oauth2manual.CSRF{Header: "x-xsrf-token", Cookies: []string{"XSRF-TOKEN"}, Prime: "/app"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.Bytes()
	text := string(b)
	for _, want := range []string{"header: x-xsrf-token", "XSRF-TOKEN", "prime: /app"} {
		if !strings.Contains(text, want) {
			t.Errorf("the file lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "csrf:") != 1 || strings.Contains(text, "x-csrf-token") || strings.Contains(text, "__Host-csrfToken") {
		t.Errorf("a value of the table was written into the file:\n%s", text)
	}
	e2, err := Open(write(t, text))
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.Validate(); err != nil {
		t.Errorf("what was written does not validate: %v", err)
	}
}

func TestAVaultSiteIsWrittenReplacedAndRemovedKeepingCommentsAndOnlyWhatWasChosen(t *testing.T) {
	p := write(t, "# my config\nvault_sites:\n  # the dev vault\n  - name: vault-dev\n    match_host: old.example\n    environment: dev\n    allowed_paths: [secret/data/old]\n")
	e, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetVaultSite(config.VaultSite{Name: "vault-dev", MatchHost: "vault.dev.corp.example", Environment: "dev", AllowedPaths: []string{"secret/data/app", "secret/metadata/app"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetVaultSite(config.VaultSite{Name: "vault-test", MatchHost: "vault.test.corp.example", Environment: "test", AllowedPaths: []string{"kv/data/x"},
		AllowWrites: true, AuthMount: "corp-ldap", Namespace: "team-a"}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.Bytes()
	text := string(b)
	for _, want := range []string{"# my config", "# the dev vault", "match_host: vault.dev.corp.example", "name: vault-test", "allow_writes: true", "auth_mount: corp-ldap", "namespace: team-a"} {
		if !strings.Contains(text, want) {
			t.Errorf("the file lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "name: vault-dev") != 1 || strings.Contains(text, "old.example") || strings.Contains(text, "secret/data/old") {
		t.Errorf("the site was written twice instead of replaced:\n%s", text)
	}
	// only what was chosen: the defaults are the program's
	if strings.Count(text, "allow_writes") != 1 || strings.Count(text, "auth_mount") != 1 || strings.Contains(text, "max_session") || strings.Contains(text, "allow_dynamic") {
		t.Errorf("a default was written into the file:\n%s", text)
	}
	if err := e.Validate(); err != nil {
		t.Errorf("what was written does not validate: %v", err)
	}
	if !e.RemoveVaultSite("vault-dev") || e.RemoveVaultSite("vault-dev") {
		t.Error("remove by name: true once, then false")
	}
	b, _ = e.Bytes()
	if strings.Contains(string(b), "name: vault-dev") || !strings.Contains(string(b), "name: vault-test") {
		t.Errorf("the wrong site was removed:\n%s", b)
	}
	e.RemoveVaultSite("vault-test")
	b, _ = e.Bytes()
	if strings.Contains(string(b), "vault_sites") {
		t.Errorf("the empty list was left in the file:\n%s", b)
	}
}

func TestValidateRefusesAVaultSiteThatCouldNeverWork(t *testing.T) {
	for name, bad := range map[string]string{
		"a production vault": "vault_sites:\n  - {name: v, match_host: v.example, environment: prod, allowed_paths: [secret/data/x]}\n",
		"no list":            "vault_sites:\n  - {name: v, match_host: v.example, environment: dev}\n",
		"sys in the list":    "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [sys/mounts]}\n",
		"a star":             "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: ['*']}\n",
	} {
		e, err := Open(write(t, bad))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Validate(); err == nil {
			t.Errorf("%s: must be refused before saving", name)
		}
	}
}
