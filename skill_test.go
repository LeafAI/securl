package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// skills/securl/SKILL.md is what an agent reads to set securl up and to use it. A command, tool, setting or field that
// is wrong in it sends the agent (and the person behind it) down a dead end, so every one of them is held to the source.

const skillFile = "skills/securl/SKILL.md"

func readSkill(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(skillFile)
	if err != nil {
		t.Fatalf("%s must exist: %v", skillFile, err)
	}
	return string(b)
}

func TestSkillHasTheFrontMatterAClientNeeds(t *testing.T) {
	s := readSkill(t)
	m := regexp.MustCompile(`(?s)\A---\nname: ([a-z0-9-]+)\ndescription: (.+?)\n---\n`).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("the file must start with a front matter holding `name` and `description` and nothing else")
	}
	if m[1] != "securl" {
		t.Errorf("name = %q, want securl (the directory it lives in)", m[1])
	}
	// The description is what decides whether the skill is loaded at all: it must say what it is for and when to use it.
	if n := len(m[2]); n < 80 || n > 1024 {
		t.Errorf("description is %d characters, want 80..1024", n)
	}
	if !strings.Contains(strings.ToLower(m[2]), "use when") && !strings.Contains(strings.ToLower(m[2]), "use this") {
		t.Errorf("description must say when to use the skill: %q", m[2])
	}
}

func TestEveryToolTheSkillNamesExists(t *testing.T) {
	have := realTools(t)
	s := readSkill(t)
	notTools := map[string]bool{
		"session_expired": true, "vault_locked": true, "vault_not_initialized": true, "site_unreachable": true, "archery_error": true,
		"site_options": true, "vault_sites": true,
	}
	for _, m := range toolish.FindAllStringSubmatch(s, -1) {
		if !have[m[1]] && !notTools[m[1]] {
			t.Errorf("the skill names the tool %q, which does not exist", m[1])
		}
	}
	// `request` has no prefix to match on, so the tools a skill has to teach are checked by name.
	for _, must := range []string{"vault_unlock", "vault_status", "session_open", "session_wait", "request", "session_list", "site_list"} {
		if !strings.Contains(s, "`"+must+"`") {
			t.Errorf("the skill must teach `%s`", must)
		}
	}
}

// Every `securl <command>` the skill tells somebody to type must be one the program has.
func TestEverySecurlCommandInTheSkillExists(t *testing.T) {
	known := map[string]bool{
		"config": true, "vault": true, "doctor": true, "page": true, "version": true,
		// the tools, as commands
		"session": true, "approvals": true, "ssh": true, "site": true, "db": true, "archery": true, "telegram": true, "zulip": true, "dingtalk": true, "redis": true, "rocketmq": true, "request": true, "serve": true, "daemon": true, "unlock": true, "approver": true,
	}
	sub := map[string]map[string]bool{
		"config":    {"init": true, "site": true, "show": true, "get": true, "set": true, "unset": true, "totp": true, "path": true, "db": true, "telegram": true, "zulip": true, "dingtalk": true, "redis": true, "rocketmq": true},
		"vault":     {"init": true, "status": true, "passwd": true, "migrate": true},
		"approver":  {"activate": true, "pair": true, "list": true, "remove": true, "web": true},
		"session":   {"open": true, "wait": true, "list": true, "close": true},
		"approvals": {"status": true, "end": true, "policy": true},
		"ssh":       {"key-list": true, "env": true, "generate": true, "import": true, "export": true, "list": true, "public": true, "policy": true, "delete": true},
		"telegram":  {"targets": true, "send": true, "read": true},
		"zulip":     {"targets": true, "send": true, "read": true, "follow": true},
		"redis":     {"targets": true, "query": true, "exec": true},
		"rocketmq":  {"targets": true, "read": true},
		"site":      {"list": true},
		"daemon":    {"status": true, "install": true, "uninstall": true},
		"db":        {"targets": true, "query": true, "exec": true},
		"archery":   {"instances": true, "groups": true, "query": true, "run-sql": true, "wait": true, "workflow-status": true, "cancel": true},
	}
	siteSub := map[string]bool{"add": true, "custom": true, "oauth": true, "vault": true, "list": true, "remove": true}
	totpSub := map[string]bool{"init": true, "code": true, "status": true, "on": true, "off": true}
	dbSub := map[string]bool{"add": true, "list": true, "remove": true}
	telegramSub := map[string]bool{"add": true, "list": true, "remove": true}
	zulipSub := map[string]bool{"add": true, "list": true, "remove": true}
	dingtalkSub := map[string]bool{"group": true}
	mqSub := map[string]bool{"add": true, "list": true, "remove": true}
	dingtalkGroupSub := map[string]bool{"add": true, "list": true, "remove": true}
	// a word of a command may hold a hyphen (`archery run-sql`, `archery workflow-status`)
	cmd := regexp.MustCompile("(?m)(?:^|[`$] *|\\| )securl ((?:[a-z]+)(?: [a-z][a-z-]*)?(?: [a-z]+)?(?: [a-z]+)?)")
	for _, m := range cmd.FindAllStringSubmatch(readSkill(t), -1) {
		w := strings.Fields(m[1])
		if !known[w[0]] {
			continue // prose such as "securl is ...", flags, or the server started with no command
		}
		if s, ok := sub[w[0]]; ok && len(w) > 1 && !s[w[1]] {
			t.Errorf("`securl %s` is not a command (securl %s has: %v)", m[1], w[0], keys(s))
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "site" && !siteSub[w[2]] {
			t.Errorf("`securl %s`: no such site command", m[1])
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "totp" && !totpSub[w[2]] {
			t.Errorf("`securl %s`: no such totp command", m[1])
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "db" && !dbSub[w[2]] {
			t.Errorf("`securl %s`: no such db command", m[1])
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "telegram" && !telegramSub[w[2]] {
			t.Errorf("`securl %s`: no such telegram command", m[1])
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "zulip" && !zulipSub[w[2]] {
			t.Errorf("`securl %s`: no such zulip command", m[1])
		}
		if w[0] == "config" && len(w) > 2 && (w[1] == "redis" || w[1] == "rocketmq") && !mqSub[w[2]] {
			t.Errorf("`securl %s`: no such %s command", m[1], w[1])
		}
		if w[0] == "config" && len(w) > 2 && w[1] == "dingtalk" && !dingtalkSub[w[2]] {
			t.Errorf("`securl %s`: no such dingtalk command (it is `securl config dingtalk group ...`)", m[1])
		}
		if w[0] == "config" && len(w) > 3 && w[1] == "dingtalk" && w[2] == "group" && !dingtalkGroupSub[w[3]] {
			t.Errorf("`securl %s`: no such dingtalk group command", m[1])
		}
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A setting named in the skill with `securl config set <key>` must be one the program accepts, or the person gets an
// error on the first thing the skill told them to do.
func TestEverySettingTheSkillSetsExists(t *testing.T) {
	// the configuration is more than one file: the sections that are large have their own (database.go, telegram.go)
	var src string
	files, _ := filepath.Glob("internal/config/*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	// The key is section.name; for aliases and roots the part after the section is a host name, which has dots of its
	// own, so only the first two segments are checked. For the maps (aliases, roots, site_options) the section is.
	set := regexp.MustCompile("securl config (?:set|get|unset) ([a-z_]+(?:\\.[a-z_<>]+)+)")
	maps := map[string]bool{"aliases": true, "roots": true, "site_options": true}
	for _, m := range set.FindAllStringSubmatch(readSkill(t), -1) {
		parts := strings.Split(m[1], ".")
		key := parts[len(parts)-1]
		if maps[parts[0]] {
			key = parts[0]
		} else {
			key = parts[1]
		}
		if !strings.Contains(src, "yaml:\""+key+"\"") {
			t.Errorf("`securl config set %s`: the setting %q is not in the configuration", m[1], key)
		}
	}
}

func TestSkillSaysWhatTheAgentMustNeverDo(t *testing.T) {
	s := strings.ToLower(readSkill(t))
	for _, must := range []string{
		"never ask the user for a password", // the one rule the whole design rests on
		"passphrase",                        // the vault passphrase is typed by a person, not passed through a tool
		"force_refresh",                     // how a dead session is renewed
		"cookie",                            // and that none may be supplied
		"securl vault init",                 // the first thing to do
	} {
		if !strings.Contains(s, must) {
			t.Errorf("the skill must say %q", must)
		}
	}
}

// The first thing a person does is install, and most of them have no Go toolchain, so the skill installs the nightly
// build. Every address and file name in it must be the one the nightly workflow publishes and the README documents, or the
// first command is a 404.
// section returns the text from the heading that starts with from up to the heading that starts with to. The install and
// the update teach the same commands, so a check that looked at the whole file would be satisfied by the one that was
// left right when the other was broken.
func section(t *testing.T, from, to string) string {
	t.Helper()
	s := readSkill(t)
	i := strings.Index(s, from)
	j := strings.Index(s, to)
	if i < 0 || j < i {
		t.Fatalf("the skill must have %q before %q", from, to)
	}
	return s[i:j]
}

// The two ways to get securl are told apart by the machine, not ranked: a person without Go (or with one older than 1.21, which cannot fetch the toolchain it needs)
// downloads the nightly build, a developer who already builds Go programs runs `go install`. The skill has to say how to
// tell which one applies, and give each its own complete instructions.
func installText(t *testing.T) (all, nightly, goInstall string) {
	t.Helper()
	all = section(t, "## 1. Install", "## 2. Update")
	n := strings.Index(all, "### 1a.")
	g := strings.Index(all, "### 1b.")
	b := strings.Index(all, "### Both ways")
	if n < 0 || g < n || b < g {
		t.Fatal("the Install section must have 1a (the nightly), then 1b (go install), then a Both ways part")
	}
	return all, all[n:g], all[g:b]
}

// The commands a person types to get the nightly, in the order they type them. The install and the update each carry the
// whole list.
var nightlyCommands = []string{
	"curl -LO https://github.com/LeafAI/securl/releases/download/nightly/securl_<os>_<arch>.tar.gz",
	"curl -LO https://github.com/LeafAI/securl/releases/download/nightly/SHA256SUMS",
	"shasum -a 256 --ignore-missing -c SHA256SUMS",
	"tar -xzf securl_<os>_<arch>.tar.gz",
	"install -m 0755 securl_*_<os>_<arch>/securl ~/.local/bin/securl",
	"securl version",
}

func TestInstallTellsYouHowToChooseAndGivesEachWayInFull(t *testing.T) {
	all, nightly, goInstall := installText(t)
	flat := strings.Join(strings.Fields(all), " ")
	// The choice is made by what is on the machine, and `go version` is how to find out.
	for _, want := range []string{"go version", "No Go", "Go 1.21 or newer", "download the nightly build", "go install"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the choice between the two ways must mention %q", want)
		}
	}
	// Each way is complete on its own.
	last := -1
	for _, cmd := range nightlyCommands {
		at := strings.Index(nightly, cmd)
		if at < 0 {
			t.Errorf("1a must contain the command %q", cmd)
			continue
		}
		if at < last {
			t.Errorf("1a: %q is out of order", cmd)
		}
		last = at
	}
	if !strings.Contains(goInstall, "go install github.com/LeafAI/securl@latest") {
		t.Error("1b must give the developer `go install github.com/LeafAI/securl@latest`: that is the whole install for them")
	}
	if strings.Contains(nightly, "go install ") && !strings.Contains(nightly, "go install` copy") {
		t.Error("1a is for a machine without Go: it must not tell the person to run go install")
	}
	// The way that needs Go says so; the way that does not, does not.
	if strings.Contains(strings.Join(strings.Fields(nightly), " "), "You need Go") {
		t.Error("the nightly needs no Go toolchain: do not say that it does")
	}
	if !strings.Contains(strings.Join(strings.Fields(goInstall), " "), "newest `master`") {
		t.Error("1b must say that @latest is the newest master, because the repository has no release tags")
	}
}

// The Go developer runs the one command on their own machine; it has to be the real module path (case sensitive), and the
// skill must not push a person without Go towards it.
func TestGoInstallUsesTheRealModuleAndIsNeverMistakenForTheNightly(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^module (\S+)`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	s := readSkill(t)
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "go install ") && !strings.HasPrefix(line, "go install "+m[1]+"@") {
			t.Errorf("not this module: %s", line)
		}
	}
	if !strings.Contains(s, "go install "+m[1]+"@latest") {
		t.Errorf("the skill must show `go install %s@latest`", m[1])
	}
	_, _, goInstall := installText(t)
	flat := strings.Join(strings.Fields(goInstall), " ")
	// What it prints is not what the nightly prints, and a person who has both must be able to tell them apart.
	for _, want := range []string{"0.1.0", "@<commit>", "GOPROXY=direct"} {
		if !strings.Contains(flat, want) {
			t.Errorf("1b must mention %q", want)
		}
	}
}

// Two copies of securl on one machine is the usual reason an update "did not work": the other one comes first on PATH. The
// skill says how to see which one runs, once, for both ways, and what each way's version looks like.
func TestInstallSaysWhatToDoWhenAnotherCopyComesFirst(t *testing.T) {
	all, _, _ := installText(t)
	b := strings.Index(all, "### Both ways")
	both := strings.Join(strings.Fields(all[b:]), " ")
	for _, want := range []string{"command -v securl", "~/go/bin", "~/.local/bin", "nightly-<date>-<commit>", "0.1.0"} {
		if !strings.Contains(both, want) {
			t.Errorf("the part for both ways must mention %q", want)
		}
	}
}

func TestSkillInstallsTheNightlyBuildAndChecksIt(t *testing.T) {
	_, nightly, _ := installText(t)
	flat := strings.Join(strings.Fields(nightly), " ")
	base := "https://github.com/LeafAI/securl/releases/download/nightly/"
	for _, want := range []string{
		base + "securl_<os>_<arch>.tar.gz", // the name that never changes, so the command never goes stale
		base + "SHA256SUMS",
		"shasum -a 256 --ignore-missing -c SHA256SUMS", // the check, written so that one downloaded file is enough
		"install -m 0755",
		"nightly-<date>-<commit>", // what the version looks like, so a person can tell the install worked
		"certutil",                // Windows has no shasum
	} {
		if !strings.Contains(nightly, want) {
			t.Errorf("1a must contain %q", want)
		}
	}
	if strings.Contains(readSkill(t), "releases/latest") {
		t.Error("releases/latest never points at the nightly pre-release: use releases/download/nightly")
	}
	// Why the SHA-256 and not the SHA-1 is the one to run: the honest reason, stated where the check is.
	if !strings.Contains(flat, "SHA1SUMS") || !strings.Contains(flat, "SHA-1 collisions can be made") {
		t.Error("1a must say why SHA256SUMS is the one to rely on, and that SHA1SUMS only catches a damaged download")
	}
	if !strings.Contains(flat, "not a tested release") {
		t.Error("1a must say that the nightly is the newest master and not a tested release")
	}
	// The names must be the ones the workflow and the script produce.
	script, err := os.ReadFile(releaseScript)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"securl_${os}_${arch}.", "SHA256SUMS", "SHA1SUMS"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("the script no longer produces %q, which the skill tells people to download", want)
		}
	}
}

// An update follows the install: the same download again for the one who downloaded, `go install` again for the one who
// built, and for both a restart that locks the vault. The only release is the nightly, which has no release notes.
func TestUpdateHasTheSameTwoWaysAndWarnsAboutTheVault(t *testing.T) {
	update := section(t, "## 2. Update", "## 3. Set up")
	last := -1
	for _, cmd := range nightlyCommands {
		at := strings.Index(update, cmd)
		if at < 0 {
			t.Errorf("the Update section must contain the command %q", cmd)
			continue
		}
		if at < last {
			t.Errorf("Update: %q is out of order", cmd)
		}
		last = at
	}
	flat := strings.Join(strings.Fields(update), " ")
	for _, want := range []string{"go install github.com/LeafAI/securl@latest", "go version -m", "locks the vault", "passphrase", "the way you installed"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the Update section must mention %q", want)
		}
	}
	if strings.Contains(strings.ToLower(flat), "release notes") {
		t.Error("there are no release notes: the nightly is the only release")
	}
	if strings.Contains(update, "shasum -a 1 ") || strings.Contains(update, "releases/latest") {
		t.Error("the update must check with SHA-256 and use the nightly address")
	}
	if regexp.MustCompile(`securl_v?\d`).MatchString(update) {
		t.Error("the file name must not carry a version, or the command goes stale")
	}
}

// An argument the skill names for a tool must be a field that tool takes. The names are read from the input types, so
// a renamed or misspelt field in the skill fails here instead of being refused by the server in front of the user.
func TestEveryFieldTheSkillNamesIsOneTheToolsTake(t *testing.T) {
	// the tools' inputs and outputs are in types.go and in the files of the tool families that have their own (telegram_types.go)
	fields := map[string]bool{}
	typeFiles, _ := filepath.Glob("internal/mcpserver/*types.go")
	for _, f := range typeFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile("`json:\"([a-z_]+)[,\"]").FindAllStringSubmatch(string(b), -1) {
			fields[m[1]] = true
		}
	}
	// and the configuration is more than one file: the large sections have their own (database.go, telegram.go)
	var cfg []byte
	cfgFiles, _ := filepath.Glob("internal/config/*.go")
	for _, f := range cfgFiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cfg = append(cfg, b...)
	}
	// Words in backticks that are not arguments: states, values, answers, and error codes.
	notArgs := map[string]bool{
		"not_initialized": true, "waiting_for": true, "next_tool": true, "total_bytes": true,
		"human_timeout": true, "user_rejected": true, "bad_credentials": true, "rate_limited": true, "host_not_allowed": true,
		"tunnel_unavailable": true, "notify_failed": true, "invalid_argument": true, "no_session": true, "vault_locked": true,
		"vault_not_initialized": true, "session_expired": true, "site_unreachable": true, "request_not_allowed": true,
		"unknown_target": true, "database_not_allowed": true, "target_read_only": true, "not_read_only": true, "too_many_rows": true,
		"statement_timeout": true, "ddl_disabled": true, "sql_error": true,
		// error codes of the Telegram tools: held to the source by TestTheErrorCodesTheSkillNamesAreOnesTheServerSends
		"channel_not_writable": true, "channel_not_readable": true, "channel_not_reachable": true, "mention_not_allowed": true,
		"chat_not_writable": true, "chat_not_readable": true, "chat_not_reachable": true, "webhook_set": true, "reader_conflict": true, "text_too_long": true,
		// error codes of the DingTalk group tools: held to the source by the same test
		"refused_by_robot": true, "content_refused": true,
		// error codes of the Redis and RocketMQ tools: held to the source by the same test
		"command_not_allowed": true, "not_a_write": true, "topic_not_allowed": true, "topic_not_found": true, "permission_denied": true,
		"consumer_group_missing": true, "reply_too_large": true,
		// Values of a database target's mode.
		"read_only": true, "read_write": true,
		// Parameters of the sites' own APIs, used as examples of what goes into `query`.
		"per_page": true,
		// A file of the repository that the install steps download: the public key of the release.
		"allowed_signers": true,
		// Error codes of closing sessions: held to the source by TestTheErrorCodesTheSkillNamesAreOnesTheServerSends.
		"close_pending": true, "bad_confirmation": true,
		// Error codes of the request tool's one-time code: held to the source by the same test.
		"second_factor_required": true, "second_factor_refused": true,
	}
	skill := readSkill(t)
	for _, m := range regexp.MustCompile("`([a-z]+(?:_[a-z]+)+)`").FindAllStringSubmatch(skill, -1) {
		name := m[1]
		switch {
		case fields[name], notArgs[name], toolish.MatchString(m[0]):
		case strings.Contains(string(cfg), "yaml:\""+name+"\""):
		case strings.HasSuffix(name, "_id"):
		default:
			t.Errorf("the skill names %q, which is neither an argument of a tool, a setting nor an error code", name)
		}
	}
	// What a dead session needs is taught twice; it must be the real field name both times.
	if n := strings.Count(skill, "force_refresh"); n < 2 {
		t.Errorf("force_refresh must be taught where a session dies and in the table of failures (found %d)", n)
	}
	for _, f := range []string{"force_refresh", "unlock_id", "follow_redirects", "max_response_bytes", "resource_group", "reason"} {
		if !fields[f] {
			t.Errorf("types.go no longer has the field %q the skill teaches", f)
		}
		if !strings.Contains(skill, f) {
			t.Errorf("the skill no longer teaches %q", f)
		}
	}
}

// The description decides whether a client loads the skill, so it has to keep saying what the skill covers.
func TestSkillDescriptionCoversTheFourJobs(t *testing.T) {
	m := regexp.MustCompile(`(?s)\A---\nname: [a-z0-9-]+\ndescription: (.+?)\n---\n`).FindStringSubmatch(readSkill(t))
	if m == nil {
		t.Fatal("no front matter")
	}
	d := strings.ToLower(m[1])
	for _, w := range []string{"install", "update", "set up", "use", "mcp", "vault_locked"} {
		if !strings.Contains(d, w) {
			t.Errorf("the description must mention %q: %q", w, m[1])
		}
	}
}

// The skill is read by an agent that does what it says. If it ever told the agent to ask for a secret in the chat, or
// to hand one to a tool, that would undo the design, so the sentences that could say so are held to what is true: a
// secret is typed by the person on the page, and no tool takes one.
func TestSkillNeverTeachesAnAgentToHandleASecret(t *testing.T) {
	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(ask|tell|have|get)\b[^.\n]{0,40}\buser\b[^.\n]{0,40}\b(for|to (give|send|share|paste|type[^.\n]{0,20}(here|in the chat)))\b[^.\n]{0,30}\b(passphrase|password|totp|code|token|cookie)\b`),
		regexp.MustCompile(`(?i)\b(pass|send|give|supply|provide|put|hand)\b[^.\n]{0,40}\b(passphrase|password|totp code)\b[^.\n]{0,40}\b(to|in|into|as|with)\b[^.\n]{0,30}\b(tool|argument|parameter|vault_unlock|session_open|request)\b`),
		regexp.MustCompile(`(?i)\bwith the (passphrase|password)\b[^.\n]{0,40}\b(user|chat|gives|provides)\b`),
		regexp.MustCompile(`(?i)\bpassphrase argument\b`),
		regexp.MustCompile(`(?i)\b(passphrase|password)\b[^.\n]{0,30}\bin the chat\b`),
	}
	// A sentence that forbids it is the rule itself: "never ask the user for a password ... in the chat".
	allowed := regexp.MustCompile(`(?i)\b(never|not|no|cannot|does not|do not|don't|refused|must not)\b`)
	for i, line := range strings.Split(readSkill(t), "\n") {
		for _, re := range forbidden {
			if re.MatchString(line) && !allowed.MatchString(line) {
				t.Errorf("%s:%d teaches handling a secret: %s", skillFile, i+1, strings.TrimSpace(line))
			}
		}
	}
	// Line breaks in the Markdown are not part of the sentence.
	s := strings.ToLower(strings.Join(strings.Fields(readSkill(t)), " "))
	// The statements that make the rule checkable: who types a secret and where, the rule, and why it cannot be broken.
	for _, must := range []string{
		"types the passphrase on that page",
		"never ask the user for a password, a totp code or the vault passphrase in the chat",
		"a tool that takes a passphrase does not exist",
	} {
		if !strings.Contains(s, must) {
			t.Errorf("the skill must keep saying: %q", must)
		}
	}
}

// A command the skill, the README or the operator guide tells somebody to type is one the program really has, asked of the
// program itself: the list of tool commands is not kept by hand here. `securl <group> <command> --help` answers 0 for a
// command that exists, and 2 for one that does not.
func TestEveryToolCommandTheDocumentsNameIsReal(t *testing.T) {
	// in prose (`securl db query`) and in a code block (a line that starts with "securl ", or "$ securl ")
	re := regexp.MustCompile("(?m)(?:`|^[ \\t]*(?:\\$ )?)securl ((?:session|site|db|archery) [a-z-]+|request)\\b")
	seen := map[string]bool{}
	for _, f := range documents {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
	}
	if len(seen) == 0 {
		t.Fatal("no tool command is documented")
	}
	home := t.TempDir()
	for cmd := range seen {
		c := exec.Command(binary(t), append(strings.Fields(cmd), "--help")...)
		c.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "cfg"), "XDG_RUNTIME_DIR="+shortRuntimeDir(t))
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("the documents tell somebody to type `securl %s`, which is not a command: %v\n%s", cmd, err, out)
		}
	}
}

// What was found by installing the package and using every tool on a real machine is in the skill and the README, in the places an
// agent and a person look for it: the way to tell that the new version is the one that runs, how an upgrade over a running
// daemon is done, and what the answers of closing a session mean.

func TestInstallSaysHowToTellWhichCopyRunsAndThatTheDaemonIsTheNewVersion(t *testing.T) {
	s := readSkill(t)
	for _, want := range []string{
		"securl daemon status", // says the version of the daemon next to the command's
		"command -v securl",
		"~/go/bin",
		"version",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the install section lacks %q", want)
		}
	}
	// the real failure: an older copy earlier on PATH answered `securl unlock` and nobody was sent a link
	if !regexp.MustCompile(`(?is)another copy|an older copy|older copy`).MatchString(s) {
		t.Error("it must say that an older copy earlier on PATH is what to look for when a command behaves like the old version")
	}
	if !strings.Contains(s, "daemon is version") && !strings.Contains(s, "the daemon is another version") && !strings.Contains(s, "different version") {
		t.Error("it must say what the note about a daemon of another version means (an upgrade that did not restart it)")
	}
}

func TestUpdateHasTheMacPackageAndSaysWhatHappensToARunningDaemon(t *testing.T) {
	s := readSkill(t)
	i := strings.Index(s, "## 2. Update")
	j := strings.Index(s, "## 3. Set up")
	if i < 0 || j < i {
		t.Fatal("the skill must have an Update section before Set up")
	}
	u := s[i:j]
	for _, want := range []string{"securl_macos.pkg", "sudo installer", "locked", "securl unlock", "securl daemon status"} {
		if !strings.Contains(u, want) {
			t.Errorf("Update lacks %q: the package is a way to install, so it is a way to update", want)
		}
	}
	if !regexp.MustCompile(`(?is)running daemon|daemon (is|that is) running|restarts the daemon|replaces the daemon`).MatchString(u) {
		t.Error("Update must say that the package restarts a running daemon, which then starts locked")
	}
}

func TestTheInstallGuideSaysWhatToDoWhenTheDaemonIsNotRunningAfterTheInstaller(t *testing.T) {
	for _, f := range []string{skillFile, "README.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "not loaded") {
			t.Errorf("%s must say what `securl daemon status` shows when the installer could not start the daemon (\"not loaded\")", f)
		}
		if !strings.Contains(s, "sudo securl daemon install") {
			t.Errorf("%s must give the way to start it by hand: sudo securl daemon install", f)
		}
		if !strings.Contains(s, "/var/log/install.log") {
			t.Errorf("%s must say where the installer's own account of what it did is: /var/log/install.log", f)
		}
	}
}

func TestSkillExplainsTheAnswersOfClosingSessions(t *testing.T) {
	s := readSkill(t)
	for _, want := range []string{"close_pending", "bad_confirmation", "close_id"} {
		if !strings.Contains(s, want) {
			t.Errorf("the skill must explain %q", want)
		}
	}
	i := strings.Index(s, "## 6. When something fails")
	if i < 0 {
		t.Fatal("no failure table")
	}
	table := s[i:]
	for _, want := range []string{"close_pending", "bad_confirmation"} {
		if !strings.Contains(table, want) {
			t.Errorf("the table of failures must have a row for %q", want)
		}
	}
}

func TestSkillSaysWhichToolsAnswerWhileTheVaultIsLockedAndWhatTheCommandsDoWithArchery(t *testing.T) {
	s := readSkill(t)
	if !regexp.MustCompile("(?s)vault_status.{0,200}site_list.{0,200}db_targets|db_targets.{0,200}while the vault is locked").MatchString(s) {
		t.Error("the skill must say that vault_status, site_list and db_targets answer while the vault is locked (db_targets without has_session)")
	}
	if !strings.Contains(s, "securl archery") {
		t.Error("the Archery commands must be in the skill, with what they do when there is no session: they wait for the login and print the real answer")
	}
	if !regexp.MustCompile(`(?is)archery.{0,400}(waits? for|asks? the person).{0,200}login`).MatchString(s) {
		t.Error("it must say that an Archery command with no session waits for the person's login and then prints its own answer")
	}
}

func TestSetupRecommendsAnAllowListOfDatabasesForATarget(t *testing.T) {
	s := readSkill(t)
	if !strings.Contains(s, "databases") || !strings.Contains(s, "allow") {
		t.Fatal("setup must mention the list of databases of a target")
	}
	if !regexp.MustCompile(`(?is)(list|name)[^.]{0,120}databases?[^.]{0,200}(any|every|whatever)[^.]{0,120}(is|are) (tried|accepted|allowed)|without (a )?list[^.]{0,160}any database`).MatchString(s) {
		t.Error("it must say that a target with no list of databases accepts any database name, so listing them is the safe setting")
	}
}

// An error code named in the skill (the table of failures, the answers of closing sessions) must be one that the server sends: a code
// that is only in the text sends an agent looking for an answer that never comes.
func TestTheErrorCodesTheSkillNamesAreOnesTheServerSends(t *testing.T) {
	var src strings.Builder
	files, err := filepath.Glob("internal/mcpserver/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src.Write(b)
	}
	skill := readSkill(t)
	i := strings.Index(skill, "## 6. When something fails")
	rows := regexp.MustCompile("(?m)^\\| `([a-z_]+)`").FindAllStringSubmatch(skill[i:], -1)
	if len(rows) < 10 {
		t.Fatalf("the table of failures was not read: %d rows", len(rows))
	}
	for _, r := range rows {
		if !strings.Contains(src.String(), `"`+r[1]+`"`) {
			t.Errorf("the table names the code %q, which no server code sends", r[1])
		}
	}
	for _, code := range []string{"close_pending", "bad_confirmation", "user_rejected", "rate_limited"} {
		if !strings.Contains(src.String(), `"`+code+`"`) {
			t.Errorf("the server does not send %q", code)
		}
	}
}

// ---- the command line reference ----
//
// The skill is the only manual an agent has for the command line, so it names every command and every flag, and the names come
// from the program: a command or a flag that is added and not written down fails here.

// toolCommands asks the program which tool commands exist. It reads the same catalogue the commands are run from.
func toolCommands(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("internal/mcpserver/names.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`tool[A-Za-z]+ += "([a-z]+_[a-z_]+|request)"`).FindAllStringSubmatch(string(b), -1) {
		name := m[1]
		if name == "vault_status" || name == "vault_unlock" {
			continue // not commands: `securl vault status` is its own command and unlock is `securl unlock`
		}
		if name == "request" {
			out = append(out, "request")
			continue
		}
		g, s, _ := strings.Cut(name, "_")
		out = append(out, g+" "+strings.ReplaceAll(s, "_", "-"))
	}
	for _, n := range []string{"archery_instances", "archery_groups", "archery_query", "archery_run_sql", "archery_wait", "archery_workflow_status", "archery_cancel"} {
		g, s, _ := strings.Cut(n, "_")
		out = append(out, g+" "+strings.ReplaceAll(s, "_", "-"))
	}
	seen := map[string]bool{}
	var uniq []string
	for _, c := range out {
		if !seen[c] {
			seen[c] = true
			uniq = append(uniq, c)
		}
	}
	return uniq
}

func commandSection(t *testing.T) string {
	t.Helper()
	s := readSkill(t)
	i := strings.Index(s, "### Command line reference")
	if i < 0 {
		t.Fatal("the skill has no \"### Command line reference\" section")
	}
	rest := s[i+3:]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.Index(rest, "\n### "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func TestTheCommandLineReferenceNamesEveryToolCommand(t *testing.T) {
	cmds := toolCommands(t)
	if len(cmds) < 15 {
		t.Fatalf("only %d tool commands were found: %v", len(cmds), cmds)
	}
	ref := commandSection(t)
	for _, c := range cmds {
		// both ways it is looked up: the table that maps a tool to its command, and the entry that gives its flags
		if !strings.Contains(ref, "| `securl "+c+"` |") {
			t.Errorf("the table of the reference has no row for `securl %s`", c)
		}
		if !strings.Contains(ref, "- `securl "+c+" ") && !strings.Contains(ref, "- `securl "+c+"`") {
			t.Errorf("the reference has no entry for `securl %s`", c)
		}
	}
}

func TestTheCommandLineReferenceNamesEveryFlagOfEveryToolCommand(t *testing.T) {
	ref := commandSection(t)
	home := t.TempDir()
	flagRE := regexp.MustCompile(`(?m)^\s+(--[a-z0-9-]+)`)
	for _, cmd := range toolCommands(t) {
		c := exec.Command(binary(t), append(strings.Fields(cmd), "--help")...)
		c.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "cfg"), "XDG_RUNTIME_DIR="+shortRuntimeDir(t))
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("securl %s --help: %v\n%s", cmd, err, out)
		}
		// the part of the reference that is about this command: the bullet that starts with it, up to the next bullet
		i := strings.Index(ref, "- `securl "+cmd)
		if i < 0 {
			t.Errorf("the reference has no entry that starts with `securl %s`", cmd)
			continue
		}
		part := ref[i+2:]
		if j := regexp.MustCompile(`\n- `).FindStringIndex(part); j != nil {
			part = part[:j[0]]
		}
		for _, f := range flagRE.FindAllStringSubmatch(string(out), -1) {
			if !strings.Contains(part, f[1]) {
				t.Errorf("`securl %s` has the flag %s, which its entry in the reference does not name", cmd, f[1])
			}
		}
	}
}

func TestTheCommandLineReferenceSaysHowValuesAreGiven(t *testing.T) {
	ref := commandSection(t)
	for _, want := range []string{
		"--json",         // a JSON body
		"--header",       // name=value, given again for more
		"--query",        // name=value
		"--form",         // name=value
		"@",              // @file
		"standard input", // -
		"--wait=false",
		"-config",
		"--no-daemon",
	} {
		if !strings.Contains(ref, want) {
			t.Errorf("the reference does not explain %q", want)
		}
	}
}

func TestTheCommandLineReferenceGivesTheExitCodesAndTheStreams(t *testing.T) {
	ref := commandSection(t)
	for code, meaning := range map[string]string{"`0`": "answer", "`1`": "error", "`2`": "usage", "`3`": "setup|vault|configuration", "`4`": "person"} {
		i := strings.Index(ref, "  - "+code+":") // the entry of the list of exit codes, not a mention of the number elsewhere
		if i < 0 {
			t.Errorf("the reference does not give the exit code %s", code)
			continue
		}
		// the meaning is in the same bullet (and its continuation line): up to the next bullet
		end := len(ref)
		if j := strings.Index(ref[i:], "\n  - "); j >= 0 {
			end = i + j
		}
		if !regexp.MustCompile(`(?is)` + meaning).MatchString(ref[i:min(end, i+240)]) {
			t.Errorf("exit code %s is not followed by what it means (%s)", code, meaning)
		}
	}
	for _, want := range []string{"standard output", "standard error"} {
		if !strings.Contains(ref, want) {
			t.Errorf("the reference does not say what goes to %s", want)
		}
	}
}

func TestTheSkillNamesTheCommandsThatAreNotToolsToo(t *testing.T) {
	// what the command line has besides the tools is in the reference, where somebody who looks for a command looks
	ref := commandSection(t)
	for _, c := range []string{
		"securl vault init", "securl vault status", "securl vault passwd", "securl vault migrate", "securl unlock", "securl daemon",
		"securl daemon status", "securl daemon install", "securl daemon uninstall", "securl doctor", "securl page", "securl serve",
		"securl version", "securl config get", "securl config unset", "securl config path", "securl config site list",
		"securl config site remove",
	} {
		if !strings.Contains(ref, "`"+c) {
			t.Errorf("the command line reference never names `%s`", c)
		}
	}
	// and the ones that belong to setting up are where setting up is described
	s := readSkill(t)
	for _, c := range []string{"securl config init", "securl config show", "securl config set", "securl config site add", "securl config site oauth", "securl config db add", "securl config db list", "securl config db remove", "securl config totp"} {
		if !strings.Contains(s, c) {
			t.Errorf("the skill never names `%s`", c)
		}
	}
}

// The README is where a person looks first: it lists every command by the tool it runs, as the skill does.
func TestTheReadmeListsEveryToolCommand(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "## From the command line")
	if i < 0 {
		t.Fatal("the README has no \"From the command line\" section")
	}
	sec := s[i:]
	if j := strings.Index(sec[3:], "\n## "); j >= 0 {
		sec = sec[:j+3]
	}
	groups := map[string][]string{}
	for _, c := range toolCommands(t) {
		g, sub, _ := strings.Cut(c, " ")
		groups[g] = append(groups[g], sub)
	}
	for g, subs := range groups {
		for _, sub := range subs {
			if g == "request" {
				continue
			}
			if !strings.Contains(sec, sub) {
				t.Errorf("the README's command line section never names `securl %s %s`", g, sub)
			}
		}
	}
	for _, want := range []string{"securl request", "securl page", "--wait=false", "-config", "--no-daemon", "securl vault", "securl unlock", "securl daemon"} {
		if !strings.Contains(sec, want) {
			t.Errorf("the README's command line section does not name %q", want)
		}
	}
}
