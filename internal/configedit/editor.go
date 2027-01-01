package configedit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/filelock"
	"github.com/LeafAI/securl/internal/site/generic"
	"github.com/LeafAI/securl/internal/site/oauth2flow"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
)

// Editor holds a config file as a YAML node tree. Methods mutate the tree; Save validates and writes it.
type Editor struct {
	path string
	root *yaml.Node // a MappingNode
	src  []byte     // the file as it was read
}

// Open loads path; a missing or empty file yields an empty document.
func Open(path string) (*Editor, error) {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	e := &Editor{path: path, src: b}
	var doc yaml.Node
	if len(bytes.TrimSpace(b)) > 0 {
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%s is not valid YAML: %w", path, err)
		}
	}
	switch {
	case doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode:
		e.root = doc.Content[0]
	case doc.Kind == 0 || (doc.Kind == yaml.DocumentNode && len(doc.Content) == 0):
		e.root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	default:
		return nil, fmt.Errorf("%s: the top level must be a mapping of sections", path)
	}
	return e, nil
}

// Path is the file this editor saves to.
func (e *Editor) Path() string { return e.path }

// Exists reports whether the file is already on disk.
func (e *Editor) Exists() bool { _, err := os.Stat(e.path); return err == nil }

func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapSet(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v.HeadComment, v.LineComment, v.FootComment = m.Content[i+1].HeadComment, m.Content[i+1].LineComment, m.Content[i+1].FootComment
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
}

func mapDelete(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}

// parent walks (and with create, builds) the mapping that holds the last key.
func (e *Editor) parent(keys []string, create bool) *yaml.Node {
	m := e.root
	for _, k := range keys[:len(keys)-1] {
		next := mapGet(m, k)
		if next == nil || next.Kind != yaml.MappingNode {
			if !create {
				return nil
			}
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			mapSet(m, k, next)
		}
		m = next
	}
	return m
}

// Set stores value at the dotted setting path after checking that it fits the setting's type.
func (e *Editor) Set(path, value string) error {
	keys, t, err := resolve(path)
	if err != nil {
		return err
	}
	n, err := valueNode(t, value)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	mapSet(e.parent(keys, true), keys[len(keys)-1], n)
	return nil
}

// Unset removes a setting (and empty parent sections) and reports whether it was present.
func (e *Editor) Unset(path string) (bool, error) {
	keys, _, err := resolve(path)
	if err != nil {
		return false, err
	}
	p := e.parent(keys, false)
	if p == nil || !mapDelete(p, keys[len(keys)-1]) {
		return false, nil
	}
	for i := len(keys) - 1; i > 0; i-- { // drop sections left empty
		pp := e.parent(keys[:i], false)
		if pp == nil {
			break
		}
		child := mapGet(pp, keys[i-1])
		if child == nil || len(child.Content) > 0 {
			break
		}
		mapDelete(pp, keys[i-1])
	}
	return true, nil
}

// Get returns the stored value of a setting as text ("" and false when unset).
func (e *Editor) Get(path string) (string, bool, error) {
	keys, _, err := resolve(path)
	if err != nil {
		return "", false, err
	}
	p := e.parent(keys, false)
	if p == nil {
		return "", false, nil
	}
	n := mapGet(p, keys[len(keys)-1])
	if n == nil {
		return "", false, nil
	}
	if n.Kind == yaml.SequenceNode {
		var parts []string
		for _, c := range n.Content {
			parts = append(parts, c.Value)
		}
		return strings.Join(parts, ","), true, nil
	}
	return n.Value, true, nil
}

// Sites returns the custom (generic driver) sites defined in the file.
func (e *Editor) Sites() ([]generic.Spec, error) {
	n := mapGet(e.root, "sites")
	if n == nil {
		return nil, nil
	}
	var out []generic.Spec
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("sites: %w", err)
	}
	return out, nil
}

// SetSite adds or replaces (by name) a custom site.
func (e *Editor) SetSite(spec generic.Spec) error {
	var node yaml.Node
	if err := node.Encode(spec); err != nil {
		return fmt.Errorf("encode site %s: %w", spec.Name, err)
	}
	seq := mapGet(e.root, "sites")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(e.root, "sites", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == spec.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveSite deletes a custom site by name.
func (e *Editor) RemoveSite(name string) bool {
	seq := mapGet(e.root, "sites")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(e.root, "sites")
			}
			return true
		}
	}
	return false
}

// SetOAuth2ManualSite adds or replaces (by name) a site that is signed in to in the person's own browser. Only what the owner chose is
// written: a spec that names its app and provider is written as those two, and the table's start path, callback path, provider host and
// probe are not copied into the file, so that securl can correct a value of the table later without every owner's file keeping the old one.
func (e *Editor) SetOAuth2ManualSite(spec oauth2manual.Spec) error {
	var node yaml.Node
	if err := node.Encode(spec); err != nil {
		return fmt.Errorf("encode site %s: %w", spec.Name, err)
	}
	seq := mapGet(e.root, "oauth2_manual_sites")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(e.root, "oauth2_manual_sites", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == spec.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveOAuth2ManualSite deletes a site of that kind by name.
func (e *Editor) RemoveOAuth2ManualSite(name string) bool {
	seq := mapGet(e.root, "oauth2_manual_sites")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(e.root, "oauth2_manual_sites")
			}
			return true
		}
	}
	return false
}

// SetVaultSite adds or replaces (by name) a Vault site. Only what the owner chose is written (the mount, the namespace, the switches and the
// session length are left out when they are the defaults), so that a default can be changed by securl later.
func (e *Editor) SetVaultSite(v config.VaultSite) error {
	var node yaml.Node
	if err := node.Encode(v); err != nil {
		return fmt.Errorf("encode vault site %s: %w", v.Name, err)
	}
	seq := mapGet(e.root, "vault_sites")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(e.root, "vault_sites", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == v.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveVaultSite deletes a Vault site by name.
func (e *Editor) RemoveVaultSite(name string) bool {
	seq := mapGet(e.root, "vault_sites")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(e.root, "vault_sites")
			}
			return true
		}
	}
	return false
}

// databaseEntry is how a database target is written to the file: only what the owner chose, so that the defaults stay
// the program's to change, and in an order a person reads top to bottom.
type databaseEntry struct {
	Name             string   `yaml:"name"`
	Driver           string   `yaml:"driver"`
	Host             string   `yaml:"host"`
	Port             int      `yaml:"port,omitempty"`
	Environment      string   `yaml:"environment"`
	Databases        []string `yaml:"databases,omitempty,flow"`
	Mode             string   `yaml:"mode,omitempty"`
	AllowDDL         bool     `yaml:"allow_ddl,omitempty"`
	TLS              string   `yaml:"tls,omitempty"`
	MaxRows          int      `yaml:"max_rows,omitempty"`
	MaxChangedRows   int      `yaml:"max_changed_rows,omitempty"`
	StatementTimeout string   `yaml:"statement_timeout,omitempty"`
}

func entryOf(d config.Database) databaseEntry {
	e := databaseEntry{Name: d.Name, Driver: d.Driver, Host: d.Host, Port: d.Port, Environment: d.Environment, Databases: d.Databases,
		Mode: d.Mode, AllowDDL: d.AllowDDL, TLS: d.TLS, MaxRows: d.MaxRows, MaxChangedRows: d.MaxChangedRows}
	if e.Mode == config.ModeReadOnly {
		e.Mode = "" // the default, which the program may change: the file keeps what the owner chose beyond it
	}
	if d.StatementTimeout > 0 {
		e.StatementTimeout = d.StatementTimeout.String()
	}
	return e
}

// telegramChatEntry and telegramBotEntry are how a bot is written: only what the owner chose, so that the limits stay the program's to
// change, and no token of any kind (a person types it on a page and it lives in the vault).
type telegramChatEntry struct {
	Name   string `yaml:"name"`
	ChatID int64  `yaml:"chat_id"`
	Read   *bool  `yaml:"read,omitempty"`
	Send   *bool  `yaml:"send,omitempty"`
}

type telegramBotEntry struct {
	Name       string              `yaml:"name"`
	Chats      []telegramChatEntry `yaml:"chats"`
	SendLimit  int                 `yaml:"send_limit,omitempty"`
	SendWindow string              `yaml:"send_window,omitempty"`
	ReadCount  int                 `yaml:"read_messages,omitempty"`
}

func telegramEntryOf(b config.TelegramBot) telegramBotEntry {
	e := telegramBotEntry{Name: b.Name, SendLimit: b.SendMax, ReadCount: b.ReadCount}
	for _, c := range b.Chats {
		ce := telegramChatEntry{Name: c.Name, ChatID: c.ChatID}
		if c.Read != nil && !*c.Read {
			ce.Read = c.Read // only a switch that was turned off is written: on is the default
		}
		if c.Send != nil && !*c.Send {
			ce.Send = c.Send
		}
		e.Chats = append(e.Chats, ce)
	}
	if b.SendPeriod > 0 {
		e.SendWindow = b.SendPeriod.String()
	}
	return e
}

// TelegramBots returns the Telegram bots defined in the file, as written.
func (e *Editor) TelegramBots() ([]config.TelegramBot, error) {
	t := mapGet(e.root, "telegram")
	if t == nil {
		return nil, nil
	}
	n := mapGet(t, "bots")
	if n == nil {
		return nil, nil
	}
	var out []config.TelegramBot
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("telegram.bots: %w", err)
	}
	return out, nil
}

// SetTelegramBot adds or replaces (by name) a bot with its chats. It never writes a token: a person types that on the login page.
func (e *Editor) SetTelegramBot(b config.TelegramBot) error {
	var node yaml.Node
	if err := node.Encode(telegramEntryOf(b)); err != nil {
		return fmt.Errorf("encode telegram bot %s: %w", b.Name, err)
	}
	t := mapGet(e.root, "telegram")
	if t == nil || t.Kind != yaml.MappingNode {
		t = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		mapSet(e.root, "telegram", t)
	}
	seq := mapGet(t, "bots")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(t, "bots", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == b.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveTelegramBot deletes a bot by name, and the telegram section too when nothing is left in it.
func (e *Editor) RemoveTelegramBot(name string) bool {
	t := mapGet(e.root, "telegram")
	if t == nil {
		return false
	}
	seq := mapGet(t, "bots")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(t, "bots")
			}
			if len(t.Content) == 0 {
				mapDelete(e.root, "telegram")
			}
			return true
		}
	}
	return false
}

// dingtalkGroupEntry is how a group is written: only what the owner chose, and no webhook or secret of any kind (a person pastes
// those on a page and they live in the vault).
type dingtalkGroupEntry struct {
	Name       string `yaml:"name"`
	Sign       bool   `yaml:"sign,omitempty"`
	Keyword    string `yaml:"keyword,omitempty"`
	SendLimit  int    `yaml:"send_limit,omitempty"`
	SendWindow string `yaml:"send_window,omitempty"`
}

func dingtalkEntryOf(g config.DingTalkGroup) dingtalkGroupEntry {
	e := dingtalkGroupEntry{Name: g.Name, Sign: g.Sign, Keyword: g.Keyword, SendLimit: g.SendMax}
	if g.SendPeriod > 0 {
		e.SendWindow = g.SendPeriod.String()
	}
	return e
}

// DingTalkGroups returns the DingTalk groups defined in the file, as written.
func (e *Editor) DingTalkGroups() ([]config.DingTalkGroup, error) {
	d := mapGet(e.root, "dingtalk")
	if d == nil {
		return nil, nil
	}
	n := mapGet(d, "groups")
	if n == nil {
		return nil, nil
	}
	var out []config.DingTalkGroup
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("dingtalk.groups: %w", err)
	}
	return out, nil
}

// SetDingTalkGroup adds or replaces (by name) a group. It never writes a webhook or a secret: a person pastes those on the login page.
// The robot that carries login links, in the same section, is left as it is.
func (e *Editor) SetDingTalkGroup(g config.DingTalkGroup) error {
	var node yaml.Node
	if err := node.Encode(dingtalkEntryOf(g)); err != nil {
		return fmt.Errorf("encode dingtalk group %s: %w", g.Name, err)
	}
	d := mapGet(e.root, "dingtalk")
	if d == nil || d.Kind != yaml.MappingNode {
		d = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		mapSet(e.root, "dingtalk", d)
	}
	seq := mapGet(d, "groups")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(d, "groups", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == g.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveDingTalkGroup deletes a group by name, and the groups list too when nothing is left in it. The dingtalk section goes only if
// the login robot is not in it.
func (e *Editor) RemoveDingTalkGroup(name string) bool {
	d := mapGet(e.root, "dingtalk")
	if d == nil {
		return false
	}
	seq := mapGet(d, "groups")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(d, "groups")
			}
			if len(d.Content) == 0 {
				mapDelete(e.root, "dingtalk")
			}
			return true
		}
	}
	return false
}

// Databases returns the database targets defined in the file, as written (defaults are not filled in).
func (e *Editor) Databases() ([]config.Database, error) {
	n := mapGet(e.root, "databases")
	if n == nil {
		return nil, nil
	}
	var out []config.Database
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("databases: %w", err)
	}
	return out, nil
}

// SetDatabase adds or replaces (by name) a database target. It never writes an account: the person types that on the
// login page, and it lives in the vault.
func (e *Editor) SetDatabase(d config.Database) error {
	var node yaml.Node
	if err := node.Encode(entryOf(d)); err != nil {
		return fmt.Errorf("encode database %s: %w", d.Name, err)
	}
	seq := mapGet(e.root, "databases")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(e.root, "databases", seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == d.Name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// RemoveDatabase deletes a database target by name.
func (e *Editor) RemoveDatabase(name string) bool {
	seq := mapGet(e.root, "databases")
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(e.root, "databases")
			}
			return true
		}
	}
	return false
}

// redisEntry is how a Redis target is written: only what the owner chose, in an order a person reads top to bottom, and no password
// (a person types that on the login page and it lives in the vault).
type redisEntry struct {
	Name           string `yaml:"name"`
	Host           string `yaml:"host"`
	Port           int    `yaml:"port,omitempty"`
	Environment    string `yaml:"environment"`
	Username       string `yaml:"username,omitempty"`
	Mode           string `yaml:"mode,omitempty"`
	TLS            string `yaml:"tls,omitempty"`
	MaxItems       int    `yaml:"max_items,omitempty"`
	MaxReplyBytes  int    `yaml:"max_reply_bytes,omitempty"`
	CommandTimeout string `yaml:"command_timeout,omitempty"`
}

func redisEntryOf(r config.Redis) redisEntry {
	e := redisEntry{Name: r.Name, Host: r.Host, Port: r.Port, Environment: r.Environment, Username: r.Username, Mode: r.Mode, TLS: r.TLS,
		MaxItems: r.MaxItems, MaxReplyBytes: r.MaxReplyBytes}
	if e.Mode == config.ModeReadOnly {
		e.Mode = "" // the default, which the program may change
	}
	if r.CommandTimeout > 0 {
		e.CommandTimeout = r.CommandTimeout.String()
	}
	return e
}

// RedisTargets returns the Redis targets defined in the file, as written.
func (e *Editor) RedisTargets() ([]config.Redis, error) {
	n := mapGet(e.root, "redis")
	if n == nil {
		return nil, nil
	}
	var out []config.Redis
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("redis: %w", err)
	}
	return out, nil
}

// SetRedis adds or replaces (by name) a Redis target. It never writes a password: a person types it on the login page.
func (e *Editor) SetRedis(r config.Redis) error {
	return e.setEntry("redis", r.Name, redisEntryOf(r))
}

// RemoveRedis deletes a Redis target by name, and the redis list too when nothing is left in it.
func (e *Editor) RemoveRedis(name string) bool { return e.removeEntry("redis", name) }

// rocketmqEntry is how a RocketMQ target is written, and never an access key or a secret key.
type rocketmqEntry struct {
	Name          string   `yaml:"name"`
	NameServers   []string `yaml:"namesrv,flow"`
	Environment   string   `yaml:"environment"`
	Topics        []string `yaml:"topics,flow"`
	ConsumerGroup string   `yaml:"consumer_group,omitempty"`
	TLS           string   `yaml:"tls,omitempty"`
	MaxMessages   int      `yaml:"max_messages,omitempty"`
	MaxBodyBytes  *int     `yaml:"max_body_bytes,omitempty"`
	Timeout       string   `yaml:"timeout,omitempty"`
}

func rocketmqEntryOf(r config.RocketMQ) rocketmqEntry {
	e := rocketmqEntry{Name: r.Name, NameServers: r.NameServers, Environment: r.Environment, Topics: r.Topics, ConsumerGroup: r.ConsumerGroup, TLS: r.TLS,
		MaxMessages: r.MaxMessages, MaxBodyBytes: r.MaxBodyBytes}
	if r.Timeout > 0 {
		e.Timeout = r.Timeout.String()
	}
	return e
}

// RocketMQTargets returns the RocketMQ targets defined in the file, as written.
func (e *Editor) RocketMQTargets() ([]config.RocketMQ, error) {
	n := mapGet(e.root, "rocketmq")
	if n == nil {
		return nil, nil
	}
	var out []config.RocketMQ
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("rocketmq: %w", err)
	}
	return out, nil
}

// SetRocketMQ adds or replaces (by name) a RocketMQ target. It never writes a key: a person types them on the login page.
func (e *Editor) SetRocketMQ(r config.RocketMQ) error {
	return e.setEntry("rocketmq", r.Name, rocketmqEntryOf(r))
}

// RemoveRocketMQ deletes a RocketMQ target by name, and the rocketmq list too when nothing is left in it.
func (e *Editor) RemoveRocketMQ(name string) bool { return e.removeEntry("rocketmq", name) }

// setEntry adds or replaces, by name, an entry of a top-level list, keeping the comment above a replaced one.
func (e *Editor) setEntry(key, name string, entry any) error {
	var node yaml.Node
	if err := node.Encode(entry); err != nil {
		return fmt.Errorf("encode %s %s: %w", key, name, err)
	}
	seq := mapGet(e.root, key)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(e.root, key, seq)
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			node.HeadComment = c.HeadComment
			seq.Content[i] = &node
			return nil
		}
	}
	seq.Content = append(seq.Content, &node)
	return nil
}

// removeEntry deletes an entry of a top-level list by name, and the list itself when it is empty.
func (e *Editor) removeEntry(key, name string) bool {
	seq := mapGet(e.root, key)
	if seq == nil {
		return false
	}
	for i, c := range seq.Content {
		if m := mapGet(c, "name"); m != nil && m.Value == name {
			seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
			if len(seq.Content) == 0 {
				mapDelete(e.root, key)
			}
			return true
		}
	}
	return false
}

// Bytes renders the document. Of a file that was read, only the lines of what changed are different.
func (e *Editor) Bytes() ([]byte, error) {
	if b, ok := patch(e.src, e.root); ok {
		return b, nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(e.root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Validate renders the document and checks it the way the server will read it: unknown keys are errors
// (typos), and every generic site must build.
func (e *Editor) Validate() error {
	b, err := e.Bytes()
	if err != nil {
		return err
	}
	if err := config.ParseStrict(b); err != nil {
		return err
	}
	cfg, err := config.Parse(b, filepath.Dir(e.path))
	if err != nil {
		return err
	}
	for _, s := range cfg.Sites {
		if _, err := generic.New(s); err != nil {
			return err
		}
	}
	for _, s := range cfg.OAuth2Sites {
		if _, err := oauth2flow.New(s); err != nil {
			return err
		}
	}
	return cfg.Validate()
}

// Save validates and writes the file atomically (0600), keeping the previous version as <file>.bak.
func (e *Editor) Save() error {
	if err := e.Validate(); err != nil {
		return fmt.Errorf("refusing to save an invalid configuration: %w", err)
	}
	b, err := e.Bytes()
	if err != nil {
		return err
	}
	dir := filepath.Dir(e.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	unlock, err := filelock.Lock(e.path + ".lock")
	if err != nil {
		return fmt.Errorf("lock %s: %w", e.path, err)
	}
	defer unlock()
	if old, err := os.ReadFile(e.path); err == nil {
		if err := os.WriteFile(e.path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("write backup: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), e.path); err != nil {
		return fmt.Errorf("replace %s: %w", e.path, err)
	}
	return nil
}

// zulipChannelEntry and zulipEntry are how a Zulip server is written: only what the owner chose, so that the limits stay the program's
// to change, and no key (a person types that on the login page and it lives in the vault) and no topic (the agent chooses it).
type zulipChannelEntry struct {
	Name    string `yaml:"name"`
	Channel string `yaml:"channel"`
	Read    *bool  `yaml:"read,omitempty"`
	Send    *bool  `yaml:"send,omitempty"`
}

type zulipEntry struct {
	Name       string              `yaml:"name"`
	Site       string              `yaml:"site"`
	Email      string              `yaml:"email"`
	Channels   []zulipChannelEntry `yaml:"channels"`
	SendLimit  int                 `yaml:"send_limit,omitempty"`
	SendWindow string              `yaml:"send_window,omitempty"`
	ReadCount  int                 `yaml:"read_messages,omitempty"`
}

func zulipEntryOf(z config.Zulip) zulipEntry {
	e := zulipEntry{Name: z.Name, Site: z.Site, Email: z.Email, SendLimit: z.SendMax, ReadCount: z.ReadCount, Channels: []zulipChannelEntry{}}
	if z.SendPeriod > 0 {
		e.SendWindow = z.SendPeriod.String()
	}
	for _, c := range z.Channels {
		ce := zulipChannelEntry{Name: c.Name, Channel: c.Channel}
		if c.Read != nil && !*c.Read {
			ce.Read = c.Read
		}
		if c.Send != nil && !*c.Send {
			ce.Send = c.Send
		}
		e.Channels = append(e.Channels, ce)
	}
	return e
}

// ZulipServers returns the Zulip servers defined in the file, as written.
func (e *Editor) ZulipServers() ([]config.Zulip, error) {
	n := mapGet(e.root, "zulip")
	if n == nil {
		return nil, nil
	}
	var out []config.Zulip
	if err := n.Decode(&out); err != nil {
		return nil, fmt.Errorf("zulip: %w", err)
	}
	return out, nil
}

// SetZulip adds or replaces (by name) a Zulip server and its channels. It never writes a key: a person types that on the login page.
func (e *Editor) SetZulip(z config.Zulip) error { return e.setEntry("zulip", z.Name, zulipEntryOf(z)) }

// RemoveZulip deletes a Zulip server by name, and the zulip list too when nothing is left in it.
func (e *Editor) RemoveZulip(name string) bool { return e.removeEntry("zulip", name) }
