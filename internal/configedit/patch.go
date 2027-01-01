package configedit

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

// patch writes the changes between the file as it was read and the tree as it is now into the text of the file. Every line that no change
// concerns stays as it is, byte for byte. It reports false when the text cannot be patched safely; the caller then writes the whole tree.
func patch(src []byte, now *yaml.Node) ([]byte, bool) {
	var doc yaml.Node
	if yaml.Unmarshal(src, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, false
	}
	was := doc.Content[0]
	if was.Kind != yaml.MappingNode || was.Style&yaml.FlowStyle != 0 || len(was.Content) == 0 {
		return nil, false
	}
	p := patcher{lines: strings.SplitAfter(string(src), "\n")}
	if n := len(p.lines); p.lines[n-1] == "" {
		p.lines = p.lines[:n-1]
	} else {
		p.lines[n-1] += "\n"
	}
	p.out = make([]string, len(p.lines))
	copy(p.out, p.lines)
	if !p.mapping(was, now, len(p.lines)) {
		return nil, false
	}
	b := []byte(strings.Join(p.out, ""))
	// Whatever was done to the text, it must now say exactly what the tree says.
	var check yaml.Node
	if yaml.Unmarshal(b, &check) != nil || len(check.Content) != 1 || !same(check.Content[0], now) {
		return nil, false
	}
	return b, true
}

type patcher struct {
	lines []string // as read
	out   []string // what each of these lines becomes; "" is a line that goes, and one can become several
}

// mapping patches the entries of a block mapping whose text ends before line end (counted from 0).
func (p *patcher) mapping(was, now *yaml.Node, end int) bool {
	indent := strings.Repeat(" ", was.Content[0].Column-1)
	last := 0
	for i := 0; i+1 < len(was.Content); i += 2 {
		key, val := was.Content[i], was.Content[i+1]
		from, to := key.Line-1, end
		if i+2 < len(was.Content) {
			to = was.Content[i+2].Line - 1
		}
		if to <= from { // two entries on a line
			return false
		}
		for to > from+1 && aside(p.lines[to-1]) { // comments and blank lines before the next entry are not of this one
			to--
		}
		last = to
		next := mapGet(now, key.Value)
		switch {
		case next == nil:
			clear(p.out[from:to])
		case same(val, next):
		case block(val) && block(next):
			if !p.mapping(val, next, to) {
				return false
			}
		case to == from+1 && p.scalar(from, val, next):
		default:
			text, ok := entry(key.Value, next, indent)
			if !ok {
				return false
			}
			clear(p.out[from:to])
			p.out[from] = text
		}
	}
	for i := 0; i+1 < len(now.Content); i += 2 {
		if mapGet(was, now.Content[i].Value) != nil {
			continue
		}
		text, ok := entry(now.Content[i].Value, now.Content[i+1], indent)
		if !ok {
			return false
		}
		p.out[last-1] += text
	}
	return true
}

func block(n *yaml.Node) bool {
	return n.Kind == yaml.MappingNode && n.Style&yaml.FlowStyle == 0 && len(n.Content) > 0
}

func aside(line string) bool {
	s := strings.TrimSpace(line)
	return s == "" || strings.HasPrefix(s, "#")
}

// scalar replaces a value inside its line, so that a comment behind it stays.
func (p *patcher) scalar(at int, was, now *yaml.Node) bool {
	if was.Kind != yaml.ScalarNode || now.Kind != yaml.ScalarNode || was.Line != at+1 || was.Anchor != "" || was.Style&^(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		return false
	}
	line := []rune(p.lines[at])
	col := was.Column - 1
	if col > len(line) {
		return false
	}
	head, rest := string(line[:col]), string(line[col:])
	old := was.Value
	if was.Style != 0 {
		quote := rest[:1]
		i := strings.Index(rest[1:], quote)
		if i < 0 || strings.ContainsAny(rest[1:1+i], `\`) || strings.HasPrefix(rest[i+2:], quote) {
			return false
		}
		old = rest[:i+2]
	}
	if old == "" || !strings.HasPrefix(rest, old) {
		return false
	}
	text, err := yaml.Marshal(&yaml.Node{Kind: yaml.ScalarNode, Tag: now.Tag, Value: now.Value, Style: now.Style})
	if err != nil || bytes.Count(text, []byte("\n")) != 1 {
		return false
	}
	p.out[at] = head + strings.TrimRight(string(text), "\n") + strings.TrimPrefix(rest, old)
	return true
}

// entry is the text of one entry of a mapping.
func entry(key string, val *yaml.Node, indent string) (string, bool) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if enc.Encode(&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val}}) != nil || enc.Close() != nil {
		return "", false
	}
	var out strings.Builder
	for line := range strings.Lines(b.String()) {
		if strings.TrimSpace(line) != "" {
			out.WriteString(indent)
		}
		out.WriteString(line)
	}
	return out.String(), true
}

// same says whether two nodes mean the same: comments, style and place do not count.
func same(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.ShortTag() != b.ShortTag() || a.Value != b.Value || a.Anchor != b.Anchor || len(a.Content) != len(b.Content) {
		return false
	}
	if a.Kind == yaml.MappingNode { // the order does not count either
		for i := 0; i+1 < len(a.Content); i += 2 {
			if o := mapGet(b, a.Content[i].Value); o == nil || !same(a.Content[i+1], o) {
				return false
			}
		}
		return true
	}
	for i := range a.Content {
		if !same(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}
