package web_test

import (
	"os"
	"strings"
	"testing"
)

// sectionOf is the part of a document from the heading that holds heading to the next heading of the same or a higher level, as one
// line of lower-case words: what one section says, and not the first paragraph that happens to use a word.
func sectionOf(t *testing.T, path, heading string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "#") || !strings.Contains(l, heading) {
			continue
		}
		level := len(l) - len(strings.TrimLeft(l, "#"))
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if strings.HasPrefix(lines[j], "#") && len(lines[j])-len(strings.TrimLeft(lines[j], "#")) <= level {
				end = j
				break
			}
		}
		return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(strings.Join(lines[i:end], " "), "**", "")), " "))
	}
	t.Fatalf("%s has no heading with %q", path, heading)
	return ""
}

// The documents say, in words that are true of the code, how the step that is finished in the person's own browser works: that securl
// starts the sign-in itself and why (the site's cookie), that the address is shown whole, that nothing typed at the provider comes to
// securl, that no password is kept, and what has to be switched on. A document that left one out would let a person believe something
// else about what they are asked to open and to paste.
func TestTheDocumentsSayHowASignInFinishedInTheOwnBrowserWorks(t *testing.T) {
	for _, c := range []struct {
		file, heading string
		wants         []string
	}{
		{"../../docs/OPERATING.md", "oauth2_manual_sites", []string{
			"starts the sign-in itself", "cookie", "the whole address", "your own browser", "paste", "no password", "security.link_totp",
			"authorization-code", "idp.host", "callback_path", "probe", "doctor -site", "implicit flow", "session_expired", "page version 4",
			"oauth_paste", "publish the page", "no switch for plain http"}},
		{"../../DESIGN.md", "A sign-in finished in the person's own browser", []string{
			"encrypted", "https", "no user name", "the host the link names", "never taken from the link", "one link on the page",
			"security.link_totp", "not even as text", "noopener noreferrer", "a field list is refused"}},
	} {
		doc := sectionOf(t, c.file, c.heading)
		for _, want := range c.wants {
			if !strings.Contains(doc, want) {
				t.Errorf("the section of %s about %q does not say %q", c.file, c.heading, want)
			}
		}
	}
	// the example in the operating guide is a configuration that loads
	b, _ := os.ReadFile("../../docs/OPERATING.md")
	for _, want := range []string{"oauth2_manual_sites:", "start_path:", "idp:", "host:"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("docs/OPERATING.md has no example with %q", want)
		}
	}
}
