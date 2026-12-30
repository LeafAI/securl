package climode

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
)

func TestAnImageFlagNamesAFileAndSendsItsContent(t *testing.T) {
	schema := &jsonschema.Schema{Properties: map[string]*jsonschema.Schema{"images": {Type: "array", Items: &jsonschema.Schema{Type: "string"}}}}
	c, err := newCommand("zulip_send", "", "", schema)
	if err != nil {
		t.Fatal(err)
	}
	// The newline at the end is part of a file, unlike that of a text.
	p := filepath.Join(t.TempDir(), "a.png")
	if err := os.WriteFile(p, []byte("\x89PNG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := c.parse([]string{"--image", p, "--image=-"}, strings.NewReader("GIF89a"))
	if err != nil {
		t.Fatal(err)
	}
	list := got["images"].([]any)
	enc := base64.StdEncoding.EncodeToString
	if len(list) != 2 || list[0] != enc([]byte("\x89PNG\n")) || list[1] != enc([]byte("GIF89a")) {
		t.Errorf("%v", list)
	}
	if _, err := c.parse([]string{"--image", p + ".missing"}, nil); err == nil {
		t.Error("a file that is not there")
	}
	if !strings.Contains(c.help(), "--image file") {
		t.Error(c.help())
	}
}
