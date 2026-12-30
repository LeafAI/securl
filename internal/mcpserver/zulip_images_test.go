package mcpserver

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/zulip/zulipfake"
)

var tinyPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-not-really-a-picture")

func zimages(t *testing.T, e *zlEnv, channel, text string, images ...string) (map[string]any, bool) {
	t.Helper()
	list := make([]any, len(images))
	for i, s := range images {
		list[i] = s
	}
	args := map[string]any{"server": "team", "channel": channel, "topic": "shots", "images": list}
	if text != "" {
		args["text"] = text
	}
	return e.call(t, toolZulipSend, args)
}

func TestZulipSendUploadsPicturesAndLinksThemUnderTheText(t *testing.T) {
	e := withZulip(t, true, nil)
	gif := "GIF89a-not-really"
	out, isErr := zimages(t, e, "dev", "the page", base64.StdEncoding.EncodeToString(tinyPNG), base64.StdEncoding.EncodeToString([]byte(gif)))
	if isErr || out["sent"] != true {
		t.Fatalf("%v", out)
	}
	up := e.api.Uploads()
	if len(up) != 2 || up[0].Name != "image-1.png" || up[0].Type != "image/png" || string(up[0].Data) != string(tinyPNG) || up[1].Name != "image-2.gif" {
		t.Fatalf("%+v", up)
	}
	got := e.api.Sent()
	if len(got) != 1 || !strings.Contains(got[0].Content, "AI agent") || !strings.Contains(got[0].Content, "the page\n\n[image-1.png](/user_uploads/2/ab/1/image-1.png)\n\n[image-2.gif](") {
		t.Fatalf("%+v", got)
	}
	a := zaudit(t, e)
	if !strings.Contains(a, `"images":2`) || !strings.Contains(a, "image_sha256") && !strings.Contains(a, "image_hash") || strings.Contains(a, "not-really") {
		t.Errorf("number, size and hash, never the content:\n%s", a)
	}
}

func TestZulipAPictureAloneIsAMessage(t *testing.T) {
	e := withZulip(t, true, nil)
	if out, isErr := zimages(t, e, "dev", "", base64.StdEncoding.EncodeToString(tinyPNG)); isErr {
		t.Fatalf("%v", out)
	}
}

// Nothing is uploaded that should not be, and nothing that is refused reaches Zulip.
func TestZulipRefusesWhatIsNoPictureBeforeAnythingIsSent(t *testing.T) {
	e := withZulip(t, true, nil)
	png := base64.StdEncoding.EncodeToString(tinyPNG)
	big := base64.StdEncoding.EncodeToString(append(append([]byte{}, tinyPNG...), make([]byte, maxZulipImageBytes)...))
	for name, c := range map[string]struct {
		channel, code string
		images        []string
	}{
		"a key file":    {"dev", "invalid_argument", []string{base64.StdEncoding.EncodeToString([]byte("-----BEGIN OPENSSH PRIVATE KEY-----"))}},
		"an svg":        {"dev", "invalid_argument", []string{base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))}},
		"a path":        {"dev", "invalid_argument", []string{"/etc/passwd"}},
		"one bad image": {"dev", "invalid_argument", []string{png, "aGVsbG8="}},
		"five":          {"dev", "invalid_argument", []string{png, png, png, png, png}},
		"too large":     {"dev", "image_too_large", []string{big}},
		"not writable":  {"news", "channel_not_writable", []string{png}},
	} {
		out, isErr := zimages(t, e, c.channel, "x", c.images...)
		if !isErr || out["code"] != c.code {
			t.Errorf("%s: %v", name, out)
		}
	}
	if n, m := len(e.api.Uploads()), len(e.api.Sent()); n != 0 || m != 0 {
		t.Errorf("%d uploaded, %d sent", n, m)
	}
}

func TestZulipAnUploadThatFailsSendsNothingAndCostsNothing(t *testing.T) {
	e := withZulip(t, true, nil)
	e.api.FailNext["POST /api/v1/user_uploads"] = zulipfake.Failure{Status: 400, Msg: "no uploads here"}
	png := base64.StdEncoding.EncodeToString(tinyPNG)
	if out, isErr := zimages(t, e, "dev", "x", png); !isErr || len(e.api.Sent()) != 0 {
		t.Fatalf("%v, %d sent", out, len(e.api.Sent()))
	}
	if out, isErr := zimages(t, e, "dev", "x", png); isErr {
		t.Fatalf("%v", out)
	}
}
