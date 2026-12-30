package mcpserver

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/LeafAI/securl/internal/audit"
)

const (
	maxZulipImages     = 4
	maxZulipImageBytes = 5 << 20
)

// zulipImage is a picture to upload. Its name is made here from what it is, so that nothing a caller wrote goes into the
// message or the upload.
type zulipImage struct {
	name, mime string
	data       []byte
}

var zulipImageTypes = map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp"}

// zulipImages reads the pictures of a call. What a thing is, is judged by its first bytes, never by what the caller says.
func zulipImages(encoded []string) ([]zulipImage, *ToolError) {
	if len(encoded) > maxZulipImages {
		return nil, errf("invalid_argument", false, "at most %d images in a message", maxZulipImages)
	}
	out := make([]zulipImage, 0, len(encoded))
	for i, s := range encoded {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil || len(data) == 0 {
			return nil, errf("invalid_argument", false, "image %d is not base64 data", i+1)
		}
		if len(data) > maxZulipImageBytes {
			return nil, errf("image_too_large", false, "image %d is larger than %d MiB", i+1, maxZulipImageBytes>>20)
		}
		mime := http.DetectContentType(data)
		ext := zulipImageTypes[mime]
		if ext == "" {
			return nil, errf("invalid_argument", false, "image %d is not a PNG, JPEG, GIF or WebP picture", i+1)
		}
		out = append(out, zulipImage{name: fmt.Sprintf("image-%d.%s", i+1, ext), mime: mime, data: data})
	}
	return out, nil
}

// auditImages notes how many pictures a send carried, their size and a hash, never their content.
func auditImages(ev *audit.Event, encoded []string) {
	sum := sha256.New()
	for _, s := range encoded {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil || len(data) == 0 {
			continue
		}
		ev.Images++
		ev.ImageBytes += len(data)
		sum.Write(data)
	}
	if ev.Images > 0 {
		ev.ImageHash = hex.EncodeToString(sum.Sum(nil)[:6])
	}
}
