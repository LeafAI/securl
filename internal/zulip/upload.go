package zulip

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
)

// Upload puts a file on the server and returns the address a message links it with. name and mime are the caller's own
// words and go into the request's headers: they must be plain.
func (c *Client) Upload(ctx context.Context, name, mime string, data []byte) (string, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {fmt.Sprintf(`form-data; name="file"; filename=%q`, name)},
		"Content-Type":        {mime},
	})
	if err == nil {
		_, err = part.Write(data)
	}
	if err = errors.Join(err, w.Close()); err != nil {
		return "", errors.New("zulip: the upload could not be made")
	}
	req, err := c.request(ctx, http.MethodPost, c.base+"/api/v1/user_uploads", &body, w.FormDataContentType())
	if err != nil {
		return "", err
	}
	b, err := c.answer(req)
	if err != nil {
		return "", err
	}
	var v struct {
		URL string `json:"url"`
		URI string `json:"uri"` // what servers before version 9 call it
	}
	if json.Unmarshal(b, &v) != nil {
		v.URL, v.URI = "", ""
	}
	at := v.URL
	if at == "" {
		at = v.URI
	}
	// It goes into a Markdown link: only a path of this server's uploads is taken.
	if !strings.HasPrefix(at, "/user_uploads/") || strings.ContainsAny(at, " ()<>\r\n") {
		return "", fmt.Errorf("%w: it did not say where the file is", ErrRefused)
	}
	return at, nil
}
