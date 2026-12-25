package remember_test

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/oauthcore"
)

type failing struct {
	site.Driver
	err error
}

func (failing) NeedsLogin() bool                  { return true }
func (failing) RememberScope() (string, *url.URL) { return "", nil }
func (f failing) Login(context.Context, *url.URL, site.Asker, *http.Client) (*site.Session, error) {
	return nil, f.err
}

// The caller only hears that the login failed; the log says why, when the reason is securl's own and holds no value.
func TestRunLogsItsOwnReasonAndNothingElse(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	base, _ := url.Parse("https://site.example")
	for _, tc := range []struct {
		err    error
		logged bool
	}{
		{oauthcore.Rejected("%s answered HTTP %d after the sign-in", "site.example", 403), true},
		{errors.New("upstream said password=hunter2"), false},
	} {
		out.Reset()
		_, err := remember.Run(context.Background(), failing{err: tc.err}, base, nil, nil)
		if err == nil || strings.Contains(err.Error(), "HTTP") || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("err = %v", err)
		}
		if got := strings.Contains(out.String(), "HTTP 403"); got != tc.logged {
			t.Errorf("logged = %q", out.String())
		}
		if strings.Contains(out.String(), "hunter2") {
			t.Error("a site's own error text was logged")
		}
	}
}
