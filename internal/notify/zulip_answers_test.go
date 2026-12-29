package notify

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/zulip"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Taking an answer ends the round that listened for it. The message must be deleted all the same.
func TestAnAnswerIsDeletedAlthoughItsRoundIsOver(t *testing.T) {
	deleted := false
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		body := `{"result":"success","messages":[{"id":7,"content":"{\"securl\":\"x\"}"}]}`
		if r.Method == http.MethodDelete {
			deleted, body = true, `{"result":"success"}`
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	client, err := zulip.New("https://chat.example.invalid", "bot@example.invalid", "a-test-key-of-some-length-123456", zulip.Options{HTTP: hc})
	if err != nil {
		t.Fatal(err)
	}
	a := &ZulipAnswers{client: client, channel: "c", every: time.Millisecond, log: t.Logf}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a.Listen(ctx, "topic", func([]byte) bool { cancel(); return true })
	if !deleted {
		t.Error("the encrypted answer stays in the channel")
	}
}
