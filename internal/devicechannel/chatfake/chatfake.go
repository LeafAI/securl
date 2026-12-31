// Package chatfake is a Zulip server for tests: it keeps the messages of channels and gives them back.
package chatfake

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Server is a http.RoundTripper that answers as Zulip does.
type Server struct {
	mu   sync.Mutex
	msgs []Message
	all  []Message
	next int64
	down bool
}

// Message is one that was sent. To is a channel, or "[123]" for a direct message to a user.
type Message struct {
	ID                 int64
	To, Topic, Content string
}

// SetDown makes every request fail, or work again.
func (f *Server) SetDown(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }

// Sent is every message ever sent, removed ones too.
func (f *Server) Sent() []Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Message(nil), f.all...)
}

// RoundTrip answers a request.
func (f *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) (*http.Response, error) {
		b, _ := json.Marshal(v)
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	}
	if f.down {
		return nil, errors.New("no network")
	}
	switch r.Method {
	case "POST":
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		f.next++
		m := Message{f.next, v.Get("to"), v.Get("topic"), v.Get("content")}
		f.msgs, f.all = append(f.msgs, m), append(f.all, m)
		return reply(200, map[string]any{"result": "success", "id": f.next})
	case "DELETE":
		id, _ := strconv.ParseInt(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:], 10, 64)
		for i, m := range f.msgs {
			if m.ID == id {
				f.msgs = append(f.msgs[:i:i], f.msgs[i+1:]...)
				break
			}
		}
		return reply(200, map[string]any{"result": "success"})
	}
	q := r.URL.Query()
	var narrow []map[string]string
	json.Unmarshal([]byte(q.Get("narrow")), &narrow)
	where := map[string]string{}
	for _, n := range narrow {
		where[n["operator"]] = n["operand"]
	}
	after, _ := strconv.ParseInt(q.Get("anchor"), 10, 64)
	list := []map[string]any{}
	for _, m := range f.msgs {
		if m.To == where["channel"] && m.Topic == where["topic"] && m.ID > after {
			list = append(list, map[string]any{"id": m.ID, "content": m.Content, "subject": m.Topic, "display_recipient": m.To})
		}
	}
	if n, _ := strconv.Atoi(q.Get("num_after")); n > 0 && len(list) > n {
		list = list[:n]
	}
	if n, _ := strconv.Atoi(q.Get("num_before")); n > 0 && len(list) > n {
		list = list[len(list)-n:]
	}
	return reply(200, map[string]any{"result": "success", "messages": list})
}
