package session

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// slowDriver keeps the check of a stale session waiting until the test lets it answer.
type slowDriver struct {
	probeDriver
	checking, answer chan struct{}
}

func (d slowDriver) Probe(_ context.Context, _ *url.URL, s *site.Session, _ *http.Client) error {
	if s.Tokens["t"] != "good" {
		d.checking <- struct{}{}
		<-d.answer
		return errors.New("stale")
	}
	return nil
}

func TestASessionThatReplacedTheOneBeingCheckedIsKept(t *testing.T) {
	u, _ := url.Parse("https://site.example")
	dir := t.TempDir()
	c := NewPersistent(NewStore(openVault(t, dir)))
	d := slowDriver{checking: make(chan struct{}), answer: make(chan struct{})}
	var dropped []string
	c.OnDrop = func(key, _ string) { dropped = append(dropped, key) }
	c.Put(u, d, sample("old"))

	found := make(chan error)
	go func() {
		_, err := c.Lookup(context.Background(), u, nil, 0)
		found <- err
	}()
	<-d.checking
	c.Put(u, d, sample("good")) // a login succeeds meanwhile
	close(d.answer)
	if err := <-found; err != nil {
		t.Errorf("the check of the old session says of the new one: %v", err)
	}
	if len(dropped) != 0 {
		t.Errorf("dropped %v", dropped)
	}
	if _, ok := c.store.load()[Key(u)]; !ok {
		t.Error("the new session is not in the vault")
	}
}
