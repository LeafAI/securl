package flow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/keyring"
)

// directPhones stands for the connection of the phones: what is shown comes out of a channel.
type directPhones struct {
	down  atomic.Bool
	late  atomic.Bool // the phone does not say that it has the request
	shown chan string
	gone  chan string
	t     *testing.T
}

func (d *directPhones) Ready() bool { return !d.down.Load() }
func (d *directPhones) Open(h http.Handler) (string, func()) {
	s := httptest.NewServer(h)
	return s.URL, s.Close
}
func (d *directPhones) Show(_, link string) { d.shown <- link }
func (d *directPhones) Reached(string) bool { return !d.late.Load() }
func (d *directPhones) Withdraw(id string) {
	select {
	case d.gone <- id:
	default:
	}
}

func TestAConnectedPhoneIsAskedWithoutATunnelOrAMessage(t *testing.T) {
	ph := newTestPhone(t)
	ph.Link = newTestPhone(t).Key
	old := newTestPhone(t) // paired before there was a connection
	for name, c := range map[string]struct {
		phones []approver.Phone
		web    bool
		down   bool
		direct bool
	}{
		"direct":                      {phones: []approver.Phone{ph.Phone}, direct: true},
		"a phone that cannot connect": {phones: []approver.Phone{ph.Phone, old.Phone}},
		"the page may answer":         {phones: []approver.Phone{ph.Phone}, web: true},
		"nothing listens":             {phones: []approver.Phone{ph.Phone}, down: true},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := approver.New()
			p.Phones, p.Web = c.phones, c.web
			d := &directPhones{shown: make(chan string, 4), gone: make(chan string, 4), t: t}
			d.down.Store(c.down)
			sent := make(linkNotifier, 4)
			m := NewManager(Config{Keys: keyring.NewMemoryPool(8, time.Hour), Notifier: sent, Tunnels: localTunnels{}, PageURL: "https://page.example/",
				TTL: waitLimit, OutcomeCap: 3 * time.Second, Approver: (&pairings{p: p}).get, Direct: d, LinkViaAgent: false})
			t.Cleanup(m.Close)
			u, _ := url.Parse("http://site.example/x")
			f := m.Start(stubDriver{}, u, "read the build log", http.DefaultClient, nil)
			if f.Direct() != c.direct {
				t.Errorf("Direct: %v", f.Direct())
			}
			if !c.direct {
				select {
				case <-sent:
				case <-d.shown:
					t.Error("it went to the phone")
				case <-f.Done():
					t.Error(f.Result().Err)
				}
				return
			}
			var link string
			select {
			case link = <-d.shown:
			case <-sent:
				t.Fatal("a message was sent")
			case <-f.Done():
				t.Fatal(f.Result().Err)
			}
			_, frag, _ := strings.Cut(link, "#")
			if q, _ := url.ParseQuery(frag); q.Get("v") != "3" || q.Get("as") == "" {
				t.Errorf("%v", q)
			}
			if c, _ := post(t, frag, nil); c != http.StatusForbidden {
				t.Errorf("an answer without a signature: %d", c)
			}
			if c, b := post(t, frag, &ph); c != 200 {
				t.Fatalf("%d %s", c, b)
			}
			<-f.Done()
			if err := f.Result().Err; err != nil {
				t.Error(err)
			}
			select {
			case id := <-d.gone:
				if id != f.ID {
					t.Error(id)
				}
			case <-time.After(5 * time.Second):
				t.Error("the request is still on the phone")
			}
		})
	}
}

// The app is closed, or its connection is dead without anybody knowing: the person gets a link that opens the app, and the request
// stays there for when it connects.
func TestAPhoneThatDoesNotGetTheRequestIsSentALink(t *testing.T) {
	for name, viaAgent := range map[string]bool{"by message": false, "through the agent": true} {
		t.Run(name, func(t *testing.T) {
			ph := newTestPhone(t)
			ph.Link = newTestPhone(t).Key
			p, _ := approver.New()
			p.Phones = []approver.Phone{ph.Phone}
			d := &directPhones{shown: make(chan string, 4), gone: make(chan string, 4), t: t}
			d.late.Store(true)
			sent := make(linkNotifier, 4)
			m := NewManager(Config{Keys: keyring.NewMemoryPool(8, time.Hour), Notifier: sent, Tunnels: localTunnels{}, PageURL: "https://page.example/",
				TTL: waitLimit, OutcomeCap: 3 * time.Second, Approver: (&pairings{p: p}).get, Direct: d, LinkViaAgent: viaAgent, DirectWait: 20 * time.Millisecond})
			t.Cleanup(m.Close)
			u, _ := url.Parse("http://site.example/x")
			f := m.Start(stubDriver{}, u, "read the build log", http.DefaultClient, nil)
			_, frag, _ := strings.Cut(<-d.shown, "#")
			if viaAgent {
				deadline := time.Now().Add(5 * time.Second)
				for {
					if sn, ok := f.ClaimLink(); ok {
						if sn.Link != "https://page.example/#"+frag {
							t.Errorf("%s", sn.Link)
						}
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("the agent got no link")
					}
					time.Sleep(5 * time.Millisecond)
				}
			} else {
				select {
				case msg := <-sent:
					if !strings.Contains(msg, "(https://page.example/#"+frag+")") || !strings.Contains(msg, "(securl-approver://request?"+frag+")") {
						t.Errorf("%s", msg)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("no message")
				}
			}
			if c, b := post(t, frag, &ph); c != 200 {
				t.Fatalf("%d %s", c, b)
			}
			<-f.Done()
			if err := f.Result().Err; err != nil {
				t.Error(err)
			}
			if len(sent) != 0 {
				t.Error("more than one message")
			}
		})
	}
}

// There may be nobody who can carry a link. The request is still waiting in the connection, so that is not its end.
func TestALinkThatCannotBeSentDoesNotEndADirectRequest(t *testing.T) {
	ph := newTestPhone(t)
	ph.Link = newTestPhone(t).Key
	p, _ := approver.New()
	p.Phones = []approver.Phone{ph.Phone}
	d := &directPhones{shown: make(chan string, 4), gone: make(chan string, 4), t: t}
	d.late.Store(true)
	tried := make(chan struct{}, 4)
	m := NewManager(Config{Keys: keyring.NewMemoryPool(8, time.Hour), Notifier: brokenNotifier(tried), Tunnels: localTunnels{}, PageURL: "https://page.example/",
		TTL: waitLimit, OutcomeCap: 3 * time.Second, Approver: (&pairings{p: p}).get, Direct: d, DirectWait: 20 * time.Millisecond})
	t.Cleanup(m.Close)
	u, _ := url.Parse("http://site.example/x")
	f := m.Start(stubDriver{}, u, "", http.DefaultClient, nil)
	_, frag, _ := strings.Cut(<-d.shown, "#")
	<-tried
	if c, b := post(t, frag, &ph); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	<-f.Done()
	if err := f.Result().Err; err != nil {
		t.Error(err)
	}
}

type brokenNotifier chan struct{}

func (n brokenNotifier) Markdown(context.Context, string, string) error {
	n <- struct{}{}
	return errors.New("no robot")
}
