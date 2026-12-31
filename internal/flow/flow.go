// Package flow runs one login request end to end: key, API server, tunnel, link message(s),
// human rounds, and the site driver's login.
package flow

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/LeafAI/securl/internal/api"
	"github.com/LeafAI/securl/internal/approver"
	"github.com/LeafAI/securl/internal/keyring"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/web"
)

// Errors surfaced to the MCP layer.
var (
	ErrHumanTimeout = errors.New("nobody completed the login step before it expired")
	ErrNotify       = errors.New("could not notify the human")
	ErrTunnel       = errors.New("tunnel unavailable")
	// ErrFactor means a configured TOTP factor could not be applied to the link, so no link was sent.
	ErrFactor = errors.New("a configured one-time-code factor could not be applied")
)

// RejectedError is returned when the human pressed Reject.
type RejectedError struct{ Reason string }

func (e *RejectedError) Error() string {
	if e.Reason == "" {
		return "the user rejected the login request"
	}
	return "the user rejected the login request: " + e.Reason
}

type Notifier interface {
	Markdown(ctx context.Context, title, text string) error
}

type TunnelStarter interface {
	Start(ctx context.Context, localPort int) (Tunnel, error)
}

// CodeSource is a time-based code (a TOTP): the codes valid between two moments, and how many digits they have.
type CodeSource interface {
	Window(from, to time.Time) []string
	Digits() int
}

type Tunnel interface {
	PublicURL() string
	Done() <-chan struct{}
	Close()
}

// Answers brings what the person typed back without a tunnel: the page leaves the encrypted answer somewhere, and it is fetched.
type Answers interface {
	// Check says whether answers can be fetched now. If not, the flow uses a tunnel.
	Check(ctx context.Context) error
	// Address is where the page posts the answer of the round with this topic.
	Address(topic string) string
	// Listen gives take what was posted under the topic, until take accepts one or ctx ends.
	Listen(ctx context.Context, topic string, take func(answer []byte) bool)
}

// Direct takes requests to paired phones that keep a connection to securl (internal/phonelink): there is no tunnel and no message.
type Direct interface {
	// Ready says whether phones can connect.
	Ready() bool
	// Open lets the phones reach a handler, at the address it returns.
	Open(h http.Handler) (address string, closeIt func())
	// Show gives a request to the phones until Withdraw; the same id again replaces it.
	Show(id, link string)
	// Reached says whether a phone said that it has the request.
	Reached(id string) bool
	Withdraw(id string)
}

// directTunnel is the place of a tunnel in a flow that has none.
type directTunnel struct {
	address string
	closeIt func()
}

func (d directTunnel) PublicURL() string   { return d.address }
func (directTunnel) Done() <-chan struct{} { return nil }
func (d directTunnel) Close()              { d.closeIt() }

// Purpose describes what a flow asks the person for, when that is not a login to a site. Without one, a flow is a login
// request for the site's host, as it always was.
type Purpose struct {
	Title   string // the message title, e.g. "Vault unlock"
	Heading string // the heading of the message, e.g. "Unlock the vault"
	Step    string // what is typed, e.g. "vault passphrase"
	Warning string // a closing line telling the person when to ignore the message
}

// maxDetail bounds the detail of a message, which names what a person is asked to agree to.
const maxDetail = 900

type Config struct {
	AuthorizationTTL time.Duration // duration presented for remembered credential consent
	// Grant, when set, says how long an approval given now would last, which is what is presented instead.
	Grant func() time.Duration
	// Purpose, when set, replaces the login wording of every message of this manager.
	Purpose  *Purpose
	Keys     keyring.Source
	Notifier Notifier
	Origin   notify.Origin
	// LinkViaAgent hands the link of every round to the agent (in the Snapshot) instead of the notifier, which is then
	// never used. The person is no longer told by securl itself what is being asked, so the owner opts in to this.
	LinkViaAgent bool
	Tunnels      TunnelStarter
	Answers      Answers // when set, tried before a tunnel
	PageURL      string
	TTL          time.Duration // per round
	Grace        time.Duration // deprecated: the tunnel now closes when the page has read the outcome, or at OutcomeCap
	// OutcomeCap is the longest the tunnel stays up after a login that ended while a page was listening (default
	// 10 s): enough for the page's next poll to read the outcome. Every other ending closes the tunnel at once.
	OutcomeCap time.Duration
	// Unlock, when set, is the long-period factor: the secret parameters of every link (site, tunnel address, one-shot
	// password) are encrypted in the link message and the person needs its code to read them in the page.
	Unlock CodeSource
	// Seal, when set, is the short-period factor: the page seals the credential with its code before anything leaves
	// the browser, and the server opens it with the code it computes itself.
	Seal CodeSource
	// FlushDelay is how long the tunnel stays up after the page has read the final state, so that the response that
	// carried it is delivered and a repeated poll is still answered (default 3 s). It is a delay, not a grace for
	// waiting: the tunnel is closed when it ends.
	FlushDelay time.Duration
	// ProbeTimeout bounds the check that a new tunnel really carries traffic before its link is sent (default 8 s).
	ProbeTimeout time.Duration
	// ProbeEvery is how often a tunnel is checked again while a person has not answered (default 20 s). A free
	// provider can drop a public name while the ssh process keeps running, so "ssh is alive" does not mean "the link
	// works".
	ProbeEvery time.Duration
	// Approver, when set, returns the paired phones, nil when there are none. With a phone every link is signed for its app and
	// every answer has to be signed by it (unless the owner lets the web page answer too). It is asked again for every link and
	// every answer, so a phone that was removed is out at once. An error stops the request: it is not "no phone".
	Approver func() (*approver.Pairing, error)
	// Direct, when set, is used before anything else for requests that only a paired phone may answer.
	Direct Direct
	// DirectWait is how long a phone has to say that it has a request. After that the person is sent a link that opens the app. Zero
	// means 3 seconds.
	DirectWait time.Duration
	// OnPhone, when set, is told which paired phone gave an answer that was taken.
	OnPhone func(f *Flow, phone approver.Phone, mode string, round int)
	// OnTunnel, when set, is told which provider carries a flow's tunnel (for the audit log).
	OnTunnel func(f *Flow, provider string, attempts int)
	Log      func(format string, args ...any)
	// Admit, when set, is asked before a NEW flow bothers a human (a request that joins a running flow is
	// not asked again). A non-nil error refuses the flow: Start returns it already finished with that error.
	Admit func(d site.Driver, base *url.URL, reason string) error
	// OnRound, when set, is told once per human round (login, totp, ...) after its link message was
	// sent. A replacement link after a tunnel restart is the same round and is not reported again.
	OnRound func(f *Flow, mode string, round int)
}

type Manager struct {
	cfg Config

	mu     sync.Mutex
	flows  map[string]*Flow // by id
	byBase map[string]*Flow // running flow per site base URL
}

func NewManager(cfg Config) *Manager {
	if cfg.TTL == 0 {
		cfg.TTL = 10 * time.Minute
	}
	if cfg.Grace == 0 {
		cfg.Grace = 30 * time.Second
	}
	if cfg.OutcomeCap == 0 {
		cfg.OutcomeCap = 10 * time.Second
	}
	if cfg.FlushDelay == 0 {
		cfg.FlushDelay = 3 * time.Second
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 8 * time.Second
	}
	if cfg.ProbeEvery == 0 {
		cfg.ProbeEvery = 20 * time.Second
	}
	return &Manager{cfg: cfg, flows: map[string]*Flow{}, byBase: map[string]*Flow{}}
}

// Snapshot is the externally visible state of a flow.
type Snapshot struct {
	Phase     string // starting | waiting_human | working | done
	Mode      string
	Round     int
	ExpiresAt time.Time
	// Link and KeyCode are set only while a person is being waited for, and only when the manager hands the link to the
	// agent (Config.LinkViaAgent) instead of sending it through the notifier. Both are empty in every other case.
	Link    string
	KeyCode string
}

type Result struct {
	Session *site.Session
	Err     error
}

type Flow struct {
	ID               string
	Site             string
	Base             *url.URL
	Reason           string
	CredentialOrigin *url.URL // configured identity provider for remembered web credentials
	Detail           string   // what the person agrees to, in securl's own words (see StartDetailed); empty for an ordinary login

	m      *Manager
	cancel context.CancelFunc
	done   chan struct{}
	result Result

	mu        sync.Mutex
	snap      Snapshot
	link      string // the link of the open round, kept only when it goes to the agent
	keyCode   string
	delivered string // the link that was last handed to the agent in a tool result

	// lazily created by the first Ask
	key    *keyring.Key
	srv    *api.Server
	port   int
	tn     Tunnel
	cur    *api.Round
	rounds int
	phone  approver.Phone // who gave the last answer; empty when it was the web page
	app    bool           // the link that was made last is for the paired app only
	fetch  bool           // the answers are fetched (Config.Answers): there is no tunnel, and the page cannot ask how it ended
	direct bool           // the requests go to the connected phones (Config.Direct)
	lastly string         // the step that was answered last
	// listening is the fetching of answers, which cleans up after itself once it has one.
	listening sync.WaitGroup

	closeOnce sync.Once
	closed    chan struct{} // closed when the tunnel and the API server are shut down
}

// shutdown stops the tunnel and API server (idempotent).
func (f *Flow) shutdown() {
	f.closeOnce.Do(func() {
		if f.tn != nil {
			f.tn.Close()
		}
		if f.srv != nil {
			f.srv.Close()
		}
		close(f.closed)
	})
}

// Start launches (or joins) the login flow for a site. onDone runs once with the result.
func (m *Manager) Start(d site.Driver, base *url.URL, reason string, hc *http.Client, onDone func(*Flow, Result)) *Flow {
	return m.StartDetailed(d, base, reason, "", hc, onDone)
}

// StartDetailed is Start for a flow whose message must say, in securl's own words, what the person is being asked to agree
// to. detail is shown in the message under the agent's reason, which is the agent's and cannot be trusted to say it.
func (m *Manager) StartDetailed(d site.Driver, base *url.URL, reason, detail string, hc *http.Client, onDone func(*Flow, Result)) *Flow {
	return m.StartSaving(d, base, reason, detail, hc, nil, onDone)
}

// StartSaving is StartDetailed for a login whose session is kept: save runs with it before anyone is told that the flow
// has ended, so that whoever is told, and whoever asks next, finds the session.
func (m *Manager) StartSaving(d site.Driver, base *url.URL, reason, detail string, hc *http.Client, save func(*site.Session), onDone func(*Flow, Result)) *Flow {
	key := site.Key(base)
	m.mu.Lock()
	if f := m.byBase[key]; f != nil && !f.ended() {
		m.mu.Unlock()
		return f
	}
	// A flow that has ended but is still in the table (its onDone callback has not returned yet) is not a login in
	// progress: a request that arrives now is a new one, and has to be admitted, or refused, on its own. Joining the finished
	// flow would hand back its old result and skip Admit, and with it the rate limit and the cool-down after a Reject.
	if adm := m.cfg.Admit; adm != nil {
		if err := adm(d, base, reason); err != nil {
			m.mu.Unlock()
			return refused(d, base, reason, err)
		}
	}
	var idb [8]byte
	rand.Read(idb[:])
	ctx, cancel := context.WithCancel(context.Background())
	f := &Flow{ID: "lg_" + hex.EncodeToString(idb[:]), Site: d.Name(), Base: base, Reason: reason, Detail: detail,
		m: m, cancel: cancel, done: make(chan struct{}), closed: make(chan struct{}), snap: Snapshot{Phase: "starting"}}
	if cap, ok := d.(site.CredentialScope); ok {
		_, f.CredentialOrigin = cap.RememberScope()
	}
	m.flows[f.ID] = f
	m.byBase[key] = f
	m.mu.Unlock()

	go func() {
		sess, err := d.Login(ctx, base, f, hc)
		if err == nil && save != nil {
			save(sess)
		}
		f.finish(sess, err)
		if onDone != nil {
			onDone(f, f.result)
		}
		m.mu.Lock()
		// Only this flow's own entry: a newer flow for the same site may have taken its place while onDone ran, and it
		// must stay where it is, or the next request would not find it to join.
		if m.byBase[key] == f {
			delete(m.byBase, key)
		}
		m.mu.Unlock()
		go func() { // keep flows addressable for a while so login_wait can fetch the result
			time.Sleep(10 * time.Minute)
			m.mu.Lock()
			delete(m.flows, f.ID)
			m.mu.Unlock()
		}()
	}()
	return f
}

// refused is a flow that never started: it is already done and carries the reason.
func refused(d site.Driver, base *url.URL, reason string, err error) *Flow {
	f := &Flow{Site: d.Name(), Base: base, Reason: reason, cancel: func() {}, done: make(chan struct{}), closed: make(chan struct{}),
		snap: Snapshot{Phase: "done"}, result: Result{Err: err}}
	close(f.done)
	return f
}

// Running returns the flow that is live for a site (nil when there is none).
func (m *Manager) Running(base *url.URL) *Flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byBase[site.Key(base)]
}

func (m *Manager) Get(id string) *Flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flows[id]
}

// Drain waits, for at most limit, until every flow that has ended has also closed its tunnel. A flow that has ended keeps
// its tunnel for a moment so that the page the person typed into can read the outcome (Config.OutcomeCap at most); a
// process that is about to exit would otherwise cut that page off with "Lost contact with the login server" for a login
// that has in fact succeeded. A flow that is still waiting for a person is not waited for: that is Close's to end.
func (m *Manager) Drain(limit time.Duration) {
	m.mu.Lock()
	var ended []*Flow
	for _, f := range m.flows {
		if f.ended() {
			ended = append(ended, f)
		}
	}
	m.mu.Unlock()
	deadline := time.After(limit)
	for _, f := range ended {
		select {
		case <-f.closed:
		case <-deadline:
			return
		}
	}
}

// Close cancels every running flow and tears down all tunnels immediately.
func (m *Manager) Close() {
	m.mu.Lock()
	flows := make([]*Flow, 0, len(m.flows))
	for _, f := range m.flows {
		flows = append(flows, f)
	}
	m.mu.Unlock()
	for _, f := range flows {
		f.cancel()
	}
	for _, f := range flows {
		select {
		case <-f.done:
		case <-time.After(2 * time.Second):
		}
		f.shutdown()
	}
}

// CancelBase cancels a running flow for the given site base URL.
func (m *Manager) CancelBase(key string) bool {
	m.mu.Lock()
	f := m.byBase[key]
	m.mu.Unlock()
	if f == nil {
		return false
	}
	f.cancel()
	return true
}

func (f *Flow) Done() <-chan struct{} { return f.done }

// ended reports whether the flow has finished.
func (f *Flow) ended() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}
func (f *Flow) Result() Result { return f.result }

func (f *Flow) Snapshot() Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	sn := f.snap
	if sn.Phase == "waiting_human" {
		sn.Link, sn.KeyCode = f.link, f.keyCode
	}
	return sn
}

// ClaimLink returns the snapshot and whether its link is one the agent has not been handed yet. A link that is handed
// over is marked, so a call that only waits for the person blocks instead of returning the same link over and over.
func (f *Flow) ClaimLink() (Snapshot, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sn := f.snap
	if sn.Phase != "waiting_human" || f.link == "" {
		return sn, false
	}
	sn.Link, sn.KeyCode = f.link, f.keyCode
	fresh := f.link != f.delivered
	f.delivered = f.link
	return sn, fresh
}

// ViaAgent reports whether this flow hands its links to the agent. One that asks a connected phone has a link only when the phone does
// not get the request.
func (f *Flow) ViaAgent() bool { return f.m != nil && f.m.cfg.LinkViaAgent }

// Direct reports whether requests go to the connected phones.
func (f *Flow) Direct() bool { return f.m != nil && f.m.Direct() }

// Direct reports whether a request made now would go to the connected phones.
func (m *Manager) Direct() bool {
	if m.cfg.Direct == nil || !m.cfg.Direct.Ready() {
		return false
	}
	p, err := m.phones()
	return err == nil && p.Connects() && !p.Web
}

// offerLink keeps the link of the open round for the agent to pass on.
func (f *Flow) offerLink(link, keyCode string) {
	f.mu.Lock()
	f.link, f.keyCode = link, keyCode
	f.mu.Unlock()
}

// withdrawLink drops the link once its round is over, so it is never handed out after the person has answered.
func (f *Flow) withdrawLink() {
	f.offerLink("", "")
	if f.m.cfg.Direct != nil {
		f.m.cfg.Direct.Withdraw(f.ID)
	}
}

func (f *Flow) set(s Snapshot) {
	f.mu.Lock()
	f.snap = s
	f.mu.Unlock()
}

func (f *Flow) logf(format string, a ...any) {
	if f.m.cfg.Log != nil {
		f.m.cfg.Log(format, a...)
	}
}

// setup starts the key, API server and tunnel on first use.
func (f *Flow) setup(ctx context.Context) error {
	if f.srv != nil {
		return nil
	}
	key, err := f.m.cfg.Keys.Acquire()
	if err != nil {
		return fmt.Errorf("key pool: %w", err)
	}
	srv := api.NewServer(key)
	if f.m.cfg.Seal != nil {
		srv.SetFactor(f.m.cfg.Seal)
	}
	if f.m.Direct() {
		address, closeIt := f.m.cfg.Direct.Open(srv)
		f.key, f.srv, f.tn, f.direct = key, srv, directTunnel{address, closeIt}, true
		if cb := f.m.cfg.OnTunnel; cb != nil {
			cb(f, "phone", 1)
		}
		return nil
	}
	if a := f.m.cfg.Answers; a != nil {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := a.Check(cctx)
		cancel()
		if err == nil {
			f.key, f.srv, f.fetch = key, srv, true
			if cb := f.m.cfg.OnTunnel; cb != nil {
				cb(f, "zulip", 1)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f.logf("answers cannot be fetched (%v); using a tunnel", err)
	}
	port, err := srv.Start()
	if err != nil {
		return err
	}
	tn, err := f.openTunnel(ctx, port)
	if err != nil {
		srv.Close()
		return err
	}
	f.key, f.srv, f.port, f.tn = key, srv, port, tn
	return nil
}

// maxTunnelStarts bounds how many tunnels one attempt may open and discard looking for one that works.
const maxTunnelStarts = 4

// openTunnel starts a tunnel and checks, from the outside, that it really carries traffic to this flow's API before
// the caller may put its address in a link. A tunnel whose ssh process is alive but whose public name is not routed
// (a 502 "no tunnel", seen on a free provider) is closed at once and replaced; a link is only ever built for a tunnel
// that answered.
func (f *Flow) openTunnel(ctx context.Context, port int) (Tunnel, error) {
	var last error
	for i := 1; i <= maxTunnelStarts; i++ {
		tn, err := f.m.cfg.Tunnels.Start(ctx, port)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTunnel, err)
		}
		if err := f.probeTunnel(ctx, tn); err != nil {
			f.logf("tunnel %s does not carry traffic (%v); replacing it", tn.PublicURL(), err)
			tn.Close()
			if ctx.Err() == nil {
				markFailed(tn)
			}
			last = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if cb := f.m.cfg.OnTunnel; cb != nil {
			cb(f, providerOf(tn), i)
		}
		return tn, nil
	}
	return nil, fmt.Errorf("%w: %d tunnels were opened and none carried traffic (last: %v)", ErrTunnel, maxTunnelStarts, last)
}

// providerOf names the provider behind a tunnel when it says so.
func providerOf(tn Tunnel) string {
	if p, ok := tn.(interface{ ProviderName() string }); ok {
		return p.ProviderName()
	}
	return ""
}

// probeTunnel asks the tunnel's public address for a path that does not exist. Our API answers that with 404; a dead
// route is answered by the provider itself (502, 503, 530...) or not at all. Anything but a 404 means the tunnel does
// not reach this server.
//
// With a proxy the address is tried through it, and then directly: a network that blocks the provider says nothing about the
// tunnel, and the address of the owner's own server may be one that only this network knows.
func (f *Flow) probeTunnel(ctx context.Context, tn Tunnel) error {
	if p, ok := tn.(interface{ Proxy() *url.URL }); ok && p.Proxy() != nil {
		via := http.DefaultTransport.(*http.Transport).Clone()
		via.Proxy = http.ProxyURL(p.Proxy())
		defer via.CloseIdleConnections()
		err := f.probe(ctx, via, tn.PublicURL())
		if err == nil || f.probe(ctx, nil, tn.PublicURL()) == nil {
			return nil
		}
		return err
	}
	return f.probe(ctx, nil, tn.PublicURL())
}

func (f *Flow) probe(ctx context.Context, via http.RoundTripper, publicURL string) error {
	pctx, cancel := context.WithTimeout(ctx, f.m.cfg.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimRight(publicURL, "/")+"/tunnel-check", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: via, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("answered %d, not our API", resp.StatusCode)
	}
	return nil
}

const maxTunnelRestarts = 2

// replacementMark opens the title and the text of a message that replaces an earlier link. The old link's tunnel has been
// closed, so it no longer works, and the two messages are otherwise alike: a person has to be able to tell them apart at
// a glance, in the chat list and in the message.
const replacementMark = "REPLACEMENT LINK"

// replacementNote is the warning at the top of a replacement message. The earlier link names a tunnel that has been closed,
// so opening it ends in "Failed to fetch": it says which link to use, and why there is a second one.
const replacementNote = "**" + replacementMark + ": the earlier link no longer works. Use this one.** The connection that carried the " +
	"earlier link dropped and was replaced, so only this message's link reaches the login server."

// routeMissesBeforeReplacing is how many checks in a row must fail before a tunnel whose ssh process is still running
// is replaced.
const routeMissesBeforeReplacing = 2

// tunnelDown reports whether the current tunnel process has exited.
func (f *Flow) tunnelDown() bool {
	select {
	case <-f.tn.Done():
		return true
	default:
		return false
	}
}

// markFailed tells a tunnel that wants to know that it did not work, so that another provider is tried first the next time.
func markFailed(tn Tunnel) {
	if t, ok := tn.(interface{ Failed() }); ok {
		t.Failed()
	}
}

// restartTunnel replaces a dead tunnel; the API server (and its tokens) stay the same.
func (f *Flow) restartTunnel(ctx context.Context) error {
	f.tn.Close()
	markFailed(f.tn)
	tn, err := f.openTunnel(ctx, f.port)
	if err != nil {
		return fmt.Errorf("%w: restart failed: %v", ErrTunnel, err)
	}
	f.tn = tn
	return nil
}

// AuthorizationSite binds both the exact site and grant duration into the sealed round.
func AuthorizationSite(base *url.URL, ttl time.Duration, origins ...*url.URL) string {
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	display := site.Key(base)
	if len(origins) > 0 && origins[0] != nil {
		display += " | Identity provider: " + site.Key(origins[0])
	}
	return display + " | Grant: " + ttl.String()
}

// managedStep says whether a step is one of those that sign in or approve with remembered credentials. Each shows the person the
// address and how long the grant lasts, bound into the round, and the page refuses it without them.
func managedStep(mode string) bool {
	switch mode {
	case "shared_approval", "daily_approval", "credential_setup", "credential_replace", "credential_totp", web.ModeSetupExtras, web.ModeReplaceExtras:
		return true
	}
	return false
}

// linkFields are the fields a step's link carries: none for a step with a form of its own on the page. For "custom" they are the
// driver's, as it gave them. For the two steps that add a driver's fields to a sign-in they are the driver's extra fields only: the
// username, the password and the choices about remembering are the page's own and are not in the link. They are always secret,
// whatever the driver said, and never have an image: the page shows them as password inputs and refuses a link that says otherwise.
func linkFields(mode string, fields []site.Field) []web.Field {
	if !web.CarriesFields(mode) {
		return nil
	}
	var cf []web.Field
	for _, x := range fields {
		if mode != "custom" && ownField(x.Name) {
			continue
		}
		f := web.Field{Name: x.Name, Label: x.Label, Secret: x.Secret, Image: x.Image}
		if mode != "custom" {
			f.Secret, f.Image = true, ""
		}
		cf = append(cf, f)
	}
	return cf
}

// ownField says whether a field is one the sign-in page has of its own: the username, the password and the choices about
// remembering, and the other names securl uses. An extras step's link never carries one.
func ownField(name string) bool { return site.ReservedFieldNames[name] }

// Ask implements site.Asker: it runs one human round.
func (f *Flow) Ask(ctx context.Context, mode string, fields []site.Field) (site.Credentials, error) {
	return f.askRound(ctx, mode, fields, site.OpenAddress{})
}

// AskAddress implements site.AddressAsker: a round that shows the person an address to open in their own browser. Only the
// oauth_paste step takes one, and the link that carries it is encrypted or is not made (see web.LinkChecked).
func (f *Flow) AskAddress(ctx context.Context, mode string, addr site.OpenAddress, fields []site.Field) (site.Credentials, error) {
	return f.askRound(ctx, mode, fields, addr)
}

func (f *Flow) askRound(ctx context.Context, mode string, fields []site.Field, addr site.OpenAddress) (site.Credentials, error) {
	f.set(Snapshot{Phase: "starting", Mode: mode, Round: f.rounds + 1})
	if err := f.setup(ctx); err != nil {
		return nil, err
	}
	restarts := 0
	if !f.fetch && f.tunnelDown() { // died between rounds
		if err := f.restartTunnel(ctx); err != nil {
			return nil, err
		}
		restarts++
	}
	if f.cur != nil { // previous round succeeded; tell its page to wait for the next link
		f.cur.SetStatus(api.StateNextRound, "")
	}
	f.rounds++
	displaySite := f.Base.Host
	if managedStep(mode) {
		displaySite = AuthorizationSite(f.Base, f.m.grant(), f.CredentialOrigin)
	}
	round := f.srv.NewRoundAt(web.BoundSite(displaySite), mode, f.rounds, time.Now())
	f.cur = round
	round.Check(func(env api.Envelope) error { return f.checkAnswer(round, env) })

	pub, err := f.key.PublicKeyBinary()
	if err != nil {
		return nil, err
	}
	cf := linkFields(mode, fields)
	expires := time.Now().Add(f.m.cfg.TTL)
	// deliver gives the link to the person, by message or through the agent.
	deliver := func(link, note string) error {
		title := "Login request: " + f.Base.Host
		if p := f.purpose(); p != nil {
			title = p.Title
		}
		if note != "" {
			// The title is what the chat list shows, so the mark goes there too; the note is its own paragraph, or the
			// heading that follows it is not a heading any more.
			title = replacementMark + " - " + title
			note += "\n\n"
		}
		if f.fetch && f.lastly == mode {
			// The page could not be told, so the next message is where the person learns it.
			note = "**This step is asked for again:** the last answer may not have been right.\n\n" + note
		}
		if f.m.cfg.LinkViaAgent {
			f.offerLink(link, keyCode(f.key.Fingerprint()))
			return nil
		}
		if err := f.m.cfg.Notifier.Markdown(ctx, title, message(f, mode, f.rounds, link, f.key.Fingerprint(), expires, note, f.m.cfg.Unlock != nil, f.m.cfg.Seal != nil)); err != nil {
			return fmt.Errorf("%w: %s", ErrNotify, notify.Redact(err.Error()))
		}
		return nil
	}
	var later func() error // sends the link of a request that is shown on the phones
	send := func(note string) error {
		var address string
		if f.fetch {
			address = f.m.cfg.Answers.Address(round.Token)
		} else {
			address = strings.TrimRight(f.tn.PublicURL(), "/") + "/" + round.Token
		}
		wr := web.Round{
			Site: displaySite, Mode: mode, N: f.rounds,
			APIBase:   address,
			PublicKey: pub, Fingerprint: f.key.Fingerprint(), Password: round.Password(), Fields: cf,
			Authorize: addr.URL, IDPHost: addr.Host,
		}
		if sealSrc := f.m.cfg.Seal; sealSrc != nil {
			wr.FactorDigits = sealSrc.Digits()
		}
		if unlock := f.m.cfg.Unlock; unlock != nil {
			// The person may open the link at any moment of its life, so the codes of every window from now until it
			// expires are candidates; the page tries them against the code the person types.
			wr.LinkCodes = unlock.Window(time.Now(), expires)
			wr.LinkDigits = unlock.Digits()
		}
		// A factor that is switched on but cannot be applied stops the login here. A plain link would make the person
		// believe that the parameters are hidden.
		phones, err := f.m.phones()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrFactor, err)
		}
		if phones.Active() {
			wr.AppOnly = !phones.Web || f.direct
			wr.Extra, wr.About = phones.Describe(f.request(expires))
		}
		f.app = wr.AppOnly
		link, err := web.LinkChecked(f.m.cfg.PageURL, wr)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrFactor, err)
		}
		if phones.Active() {
			link = phones.Sign(link)
		}
		if f.direct {
			if !phones.Active() {
				return fmt.Errorf("%w: no phone is paired any more", ErrFactor)
			}
			f.m.cfg.Direct.Show(f.ID, link)
			later = func() error { return deliver(link, note) }
			return nil
		}
		return deliver(link, note)
	}
	if err := send(""); err != nil {
		return nil, err
	}
	if cb := f.m.cfg.OnRound; cb != nil {
		cb(f, mode, f.rounds)
	}
	f.set(Snapshot{Phase: "waiting_human", Mode: mode, Round: f.rounds, ExpiresAt: expires})
	f.logf("waiting for human: %s round %d (%s)", f.Base.Host, f.rounds, mode)

	wctx, cancel := context.WithTimeout(ctx, f.m.cfg.TTL)
	defer cancel()
	type res struct {
		sub api.Submission
		err error
	}
	ch := make(chan res, 1)
	go func() { s, err := round.Wait(wctx); ch <- res{s, err} }()
	var tunnelGone <-chan struct{}
	if f.fetch {
		f.listening.Go(func() {
			f.m.cfg.Answers.Listen(wctx, round.Token, func(b []byte) bool { return f.srv.Take(round, b) })
		})
	} else {
		tunnelGone = f.tn.Done()
	}
	var unseen <-chan time.Time
	if f.direct {
		wait := cmp.Or(f.m.cfg.DirectWait, 3*time.Second)
		timer := time.NewTimer(wait)
		defer timer.Stop()
		unseen = timer.C
	}
	check := time.NewTicker(f.m.cfg.ProbeEvery)
	defer check.Stop()
	missed := 0
	for {
		select {
		case <-unseen:
			if f.m.cfg.Direct.Reached(f.ID) {
				continue
			}
			// the app is not open: it can still answer, so a link that cannot be sent is not the end
			if err := later(); err != nil {
				f.logf("no phone has the request yet, and no link was sent: %v", err)
				continue
			}
			f.logf("no phone has the request yet: a link that opens the app was sent")
		case <-check.C:
			if f.fetch || f.direct {
				continue
			}
			// The ssh process can be alive while the provider has dropped the public name: the person's link would
			// answer 502 and nothing would notice. Two misses in a row (one is a hiccup) replace the tunnel.
			if f.probeTunnel(wctx, f.tn) == nil {
				missed = 0
				continue
			}
			if missed++; missed < routeMissesBeforeReplacing {
				continue
			}
			missed = 0
			if restarts >= maxTunnelRestarts {
				return nil, fmt.Errorf("%w: the tunnel stopped carrying traffic %d times", ErrTunnel, restarts+1)
			}
			restarts++
			f.logf("tunnel route is gone (the ssh process is still running); replacing it (%d/%d)", restarts, maxTunnelRestarts)
			if err := f.restartTunnel(ctx); err != nil {
				return nil, err
			}
			tunnelGone = f.tn.Done()
			if err := send(replacementNote); err != nil {
				return nil, err
			}
			f.logf("a replacement link was sent")
		case r := <-ch:
			if r.err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				round.SetStatus(api.StateFailed, "expired")
				return nil, ErrHumanTimeout
			}
			f.mu.Lock()
			ph := f.phone
			f.mu.Unlock()
			if cb := f.m.cfg.OnPhone; cb != nil && ph.ID != "" {
				cb(f, ph, mode, f.rounds)
			}
			if r.sub.Action == api.ActionReject {
				f.lastly = mode
				round.SetStatus(api.StateRejected, "")
				return nil, &RejectedError{Reason: r.sub.Reason}
			}
			// Snapshot and ClaimLink show a link only in the waiting phase, so this is a second guard, not the first: it
			// keeps the old link from being there if a later change ever shows it in another phase.
			f.withdrawLink()
			f.lastly = mode
			f.set(Snapshot{Phase: "working", Mode: mode, Round: f.rounds})
			return site.Credentials(r.sub.Fields), nil
		case <-tunnelGone:
			// The tunnel died while the human had not answered yet: bring up a new one and send a
			// replacement link for the same round (same token and key, new public address).
			if restarts >= maxTunnelRestarts {
				return nil, fmt.Errorf("%w: ssh tunnel exited %d times", ErrTunnel, restarts+1)
			}
			restarts++
			f.logf("tunnel died; restarting (%d/%d)", restarts, maxTunnelRestarts)
			if err := f.restartTunnel(ctx); err != nil {
				return nil, err
			}
			tunnelGone = f.tn.Done()
			if err := send(replacementNote); err != nil {
				return nil, err
			}
			f.logf("a replacement link was sent")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// phones returns the paired phones, nil when there are none.
func (m *Manager) phones() (*approver.Pairing, error) {
	if m.cfg.Approver == nil {
		return nil, nil
	}
	p, err := m.cfg.Approver()
	if err != nil {
		return nil, fmt.Errorf("the paired phones cannot be read: %w", err)
	}
	return p, nil
}

// request is what the app shows of this flow.
func (f *Flow) request(expires time.Time) approver.Request {
	r := approver.Request{Reason: cut(f.Reason, 200), Detail: cut(f.Detail, maxDetail), Expires: expires}
	if p := f.purpose(); p != nil {
		r.Heading, r.Warning = p.Heading, p.Warning
	} else {
		r.Origin = f.Base.Scheme + "://" + f.Base.Host
	}
	return r
}

// cut shortens a text to at most n characters.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// checkAnswer decides whether an answer may be taken from who gave it.
func (f *Flow) checkAnswer(round *api.Round, env api.Envelope) error {
	phones, err := f.m.phones()
	if err != nil {
		return errors.New("the paired phones cannot be read")
	}
	if !phones.Active() {
		if env.Phone != "" {
			return approver.ErrUnknownPhone
		}
		return nil
	}
	ph, err := phones.Check(approver.Answer{Fingerprint: f.key.Fingerprint(), Site: round.Site, Mode: round.Mode, Round: round.N,
		Nonce: env.Nonce, Sealed: env.Sealed, Phone: env.Phone, Signature: env.Signature})
	if err != nil {
		f.logf("an answer was refused: %v", err)
		return err
	}
	f.mu.Lock()
	f.phone = ph
	f.mu.Unlock()
	return nil
}

// finish records the result and ends the tunnel's life. A tunnel serves exactly one login:
//   - when a page is listening (a human round was open) the tunnel stays only until that page has read the final
//     state, or OutcomeCap passes if nobody reads it;
//   - in every other case (no round was open: cancelled early, notification failed, no tunnel yet) it is closed
//     right now.
func (f *Flow) finish(sess *site.Session, err error) {
	f.result = Result{Session: sess, Err: err}
	f.withdrawLink()
	f.set(Snapshot{Phase: "done"})
	listening := false
	if f.cur != nil {
		var rj *RejectedError
		switch {
		case err == nil:
			f.cur.SetStatus(api.StateDone, "")
			listening = true
		case errors.As(err, &rj):
			f.cur.SetStatus(api.StateRejected, "")
			listening = true
		case errors.Is(err, site.ErrBadCredentials):
			f.cur.SetStatus(api.StateFailed, "Wrong username or password.")
			listening = true
		case errors.Is(err, site.ErrUnreachable):
			f.cur.SetStatus(api.StateFailed, "securl could not reach the server, so nothing was checked: your input may well be right. Details were sent to the AI agent.")
			listening = true
		case errors.Is(err, site.ErrLoginRejected):
			f.cur.SetStatus(api.StateFailed, "The site refused the login. Details were sent to the AI agent.")
			listening = true
		default:
			f.cur.SetStatus(api.StateFailed, "The site refused the login. Details were sent to the AI agent.")
		}
	}
	close(f.done)
	if f.srv == nil && f.tn == nil {
		f.shutdown() // nothing to close, but Drain waits to be told so
		return
	}
	if f.fetch {
		go func() {
			if listening && f.lastly != "" {
				f.tellOutcome()
			}
			f.listening.Wait() // a process that is about to exit waits for shutdown (see Drain)
			f.shutdown()
		}()
		return
	}
	if !listening || !f.pageIsListening() {
		f.shutdown()
		return
	}
	f.cur.OnFinalRead(func() { time.AfterFunc(f.m.cfg.FlushDelay, f.shutdown) })
	time.AfterFunc(f.m.cfg.OutcomeCap, f.shutdown)
}

// tellOutcome sends the person how it ended: the page left the answer and has nobody to ask.
func (f *Flow) tellOutcome() {
	what := "Login to " + notify.Escape(f.Base.Host, 100)
	title := "Login result: " + f.Base.Host
	if p := f.purpose(); p != nil {
		what, title = p.Title, p.Title+" result"
	}
	st := f.cur.Status()
	text := map[string]string{api.StateDone: "done.", api.StateRejected: "rejected, as you asked. The AI agent has been told."}[st.State]
	if text == "" {
		text = "failed. " + st.Message
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.m.cfg.OutcomeCap)
	defer cancel()
	if err := f.m.cfg.Notifier.Markdown(ctx, title, "**"+what+"**: "+text); err != nil {
		f.logf("the outcome could not be sent: %s", notify.Redact(err.Error()))
	}
}

// pageIsListening reports whether a human round was open when the login ended, so a page may still poll.
func (f *Flow) pageIsListening() bool { return f.cur != nil && f.tn != nil }

func message(f *Flow, mode string, n int, link, fpr string, expires time.Time, note string, unlockOn, sealOn bool) string {
	ttl := 24 * time.Hour
	if f.m != nil && f.m.grant() > 0 {
		ttl = f.m.grant()
	}
	step := map[string]string{"login": "username & password", "totp": "two-factor code", "custom": "additional information", web.ModeOAuthPaste: "open the address in your own browser, sign in there, and paste back the address it ends on", "shared_approval": "approve this site for " + ttl.String() + " or manage its shared login or site TOTP", "daily_approval": "approve agent access for " + ttl.String() + ", or update or forget credentials", "credential_setup": "sign in; optionally remember credentials and authorize access for " + ttl.String(), "credential_replace": "replace saved credentials and authorize access for " + ttl.String(), "credential_totp": "enter the upstream TOTP setup secret or a one-time code to complete remembered login",
		web.ModeSetupExtras:   "sign in with the extra field the site asks for; optionally remember credentials and authorize access for " + ttl.String(),
		web.ModeReplaceExtras: "replace saved credentials, with the extra field the site asks for, and authorize access for " + ttl.String()}[mode]
	if step == "" {
		step = mode
	}
	heading := "Login request: " + notify.Escape(f.Base.Host, 100)
	linkText := "Open the login page"
	closing := "You can also press **Reject** on the page and give a reason. If you did not expect this, ignore it."
	if p := f.purpose(); p != nil {
		step, heading, linkText = p.Step, p.Heading, "Open the page"
		if p.Warning != "" {
			closing = "You can also press **Reject** on the page. " + p.Warning
		}
	}
	where := "page"
	if f.app {
		linkText, where = "Open in the Securl Approver app", "app"
		closing = strings.ReplaceAll(closing, "on the page", "in the app") + " The page behind the link only opens the app: never type a password on it."
	}
	reason := notify.Escape(f.Reason, 200)
	if reason == "" {
		reason = "(not given)"
	}
	if f.Detail != "" {
		reason += "\n- **What securl will do** (securl's own words, not the agent's): " + notify.Escape(f.Detail, maxDetail)
	}
	if f.direct {
		if _, frag, ok := strings.Cut(link, "#"); ok {
			closing = "[Open the app directly](securl-approver://request?" + frag + "), if your messenger allows that.\n\n" + closing
		}
	}
	short := keyCode(fpr)
	return note + fmt.Sprintf("### %s\n\n"+
		"- **Step %d**: %s\n- **Requested by AI agent**: %s\n- **Expires**: %s\n- **Key code** (compare it with the %s): `%s`\n\n"+
		"%s"+
		"[%s](%s)\n\n"+
		"%s",
		heading, n, step, reason, expires.Format("15:04:05"), where, short, codeNotes(unlockOn, sealOn), linkText, link, closing)
}

// keyCode is the verification code the page shows, "8885 4F38 DA77 58C0": the last 16 characters of the key's fingerprint.
func keyCode(fpr string) string {
	short := strings.ToUpper(fpr)
	if len(short) > 16 {
		short = short[len(short)-16:]
	}
	var groups []string
	for i := 0; i+4 <= len(short); i += 4 {
		groups = append(groups, short[i:i+4])
	}
	return strings.Join(groups, " ")
}

// purpose is the manager's Purpose, or nil for an ordinary login (also for a flow that has no manager, as in tests).
func (f *Flow) purpose() *Purpose {
	if f.m == nil {
		return nil
	}
	return f.m.cfg.Purpose
}

// codeNotes tells the person which codes they will be asked for. The codes themselves are never in a message: they are
// in the person's authenticator.
func codeNotes(unlockOn, sealOn bool) string {
	var b strings.Builder
	if unlockOn {
		b.WriteString("- **Unlock code** needed: the details of this login are encrypted in the link. Type the code from your authenticator (the long-period one) in the page to read them.\n")
	}
	if sealOn {
		b.WriteString("- **Sealing code** needed: the page also asks for the short-period code from your authenticator and seals what you type with it.\n")
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

// HostPort is a small helper for tests.
func HostPort(u string) string {
	p, _ := url.Parse(u)
	h, _, err := net.SplitHostPort(p.Host)
	if err != nil {
		return p.Host
	}
	return h
}

// grant is the duration a person is asked to approve.
func (m *Manager) grant() time.Duration {
	if m.cfg.Grant != nil {
		return m.cfg.Grant()
	}
	return m.cfg.AuthorizationTTL
}
