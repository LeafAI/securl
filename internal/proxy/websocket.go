package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/LeafAI/securl/internal/redact"
	"github.com/LeafAI/securl/internal/site"
)

// Why a WebSocket exchange ended (Result.Ended).
const (
	EndedUntil   = "until"   // the text the agent waited for arrived
	EndedClosed  = "closed"  // the site closed the connection
	EndedTimeout = "timeout" // the time ran out; what had arrived is returned
	EndedLimit   = "limit"   // the size limit was reached
)

const (
	maxMessages  = 200   // how many messages an agent may send
	maxReceived  = 20000 // how many messages are kept, whatever their size
	maxUntil     = 1 << 10
	closeTimeout = time.Second
)

// Message is one message the site sent, scrubbed.
type Message struct {
	Text     string `json:"text"`
	IsBase64 bool   `json:"is_base64,omitempty"`
}

// refusedHandshake keeps the site's answer when it does not switch protocols. The WebSocket library returns only the first 1024
// bytes of it, and a credential cut in half there would not be recognised, so the answer is read by finish like any other.
type refusedHandshake struct {
	next http.RoundTripper
	resp *http.Response
}

func (h *refusedHandshake) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.next.RoundTrip(req)
	if err != nil || resp.StatusCode == http.StatusSwitchingProtocols {
		return resp, err
	}
	kept := *resp
	h.resp = &kept
	resp.Body = http.NoBody
	return resp, nil
}

// checkWebSocket refuses what does not belong to a WebSocket request, before anything is sent.
func (p *Proxy) checkWebSocket(r Request) error {
	switch {
	case !strings.EqualFold(r.Method, http.MethodGet):
		return invalid("a WebSocket is opened with GET")
	case len(r.JSON) > 0 || len(r.Form) > 0 || r.Text != "" || r.Base64 != "":
		return invalid("a WebSocket request has no body: use messages")
	case r.FollowRedirects:
		return invalid("a WebSocket request does not follow redirects")
	case r.Guard != nil:
		// The guard judges a method and a path. It would not see what the messages ask for.
		return invalid("this site takes no WebSocket: its driver judges each request, and could not judge the messages")
	case len(r.Messages) > maxMessages:
		return invalid("too many messages (at most %d)", maxMessages)
	case len(r.Until) > maxUntil:
		return invalid("until is too long (at most %d bytes)", maxUntil)
	}
	total := 0
	for _, m := range r.Messages {
		if !utf8.ValidString(m) {
			return invalid("a message is not valid UTF-8")
		}
		total += len(m)
	}
	if total > p.maxRequest() {
		return invalid("the messages are %d bytes; the limit is %d", total, p.maxRequest())
	}
	for k := range r.Headers {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "sec-websocket-") && lk != "sec-websocket-protocol" {
			return invalid("the %s header is set by the gateway and cannot be supplied", http.CanonicalHeaderKey(k))
		}
	}
	return nil
}

// subprotocols takes the names out of the agent's header, because the WebSocket library checks the site's choice against them.
func subprotocols(h http.Header) ([]string, error) {
	v := h.Get("Sec-WebSocket-Protocol")
	h.Del("Sec-WebSocket-Protocol")
	if v == "" {
		return nil, nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if !isToken(s) {
			return nil, invalid("%q is not a valid subprotocol", clipName(s))
		}
		// Kubernetes accepts a bearer token written as a subprotocol: a credential by another name.
		if strings.HasPrefix(strings.ToLower(s), "base64url.bearer.") {
			return nil, invalid("a subprotocol must not carry a credential")
		}
		out = append(out, s)
	}
	return out, nil
}

// WebSocket opens a WebSocket with the session's credentials, sends the messages in order and collects what the site sends until it
// closes, until r.Until has arrived, or until the time or the size runs out. The handshake obeys every rule of Do. A site that
// refuses the handshake is an answer (its status and body), not an error.
func (p *Proxy) WebSocket(ctx context.Context, sess *site.Session, r Request) (*Result, error) {
	if sess == nil {
		return nil, invalid("there is no session to use")
	}
	if !sess.ExpiresAt.IsZero() && !time.Now().Before(sess.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	if p.HC == nil {
		return nil, errors.New("proxy: no HTTP client")
	}
	if err := p.checkWebSocket(r); err != nil {
		return nil, err
	}
	pr, err := p.prepare(sess, r)
	if err != nil {
		return nil, err
	}
	subs, err := subprotocols(pr.header)
	if err != nil {
		return nil, err
	}
	st := &state{sess: sess, cookies: cloneCookies(sess.Cookies), secrets: secretsOf(sess)}
	for _, c := range r.HandshakeCookies {
		st.secrets = append(st.secrets, c.Value)
	}
	if r.SecondFactor != nil {
		code, err := r.SecondFactor.codeOf()
		if err != nil {
			return nil, err
		}
		pr.header.Set(r.SecondFactor.Header, code)
		st.secrets = append(st.secrets, code)
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, p.timeout(r))
	defer cancel()
	conn, resp, err := p.dial(ctx, st, pr, subs, r.HandshakeCookies)
	if err != nil {
		return nil, err
	}
	st.apply(resp.Cookies(), pr.url.Hostname(), time.Now())
	if conn == nil {
		return p.finish(resp, st, pr.url, r.SecondFactor)
	}
	defer conn.CloseNow()
	res, err := p.exchange(ctx, conn, redact.New(st.secrets), r)
	if err != nil {
		return nil, err
	}
	if parent.Err() != nil {
		return nil, fmt.Errorf("%w: the call was cancelled", ErrUnreachable)
	}
	hdr, n := redact.New(st.secrets).Header(resp.Header)
	res.Status, res.Headers, res.FinalPath, res.NewSession = resp.StatusCode, hdr, pr.url.Path, st.newSession()
	res.Redactions += n
	return res, nil
}

// dial makes the handshake. When the site does not switch protocols the connection is nil and the answer has an unread body.
func (p *Proxy) dial(ctx context.Context, st *state, pr *prepared, subs []string, extra []*http.Cookie) (*websocket.Conn, *http.Response, error) {
	next := p.HC.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	refused := &refusedHandshake{next: next}
	client := &http.Client{Transport: refused, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	hdr := pr.header.Clone()
	if hdr.Get("Origin") == "" {
		hdr.Set("Origin", pr.url.Scheme+"://"+pr.url.Host) // what a page of the site sends, and what many sites check
	}
	for k, v := range st.sess.Headers {
		hdr.Set(k, v)
	}
	if c := selectCookies(append(cloneCookies(st.cookies), extra...), pr.url, time.Now()); c != "" {
		hdr.Set("Cookie", c)
	}
	conn, resp, err := websocket.Dial(ctx, pr.url.String(), &websocket.DialOptions{HTTPClient: client, HTTPHeader: hdr, Subprotocols: subs})
	if err == nil {
		return conn, resp, nil
	}
	if refused.resp != nil {
		return nil, refused.resp, nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err // net/http copies the whole URL into its error, query string included
	}
	msg, _ := redact.New(st.secrets).Text(err.Error())
	return nil, nil, fmt.Errorf("%w: %s", ErrUnreachable, msg)
}

// exchange sends and receives at the same time, so that a site that answers before it reads cannot block it.
func (p *Proxy) exchange(ctx context.Context, conn *websocket.Conn, scrub *redact.Scrubber, r Request) (*Result, error) {
	var sent atomic.Int64
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, m := range r.Messages {
			if conn.Write(ctx, websocket.MessageText, []byte(m)) != nil {
				return // the reader sees the same broken connection and says why
			}
			sent.Add(1)
		}
	}()

	res := &Result{}
	raw, err := p.receive(ctx, conn, r.Until, res)
	if err == nil && res.Ended == EndedUntil {
		sayGoodbye(conn)
	}
	stop()
	conn.CloseNow()
	<-done
	res.MessagesSent = int(sent.Load())
	if err != nil {
		msg, _ := scrub.Text(err.Error())
		return nil, fmt.Errorf("%w: the connection broke after %d of %d messages were sent: %s", ErrUnreachable, res.MessagesSent, len(r.Messages), msg)
	}
	var n int
	res.CloseReason, n = scrub.Text(res.CloseReason)
	res.Redactions += n
	res.keep(raw, scrub)
	return res, nil
}

// sayGoodbye closes politely, but does not wait long for a site that does not answer.
func sayGoodbye(conn *websocket.Conn) {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		conn.Close(websocket.StatusNormalClosure, "")
	}()
	select {
	case <-closed:
	case <-time.After(closeTimeout):
	}
}

func (p *Proxy) receive(ctx context.Context, conn *websocket.Conn, until string, res *Result) ([][]byte, error) {
	var raw [][]byte
	var tail []byte // the end of what was received, for an until that arrives in pieces
	max := p.maxResponse()
	for {
		conn.SetReadLimit(int64(max - res.TotalBytes))
		_, b, err := conn.Read(ctx)
		if err != nil {
			var ce websocket.CloseError
			switch {
			case errors.Is(err, websocket.ErrMessageTooBig):
				res.Ended, res.Truncated = EndedLimit, true
			case errors.As(err, &ce):
				res.Ended, res.CloseCode, res.CloseReason = EndedClosed, int(ce.Code), ce.Reason
			case ctx.Err() != nil:
				res.Ended = EndedTimeout
			default:
				return nil, err
			}
			return raw, nil
		}
		raw = append(raw, b)
		res.TotalBytes += len(b)
		if until != "" {
			tail = append(tail, b...)
			if bytes.Contains(tail, []byte(until)) {
				res.Ended = EndedUntil
				return raw, nil
			}
			if extra := len(tail) - len(until) + 1; extra > 0 {
				tail = append(tail[:0], tail[extra:]...)
			}
		}
		if len(raw) >= maxReceived {
			res.Ended, res.Truncated = EndedLimit, true
			return raw, nil
		}
	}
}

// keep scrubs the messages into the result. Each is scrubbed on its own; then they are looked at joined together, because a
// credential the site sent in two pieces is in neither of them. When one is found that way, none of the messages is returned.
func (res *Result) keep(raw [][]byte, scrub *redact.Scrubber) {
	var joined []byte
	for _, b := range raw {
		if !redact.IsText(b) {
			if scrub.BinaryLeaks(b) {
				res.Withheld = true
				continue
			}
			joined = append(joined, b...)
			res.Messages = append(res.Messages, Message{Text: base64.StdEncoding.EncodeToString(b), IsBase64: true})
			continue
		}
		s, n := scrub.Text(string(b))
		res.Redactions += n
		joined = append(joined, s...)
		res.Messages = append(res.Messages, Message{Text: s})
	}
	if scrub.BinaryLeaks(joined) {
		res.Messages, res.Withheld = nil, true
	}
}
