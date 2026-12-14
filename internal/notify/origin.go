package notify

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"runtime"
	"strings"
	"unicode"
)

// Origin identifies the securl process, not the destination site or the requesting MCP client.
type Origin struct {
	Hostname string `json:"hostname"`
	User     string `json:"user,omitempty"`
	HideUser bool   `json:"-"`
	PID      int    `json:"pid"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

// OriginOptions customizes how LocalOriginWith populates host and account metadata.
type OriginOptions struct {
	Hostname    string
	Account     string
	HideAccount bool
}

func LocalOrigin() (Origin, error) { return detectOrigin(os.Hostname, user.Current) }

// LocalOriginFor returns the Origin for this securl process, using identity in place of the
// machine's OS hostname when non-empty.
func LocalOriginFor(identity string) (Origin, error) {
	return LocalOriginWith(OriginOptions{Hostname: identity})
}

// LocalOriginWith returns the Origin for this securl process with optional custom host/account
// overrides or account hiding.
func LocalOriginWith(opts OriginOptions) (Origin, error) {
	hostFn := os.Hostname
	if h := strings.TrimSpace(opts.Hostname); h != "" {
		hostFn = func() (string, error) { return h, nil }
	}
	if opts.HideAccount {
		o, err := detectOrigin(hostFn, func() (*user.User, error) { return &user.User{}, nil })
		o.User = ""
		o.HideUser = true
		return o, err
	}
	userFn := user.Current
	if a := strings.TrimSpace(opts.Account); a != "" {
		userFn = func() (*user.User, error) { return &user.User{Username: a}, nil }
	}
	return detectOrigin(hostFn, userFn)
}

func detectOrigin(hostname func() (string, error), currentUser func() (*user.User, error)) (Origin, error) {
	host, hostErr := hostname()
	account, userErr := currentUser()
	name := ""
	if account != nil {
		name = account.Username
	}
	o := Origin{Hostname: host, User: name, PID: os.Getpid(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	return o.normalized(), errors.Join(originError("hostname", hostErr), originError("account", userErr))
}

func originError(field string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("detect securl origin %s: %w", field, err)
}

func cleanOrigin(s string) string {
	var b strings.Builder
	for n, r := range []rune(s) {
		if n == 128 {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (o Origin) normalized() Origin {
	pid := o.PID
	if pid < 0 {
		pid = 0
	}
	u := ""
	if !o.HideUser {
		u = cleanOrigin(o.User)
	}
	return Origin{Hostname: cleanOrigin(o.Hostname), User: u, HideUser: o.HideUser, PID: pid,
		OS: cleanOrigin(o.OS), Arch: cleanOrigin(o.Arch)}
}

func (o Origin) Description() string {
	n := o.normalized()
	if n.HideUser {
		return fmt.Sprintf("host %s; PID %d; %s/%s", n.Hostname, n.PID, n.OS, n.Arch)
	}
	return fmt.Sprintf("host %s; account %s; PID %d; %s/%s", n.Hostname, n.User, n.PID, n.OS, n.Arch)
}

type Sender interface {
	Markdown(context.Context, string, string) error
}

type originSender struct {
	next   Sender
	origin Origin
}

func WithOrigin(next Sender, origin Origin) Sender {
	return originSender{next: next, origin: origin.normalized()}
}

func WithLocalOrigin(next Sender) Sender {
	return WithLocalOriginFor(next, "")
}

// WithLocalOriginFor wraps next with LocalOriginFor(identity).
func WithLocalOriginFor(next Sender, identity string) Sender {
	return WithLocalOriginWith(next, OriginOptions{Hostname: identity})
}

// WithLocalOriginWith wraps next with LocalOriginWith(opts).
func WithLocalOriginWith(next Sender, opts OriginOptions) Sender {
	o, err := LocalOriginWith(opts)
	if err != nil {
		log.Printf("securl: request origin metadata incomplete: %v", err)
	}
	return WithOrigin(next, o)
}

func (s originSender) Markdown(ctx context.Context, title, text string) error {
	o := s.origin
	footer := "\n\n---\n\n**Request origin (securl host)**\n\n" + Escape(o.Description(), 512)
	return s.next.Markdown(ctx, title+" ["+o.Hostname+"]", text+footer)
}
