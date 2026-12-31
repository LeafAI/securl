package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/session"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/totp"
	"github.com/LeafAI/securl/internal/vault"
	"github.com/LeafAI/securl/internal/web"
)

type rememberedDriver struct {
	site.Driver
	s      *Server
	cache  *session.Cache
	reason string
	manage bool
}

// enrollmentAllowed keeps reusable secrets on independently verified HTTPS flows.
func (s *Server) enrollmentAllowed(base *url.URL, d site.Driver) bool {
	_, idp, ok := remember.Scope(d)
	if !ok || base.Scheme != "https" || base.User != nil {
		return false
	}
	if idp != nil && (idp.Scheme != "https" || idp.User != nil || checkHost(s.cfg, idp) != nil) {
		return false
	}
	return len(flow.AuthorizationSite(base, s.cfg.Security.AuthorizationTTL()-time.Second, idp)) <= web.MaxSiteLen &&
		(!s.linkViaAgent() || s.hasDevice() || s.cfg.Security.LinkTOTP.Enabled || s.cfg.Security.SealTOTP.Enabled)
}

func (d rememberedDriver) RememberScope() (string, *url.URL) {
	binding, origin, _ := remember.Scope(d.Driver)
	return binding, origin
}

// setupAsker intercepts only known driver challenges, after the driver's own
// preflight. It preserves temporary CAPTCHA answers and the legacy TOTP round.
type setupAsker struct {
	vault      *vault.Vault
	human      site.Asker
	mode       string
	extras     []site.Field // what the driver declared (site.LoginExtras), asked for with the username and the password
	record     remember.Record
	consent    bool
	gotLogin   bool
	approvedAt time.Time
	shown      string // the approval period the person was shown, if one was running
}

// rememberedTOTP requires separate, explicit consent to retain an upstream
// authenticator seed. Missing consent (including an older page) never saves it.
func rememberedTOTP(values site.Credentials, credentialsConsent bool) ([]byte, error) {
	flag := values["remember_totp"]
	seedText := strings.TrimSpace(values["totp_secret"])
	if flag != "" && flag != "yes" && flag != "no" {
		return nil, errors.New("invalid Remember TOTP choice")
	}
	if flag != "yes" {
		if seedText != "" {
			return nil, errors.New("TOTP setup secret requires explicit Remember TOTP consent; use the updated authentication page")
		}
		return nil, nil
	}
	if !credentialsConsent {
		return nil, errors.New("Remember TOTP requires Remember credentials")
	}
	if seedText == "" {
		return nil, errors.New("enter the Base32 TOTP setup secret")
	}
	seed, err := totp.ParseSecret(seedText)
	if err != nil {
		return nil, errors.New("invalid Base32 TOTP setup secret")
	}
	return seed, nil
}

// replacing says whether this is the step that replaces saved credentials, with or without the driver's extra fields. Replacing is a
// choice to save the new credentials already, so it needs no "remember" tick.
func (a *setupAsker) replacing() bool {
	return a.mode == "credential_replace" || a.mode == web.ModeReplaceExtras
}

func (a *setupAsker) Ask(ctx context.Context, mode string, fields []site.Field) (site.Credentials, error) {
	if login, challenge := remember.LoginChallengeWith(mode, fields, a.extras); login {
		if a.gotLogin {
			return nil, errors.New("unexpected repeated login challenge")
		}
		a.gotLogin = true
		values, err := a.human.Ask(ctx, a.mode, append([]site.Field{{Name: "username"}, {Name: "password", Secret: true}, {Name: "remember"}, {Name: "remember_totp"}, {Name: "totp_secret", Secret: true}}, a.extras...))
		if err != nil {
			return nil, err
		}
		extraValues := map[string]string{}
		for _, f := range a.extras {
			if values[f.Name] == "" {
				return nil, site.ErrBadCredentials
			}
			extraValues[f.Name] = values[f.Name]
		}
		a.consent = a.replacing() || values["remember"] == "yes"
		seed, err := rememberedTOTP(values, a.consent)
		if err != nil {
			return nil, err
		}
		if err := a.setLogin(values); err != nil {
			clear(seed)
			return nil, err
		}
		if len(extraValues) > 0 {
			a.record.Extras = extraValues
		}
		a.approvedAt = time.Now()
		if outlasted(a.vault, approval.Web, a.shown, a.approvedAt) {
			return nil, remember.ErrApprovalRequired
		}
		if len(seed) > 0 {
			clear(a.record.Secret)
			a.record.Secret = seed
		}
		out := site.Credentials{"username": a.record.Username, "password": a.record.Password}
		for name, v := range extraValues {
			out[name] = v
		}
		if len(challenge) > 0 {
			answer, err := a.human.Ask(ctx, "custom", challenge)
			if err != nil {
				return nil, err
			}
			out["verifyvalue"] = answer["verifyvalue"]
		}
		return out, nil
	}
	if remember.TOTPChallenge(mode, fields) {
		if !a.consent {
			return a.human.Ask(ctx, mode, fields)
		}
		if len(a.record.Secret) == 0 {
			values, err := a.human.Ask(ctx, "credential_totp", []site.Field{{Name: "remember_totp"}, {Name: "totp_secret", Secret: true}, {Name: "code", Secret: true}})
			if err != nil {
				return nil, err
			}
			seed, err := rememberedTOTP(values, a.consent)
			if err != nil {
				return nil, err
			}
			code := strings.TrimSpace(values["code"])
			if len(seed) == 0 && code != "" {
				return site.Credentials{"code": code}, nil
			}
			if len(seed) == 0 || code != "" {
				clear(seed)
				return nil, errors.New("enter either the TOTP setup secret or a one-time code")
			}
			a.record.Secret = seed
		}
		return a.record.Ask(ctx, mode, fields)
	}
	return nil, remember.ErrHumanChallenge
}

func (d rememberedDriver) setup(ctx context.Context, base *url.URL, ask site.Asker, hc *http.Client, old *remember.Record, removed bool) (*site.Session, error) {
	if ask == nil {
		return nil, remember.ErrApprovalRequired
	}
	if !d.s.enrollmentAllowed(base, d.Driver) {
		return nil, errors.New("credential setup requires HTTPS and independently verified human delivery")
	}
	// BindingOf refuses a driver whose extra fields are not allowed, and one that does not take part in remembered credentials, so
	// nothing is asked of anyone for either; Extras then cannot fail.
	binding, err := remember.BindingOf(d.Driver)
	if err != nil {
		return nil, errors.New("this driver cannot take part in remembered credentials: a login field it asks for is not allowed")
	}
	extras, _ := remember.Extras(d.Driver)
	askMode := "credential_setup"
	if old != nil || removed {
		askMode = "credential_replace"
	}
	if len(extras) > 0 {
		askMode += "_x"
	}
	a := &setupAsker{vault: d.s.vault, human: ask, mode: askMode, extras: extras, record: remember.Record{Site: d.Name(), Binding: binding}}
	// Never carry a seed over to a changed authentication binding.
	if old != nil && old.Matches(d.Driver) {
		a.record.Secret = append([]byte(nil), old.Secret...)
	}
	defer func() { clear(a.record.Secret) }()
	a.shown = d.s.shownPeriod(approval.Web)
	sess, err := remember.Run(ctx, d.Driver, base, a, hc)
	if err != nil {
		return nil, err
	}
	if !a.gotLogin {
		return nil, errors.New("site did not request login credentials")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := site.Key(base)
	if !a.consent {
		if _, err := remember.Load(d.s.vault, key); !errors.Is(err, vault.ErrNoEntry) {
			return nil, errors.New("credential enrollment changed during login")
		}
		d.cache.Put(base, d.Driver, sess)
		return sess, nil
	}
	if !time.Now().Before(a.approvedAt.Add(d.s.cfg.Security.AuthorizationTTL())) {
		return nil, remember.ErrApprovalRequired
	}
	saved, err := remember.EnrollApproved(d.s.vault, key, a.record, old, removed, a.approvedAt, d.s.cfg.Security.AuthorizationTTL())
	if err != nil {
		return nil, err
	}
	sess.ApprovalAt, sess.ApprovalID, sess.ApprovalDuration = saved.ApprovedAt, saved.Revision, saved.Duration
	d.cache.Put(base, d.Driver, sess)
	event := "credential_enrolled"
	if old != nil {
		event = "credential_replaced"
	}
	d.s.audit.Record(audit.Event{Event: event, Site: d.Name(), Host: key})
	d.s.audit.Record(audit.Event{Event: "credential_approved", Site: d.Name(), Host: key})
	return sess, nil
}

// challengeAsker applies the normal human-request limit if a saved login needs
// a fresh CAPTCHA during an existing grant.
type challengeAsker struct {
	site.Asker
	admit func() error
}

func (a challengeAsker) Ask(ctx context.Context, mode string, fields []site.Field) (site.Credentials, error) {
	if err := a.admit(); err != nil {
		return nil, err
	}
	return a.Asker.Ask(ctx, mode, fields)
}

func (d rememberedDriver) Login(ctx context.Context, base *url.URL, ask site.Asker, hc *http.Client) (*site.Session, error) {
	key := site.Key(base)
	r, err := remember.Load(d.s.vault, key)
	if errors.Is(err, vault.ErrNoEntry) || errors.Is(err, remember.ErrRemoved) {
		if ask == nil {
			return nil, remember.ErrApprovalRequired
		}
		if e := d.s.admit(d.Driver, base, d.reason); e != nil {
			return nil, e
		}
		return d.setup(ctx, base, ask, hc, nil, errors.Is(err, remember.ErrRemoved))
	}
	if err != nil {
		return nil, err
	}
	if !r.Matches(d.Driver) {
		if !d.manage || ask == nil {
			return nil, remember.ErrBindingChanged
		}
		if err := d.s.admit(d.Driver, base, d.reason); err != nil {
			return nil, err
		}
		return d.setup(ctx, base, ask, hc, r, false)
	}
	if _, idp, _ := remember.Scope(d.Driver); idp != nil && (idp.Scheme != "https" || checkHost(d.s.cfg, idp) != nil) {
		return nil, remember.ErrBindingChanged
	}
	previous := r
	shown := d.s.shownPeriod(approval.Web)
	approved := r.Valid(time.Now()) && !d.manage
	if !approved {
		if ask == nil {
			return nil, remember.ErrApprovalRequired
		}
		// A bare link handed to the agent is not evidence of human consent.
		if !d.s.enrollmentAllowed(base, d.Driver) {
			return nil, errors.New("daily approval requires a link bot (DingTalk or Zulip) or a securl link/seal TOTP factor")
		}
		if err := d.s.admit(d.Driver, base, d.reason); err != nil {
			return nil, err
		}
		mode := "daily_approval"
		if r.Group != "" {
			mode = "shared_approval"
		}
		fields, err := ask.Ask(ctx, mode, []site.Field{{Name: "confirm", Label: "Approve, update or forget credentials"}})
		if err != nil {
			d.s.audit.Record(audit.Event{Event: "credential_approval_failed", Site: d.Name(), Host: key})
			return nil, err
		}
		switch strings.TrimSpace(fields["confirm"]) {
		case "REPLACE":
			return d.setup(ctx, base, ask, hc, r, false)
		case "FORGET":
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := remember.RemoveExpected(d.s.vault, key, r); err != nil {
				return nil, err
			}
			d.cache.Delete(key)
			d.s.audit.Record(audit.Event{Event: "credential_removed", Site: d.Name(), Host: key})
			return nil, &flow.RejectedError{Reason: "saved credentials were removed"}
		case "APPROVE":
		default:
			r, err = changeCredential(d.s.vault, previous, fields)
			if err != nil {
				return nil, err
			}
			if fields["confirm"] == "SET_TOTP" {
				defer clear(r.Secret)
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	client := hc
	if approved {
		client = d.s.grantClient(hc, base, r.Revision)
	}
	approvedAt := time.Now()
	if !approved && outlasted(d.s.vault, approval.Web, shown, approvedAt) {
		return nil, remember.ErrApprovalRequired
	}
	var human site.Asker
	if ask != nil && d.s.enrollmentAllowed(base, d.Driver) {
		human = ask
		if approved {
			human = challengeAsker{Asker: ask, admit: func() error { return d.s.admit(d.Driver, base, d.reason) }}
		}
	}
	sess, err := remember.Login(ctx, d.Driver, base, r, client, human)
	if err != nil {
		return nil, err
	}
	if !approved {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !time.Now().Before(approvedAt.Add(d.s.cfg.Security.AuthorizationTTL())) {
			return nil, remember.ErrApprovalRequired
		}
		r, err = remember.EnrollApproved(d.s.vault, key, *r, previous, false, approvedAt, d.s.cfg.Security.AuthorizationTTL())
		if err != nil {
			return nil, err
		}
		if r.Group != previous.Group || r.Username != previous.Username || r.Password != previous.Password || !bytes.Equal(r.Secret, previous.Secret) {
			d.s.audit.Record(audit.Event{Event: "credential_replaced", Site: d.Name(), Host: key})
		}
		d.s.audit.Record(audit.Event{Event: "credential_approved", Site: d.Name(), Host: key})
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current, err := remember.Load(d.s.vault, key)
	if err != nil || !current.Valid(time.Now()) || current.Revision != r.Revision {
		return nil, errors.New("authorization changed or expired during login")
	}
	sess.ApprovalAt, sess.ApprovalID, sess.ApprovalDuration = r.ApprovedAt, r.Revision, r.Duration
	// Store before the flow reports completion: callers may immediately use it.
	d.cache.Put(base, d.Driver, sess)
	if approved {
		d.s.audit.Record(audit.Event{Event: "credential_renewed", Site: d.Name(), Host: key})
	}
	return sess, nil
}

func (s *Server) remembered(base *url.URL, d site.Driver, c *session.Cache, reason string) (site.Driver, error) {
	_, err := remember.Load(s.vault, site.Key(base))
	if errors.Is(err, vault.ErrNoEntry) {
		if !s.enrollmentAllowed(base, d) {
			return d, nil
		}
	} else if errors.Is(err, remember.ErrRemoved) {
		if !s.enrollmentAllowed(base, d) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if !remember.Supports(d) {
		return nil, remember.ErrBindingChanged
	}

	return rememberedDriver{Driver: d, s: s, cache: c, reason: reason}, nil
}

// grantTransport checks each outbound request, including redirects and Archery
// workflow polling. Requests already sent cannot be recalled by revocation.
type grantTransport struct {
	next          http.RoundTripper
	v             *vault.Vault
	key, revision string
}

func (g grantTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r, err := remember.Load(g.v, g.key)
	if err == nil {
		d, resolveErr := site.Resolve(r.Site, nil)
		if resolveErr != nil || !r.Matches(d) {
			err = remember.ErrBindingChanged
		}
	}
	if err != nil || !r.Valid(time.Now()) || r.Revision != g.revision {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, remember.ErrApprovalRequired
	}
	return g.next.RoundTrip(req)
}
func (s *Server) grantClient(hc *http.Client, base *url.URL, revision string) *http.Client {
	if revision == "" {
		return hc
	}
	c := *hc
	tr := c.Transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	c.Transport = grantTransport{next: tr, v: s.vault, key: site.Key(base), revision: revision}
	return &c
}
