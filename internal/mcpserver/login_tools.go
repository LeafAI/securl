package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"github.com/LeafAI/securl/internal/approval"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/dbsite"
	"github.com/LeafAI/securl/internal/dingtalksite"
	"github.com/LeafAI/securl/internal/flow"
	"github.com/LeafAI/securl/internal/netguard"
	"github.com/LeafAI/securl/internal/notify"
	"github.com/LeafAI/securl/internal/ratelimit"
	"github.com/LeafAI/securl/internal/redissite"
	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/rocketmqsite"
	"github.com/LeafAI/securl/internal/session"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/site/oauth2manual"
	"github.com/LeafAI/securl/internal/telegramsite"
	"github.com/LeafAI/securl/internal/zulipsite"
)

func baseOf(raw string) (*url.URL, *ToolError) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errf("invalid_argument", false, "invalid url %q (need http(s)://host[:port])", raw)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

func (s *Server) login(ctx context.Context, req *mcp.CallToolRequest, in LoginInput) (any, *ToolError) {
	if len(in.Reason) > 200 {
		in.Reason = in.Reason[:200]
	}
	wait := in.Wait == nil || *in.Wait
	out, terr := s.ensureLoginMode(ctx, req, in.URL, in.Site, in.Reason, in.ForceRefresh, wait, s.maxBlock(in.MaxBlockSeconds), in.ManageCredentials)
	if terr != nil {
		return nil, terr
	}
	return out, nil
}

func (s *Server) loginWait(ctx context.Context, req *mcp.CallToolRequest, in LoginWaitInput) (any, *ToolError) {
	c, terr := s.gate()
	if terr != nil {
		return nil, terr
	}
	f := c.mgr.Get(in.LoginID)
	if f == nil {
		return nil, errf("invalid_argument", false, "login_id %q not found or expired; call "+toolSessionOpen+" again", in.LoginID)
	}
	out, terr := s.await(ctx, req, f, s.maxBlock(in.MaxBlockSeconds))
	if terr != nil {
		return nil, terr
	}
	return out, nil
}

// ensureLogin returns a valid session for the site: from cache, or by running a login flow.
func (s *Server) ensureLogin(ctx context.Context, req *mcp.CallToolRequest, raw, siteName, reason string, force, wait bool, max time.Duration) (*LoginOutput, *ToolError) {
	return s.ensureLoginMode(ctx, req, raw, siteName, reason, force, wait, max, false)
}

func (s *Server) ensureLoginMode(ctx context.Context, req *mcp.CallToolRequest, raw, siteName, reason string, force, wait bool, max time.Duration, manage bool) (*LoginOutput, *ToolError) {
	c, terr := s.gate()
	if terr != nil {
		return nil, terr
	}
	var (
		base *url.URL
		d    site.Driver
	)
	if strings.HasPrefix(strings.ToLower(raw), dbsite.Scheme+":") {
		if _, base, terr = s.databaseTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.openDriver()
	} else if strings.HasPrefix(strings.ToLower(raw), telegramsite.Scheme+":") {
		if _, base, terr = s.telegramTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.telegramDriver()
	} else if strings.HasPrefix(strings.ToLower(raw), redissite.Scheme+":") {
		if _, base, terr = s.redisTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.redisDriver()
	} else if strings.HasPrefix(strings.ToLower(raw), rocketmqsite.Scheme+":") {
		if _, base, terr = s.rocketmqTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.rocketmqDriver()
	} else if strings.HasPrefix(strings.ToLower(raw), zulipsite.Scheme+":") {
		if _, base, terr = s.zulipTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.zulipDriver()
	} else if strings.HasPrefix(strings.ToLower(raw), dingtalksite.Scheme+":") {
		if _, base, terr = s.dingtalkTarget(raw); terr != nil {
			return nil, terr
		}
		d = s.dingtalkDriver()
	} else {
		var err error
		if base, terr = baseOf(raw); terr != nil {
			return nil, terr
		}
		if terr := checkHost(s.cfg, base); terr != nil {
			return nil, terr
		}
		if siteName == "" {
			siteName = s.alias(base)
		}
		base = s.root(base)
		if d, err = site.Resolve(siteName, base); err != nil {
			return nil, errf("unsupported_site", false, "%v", err)
		}
	}
	if manage && (!s.enrollmentAllowed(base, d)) {
		return nil, errf("invalid_argument", false, "credential management requires a supported website over HTTPS with independently verified human delivery")
	}
	if !d.NeedsLogin() {
		sess, err := d.Login(ctx, base, nil, s.hc)
		if err != nil {
			return nil, classify(err)
		}
		out := sessionOutput(d.Name(), base, sess)
		return &out, nil
	}
	if !force && !manage {
		e, err := c.cache.Lookup(ctx, base, s.hc, 0)
		if err == nil && e.Site == d.Name() {
			out := sessionOutput(e.Site, base, e.Session)
			out.Cached = true
			return &out, nil
		}
		if errors.Is(err, site.ErrUnreachable) {
			// The saved session is kept. Asking a person to log in again would not fix a site that cannot be reached, and it
			// would replace an account that is good.
			return nil, sessionLost(err, base.Host, "", "")
		}
	}
	// A forced login does not delete the saved session first. It is replaced when the new login has succeeded (Put), and kept
	// when the person rejects, does not answer, or types something the site refuses: erasing it at the start would make
	// force_refresh a way to close a session (a database account, which nobody can give back) without session_close's question.
	detail := ""
	if dt, ok := d.(site.Detailer); ok {
		detail = dt.Detail(base)
	}
	loginDriver, err := s.remembered(base, d, c.cache, reason)
	if err != nil {
		return nil, classify(err)
	}
	if rd, ok := loginDriver.(rememberedDriver); ok {
		rd.manage = manage
		loginDriver = rd
		if detail != "" {
			detail += " "
		}
		detail += "For this exact site, sign in and optionally remember credentials, or authorize stored credentials for " + s.grantLeft().String() + ". " + site.Key(base)
		if _, idp, _ := remember.Scope(d); idp != nil {
			detail += ". Credentials belong to the configured identity provider " + site.Key(idp) + ". The authorization applies only to this destination."
		}
	}
	// A remembered login saves its own session.
	var save func(*site.Session)
	if _, ok := loginDriver.(rememberedDriver); !ok {
		save = func(sess *site.Session) { c.cache.Put(base, d, sess) }
	}
	f := c.mgr.StartSaving(loginDriver, base, reason, detail, s.hc, save, func(f *flow.Flow, r flow.Result) {
		var rj *flow.RejectedError
		if errors.As(r.Err, &rj) {
			s.limiter.Rejected(session.Key(f.Base))
		}
	})
	select {
	case <-f.Done(): // refused before it started (rate limit), or finished instantly
		if r := f.Result(); r.Err != nil {
			return nil, classify(r.Err)
		}
	default:
	}
	if !wait {
		return s.pendingOut(f), nil
	}
	return s.await(ctx, req, f, max)
}

// await waits for a flow, reporting progress, until it ends or max elapses.
func (s *Server) await(ctx context.Context, req *mcp.CallToolRequest, f *flow.Flow, max time.Duration) (*LoginOutput, *ToolError) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	timer := time.NewTimer(max)
	defer timer.Stop()
	var n progress
	s.progress(ctx, req, &n, s.describe(f))
	var fresh <-chan time.Time // with the link going to the agent, a link it has not been handed yet ends the wait
	if f.ViaAgent() {
		lt := time.NewTicker(50 * time.Millisecond)
		defer lt.Stop()
		fresh = lt.C
	}
	for {
		select {
		case <-fresh:
			if _, ok := f.ClaimLink(); ok {
				return s.pendingOut(f), nil
			}
		case <-f.Done():
			r := f.Result()
			if r.Err != nil {
				return nil, classify(r.Err)
			}
			out := sessionOutput(f.Site, f.Base, r.Session)
			return &out, nil
		case <-timer.C:
			return s.pendingOut(f), nil
		case <-tick.C:
			s.progress(ctx, req, &n, s.describe(f))
		case <-ctx.Done():
			return nil, stopped(ctx, toolSessionWait+" with login_id "+f.ID)
		}
	}
}

// stopped is the answer of a wait that its caller gave up: nothing went wrong, and what was waited for is still waiting.
func stopped(ctx context.Context, resume string) *ToolError {
	e := errf("cancelled", true, "the caller stopped waiting: %v", ctx.Err())
	e.Hint = "The person can still answer. Call " + resume + " to go on waiting; do not start again."
	return e
}

func (s *Server) describe(f *flow.Flow) string {
	sn := f.Snapshot()
	switch sn.Phase {
	case "waiting_human":
		if f.ViaAgent() && !f.Direct() {
			return fmt.Sprintf("waiting for the human to complete the %q step on %s (the link was handed to the agent)", sn.Mode, f.Base.Host)
		}
		return fmt.Sprintf("waiting for the human to complete the %q step on %s (%s)", sn.Mode, f.Base.Host, s.whereAsked(f))
	case "working":
		return "logging in to " + f.Base.Host
	case "done":
		return "login finished"
	}
	return "starting the login flow for " + f.Base.Host
}

func (s *Server) pendingOut(f *flow.Flow) *LoginOutput {
	sn := f.Snapshot()
	return &LoginOutput{Status: "pending", Site: f.Site, BaseURL: f.Base.String(), LoginID: f.ID,
		WaitingFor: sn.Mode, Round: sn.Round, ExpiresAt: fmtTime(sn.ExpiresAt), NextTool: nextSessionWait,
		LinkHandover: s.handover(f, sn, "the login page")}
}

// handover is what the agent is told about where the person is asked.
func (s *Server) handover(f *flow.Flow, sn flow.Snapshot, what string) LinkHandover {
	origin := f.Origin()
	if f.Direct() && sn.Link != "" {
		h := handover(sn, what, origin)
		if _, frag, ok := strings.Cut(sn.Link, "#"); ok {
			h.AppLink = "securl-approver://request?" + frag
		}
		h.Instruction += " The page opens the Securl Approver app on their paired phone, where they answer; app_link opens the app without the page: show both. They are given because the app was not open. Opening the app by itself is enough too."
		return h
	}
	if f.Direct() {
		return LinkHandover{Origin: &origin, Instruction: "The request is " + s.whereAsked(f) + ". There is no link to give. Tell the user what you asked for and why, and call the tool named in next_tool; it waits for them."}
	}
	return handover(sn, what, origin)
}

// handover always identifies the serving process; only agent delivery includes a link and presentation instructions.
func handover(sn flow.Snapshot, what string, origin notify.Origin) LinkHandover {
	if sn.Link == "" {
		return LinkHandover{Origin: &origin}
	}
	return LinkHandover{Origin: &origin, Link: sn.Link, KeyCode: sn.KeyCode, Instruction: "Tell the user the request origin (the securl host, not the destination site): " + origin.Description() + ". " +
		"Show this link to the user exactly as it is, and tell them to open " +
		what + " and type there what it asks for. Tell them the key code, which the page shows too: if they differ, they must not type anything. " +
		"Do not open the link yourself, do not change it, and do not say it is anything else. Then call the tool named in next_tool; " +
		"it waits for the user. Describe the request honestly: it was made by you, for the reason you gave."}
}

// sessionOutput describes a session without any of its credentials.
func sessionOutput(name string, base *url.URL, sess *site.Session) LoginOutput {
	out := LoginOutput{Status: "ok", Site: name, BaseURL: base.String(), ExpiresAt: fmtTime(sess.ExpiresAt)}
	if !sess.ApprovalAt.IsZero() {
		out.AuthorizationExpiresAt = fmtTime(remember.Deadline(sess.ApprovalAt, sess.ApprovalDuration))
	}
	switch {
	case sess.Headers["Authorization"] != "":
		out.Auth = "bearer"
	case len(sess.Cookies) > 0:
		out.Auth = "cookie"
	default:
		out.Auth = "none"
	}
	return out
}

// classify maps internal errors to tool error codes.
func classify(err error) *ToolError {
	var rj *flow.RejectedError
	var lim *ratelimit.Limited
	switch {
	case errors.As(err, &rj):
		e := errf("user_rejected", false, "%s", rj.Error())
		e.Hint = "The human declined the login request. Do not retry unless the user asks you to."
		return e
	case errors.As(err, &lim):
		e := errf("rate_limited", true, "%v", err)
		e.Hint = "People are being asked too often. Do not retry in a loop: wait, or ask the user to complete or reject the pending request."
		return e
	case errors.Is(err, flow.ErrHumanTimeout):
		e := errf("human_timeout", true, "%v", err)
		e.Hint = "Nobody completed the login page in time. Ask the user to check their link messages, then call " + toolSessionOpen + " again."
		return e
	case errors.Is(err, flow.ErrNotify):
		return errf("notify_failed", true, "%v", err)
	case errors.Is(err, flow.ErrTunnel):
		return errf("tunnel_unavailable", true, "%v", err)
	case errors.Is(err, remember.ErrBindingChanged):
		return errf("credential_configuration_changed", false, "%v; call session_open with manage_credentials=true", err)
	case errors.Is(err, remember.ErrHumanChallenge):
		return errf("human_challenge_required", true, "a fresh human challenge or TOTP setup is required; call session_open or use manage_credentials=true to update credentials")
	case errors.Is(err, remember.ErrApprovalRequired):
		return errf("session_expired", true, "human approval is required; call "+toolSessionOpen)
	case errors.Is(err, remember.ErrRemoved):
		return errf("no_session", false, "%v", err)
	case errors.Is(err, site.ErrBadCredentials):
		return errf("bad_credentials", true, "%v", err)
	case errors.Is(err, site.ErrLoginRejected):
		return errf("login_rejected", false, "%v", err)
	case errors.Is(err, site.ErrUnreachable):
		return errf("site_unreachable", true, "%v", err)
	}
	return errf("internal", false, "%v", err)
}

var builtinInfo = map[string]SiteInfo{
	"gitlab":      {Auth: "cookie", NeedsLogin: true, Rounds: []string{"login", "totp?"}, Match: "hostname contains 'gitlab'"},
	"jenkins":     {Auth: "cookie", NeedsLogin: true, Rounds: []string{"login"}, Match: "hostname contains 'jenkins'"},
	"kibana":      {Auth: "cookie", NeedsLogin: true, Rounds: []string{"login"}, Match: "hostname contains 'kibana'"},
	"kubesphere":  {Auth: "bearer", NeedsLogin: true, Rounds: []string{"login"}, Match: "hostname contains 'kubesphere'"},
	"nightingale": {Auth: "bearer", NeedsLogin: true, Rounds: []string{"login", "(captcha is part of the login step when enabled)"}, Match: "hostname contains 'nightingale' or 'n9e'"},
	"archery":     {Auth: "cookie", NeedsLogin: true, Rounds: []string{"login", "totp?"}, Match: "hostname contains 'archery'"},
	"skywalking":  {Auth: "none", NeedsLogin: false, Rounds: []string{}, Match: "hostname contains 'skywalking'"},
}

func (s *Server) sites(_ context.Context, _ *mcp.CallToolRequest, _ Empty) (any, *ToolError) {
	var out SitesOutput
	oauth, manual, vaults := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, v := range s.cfg.VaultSites {
		vaults[v.Name] = true
	}
	for _, o := range s.cfg.OAuth2Sites {
		oauth[o.Name] = true
	}
	for _, o := range s.cfg.OAuth2ManualSites {
		manual[o.Name] = true
	}
	for _, n := range site.Names() {
		info, ok := builtinInfo[n]
		info.Name, info.Source = n, "builtin"
		if vaults[n] {
			info = SiteInfo{Name: n, Auth: "bearer", NeedsLogin: true, Rounds: []string{"login"}, Match: "configured match_host", Source: "config"}
		} else if manual[n] {
			info = SiteInfo{Name: n, Auth: "cookie", NeedsLogin: true, Rounds: []string{oauth2manual.Mode}, Match: "configured match_host", Source: "config"}
		} else if oauth[n] {
			info = SiteInfo{Name: n, Auth: "cookie", NeedsLogin: true, Rounds: []string{"login", "totp?"}, Match: "configured match_host", Source: "config"}
		} else if !ok {
			info = SiteInfo{Name: n, Auth: "cookie", NeedsLogin: true, Rounds: []string{"login", "totp?"}, Match: "configured match_host", Source: "config"}
		}
		if d, err := site.Resolve(n, nil); err == nil {
			info.RememberCredentials = remember.Supports(d)
			// Capability only. site_list is available even while the vault is locked.
			info.SupportsSharedLogin = info.RememberCredentials
		}
		out.Sites = append(out.Sites, info)
	}
	return out, nil
}

func (s *Server) sessions(_ context.Context, _ *mcp.CallToolRequest, _ Empty) (any, *ToolError) {
	c, terr := s.gate()
	if terr != nil {
		return nil, terr
	}
	out := SessionsOutput{Sessions: []SessionInfo{}}
	for _, e := range c.cache.List() {
		auth := "cookie"
		if e.Session.Headers["Authorization"] != "" {
			auth = "bearer"
		}
		var approvalExpiry string
		var approvalValid *bool
		if !e.Session.ApprovalAt.IsZero() {
			ends := remember.Deadline(e.Session.ApprovalAt, e.Session.ApprovalDuration)
			// The approvals may have been ended before the time the session was given.
			if p, err := approval.Load(s.vault, approval.Web); err == nil && p.Ended.After(e.Session.ApprovalAt) && p.Ended.Before(ends) {
				ends = p.Ended
			}
			approvalExpiry = fmtTime(ends)
			valid := c.cache.Authorized(&e) == nil
			approvalValid = &valid
		}
		out.Sessions = append(out.Sessions, SessionInfo{AuthorizationExpiresAt: approvalExpiry, AuthorizationValid: approvalValid, Site: e.Site, BaseURL: e.Base, Auth: auth,
			ObtainedAt: fmtTime(e.ObtainedAt), ExpiresAt: fmtTime(e.Session.ExpiresAt), LastValidatedAt: fmtTime(e.ValidatedAt)})
	}
	return out, nil
}

// alias returns the configured site name for a host, if any.
func aliasOf(cfg *config.Config, base *url.URL) string {
	for _, k := range []string{base.Host, base.Hostname()} {
		if n, ok := cfg.Aliases[k]; ok {
			return n
		}
	}
	return ""
}

// rootOf applies roots: for sites served under a path prefix the drivers need the full base URL.
func rootOf(cfg *config.Config, base *url.URL) *url.URL {
	for _, k := range []string{base.Host, base.Hostname()} {
		if r, ok := cfg.Roots[k]; ok {
			if u, err := url.Parse(strings.TrimRight(r, "/")); err == nil && u.Scheme != "" && u.Host == base.Host {
				return u
			}
		}
	}
	return base
}

// checkHost refuses a base URL the configuration does not allow: a host outside security.allowed_hosts, or
// one of this machine's own addresses unless security.allow_local_addresses says otherwise. Names are checked
// here for a clear message; the HTTP client checks the address it actually connects to as well.
func checkHost(cfg *config.Config, base *url.URL) *ToolError {
	if !hostAllowedBy(cfg, base) {
		e := errf("host_not_allowed", false, "%s is not in security.allowed_hosts", base.Host)
		e.Hint = "Ask the user to allow this host in the securl config; do not try other spellings of it."
		return e
	}
	if !cfg.Security.AllowLocalAddresses && netguard.LocalHost(base.Host) {
		e := errf("host_not_allowed", false, "%s is a local address; securl does not connect to this machine's own addresses unless security.allow_local_addresses is set", base.Host)
		e.Hint = "Ask the user to set security.allow_local_addresses in the securl config if this is intended; do not try other spellings of the address."
		return e
	}
	return nil
}

// hostAllowedBy applies security.allowed_hosts (empty means every host is allowed).
func hostAllowedBy(cfg *config.Config, base *url.URL) bool {
	if len(cfg.Security.AllowedHosts) == 0 {
		return true
	}
	for _, pat := range cfg.Security.AllowedHosts {
		for _, h := range []string{base.Host, base.Hostname()} {
			if ok, _ := path.Match(strings.ToLower(pat), strings.ToLower(h)); ok {
				return true
			}
		}
	}
	return false
}

func (s *Server) alias(base *url.URL) string     { return aliasOf(s.cfg, base) }
func (s *Server) root(base *url.URL) *url.URL    { return rootOf(s.cfg, base) }
func (s *Server) hostAllowed(base *url.URL) bool { return hostAllowedBy(s.cfg, base) }

// Resolve applies roots, aliases and allowed_hosts exactly as the login tools do and returns the driver and
// the base URL it would be given.
func Resolve(cfg *config.Config, raw, siteName string) (site.Driver, *url.URL, error) {
	base, terr := baseOf(raw)
	if terr != nil {
		return nil, nil, terr
	}
	if terr := checkHost(cfg, base); terr != nil {
		return nil, nil, terr
	}
	if siteName == "" {
		siteName = aliasOf(cfg, base)
	}
	base = rootOf(cfg, base)
	d, err := site.Resolve(siteName, base)
	if err != nil {
		return nil, nil, errf("unsupported_site", false, "%v", err)
	}
	return d, base, nil
}

// HostAllowed applies security.allowed_hosts to a base URL (an empty list allows every host).
func HostAllowed(cfg *config.Config, base *url.URL) bool { return hostAllowedBy(cfg, base) }
