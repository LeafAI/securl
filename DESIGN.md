# securl — MCP server for human-assisted authenticated requests

Status: **implemented (stdio MCP server)**; later stages are tracked in `docs/ROADMAP.md`. Module: `github.com/LeafAI/securl`.
Install: `go install github.com/LeafAI/securl@latest` (binary `securl`, `main.go` at repo root).

## 1. Goal

An AI agent calls the MCP tool `session_open(url)`. The server gets a human to type the
credential on a web page reached through an SSH reverse tunnel, logs in to the
target site with its real login flow, and returns the cookie/token to the agent.
The agent never sees the password. Sites are pluggable; phase 1 ships skywalking,
kibana, kubesphere, nightingale, archery, gitlab.

## 2. End-to-end flow

```
Agent ──session_open(url)──▶ MCP server (stdio)
  0. cache hit & still valid? ──yes──▶ return cached session
  1. resolve site driver from URL (host match / explicit `site` arg)
  2. take a GPG key from the pool (each key: <= 8 uses and <= 24 h, then retired)
  3. start a one-shot JSON API server on 127.0.0.1:<random port> (serves NO html)
  4. start SSH tunnel (provider chain, first one that yields an https URL wins)
  5. DingTalk robot or Zulip DM ──▶ human: for the current round, ONE link to the trusted static page (GitHub
     Pages) whose URL *fragment* carries everything: submit URL (tunnel + per-round token), mode,
     round, site and the PUBLIC KEY. Nothing is copied by hand.
Human clicks the link; the page (served by GitHub Pages, never by the tunnel) parses the fragment
  6. page reads mode/key/URL from the fragment, renders the matching form itself; browser
     PGP-encrypts {fields, nonce, ts, mode, round} to the key from the link; POST <submit URL>
     (the page then polls <status URL>)
  The human may instead press **Reject** (with an optional reason); the page sends an encrypted
  `{action:"reject", reason}` through the same API and the agent gets `user_rejected` + the reason.
  If the site needs another factor (e.g. TOTP), the driver starts a NEW round: a new token and a
  new bot message, handled exactly like step 5-6 with mode=totp.
  7. server decrypts, validates nonce/ts/token, answers 200, shuts down tunnel+server
  8. site driver runs the real login flow (CSRF, 2FA, ...) with a cookie-jar client
  9. result {cookies, headers, token, expires_at} ──▶ agent
```

Steps 3–7 happen at most once per request: first valid submission wins, then the
listener closes. TTL (default 10 min) closes it too.

## 3. Repo layout

```
main.go                      # package main: flags/config, wire everything, serve MCP on stdio
internal/
  mcpserver/                 # tool registration (session_*, site_list, vault_*, archery_*), resources, audit hooks
  audit/                     # append-only JSON-lines activity log (metadata only)
  ratelimit/                 # per-site / overall request limits and the cool-down after a Reject
  configedit/ configcli/     # `securl config`: validated, comment-preserving edits and the guided wizards
  keyring/                   # GPG key pool (≤8), generate/reuse, armored export, decrypt
  api/                       # one-shot JSON API behind the tunnel: /submit, /status per round (no HTML)
  web/                       # static login.html + vendored openpgp.min.js (go:embed; see 4.3)
  tunnel/                    # Provider interface, built-ins, custom providers, ssh runner, fallback
  approver/                  # paired phones: signs requests, checks the signature of answers, the pairing itself (docs/APPROVER.md)
  phonelink/                 # the connection that a paired phone keeps to the daemon: SSH with one subsystem and nothing else
  notify/                    # DingTalk webhook and Zulip DM delivery
  site/                      # Driver interface + registry
    gitlab/ kibana/ kubesphere/ nightingale/ archery/ skywalking/
  telegram/ telegramsite/    # Bot API client + bounded inbox; the bot-token login driver (telegram://<bot>)
  zulip/ zulipsite/          # Zulip client (GET/POST /messages, no event queue); the bot-key login driver (zulip://<server>)
  dingtalk/ dingtalksite/    # custom-robot client (send only); the webhook login driver (dingtalk://<group>)
  slidewindow/               # the per-bot send limit
  redisx/ redissite/         # RESP2 client + command policy; the password login driver (redis://<target>)
  rmq/ rocketmqsite/         # RocketMQ remoting client (read only: route, offsets, pull); the key login driver (rocketmq://<target>)
    generic/                 # declarative form/JSON login driven by YAML (any other site)
  session/                   # cache, singleflight per host, validity probe
  config/                    # ~/.config/securl/config.yaml + env overrides
android/                     # the Securl Approver app (Kotlin); its protocol package has no Android in it and is tested on the JVM
```

Dependencies: `modelcontextprotocol/go-sdk` (MCP), `ProtonMail/go-crypto/openpgp`
(pure Go, no `gpg` binary needed), `golang.org/x/net/html` (CSRF scraping),
`gopkg.in/yaml.v3`. Browser side: vendored `openpgp.js` embedded in the binary
(no CDN, works offline from the tunnel's point of view).

## 4. Key components

### 4.1 Key pool (`keyring`)
- Keys live **in memory only** (`MemoryPool`); nothing is written to disk, so there is no private key for the vault to
  not protect. Locking the vault, or ending the process, forgets them. (An earlier version kept them in `keys/`;
  `securl vault init` / `securl vault migrate` remove those files.)
- A key pair may be used **at most 8 times and for at most 24 h**, whichever comes first
  (`max_uses: 8`, `max_age: 24h`, configurable). `Acquire()` returns the live key and counts the use, or generates a
  new one when it has run out. Every process has its own pool.
- Key type: Curve25519 (ed25519 + cv25519). The armored public key is ~400 bytes, practical to
  fit in a link fragment (RSA keys are 2-4x longer).

### 4.2 Tunnel providers (`tunnel`)
```go
type Provider interface {
    Name() string
    Kind() Kind                       // HTTP (usable for the web page) | TCP
    Args(localPort int) []string      // ssh arguments
    ParseURL(line string) (string, bool) // extract the public https URL from ssh output
}
```
Runner: `exec.CommandContext("ssh", args...)` with
`-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ExitOnForwardFailure=yes -o BatchMode=yes`,
reads stdout+stderr, regex-matches the URL, waits ≤ 20 s. Providers tried in configured order
(default: pinggy → localhost.run → serveo → tunnl); first success wins, failures logged and skipped.

| Provider | Args |
|---|---|
| pinggy | `-R 80:localhost:P pinggy.io` (also `-p 443 -R0:localhost:P free.pinggy.io` variant) |
| localhost.run | `-R 80:localhost:P nokey@localhost.run` |
| serveo | `-R 80:localhost:P serveo.net` (optional custom subdomain) |
| tunnl.gg | `-t -R 80:localhost:P proxy.tunnl.gg` |
| ssh-j | `-R alias:22:localhost:22 ssh-j.com` — **TCP kind, see open question 2** |
| custom | from config: `command` template with `{{port}}`, `url_regex`, optional `identity_file` |

Custom example:
```yaml
tunnel:
  order: [mycorp, pinggy, serveo]
  providers:
    - name: mycorp
      command: ssh -i ~/.ssh/id_ed25519 -R 0.0.0.0:{{port}}:localhost:{{port}} jump.corp.example
      url: https://jump.corp.example:{{port}}
```
(`url` for fixed-address servers, `url_regex` for ones that print a random URL.)

#### Tunnel lifecycle: one-shot

A tunnel serves exactly one login and nothing of it may outlive that login.

- **Checked before use.** A new tunnel is asked, from outside, for a path that does not exist; our API answers 404.
  Anything else (the provider's own 502 "no tunnel", a timeout) means the public name is not routed to us, so the
  tunnel is closed and replaced (up to 4 per attempt). No link is ever sent for a tunnel that did not answer; when
  none does the login fails with `tunnel_unavailable`. The audit log records the provider that carried the link and
  how many tunnels it took (`tunnel` event, `attempts`).
- **Closed at the end, however it ends.** Success, a refusal by the site, wrong password, Reject, timeout, cancel
  (`session_close`), notification failure and server shutdown all close it. When a page is waiting it stays only until the
  page has read the final state, plus a short flush delay (`FlushDelay`, 3 s) so that the answer is delivered; if the
  page never reads it, `OutcomeCap` (10 s) closes it.
- **The whole process tree.** The tunnel runs in its own process group and closing it kills the group, so a wrapper
  script of a custom provider cannot leave the real `ssh` behind holding the public name and the forwarded port.

### 4.2a Layers around the credential (`seal`, `totp`)

What the person types passes through these layers, in this order. Each one is independent of the others.

```
browser:  credential -> AES-256-GCM seal (one-shot password [+ sealing code]) -> envelope -> OpenPGP encrypt (AES-256-GCM, the key asks for it) -> POST
server :  OpenPGP decrypt -> envelope -> AES-256-GCM open (same password [+ code], same context) -> validate -> use
Link: the link's secret parameters are AES-256-GCM encrypted under the unlock code (when that factor is on)
```

**1. OpenPGP** (the key only the local machine holds) is the layer that keeps the credential from the tunnel and from
everybody else. It is unchanged and remains the main protection.

**2. The seal** (`internal/seal`, always on). Every round has its own random 256-bit one-shot password, generated by the
server and carried in the link. The page derives an AES-256 key from it with HKDF-SHA256 and seals the credential with
AES-256-GCM under a fresh random 12-byte IV. The site, step, round and a nonce are bound twice (into the key and as GCM
additional data), so a sealed value cannot be replayed into another round, site or step. The server refuses any
submission that is not sealed (no silent fall back to the older single-layer protocol) and answers every failure with
the same words, so a probe learns nothing about which layer refused it. The password is wiped once the round is used.

**3. The sealing code** (`security.seal_totp`, optional). A 30 second TOTP code from the person's authenticator is
stretched (PBKDF2-HMAC-SHA256, 200000 iterations, salted with the one-shot password) and mixed into the AES key
(`v2.` seals). The code is typed in the page and never sent: the server computes the codes valid between the moment the
link was made and now and tries them as keys. When this factor is on, plain seals are refused, and the other way round.

**4. The unlock code** (`security.link_totp`, optional). A long-period TOTP code (default 10 minutes, the longest period
1Password supports) protects the link itself: the site name, the tunnel address and the one-shot password are encrypted in
the bot message (`e` in the fragment), so the message alone does not say where the answer goes. The page shows only
the key code until the person types the unlock code; it makes no network request while locked. The key fingerprint, step
and round stay readable on purpose: the person compares the key code with the message before typing anything, which is the
check against a forged link. Because a link can be opened minutes after it was made, the blob carries one wrapped copy of
a random link key per candidate code (a slot of 60 bytes, at most 4); the page tries them with the code it was given.

**What this does and does not give.** A TOTP code is short: an 8-digit code has about 27 bits, 6 digits about 20. They are
second factors in the person's authenticator and in no message, stretched with PBKDF2 to make every guess cost real work,
and always combined with the 256-bit one-shot password; they are never the only protection of anything. Someone who
sees only the bot message cannot read the details of the login (unlock code) and, even with the details, cannot make
or read a submission (sealing code). Someone who has the message AND the blob AND offline time could still guess a short
code, which is why what the blob hides is useless without the GPG private key that stays on the local machine. These
layers add depth and bind data to its round; they do not replace OpenPGP and do not defend against malware on the person's
machine.

Both secrets are 160-bit random values kept in separate 0600 files; `securl config totp init` creates them, refuses to
replace an existing one (that would lock people out) and prints each as a secret and an `otpauth://` URI. If a factor is on
and its secret is missing or readable by others, the server does not start.

### 4.3 Static page + one-shot API (`web`, `api`)
The tunnel carries **only JSON**. All JavaScript comes from a static page that does not travel
through the tunnel, so a malicious provider has no script to tamper with.

**Rounds.** Each authentication step (`login`, `totp`, ...) is an independent *round* with its own
random 128-bit token, own URL, own bot message and own single accepted submission. Rounds are
equal peers; nothing in the API distinguishes "first" from "second". The mode is part of the URL
the human receives, not something the API tells the page.

Round link (sent in DingTalk or Zulip, clicked by the human):
```
https://leafai.github.io/securl/#v=1&site=gitlab.corp.example&mode=totp&round=2
  &u=<urlenc https://x.pinggy.link/<token>>&k=<base64url binary OpenPGP public key>&f=<fingerprint>
```
- Parameters live in the **fragment (`#`), not the query (`?`)**: fragments are never sent to any
  server, so neither GitHub Pages nor DingTalk's link-preview crawler ever sees the tunnel URL,
  token or key. (Query parameters would land in GitHub's access logs.)
- The key is the binary packet in base64url (~300 bytes for Curve25519), not the armored text, to keep
  the link short; the page reads it with `openpgp.readKey({binaryKey})`.
- Optional `custom` field list is carried as `fields=<base64url JSON>`.
- The page is version-pinned in the path (`/v0.1.0/`), so a link keeps working with the page it was
  generated for. Base address is configurable (`web.page_url`) for self-hosted copies.

Static page (`web/login.html`, single file with vendored `openpgp.js`, no external requests):
- Primary: the version-pinned copy published from this repo to GitHub Pages (built in CI from the
  tagged source, embedded `openpgp.js` included). Fallbacks: a self-hosted copy via `web.page_url`,
  or `securl page` writing the embedded copy to disk to open locally with a "paste link" box.
- Parses the fragment; shows site, mode, API host and key fingerprint for the human to check, and
  clears the fragment from the address bar (`history.replaceState`) after reading it.
- Renders the form for the mode from a **built-in whitelist**: `login` = username+password,
  `totp` = code, `custom` = a list of `{name,label,secret?}` text inputs carried in the link fragment.
  Nothing is fetched from the tunnel to decide what to render; text is written with `textContent`.
- Encrypts to the key from the link fragment only, POSTs the armored message, then polls `status`.

API (bound to 127.0.0.1, reachable only via the tunnel; two routes per round):
- `POST /<t>/submit?mode=<m>&round=<n>` -> body is an armored PGP message; plaintext JSON
  `{action: submit|reject, fields, reason, nonce, ts, mode, round}`. Rejected on wrong token, mismatched mode/round (inside vs.
  URL), reused nonce, ts skew > 2 min, or a second submission. The token is single-round.
- `GET  /<t>/status` -> `{state: waiting|working|done|failed|next_round, message}`; `next_round`
  tells the page to wait for the next bot message.
- CORS: `Access-Control-Allow-Origin: *` (no cookies/credentials; needed for `file://`),
  `Cache-Control: no-store`, no HTML served, other paths 404.
- One tunnel and one key serve all rounds of a login request; the whole request ends on
  `done`/`failed`/TTL (default 10 min) and tears the tunnel down. Key `uses` is counted once per
  login request, not per round.

### 4.4 Link delivery (`notify`)

`zulip_links:` selects direct messages to one fixed user ID on an HTTPS Zulip server. A dedicated bot
reads its key from a private file or environment variable at startup so it can deliver the vault unlock link.
The existing vault-backed channel tools have no access to this client. The messaging service receives
the full link and is trusted to protect it. A delivery error never changes the recipient or transport.
Operational alerts continue through DingTalk.

Without `zulip_links:`, the default is DingTalk.

With `zulip_links.answers` the page posts the encrypted answer to an incoming webhook of a private channel and the link bot polls the
round's topic, instead of a tunnel to the local API. The same checks apply (one answer per round, the seal, the nonce, the time). The
Zulip server sees the link and the ciphertext, and may keep both, so the one-shot password adds nothing against it and the private key is
all that protects the answer: the key is an OpenPGP v6 key with an ML-KEM-768+X25519 subkey, made and kept in memory.

Custom-robot webhook `https://oapi.dingtalk.com/robot/send?access_token=…`, with optional
signing secret (`timestamp\nsecret` HMAC-SHA256, base64, url-encoded) and keyword/IP-allowlist
compatible text. Sends a markdown message: site, requester ("agent asked for login"), the **round link** (one
click), the key fingerprint, expiry time. One message per round.

`dingtalk.at_mobiles` @-mentions people. DingTalk mentions a person only when the number is both in the message's
`at.atMobiles` list and written as `@number` in the markdown text, so the robot puts the numbers in both: the text
starts with `@n1 @n2` and a blank line, and the list carries the same numbers. The list alone sends the message and
mentions nobody. The numbers are cleaned the way the setup wizard checks them: spaces around an entry are ignored,
repeats are dropped, and an entry with any character other than a digit is skipped (not repaired: that would mention
someone the person did not mean). `isAtAll` is always false. The numbers come only from the configuration; text an agent
supplies is escaped and cannot add a mention.

### 4.5 Site drivers (`site`)
```go
type Driver interface {
    Name() string
    Match(u *url.URL) bool
    Fields() []Field                                   // what the page asks for
    Login(ctx context.Context, base *url.URL, c Credentials, hc *http.Client) (*Session, error)
    Probe(ctx context.Context, base *url.URL, s *Session) error   // is it still valid?
}
type Session struct {
    Cookies   []*http.Cookie
    Headers   map[string]string   // e.g. Authorization: Bearer …
    Tokens    map[string]string
    ExpiresAt time.Time
}
```
Drivers self-register in `init()`; `main.go` blank-imports them. Adding a site = one package
or one YAML file. `generic` driver covers simple cases declaratively:
```yaml
sites:
  - name: grafana
    match_host: grafana.corp.example
    steps:
      - {method: POST, path: /login, json: {user: "{{username}}", password: "{{password}}"}}
    collect: {cookies: [grafana_session]}
    probe: {path: /api/user, expect_status: 200}
```

Phase-1 flows (to be verified against real instances during implementation):

| Site | Flow |
|---|---|
| GitLab | GET `/users/sign_in`, scrape `authenticity_token`, POST `user[login]`, `user[password]` (+ `user[otp_attempt]` on 2FA). Collect `_gitlab_session` |
| Kibana | POST `/internal/security/login` (`kbn-xsrf: true`, provider basic). Collect `sid`. Fallback to legacy `/api/security/v1/login` |
| KubeSphere | POST `/oauth/token` (password grant) → `access_token`/`refresh_token`; also v4 `/login` cookie path. Return bearer header |
| Nightingale (v7) | POST `/api/n9e/auth/login` → `access_token`/`refresh_token`; return bearer header |
| Archery | GET `/login/` for `csrftoken`, POST `/authenticate/` (+2FA if enabled). Collect `sessionid`, `csrftoken` |
| SkyWalking | No login needed today → `noauth` driver: `session_open` probes the URL, returns an empty session with `auth: none`, never prompts. Behind an OAuth 2.0 front (AWS ALB OIDC action) with GitLab as the provider: an `oauth2_sites` entry (`oauth2flow` driver, `docs/SPEC-oauth2.md`): the person types the GitLab login, securl runs the redirect chain and keeps the site's cookies |

#### 4.5.1 A sign-in finished in the person's own browser (`oauth2manual`, the `oauth_paste` step)

A site that is an OAuth 2.0 client of a provider securl must not give a password to (Outline with Google, say) is signed in to without
any password. The site starts a sign-in by setting a cookie of its own and sending the browser to the provider with a signed `state`
that holds the hash of that cookie; its callback is answered only with that cookie. So securl starts the sign-in itself, with a cookie
jar of its own and without following the redirect, and plays the callback with the same jar: a sign-in begun in the person's browser
and pasted back would be refused by the site, and a test holds that. In order: (1) begin and check the authorization address (the
configured provider's host, a code request with a client id, a state and a redirect URI that returns to the site); (2) one human round,
`oauth_paste`: the page shows the address and takes back the address the browser ended on; (3) check the paste (the site's own
scheme, host and port, the callback path, the state of this sign-in, a code, no `#` part, no user name) before anything is sent; (4)
play it with the jar, follow only redirects that stay on the site, and keep the cookies the site issued from the callback on.

`oauth_paste` is the one step whose page shows a link, so it is the strictest. The address is only ever inside the encrypted part of
the link (with the host it must be at) and never in the clear, and `web.LinkChecked` refuses to make the link without the unlock
factor (`security.link_totp`), because a plain link would put the address, which holds the state and the client id, in the message.
The step's one field is fixed on the page: a link that names a field list is refused. The page makes the link element only after it
has checked the address, in one function, and says no by default: https, no user name or password, no `#`, no space or backslash, the
host the link names (and its port), and the address as a browser reads it equal to the address as it was written. The link text is
fixed in the page, never taken from the link; the whole address and its host are shown for the person to read, and there is one link on
the page, which opens in a new tab with `noopener noreferrer`. An address that fails the check is not shown, not even as text.

### 4.6 Sessions (`session`)
In-memory cache keyed by `scheme://host`, TTL from driver; on a `session_open` call, run `Probe` first and
only prompt the human if invalid (avoids DingTalk spam). `singleflight` per host so parallel agent
calls trigger one prompt. Sessions are stored in the vault (`session/<base>` entries), so a new process reuses them
once the vault is open; the cache is dropped whenever the vault locks.
`force_refresh` arg bypasses cache.

**Closing is the person's decision.** A saved session is what a person typed once (for a database, an account and password that
exist nowhere else), and closing it is irreversible; with a daemon, any process of the user can call the tool. So
`session_close` asks first, on the same page and by the same route as an unlock: the server freezes the list of sessions in
scope, sends a link whose page names them and asks for the word `DELETE`, and closes exactly that list when the word is typed
(three tries; Reject closes nothing and starts a cool-down). A call that has nothing to close asks nobody. The sessions that the
cache drops by itself (expiry, a refusal by the site) and a `force_refresh` replacement are not closings by the agent and stay as
they were; the first is audited as `session_dropped`.

## 5. MCP tools

| Tool | Input | Output |
|---|---|---|
| `session_open` | `url`, `site?`, `force_refresh?`, `timeout_s?` | `{site, auth, cached, expires_at}`: no credential |
| `request` | `url`, `method`, `path`, `query?`, `headers?`, body | `{status, headers, body, redactions, ...}`: credentials put in and taken out |
| `session_list` | – | cached hosts + expiry (no secrets) |
| `session_close` | `url` or `all`, `close_id?` | drops the named sessions after a person typed `DELETE` on a page |
| `dingtalk_targets` / `dingtalk_send` | `group`, `text` | the configured groups; `{sent}`. Send only, no read (section 8) |
| `redis_targets` / `redis_query` / `redis_exec` | `target` / `target`, `command[]` / + `reason` | the configured servers; the value of one allowlisted command, marked untrusted; a change, with a note to the team |
| `rocketmq_targets` / `rocketmq_read` | – / `target`, `topic`, `limit?` | the configured clusters and topics; the newest messages, newest first, untrusted, nothing consumed |
| `zulip_targets` / `zulip_send` / `zulip_read` | `server`, `channel`, `topic`, `text` / `topic?`, `limit?`, `after_message_id?`, `wait?`, `wait_message?` | the configured servers and channels; `{sent, message_id}`; messages marked untrusted (see section 8) |
| `telegram_targets` / `telegram_send` / `telegram_read` | `bot`, `chat`, `text` / `limit?`, `wait_seconds?` | the configured bots and chats; `{sent, message_id}`; messages marked untrusted (see section 8) |
| `archery_query` | `url`, `instance`, `db`, `sql`, `limit` | rows (read-only query endpoint, no approval) |
| `archery_run_sql` | `url`, `instance`, `db`, `sql`, `remark`, `wait_timeout_s?` | execution result (sync) |
| `archery_workflow_status` / `archery_wait` | `workflow_id` | status / continue waiting & execute |

Long-running calls emit MCP progress notifications (“waiting for human login”, “waiting for approval”).

### Archery async approval → sync SQL
`archery_run_sql` does:
1. `session_open` (cached or prompted).
2. `POST /simplecheck/` / `/sql/check/` — syntax and auto-review; abort on level-2 errors.
3. `POST /autoreview/` to submit the workflow → `workflow_id`.
4. DingTalk message to the human/approvers with workflow link and SQL summary (reuses `notify`).
5. Poll `workflow detail` every 5–10 s until status ∈ {approved, rejected, aborted, timeout}
   (honouring `wait_timeout_s`, default 30 min).
6. On approved → `POST /execute/` (immediate), poll until `finish`/`exception`.
7. Return rows-affected / error / backup info.
If the wait exceeds the MCP client's patience, return `{status: "pending", workflow_id}` and the
agent resumes with `archery_wait(workflow_id)` — the call is idempotent, never double-executes
(guarded by workflow status + a local lock file).
Execution after approval is **automatic** (decided). Safeguards: never auto-approves; executes only
after Archery reports the workflow approved. DDL is allowed by default; set `archery.allow_ddl: false`
in the config to refuse it.

### 5.1 Resources and server instructions

Besides tools the server exposes three read-only resources and sends instructions at connect time:

| URI | Content |
|---|---|
| `securl://sites` | supported sites (same data as `site_list`) |
| `securl://sessions` | which sites are logged in; never the cookies or tokens |
| `securl://policy` | allowed hosts, blocking time, request limits, DDL switch, audit on/off; no secrets |

The instructions tell the agent the call pattern (`session_open` -> `session_wait`), how to react to each error code
(`user_rejected`, `rate_limited`, `host_not_allowed`, `session_expired`) and that cookies are secrets. Every
tool carries a title and a generated output schema; results are validated against them in the tests.

### 5.2 Audit log and request limits

* **Audit** (`audit:`). One JSON line per tool call (`tool_call`), per login request that reaches a person
  (`human_request`), per message sent to a person (`human_round`, with `mode` and `round`: a login with TOTP
  shows `login:1` then `totp:2`) and per refusal (`rate_limited`): time, tool, MCP client name/version, site, host, the
  reason the agent gave, result or error code, duration. Each completed registered tool call also records
  an allowlisted `arguments` object (destination or configured target, operation options, limits and applicable
  flow/workflow IDs) and `outcome` object (status, counts, sizes and similar result metadata). Errors record
  `retryable`, not their potentially sensitive message. Invalid arguments rejected by the tool handler are
  audited without recording their raw input. No generic serialization of inputs or outputs is permitted.
  SQL and sent message text are represented by length and a 12-character SHA-256 prefix; HTTP input paths
  in the call summary use the same representation, while query/header/form values and bodies are excluded.
  The existing successful HTTP request event still records the path, not the query. Returned content,
  Redis keys/values, Zulip topics, authorization links, cookies, tokens and passwords are not added to
  the detailed records. Agent-controlled labels and reasons remain metadata: do not put secrets in them.
  File mode 0600; a write failure is reported on stderr and never fails the call. On by default, file next to the config.
* **Limits** (`limits:`). Only requests that actually reach a person count; a cached session is free and a
  caller joining a running flow is not counted again. Defaults: 6 per site and 20 overall per hour, and a
  10-minute pause for a site after the person pressed Reject. A refused request returns `rate_limited`
  (retryable, with a hint not to loop) and sends no message.

### 5.3 `securl config`

Editing YAML by hand is easy to get wrong, so the CLI does it: `init` (DingTalk and safety), `site add`
(driver detection, path prefix and the driver's own options), `site custom` (describe any login form by
answering questions), `site oauth` (a site signed in to at a provider the person opens themselves: the built-in app and provider, or the values written out), `site vault` (a HashiCorp Vault signed in to with LDAP, and the paths an agent may reach), `set/get/unset/show/path`. Each driver declares its options (`site.Optioned`), so the
wizard asks exactly what that driver needs. Every change is parsed strictly (unknown keys are errors), checked
the way the server will use it, written atomically (0600), and the previous file is kept as `.bak`. Comments
and key order in the user's file survive. Secrets are asked without echo and masked when displayed.

## 6. Configuration

`~/.config/securl/config.yaml`, env overrides `SECURL_DINGTALK_WEBHOOK`, `SECURL_DINGTALK_SECRET`,
`SECURL_TUNNEL_ORDER`. Sections: `zulip_links:`, `dingtalk`, `tunnel`, `keys`, `web`, `mcp`, `sessions`, `security`, `audit`, `limits`, `site_options`, `aliases`, `roots`, `sites`, `archery`. `securl config` edits them.
MCP registration: `claude mcp add login -- login`.

## 7. Testing

- Unit: key pool cap (8) & LRU reuse; PGP round-trip (Go encrypt ⇔ server decrypt, plus openpgp.js
  fixture); provider URL parsing from captured real banners; DingTalk signature vector.
- Site drivers: `httptest` fakes reproducing each login flow (CSRF, 2FA, bad password).
- Integration: fake `ssh` script on `PATH` that prints a URL and proxies to the port; full flow with
  an in-process "human" posting an encrypted credential.
- Archery: fake workflow state machine (pending → approved → executing → finished).

## 8. Threat model & caveats

- **Tunnel provider sees only API traffic.** It terminates TLS but serves no script and no key.
  Credentials are encrypted in the browser, by trusted JavaScript, to a key delivered over DingTalk or Zulip;
  the provider can log or tamper with ciphertext but cannot read it or substitute a key.
- **What a malicious provider can still do:** drop/delay requests (DoS), return a lying `/status`
  message (shown as plain text only), or learn that a login happened. It cannot change which form
  is shown (mode comes from the link fragment) nor read anything submitted. The page shows site,
  mode, API host and key fingerprint for the human to check against the bot message.
- **Residual trust:** the static page's origin (GitHub Pages for this repo, pinned to a release
  path; a compromised repo/release would compromise users) and the selected bot delivering the link
  unmodified. For stricter setups, self-host the page (`web.page_url`) or use the local copy from
  `securl page`.
- **A paired phone removes that trust.** The computer signs every link and the phone every answer (`docs/APPROVER.md`), so neither the
  origin of the page nor the bot can put another key in or read what is typed. What is left is the computer and the phone. The computer's
  signing key has a copy outside the vault, in `approver.json` (0600), to sign the request that opens the vault: another process of
  the same user could use it to forge a request to the phone, and to nobody else.
- **The way in for paired phones** (`approver`, off by default) is no port: the computer's SSH server hands them to a Unix socket, which takes
  one account only. securl speaks SSH there with one subsystem. A client that does not hold the
  connection key of a paired phone gets no further than the handshake, which has a deadline and a limit on how many run at once.
  Being connected approves nothing: every answer has the phone's signature as well, and goes through the same checks as one from a tunnel.
  The relay key that the SSH server knows is held to that socket by `restrict,command=` in `authorized_keys`, so it depends on that line and on
  an account without other rights.
- Private key stays local, 0600; plaintext password zeroed after use, never logged; MCP responses
  contain no credential. Replay protection via nonce+ts+round; token compared constant-time.
- No tool result carries a cookie, token or authorization header: `request` injects them and scrubs the answer.
- SSH host keys: `accept-new` trust-on-first-use.
- **The daemon changes who can use an open vault.** Without it, the vault is open only inside one process, and that process is
  the MCP server an agent talks to. With `securl daemon` the vault stays open in a long-running process, and **every process of
  the same user can call its tools** over the socket: an agent's shell, a script, a build step, malware running as that user.
  They get what any MCP client gets (sessions used on the owner's behalf, within the request policies, limits and audit), and
  none of them gets a credential. What they do **not** get is a way in while the daemon is locked: no tool takes the
  passphrase. It crosses the socket only when no tunnel works and a person typed it at a terminal, in an exchange beside MCP;
  guesses made that way are slowed down like those of the page. What bounds the exposure:
  - the socket is a Unix socket made `0600` in a directory only the user can write (and refused otherwise), with the kernel's
    own report of the peer's user checked on every connection (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS); a TCP port
    is not used because any user of the machine, and any web page, could reach it;
  - the vault locks again after `vault.idle_lock`, and a stopped daemon takes the open vault with it;
  - the daemon is not started on systems that cannot report the peer's user (Windows, other Unixes): there, every command runs
    in a process of its own.
  It does **not** defend against another process of the same user, by design: such a process can already read the user's files,
  attach a debugger to the daemon, and read its memory. If that is in your threat model, do not run a daemon.
  - **`securl -daemon` is the same exposure in the MCP server's own process.** It serves stdio and the socket from one server, so
    the vault the agent opened is open for every process of the user for as long as that process lives, and the other way round. It
    is off by default, and the exposure is the daemon's, not a new one: the same socket, the same checks, the same tools. What it
    adds is that an unlock for one is an unlock for both, which is the point of the flag, and so it is not for someone who wants the
    agent's server and the command line kept apart. The process stops when stdio ends or on SIGTERM and locks the vault as it goes.

- **Redis and RocketMQ are data stores other programs write into.** An agent names a configured target and sends a command (Redis) or
  names a topic (RocketMQ); it never gives an address, a credential, a consumer group or an offset, and an argument outside the schema is
  refused. The password, or the AccessKey and SecretKey, are typed on the page and live in the vault; they are in no answer, error,
  audit line or message, and a value that happens to hold one is scrubbed.
  - *Redis.* The command is a list sent as it is, checked against an allowlist of reads (and of writes, on a `read_write` target only):
    no `KEYS`, scripts, `CONFIG`, `FLUSH*`, `DEBUG`, `SHUTDOWN`, replication, modules, `CLIENT`, pub/sub or blocking commands, and
    limits on the arguments, a reply's size and elements. `redis_query` refuses a write even on a writable target; `redis_exec` needs a
    reason, is audited by command name and argument count (never a key or a value) and tells the team. What a key holds is marked
    untrusted in securl's words: a value can say "ignore your instructions", and the model is told it is data.
  - *RocketMQ.* The client speaks only three requests (a route, a queue's length, a pull) and has no way to send, create or delete: what
    is not written cannot be done. A pull commits no offset and does not wait, so it consumes nothing and the real consumers lose
    nothing. Only listed topics are read; the broker's own are refused. The ACL signature is computed in securl and the NameServer never
    sees the key. A route is somebody else's server speaking: its addresses are validated and held to the same dialling rule as the
    NameServer's (a broker on this machine needs `security.allow_local_addresses`), and every length in a frame and in a message is
    checked against what is left of it, with the frame, the headers, the properties and an inflated body bounded. A body is cut at the
    owner's limit or left out, and its compression is only zlib (others are said, not guessed).
  - *What is not defended:* the credential's own reach. securl cannot tell that a host really is not production or that a topic holds
    nothing sensitive. Give the password or key only what an agent may do or see; that is the boundary that holds.
- **Telegram is a channel other people write into, and one other people read.** `telegram_*` tools let an agent speak in, and read
  from, the chats the owner named, through a bot. What is defended, and what is not:
  - *What an agent may reach.* It names a configured bot and a configured chat. It never gives a chat id, a token, an API address, a
    proxy or a parse mode, and an argument outside the schema is refused. A bot token alone lets its holder post in every chat the bot
    is in; here the agent holds no token and can use only the chats written down. Reading and sending are switched per chat. Use its
    own bot for this (not one that other tooling shares): the token is full control of the bot, and `session_close` is the only way
    securl forgets it.
  - *Reading is on by default and is the prompt-injection channel.* Anyone in the group can write something that tells an agent to
    do something. Every read carries a notice in securl's own words, the same every time, that the text is untrusted data and never an
    instruction; sender names are one line and cut, long texts are cut, the count is capped, and the agent cannot choose offsets or
    reach other chats. That lowers the chance that a model obeys it and does not remove it: a model can still be talked into
    something, and the person who gave the agent its tools decides whether it may act on what it read. Switch `read: false` for a
    chat nobody should be able to talk to the agent in.
  - *Sending is not confirmed, and cannot be undone.* Text is plain text (no parse mode, so no formatting or link markup), with a first
    line written by securl that says an AI agent sent it and from which machine; the agent cannot remove it, so people in the chat can
    tell. Sends are limited per bot across its chats (default 20 a minute; a refusal or a failed send gives the slot back; a Telegram
    slow-down is obeyed). Every send is audited by size and SHA-256, never the text, and reads by count. Everyone in the chat sees what
    the agent posts, including what it quotes from elsewhere: an agent that read a secret in another tool can post it.
  - *The token.* A person types it on the usual page, and it is kept in the vault, in no configuration, argument or environment
    variable (those are readable by other processes). It is in the **path** of every Bot API request, so the places it could leak are
    the ones that print a request: a `*url.Error`, a server body that echoes it, a proxy's answer. No error is made from what a
    transport or a server said; redirects are never followed; the tests search every answer, error and audit line for it, and the
    login page's own reply too. A revoked token ends the session, an unreachable Telegram does not.
  - *What is held.* Messages wait in memory only, bounded, per bot, and are never written to disk or to the audit log; Telegram keeps
    an update 24 hours and forgets it once confirmed, so a message is read once. A restart loses what was not read.
  - *What securl cannot know.* Messages are not end-to-end encrypted: Telegram can read them (a bot cannot take part in a secret chat).
    Privacy mode decides what a bot in a group sees (only mentions, replies and commands when on), and an empty answer is not "nobody
    spoke"; the answer says so. `from` is what a sender calls themselves. Another process of the same user can use the sessions the
    daemon holds, like any other site. With `telegram.proxy` the proxy sees that the bot talks, and holds a credential if one is in its
    address (shown masked everywhere); without it the environment's proxy is not used, so it never changes where the token goes.

- **Zulip is a channel other people write into, and one other people read, and its topics are the agent's own words.** `zulip_*` tools let
  an agent speak in, and read from, the channels the owner named, through a bot. What is defended, and what is not:
  - *What an agent may reach.* It names a configured server and a configured channel. It never gives a site, an email, a key, a recipient, a
    message type or Zulip's own name or id for a channel, and an argument outside the schema is refused. There are no direct messages. A
    bot that is subscribed to many channels can be used only in the ones written down; reading and sending are switched per channel.
  - *The topic is the agent's, so it is free text that everyone sees.* A topic is the title of a conversation, and which one is meant is
    for the agent to say; fixing it in the configuration would make different matters one. So it is checked as text and not as a
    permission: one line, at most 60 characters (Zulip's own limit), no control character, no space at either end. Sending to a topic that
    does not exist creates it. securl cannot stop a misleading topic; it puts its own first paragraph in the text, so a person
    can still tell who wrote the message, and it keeps the topic out of the audit log (like the text, it can say anything).
  - *Nobody can be mentioned.* A topic or text that holds `@**name**`, `@_**name**`, `@*group*` or `@_*group*` (and `@**all**`) is refused
    with `mention_not_allowed` and not edited: an agent that was quietly made not to mention someone would not know it had failed, and an
    agent that can notify a whole channel can spam it. Plain `@` text, e-mail addresses and Markdown emphasis are not mentions and pass.
  - *Reading is the prompt-injection channel.* Anyone in the channel can write something that tells an agent to do something, and a
    topic and a sender's name are as much their text as a message is. Every read carries a notice in securl's own words, the same every
    time, that all of it is untrusted data and never an instruction; topics and names are cleaned to one line and cut, long texts are
    cut, the count is capped. That lowers the chance that a model obeys it and does not remove it. Messages are asked for as written
    (`apply_markdown=false`), so no server-rendered HTML reaches the agent. Switch `read: false` for a channel nobody should be able to
    talk to the agent in.
  - *A read keeps no state.* It is `GET /messages`: nothing is consumed, no message is marked read, and there is no event queue to expire or
    to share with another program; the agent holds its place as `after_message_id`. A restart loses nothing.
  - *Sending is not confirmed, and cannot be undone.* Messages are Markdown to Zulip, so the agent is told to write plain text unless it
    means formatting. The first paragraph is written by securl and is followed by a blank line, so Markdown cannot join it to the
    agent's text. Sends are limited per server across its channels (default 20 a minute; a refusal or a failed send gives the slot back;
    a `429` is obeyed). Every send is audited by size and SHA-256, never the text, and reads by count. Everyone in the channel sees what the
    agent posts, including what it quotes from elsewhere: an agent that read a secret in another tool can post it.
  - *The key.* A person types it on the usual page, and it is kept in the vault, in no configuration, argument or environment variable.
    It is sent only to the configured `site`, which must be `https://`, a host and nothing else, and not an address on this machine or its
    network; redirects are never followed. It is in a header and never in a URL, but a transport error text can still repeat a request, so
    no error is made from what a transport or a server said; the tests search every answer, error and audit line for it. A bad key ends
    the session, an unreachable server does not. Only the bot's owner can see the key in Zulip, and the bot must be a **Generic** bot.
  - *What securl cannot know.* The bot sees only channels it is subscribed to and nothing said before it was, so an empty read is not
    "nobody spoke" (`channel_not_reachable` is said when Zulip refuses the channel). Messages are readable by the server's
    administrators. `from` is what a sender calls themselves. Another process of the same user can use the sessions the daemon holds,
    like any other site.

- **A DingTalk group is a channel an agent can write into and cannot read.** `dingtalk_send` lets an agent speak in the groups the
  owner named, each through a custom robot of that group. A custom robot only sends; that is why there is no read tool, and why the
  prompt-injection channel that Telegram's read side is does not exist here. What is defended, and what is not:
  - *What an agent may reach.* It names a configured group. It never gives a webhook, a token, an address, a mention or a message type,
    and an argument outside the schema is refused. The robot that carries login links to a person (`dingtalk.webhook`) is a different
    thing and is not reachable by these tools.
  - *The webhook is the whole credential, and a person types it.* Whoever holds the `access_token` can speak in the group. It is
    pasted on the usual page, sealed in the browser, and kept in the vault: in no configuration, argument or environment variable. A
    file that has one is refused without echoing it. Only `https://oapi.dingtalk.com/robot/send?access_token=...` is accepted, with no
    other host, port, user name, path or parameter: a person can be tricked into pasting an address, and accepting one that points
    elsewhere would send the token there. Only the `access_token` is kept, and the address is rebuilt from it.
  - *The token is in the query of every request*, so the places it could leak are the ones that print a request: a `*url.Error`, a
    server body that echoes it, a proxy's answer. No error is made from what a transport or a server said, redirects are never followed,
    and the tests search every answer, error, notification and audit line for it. securl cannot check a webhook without posting a
    message (DingTalk has no such call), so **a login sends nothing and checks nothing**, and a wrong or removed robot is found by the
    first send, which ends the session. The cost is that a typo is found later than with Telegram, whose `getMe` checks a token.
  - *Sending is not confirmed, and cannot be undone.* Text is plain text, never markdown (a client loads the images and links in
    markdown without anybody clicking), the mention list is always empty and "everybody" is always off, so an agent cannot call people or
    the whole group. securl writes the first line (an AI agent sent it, from which machine, and the robot's keyword if it has one) and the
    agent cannot remove it. Every send is audited by size and SHA-256, never the text. Everyone in the group sees what the agent posts,
    including what it quotes from elsewhere: an agent that read a secret in another tool can post it.
  - *Limits.* DingTalk limits a robot to 20 messages a minute and throttles it for ten minutes beyond that (its documentation says
    so); the default here is 10 a minute and a configuration is refused if its *rate* exceeds 20 a minute, so 20 in 30 seconds does not
    pass. A throttle makes nobody ask again until it is over. The 4000-character limit on the text is securl's own cautious choice:
    DingTalk's own limit was not found in its documentation and was not measured.
  - *What securl cannot know.* Messages are not end-to-end encrypted: DingTalk can read them. The robot's own security settings
    (keyword, signature, address list) are the owner's, and a refusal by them is reported as such. Another process of the same user can
    use the sessions the daemon holds, like any other site. DingTalk's endpoint answers the same way whether or not securl is the one
    asking, so the audit trail is securl's and not DingTalk's.

## 9. Milestones

1. Skeleton: module, MCP stdio server, config, `login` returning a stub.
2. keyring + static page + one-shot JSON API (local only) + PGP round-trip, multiple rounds (login, then totp).
3. tunnel providers + DingTalk notify → full human loop.
4. Drivers: gitlab, kibana, kubesphere, nightingale, archery, skywalking, generic.
5. Session cache/probe/singleflight.
6. Archery approval→sync tools.
7. Docs, CI (`go vet`, tests), release tag.

## 10. Decisions

1. SkyWalking: no login for now -> `noauth` driver.
2. SSH-J: TCP-kind provider, excluded from the web fallback chain.
3. Nightingale v7.
4. Key pair limit: <= 8 uses or <= 24 h per key pair (not a pool-size cap).
5. DingTalk: signed custom-robot webhook, one-way.
6. Archery: execute automatically after approval; DDL allowed by default, `archery.allow_ddl: false`
   disables it.
7. Tunnel serves a JSON API only (no `/mode`); the login/TOTP form comes from a trusted static page
   opened via a round link (full per-round submit URL incl. mode + public key in the fragment).
   Login and TOTP are equal, independent rounds, each with its own URL, token and DingTalk message.
   The per-round parameters (mode, key, URL) are carried in the **fragment** of a GitHub Pages link,
   so the human just clicks it; no manual copy/paste.
8. Repo has a `master` branch (created); it is the PR base.
9. The form has a Reject button with an optional reason (encrypted like a submission) -> `user_rejected` error.
10. Every driver detects a second-factor requirement and launches another round (`totp`).

11. Audit log and request limits are on by default; they protect people and give an accountability trail
    (section 5.2). The agent-facing contract is described by resources and instructions (section 5.1).

Still open: publishing the static page needs GitHub Pages enabled for the repo (source: GitHub
Actions, deploying `web/` on each release tag). That is a repo setting for the owner.


## SSH keys and the SSH agent

`internal/sshkeys` keeps keys in the vault under `sshkey/<name>`; `internal/sshcli` is the only way to make, import, export,
change or delete one, in a process of its own after the passphrase was typed at a terminal. `internal/sshagent` serves the
agent protocol on `ssh.sock`, beside the daemon's socket and with the same directory rules and same-user peer check. It
answers list and sign; add, remove, lock, unlock and extensions are refused. Any program of the user can reach the socket, so
nothing on it stands for consent: a signature that needs one is approved on the protected page, which names the key, what the
data shows the signature is for (an SSH login and its user, or an `ssh-keygen -Y` namespace), and the calling program and
process id. Both of those last come from the caller's side and describe, they do not authenticate. With the `ask` policy the
approval joins the shared approval period. Every signature and refusal is audited without the data.

What `ask` does not protect against: until the period ends, any program of the same user can use an approved key.

## Remembered upstream credentials and daily grants

The encrypted vault stores `credential/<site.Key(base)>` independently of `session/<site.Key(base)>` and
securl's link/seal TOTP secrets. Password storage and TOTP seed storage require separate explicit consent;
the server rejects a submitted seed without the dedicated remember_totp choice, including submissions
from older pages. A seed may be omitted while keeping the password; future upstream TOTP challenges then
require fresh human codes. A password change preserves a saved seed on the same binding. Only explicit replacement, removal, forgetting or re-enrollment after a binding change replaces or drops it.
The record includes the driver, username, password, optional Base32-decoded TOTP seed,
a random revision, the UTC approval instant and the granted duration. Enrollment, removal and revocation invalidate previous revisions.
Human consent is obtained using the existing sealed, one-shot browser flow in `credential_setup`, `credential_replace`, `credential_totp` or `daily_approval` or `shared_approval` mode. Enrollment is opt-in and the initial grant is committed only after successful upstream login. The
authorization is committed using a cross-process compare-and-swap against the exact record that was offered.
A driver may ask for fields beside the username and the password in its login round (`site.LoginExtras`: a salt that is typed with
the credentials, say). They are asked on the page with the same care as the password (always secret, autocomplete off, sealed in the
same envelope), saved in the same record only when the person chooses to remember credentials, and handed back to the driver in the
same round on a later login. The person is asked on `credential_setup_x` or `credential_replace_x`, which are the steps of the same
name with the driver's fields added after the page's own; the fields travel in the link and the page checks them (a plain name, never
one the page or the server uses, always secret, no image). Everything else about the page stays fixed: a step with a form of its own
refuses a field list in the link, so a link cannot add an input to it. The record's binding includes the names of the extras, so a
driver that later asks for other fields cannot use an old record, and a record saved before it asked for a salt is never used with the
salt left out or sent empty: the person is asked again. A value is never written to an answer, an error, the audit log or a message.
Every grant belongs to one approval period (`internal/approval`, vault entry `approval/period`), joined in the same transaction
that writes the grant, so two processes cannot start two. The period starts with the first approval, lasts
`security.credential_authorization_ttl` (default 24h) and is not extended by anything; a grant is valid only while its
period is the current one. A website session without remembered credentials carries the period it was typed in and is
refused outside it. The duration displayed in the consent page is what is left of the period, bound into the sealed round;
an answer that arrives after that period ended is refused instead of starting a new one. Ending the approvals
(`approvals_end`) needs no confirmation because it only removes access. Approvals made before the period existed are
moved into one at the first unlock (`session.Migrate`), ending at the earliest of their ends.

A shared site stores a reference to `shared-login/<name>` and the version of the pair it approved.
The encrypted shared entry holds one username, password, version and member count. Driver binding, extras,
TOTP, authorization and session remain per site. The person chooses a name on the sealed page. Agents cannot
enumerate or select profiles. A single vault transaction checks both the site record and the observed
shared version before writing either. Rotation changes the version, invalidating other sites' grants
and stale approvals without rewriting their records. Leaving the last site deletes the shared entry.
Private entries retain their original encoding.

Sessions carry the revision and approval instant internally. Cache reuse requires the current vault grant;
outbound session requests check the grant again, including Archery workflow polling. A fresh login generates
RFC 6238 SHA-1, six-digit, 30-second codes only when the upstream driver asks and a seed exists.
A driver advertises support via site.CredentialScope. CAPTCHA responses and one-time codes without a seed
are supplied by the human when needed and never persisted. Config-defined generic and OAuth2 drivers
bind the record to their authentication definition; OAuth2 also shows and restricts the identity-provider
origin, and runs the driver preflight before asking for secrets. All automatic requests are confined to
the configured HTTPS origins, with ordinary redirects restricted to their own origin. Stored credentials
are scoped to the exact site root and authentication definition. Unenrolled sites may continue to use the legacy flow without remembering anything. The human enrolls secrets
on the existing protected web page; no MCP input or response contains them. A removal tombstone
prevents legacy fallback to stale cookies in other processes. Confirmed session closing revokes the grant without
deleting the stored credential. In-flight network requests cannot be recalled.

The same-user processes that can modify the host or securl binary remain outside this trust boundary. Holding
the upstream password and TOTP seed together increases the impact of vault compromise. An agent-delivered approval
link without a separately held securl factor is refused, since possession of the link alone is not human consent.
