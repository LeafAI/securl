# Operating guide

How to set securl up, check it before the first real use, and fix the usual problems.

## 0. The quick way

First make the vault, once: `securl vault init` asks for a passphrase of at least 16 characters (twice) and creates the
encrypted store for sessions and credentials. It also moves anything an earlier version left in plain files
(TOTP secrets, stored sessions, transport keys) into it. **There is no way to recover a forgotten passphrase.**

For [Zulip direct messages](#zulip-direct-messages), skip the DingTalk wizard.
`securl config init` asks for the DingTalk robot and the safety settings and can send a test message;
`securl config site add <url>` sets up one website. Everything below explains the same settings if you prefer
to edit `config.yaml` by hand. `securl config show` prints the file with secrets masked, and every `securl config`
change keeps the previous file as `config.yaml.bak`.

## 1. What you need

* The `securl` binary: `go install github.com/LeafAI/securl@latest` with Go 1.21 or newer (it fetches the Go 1.27.5 that securl needs, unless `GOTOOLCHAIN=local`), or, without Go, the nightly
  build (the README shows how to check the signature of `SHA256SUMS`, made with the release key in `keys/`, and the download against it), or the Docker image.
* An outbound `ssh` client and network access to at least one tunnel provider (or your own jump server).
* A dedicated Zulip bot for DMs or a DingTalk custom robot in a trusted group.
* Register the server with your MCP client, e.g. `claude mcp add securl -- securl`.

## 2. Choose where links go

### Zulip direct messages

1. Create a **Generic bot** in Zulip under personal settings → Bots. Use a separate bot from any
   `zulip:` channel tools.
2. Copy its API email and find the numeric ID of the person who will open the links in that Zulip organization.
   Check the ID carefully. The recipient gets every protected link from this securl instance.
3. Add this top-level block to `config.yaml` with your own values.

```yaml
zulip_links:
  site: https://yourorg.zulipchat.com
  email: securl-bot@yourorg.zulipchat.com
  user_id: 12345
  api_key_file: zulip-links.key
```

4. Store only the bot API key on one line in a private file beside `config.yaml`. On macOS or Linux,
   create it with `umask 077` and set `chmod 600 zulip-links.key`. An absolute path also works.
   Alternatively, omit `api_key_file` and supply `SECURL_ZULIP_LINK_API_KEY` to both the daemon and doctor.
   Keep the key out of YAML, chat, command arguments and source control.
5. Run `securl doctor` to check the local setup. Run `securl doctor -send` to send a harmless test
   and verify you receive it privately from the expected bot.
6. Run `securl vault migrate` in a terminal: it moves the key into the vault, reads it back and removes the file. Then restart the daemon
   and run `securl unlock`. To replace the key later, save the new one in the same file and do this step again: a file that is there goes
   before the vault. Until you do this step securl uses the file. (On Windows the key stays in the file.)

The link bot sends one DM per step, including vault unlock, approval, TOTP and session closure.
It takes priority over `dingtalk.webhook` and `security.link_via_agent`. With a missing or malformed key
the daemon runs and logs why, and each request that needs a link fails. A rejected send returns `notify_failed` without forwarding the link elsewhere.
Remove the entire `zulip_links:` block and restart to restore the previous route. Keep your DingTalk
webhook for Archery, database and Redis team notifications if you use those features.

**Where Zulip is reached only through a proxy:** `securl config set zulip_links.proxy http://127.0.0.1:1080` (http or socks5; it may hold
`user:password`, which is never shown), then restart the daemon. It carries links, answers and the requests to devices. The `HTTPS_PROXY` of
the environment is not used for them.

Treat this DM and the Zulip server as trusted. They receive the link including its fragment.
Check the bot, request origin, destination and key code before entering anything on the page.
Never reply with credentials in chat.

#### Answers through Zulip, without a tunnel

The page can leave the encrypted answer in a private channel, where the link bot reads it. Nothing has to stay connected.

1. Make a **private** channel, for example `securl-answers`, with no other people in it.
2. Under your own bots, add one of type **Incoming webhook**. No other type will do: its key is in every link, and only this type can
   send and not read.
3. Subscribe both bots to the channel: this one and the link bot.
4. Save the webhook bot's API key alone in `zulip-answers.key` beside `config.yaml` (`chmod 600`). `api_key_file` names another file.
   `securl vault migrate` moves this key into the vault too, so test first (the next step).
5. `securl config set zulip_links.answers.channel securl-answers`, then `securl doctor -send`, which posts a test message and reads it
   back. Then `securl vault migrate`, and restart the daemon.

- When the channel cannot be read, a tunnel is used, as without this.
- The result comes as a message: the page cannot ask how it ended. An answer that was wrong brings a new link.
- **Zulip keeps what it carries.** It has the link and the encrypted answer; what it does not have is the private key, which never leaves
  the memory of securl. The answers are therefore encrypted with ML-KEM-768 and X25519 together, and the data with AES-256-GCM. securl deletes an answer it has taken
  if the organization lets the bot do that, and logs when it does not.
- Whoever has a link can post to the channel until you make a new key for the webhook bot. securl takes only what opens for the round
  that is waiting.

### Devices

The Securl app answers requests in place of the page. It uses the Zulip link bot, so set that up first (above).

1. Make a **private** channel with nobody else in it, or use the one of `zulip_links.answers`, and subscribe the link bot to it.
2. Build the app (see `flutter/README.md`) and open it. The device needs a screen lock.
3. In a terminal, `securl device add --channel <channel>`. It asks for the vault passphrase and shows a code. Scan it in the app, compare the six
   digits on both screens, and answer `y`. The code holds the key of the bot: let nobody photograph it.
   An app on a computer has no camera to point at the screen: add `--text` and paste the text.
4. The daemon takes the change up at once when its vault is open. When it is idle, run `securl unlock` in a terminal first.

- **While a device is registered no link is sent**, whatever the configuration says, and a request that cannot be delivered fails.
- Adding and removing takes the passphrase in a terminal. A program cannot do it for you.
- **The app behind a proxy:** set it with the globe in the app. Each device has its own, because 127.0.0.1 is the device itself. It is kept
  with the keys of the device, and the code for pairing does not hold it.
- **A lost device:** `securl device remove <id>`, then make a new key for its bot in Zulip. With the usual single bot, save the new key in
  `zulip_links.api_key_file`, run `securl vault migrate`, restart the daemon, and pair your other devices again.
- Register two devices, so that losing one does not leave you with a terminal only.
- For critical environments give the app a bot and a channel of its own: `securl device add --channel <requests> --answers-channel <answers>
  --app-email <bot> --app-key-file <file>`. Both bots are subscribed to both channels. A lost device then costs only the app's key.
- A request is valid for `web.ttl`; afterwards the app shows it as missed. securl removes its messages where Zulip lets the bot do that.

### DingTalk robot

1. In the DingTalk group: *Group settings → Bots → Add bot → Custom*.
2. Choose a security setting: **signing secret** (recommended, put it in `dingtalk.secret`), or a **keyword**
   (put it in `dingtalk.keyword`), or an IP allow-list.
3. Put the webhook in `dingtalk.webhook` (or `SECURL_DINGTALK_WEBHOOK`).
   To @-mention people when a link is sent, list their phone numbers in `dingtalk.at_mobiles` (digits only, for example
   `securl config set dingtalk.at_mobiles 13800000001,13900000002`). Each message then starts with `@number` for every
   one of them: DingTalk needs the number in the text as well as in the mention list. A number with anything but digits
   in it is skipped, so check the first message: `securl doctor -send` mentions them too.
4. Check: `securl doctor -send` should post a test message. DingTalk rejects it with an `errcode` if the keyword,
   signature or IP rule does not match; the error is printed.

### No robot: the link goes to the agent

Without either delivery bot, login ends in `notify_failed` by default. To receive links through the agent, run

```
securl config set security.link_via_agent true
```

Then `session_open` and `vault_unlock` return the link in a `pending` answer (`link`, `key_code`, `instruction`), and the agent
shows it to you. Nothing else changes: the link is still one-shot, still goes through the tunnel, and the page, the key code
and the two optional TOTP factors work as before. A configured link bot always wins, so adding a robot later needs no other change.
`securl doctor` says which route is in use.

What you give up, and what to do about it:

- **A message securl wrote is no longer in front of you.** With a robot, you read "AI agent requests a login to X, for this
  reason" in a message the agent cannot edit. Now the agent hands you the link and says what it likes about it; securl cannot
  check that. Open the link only for a login **you** asked for, read the host and the step the page shows, and compare the key
  code the agent gave with the one on the page. If they differ, type nothing.
- **The link is in the conversation.** It can end up in the agent's transcript and logs. It stays one-shot (it dies after one
  round), and with `security.link_totp` on it is encrypted and useless without your code. The credential is never in the
  conversation either way.
- **Prefer a second factor.** This mode does not require one, but `security.link_totp` and `security.seal_totp` make a leaked link
  useless. Use them whenever the credentials are not for a throwaway system.
- It is meant for a machine you control. For a shared setup, use the robot.

The robot is one-way: it only posts links. Everyone in the group can see them, so use a group of the people who
may log in. Anyone who opens a link still has to type credentials and match the key code.

## 3. Tunnel

The login API runs on 127.0.0.1 and is exposed through `ssh -R`. Order and extra servers are in `tunnel:`.

* `securl doctor -tunnel` starts each provider and fetches a page through it. Free providers come and go; use the
  ones that pass from **your** network, and put them first in `tunnel.order`.
* **Where the providers are blocked,** set a proxy: `securl config set tunnel.proxy http://127.0.0.1:1080` (http or socks5) and restart the
  daemon. The ssh connections of the built-in providers and the check of a tunnel go through it; a custom `command` is run as it is
  written. The page opens the link's address itself, so the browser of the person may need the proxy too.
* A provider that fails, or whose address carries nothing, is tried after the others for ten minutes.
* A server of your own is the most reliable option (`tunnel.providers`, see the README).
* `ssh-j` forwards raw TCP only and is never used for the web API.
* Tunnels are **one-shot**. Each is checked from outside before its link is sent (a provider's 502 "no tunnel" is
  caught and the tunnel replaced, the person never sees it) and is closed, with every process it started, as soon as
  the login ends, whatever the outcome. After a login there should be no `ssh -R` of securl left:
  `ps ax | grep 'ssh .*-R'`. The audit log says which provider carried each link
  (`grep '"event":"tunnel"' audit.jsonl`).
* If the tunnel drops while someone is typing, a new tunnel is started and a **replacement link** is sent
  (up to twice). The old link stops working. A free provider can also drop the public name while `ssh` keeps running, so
  a tunnel is checked every 20 seconds while a person has not answered, and replaced after two misses in a row. The
  replacement message is marked so that it cannot be mistaken for the first: its title and its first line say
  **REPLACEMENT LINK**, and that the earlier link no longer works. Use the newest message in the chat.

## 4. The static login page

* Default: `https://leafai.github.io/securl/` (published from `master`). It contains no secrets and does no
  network calls until a link is opened.
* To verify the hosted copy: compare `https://leafai.github.io/securl/SHA256SUMS` with the sums printed by
  `securl page`.
* To avoid trusting the hosted copy: `securl page ./securl-page`, open `index.html`, or set
  `web.page_url: file:///.../securl-page/index.html`. (An https hosted page refuses http tunnels; a local file
  allows them.)
* Every login shows a **key code** on the page and in the bot message. The human must compare them before
  Submit is enabled.

## 4a. From the command line

The tools can be run without an agent: `securl session open --url https://gitlab.corp.example`, `securl db query --target
gm-dev-pg --sql "select 1"`. See README, "From the command line", for the flags and exit codes.

- The commands use the running daemon (below), which keeps the vault open between them. The first one after the daemon started asks for the
  vault passphrase in the terminal (no echo).
- In a script, with no terminal, a command never reads the passphrase from standard input, an argument or the environment:
  that would put it in a shell history or a process listing, which the vault is built to avoid. Unlock the daemon in a terminal first.
- A link for the person goes to standard error (with `security.link_via_agent`), the answer to standard output: pipe the
  answer into `jq` and the link still reaches the terminal.

### The daemon

`securl daemon` keeps one server running, with its vault, and the commands of section 4a and every MCP client share it. Run it in a terminal
you leave open, under `tmux`, or from your login items: it needs no terminal of its own.

```
securl daemon                       # starts locked; logs to standard error
securl daemon status                # running or not, and whether its vault is open
securl unlock                       # open its vault now: type the passphrase here
securl session open --url ...       # or: the first command that needs the vault asks for it, here in the terminal
securl --no-daemon site list        # run one command alone, even with a daemon running
```

- It listens on a Unix socket: `$XDG_RUNTIME_DIR/securl/d.sock`, or `/tmp/securl-<uid>/d.sock` where there is none
  (`daemon.socket` sets it; a path over about 100 bytes is refused). The file is `0600` and its directory must be yours and
  not writable by others; the daemon checks the user on the other end of every connection.
- **Set `vault.idle_lock`** (`securl config set vault.idle_lock 30m`). An unlocked daemon lets every process of your user use
  your sessions, until it locks. With the default (never) it stays open until you stop it. When the time is over a timer wipes the
  credentials and the vault's key from the daemon, also when nobody asks for anything.
- **The first unlock after each start needs a terminal.** Until then the daemon sends nothing, so a link that asks for the passphrase then
  is not from securl. An agent that asks gets `unlock_in_terminal`. Over SSH, `ssh -t <host> securl unlock` is a terminal.
- After the vault has locked itself, `securl unlock` in a terminal opens it again, and a command or an agent without one can send you a
  link (DingTalk, Zulip or `security.link_via_agent`). The daemon keeps the bots' keys and the unlock code's secret for that, so with
  `security.link_totp` this link is protected by the code as well.
- The passphrase goes over the socket in an exchange of its own that no tool offers, under the same limit on wrong ones as the page.
  `securl unlock --terminal` refuses to go on without a terminal. There is no `securl lock`:
  stopping the daemon (or `vault.idle_lock`) locks it, and a command that could lock it would let anything that reaches
  the socket take away the vault someone has just opened.
- One daemon per socket: a second `securl daemon` refuses to start. A socket left by a daemon that crashed is replaced.
- Stop it with Ctrl-C or `SIGTERM`: it locks the vault and removes the socket. A command that is talking to it when it stops
  ends with an error and is not run again by itself, since it may already have done what it was asked.
- Not available on Windows, nor on systems that cannot report who is on the other end of a socket: commands and the MCP server run
  alone there, and the vault is opened by link.
- **An MCP client uses the daemon too.** `securl` (or `securl serve`), as the client starts it, passes standard input and output on to the
  daemon. Without a daemon it ends with an error; when the daemon stops it ends as well, and the client starts it again.
- **One process for both:** `securl -daemon` (or `securl serve -daemon`) serves the MCP client's stdio **and** is the daemon, which is what
  the Docker image runs. It is off by default. It ends when its stdio ends (the client stopped it) or on `SIGTERM`, and then removes the
  socket and locks the vault. It refuses to start while another daemon is listening on the socket, so do not use it beside the login agent.
- **Where the socket is, and how a command finds it.** The daemon, `securl -daemon` and every command of the command line work the
  path out with the same rule: `daemon.socket` if the configuration sets it, else `$XDG_RUNTIME_DIR/securl/d.sock` if that is set (a
  Linux session with systemd), else `/tmp/securl-<uid>/d.sock` (the default on a Mac, which has no `XDG_RUNTIME_DIR`: for uid 501,
  `/tmp/securl-501/d.sock`). So a command finds the socket by itself as long as it reads the **same configuration file** and sees the
  **same `XDG_RUNTIME_DIR`** as the process that made it. It stops finding it when they differ: a server started with
  `securl -daemon -config /other.yaml` that sets `daemon.socket` is not found by a command that reads the default file (give the
  command the same `-config`), and a daemon started by launchd or systemd can have an environment that your terminal does not. `securl
  daemon status [-config file]` says which path it looked at and whether anything answers there; `securl -daemon` writes the path it
  listens on to standard error when it starts (`also listening on <path>`).

### macOS installer package and the login agent

`securl_macos.pkg` (see the README for the commands, and for why macOS stops its first opening) installs the one file
`/usr/local/bin/securl`, universal, and starts the daemon for the person who ran the Installer.

**The agent is the machine's.** The package's last step runs as root, which is what writing `/Library/LaunchAgents` needs. It runs
`securl daemon install -uid <uid>`, which writes one plist there, `com.leafai.securl.plist`, and loads it into the login session of that
user now. launchd then runs it for **every user at graphical login, as that user**: each user has their own daemon, with their own
configuration, vault and socket, and a user's daemon checks that whoever calls it is that user. The uid is the owner of `/dev/console`;
root, the login window, a service account (`_xxx`) and a name that is not an account are refused, and root's own session is never used,
because a daemon there would run as root and serve root's files. With nobody at the console the agent is put in place without `-uid`
and starts at each user's next login. If it fails the package is still installed (the script exits 0), prints the reason that
`securl daemon install` gave, and says to run the same command by hand.

```
sudo securl daemon install [-uid N]   # writes /Library/LaunchAgents/com.leafai.securl.plist; with -uid also loads it into that user's session now
securl daemon status                  # running or not, the vault, and whether the login agent is installed and loaded
sudo securl daemon uninstall          # removes the plist and stops the daemon of the user it is given with -uid
```

- It needs root, because the agent is for every user. As an ordinary user, `install` says so and what to run; nothing is written.
- The plist names **no user and no path under anyone's home**: it is one file for everybody, and launchd expands neither `~` nor
  `$HOME` in it. It runs `/usr/local/bin/securl daemon -log default` by an absolute path, with no shell and nothing secret in it or in
  its environment. `-log default` makes the daemon open `~/Library/Logs/securl-daemon.log` of the user it runs as (mode 0600), and copy it to the unified log through
  `/usr/bin/logger`; its
  configuration is found from that user's own `HOME`. launchd starts it again whatever the way it stopped, and not more than
  once in 30 seconds. A daemon that is killed (`kill` or `pkill`) stops in order, exits 0, and is started again by launchd, **locked**:
  `securl unlock` opens it. To stop it for good, take the agent out of launchd with `sudo securl daemon uninstall` (that is `bootout`:
  launchd does not start what it no longer has); `launchctl bootout gui/$(id -u)/com.leafai.securl` does it for you alone, until your next login.
- Every Mac this is installed on gets a daemon for every user who logs in. Each starts **locked**: `securl unlock` opens it. Without
  `vault.idle_lock` an unlocked daemon stays open until it stops, which is why it is the setting to look at first.
- The package does not ask for the passphrase and no script of it ever sees one: the daemon is running and empty, and the vault is
  made and opened by you, by `securl vault init` and by a link.
- Upgrading: install the new package. It replaces the file **and restarts the running daemon** with it: the installer takes the
  loaded agent out and loads it again, and waits while launchd is still tidying up the old process (`launchctl bootout` returns before it
  has exited, and a `bootstrap` in that moment fails with "Input/output error"; it is tried again for about ten seconds). The new daemon
  starts **locked**. A daemon that was started by something else, or that the installer could not restart, keeps running the old code
  until `launchctl kickstart -k gui/$(id -u)/com.leafai.securl` or a login; a command then prints "the daemon is version X and this
  command is Y".
- When the daemon is not running after the installer (`securl daemon status` says `not running`, or `installed, not loaded for you
  yet`): the installer still installed the file. What it did and why it could not start the daemon is in its own log,
  `grep postinstall /var/log/install.log | tail`; `sudo securl daemon install` starts it, or a login does. The daemon's log is
  `~/Library/Logs/securl-daemon.log`.
- An older `securl` earlier on `PATH` (a `go install` copy in `~/go/bin`) is the usual reason that a command behaves like the old
  version after an install: `command -v securl`.
- Not signed, not notarised: see the README.

## 5. Configure each site

Use `securl doctor -site <url>` for every site before the first login. It needs no credentials, applies your
`aliases`, `roots` and `allowed_hosts` exactly like the tools do, and tells you what the driver will do.

| Site | Driver | Config you may need |
|---|---|---|
| GitLab 16.8 (LDAP + TOTP) | `gitlab` | usually none. The LDAP tab is used automatically. `site_options.gitlab.login_method: standard` for local accounts; `ldap_provider` if the form posts somewhere other than `ldapmain`. |
| Jenkins 2.226 | `jenkins` | `roots:` if Jenkins is under a context path (e.g. `/jenkins`). Returns the session cookie and the `Jenkins-Crumb` header. |
| KubeSphere 3.4.1 (LDAP) | `kubesphere` | usually none (the LDAP provider is discovered). `site_options.kubesphere.identity_provider: <name>` if discovery fails, `local` for built-in accounts. |
| Nightingale v7 | `nightingale` | none. A captcha, if enabled, appears in the login step. |
| Kibana | `kibana` | `roots:` for `server.basePath`. The login provider is discovered. |
| Archery 1.12.0 | `archery` | `archery.default_group` (resource group name); `roots:` if under a path. |
| SkyWalking (no login) | `skywalking` | none. |
| Any site behind an OAuth 2.0 front with GitLab as the identity provider (an AWS ALB `authenticate-oidc` action, oauth2-proxy), e.g. SkyWalking | `oauth2_sites:` entry | `idp.url` (the GitLab address) is required and is the only host a GitLab password is ever sent to. See below. |
| A site whose sign-in is an OAuth 2.0 authorization-code flow at any provider (Google, GitHub, a company's single sign-on), e.g. Outline | `oauth2_manual_sites:` entry | `idp.host` (the provider's host) is required and is the only host a person is ever asked to open. Needs `security.link_totp`. See below. |
| HashiCorp Vault, signed in to with a person's LDAP account (dev, test or staging) | `vault_sites:` entry | `allowed_paths` (the mounts an agent may reach) is required, and read-only unless you turn writes on. See below. |

### Sites behind GitLab sign-in (`oauth2_sites`)

Some sites have no login of their own: a front (an AWS Application Load Balancer with an OIDC action, or a proxy) sends an
anonymous browser to GitLab, redeems the code GitLab sends back, and issues its own session cookies. Describe such a site:

    oauth2_sites:
      - name: skywalking              # a built-in driver of the same name is replaced
        match_host: skywalking        # or aliases:
        idp: {type: gitlab, url: https://gitlab.corp.example}

Run `securl doctor -site https://skywalking.corp.example` first: it asks the site anonymously where it sends a login and says
whether that is the configured GitLab (names and hosts only, never a value). A site that redirects anywhere else is refused
before anybody is asked.

What happens at `session_open`: the person receives one message and types their **GitLab username and password** (and the
one-time code, if GitLab asks for one) on the usual sealed page; the labels name the GitLab host. securl signs in to GitLab, then
runs the whole redirect chain itself in one go, so the state, nonce and code are fresh, and keeps only the **site's** cookies and
their expiry. The GitLab password and GitLab's own cookie are not kept; securl does not sign out of GitLab. When the ALB session
ends the agent gets `session_expired` and a person signs in again.

- GitLab's first-time "Authorize application" page is approved by securl once (the message says so) when the form matches the
  request it just made. `on_consent: fail` stops instead and asks the person to approve it once in a browser.
- Second factors other than TOTP (WebAuthn, passkeys, e-mail) are not supported, as for the `gitlab` driver.
- With `security.link_via_agent` the agent relays the link to securl's own page, as for every driver; it never sees a GitLab URL.
- `security.allowed_hosts`, when set, must list the GitLab host too.

Host names rarely contain the product name, so add `aliases:` (`es.corp.example: kibana`) and, to limit what the
agent may target, `security.allowed_hosts`.

### Vault, signed in to with LDAP (`vault_sites`)

An agent can read secrets from a HashiCorp Vault through the `request` tool, signed in with a person's own LDAP account. This is the one
kind of site that hands secrets to an agent on purpose, so what an agent may ask for is decided by you, in front of Vault's own policy,
and not by the agent:

    vault_sites:
      - name: vault-dev
        match_host: vault.dev.corp.example      # this host only; nothing is recognised by its name
        environment: dev                        # dev | test | staging (production is refused)
        allowed_paths: [secret/data/app, secret/metadata/app]   # required; on path boundaries, nothing else is reachable
        # auth_mount: ldap                      # where the LDAP method is enabled (default ldap)
        # namespace: team-a                     # Vault Enterprise: securl sends it; an agent cannot choose one
        # allow_writes: true                    # off by default: an agent can only read (GET, HEAD, OPTIONS)
        # allow_dynamic_credentials: true       # needed to list an engine that makes a credential on a read (database/creds, aws/creds)
        # max_session: 8h                       # the most securl keeps a session (default 8h, at most 24h); Vault's own lease may be 32 days

`securl config site vault` asks for the address, the name, the environment and the paths, and writes only what you chose. For a script:
`securl config site vault --url https://vault.dev.corp.example --name vault-dev --environment dev --paths secret/data/app,secret/metadata/app`
(`--allow-writes --yes-allow-writes` to let an agent change secrets in those paths).

What happens. A person types the LDAP user name and password on the usual page (saved only if they choose Remember credentials, as for any
site). securl signs in with `PUT /v1/auth/<mount>/login/<user>`, keeps the token in memory in the session's `X-Vault-Token` header, and
removes it from every answer, including `auth/token/lookup-self`, which returns the token's own value. The session lasts as long as the
shorter of Vault's lease for the token and `max_session`. An empty password is never sent (some directories take it for an anonymous
bind), a wrong one is tried once, and a login that asks for MFA is refused with a clear message (not supported).

What an agent may do, decided before a request is sent (a refused request never reaches Vault, and a followed redirect is judged again at
each hop):

- only paths under `allowed_paths`, on segment boundaries (`secret/data/app` is not `secret/data/application`), and a path with `..`, `//`
  or an escape is refused;
- `auth/`, `sys/`, `identity/` and `cubbyhole/` are **never** reachable, whatever is listed: `auth/token/create` would put a new token in an
  answer where nothing knows to scrub it. Two read-only exceptions need no entry: `sys/health` and `auth/token/lookup-self`;
- reads only (`GET`, `HEAD`, `OPTIONS`; list with `?list=true`) unless `allow_writes` is on, and then still only inside the list;
- no `X-Vault-*` header and no `wrap-ttl`, `wrap-format` or `namespace` query parameter: they make Vault wrap an answer in a token, or act as
  another namespace.

A secrets engine that makes a new credential on every read (`database/creds`, `aws/creds`, `ssh/creds`, `pki/issue`, `transit`) is refused
in the list unless you also set `allow_dynamic_credentials: true`.

The environment is a label that stops a slip of the pen: securl cannot tell whether a host is really production. What an account can do
in Vault, its policy, is the boundary that holds: give the account only what an agent may read.

When a person confirms closing the session (`session_close`), securl first ends the token at Vault (`auth/token/revoke-self`), so a token
that was copied stops working at once. If Vault cannot be reached, or refuses, the session is still closed here, the audit log has
`session_revoke_failed`, and the answer names the session in `not_revoked`: that token is good until `max_session` or Vault's own lease
ends it. A rejected confirmation ends nothing.

Not supported yet: OIDC, userpass, AppRole and MFA logins.

### Sites that sign in at a provider you open yourself (`oauth2_manual_sites`)

Some sites sign you in with a provider that securl must never give a password to (Google, GitHub, a company's single sign-on), and
that will not let a program fill in its form. Outline with Google is one. For these, securl does the part that only it can do and
you do the part that only you can. Add one with questions, no YAML:

    securl config site oauth https://docs.corp.example

It asks the application, the provider and a name. securl knows these, and each value of the table was checked against the
application's source or a live site; nothing is in it that was not:

| App | Provider | Start | Callback | Provider's host |
|---|---|---|---|---|
| `outline` | `google` | `/auth/google` | `/auth/google.callback` | `accounts.google.com` |
| `outline` | `discord` | `/auth/discord` | `/auth/discord.callback` | `discord.com` |

An app also gives how a session is checked: for `outline` that is `POST /api/auth.info`, which answers who the session is, is a read, and
needs no CSRF token. In the file a site that names them is just this, and the table fills in the rest:

    oauth2_manual_sites:
      - name: docs
        match_host: docs.corp.example        # or aliases:
        app: outline
        provider: google

Only what you chose is written: the table's values are not copied into your file, so a value that is corrected in a later securl is
corrected for you. What you write beats the table, field by field, and what you leave out is filled in:

    oauth2_manual_sites:
      - name: docs
        match_host: docs.corp.example
        app: outline
        provider: google
        probe: {path: /api/documents.info}     # yours; the method and the status still come from the app

A provider or an app that is not built in is a site you write out, and `securl config site oauth` asks for each value: Slack and Azure
(their hosts depend on the library and on your tenant) and GitHub (its source was not read) are not in the table, and an OIDC provider is
your deployment's own, so give its host. A site written out has no `app`:

    oauth2_manual_sites:
      - name: wiki
        match_host: wiki.corp.example
        start_path: /auth/oidc               # where the site starts a sign-in (default /)
        idp:
          host: sso.corp.example             # the only host you are ever asked to open
        # callback_path: /auth/oidc.callback   # hold the site to the callback path you know (default: what its own request names)
        probe: {path: /api/auth.info, method: POST, expect_status: 200}   # how a session is checked (default: GET /, any 2xx)

**What `request` can do with Outline.** securl sends the session cookie, and Outline accepts it for what it calls a read (`auth.info`,
`documents.info`, `documents.list`, `documents.search` and the like). A write with cookie authentication also needs a CSRF token: the
`x-csrf-token` header must hold a copy of the value of the `__Host-csrfToken` cookie (`csrfToken` over http). The value is only in a
`Set-Cookie` answer, which an agent is never shown, so the agent cannot send it; securl does, for a site that names the app `outline`.
On each `POST`, `PUT`, `PATCH` or `DELETE` it reads the cookie from the session at that moment (Outline renews it, and clears it when
you sign in or out), puts it in the header, and scrubs it from the answer. If the session has no such cookie yet it asks `/` once, which
is where Outline issues it. A `GET` carries none, and an agent cannot send the header. The audit log says a request carried a token
(`csrf`), never the token. For a site with no built-in app, or one that names its token differently, write the rule yourself:

    oauth2_manual_sites:
      - name: wiki
        # ...
        csrf: {header: x-xsrf-token, cookies: [XSRF-TOKEN], prime: /}   # header, the cookies to read it from (first that applies), a page that issues it

Run `securl doctor -site` to see which values are the built-in app's and which are yours (`csrf.header`, `csrf.cookies`, `csrf.prime`).
This is checked against Outline's source and a fake; it has not been run against a live Outline.

Run `securl doctor -site https://docs.corp.example` first: for a site that names an app it says which values the built-in app gave and
which are written by the owner, and then it starts a sign-in, asks nobody and plays no callback, and says whether the
site sends you to the provider you configured, what cookies it sets and which parameters the request carries (names only, never a
value).

What happens at `session_open`, and why it has to be in this order. The site is the OAuth client, and when it starts a sign-in it
sets a cookie of its own (a CSRF nonce) and sends the browser to the provider with a signed `state` that holds the hash of that
cookie. When the provider sends the browser back, the site answers the callback only if the cookie that comes with it is the one the
`state` was made for. So the sign-in has to be started by whoever plays the callback:

1. securl **starts the sign-in itself**, with a cookie jar of its own, and does not follow the redirect. It checks the address the
   site sent the browser to (the provider you configured, a request for a code, a return to the site) and shows nothing that fails
   the check.
2. You get the usual link, which needs the unlock code (`security.link_totp` must be on: without it the address would be in the
   message in the clear, and securl does not make the link). The page shows the whole address and its host, and one link that opens
   it in a new tab. Read the address; open it in **your own browser** and sign in there.
3. The provider sends your browser to the site's callback address. That page may not open, and does not need to: copy the address
   from the address bar and paste it into the box on the page. It is sealed like a password.
4. securl checks it before it sends anything (the site, the callback path, the `state` of this sign-in, a code, no `#` part) and only
   then plays it with the same jar, follows the redirects that stay on the site, and keeps the site's cookies and their expiry.

No password is typed into securl and none is kept, so there is nothing to remember: when the site's session ends the agent gets
`session_expired` and you sign in again. A sign-in that was started in your browser and pasted back here cannot work, because the
site's cookie is in your browser's jar, not securl's. Only the authorization-code flow is supported: a provider that answers with a
token after a `#` (the implicit flow) has nothing for securl to play, since a browser never sends that part to anyone. `idp.host` is
checked against `security.allowed_hosts` when that is set, and the provider is always reached over https: the page shows a link for https only, so there is no switch for plain http.

Page version 4 is required for the `oauth_paste` step, which is the first step whose page shows a link, and so the strictest: the
address comes only from the encrypted part of the link, and the page shows it, and makes the link, only if it is https, has no user
name or password and no `#`, and is at exactly the host the link names; otherwise it says why and shows nothing to submit. Publish the
page alongside the binary: a hosted copy that is older than the binary refuses the link.

### The two TOTP factors (optional)

Two time-based codes, from your authenticator, add layers around the credential. Both are off by default.

```
securl config totp init           # make both secrets, show them (and their otpauth:// URIs), switch both on
securl config totp init link      # just the unlock factor (or: seal)
securl config totp code           # print the current codes (valid for ...), for an authenticator that cannot do the period
securl config totp status         # what is on, with settings; never a secret or a code
securl config totp off link       # switch off, keep the secret (so your authenticator entry stays valid);  on link  to switch back
```

* **Unlock code** (`security.link_totp`): the protected link hides the site, the tunnel address and the one-shot password; the
  page asks for this code before it shows anything. The default period is **10 minutes**, the longest 1Password supports
  (600 s); 1Password also supports the default of 8 digits. A longer period works in `config.yaml`, but many authenticators ignore a custom period: use `totp code`.
* **Sealing code** (`security.seal_totp`, 30 s): the page asks for this code too and seals what you type with it.
* Register each secret in your authenticator when `totp init` shows it; it is not shown again.
* If a factor is on and its secret file is missing or readable by others, **the server will not start** (`securl doctor`
  says which). A person who has lost an authenticator entry: delete the secret file and run `totp init` again.
* The unlock period must also fit the link's life: a link can touch at most 4 windows of it (more cannot be carried). With
  the default `web.ttl` of 10 minutes that means a period of **200 seconds or longer**; a shorter one is refused at start-up
  and by `securl doctor`. A longer `web.ttl` needs a proportionally longer period.

### Audit log and request limits

* `audit.jsonl` (next to the config; 0600) gets one JSON line per tool call, per request that reached a person and
  per refusal. It records who (MCP client name), which host, the reason the agent gave and the result.
  The `tool_call` event also includes allowlisted `arguments` and `outcome` metadata: operation options,
  target names, flow/workflow IDs, limits, result counts and sizes, and `retryable` on errors.
  Raw SQL and sent messages are represented by lengths and short hashes; HTTP bodies, header/query/form
  values, Redis keys/values, message contents, tokens, passwords, and authorization links are excluded.
  Do not put secrets in free-text reasons or target names. Malformed arguments rejected by the registered
  tool handler are logged with the error code only, not the submitted data.
  For example, inspect completed calls using `jq -c 'select(.event == "tool_call")' audit.jsonl`,
  or select one tool using `jq -c 'select(.event == "tool_call" and .tool == "session_open")' audit.jsonl`.
  The log is enabled by default; `audit.file` changes the destination and `audit.enabled: false` disables it.
  Handy questions: `grep '"event":"human_request"' audit.jsonl` (which logins reached a person),
  `grep '"event":"human_round"' audit.jsonl` (every message sent: password, TOTP, ...), `grep rate_limited audit.jsonl`.
* `session_close` is asked of a person before it closes anything, because a saved session is what somebody typed once and a
  database account cannot be recovered. They get a link to a page that lists what goes and type `DELETE`. Its trail:
  `grep session_close audit.jsonl` shows `session_close_requested`, `session_close_confirmed` and `session_close_declined`,
  each with the names (a site, or `db://target`) and a count, never a session.
* `limits:` stops an over-eager agent from flooding the link recipient: by default 6 requests per site and 20 overall
  per hour, and a 10-minute pause for a site after somebody pressed Reject. Raise them with
  `securl config set limits.per_site 12`. Cached sessions never count.

## 6. First-run checklist

0. `securl vault init` – once. `securl doctor` then shows the vault as `locked` (normal: the daemon's is opened with
   `securl unlock`) and fails if it does not exist.
1. `securl doctor` – config, vault, ssh, providers.
2. `securl doctor -send` – verify delivery to the intended recipient.
3. `securl doctor -tunnel` – at least one provider passes.
4. `securl doctor -site https://gitlab.corp.example` (and each other site).
5. `securl daemon status`, then `securl unlock` and type the vault passphrase.
6. Ask the agent to open a session (`session_open`). You should receive a bot message: open the link, compare the key code, type the site
   credential, and (for TOTP) get a second message.
7. Logins survive a restart of the daemon: sessions are kept in the vault (you type the passphrase once per start).

## 7. Troubleshooting

| Error code | Meaning | What to do |
|---|---|---|
| `notify_failed` | Link delivery failed | Run `securl doctor -send` and check the Zulip bot key and user ID or the DingTalk webhook settings |
| `tunnel_unavailable` | no provider produced a URL, or none of the tunnels opened carried traffic | `securl doctor -tunnel`; check outbound ssh; reorder or add a provider |
| `human_timeout` | nobody finished the step in `web.ttl` (10 min) | ask again; check the Zulip DM or DingTalk group |
| `cancelled` | the caller stopped waiting (its command timed out) | the login is still open: call `session_wait` with its `login_id`, not `session_open` again |
| `user_rejected` | the human pressed Reject (the reason is in the message) | do not retry unless asked |
| `bad_credentials` | the site refused the username/password/code | retry carefully: KubeSphere/GitLab/Jenkins may lock accounts after repeated failures |
| `login_rejected` | the site refused for another reason (locked, captcha, unsupported 2FA, wrong URL) | read the message; `securl doctor -site` often shows why |
| `site_unreachable` | the site could not be contacted | network/proxy/DNS; check `roots:` path prefix |
| `session_expired` | a cached session was rejected | call `session_open` with `force_refresh` |
| `rate_limited` | people were asked too often, or the site was just rejected | wait for the retry time; do not loop. Raise `limits:` only if the volume is legitimate |
| `unsupported_site` | no driver for that host | add `aliases:` or pass `site` |
| `host_not_allowed` | outside `security.allowed_hosts`, or a local address (`127.0.0.1`, `localhost`, link-local, metadata) while `security.allow_local_addresses` is off | add the host, or set `allow_local_addresses: true` for a development service on this machine |
| `request_not_allowed` | the `request` tool was pointed at Archery | use the `archery_*` tools (they keep the approval gate); to allow raw requests anyway, set `security.allow_archery_requests: true` |
| `unknown_target` | the database name is not in `databases:` | `db_targets` lists the names; the owner adds one in the configuration |
| `database_not_allowed` | the database is not in that target's `databases:` list | use one it lists |
| `target_read_only` | `db_exec` on a target with `mode: read_only` | the owner sets `mode: read_write` if changes are intended |
| `not_read_only` | `db_query` was given more than one statement, or one that is not a plain read | one `SELECT`/`SHOW`/`EXPLAIN`/`DESCRIBE`; changes go through `db_exec` |
| `too_many_rows` | a change touched more than `max_changed_rows` and was rolled back | narrow the `WHERE`, or the owner raises `max_changed_rows` |
| `statement_timeout` | a statement ran longer than `statement_timeout` | narrow it, or the owner raises the timeout |
| `sql_error` | the database refused the statement (syntax, permission, missing table) | read the message: it is the database's own |
| `ddl_disabled` / `sql_check_failed` / `archery_error` | Archery tool refusals | see `MCP_TOOLS.md` |

Page-side messages (shown to the human): *Key fingerprint does not match* or *link is incomplete* mean the link
was altered or truncated; ask for a new login. *stale timestamp* means the device clock is off by more than two
minutes. *refused the submission (400…)* usually means the link belongs to an older round: use the newest message.
*Could not reach the login server* (the browser alone says *Failed to fetch*) means the link's tunnel is gone: the link is
out of date, so open the newest message. It does not prove that the answer was lost: if the login server already had it,
it closes its tunnel at once, and the page can lose the reply. When the AI agent has said that it is done, there is
nothing more to do.

### Database targets

`securl config db add` sets one up (guided, or with flags for scripts); `db list` and `db remove <name>` manage them.
Nothing in the file or on the command line holds a database account.

A target in `databases:` is checked when the configuration loads (`securl doctor` shows the error): the name, the driver,
the host (a name or an address, no port or scheme), the environment (`dev`, `test` or `staging`), the mode, and the
limits. Open a session with `session_open` and `url: db://<name>`; a person gets the usual link and types the database
account. A server that cannot be reached is `site_unreachable`; a refused account is `bad_credentials` and leaves no
session. A host on this machine needs `security.allow_local_addresses: true`. A server certificate that cannot be verified
needs the right CA on this machine, or (knowing what it gives up) `tls: skip-verify`.

### Zulip: letting an agent talk in channels

An agent can send to, and read from, channels you name, through a bot. It never gets the bot's key, never chooses the server or the
channel, and **always chooses the topic** (a topic is a conversation, so which one is meant is its to say).

1. **Make a bot of type "Generic bot".** In Zulip: *Personal settings → Bots → Add a new bot*, bot type **Generic bot**. An incoming or an
   outgoing webhook bot cannot read channels. Keep the bot's **email** and **API key** (only the bot's owner can see the key). Use a bot
   made for this: whoever holds the key controls the bot.
2. **Subscribe it to each channel** the agent should use (*Channel settings → Subscribers*, or the bot's own settings). The bot sees
   only channels it is subscribed to, and only what is said after it was: an empty first read of an old channel does not mean it was
   silent, and `channel_not_reachable` means it is not subscribed (or the name is wrong).
3. **Tell securl.** `securl config zulip add` (guided) or
   `securl config zulip add --name team --site https://yourorg.zulipchat.com --email robot-bot@yourorg.zulipchat.com --channel dev="Dev Team"`;
   it never asks for the key. Write `news=announce:read` to let the agent only read that channel, `:send` to let it only send; the part
   after the `=` is the channel's name as Zulip shows it (it may have spaces). `securl config zulip list|remove` manage them. The site must
   start with `https://` and must not be an address on your own machine or network.
4. **Type the key once.** The agent calls `session_open` with `zulip://team`; you get the usual link and type the key on the page.
   securl asks the server who the bot is, and keeps the key in the vault. `session_close` with the same URL forgets it, after you
   confirm; if the key is regenerated in Zulip the next call says `session_expired` and asks again.

Things to know: the channel sees what the agent posts, behind a paragraph that says an AI agent sent it, and sees the topic it chose,
so nothing private belongs in a topic; nobody can be mentioned (`@**name**` and `@**all**` are refused); reads are marked untrusted
because anyone in the channel can write to the agent; `send_limit` (20 a minute by default) is per server; and no message text or topic
is in the audit log (`grep zulip audit.jsonl` shows the server, the channel, sizes and hashes).

`securl zulip follow --server team --channel dev [--topic <topic>]` prints new messages as they are written, one JSON object per line, for a
person at a terminal or for an agent that watches a conversation. It asks the daemon, which asks Zulip about 30 times a minute for each
follower; Zulip allows a bot 200 requests a minute unless its administrator changed that.

### Telegram: letting an agent talk in a group (or read a channel)

An agent can send to, and read from, chats you name, through a bot. It never gets the bot's token and never chooses a chat.

1. **Make a bot of its own.** In Telegram, talk to `@BotFather`: `/newbot`, keep the token it gives. Use a bot made for this: whoever
   holds the token controls the bot.
2. **Put it in the group** (it need not be an admin). **For a channel the bot must be an administrator**: Telegram sends a bot the posts
   of a channel only then, and a bot that is merely a member reads an empty channel with no error. A channel's id is negative and starts
   with `-100`, as a supergroup's does; `https://api.telegram.org/bot<token>/getChat?chat_id=<id>` says which it is (`"type": "channel"`).
   **Only what is posted after the first read can be read.** Telegram keeps no history of a channel for a bot and drops the posts a bot
   had not asked for at the time, so the posts made before securl first asked for them are gone for good: an empty first read does not
   mean the channel was silent, and there is no way to fetch the earlier ones. Do not poll the same bot from another program (a script
   with `curl`, say) while securl reads it: `getUpdates` hands an update to whoever asks first, and the two would split the posts. To let it read all messages and not only mentions, replies and commands, turn
   privacy off: `@BotFather`, `/setprivacy`, pick the bot, `Disable`, then take the bot out of the group and add it again (Telegram
   applies the setting only to a new membership). With privacy on, `telegram_read` still works and says it sees only part.
3. **Find the chat id.** Write a message in the group and open
   `https://api.telegram.org/bot<token>/getUpdates` in a browser (a group's id is negative, like `-1001234567890`), and do not paste
   that address anywhere else. The token is in it, so clear it from the browser's history afterwards (or use a private window).
4. **Tell securl.** `securl config telegram add` (guided) or
   `securl config telegram add --name ops --chat alerts=-1001234567890`; it never asks for the token. Write `alerts=-1001234567890:read` to let
   the agent only read that chat, `:send` to let it only send. `securl config telegram list|remove` manage them.
5. **Type the token once.** The agent calls `session_open` with `telegram://ops`; you get the usual link and type the token on the
   page. securl asks Telegram who the bot is, and keeps the token in the vault. `session_close` with the same URL forgets it, after
   you confirm.
6. **If Telegram is not reachable directly,** set a proxy: `securl config set telegram.proxy http://127.0.0.1:1080` (http, https or
   socks5; a user and password may be part of it and are never shown). `SECURL_TELEGRAM_PROXY` does the same for one run.
   `securl doctor` says whether `api.telegram.org` can be reached, and with which proxy.

Things to know: the group sees what the agent posts, behind a line that says an AI agent sent it; reads are marked untrusted because
anyone in the group can write to the agent; `send_limit` (20 a minute by default) is per bot; and no message text is in the audit
log (`grep telegram audit.jsonl` shows the bot, the chat, sizes and hashes).

### DingTalk: letting an agent send to a group

An agent can send to groups you name, each through a custom robot of that group. It can **only send**: a custom robot cannot read a
group, so there is no way for an agent to read one. It never gets the robot's webhook and never chooses an address. This is a robot of
its own for each group, apart from the one in section 2 that carries login links.

1. **Make a robot in the group.** In DingTalk: group settings, Robots, add a robot, Custom robot. Under security settings, pick what
   suits you: a keyword, a signature ("sign": you get a secret that starts with `SEC`), or an address list. Keep the webhook it shows
   (`https://oapi.dingtalk.com/robot/send?access_token=...`). Treat it like a password: whoever has it can speak in the group.
2. **Tell securl.** `securl config dingtalk group add` (guided) or
   `securl config dingtalk group add --name ops --sign --keyword deploy`; it never asks for the webhook or the secret. `--sign` is for a
   robot that uses a signature, `--keyword` for one with a keyword (securl puts it in its own first line, so the agent need not know
   it). `securl config dingtalk group list|remove` manage them. `--send-limit` and `--send-window` change the limit (default 10 a
   minute; a rate over 20 a minute is refused, because DingTalk throttles a robot for ten minutes beyond that).
3. **Paste the webhook once.** The agent calls `session_open` with `dingtalk://ops`; you get the usual link and paste the webhook on the
   page (and the signing secret, if the group signs). Only the real DingTalk address is accepted. Nothing is sent to the group by this.
   `session_close` with the same URL forgets it, after you confirm.
4. **A wrong webhook is found at the first send,** not at the login: DingTalk has no way to check a robot without posting a message. The
   agent is then told the session ended and a person pastes the right one. `securl doctor -dingtalk-groups` checks that DingTalk can be
   reached, and cannot check the webhook.

Things to know: the group sees what the agent posts, behind a line that says an AI agent sent it; nobody can be mentioned; the text is
plain text, so links are not clickable markup; a robot's own security settings can refuse a message (`refused_by_robot`: only you can
change them); and no message text is in the audit log (`grep dingtalk audit.jsonl` shows the group, sizes and hashes).

### A changed configuration needs a restart

A running securl (the MCP server, and `securl daemon`) reads its configuration **once, when it starts**. A change made with `securl config`
or by editing the file does not reach a process that is already running, and nothing in that process says so: it looks as if the change
had been ignored. `securl config` says this after every change it saves. Restart the process (a client that started the MCP server
starts it again when it is stopped; `securl daemon uninstall` and `install`, or the login agent's restart, restart the daemon). **A restart
locks the vault**, so a person unlocks again, and the sessions saved in the vault are kept.

### Redis: letting an agent read (and, if you allow it, change) a server

An agent names a Redis target you wrote down; it never gives a host or a password. By default it can only **read**, with a short list of
commands (no `KEYS`, no scripts, no `CONFIG`, no `FLUSHALL`).

1. **Tell securl.** `securl config redis add` (guided) or
   `securl config redis add --name cache --host redis.dev.example --environment dev --tls disable`. Environments are `dev`, `test` and
   `staging`; production is refused. `--username` is for a Redis 6 ACL user (a name, not a secret). `--tls` is `verify` (default),
   `skip-verify` or `disable` (an ElastiCache or a Redis with no TLS). `--mode read_write` together with `--yes-allow-writes` lets the
   agent change data through `redis_exec`; the team is told in DingTalk each time (the command, never a key or a value).
   `--max-items`, `--max-reply-bytes` and `--command-timeout` bound what one command returns and how long it takes.
   `--tls disable` is only for a server that has no TLS: **a server with TLS (an AWS ElastiCache with in-transit encryption, for one) does not
   answer a plain connection, and the login then ends as "could not reach the server" and not as a wrong password.**
2. **Type the password once.** The agent calls `session_open` with `redis://cache`; you get the usual link and type the password (a
   server with no password takes a single space). It is checked with `AUTH` and `PING` and kept in the vault. `session_close` with the same
   URL forgets it, after you confirm.
3. **Give the password only the rights an agent should have.** The allowlist stops mistakes; what the password may do is the boundary
   that holds. A Redis 6 ACL user limited to read commands on a key prefix is better than the default user. A host on this machine
   needs `security.allow_local_addresses: true`.

`securl doctor -data-targets` connects (TCP only, nothing sent, no password) to every Redis server and RocketMQ NameServer to check the
network path; whether a password is right is only known when one is typed. `grep redis audit.jsonl` shows the target, the command name
and how many arguments it had; never a key or a value.

### RocketMQ: letting an agent read messages

An agent names a RocketMQ target and one of its topics, and reads the newest messages. It cannot send a message or change anything, and
reading consumes nothing.

1. **Tell securl.** `securl config rocketmq add` (guided) or
   `securl config rocketmq add --name mq --namesrv ns1.dev.example:9876,ns2.dev.example:9876 --environment dev --topics orders,payments`.
   The topics are required: there is no wildcard and no "all", and the broker's own topics (`RMQ_SYS_*`, `%RETRY%*`, `%DLQ%*`) cannot be
   listed. `--tls` is `disable` by default (RocketMQ's port is plain unless the broker was set up for TLS). `--max-messages` and
   `--max-body-bytes` bound what one read returns (`--max-body-bytes 0`: the metadata of a message and never its body).
2. **A consumer group.** Reads are made as a consumer group, `securl-reader` unless you say `--consumer-group`. **It has to exist on the
   broker** (create it with `mqadmin updateSubGroup`, or use one that exists) **and the key must be allowed to use it.** No offset is ever
   stored under it, so it is harmless to a real consumer.
3. **Type the AccessKey and the SecretKey once.** The agent calls `session_open` with `rocketmq://mq`; you type both on the usual page.
   The login reads once, so a key that may not read says so there (*not allowed to read the topic ... or to use the consumer group*).
4. **Give the key only a subscribe permission** on exactly the listed topics and on the group: a key that can also publish or administer
   is more than an agent needs. A key that has only a publish permission (a producer's key) cannot read.
5. A message is business data. Whoever can produce to a topic can put text in it that tries to instruct the agent; the answer says so,
   and the skill tells the agent to treat it as data.

`grep rocketmq_read audit.jsonl` shows the target, the topic and how many messages came back; never a message or a key.

## 8. Not supported (yet)

GitLab reCAPTCHA after repeated failures; WebAuthn/passkey-only accounts; Jenkins 2FA plugins; any TOTP on Kibana
or KubeSphere (stock versions have none). These fail with an explanatory error rather than being guessed at.


## Remembered website login

Use the existing protected login page to enroll, replace or forget a site credential.
For a site with a valid session, request the same page with session_open and manage_credentials=true.
Select **Remember credentials** to save the username and password. Select **Remember TOTP (optional)**
separately to save a seed; both choices default off. A later TOTP challenge during enrollment offers the
same optional choice, or a one-time code that is never saved. When replacing a password, leave Remember TOTP unchecked to keep
the seed on the same authentication binding. Use **Save or replace TOTP for this site** or **Remove TOTP
from this site** to change only its authenticator. Existing records need no migration.

Publish page version 5 together with the updated binary before using shared logins. Upgrade every process
accessing the vault first. Older binaries cannot read a linked record. Choose **Share this saved login**
(or **Create a shared login** on first sign-in) and name it. Choose **Use an existing shared login**
on each other trusted site and enter the same name on the protected page. Check the destination and identity
provider carefully. Linking allows that destination to receive the password. **Update shared username and
password** validates the replacement at this site and requires fresh approval elsewhere. It does not change
the upstream password. **Switch login for this site** can detach a site without losing its TOTP.
Forgetting the last site erases the shared login. A rejected sign-in leaves the vault unchanged.

An optional enrolled TOTP secret is the Base32 seed from the upstream account's authenticator setup, not a one-time
code or securl's own link/seal factor. Password-only sites do not need a seed. CAPTCHA or one-time code
challenges still require a person unless an applicable TOTP seed is saved. Generic and OAuth2 site
configuration changes invalidate the old credential binding; use the management page to replace it. Only HTTPS sites are supported. The approval window is measured from explicit consent, not a calendar day and not an idle timeout.
Set security.credential_authorization_ttl in config.yaml (default 24h, e.g. 8h or 30m): the length of an approval period. Restart securl to apply changes; the running period keeps its end.

Website approvals expire together. The first approval starts a period (24 hours by default,
`security.credential_authorization_ttl`), everything approved while it runs ends when it ends, and the next approval
after that starts a new one. A login you type is an approval too, whether or not you save the credentials, so no website
session is used after the period ends. An approval given late in a period lasts only for what is left of it, which is what
the page shows. `securl approvals status` says when it ends and what is approved, and `securl approvals end` ends
every approval at once; `securl approvals end web` and `securl approvals end ssh` end one kind. Database, Redis, chat and other tool credentials have no approval that expires.

After an upgrade from a version without this, the first unlock ends the period at the earliest time any approval you had
would have ended: some end sooner, once, and none lasts longer than you agreed to.

SSH keys are a second kind of approval, with a period of their own. `securl approvals policy <web|ssh> <mode>` changes how a
kind lasts: `separate` (its own period, the default for `ssh`), `shared` (one period with every other shared kind, the default
for `web`), or `always-ask` (every signature is asked for; `ssh` only). It asks for the vault passphrase in a terminal, and
ends the approvals of that kind. For a key, the stricter of this mode and the key's own policy counts.

A driver that asks for a field beside the username and the password (a private driver for an admin console that wants a salt typed
with the credentials, for example) is asked on the same page, in the same envelope, and the value is saved with the password only
when you select **Remember credentials**; it is shown as a secret and a password manager is told not to fill it. If the driver later
asks for different fields, the saved credentials are not used and you are asked again (replace them from the management page).

Publish the updated static page alongside the binary: older pages cannot explicitly consent to seed storage.
An updated static page is required for the credential_setup, credential_replace, credential_totp and daily_approval modes, and for credential_setup_x and credential_replace_x (page version 3), which a driver that asks for a field beside the username and the password (a salt, say) uses: a hosted copy of the page that is older than the binary does not know them and refuses the link, so publish the page when you update securl. DingTalk is preferred; agent-delivered links
require an independently held securl link or seal TOTP factor. On bad upstream credentials, the owner should
replace the saved record rather than repeatedly retry. Vault restart/unlock rules and Archery SQL workflow
approval are unaffected. Confirmed session_close revokes the grant without forgetting the credentials.
