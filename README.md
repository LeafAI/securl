# securl

A secure URL requestor for AI agents: an MCP server that gets an agent into sites that need a human to type credentials
(GitLab, Jenkins, Kibana, KubeSphere, Nightingale v7, Archery, SkyWalking, and any site you describe in YAML). A person
types the credential once, on a page opened from a protected link, and the agent never sees the password.

Secrets are kept in an encrypted vault that is locked at start and opened by the person typing its passphrase
(`vault_unlock`). The agent then uses a site through `request`: securl adds the credentials to the request and removes
them from the answer, so the agent never holds a cookie, a token or a password.

First get the `securl` binary. Pick the way that fits the machine (`go version` tells you):

**Go 1.21 or newer, for a Go developer:** install it directly. securl needs Go 1.27.5, and Go downloads that
toolchain itself unless `GOTOOLCHAIN=local` is set.

```
go install github.com/LeafAI/securl@latest
```

`@latest` is the newest `master`; the repository has no release tags. For a fixed version give a commit:
`go install github.com/LeafAI/securl@<commit>`.

**No Go toolchain:** download the nightly build for your platform, check it, and put it on your `PATH`. There is one
release, tagged `nightly`, built from `master` and replaced every night when `master` has changed
([releases](https://github.com/LeafAI/securl/releases/tag/nightly)):

```
# macOS / Linux: <os> is darwin or linux, <arch> is arm64 or amd64
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/securl_<os>_<arch>.tar.gz
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/SHA256SUMS
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/SHA256SUMS.sig
curl -LO https://raw.githubusercontent.com/LeafAI/securl/master/keys/allowed_signers      # the key comes from the repository, not the release
ssh-keygen -Y verify -f allowed_signers -I securl-release -n securl-release -s SHA256SUMS.sig < SHA256SUMS   # must print "Good"
shasum -a 256 --ignore-missing -c SHA256SUMS            # sha256sum on Linux; must print OK
tar -xzf securl_<os>_<arch>.tar.gz
install -m 0755 securl_*_<os>_<arch>/securl ~/.local/bin/securl
securl version                                          # nightly-<date>-<commit>
```

**macOS: the installer package.** On a Mac, `securl_macos.pkg` (a universal binary, Apple silicon and Intel) installs
`/usr/local/bin/securl`, which is on every Mac's default `PATH`. Check it the same way, then open it:

```
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/securl_macos.pkg
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/SHA256SUMS
curl -LO https://github.com/LeafAI/securl/releases/download/nightly/SHA256SUMS.sig
curl -LO https://raw.githubusercontent.com/LeafAI/securl/master/keys/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I securl-release -n securl-release -s SHA256SUMS.sig < SHA256SUMS   # must print "Good"
shasum -a 256 --ignore-missing -c SHA256SUMS                                                                 # must print OK
open securl_macos.pkg            # or: sudo installer -pkg securl_macos.pkg -target /
securl version
```

- **The package is not signed by Apple**, nor by anyone else: that needs a Developer ID certificate that this project does not have. macOS will stop
  the first double-click ("cannot be opened because it is from an unidentified developer"): right-click the file and choose Open,
  or allow it in System Settings, Privacy & Security. The signature of `SHA256SUMS` above is what shows who published the file, and
  it is checked by you, not by macOS. `sudo installer -pkg` is not stopped by Gatekeeper, and is the same installation.
- **The program in it is signed** with the project's own self-signed certificate
  ([`keys/securl-codesign.cer`](keys/securl-codesign.cer)), so that macOS sees each new version as the same program.
  `codesign -dvv /usr/local/bin/securl` shows the signer.
- **When it finishes, `securl daemon` is running** for you, and is started for every user of the Mac each time they log in. The
  package's last step makes one login agent for the machine, `/Library/LaunchAgents/com.leafai.securl.plist`, and loads it into the
  session of the person at the console. launchd runs it for each user as that user, so every user gets their own daemon, with their
  own configuration, vault and socket; nobody's daemon runs as root and none serves another user. If nobody is logged in, the agent is
  put in place and starts at each user's next login. If that step fails, the file is still installed, the package says why, and tells
  you to run `sudo securl daemon install` yourself.
- **Check that it worked:** `securl daemon status` must say `running` and `login agent: installed and loaded`. If it says
  `installed, not loaded for you yet` (or `not running`), the installer could not start the daemon; the file is still installed.
  The reason is in the installer's own log, `grep postinstall /var/log/install.log | tail`, and `sudo securl daemon install` starts
  it. **Upgrading** over a running daemon restarts it with the new binary, locked again (`securl unlock`); a command that prints
  "the daemon is version X and this command is Y" means a daemon that was not restarted: `launchctl kickstart -k
  gui/$(id -u)/com.leafai.securl`.
- **Another copy of `securl` earlier on `PATH`** (a `go install` copy in `~/go/bin` comes before `/usr/local/bin` on many
  machines) is run instead of the package's: `command -v securl` shows it. Move it aside, do not rely on `PATH` order.
- **What is running is locked.** The daemon starts with its vault shut: it holds no secret, and nothing is typed into the Installer.
  The first time, run `securl vault init` (you choose the passphrase) and `securl config init`; then `securl unlock` sends you a link
  and you type the passphrase on its page. Once you unlock it, every process of your account can use your sessions through the
  daemon (never a credential) until it locks again. `vault.idle_lock` sets how long that is (`securl config set vault.idle_lock 30m`);
  without it the vault stays open until the daemon stops. The daemon's own log is `~/Library/Logs/securl-daemon.log`,
  and macOS has a copy: see [Logs](#logs).
- **If the daemon is killed** (`pkill securl`, a task manager, a crash), launchd starts it again within about 30 seconds, with its
  vault locked: `securl unlock` opens it. To stop it for good, use `sudo securl daemon uninstall`.
- To remove securl: `sudo securl daemon uninstall` (no user gets a daemon at login any more, and yours is stopped), then
  `sudo rm /usr/local/bin/securl` and `sudo pkgutil --forget com.leafai.securl`. Its configuration, vault and audit log are in
  `~/Library/Application Support/securl/` and are yours to keep or delete. A daemon that another user is running stops when they log out.

**What the signature proves.** `SHA256SUMS` is signed with the release key, whose public half is `keys/securl-release.pub` in this
repository (ed25519, fingerprint `SHA256:QSdbV2Da6NA2sJZ7wFj08onoUQ1qJvQO8w+AZAYweQI`). The first
`ssh-keygen` command shows that `SHA256SUMS` is the file the publishers signed, and the `shasum` command then shows that your
archive is the one it lists. Without the signature, whoever could replace an archive could replace `SHA256SUMS` next to it, and
the hashes would prove nothing. Take the key from the repository, as above, and not from the release: a key that came with the
files could be replaced with them. You can compare the fingerprint with `ssh-keygen -lf keys/securl-release.pub`. `ssh-keygen` is
part of OpenSSH, which macOS and most Linux systems have; Windows 10 and later has it too (`ssh-keygen.exe`). The signature does
not make macOS or Windows trust the program: Gatekeeper and SmartScreen look for signatures of their own, which the build does
not have, so the first run may need a confirmation from the system.

Every archive is published twice, as `securl_<version>_<os>_<arch>` and as `securl_<os>_<arch>` (the same file), so the
command above never goes stale. The release is a pre-release, so GitHub's "latest" link does not point at it: use the
`download/nightly` address. Each build lists `SHA1SUMS` and `SHA256SUMS`. Both catch a damaged download; rely on
SHA-256 against tampering, because SHA-1 collisions can be made. Windows gets a `.zip`: check it with
`certutil -hashfile securl_windows_<arch>.zip SHA256` and compare the line in `SHA256SUMS`. `--ignore-missing` is needed
because you downloaded one archive and the file lists all of them. The nightly is a build of the newest `master`, not a
tested release.

## Build a macOS installer locally

On macOS, from the repository root:

```bash
make macos
open dist/securl_macos.pkg
```

The target builds the Apple silicon and Intel binaries and uses the same universal installer
builder as the nightly release. It only builds the package; it does not install anything.
Override the output directory with `DIST` or the package build version with
`MACOS_VERSION=nightly-YYYYMMDD-<commit>` (the default uses the current Git commit).
The package installs `/usr/local/bin/securl` and sets up the per-user launch agent, starting
the daemon locked. Locally built packages are unsigned; macOS may require explicit approval in System Settings
before opening them.

## SSH keys

securl can hold SSH keys and sign with them, so that no private key has to lie on disk. Keys are Ed25519, or
`mldsa44-ed25519`, a post-quantum hybrid that needs OpenSSH 10.6 or later on both ends.

```bash
securl ssh generate work                      # or: --type mldsa44-ed25519
securl ssh import old ~/.ssh/id_ed25519       # asks for the file's passphrase if it has one
securl ssh export work ./work_key             # a new file, mode 0600, under a passphrase you type
securl ssh public work                        # the line for authorized_keys or your Git hosting
securl ssh list
securl ssh policy work ask|always-ask|allow
securl ssh delete work
```

Each of these asks for the vault passphrase and needs a terminal, so an agent cannot run them for you. RSA and ECDSA keys are
refused.

**Signing** is done by the SSH agent of the running daemon:

```bash
securl daemon            # if it is not running already
securl unlock
eval "$(securl ssh env)" # sets SSH_AUTH_SOCK for this shell; securl never sets it by itself
ssh-add -L
```

A program that asks for a signature waits while you are sent a link; type `APPROVE` on the page, or press Reject. With the
policy `ask` (the default) the key then signs until the SSH approvals expire (`securl approvals status`), for **any** program of
your user; `always-ask` asks every time; `allow` never asks. Use `always-ask` for keys to hosts that matter. The usual limits
on how often a person is asked apply. Approval needs a DingTalk or Zulip link bot. The agent lists keys and signs, and does
nothing else: it serves no password, token or code. The daemon removes its sockets when it stops, and makes one again if its file
is deleted while it runs; `securl approvals status` says whether the SSH socket can be reached.

## Build one platform on GitHub

The **Build one target** workflow builds a single platform with the same scripts as nightly and publishes nothing. For macOS it
also makes the installer package for that architecture, with the binary signed when run on `master`:

```bash
gh workflow run build-target.yml -R LeafAI/securl --ref master -f target=darwin/arm64
gh run download <run-id> -R LeafAI/securl -n securl-build -D securl-build
```

The files are kept with the run. They are not listed in the signed `SHA256SUMS` of a release.

The signing certificate is made with `scripts/macos-signing-cert.sh`. Its private key is only in the secrets of the
`macos-signing` environment (`MACOS_CODESIGN_CERT_P12`, `MACOS_CODESIGN_CERT_PASSWORD`, `MACOS_CODESIGN_IDENTITY`), which
only `master` can use. Replacing it changes the identity macOS sees.

## Linux packages (DEB / RPM)

For Debian/Ubuntu or Amazon Linux 2023, build a native installer from a trusted checkout of this repository.
The `.deb` and `.rpm` files are **not published** by the nightly workflow; do not substitute guessed download URLs for
these commands. Building needs Git, Make and Go 1.21 or newer (Go downloads the required toolchain). Installing the
result on another machine does not need Go. `make deb` and `make rpm` only build; they never install or start a service.

```bash
# Debian/Ubuntu: dpkg-deb comes from dpkg-dev; Docker is an alternative for sealing the package.
sudo apt install dpkg-dev
make deb VERSION=0.1.0 DEB_ARCH=amd64
sudo apt install ./dist/securl_0.1.0_amd64.deb

# Amazon Linux 2023: build with native RPM tools.
sudo dnf install rpm-build
make rpm VERSION=0.1.0 RPM_ARCH=x86_64
sudo dnf install ./dist/securl-0.1.0-1.x86_64.rpm
```

Run the appropriate pair from the repository root. For ARM64, use `DEB_ARCH=arm64` or `RPM_ARCH=aarch64` (Graviton).
RPM also accepts Go's `amd64` / `arm64` names. `DIST` changes the output directory; `RPM_RELEASE=2` changes the RPM
revision without changing the application version. Without `VERSION`, the Makefile uses `0.1.0~git.<date>.<commit>`;
without an architecture, it uses `go env GOARCH`. Rebuild with a higher version/release and install with `apt` / `dnf`
again to upgrade. Local packages are not release-signed artifacts: trust the source/build origin before installing.

A login driver for a system of your own (an internal console, in a private repository) can be **built in** with
`make rpm DRIVERS="gitlab.example.com/group/repo@v1.2.0"` (also `make deb` and `make macos`, or `go run generate.go --driver ... -- <build command>`).
Each driver is `host/path@revision`, cloned over ssh, and the revision is pinned: a version tag or a full commit hash. Nothing in
the repository changes, `securl version` lists the drivers and their commits, and the official nightly build refuses to be made with
one. A driver runs inside the process that holds every credential, so write access to its repository is write access to securl:
see [`docs/DRIVERS.md`](docs/DRIVERS.md), which also shows how to write one.

Both packages install `/usr/bin/securl` and a **user-level** systemd unit, not a root/system service. They start or
restart it for active non-root users with a session bus, and enable it for future user logins. An existing vault starts
locked; a fresh account reports `not_initialized`. Packages never create a passphrase or overwrite configuration.
The user must perform first-time setup in their own terminal, **without sudo**:

```bash
# Only if this account has not already been set up:
securl vault init
securl config init
securl config set vault.idle_lock 30m
securl doctor

# After setup/config changes, or when intentionally restarting the daemon:
systemctl --user restart securl
securl daemon status
securl unlock
```

The interactive setup is described below under "First run"; do not repeat it for an existing installation. A daemon
loads its configuration at startup, so changes require an intentional restart, which locks the vault again. Unlock
only on the page sent by DingTalk or Zulip (or the configured agent-delivered link), never by putting a password in a command.

### Logs

| | Where | Read it with |
|---|---|---|
| Linux service | journald | `journalctl --user -u securl -f` |
| macOS login agent | `~/Library/Logs/securl-daemon.log` | `tail -F ~/Library/Logs/securl-daemon.log` |
| | the unified log, also in Console.app | `log stream --predicate 'process == "logger" AND eventMessage BEGINSWITH "securl"'` |

On macOS the file is the complete one. It is for you only; at 10 MB it is set aside as `securl-daemon.log.1`, and two of those are
kept. The copy goes through `/usr/bin/logger`, so it is under that name, and administrators of the Mac can read it: it has the
names of sites and keys, never a credential. The audit log is a separate file and is never moved or removed.

### Linux service status and troubleshooting

Run these as the same ordinary user that owns the vault, **without sudo**:

```bash
systemctl --user status securl --no-pager
journalctl --user -u securl -n 50 --no-pager
securl daemon status
# Optional: stop only when you intend to stop the service.
systemctl --user stop securl
# Start again when wanted: systemctl --user start securl
```

- `sudo systemctl status securl` looks for a system service, so "Unit securl.service could not be found" is expected.
  `sudo systemctl --user` instead addresses root's session and can fail with "No medium found". Use your own login session;
  if the non-sudo command also has no bus, log in normally and check `XDG_RUNTIME_DIR` and the user manager. Do not point
  it at another user's socket or run the daemon as root.
- If the installer says "systemd is not running" (such as in a minimal container), only the binary is installed; a user
  with no active session bus will not be started immediately either. With systemd, log in and use `systemctl --user start
  securl`. Without it, run `securl daemon` under your own session supervisor. `securl daemon install` / `uninstall` are
  macOS-only, not Linux systemd commands. Boot without login requires an administrator-approved lingering policy; the
  package does not change that policy.
- `command -v securl` can reveal an older Go/archive copy earlier on `PATH`. The packaged service always uses
  `/usr/bin/securl`; compare `/usr/bin/securl version` with `securl daemon status` before diagnosing a version mismatch.
- Upgrade restarts active user daemons, relocking their vaults and interrupting pending login flows. To uninstall, use
  `sudo apt remove securl` or `sudo dnf remove securl`; the service is stopped and package files removed, but **user data**
  (configuration, vault, sessions and audit log) remains. Even a Debian purge does not erase a user's home directory.

## Connect an MCP client

Then register it with your MCP client:

```
claude mcp add securl -- securl          # or add "securl" to any MCP client's server list
```

For clients that accept a JSON server configuration (use the actual binary path for a Go/archive install):

```json
{
  "mcpServers": {
    "securl": { "command": "/usr/bin/securl", "args": [] }
  }
}
```

`securl` / `securl serve` is a stdio MCP server: the client must keep its process and transport open for the whole
workflow. It does not attach to the **CLI daemon**; unlocking that daemon does not unlock a separately launched MCP
server. **`securl -daemon`** (or `securl serve -daemon`) is the one process that serves both, from one server: one vault and
one unlock for the agent and for the commands of the command line. It is off by default (see docs/OPERATING.md). On a single persistent MCP connection, call `vault_status`, `vault_unlock` when locked, `session_list`, then
`session_open` / `session_wait` only when needed, followed by the requested tool. If an unlock returns `pending`, resume
with `vault_unlock` and its returned `login_id` as `unlock_id`; do not create a new server process between these calls.

With contexts installed, first inspect `contexts server list`; add only when the name is absent:

```bash
contexts server add securl -- /usr/bin/securl
contexts status
# A stateless discovery call, not an unlock workflow:
contexts exec securl site_list '{}'
```

**`contexts exec` creates a fresh connection and, for this stdio entry, a fresh securl process on every call.** When it
exits the MCP server closes, including pending login tunnels; calling `vault_unlock` and then another tool through
separate `exec` commands will not share an unlocked vault. Use a persistent contexts gateway/client connection for MCP
workflows, or use securl's CLI against its running daemon. Also inspect the MCP JSON `isError` field: contexts may exit
0 even when the tool failed. securl CLI commands instead return nonzero exit codes for errors (see below).

An agent skill that teaches install, update, setup and use is in [`skills/securl/SKILL.md`](skills/securl/SKILL.md). Copy
the `skills/securl` directory into your client's skills directory (for Claude Code: `~/.claude/skills/securl/`).


## Receive protected links in Zulip

To get vault unlock, login, second-factor, approval and session-close links in a **direct message**,
create a dedicated Zulip generic bot and add this top-level block to `config.yaml`.

```yaml
zulip_links:
  site: https://yourorg.zulipchat.com
  email: securl-bot@yourorg.zulipchat.com
  user_id: 12345
  api_key_file: zulip-links.key
```

Use the bot's API email and **your own numeric Zulip user ID**. Save only the bot API key in
`zulip-links.key` beside the config file, with permissions `0600`. Run `securl doctor -send` and
verify the test arrives in your DM before restarting securl. The bot works while the vault is locked.

`zulip_links:` takes priority over DingTalk and agent delivery. A failed send stays on that route.
Team alerts continue to use DingTalk. The separate `zulip:` channel tools cannot access these DMs.
See [the operating guide](docs/OPERATING.md#zulip-direct-messages) for setup and key rotation.

`zulip_links.answers` also brings what you type back through a private Zulip channel, so that no tunnel is needed. See
[Answers through Zulip](docs/OPERATING.md#answers-through-zulip-without-a-tunnel).

## Recognize the request's source

DingTalk titles include the securl hostname. Both DingTalk and Zulip messages include **Request origin (securl host)**:

```text
host build-worker-1; account alice; PID 1234; linux/amd64
```

This is the machine/account running securl, **not** the target website, database or tunnel provider. With a CLI daemon,
it identifies the daemon process, not the short-lived CLI caller. The same metadata accompanies pending login,
second-factor, vault-unlock and session-close answers as `origin`, regardless of the delivery route:

```json
{"origin":{"hostname":"build-worker-1","user":"alice","pid":1234,"os":"linux","arch":"amd64"}}
```

The agent's link instruction tells it to show that origin to the person; CLI waiting messages print it on stderr before
the link. Existing notification contents, destination, expiry and key code remain unchanged. The origin also labels
Archery approval notifications, database-change notifications, and setup/doctor test messages sent through DingTalk.

Metadata is collected locally, not accepted from the agent's reason or URL. To avoid exposing the machine's OS hostname
or account name (for example when they include a username) or to distinguish multiple instances, set `identity` /
`account` / `hide_account` in `config.yaml` (`securl config set identity <name>`, `securl config set account <name>`,
`securl config set hide_account true`) or `SECURL_IDENTITY` / `SECURL_ACCOUNT` / `SECURL_HIDE_ACCOUNT` in the
environment. Each string is limited to 128 characters
and normalized for safe display; unavailable host/account values become `unknown` with a diagnostic warning. No IP
address discovery, environment dump, paths, passwords, tokens or machine IDs are added. Hostname/account metadata is
visible to the configured robot recipients and to the agent receiving a pending answer, so use an appropriately scoped
robot. These labels are descriptive, **not authenticated proof**: still verify the destination and page key code before
typing anything. Existing daemons/MCP servers need an intentional restart after upgrading to emit the new metadata;
a daemon restart locks its vault and interrupts pending login flows.

## How a login works

1. The agent calls `session_open(url)`. A valid cached session is reused (probed first).
2. `login` takes a key pair from a local pool (each key: ≤ 8 uses and ≤ 24 h), starts a one-shot JSON API on
   `127.0.0.1` and exposes it through an SSH reverse tunnel (pinggy, localhost.run, serveo, tunnl.gg, or your own).
3. A DingTalk message or Zulip DM carries **one link** to a static login page. The link's `#fragment` holds the mode
   (`login`/`totp`), the tunnel API address and the **public key**; nothing in it reaches any server.
4. The human opens the link, types the credential; the page encrypts it (OpenPGP) to the key from the link and
   posts it to the API. The human can instead press **Reject** and give an optional reason — the agent receives
   `user_rejected` with that reason.
5. `login` decrypts it and runs the site's real login flow. If the site wants a second factor, the driver
   starts another round (a new link in the same chat). securl keeps the cookie/token internally; the agent receives only the
   session result, never the credential.

The static page is served by GitHub Pages (version-pinned) or from your disk (`securl page [dir]`); the tunnel
carries only ciphertext. See `DESIGN.md` (architecture, threat model) and `MCP_TOOLS.md` (tool schemas).

### Remember website credentials (optional)

Use the same protected web page as the existing login. When an agent opens a supported HTTPS website
session, the page offers two separate, initially unchecked options: **Remember credentials** saves
the username and password, and **Remember TOTP (optional)** additionally saves the upstream authenticator's
Base32 setup secret (not a six-digit code). TOTP storage requires credential storage and explicit separate
consent. securl saves the credentials
only after successful upstream authentication; this also approves the site until the shared expiry (see below).
Leave the option unchecked to use the existing interactive username/password and one-time-code flow.

While the grant is valid, securl reuses valid sessions or silently signs in again, generating the
upstream TOTP itself only if a seed was explicitly saved. Otherwise a fresh human code is needed when
the website challenges. Renewal never extends the grant. After the authorized duration even a still-valid cookie
cannot be used until the human approves again. The grant survives server restarts, but the existing
vault-unlock rules still apply. Each site is approved by name, even when sites share a password.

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

Supported drivers include GitLab, Archery, Jenkins, Kibana, KubeSphere, Nightingale, configured generic
websites and configured OAuth2 websites using GitLab as the identity provider. Password-only sites need no
TOTP secret. If a fresh CAPTCHA or one-time code is required and no reusable seed is available, a human
must answer it on the protected page; these temporary answers are never stored. An ordinary request
that needs a fresh human challenge returns human_challenge_required; use session_open to open the page.
For OAuth2 websites the page shows the configured identity provider and the destination; the grant
is bound to that destination and configuration, not shared with other applications. No-auth sites and
non-web protocol targets do not use this feature.

Set the desired authorization duration in config.yaml:

```yaml
security:
  credential_authorization_ttl: 24h # default; e.g. 8h, 30m, 168h
```

The page and bot message display the configured duration. It is saved with each new grant;
a configuration change takes effect for subsequent approvals after restarting securl and does not
extend or shorten a previously granted authorization. Use session_close to revoke an existing grant.

#### Share a username and password across sites in one vault

One named login can serve any number of compatible sites, including multiple instances of the same
product. Run `securl site list` or call `site_list` and look for `supports_shared_login: true`.
This covers GitLab, Archery, KubeSphere, Jenkins, Kibana, Nightingale, configured generic websites,
HashiCorp Vault LDAP, GitLab-backed OAuth2 sites and external web drivers that support remembered
credentials. Manual browser OAuth and sites without a password have no login pair to share.

Link only trusted destinations. Each site keeps its own approval, sessions, extra fields and TOTP.
Adding a site to the configuration alone never gives it access to a saved password.

Open the protected page for each site with `session_open` and `manage_credentials: true`, or run
`securl session open --url https://gitlab.corp.example --manage-credentials` with the appropriate URL.
Enter the login name and secrets only on that page.

1. On GitLab, choose **Share this saved login** and name it `work`. For a new account choose
   **Create a shared login** and enter the username and password once.
2. On Archery and KubeSphere, choose **Use an existing shared login**, enter `work`, and check the
   destination and any identity provider before confirming. Existing site TOTP secrets stay in place.
   For a new site, save its own seed if desired. A password-only site needs none.
3. After changing the password upstream, choose **Update shared username and password** on any linked
   site. A successful sign-in updates the pair once. The other sites require fresh approval on next use.

**Save or replace TOTP for this site** and **Remove TOTP from this site** use the saved login. They
never update other sites. A password update keeps the existing seed unless you explicitly replace it
or the site's authentication configuration changed. **Switch login for this site** lets you enter a
private pair. **Forget credentials** removes this site's record and removes the shared pair when the
last site leaves. Confirmed `session_close` only revokes access. Existing private records stay private
until you link them. Use a case-sensitive name of 1–64 ASCII letters, digits, dots, underscores or
hyphens, starting with a letter or digit.

Use the updated static page (the same release as the server). With `link_via_agent`, a securl link or seal TOTP
factor must be enabled; a link alone would let the agent approve its own request. Existing securl factors are
separate from the upstream TOTP seed. Archery's workflow approvals and SQL restrictions are unchanged.

Storing the upstream password and TOTP seed together trades upstream factor separation for convenience: protect
the vault passphrase and host. The grant controls securl's use of the credential, not direct upstream access,
and cannot recall a request that has already been sent.

## Production deployment

![securl: production deployment architecture](docs/architecture.svg)

`securl` runs next to the agent (the nightly binary, `go install`, or the Docker image), as an MCP server on stdio or as a
daemon that the command line shares. Its config, encrypted vault and audit log live in one private directory (a volume in
Docker); the keys that protect what you type are kept in memory only. Nothing listens on a public port.

1. The agent, or a `securl` command, asks for a session or sends a request.
2. securl sends one link through the configured bot, when a person is needed.
3. You open it from Zulip or DingTalk, and compare the key code.
4. The link opens the static page from GitHub Pages (or your own copy). What it needs is in its `#fragment`, which the
   browser leaves out of its request to the page host.
5. The page encrypts what you type. With `zulip_links.answers` it posts it to a private Zulip channel; otherwise, or when
   that channel cannot be read, to a tunnel address (`ssh -R`, only while you are being asked).
6. securl reads the answer from the channel, or receives it through the tunnel on `127.0.0.1`, and decrypts it. Zulip and
   the tunnel provider see ciphertext only.
7. The site driver logs in, and requests go to the target inside your network with the credentials added by securl.

When no link can be delivered or answered, the vault can still be unlocked with `securl unlock --terminal`. SSH keys in the
vault are used through securl's agent socket, without leaving it.

## Security notes

- The static login page was reviewed in depth: see `docs/static-page-review.md` (findings, fixes, residual risks).
  Notably, the human must compare a short **key code** shown on the page with the one in the bot message
  before the page lets them submit, and after a link is accepted the page can only talk to that link's tunnel.
- A phone can be paired (`securl approver pair`, optional). Its app checks that this computer signed a request, and an answer without the
  phone's signature is refused, so a forged link, a changed message or a changed page gets nothing. See `docs/APPROVER.md`.
- Agent-supplied text (`reason`, SQL title/remark/SQL) is escaped before it is put in DingTalk markdown, so it
  cannot add links or formatting to the message the human acts on.
- `security.allowed_hosts` limits which sites the agent can target.
- The agent chooses the URL, so the HTTP client refuses this machine's own addresses (loopback, link-local, the cloud
  metadata endpoint) unless `security.allow_local_addresses: true`; it checks the address it actually connects to, so
  a name that resolves to one is refused too. Private networks (10/8, 172.16/12, 192.168/16) stay reachable: that is
  where your sites live. A redirect that leaves the site (another host or port, or https to http) is not followed,
  so a site cannot bounce a login request, body included, to a second host; list an SSO server in `allowed_hosts`
  if a site legitimately redirects to it.
- Unknown keys in `config.yaml` are an error at startup and in `securl doctor`, with a suggestion ("did you mean
  `allowed_hosts`?"), so a typo cannot silently switch a protection off.
- The `request` tool refuses Archery, so an agent cannot post or approve a workflow itself and skip the approval, the
  DDL check and the limits that the `archery_*` tools apply. `security.allow_archery_requests: true` lifts it; it is
  the owner's switch, and it is off by default.
- With no link bot, `security.link_via_agent: true` returns the login link to the agent to show the person. It is the
  owner's switch and off by default. It gives up one thing: the person no longer reads a message that securl itself wrote, so
  what the agent says about the link is not checked by anything. A configured robot always wins.
- **Databases** (`databases:`) are reachable only by the names the owner lists; an agent supplies no host, port or
  connection string. The account is typed by a person on the usual page and kept in the vault, and the password is never in an answer,
  an error, the audit log or a message (a query that echoes it has it removed; the user name is not a secret and is not). A `read_only` target runs every statement
  in a read-only transaction on a read-only session, after a lexical check that it is one statement that only reads; a
  `read_write` target rolls back a change that touches more than `max_changed_rows`, refuses DDL unless `allow_ddl` is
  on, and tells the team in DingTalk afterwards. `environment: prod` is refused when the configuration loads. securl
  cannot know that a host is really not production, and an agent can read whatever the account can: give the account
  only what an agent may do there, and no `dblink`, `postgres_fdw` or `FEDERATED` route to a production server.
- **Redis** (`redis:`) lets an agent read a Redis server the owner named, and change it only where the owner allows. It names a target;
  it never gives a host or a password (a person types the password once and it stays in the vault). A short allowlist of read commands is
  the default (no `KEYS`, scripts, `CONFIG` or `FLUSHALL`); `mode: read_write` adds ordinary writes through `redis_exec`, with a reason and
  a note to the team. Answers are marked as data, and the audit holds the command name and the argument count, never a key or a value.
  `environment: prod` is refused. Give the password only what an agent may do: that is the boundary that holds.
- **RocketMQ** (`rocketmq:`) lets an agent **read** messages from the topics the owner listed, over the broker's own protocol, with an
  AccessKey and SecretKey that a person types once. It cannot send or change anything, reading consumes nothing (no offset is committed),
  the newest messages come back first, a body is cut at a limit (or left out entirely), and the answer is marked as data.
- **Telegram** (`telegram:`) lets an agent speak in, and read from, the chats the owner names, through a bot. The agent names a bot
  and a chat; it never supplies a chat id, a token, an address or a parse mode. The bot's token is typed by a person on the usual
  page and kept in the vault, and it is in no answer, error, audit line or message (it is in the path of every Bot API request, so
  no error is ever made from what a transport or a server said). Text goes out as plain text, with a first line that securl writes
  and the agent cannot change, saying an AI agent sent it and from which machine; sends are limited per bot, not confirmed one by
  one, and audited (size and hash, never the text). **What an agent reads there was written by other people**, and every read says so;
  that lowers the risk of an instruction hidden in a group message and does not remove it. Reading is on by default and can be
  switched off per chat (`read: false`). `docs`: DESIGN.md, "Threat model", says what is and is not defended.
- **Zulip** (`zulip:`) lets an agent speak in, and read from, the channels the owner names, through a bot, one entry per server. The agent
  names a server and a channel; it never supplies a site, an email, a key, a recipient or Zulip's own name for a channel, and there are
  no direct messages. **The topic is the agent's to choose**, because a topic is a conversation: it is one line of at most 60 characters
  and everyone in the channel sees it. The bot's API key is typed by a person on the usual page and kept in the vault, and is in no
  answer, error, audit line or message; it goes only to the configured `https://` site. Text goes out behind a first paragraph that
  securl writes and the agent cannot change, saying an AI agent sent it and from which machine; **nobody can be mentioned** (`@**name**`,
  `@**all**` and the like are refused, not edited); sends are limited per server, not confirmed one by one, and audited (size and hash,
  never the text or the topic). **What an agent reads there, topics and names included, was written by other people**, and every read says
  so. A read keeps no state: the agent passes the last `message_id` to read on. `docs`: DESIGN.md, "Threat model".
- **DingTalk groups** (`dingtalk.groups:`) let an agent send to the groups the owner names, each through a custom robot of that group.
  **Send only**: a custom robot cannot read a group, so there is no tool that does. The agent names a group; it never supplies a
  webhook, an address, a mention or a message type. The robot's webhook (and its signing secret, if it signs) is pasted by a person on
  the usual page and kept in the vault; only `https://oapi.dingtalk.com/robot/send?access_token=...` is accepted, so a person tricked
  into pasting another address does not send the token there. It is in no answer, error, audit line or message. Text goes out as plain
  text (never markdown, which loads links and images by itself), nobody can be mentioned, and securl writes a first line that says an
  AI agent sent it. DingTalk throttles a robot that sends more than 20 messages a minute for ten minutes, so the default is 10 and no
  setting may amount to more than 20. Sends are not confirmed one by one, and are audited (size and hash, never the text). A login
  posts nothing, because DingTalk cannot check a robot without posting: a wrong webhook is found by the first send.
- `archery.allow_ddl: false` is enforced by a SQL scanner (comments, strings and `;` aware, MySQL executable
  comments included, `PREPARE`/`EXECUTE` refused, anything unparsable refused), not a pattern match.
- Every secret securl keeps (logged-in sessions, TOTP secrets) is in one **vault**: AES-256-GCM under a random master
  key that is wrapped with a key derived from your passphrase (argon2id, at least 16 characters). Nothing secret is on
  disk in the clear: no key file next to the data, and the OpenPGP keys that protect a link in transit live in memory
  only. The vault is locked when the process starts; the agent calls `vault_unlock`, you get a protected link and type
  the passphrase on that page. Wrong passphrases are slowed (3 free attempts, then 30 s doubling to 15 min). Make it
  with `securl vault init`, which also moves anything an earlier version left in plain files into it. Every reuse of a
  session is validated against the site first; stale entries are dropped.
- **The agent never holds a credential.** `session_open` says that a session exists, not what it contains; `request`
  sends an HTTP request with the session's cookies and tokens put in here, and removes them from the answer (every
  value in the encodings a server repeats them in, `Set-Cookie`, credential headers). The agent can reach only the
  session's own site, cannot supply a `Cookie` or `Authorization` header, and redirects are never followed off the site.
  The scrubber is a safety net with stated limits (see `MCP_TOOLS.md`), not the only layer.

## Set it up without editing YAML

```
securl config init                 # DingTalk robot + safety settings, with a test message
securl config site add https://gitlab.corp.example   # detects the driver, asks that driver's own questions
securl config site custom          # any other website: answer questions, no YAML
securl config site oauth https://docs.corp.example   # a site you sign in to at a provider in your own browser (Outline with Google): answer questions, no YAML
securl config site vault           # a HashiCorp Vault (dev, test, staging) signed in to with LDAP: which paths an agent may read; answer questions, no YAML
securl config db add               # a PostgreSQL / MySQL database (dev, test, staging): answer questions, no YAML
securl config db list              # what is configured; `db remove <name>` forgets one
securl config set                  # list every setting; `set <key> <value>`, `get`, `unset`, `show`
```

Each change is checked before it is saved (a typo such as `dingtalk.webhok` is refused with a suggestion), the
file stays private (0600), your comments are kept and the previous version is saved as `config.yaml.bak`.
Secrets are asked without echo and shown masked.

`securl config db add` asks for the name, the engine, the host, the port (the engine's own is offered), the environment
(dev, test or staging: production is not offered), which databases an agent may use, whether it may change data, and how
the connection is protected. Every answer is checked as it is given, with the check the server applies when it loads the
configuration. For scripts, give the answers as flags and nothing is asked:

```
securl config db add --name gm-dev-pg --driver postgres --host pg.dev.corp.example --environment dev --databases appdb
securl config db add --name gm-dev-my --driver mysql --host my.dev.corp.example --environment test --databases appdb \
  --mode read_write --yes-allow-writes [--allow-ddl] [--max-changed-rows 100]
```

A `read_write` target is the one answer that is a decision about risk: the guided setup asks you to confirm it, and a
script has to say `--yes-allow-writes`. No command asks for, or accepts, a database username or password: a person types
the account on the login page when an agent opens a session, and it is kept in the vault.

## First run

See `docs/OPERATING.md` for the full operator guide (setup order, per-site config, troubleshooting).

```
securl doctor                 # checks config, ssh, key dir, providers
securl doctor -tunnel         # starts each tunnel provider and fetches a page through it
securl doctor -send           # posts a test message through the selected link bot
securl doctor -site <url>     # no credentials: shows which driver/login method a site will get (use for every site)
securl page [dir]             # writes the static login page for local use
```

## Configuration

`~/.config/securl/config.yaml` (override with `-config`). Environment: `SECURL_DINGTALK_WEBHOOK`,
`SECURL_DINGTALK_SECRET`, `SECURL_TUNNEL_ORDER`, `SECURL_TELEGRAM_PROXY`. A bot token has no variable, flag or setting: a secret in
the environment is in every child process.

```yaml
dingtalk:
  webhook: https://oapi.dingtalk.com/robot/send?access_token=...
  secret: SEC...            # signing secret, if the robot uses "加签"
  keyword: login            # only if the robot requires a keyword
  at_mobiles: ["138..."]    # phone numbers to @mention: digits only; each message starts with "@number" for every one
  groups:                   # groups an agent may send to; `securl config dingtalk group add` writes this. NOT the robot above
    - name: ops             # what an agent calls it; the WEBHOOK is never here: a person pastes it at the first session_open
    - name: alerts
      sign: true            # the robot uses "加签": its signing secret is asked for on the page too, never written here
      keyword: deploy       # the robot's keyword, if it has one; securl writes it into its own first line
      # send_limit: 10      # messages the robot sends per send_window (DingTalk throttles it above 20 a minute for ten minutes)
      # send_window: 1m
tunnel:
  order: [pinggy, localhost.run, serveo, tunnl]   # ssh-j is TCP-only and is never used for the web API
  timeout: 20s
  # proxy: http://127.0.0.1:1080                    # http or socks5: for the ssh connections of the built-in providers and the check of a tunnel
  providers:                                        # extra servers
    - name: mycorp
      command: ssh -R 0.0.0.0:{{port}}:localhost:{{port}} jump.corp.example
      url: https://jump.corp.example:{{port}}       # or url_regex to parse a printed URL
web:
  page_url: https://leafai.github.io/securl/   # or file:///path/to/securl-page/index.html
  ttl: 10m                                          # per round
keys: {max_uses: 8, max_age: 24h}
sessions:
  persist: true               # keep logins (encrypted) so a new MCP server process reuses them; default false
mcp: {max_block_seconds: 50}
archery:
  allow_ddl: true            # false rejects CREATE/ALTER/DROP/TRUNCATE/RENAME (and PREPARE/EXECUTE, which hide SQL)
  default_group: dba         # Archery resource group when a call gives none
  wait_timeout: 30m          # default approval timeout
security:
  allowed_hosts: ["*.corp.example"]   # optional: the agent may only log in to matching hosts
  allow_local_addresses: false        # true lets the agent reach localhost / link-local / metadata addresses (dev only)
  allow_archery_requests: false       # true lets the request tool talk to Archery, which skips the approval gate of archery_run_sql
  credential_authorization_ttl: 24h   # lifetime of a remembered-credential grant
  link_via_agent: false               # true, with no link bot configured: the login link is returned to the agent to show you (see docs/OPERATING.md)
databases:                   # PostgreSQL / MySQL for dev, test or staging; `securl config db add` writes this
                             # production is refused (use Archery)
  - name: gm-dev-pg          # what an agent calls it; the agent never supplies a host or a port
    driver: postgres         # postgres | mysql
    host: pg.dev.corp.example
    # port: 5432             # default: the driver's own
    environment: dev         # dev | test | staging (required)
    databases: [appdb]       # the databases an agent may use; empty = any the account can open
    mode: read_only          # read_only (default) | read_write
    # allow_ddl: false       # read_write only: allow CREATE/ALTER/DROP/TRUNCATE/RENAME
    # tls: verify            # verify (default) | skip-verify | disable
    # max_rows: 1000         # rows one query may return (at most 10000)
    # max_changed_rows: 1000 # a change that touches more rows is rolled back
    # statement_timeout: 30s # per statement (at most 5m)
redis:                       # `securl config redis add` writes this; the PASSWORD is never here
  - name: cache
    host: redis.dev.example
    environment: dev          # dev | test | staging
    # port: 6379
    # username: app           # a Redis 6 ACL user (not a secret)
    # mode: read_only         # read_only (default) | read_write
    # tls: verify             # verify (default) | skip-verify | disable
    # max_items: 1000         # elements of a reply an agent is given
rocketmq:                    # `securl config rocketmq add` writes this; the keys are never here
  - name: mq
    namesrv: [ns1.dev.example:9876]
    environment: dev
    topics: [orders, payments]   # the only topics an agent may read: required, no wildcard
    # consumer_group: securl-reader   # must exist on the broker; no offset is ever stored under it
    # max_messages: 20        # newest messages one read returns
    # max_body_bytes: 4096    # 0: the metadata of a message and never its body
telegram:                    # bots an agent may talk through; `securl config telegram add` writes this
  proxy: http://127.0.0.1:1080   # optional; reaches api.telegram.org (http, https or socks5; may carry user:password, never shown)
  bots:
    - name: ops              # what an agent calls it; the TOKEN is never here: a person types it at the first session_open
      chats:                 # the only chats the agent can use; it names them, it never gives an id
        - {name: alerts, chat_id: -1001234567890}
        - {name: me, chat_id: 123456789, send: false}   # read: false / send: false switch one direction off
      # send_limit: 20       # messages the bot sends per send_window, across all its chats
      # send_window: 1m
      # read_messages: 50    # what one read returns when the call gives no limit (at most 100)
zulip:                       # Zulip servers an agent may talk through; `securl config zulip add` writes this
  - name: team               # what an agent calls it; the KEY is never here: a person types it at the first session_open
    site: https://yourorg.zulipchat.com   # https only, and never an address on this machine; the one place the key is sent
    email: robot-bot@yourorg.zulipchat.com   # the bot's email (a Generic bot)
    channels:                # the only channels the agent can use; it names them and never a topic here: it chooses the topic
      - {name: dev, channel: Dev Team}
      - {name: news, channel: announce, send: false}   # read: false / send: false switch one direction off
    # send_limit: 20         # messages the bot sends per send_window, across all its channels
    # send_window: 1m
    # read_messages: 50      # what one read returns when the call gives no limit (at most 100)
audit:
  enabled: true              # default; JSON lines (who/what/when, never secrets) in audit.jsonl next to this file
limits:                      # protect people from request floods; only requests that reach a person count
  per_site: 6                # per window (defaults shown)
  total: 20
  window: 1h
  reject_cooldown: 10m       # after a Reject, that site is paused
site_options:                # driver-specific settings
  gitlab:                    # LDAP-enabled GitLab: the LDAP tab is used automatically
    login_method: auto       # auto | ldap | standard (standard = local GitLab accounts)
    ldap_provider: ldapmain  # only if it differs from the name in the sign-in form
  kubesphere:                # LDAP users must log in through /oauth/login/<provider>
    identity_provider: auto  # auto (first LDAPIdentityProvider) | local | <provider name>
roots:                       # sites served under a path prefix: host -> full base URL
  elk.corp.example: https://elk.corp.example/kibana
aliases:                     # hostnames that do not hint at the product
  es.corp.example: kibana
  apm.corp.example: skywalking
oauth2_sites:                # a site behind an OAuth 2.0 front (AWS ALB OIDC action, proxy) with GitLab as the identity provider
  - name: skywalking         # the name of a built-in driver replaces it; "securl doctor -site <url>" shows what the site does
    match_host: skywalking   # or use aliases:
    idp:
      type: gitlab
      url: https://gitlab.corp.example   # required: the ONLY host the GitLab login is ever sent to
      # login_method: auto   # auto | ldap | standard, as site_options.gitlab
    # on_consent: approve    # GitLab's first-time "Authorize application" page: approve (default) | fail
    # probe: {path: /graphql, expect_status: 200}
oauth2_manual_sites:         # a site that signs you in at a provider you open yourself (Outline with Google): no password is typed or kept
  - name: outline            # needs security.link_totp; securl starts the sign-in, shows you the address, and plays the one you paste back
    match_host: docs.corp.example
    start_path: /auth/google # where the site starts a sign-in (default /)
    idp: {host: accounts.google.com}   # required: the ONLY host you are ever asked to open
    # callback_path: /auth/google.callback
    # probe: {path: /api/auth.info, method: POST, expect_status: 200}
sites:                       # any other website, no Go needed
  - name: grafana
    match_host: grafana
    steps: [{method: POST, path: /login, json: {user: "{{username}}", password: "{{password}}"}}]
    twofa: {detect_body: otp_required, step: {method: POST, path: /login/otp, form: {code: "{{code}}"}}}
    collect: {tokens: {access: data.token}, headers: {Authorization: "Bearer {{token:access}}"}}
    probe: {path: /api/user}
```

## Tools and resources

Every tool has a title and an output schema. Read-only resources: `securl://sites`, `securl://sessions`,
`securl://policy` (the limits that apply to the agent). The server also sends instructions on how to use the tools.

`vault_status`, `vault_unlock`, `session_open`, `session_wait`, `site_list`, `session_list`, `session_close`, `archery_instances`, `archery_groups`, `archery_query`,
`archery_run_sql`, `archery_wait`, `archery_workflow_status`, `archery_cancel`, `db_targets`, `db_query`, `db_exec`,
`telegram_targets`, `telegram_send`, `telegram_read`, `zulip_targets`, `zulip_send`, `zulip_read`, `dingtalk_targets`, `dingtalk_send`, `redis_targets`, `redis_query`, `redis_exec`,
`rocketmq_targets`, `rocketmq_read`.
Long operations return a `pending` result with an id after `max_block_seconds`; resume with `session_wait` /
`archery_wait`. `session_close` is one of them: it closes nothing until a person has typed `DELETE` on a page that names the
sessions (a database account is a password that cannot be recovered), so it answers `pending` and is resumed with its `close_id`.

## From the command line

Every tool is also a command, for a person at a terminal or a script: `securl <group> <command> --flag value`. The command
runs the same server in its own process and talks to it like any MCP client does, so it has the same checks, limits, request
policies and audit trail as an agent, and its answer never carries a credential.

```
securl session open --url https://gitlab.corp.example --reason "list merge requests"
securl request --url https://gitlab.corp.example --method GET --path /api/v4/user
securl request --url wss://app.corp.example --method GET --path /ws --messages hello --until done   # a WebSocket
securl db query --target gm-dev-pg --sql @query.sql
securl archery run-sql --url https://archery.corp.example --instance x --database y --title t --sql - < change.sql
```

- Every command, by the tool it runs: `securl session open|wait|list|close`, `securl site list`, `securl request`, `securl db
  targets|query|exec`, `securl telegram targets|send|read`, `securl zulip targets|send|read|follow`, `securl dingtalk targets|send`, `securl redis targets|query|exec`, `securl rocketmq targets|read`, `securl approvals status|end|policy`, `securl ssh key-list` and `securl archery instances|groups|query|run-sql|wait|workflow-status|cancel`. `securl session close`
  asks a person to confirm and waits for them. The flags of a command are `securl <group> <command> --help`. Besides the
  tools: `securl ssh generate|import|export|policy|delete|list|public|env`, `securl vault init|status|passwd|migrate`, `securl unlock`, `securl daemon` (and `status`, `install`, `uninstall`),
  `securl approver pair|list|remove|web`, `securl doctor`, `securl config ...`, `securl page [dir]` (write the login page to a directory, to host it yourself),
  `securl serve` and `securl version`. `-config <file>` and `--no-daemon` may stand anywhere; `--wait=false` makes a command
  that would wait for a person print the pending answer and exit `4` at once.
- A tool `group_name` is `securl group name` (`archery_run_sql` is `securl archery run-sql`); a tool with no group is one
  word (`securl request`). A field is a flag with its dashes (`max_block_seconds` is `--max-block-seconds`); `--help` lists
  them, with the tool's own description. The flags are read from the tool's input schema, so a field added to a tool is a flag
  from the next build on. A map is given as repeated `--header name=value`; JSON as `--json '{...}'`; a text value may be
  `-` (standard input) or `@file`; `@@x` is the text `@x`.
- **The answer is one JSON document on standard output; everything else (prompts, progress, a link for the person) is on
  standard error.** Exit codes: `0` answered, `1` the tool answered with an error (its JSON is the output), `2` the command
  line was wrong and nothing ran, `3` the configuration or the vault could not be set up, `4` still waiting for a person
  (the answer says how to continue: `securl session wait --login-id ...`).
- **The vault without a daemon.** Each standalone command opens the vault for itself and locks it again when it ends; a session
  one command opened is in the vault for the next. On a terminal it asks for the passphrase (no echo). With no terminal (a
  pipe, a script, an agent's shell) it never reads the passphrase from anywhere: not from standard input, an argument or an
  environment variable. It opens the vault the way an agent does, with a link for the person (DingTalk, Zulip, or on standard error
  with `security.link_via_agent`). `securl vault status`, `securl vault init` and `securl vault passwd` are unchanged.
- `securl` with no arguments, or with only flags (`securl -config file`), is still the MCP server on standard input and
  output, exactly as an MCP client's configuration starts it; `securl serve` is the same server by name. An unknown word is
  an error, not a server that waits for input.
- **A daemon.** `securl daemon` runs one long-lived server in the foreground; a session supervisor such as the packaged
  user-level systemd unit manages it in the background. CLI commands then talk to it instead of each starting their own, so the vault is unlocked once and the session of one command is there for the next without a passphrase
  each time. `securl daemon status` says whether one is running and whether its vault is open. Commands use a running daemon by
  themselves (and say so on standard error when there is none and they run alone); `--no-daemon` makes a command run alone.
  The daemon starts locked and is opened the way an agent opens a server: the first command that needs the vault sends you the
  link, and you type the passphrase on its page. `securl unlock` does only that: it asks the running daemon to open its vault,
  waits for you, and exits 0 when it is open (4 if nobody answered in time, 3 if there is no daemon). **On a terminal, when no tunnel works,** no link can be sent, so `securl unlock` (and any command that finds the daemon locked) asks for
  the passphrase right there, without echo. It goes to the daemon over the socket in an exchange of its own that no tool offers, under the
  same limit on wrong ones as the page. `securl unlock --terminal` asks there at once, for a link that does not work. Without a terminal it is never read. Without a robot, set `security.link_via_agent` and the
  link is printed on the terminal.
  **What this changes:** while the daemon is unlocked, every process of your user can use its sessions through the tools
  (never a credential). The socket is `0600` in a directory only you can write, the peer's user is checked on every connection,
  and the vault locks again after `vault.idle_lock` (set it: the default is to stay open). It is not available on Windows.
  See `DESIGN.md`, "Threat model".
- Two tools have no command: `vault_unlock` (a command opens the vault for itself) and `vault_status` (`securl vault status`
  already exists).

### Read-only Archery walkthrough (CLI)

With the CLI daemon running and the account already initialized, run as the vault owner:

```bash
securl daemon status
securl unlock
securl session list
securl archery instances --url https://archery.corp.example
securl archery instances --url https://archery.corp.example --instance '<instance>'
```

Replace the example URL and `<instance>` with values from your deployment and the first instance list; the angle-bracket
placeholder is not literal shell syntax. The first call lists permitted instances; the second returns databases for
that instance. If no site session exists, Archery tools ask the person to log in by link, then return the requested
result. These commands list metadata only: they do not execute SQL or create change workflows. Reuse valid sessions;
never run `session close` as cleanup after a query. For direct non-production database targets, `securl db targets`
lists configured targets instead; it is not the Archery instance list.

## Adding a website

Describe it in YAML (`sites:` above), or write a Go driver: implement `site.Driver` in
`internal/site/<name>/`, call `site.Register` in `init()`, blank-import it in `main.go`. A driver asks the human
through `ask.Ask(ctx, "login", ...)` and, when the site wants a second factor, again with `"totp"`; the flow
turns each call into its own protected link. Return `site.ErrBadCredentials`, `ErrLoginRejected` or
`ErrUnreachable` (wrapped) so the agent gets a precise error code.

## Testing

`go test ./...` — unit tests, the config wizards, the audit log and rate limits, MCP output schemas validated against real results, fake-site driver tests, a real `ssh`/`sshd` reverse-tunnel test (skipped without
them), and (when Node + Playwright + Chromium exist) browser end-to-end tests that drive the real page through the full MCP → DingTalk → tunnel → decrypt → login path.

## Docker

```
docker build -t login --build-arg VERSION=$(git describe --tags --always) .
docker run -it --rm -v securl-data:/home/securl/.config/securl securl vault init
docker run -it --rm -v securl-data:/home/securl/.config/securl securl config init
docker run -i --rm -v securl-data:/home/securl/.config/securl securl          # the MCP server (stdio)
```

The image contains `ssh` (tunnels), runs as a non-root user and keeps config, keys and the audit log in the volume.
`securl version` prints the build.

## Two optional TOTP factors

```
securl config totp init     # make the secrets, register them in your authenticator (1Password: 10 min is its maximum period)
```

An **unlock code** (long period) hides the site, the tunnel address and the one-shot password in the protected link until
you type the code in the page; a **sealing code** (30 s) is mixed into the key that seals what you type. They sit on top of
the always-on AES-256-GCM seal and the OpenPGP layer, are never sent anywhere, and are not a substitute for either. See
`DESIGN.md` 4.2a for what they do and do not protect against, and `docs/OPERATING.md` for the commands.

## Answer on a paired phone (optional)

With the Securl Approver app (`android/`, Android 11 or later) a request is answered on a phone that was paired with this computer, with a
fingerprint, instead of on the web page. The app shows the site with its scheme, the agent's reason and what securl will do, and accepts
only requests that this computer signed.

```
securl approver pair          # shows a code to scan; compare the six digits
securl approver list
securl approver remove <id>   # a lost phone
securl approver activate      # answer in the app, connected through this computer's SSH server
securl approver web on|off    # let the web page answer too (off once a phone is paired)
```

With the `approver` settings the app keeps a connection to the daemon, through the computer's SSH server, on a private network or a VPN: requests appear in
it by themselves, with no link and no tunnel, and a link is sent only when the app is not open. The app can fill in a login from
1Password or another password manager of the phone.

`docs/APPROVER.md` has the set-up, what it does and does not protect against, and the protocol.

## Roadmap

Sharing one gateway between several agents (network transport, caller identity, session isolation), keeping
credentials away from the agent (`login_request`), token renewal and more authentication methods are planned:
see `docs/ROADMAP.md`.

## What has and has not been verified

Verified in automated tests: key rotation, PGP round trip between openpgp.js and Go, round API validation,
tunnel banner parsing and fallback (with a fake `ssh`), real HTTP traffic through a real `ssh -R` forward
(local `sshd`), `ssh` accepting every built-in provider command line, DingTalk signing, the full login/2FA/reject flow in a
real browser, and every site driver against *fake* servers that imitate the flows.
**Archery**: both **1.x (checked against v1.12.0)** and the newer REST generation are supported and detected at
login. Endpoints, payloads, session/CSRF handling and the 2FA flow were checked against the Archery source code
of both generations, then exercised against fake servers that reproduce those contracts (including 1.x's HTML
error pages).

**Verified against live systems** (a real DingTalk robot, the SSH tunnel, the real login page and real accounts). In every
case the session was used on the site's own API, and a forged or missing credential was refused by the site:

| Site | What was exercised |
|---|---|
| Archery 1.x | login with TOTP, instances, groups, read-only queries, submit and cancel of a no-op workflow, Reject and the cool-down |
| Nightingale v7 | login, token used on its API |
| KubeSphere 3.4.1 | LDAP login the way the web console does it (JSON body with `title`, success as 302 with the tokens in `Set-Cookie`), token probe |
| GitLab 19.2 (JiHu) | LDAP login with TOTP |
| Kibana 7.9.3 | login with the flat `{username,password}` body, session probe, search through the console proxy |
| Jenkins 2.226 | login (`j_acegi_security_check`), success decided by the `anonymous` flag of `/whoAmI/api/json`, the session-bound `Jenkins-Crumb` equals what `crumbIssuer` issues, a job listing that anonymous users get a 403 for |
| SkyWalking 8.9.0 | no login needed: the URL answers and the GraphQL API returns data |
| SkyWalking behind an AWS ALB with GitLab OIDC | tested against fakes only (a GitLab and an ALB-style front, with one-use codes and a state that changes on every request); not yet run against a real ALB |

Real runs also found and fixed bugs that the fake servers had hidden: KubeSphere's request body and success response, its token
probe (it accepted any token, because the redirect to the login page answers 200), and Kibana 7.x's request body; and, in the
tunnel, a provider whose process was alive while its public name was not routed (the link is now checked before it is sent). The
two optional TOTP factors (unlock code of 10 minutes and sealing code of 30 seconds, both 8 digits, in 1Password) were exercised
live on Kibana and Jenkins.

What each driver was checked against in the source, besides the live run above:

**Jenkins** (2.226) was checked against its source: the login form action is read from the page
(`j_acegi_security_check` in 2.226, `j_spring_security_check` in newer releases), success is decided by
`/whoAmI/api/json` (an anonymous visitor also reports `authenticated: true`, so the `anonymous` flag is used), and
the session-bound CSRF crumb is returned as the `Jenkins-Crumb` header for POST requests. Core Jenkins has no
2FA; a 2FA plugin's extra step is reported as an error, not guessed. **GitLab** was checked against the GitLab source (16.8 and master): classic server-rendered forms, the LDAP tab
(`/users/auth/<provider>/callback`) and current GitLab's Vue sign-in and 2FA steps. **KubeSphere** 3.4.1 was checked
against its source and a browser capture of a real console login: LDAP users must use `/oauth/login/<provider>`
(the local `/oauth/token` grant cannot authenticate them), the provider is discovered from the published OAuth
config, the body is JSON, and success is a 302 whose `Set-Cookie` carries the tokens. A wrong password and an
unreachable LDAP both answer `200 {"status":500}`, so that message names both causes. **Kibana**'s login route and provider discovery were checked against
its source, and 7.9.3 against a live site. **Nightingale** (v7) was checked against its source: login payload, the optional math-image captcha (shown to
the human inside the login step) and optional RSA password encryption.

**Not verified against live systems:**
- the individual SSH provider services (use `securl doctor -tunnel`);
- Kibana's, Jenkins's and KubeSphere's second-factor paths: stock versions have none, and the retry path for custom setups is a
  guess that has never run against a real one (a 2FA plugin's extra step on Jenkins is reported as an error, not guessed);
- Nightingale's optional captcha and RSA password encryption (this instance has neither);
- other versions than the ones in the table: GitLab 16.8, Kibana 8.x, Nightingale versions other than v7 and the newer
  Archery REST generation were checked against their source (and fake servers) only; the versions in the table are the ones
  that were run.

## Licence

securl is under the [MIT licence](LICENSE). The third-party code it includes keeps its own licences: see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
