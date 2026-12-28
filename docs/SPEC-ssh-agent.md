# SSH keys, an SSH agent socket, and one approval expiry

Status: implemented.

## Goal

securl keeps SSH private keys in its vault and signs with them through an ssh-agent socket, so that
`ssh`, `git` and commit signing work without a key file on disk. Keys are Ed25519 or a
post-quantum hybrid. The socket does SSH signing and nothing else.

All approvals, for websites and for SSH keys, expire at the same moment.

## Key types

| Type | Algorithm | Who accepts it |
|---|---|---|
| `ssh-ed25519` (default) | Ed25519 | every current OpenSSH |
| `ssh-mldsa44-ed25519` | ML-DSA-44 and Ed25519 together | OpenSSH 10.6 and later, on both ends |

No RSA, ECDSA or DSA. The standalone ML-DSA types in `golang.org/x/crypto` are left out: OpenSSH
does not accept them.

## Toolchain

The post-quantum types need Go 1.27 (`crypto/mldsa`) and `golang.org/x/crypto` 0.62. `go.mod`, the
workflows, the Dockerfile and `minGo` in `toolchain_test.go` move from 1.26.9 to 1.27.5.
`govulncheck` is run again on the new toolchain before the change is merged.

## Socket

- A second Unix socket, `ssh.sock`, next to the daemon's `d.sock`, served by the daemon only. Same
  directory rules and same-user peer check.
- securl never sets `SSH_AUTH_SOCK` itself. A person points it at the socket; `securl ssh env`
  prints the line.

| Request | Behaviour |
|---|---|
| list identities | public keys; none while the vault is locked |
| sign | after approval |
| add, remove, lock, unlock, extensions | refused |

No password, token or one-time code is ever served on this socket.

## Approval

Any process of the user can open the socket, an agent's shell among them, so nothing sent over the
socket can stand for a person's consent. A signature is approved on the protected page, reached by
the same link as a login.

| Policy | Meaning |
|---|---|
| `ask` (default) | a person approves the key; it may sign until the shared expiry |
| `always-ask` | a person approves every signature |
| `allow` | no question |

- A person types `APPROVE` on the page. The page needs a DingTalk or Zulip link bot: a link handed to an agent is not
  consent. The usual limits on how often a person is asked apply.
- The page names the key, what is signed when the data shows it (an SSH login and its user name, or
  an `ssh-keygen -Y` namespace such as `git`), and the calling program and process id.
- One question per key is out at a time. Refusal, no answer within 5 minutes, or a locked vault
  means the signature is refused.
- Every use is audited: time, key fingerprint, what kind of data, program. Never the data.

**What `ask` does not protect against:** until the expiry, any program of the same user can use an
approved key. Keys for important hosts should be `always-ask`.

## One expiry for all approvals

Today each website approval lasts 24 hours from its own start, so they end at different times.
Instead there is one approval period, shared by website approvals and SSH key approvals.

- The first approval starts the period: 24 hours by default
  (`security.credential_authorization_ttl`, the existing setting).
  A login a person types on the page counts as an approval, whether or not the credentials are
  remembered.
- Anything approved during the period ends when the period ends. Each site and key is still approved
  by name; approving one approves no other.
- After the end, the next approval starts a new period. Nothing from the old one carries over.
- An approval never extends the period. One given shortly before the end lasts only that long, and
  the approval page shows the end time before the person agrees.
- Locking the vault or restarting stops all use. Unlocking within the period restores the approvals,
  as website approvals do today.
- `securl approvals end` ends the period at once.

`securl approvals status` shows the end time and what is approved until then. `session_list`, the
approval page and every refusal show the same time.

**Existing approvals.** On the first unlock after the upgrade, the period ends at the earliest expiry
among the approvals still valid, and the others are shortened to it. So no approval lasts longer than
what the person agreed to; some end sooner, once. An approval made with a longer setting is shortened
the same way. A saved session of a site without remembered credentials counts as approved when it
was obtained; one older than the period ends at the upgrade.

**Website sessions.** No session is used after the period ends, including sessions of sites whose
credentials were not remembered. A site may still end its own session earlier; with remembered
credentials securl signs in again, otherwise a person is asked, as today.

Not covered: saved database, Redis, chat and other tool credentials, which have no approval expiry
today.

The period is one vault entry, changed in the same transaction as the approval, so several securl
processes cannot start two.

## Kinds of approval

An approval is of a kind: `web` or `ssh`. Each kind has a mode, kept in the vault:

- `shared`: its approvals belong to the period above. The default for `web`.
- `separate`: the kind has a period of its own, with the same rules. The default for `ssh`.
- `always-ask`: nothing lasts; every signature is asked for, even with a key set to `allow`. Only for `ssh`: one task on a
  website is many requests, and a request never asks a person.

For a key, the stricter of the mode and the key's own policy counts. Changing a mode needs the vault passphrase in a terminal and
ends the approvals of that kind. A mode that cannot be read approves nothing.

`securl approvals end web|ssh` ends one kind and `securl approvals end` ends all. An approval that was ended is not valid again
when a later one joins a period that another kind still runs. After the upgrade SSH keys approved in the shared period are asked
for once more.

## The sockets

The daemon removes both sockets when it stops, replaces one left by a crash, and refuses to start while another daemon is alive.
While it runs it looks at the files every 2 seconds: one that was deleted, or replaced by a socket nobody listens on, is made
again; one that another live process listens on is left alone. An SSH socket that cannot be made is tried again, and
`approvals status` says why.

## Commands

```
securl ssh generate <name> [--type ed25519|mldsa44-ed25519] [--comment TEXT]
securl ssh import <name> <private-key-file> [--comment TEXT]
securl ssh export <name> <output-file> [--unencrypted]
securl ssh policy <name> ask|always-ask|allow
securl ssh delete <name>
securl ssh list
securl ssh public <name>
securl ssh env
securl ssh key-list
securl approvals status
securl approvals end [web|ssh]
securl approvals policy <web|ssh> shared|separate|always-ask
```

`generate`, `import`, `export`, `policy`, `delete`, `list` and `public` run in their own process, need a terminal, and ask for
the vault passphrase there, which an agent does not know. None of them is reachable through the daemon's socket or as a tool.
`key-list` is the command of the one read-only tool, `ssh_key_list`. `approvals status` shows approved keys as `ssh:<name>`.

### Import and export

- `import` takes OpenSSH and PEM private key files with an Ed25519 or hybrid key, asks for the
  file's passphrase when it has one, and refuses other key types. It does not delete the source
  file; it says to.
- `export` writes a new file with mode `0600` and never overwrites one. The file is encrypted with a
  passphrase of at least 8 characters typed twice; `--unencrypted` writes it in the clear, as `agents` does, and says so.
- Both are audited with the key's fingerprint.
- Moving from `agents`: `agents ssh-key export <alias> <file>`, then `securl ssh import`, then delete
  the file.

## Code

| Package | Content |
|---|---|
| `internal/sshkeys` | keys and policies in the vault |
| `internal/sshcli` | the key commands |
| `internal/sshagent` | the agent protocol (`x/crypto/ssh/agent`) |
| `internal/approval` | the shared period, used by `remember`, `session` and `sshagent` |
| `internal/mcpserver` | approval flow, `ssh_key_list`, audit |

Cryptography is the standard library and `x/crypto`; nothing is written here.

## Order of work

1. Toolchain update, on its own.
2. The shared expiry for website approvals, with the upgrade of existing ones.
3. Keys in the vault and the key commands, import and export included.
4. The socket with signing and approval, using the same expiry.

## Tests

- Signatures of both types verify (the hybrid algorithm itself is tested against its vectors in `x/crypto`).
- `ssh-add -L`, `ssh` to a real `sshd` and `ssh-keygen -Y sign` (what `git commit -S` does) through the socket with Ed25519.
- Refusal for: locked vault, no answer, rejected page, expired approvals, `add` and extension requests.
- Two sites and two keys approved at different times expire together.
- Upgrade: existing approvals are shortened to the earliest one and none is extended; an expired one
  stays expired.
- Two processes approving at once end up in one period.
- After the end, a cached session is refused, remembered or not.
- Export then import gives the same public key, encrypted or not; export never overwrites; import
  refuses RSA and ECDSA.
- The commands that change or reveal keys fail without a terminal and with a wrong passphrase.
- No tool answer, log or audit line contains a private key.

## Not in this design

Post-quantum encryption of the vault or of the login link (tracked separately), SSH certificates,
showing the destination host (`session-bind@openssh.com`), moving keys between machines.
