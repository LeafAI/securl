# Securl Approver: answer on a paired phone

Without it, a person answers a request on securl's web page. The page is good at keeping a credential from everybody on the way, but it
cannot know who made the link: a person compares the key code with the message, and trusts the bot that delivered it and the site that
serves the page. A phone that was paired with the computer needs neither. The app (`android/`) checks that the computer signed the
request, holds the form and the encryption itself, and signs the answer with a key that the phone releases for one fingerprint.

It is optional. With no phone paired, links and answers are exactly what they were.

## Set it up

1. Build the app (Android 11 or later) and install it: `cd android && ./gradlew assembleRelease`, signed with a key of your own.
2. `securl approver pair`, on a terminal. It asks for the vault passphrase and shows a code. Scan it in the app and confirm there with
   the fingerprint.
3. The phone and the terminal show the same six digits. Compare them, and answer `y` on the terminal.

With the `approver` settings (below) the phone has to be in a network that reaches the computer's SSH server; without them, pairing goes
through a tunnel.

From then on:

- Every link is signed for the app and **the web page's answer is refused**. `securl approver web on` accepts both, `web off` goes back.
- A link still arrives through DingTalk or Zulip and still opens the page; the page has one button, which opens the app, and asks for
  nothing. Sharing the message to the app, or pasting the link into it, works too.
- `securl approver list` shows the phones. `securl approver remove <id>` ends the pairing with one, at once, also in a running daemon.
  When the last one is removed, the page answers again. Do that when a phone is lost.
- The first time, restart a daemon or an MCP server that is older than this feature. Publish the page of the same release (page
  version 7): an older one refuses the link of an app-only request.

The app asks for a fingerprint for every answer, also for a Reject. On a phone with no fingerprint reader it asks for the screen lock.
Enrolling another fingerprint destroys the keys, and the phone has to be paired again: whoever adds a finger must not inherit them.

### Connected, without links

On a private network (an office network, a VPN) the app can keep a connection to the daemon, through the SSH server that the computer has
already. Requests then appear in the app by themselves, and there is no link, no message and no tunnel. **securl opens no port**, not even on
the computer itself: the SSH server hands the phone to a Unix socket.

`securl approver activate`, on a terminal of that computer, turns it on. It says what it will change and asks first, and then

1. adds the settings to the configuration. The address is the one by which you came in over SSH; elsewhere say it:
   `securl approver activate 10.0.0.5:22`;
2. makes a key, and adds it to your own `~/.ssh/authorized_keys`, held to this one use:
   `restrict,command="/usr/bin/securl approver relay /tmp/securl-approver-1000" ecdsa-sha2-nistp256 ...`
3. pairs the first phone. The code has the key, so nothing is typed on the phone, and more phones need only `securl approver pair`.

`securl daemon -app` does the same and then starts the daemon, with its vault open, so one command is all: the first time it shows the code,
later it just starts. After `activate`, restart the daemon yourself. Until a phone is paired requests go out as links, and they do so again when the last one is removed. To close the
way itself, take out the line and the settings.

**An account for this alone is safer**, above all when yours can become root: the restrictions in that line are then not all that stands between
the key and your account. It takes an administrator, once. The account needs a home directory and a shell such as `/bin/sh`, must be able to run
the `securl` binary, and must have no password, no `sudo` and no group that gives more (`docker` is as good as root). Write the settings
yourself, and `activate` prints the line for its `authorized_keys`:

```yaml
approver:
  address: "10.0.0.5:22"
  user: securl-phone
```

A phone that was paired before has to be paired again. An address that changes needs a new pairing too, so give a fixed address or a name.

`restrict` and `command=` are what holds the key to this one use: whatever a client asks for, the server runs the relay, which joins it to
the two sockets that securl has for phones and has no other answer. **Never add the key without them.** Who
has the key and is in the network reaches securl's handshake, which wants the key of a paired phone. The key is the same for all phones. When a
phone is lost, remove it (`securl approver remove`); to change the key as well, take the line out, delete `approver-relay.key` beside the
configuration, and run `securl approver activate` again.

The sockets are in `/tmp/securl-approver-<user id>` (`approver.dir` names another place that both accounts reach). securl asks the system who is
on the other end, and takes connections of that one account only.

- **Only paired phones get in, and the app connects only to computers whose code it scanned.** Neither side searches for the other, and
  anybody else is turned away before anything is said. Removing a phone ends its connection within seconds.
- The app is connected while it is open, and for a minute after. When no phone has said within 3 seconds that it has a request, the
  link is sent as well, by DingTalk or Zulip or through the agent (`security.link_via_agent`). It opens the app, which connects and answers
  over the connection, so the phone must still be in the network. If no link can be sent, the request waits for the app until it expires.
- With `securl approver web on`, or with a phone that was paired without a connection, requests go by link as before.
- It needs the daemon (`securl daemon`, or `serve --transport` with a socket). A command that runs by itself sends links.

## Fill in from 1Password

The app offers the phone's password manager for the user name, the password and a one-time code, through Android's autofill: the
button at the right end of the field, or a tap into the field. Choose 1Password once, in the system's settings; the app has a button for that while none is
chosen. The app gives it the site of the request, which the computer signed (for a site with a separate login service, that service), as a
browser does. Whether the password manager then offers only that site's login is its own decision; look at the entry you pick. What
it fills in stays in the form until the person submits it with the fingerprint, and the app never lets it offer to save what was typed.

## What it protects against, and what not

| | Web page | Paired app |
|---|---|---|
| Somebody sends you a link of their own | you notice that the key code differs | refused: not signed by your computer |
| The bot, or whoever runs the chat server, changes the link | not noticed if the key code is changed as well | refused |
| The host of the page serves other JavaScript | it reads what you type | the page is not used: it has no form, and an answer from it is refused |
| A leaked link is answered by somebody else | accepted while the link is good | refused: no signature of a paired phone |
| The tunnel provider | sees and can delay ciphertext | the same; with a connection there is none |
| The site is plain http | the site name shows no scheme | shown in red, with a warning |

It does not help when:

- **the computer is taken over.** Whoever controls it can sign any request, or change what securl does with an answer.
- **the person approves something they should not.** The agent's reason is shown as the agent's words; nobody has checked it.
- **the phone is taken over** while its owner confirms.
- **somebody sees the pairing code** and answers it first. The six digits then differ: answer `n`.

## Where the keys are

- The computer's key (Ed25519) and the list of phones are in the vault, as `approver/pairing`. A copy is in `approver.json` in the
  directory of the vault, mode 0600, because the request to open the vault has to be signed while the vault is locked. Another process of
  the same user can read that copy; securl does not defend against one (see `DESIGN.md`, "Threat model"). It is used for nothing but
  the request to open the vault, and it is compared with the vault's own entry whenever the vault opens; a copy that was changed is put
  right and the audit log says so (`phone_pairing_restored`).
- The phone has one key (ECDSA P-256) for each computer, in the Android key store. It cannot be exported. For a connection it has a second
  one, which needs no fingerprint. That one only connects: whoever could use it would see the requests, and could answer none.
- The key that the daemon shows to phones is derived from the computer's key, and is another one.

The audit log has `phone_paired`, `phone_removed`, `phone_page` and, for every answer that was taken, `phone_answer` with the phone.

## The protocol

Base64url has no padding. A key's id is the first 8 bytes of its SHA-256, in hex: of the 32 bytes of the computer's key, and of the
SubjectPublicKeyInfo of the phone's.

### A request

It is the usual link with parameters added, `securl-approver://request?<fragment>` for the app. `v` is `3` when only the app may answer
(an older page refuses it) and `2` when the page may too.

| | |
|---|---|
| `ac` | id of the computer |
| `ax` | when the link ends, Unix seconds |
| `ao` | the site with its scheme; not for a request that is no login |
| `ah`, `aw` | title and warning of a request that is no login (opening the vault, closing a session) |
| `ar` | the agent's reason |
| `ad` | what securl will do |
| `as` | the signature; always the last one |

With `security.link_totp`, `ao`, `ah`, `aw`, `ar` and `ad` are in the encrypted part (`e`), as `x`, for they tell the site.

`as` is Ed25519 over `securl/approver/request/v1`, a newline, and every character of the fragment before `&as=`. The app verifies the
characters it received, before it reads anything but `ac`; nothing is decoded and encoded again.

### An answer

It is sealed and encrypted as the page does it. The envelope inside the OpenPGP message has two more fields, `phone` (the id) and `sig`
(base64url of a DER signature, ECDSA with SHA-256) over these, joined by newlines:

```
securl/approver/answer/v1
<id of the computer>
<fingerprint of the OpenPGP key, upper case>
<mode>
<round>
<hex of SHA-256 of the site, as the seal binds it>
<nonce of the envelope>
<sealed>
```

So a signature is good for one answer to one round. A missing or wrong one is refused with 403, before the answer is used.

### Pairing

The code is `securl-pair:1?` with `u` (a one-time address on the tunnel), `s` (16 random bytes), `k` (the computer's key), `n` (its name)
and `x` (when it ends: 5 minutes). The app takes one only from its camera, never from a
paste, another app or a web page. (A debug build takes a paste, for an emulator.)

The phone posts `{"key", "link", "name", "mac", "sig"}` to `u`; `link` is the key it connects with, or empty. Both `mac` (HMAC-SHA256 with `s`) and `sig` (the phone's key) are over
`securl/approver/pair/v1`, `k`, `key`, `link` and `name`, joined by newlines. The MAC shows that the phone saw the code, the signature that it has
the key. The tunnel sees neither `s` nor a way to put another key in. It then asks `u` for the state, `waiting`, `done` or `refused`.

The six digits are the first 8 bytes of HMAC-SHA256 with `s` over `securl/approver/check/v1`, `k` and `key`, joined by newlines, as a
big-endian number modulo 1,000,000.

### The connection

The code also has `ra` (the SSH server, host:port), `ru` (the account), `rh` (the server's Ed25519 host key), `rk` (the relay key: the P-256
number and its uncompressed point) and `h` (securl's own Ed25519 host key); `u` is `securl-approver://direct/<path>`. The phone logs in there and
asks for `connect`, or `pair` for the pairing. What follows is a second SSH connection, inside that channel and with securl itself.

Almost nothing of SSH is there: no user, no password, no shell, no command, no file and no forwarding. The phone
shows its connection key, `link`, for ECDSA on P-256 (`ecdsa-sha2-nistp256`), opens one `session` channel and asks for the subsystem
`securl-approver`. In it, both sides send JSON objects, one on a line:

| From securl | |
|---|---|
| `{"show": id, "link": ...}` | a request, as the usual link; the same id again replaces it |
| `{"gone": id}` | it was answered, or is over |
| `{"all": true}` | those were all that were open when the phone connected |
| `{"id", "status", "body"}` | the answer to a call |

| From the phone | |
|---|---|
| `{"got": id}` | it has the request |
| `{"id", "method", "path", "query", "body"}` | a call to `/<path>` of an address `securl-approver://direct/<path>`: what would go through a tunnel |

So a request, an answer and a pairing are the same with a connection as without; it only carries them.

## Working on the app

`cd android && ./gradlew testDebugUnitTest assembleDebug`, with an Android SDK (platform 36). A debug build accepts `http://127.0.0.1`
addresses, for `adb reverse`, and allows screenshots; a release build does neither.

`internal/approver/interop_test.go` and the app's unit tests check each other through two files in `android/app/src/test/resources/`: links
and a pairing code that securl made, and answers that the app made. The top of the Go file says how to make them again.
