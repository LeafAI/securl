# Securl Approver: design

Status: built for Android, iOS and macOS. Windows, Linux and the web are not.

The approver is an app that answers securl's requests in place of the web page. securl and the app exchange signed, encrypted messages
through a messaging channel, Zulip first. Both only make outgoing HTTPS connections, so there is no tunnel, SSH server or open port.

## Rules

1. **After it starts, securl sends nothing until a person has unlocked it in a terminal.** This includes a start after a crash or an upgrade.
2. **While any device is registered, securl never sends a link.** Every request is encrypted to the registered devices. No setting changes
   this, and a request that cannot be delivered fails; it does not fall back to a link.
3. **The app never asks for the vault passphrase.**
4. **Adding or removing a device needs the vault passphrase, typed in a terminal.** Otherwise an agent could add a device of its own, or
   remove the last one to bring links back.

With no device registered, links work as they do today, except for rule 1. **Once a device is registered, a link that asks for the passphrase
is false**, whoever seems to have sent it.

## One daemon

securl runs as one daemon for each user, and **the command line over the daemon's Unix socket is the recommended way to use it**, for people
and for agents that can run commands. The daemon alone holds the open vault, the sessions, the devices and the channel. Everything else is a
client of the socket (mode 0600, and the user on the other end is checked, as today):

| Client | Today | With this design |
|---|---|---|
| `securl <command>` | uses the daemon; without one, runs by itself | uses the daemon; without one, says how to start it |
| `securl`, started by an agent for MCP | its own server and vault, unlocked separately | passes MCP between stdio and the daemon |
| `securl unlock` | sends a link, or asks in the terminal | asks in the terminal; the passphrase goes over the socket, outside MCP |

So one unlock in a terminal serves the command line and every agent. While securl is locked, agents get an error that asks the person to run
`securl unlock`.

- `--no-daemon` still runs one command by itself. It asks for the passphrase in the terminal and never sends an unlock link.
- `securl -daemon` still serves stdio and the socket from one process, for example in a container, where `docker exec -it` reaches
  `securl unlock`.
- **Windows has no daemon today**, because securl cannot check there who is on the other end of the socket. Until it can, this design does
  not cover securl on Windows, and it stays as it is. The app on Windows is not affected.

## Unlocking

| State | With a device | Without a device |
|---|---|---|
| Just started | terminal | terminal |
| Idle | fingerprint in the app | link to the web page, passphrase typed there |

The terminal also works while idle.

### Going idle

After `vault.idle_lock` without use, a timer (today there is none: the vault is wiped only when something next looks at it):

1. makes a random one-time key and encrypts the vault's master key with it;
2. encrypts the one-time key to each device, and keeps only these results;
3. wipes the one-time key, the master key and the decrypted credentials.

Without a device, steps 1 and 2 are left out: the passphrase opens the vault from disk.

These stay in memory, because securl needs them to ask: the signing key, the bot key and the device list, or, without a device, the bot
key and the TOTP secret.

### Waking up

The request carries the one-time key as it was encrypted for that device. After a fingerprint the app decrypts it and returns it,
encrypted to the request's own key. securl restores the master key. The next idle period uses a new one-time key.

## Channel

A small interface: send, read since a point, mark as done. A channel fits if its bot can both send and read.

| | Personal (default) | Critical environments |
|---|---|---|
| Bots | 1, shared | 2: securl's and the app's |
| Channels | 1 private, a topic each for requests and answers | 2 |
| Lost device | remove it, replace the shared bot key everywhere | remove it, replace the app's bot key |

Trust comes from signatures, never from the bot. A stolen bot key can read encrypted messages and disturb the channel; it cannot
approve anything.

The bot keys move from files beside the configuration into the vault.

## Pairing

1. `securl device add` asks for the passphrase and shows a QR code, good for 5 minutes: securl's public signing key, the channel, the
   bot key and a one-time secret.
2. The app makes its keys and replies through the channel with its public keys, encrypted and authenticated with the one-time secret.
   Only then does securl choose a random number and send it, so that nobody can look for keys that give the right digits.
3. Both screens show the same six digits. The person confirms in the terminal.

The code contains the bot key. If somebody else may have seen it, replace that key.

`securl device list` and `securl device remove <id>` manage devices.

## Messages

**Request.** One message for each device, because one for several devices would soon pass Zulip's usual limit of 10,000 characters. The
visible text is only "a request is waiting". Inside: request id, kind, site, reason, what securl will do, expiry, and a one-time public
key for the answer. It is signed by securl, then encrypted to the device.

**Answer.** Bound to the request id and its one-time key, signed by the device after a fingerprint or the screen lock, then encrypted to
the one-time key. securl takes the first valid answer, refuses any later one, and tells the other devices that it is done.

**Expiry.** 10 minutes by default. On opening, the app reads the recent messages and lists what is still open; expired requests are shown as
missed and cannot be answered.

| Purpose | Algorithm |
|---|---|
| Encryption | ML-KEM-768 with X25519, then AES-256-GCM |
| securl's signature | Ed25519 |
| Device's signature | ECDSA P-256, in the device's secure hardware where there is one |

That hardware cannot hold the app's ML-KEM key. The app stores it encrypted under a hardware key that needs a fingerprint, a face or the screen
lock: in the Secure Enclave on iOS and macOS, in the Android key store on Android. A simulator or an emulator has no such hardware, and the app
says so.

Signatures are not post-quantum yet. A recorded message can be attacked years later, while a forged signature only helps while a request
is open.

## Lost device

- **Another device is left:** remove the lost one in a terminal.
- **It was the only one:** requests cannot be answered until it is removed, or a new one is added, in a terminal. After the last one is
  removed, links work again.

Then replace the bot key, as above.

## What it does not protect against

- **The channel's operator** sees times, sizes and the number of devices, and can delay or drop messages.
- **Malware running as the same user** can replace the `securl` command, record the passphrase as it is typed, or use an unlocked securl
  within its approval rules.
- **Somebody who can read securl's memory** while it is idle gets the signing key and can send false requests. They still need an approval.
  Wiping in Go is best effort; swap and crash dumps are to be blocked where the system allows it.
- **An app on the same computer as the agent** may be controlled by that agent. Use a phone, or approve from another computer.
- **Links, when no device is registered,** keep their present limits: with `security.link_totp` the 8-digit code can be guessed offline, and
  without it the channel can read the link.

## Build order

1. MCP through the daemon, terminal unlock at start, keys in the vault, the idle timer.
2. Pairing, signatures and encryption to devices, without a transport.
3. The channel interface, with Zulip.
4. The app in `flutter/`: SSH signing approval on Android, then macOS. It needs no password, so it tests the whole path safely.
5. Waking from idle in the app.
6. Website login: user name, password, second factor.
7. iOS, Windows, Linux, perhaps the web.

## Tests that must exist

- Nothing is sent before the first unlock, whichever client asks.
- An agent and the command line share one unlock, and an agent cannot unlock.
- With a device registered, no path sends a link: also when delivery fails, when idle, and for every
  kind of request.
- Refused: a changed, replayed, expired or second answer; one for another request; one from a removed device.
- A device cannot be added or removed without the passphrase.
- The master key and credentials are gone from the vault object when the idle time ends, with nobody asking.
