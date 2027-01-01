# Setting up securl from the desktop app: design

Status: built for a Mac desktop, with Linux machines over SSH. The Linux and Windows desktops are not.

Somebody who knows neither Zulip nor securl opens one desktop app and ends with securl running on their machines and their phone paired.

## Rules

1. **The vault passphrase is typed only in a terminal window.** The app opens the window and never asks for the passphrase.
2. **The app keeps no personal Zulip login.** It is used once, to make the bot and the channel, and then forgotten.
3. **Each machine makes its own vault and its own signing key, and neither leaves it.** Only the Zulip settings are copied.
4. **Nothing is installed or changed on a machine before the app has shown what it will do there** and the person has agreed.
5. Every step can be repeated. Setup that stopped half way goes on where it was.

## Parts

The logic is Go code in securl (`internal/setup`), and the app is its screen. `securl setup` offers the same steps in a terminal, for a computer
without a desktop and for tests.

The app is Securl with a "Set up" section. The macOS build needs to run without the sandbox, because it installs a package and runs ssh.

## Steps

**1. Channel.** "Do you have a Zulip organization?" If not, the browser opens `https://zulip.com/new/`, which has a captcha, and the app waits. Then the
person signs in to the app once, with email and password. Signing in with Google or GitHub is not built.

An optional proxy (http or socks5) is for a computer that cannot reach Zulip directly. It is used from the first request on. Every machine has a
field of its own in step 3, and a machine that gets none keeps the one in its configuration. The phone has its own setting in the app.

**2. Bot.** The app makes a bot and a private channel, adds the bot, and checks that the bot can write and read there. If the organization does
not allow it, the app says exactly what to ask an administrator for, and accepts a bot made by hand.

**3. Machines.** This computer, and any hosts chosen from `~/.ssh/config`. For each, the app reads the system, the architecture and the installed version
of securl, and shows the plan. ssh runs with the person's own settings, and an unknown host key is shown and never accepted silently.

**4. Install.**

| Machine | How |
|---|---|
| This Mac | the package; macOS asks for an administrator |
| Linux over SSH | the binary in `~/.local/bin` and a service of that user, so no sudo; or a DEB/RPM file with sudo, in the terminal window |

The app brings securl for these machines with it, built from the same commit, and downloads nothing. The person can choose a package file instead, for a build with private drivers. For a server it can be on this computer or already on the server, where the app lists the packages of securl in the home
directory and in `/tmp` and also takes a path. Such a package is checked there first: it has to be securl, and for that processor. A machine whose securl came from a package is updated only by a package. In an existing configuration only
the lines of the Zulip bot change. The terminal window shows them first, and a dated copy of the file is kept.

**5. Vault.** A terminal window opens for each machine and runs one command, `securl setup join`. It makes or opens the vault, takes the Zulip settings,
starts the daemon and waits for the phone. The bot key goes in over the input of ssh, and never on a command line or in a file.

**6. Phone.** One code for all machines, at most nine. It holds the channel, a one-time secret, and the name and public key of each machine. The app on the phone sends
its keys once. The digits on both screens cover the keys of the phone and of every machine.

The person confirms the digits once, in the terminal window of this computer, which signs the confirmation. The other machines accept it
because they were given the public key of this computer over ssh in step 5, for this one pairing. This computer could
already have changed them over ssh at that moment, so this trusts it no more than before.

The person chooses where to approve: on a phone, on this computer, or both. For this computer the app answers a second code itself, in the same
terminal windows, and shows the digits that it made. It keeps its keys once the person confirmed them there. Its keys are in the Mac's secure
hardware like a phone's, and it gets requests while the app is open.

**7. Test.** Each machine sends a harmless request. Setup is finished when the phone has answered all of them.

## Adding later

- **Another machine:** the app opens at step 3 on a computer that has a vault and a bot, and asks for no account. This computer gives its channel and
  the key of its bot to the new machine, after its person typed the passphrase of its vault in its terminal window. Its configuration stays as it is and
  its daemon goes on running. The phone scans one code for this computer and the new machines, and takes the place of its earlier pairing.
- **Another phone:** step 6, with a terminal window for each machine, because adding a device takes the passphrase of each vault.

## Limits

- **Alerts** come from the Zulip app, so the person needs it on the phone. Alerts of our own need a push service.
- **Windows** has no daemon yet, because securl cannot check there who is on the other end of the socket. A Windows desktop can set up other machines first.
- **The code holds the bot key.** Whoever photographs it can read encrypted messages and disturb the channel, and can approve nothing.
- One bot is shared by all machines and phones. Replacing its key means giving the new one to each.

## Not known yet

1. Whether Zulip Cloud accepts the call that makes a bot. It is in Zulip's source and not in its documentation. If it is refused, the app asks for a
   bot that was made by hand.
2. Whether a service of the user keeps running after logout on each Linux: this may need `loginctl enable-linger`, which can need an administrator.

## Order

1. `internal/setup` and `securl setup` for macOS and Linux, with the pairing of several machines.
2. The screens in the macOS app.
3. The Linux app.
4. The Windows daemon and app.

Steps 1 and 2 are done.
