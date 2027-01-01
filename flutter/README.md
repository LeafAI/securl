# Securl Approver

Answers the requests of securl on your own device: Android 11 or later, iOS 15 or later, macOS 13 or later. How it works is in
[`docs/APPROVER-DESIGN.md`](../docs/APPROVER-DESIGN.md), how to pair it in [`docs/OPERATING.md`](../docs/OPERATING.md#devices).

On a Mac the app also sets securl up: see [`docs/SETUP-DESIGN.md`](../docs/SETUP-DESIGN.md). Only the package that `make app-macos` builds has what
that needs. The app runs without the sandbox of macOS, because it opens terminal windows and runs ssh.

## Build

You need Go, Flutter, and Xcode or the Android SDK with an NDK. From the root of the repository:

```
make app-macos                           # dist/securl-approver_macos.pkg
make app-apk                             # dist/securl-approver.apk
```

`DIST` names another directory. For an iPhone, or to work on the app, build the parts yourself:

```
flutter/golib/build.sh apple android     # the Go library: do this first, and after a change of the Go code
cd flutter
flutter build apk                        # Android
flutter build ios                        # iOS: choose your own team in Xcode first
flutter build macos                      # macOS
```

There is no signed release yet. The package for macOS is not signed by Apple: another Mac may ask you to allow it in
System Settings, Privacy & Security. The APK is signed
with the debug key of the computer that built it: a build from another computer does not install over it.

## Test

```
cd flutter && flutter test test          # the screens, without a device
flutter/e2e.sh <macos | device id>       # the app on a device against a real securl and a fake Zulip
```

With `SECURL_E2E_REAL_KEYS=1` the test uses the keys of the device itself. The emulator then needs the PIN 1234, and the simulator an enrolled
face. Without it the test has keys of its own, which need no confirmation.

`e2e.sh` replaces the Go library by one for the test. Run `golib/build.sh` again before you build the app for use.
