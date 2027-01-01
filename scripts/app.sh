#!/usr/bin/env bash
# Builds the Securl Approver app (flutter/) for people to install:
#
#   scripts/app.sh macos <output dir>     securl-approver_macos.pkg, universal, installs /Applications/Securl Approver.app
#   scripts/app.sh android <output dir>   securl-approver.apk, for 64-bit ARM phones and x86-64 emulators
#
# It needs Go and Flutter, and Xcode or the Android SDK with an NDK. It only builds; it installs nothing.
set -euo pipefail

usage="usage: app.sh <macos|android> <output dir>"
what="${1:?$usage}"
mkdir -p "${2:?$usage}"
out="$(cd "$2" && pwd)"
cd "$(dirname "$0")/.."

die() { echo "app.sh: $*" >&2; exit 1; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "$t is required"; done; }

need go flutter git
# Android replaces an installed app only by one with a build number that is not lower.
build="$(git rev-list --count HEAD)"
version="$(sed -nE 's/^version: *([0-9.]+).*/\1/p' flutter/pubspec.yaml)"
[ -n "$version" ] || die "flutter/pubspec.yaml has no version"
# The library is always made anew: the end-to-end test leaves one behind that talks to a fake Zulip.
unset SECURL_E2E

case "$what" in
  macos)
    [ "$(uname -s)" = Darwin ] || die "the macOS app can only be built on macOS"
    need xcodebuild pkgbuild codesign
    flutter/golib/build.sh apple
    (cd flutter && flutter build macos --release --build-number "$build")
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/root"
    ditto "flutter/build/macos/Build/Products/Release/Securl Approver.app" "$work/root/Securl Approver.app"
    codesign --verify --deep --strict "$work/root/Securl Approver.app" || die "the signature of the app does not verify"
    pkgbuild --analyze --root "$work/root" "$work/parts.plist" >/dev/null
    # Otherwise the Installer updates any copy of the app that it finds, a build directory for example, and not /Applications.
    plutil -replace 0.BundleIsRelocatable -bool NO "$work/parts.plist"
    file="$out/securl-approver_macos.pkg"
    COPYFILE_DISABLE=1 pkgbuild --root "$work/root" --component-plist "$work/parts.plist" --identifier cc.leafai.securlApprover \
      --version "$version.$build" --min-os-version 13.0 --install-location /Applications "$file" >/dev/null
    echo "built $file ($version build $build; not signed by Apple: right-click, Open)"
    ;;
  android)
    flutter/golib/build.sh android
    (cd flutter && flutter build apk --release --build-number "$build" --target-platform android-arm64,android-x64)
    file="$out/securl-approver.apk"
    cp flutter/build/app/outputs/flutter-apk/app-release.apk "$file"
    echo "built $file ($version build $build; signed with the debug key of this computer)"
    ;;
  *) die "$usage" ;;
esac
