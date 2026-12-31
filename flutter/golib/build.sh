#!/usr/bin/env bash
# Builds the Go library of the app: flutter/golib/build.sh <android|apple> [...]
set -euo pipefail
cd "$(dirname "$0")/../.."
app=flutter
# SECURL_E2E=1 makes the library of the end-to-end test: it talks to the fake Zulip on this machine, and has keys without a finger.
tags=(); [ "${SECURL_E2E:-}" = 1 ] && tags=(-tags securl_e2e)
flags=(-trimpath -buildvcs=false ${tags[@]+"${tags[@]}"} -ldflags "-s -w")

apple() { # sdk goos goarch clang-target output
  CGO_ENABLED=1 GOOS="$2" GOARCH="$3" CC="$(xcrun --sdk "$1" -f clang) -isysroot $(xcrun --sdk "$1" --show-sdk-path) -target $4" \
    go build "${flags[@]}" -buildmode=c-archive -o "$5" ./flutter/golib
}
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
core="$app/packages/securl_core"

for p in "$@"; do
  case "$p" in
    apple)
      apple iphoneos ios arm64 arm64-apple-ios15.0 "$work/ios/libsecurlcore.a"
      apple iphonesimulator ios arm64 arm64-apple-ios15.0-simulator "$work/sim-arm64.a"
      apple iphonesimulator ios amd64 x86_64-apple-ios15.0-simulator "$work/sim-amd64.a"
      apple macosx darwin arm64 arm64-apple-macos13.0 "$work/arm64.a"
      apple macosx darwin amd64 x86_64-apple-macos13.0 "$work/amd64.a"
      mkdir -p "$work/mac" "$work/sim" "$work/h"
      lipo -create "$work/sim-arm64.a" "$work/sim-amd64.a" -output "$work/sim/libsecurlcore.a"
      lipo -create "$work/arm64.a" "$work/amd64.a" -output "$work/mac/libsecurlcore.a"
      printf 'char *_Nullable securl_call(char *_Nullable in);\nvoid securl_free(char *_Nullable p);\n' > "$work/h/securlcore.h"
      printf 'module SecurlCore {\n  header "securlcore.h"\n  export *\n}\n' > "$work/h/module.modulemap"
      out="$core/darwin/securl_core/SecurlCore.xcframework"; rm -rf "$out"
      xcodebuild -create-xcframework $(for d in ios sim mac; do echo -library "$work/$d/libsecurlcore.a" -headers "$work/h"; done) -output "$out" >/dev/null
      echo "built $out" ;;
    android)
      sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
      ndk="${ANDROID_NDK_HOME:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}"
      bin="$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -1)"
      for t in arm64:aarch64-linux-android:arm64-v8a amd64:x86_64-linux-android:x86_64; do
        IFS=: read -r arch triple abi <<<"$t"
        out="$core/android/src/main/jniLibs/$abi/libsecurlcore.so"
        CGO_ENABLED=1 GOOS=android GOARCH="$arch" CC="$bin/${triple}30-clang" go build -trimpath -buildvcs=false ${tags[@]+"${tags[@]}"} \
          -ldflags "-s -w -extldflags=-Wl,-z,max-page-size=16384,-soname,libsecurlcore.so" -buildmode=c-shared -o "$out" ./flutter/golib
        rm -f "${out%.so}.h"; echo "built $out"
      done ;;
    *) echo "build.sh: unknown platform $p" >&2; exit 2 ;;
  esac
done
