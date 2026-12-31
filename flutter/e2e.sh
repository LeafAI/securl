#!/usr/bin/env bash
# End-to-end test of the app on a device: flutter/e2e.sh <macos | id of a simulator or an emulator>
# It uses a fake Zulip on this machine, and leaves the library of the test behind: run golib/build.sh again before you build the app.
set -euo pipefail
cd "$(dirname "$0")/.."
export SECURL_E2E=1 SECURL_E2E_DEVICE="${1:?usage: e2e.sh <device>}" SECURL_E2E_URL=http://127.0.0.1:18765
case "$1" in
  emulator-*) export SECURL_E2E_URL=http://10.0.2.2:18765; flutter/golib/build.sh android ;;
  *) flutter/golib/build.sh apple ;;
esac
trap 'pkill -f "$PWD/flutter/build/macos/Build/Products/Debug/Securl Approver.app" || true' EXIT
go test -tags securl_e2e ./internal/approverapp/e2e -count=1 -v -timeout 30m
