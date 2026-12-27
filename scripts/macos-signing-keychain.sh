#!/usr/bin/env bash
# Puts the signing certificate into a keychain of its own on a GitHub macOS runner and trusts it there, which codesign and
# productsign require. It writes SECURL_SIGN_KEYCHAIN and SECURL_SIGN_IDENTITY to GITHUB_ENV for scripts/macos-pkg.sh.
#
# Needs sudo and changes the machine's trust settings, so it refuses to run anywhere but on a runner.
#
#   MACOS_CODESIGN_CERT_P12=<base64> MACOS_CODESIGN_CERT_PASSWORD=... MACOS_CODESIGN_IDENTITY=... scripts/macos-signing-keychain.sh
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || { echo "macos-signing-keychain.sh: runs on a GitHub runner only" >&2; exit 2; }
: "${MACOS_CODESIGN_CERT_P12:?}" "${MACOS_CODESIGN_CERT_PASSWORD:?}" "${MACOS_CODESIGN_IDENTITY:?}"

umask 077
keychain="$RUNNER_TEMP/securl-sign.keychain-db"
keychain_password="$(openssl rand -hex 24)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf '%s' "$MACOS_CODESIGN_CERT_P12" | base64 --decode > "$work/signing.p12"
/usr/bin/openssl pkcs12 -in "$work/signing.p12" -clcerts -nokeys -out "$work/cert.pem" -passin env:MACOS_CODESIGN_CERT_PASSWORD

security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/signing.p12" -k "$keychain" -P "$MACOS_CODESIGN_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign:,productsign: -s -k "$keychain_password" "$keychain" >/dev/null
sudo security add-trusted-cert -d -r trustRoot -p codeSign -p pkgSign -p basic -k /Library/Keychains/System.keychain "$work/cert.pem"
# shellcheck disable=SC2046
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

{
  echo "SECURL_SIGN_KEYCHAIN=$keychain"
  echo "SECURL_SIGN_IDENTITY=$MACOS_CODESIGN_IDENTITY"
} >> "$GITHUB_ENV"
