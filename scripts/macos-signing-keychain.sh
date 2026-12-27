#!/usr/bin/env bash
# Puts the two signing certificates into a keychain of their own on a GitHub macOS runner and trusts them there, which
# codesign and productsign require. It writes SECURL_SIGN_KEYCHAIN, SECURL_SIGN_IDENTITY and SECURL_INSTALLER_IDENTITY to
# GITHUB_ENV for scripts/macos-pkg.sh.
#
# Needs sudo and changes the machine's trust settings, so it refuses to run anywhere but on a runner.
#
# It reads MACOS_CODESIGN_CERT_P12 and MACOS_INSTALLER_CERT_P12 (base64), MACOS_CODESIGN_CERT_PASSWORD (of both files),
# MACOS_CODESIGN_IDENTITY and MACOS_INSTALLER_IDENTITY.
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || { echo "macos-signing-keychain.sh: runs on a GitHub runner only" >&2; exit 2; }
: "${MACOS_CODESIGN_CERT_P12:?}" "${MACOS_CODESIGN_CERT_PASSWORD:?}" "${MACOS_CODESIGN_IDENTITY:?}"
: "${MACOS_INSTALLER_CERT_P12:?}" "${MACOS_INSTALLER_IDENTITY:?}"

umask 077
keychain="$RUNNER_TEMP/securl-sign.keychain-db"
keychain_password="$(openssl rand -hex 24)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"

add() { # <name of the variable that holds the p12> <trust policy>
  printf '%s' "${!1}" | base64 --decode > "$work/signing.p12"
  /usr/bin/openssl pkcs12 -in "$work/signing.p12" -clcerts -nokeys -out "$work/cert.pem" -passin env:MACOS_CODESIGN_CERT_PASSWORD
  security import "$work/signing.p12" -k "$keychain" -P "$MACOS_CODESIGN_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign >/dev/null
  sudo security add-trusted-cert -d -r trustRoot -p "$2" -p basic -k /Library/Keychains/System.keychain "$work/cert.pem"
}
add MACOS_CODESIGN_CERT_P12 codeSign
add MACOS_INSTALLER_CERT_P12 pkgSign
security set-key-partition-list -S apple-tool:,apple:,codesign:,productsign: -s -k "$keychain_password" "$keychain" >/dev/null
# shellcheck disable=SC2046
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

{
  echo "SECURL_SIGN_KEYCHAIN=$keychain"
  echo "SECURL_SIGN_IDENTITY=$MACOS_CODESIGN_IDENTITY"
  echo "SECURL_INSTALLER_IDENTITY=$MACOS_INSTALLER_IDENTITY"
} >> "$GITHUB_ENV"
