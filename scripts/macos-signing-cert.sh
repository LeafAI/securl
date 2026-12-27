#!/usr/bin/env bash
# Makes a self-signed certificate that signs securl's macOS binary and installer package.
#
#   P12_PASSWORD=... scripts/macos-signing-cert.sh <common name> <days> <output dir>
#
# Writes signing.p12 (the private key and certificate, under P12_PASSWORD) and signing.cer (the certificate, public). The
# certificate is not from Apple: it gives every build the same identity, so that macOS goes on recognising an upgraded
# securl as the program it was, but it does not satisfy Gatekeeper.
set -euo pipefail

name="${1:?usage: macos-signing-cert.sh <common name> <days> <output dir>}"
days="${2:?usage: macos-signing-cert.sh <common name> <days> <output dir>}"
out="${3:?usage: macos-signing-cert.sh <common name> <days> <output dir>}"
: "${P12_PASSWORD:?P12_PASSWORD is required}"
# macOS's own openssl writes a PKCS#12 file that `security import` can read.
ssl=/usr/bin/openssl
[ -x "$ssl" ] || ssl=openssl

umask 077
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The second extended key usage is Apple's for signing installer packages.
cat > "$work/cert.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $name
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning,1.2.840.113635.100.4.13
CNF
"$ssl" req -x509 -newkey rsa:3072 -nodes -sha256 -days "$days" -config "$work/cert.cnf" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
"$ssl" pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" -name "$name" -out "$out/signing.p12" -passout env:P12_PASSWORD
"$ssl" x509 -in "$work/cert.pem" -outform DER -out "$out/signing.cer"
