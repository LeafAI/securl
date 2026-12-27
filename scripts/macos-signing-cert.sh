#!/usr/bin/env bash
# Makes one of the two self-signed certificates that sign securl for macOS: "application" signs the binary, "installer" the
# package. Apple keeps them apart, and productsign refuses one that is also for code.
#
#   P12_PASSWORD=... scripts/macos-signing-cert.sh application|installer <common name> <days> <output dir>
#
# Writes signing.p12 (the private key and certificate, under P12_PASSWORD) and signing.cer (the certificate, public). The
# certificate is not from Apple: it gives every build the same identity, so that macOS goes on recognising an upgraded
# securl as the program it was, but it does not satisfy Gatekeeper.
set -euo pipefail

usage="usage: macos-signing-cert.sh application|installer <common name> <days> <output dir>"
case "${1:-}" in
  application) use="codeSigning" ;;
  installer) use="1.2.840.113635.100.4.13" ;; # Apple's extended key usage for signing installer packages
  *) echo "$usage" >&2; exit 2 ;;
esac
name="${2:?$usage}"
days="${3:?$usage}"
out="${4:?$usage}"
: "${P12_PASSWORD:?P12_PASSWORD is required}"
# macOS's own openssl writes a PKCS#12 file that `security import` can read.
ssl=/usr/bin/openssl
[ -x "$ssl" ] || ssl=openssl

umask 077
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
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
extendedKeyUsage = critical,$use
CNF
"$ssl" req -x509 -newkey rsa:3072 -nodes -sha256 -days "$days" -config "$work/cert.cnf" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
"$ssl" pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" -name "$name" -out "$out/signing.p12" -passout env:P12_PASSWORD
"$ssl" x509 -in "$work/cert.pem" -outform DER -out "$out/signing.cer"
