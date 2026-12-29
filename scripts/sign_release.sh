#!/usr/bin/env bash
# Sign a release on a trusted machine. The private key never enters the repo/CI.
# Usage: sign_release.sh /absolute/path/to/encrypted-private-key.pem /path/to/SHA256SUMS
set -euo pipefail
[[ $# == 2 ]] || { echo 'Usage: sign_release.sh PRIVATE_KEY SHA256SUMS' >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
key="$(realpath "$1")"; sums="$(realpath "$2")"
[[ "$key" != "$root/"* ]] || { echo 'Refusing signing key inside repository' >&2; exit 2; }
[[ "$(basename "$sums")" == SHA256SUMS ]] || { echo 'Expected SHA256SUMS' >&2; exit 2; }
# Only two exact, same-version installer entries; verify they match local bytes.
python3 - "$sums" <<'PY'
import hashlib,pathlib,re,sys
p=pathlib.Path(sys.argv[1]); lines=p.read_text('ascii').splitlines()
if len(lines)!=2: raise SystemExit('Expected exactly two installer checksums')
seen={}
for line in lines:
 m=re.fullmatch(r'([a-f0-9]{64})  (Mekrov-([0-9]+\.[0-9]+\.[0-9]+)(-arm64)?\.sh)',line)
 if not m or m[2] in seen: raise SystemExit('Invalid/duplicate installer line')
 if hashlib.sha256((p.parent/m[2]).read_bytes()).hexdigest()!=m[1]: raise SystemExit('Installer hash mismatch')
 seen[m[2]]=m[3]
if len(set(seen.values()))!=1 or sum(n.endswith('-arm64.sh') for n in seen)!=1: raise SystemExit('Expected one installer per architecture at same version')
PY
umask 077
passargs=()
if [[ -n "${MEKROV_SIGN_PASSPHRASE_FILE:-}" ]]; then
 passfile="$(realpath "$MEKROV_SIGN_PASSPHRASE_FILE")"
 [[ "$passfile" != "$root/"* ]] || { echo 'Refusing passphrase file inside repository' >&2; exit 2; }
 python3 - "$passfile" <<'PYKEY'
import os,stat,sys
f=os.stat(sys.argv[1]);
if not stat.S_ISREG(f.st_mode) or f.st_uid!=os.getuid() or stat.S_IMODE(f.st_mode)&0o077: raise SystemExit('Passphrase file is not private')
PYKEY
 passargs=(-passin "file:$passfile")
fi
work="$(mktemp -d)"; trap 'rm -rf -- "$work"' EXIT
# OpenSSL prompts for the private key passphrase. Public bytes are compared with
# the independently established pin before the signature is accepted.
openssl pkey -in "$key" "${passargs[@]}" -pubout -outform DER -out "$work/pub.der"
python3 - "$root/RELEASE-PUBLIC-KEY" "$work/pub.der" <<'PY'
import pathlib,sys
expected=bytes.fromhex(pathlib.Path(sys.argv[1]).read_text().strip()); pub=pathlib.Path(sys.argv[2]).read_bytes()
if len(expected)!=32 or pub!=bytes.fromhex('302a300506032b6570032100')+expected: raise SystemExit('Wrong release signing key')
PY
openssl pkeyutl -sign -inkey "$key" "${passargs[@]}" -rawin -in "$sums" -out "$work/signature"
openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/pub.der" -rawin -in "$sums" -sigfile "$work/signature"
[[ "$(wc -c < "$work/signature")" == 64 ]]
install -m 0644 "$work/signature" "${sums}.ed25519"
echo "Signed and verified: ${sums}.ed25519"
