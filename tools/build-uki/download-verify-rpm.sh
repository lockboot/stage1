#!/bin/bash
# Fetch a Fedora RPM and verify BOTH its SHA256 pin and its Fedora GPG signature. All five args are
# required -- there is deliberately no way to fetch an RPM here without signature verification.
#
# The RPM is fetched from koji's unsigned path, which koji keeps permanently, and the signed RPM is
# rebuilt from it with the vendored signature header (sigs/<rpm>.sig, from koji's sigcache;
# rpm-splice-sig.py): koji prunes the signed copies of superseded builds. The pin is the signed
# RPM's sha256, and the GPG check is the same as when the signed copy was fetched directly.
set -euo pipefail

OUT="${1:-}"
SHA="${2:-}"
URL="${3:-}"
SIG="${4:-}"
KEY="${5:-}"
if [ -z "$OUT" ] || [ -z "$SHA" ] || [ -z "$URL" ] || [ -z "$SIG" ] || [ -z "$KEY" ]; then
    echo "usage: $0 <output_file> <expected_sha256> <unsigned_url> <signature_header> <gpg_key>" >&2
    exit 1
fi
[ -f "$SIG" ] || { echo "no vendored signature header: $SIG (make update-fedora-deps writes it)" >&2; exit 1; }

HERE="$(dirname "$0")"
mkdir -p "$(dirname "$OUT")"

if [ ! -f "$OUT" ]; then
    wget -q -O "$OUT.unsigned" "$URL"
    "$HERE/rpm-splice-sig.py" "$OUT.unsigned" "$SIG" "$OUT" || { rm -f "$OUT" "$OUT.unsigned"; exit 1; }
    rm -f "$OUT.unsigned"
fi

if ! echo "${SHA}  ${OUT}" | sha256sum -c - >/dev/null 2>&1; then
    echo "SHA256 mismatch: $OUT" >&2
    rm -f "$OUT"
    exit 1
fi

if ! "$HERE/verify-rpm-gpg.sh" "$OUT" "$KEY"; then
    rm -f "$OUT"
    exit 1
fi
