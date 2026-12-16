#!/usr/bin/env python3
"""Rebuild a signed RPM from koji's unsigned RPM and a signature header.

koji serves every build's unsigned RPMs permanently (packages/<name>/<ver>/<rel>/<arch>/), but
prunes the signed copies (data/signed/<keyid>/) of superseded builds. A signed RPM is the unsigned
one with its signature header replaced: lead (96 bytes), signature header, then the unchanged
header and payload. koji keeps each key's signature header as data/sigcache/<keyid>/<arch>/<rpm>.sig,
and this repo vendors those files (sigs/), so the signed RPM -- and with it the Fedora GPG check --
can be rebuilt for as long as the unsigned RPM exists.

usage: rpm-splice-sig.py <unsigned.rpm> <signature-header.sig> <out.rpm>
"""
import struct
import sys

LEAD = 96
MAGIC = b"\x8e\xad\xe8\x01"


def sig_header_len(b, off):
    """Length of the RPM header at off, padded to 8 bytes as the signature header is."""
    if b[off:off + 4] != MAGIC:
        raise SystemExit("not an RPM header (bad magic)")
    n, size = struct.unpack(">II", b[off + 8:off + 16])
    length = 16 + 16 * n + size
    return length + (-length % 8)


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__.strip().splitlines()[-1])
    unsigned, sig, out = sys.argv[1:]
    u = open(unsigned, "rb").read()
    s = open(sig, "rb").read()
    if u[:4] != b"\xed\xab\xee\xdb":
        raise SystemExit(f"{unsigned}: not an RPM (bad lead magic)")
    if sig_header_len(s, 0) != len(s) + (-len(s) % 8):
        raise SystemExit(f"{sig}: not a single RPM signature header")
    old = sig_header_len(u, LEAD)
    with open(out, "wb") as f:
        f.write(u[:LEAD] + s + b"\0" * (-len(s) % 8) + u[LEAD + old:])


if __name__ == "__main__":
    main()
