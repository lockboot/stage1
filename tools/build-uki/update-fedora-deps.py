#!/usr/bin/env python3
"""Regenerate fedora-deps.mk: the pinned kernel, systemd-boot stub and busybox for the UKI.

Bump the deps with e.g.:

    make update-fedora-deps FCOS=44.20260621.3.1 SYSTEMD=259.6-1.fc44 BUSYBOX=1.37.0-7.fc44

The kernel NVR comes from the Fedora CoreOS build manifest (what FCOS actually ships), or --kernel;
the systemd-boot stub and busybox (Fedora builds it static against musl) are pulled straight from
Fedora, pinned explicitly or to the latest stable in that Fedora release via Bodhi.

koji keeps every build's unsigned RPMs, but prunes the signed copies of superseded builds. So each
RPM is fetched unsigned, together with koji's cached signature header for the release key
(data/sigcache/<keyid>/), and the signed RPM rebuilt from the two (rpm-splice-sig.py). Its Fedora
GPG signature is verified (verify-rpm-gpg.sh) and, while koji still has the signed copy, it must be
byte-identical. The signature header is vendored in sigs/ and the signed RPM's SHA256 pinned, so
every build repeats the same check from the unsigned RPM alone.

Runs inside the build image (needs python3, rpm, gnupg, wget/urllib, the committed Fedora key).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
KOJI = "https://kojipkgs.fedoraproject.org/packages"
FCOS_BASE = "https://builds.coreos.fedoraproject.org/prod/streams"
ARCHES = ("x86_64", "aarch64")

# (make-var stem, binary rpm name, koji source-package name)
PACKAGES = (
    ("FEDORA_KERNEL_CORE", "kernel-core", "kernel"),
    ("FEDORA_KERNEL_MODULES", "kernel-modules-core", "kernel"),
    ("SYSTEMD_BOOT", "systemd-boot-unsigned", "systemd"),
    ("BUSYBOX", "busybox", "busybox"),
)
SIGS = os.path.join(HERE, "sigs")


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def key_short_id(keyfile):
    """Short (8-hex, lowercase) key id of an ASCII-armored v4 GPG key -- koji's signed/<id>/ subdir."""
    lines, body, inblock = open(keyfile).read().splitlines(), [], False
    for ln in lines:
        if ln.startswith("-----BEGIN"):
            inblock = True
            continue
        if ln.startswith("-----END"):
            break
        if inblock and ln.strip() and not ln.startswith("="):
            body.append(ln.strip())
    data = base64.b64decode("".join(body))
    b0 = data[0]
    if b0 & 0x40:  # new-format packet
        i = 1
        first = data[i]
        if first < 192:
            plen, i = first, i + 1
        elif first < 224:
            plen, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
        else:
            plen, i = struct.unpack(">I", data[i + 1:i + 5])[0], i + 5
    else:  # old-format packet
        lt, i = b0 & 0x03, 1
        sizes = {0: 1, 1: 2, 2: 4}
        n = sizes[lt]
        plen = int.from_bytes(data[i:i + n], "big")
        i += n
    pkt = data[i:i + plen]
    fpr = hashlib.sha1(b"\x99" + struct.pack(">H", len(pkt)) + pkt).hexdigest()
    return fpr[-8:].lower()


def kernel_nvr_from_fcos(version, stream):
    """Read the kernel-core NVR (version-release) from an FCOS build's meta.json pkgdiff."""
    url = f"{FCOS_BASE}/{stream}/builds/{version}/x86_64/meta.json"
    meta = json.loads(fetch(url))
    for entry in meta.get("pkgdiff", []):
        # entry = [name, changetype, {"NewPackage": [name, "ver-rel", arch], ...}] for a change,
        # or [name, changetype, [name, "ver-rel", arch]] for an add/remove.
        if entry and entry[0] == "kernel-core":
            info = entry[2]
            pkg = info["NewPackage"] if isinstance(info, dict) else info
            return pkg[1]
    raise SystemExit(
        f"kernel-core not found in {version} pkgdiff (kernel unchanged in this build?); "
        f"pass --kernel <nvr> explicitly."
    )


def nvr_from_bodhi(package, release):
    """Latest stable build (version-release) of <package> for Fedora <release>, via Bodhi."""
    url = (f"https://bodhi.fedoraproject.org/updates/?packages={package}"
           f"&releases=F{release}&status=stable&rows_per_page=10")
    data = json.loads(fetch(url))
    for upd in data.get("updates", []):
        for build in upd.get("builds", []):
            m = re.fullmatch(rf"{re.escape(package)}-(\d.+)", build["nvr"])
            if m and f".fc{release}" in m.group(1):
                return m.group(1)
    raise SystemExit(f"could not find a stable {package} build for F{release} via Bodhi; pass it explicitly.")


def split_nvr(nvr):
    """'7.0.12-201.fc44' -> ('7.0.12', '201.fc44')."""
    version, release = nvr.rsplit("-", 1)
    return version, release


def release_number(rel):
    m = re.search(r"\.fc(\d+)", rel)
    if not m:
        raise SystemExit(f"cannot derive Fedora release from '{rel}'")
    return m.group(1)


def unsigned_base(srcname, version, release):
    # kojipkgs/packages/<src>/<ver>/<rel>/<arch>/ serves the UNSIGNED build, permanently.
    return f"{KOJI}/{srcname}/{version}/{release}"


def download(url, path):
    print(f"  fetching {url}")
    with urllib.request.urlopen(url, timeout=120) as r, open(path, "wb") as f:
        for chunk in iter(lambda: r.read(1 << 20), b""):
            f.write(chunk)


def download_verify_sha256(binrpm, srcname, nvr, arch, keyfile, sigkey):
    """Rebuild one signed RPM from koji's unsigned RPM and cached signature header, GPG-verify it,
    check it against koji's signed copy if that still exists, vendor the signature header in
    sigs/, and return the signed RPM's sha256 hex."""
    version, release = split_nvr(nvr)
    fname = f"{binrpm}-{nvr}.{arch}.rpm"
    base = f"{KOJI}/{srcname}/{version}/{release}"
    with tempfile.TemporaryDirectory() as td:
        unsigned, sig, signed = (os.path.join(td, n) for n in ("unsigned.rpm", "header.sig", fname))
        download(f"{base}/{arch}/{fname}", unsigned)
        download(f"{base}/data/sigcache/{sigkey}/{arch}/{fname}.sig", sig)
        subprocess.run([os.path.join(HERE, "rpm-splice-sig.py"), unsigned, sig, signed], check=True)
        subprocess.run([os.path.join(HERE, "verify-rpm-gpg.sh"), signed, keyfile], check=True)
        data = open(signed, "rb").read()
        try:
            koji_signed = fetch(f"{base}/data/signed/{sigkey}/{arch}/{fname}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            print("  (koji's signed copy is pruned; the rebuilt RPM is verified by its signature)")
        else:
            if koji_signed != data:
                raise SystemExit(f"{fname}: the rebuilt signed RPM differs from koji's signed copy")
            print("  = koji's signed copy")
        os.makedirs(SIGS, exist_ok=True)
        with open(os.path.join(SIGS, fname + ".sig"), "wb") as f:
            f.write(open(sig, "rb").read())
        return hashlib.sha256(data).hexdigest()


def remove_previous(nvr_for):
    """Remove what earlier pins left in the per-arch build dirs: RPMs of other versions, and the
    files derived from them (the *.rpm symlinks, stub.efi). Otherwise make sees them as up to date
    (a downloaded RPM keeps the server's mtime) and the next build silently reuses the old ones."""
    for arch in ARCHES:
        d = os.path.join(HERE, arch)
        if not os.path.isdir(d):
            continue
        keep = {f"{binrpm}-{nvr_for[srcname]}.{arch}.rpm" for _, binrpm, srcname in PACKAGES}
        stale = [n for n in os.listdir(d)
                 if any(n.startswith(binrpm + "-") and n.endswith(".rpm") for _, binrpm, _ in PACKAGES)
                 and n not in keep]
        stale += [n for n in ("kernel-core.rpm", "kernel-modules-core.rpm", "stub.efi", "busybox")
                  if os.path.lexists(os.path.join(d, n))]
        for n in sorted(stale):
            os.remove(os.path.join(d, n))
            print(f"removed {arch}/{n}")
    keep = {f"{binrpm}-{nvr_for[srcname]}.{arch}.rpm.sig" for _, binrpm, srcname in PACKAGES for arch in ARCHES}
    for n in sorted(os.listdir(SIGS)):
        if n not in keep:
            os.remove(os.path.join(SIGS, n))
            print(f"removed sigs/{n}")


def main():
    ap = argparse.ArgumentParser(description="Regenerate fedora-deps.mk (GPG-verified kernel + stub pins).")
    ap.add_argument("--fcos", help="Fedora CoreOS build version, e.g. 44.20260621.3.1")
    ap.add_argument("--stream", default="stable", help="FCOS stream (default: stable)")
    ap.add_argument("--kernel", help="kernel NVR override, e.g. 7.0.12-201.fc44 (else read from --fcos)")
    ap.add_argument("--systemd", help="systemd NVR, e.g. 259.6-1.fc44 (else latest stable via Bodhi)")
    ap.add_argument("--busybox", help="busybox NVR, e.g. 1.37.0-7.fc44 (else latest stable via Bodhi)")
    args = ap.parse_args()

    if args.kernel:
        kernel_nvr = args.kernel
    elif args.fcos:
        kernel_nvr = kernel_nvr_from_fcos(args.fcos, args.stream)
    else:
        ap.error("need --fcos <version> or --kernel <nvr>")

    release = release_number(split_nvr(kernel_nvr)[1])
    systemd_nvr = args.systemd or nvr_from_bodhi("systemd", release)
    busybox_nvr = args.busybox or nvr_from_bodhi("busybox", release)

    keyfile = os.path.join(HERE, "keys", f"RPM-GPG-KEY-fedora-{release}-primary")
    if not os.path.exists(keyfile):
        raise SystemExit(
            f"missing Fedora {release} signing key: {keyfile}\n"
            f"Fetch it from Fedora, verify its fingerprint against the value published at "
            f"https://fedoraproject.org/security/, and commit it (see keys/README.md)."
        )

    sigkey = key_short_id(keyfile)
    print(f"kernel  : {kernel_nvr}  (FCOS {args.fcos or 'n/a'})")
    print(f"systemd : {systemd_nvr}")
    print(f"busybox : {busybox_nvr}")
    print(f"key     : {keyfile}  (signed/{sigkey})")

    nvr_for = {"kernel": kernel_nvr, "systemd": systemd_nvr, "busybox": busybox_nvr}
    shas = {}
    for stem, binrpm, srcname in PACKAGES:
        for arch in ARCHES:
            print(f"[{stem}_{arch}]")
            shas[f"{stem}_SHA256_{arch}"] = download_verify_sha256(
                binrpm, srcname, nvr_for[srcname], arch, keyfile, sigkey)

    out = os.path.join(HERE, "fedora-deps.mk")
    with open(out, "w") as f:
        f.write(
            "# GENERATED by update-fedora-deps.py -- do not hand-edit.\n"
            f"# Bump with: make update-fedora-deps FCOS=<version> [SYSTEMD=<nvr>] [BUSYBOX=<nvr>]\n"
            f"# Kernel from Fedora CoreOS (or KERNEL=); systemd-boot stub and busybox from Fedora {release}.\n"
            f"# Fetched from koji's unsigned path; each signed RPM is rebuilt with its vendored signature\n"
            f"# header (sigs/) and GPG-verified against keys/RPM-GPG-KEY-fedora-{release}-primary, at bump\n"
            f"# time and every build. The SHA256s are the signed RPMs'.\n\n"
            f"FEDORA_RELEASE := {release}\n"
            f"FEDORA_KERNEL_VERSION := {kernel_nvr}\n"
            f"FEDORA_KERNEL_BASE_URL := {unsigned_base('kernel', *split_nvr(kernel_nvr))}\n"
            f"SYSTEMD_BOOT_VERSION := {systemd_nvr}\n"
            f"SYSTEMD_BOOT_BASE_URL := {unsigned_base('systemd', *split_nvr(systemd_nvr))}\n"
            f"BUSYBOX_VERSION := {busybox_nvr}\n"
            f"BUSYBOX_BASE_URL := {unsigned_base('busybox', *split_nvr(busybox_nvr))}\n\n")
        for stem, _, _ in PACKAGES:
            for arch in ARCHES:
                f.write(f"{stem}_SHA256_{arch} := {shas[f'{stem}_SHA256_{arch}']}\n")
    print(f"wrote {out}")
    remove_previous(nvr_for)


if __name__ == "__main__":
    main()
