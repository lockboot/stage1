# Fedora package signing keys

The UKI's kernel, systemd-boot stub and busybox are Fedora RPMs, GPG-verified against the Fedora
release signing key on every download (`../download-verify-rpm.sh` -> `../verify-rpm-gpg.sh`) and at
bump time (`../update-fedora-deps.py`). This directory holds the trusted public keys, one per Fedora
release, named `RPM-GPG-KEY-fedora-<N>-primary`.

These keys are the **trust anchor** for the UKI's supply chain: a SHA256 pin only says "these exact
bytes", but the GPG signature proves the bytes are genuinely Fedora's.

## Signature headers (`../sigs/`)

koji serves every build's unsigned RPMs permanently, but prunes the signed copies
(`data/signed/<keyid>/`) of superseded builds. A signed RPM is the unsigned one with a signature
header in place of its own, and koji keeps each key's header as
`data/sigcache/<keyid>/<arch>/<rpm>.sig`. `../sigs/` vendors those headers for the pinned RPMs, so a
build fetches the unsigned RPM, rebuilds the signed one (`../rpm-splice-sig.py`), and checks its
SHA256 pin and its signature against the key here. `update-fedora-deps.py` writes them, after
checking the rebuilt RPM against koji's signed copy while that still exists.

## Trusted keys

| File | Fedora | Fingerprint | koji `signed/` id |
|------|:------:|-------------|-------------------|
| `RPM-GPG-KEY-fedora-44-primary` | 44 | `36F6 12DC F27F 7D1A 48A8 35E4 DBFC F71C 6D9F 90A6` | `6d9f90a6` |

## Adding a new release's key (when bumping to fc45, etc.)

1. Fetch it, e.g. `curl -fsSLO https://src.fedoraproject.org/rpms/fedora-repos/raw/f45/f/RPM-GPG-KEY-fedora-45-primary`.
2. **Verify the fingerprint** against the value Fedora publishes at <https://fedoraproject.org/security/>
   before trusting it (`gpg --show-keys --with-fingerprint <file>`).
3. Commit it here and add a row above. `update-fedora-deps.py` derives the koji `signed/<id>` subdir
   from the key itself, and errors if the release's key is missing.
