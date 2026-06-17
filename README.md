# f-cipher

A Rust terminal UI for encrypting/decrypting files and folders, signing and
verifying files, issuing lightweight certificates, and using a YubiKey
(FIDO2 + PIV) as a hardware factor -- plus a handful of smaller security
utilities. Built with [ratatui](https://ratatui.rs).

This is a personal/learning project, not an audited security product. See
[Security notes](#security-notes) before relying on it for anything that
matters.

## Features

- **Password encryption** -- Argon2id-derived key, AES-256-GCM, streamed in
  chunks (STREAM construction: random nonce prefix + counter + final-chunk
  flag) so large files don't need to fit in memory and truncating the
  ciphertext is always detected.
- **Folder encryption** -- archive mode (tar the folder, encrypt as one
  file) or per-file mode (encrypt each file in place, preserving the
  directory tree); both share the same container format.
- **Asymmetric encryption** -- X25519 + HKDF-SHA256, encrypt a file to
  someone else's public key with no password involved.
- **Signing & verification** -- Ed25519 detached signatures (`.sig`
  sidecar) over a file's SHA-256 hash.
- **Certificates** -- a small Ed25519-signed certificate format with
  single-level trust: self-sign a root for your own identity, issue certs
  for other people's public keys, pin trusted issuers locally, and verify
  signature + validity window + issuer trust together.
- **YubiKey FIDO2** -- enroll a credential with the hmac-secret extension
  and derive a reproducible 32-byte secret from it (touch + PIN gated).
- **YubiKey PIV** -- generate an ECDSA P-256 key in the Signature slot
  (9c) and sign file hashes in hardware; verification is pure software,
  no device needed.
- **Tools** -- SHA-256/BLAKE3 file & folder hash manifests with verify,
  secure delete (overwrite + remove, with caveats), a password generator,
  and a handful of classic ciphers (Caesar, Vigenere, ROT13, Atbash, XOR,
  rail fence) clearly marked as educational, not secure.

## Building and running

```sh
cargo build --release
cargo run
```

Identity keys (X25519 for encryption, Ed25519 for signing) are generated
on first run and stored under `~/.local/share/f-cipher/keys/`. The
certificate trust store lives under `~/.local/share/f-cipher/trust/`.

## Using the TUI

- `↑`/`↓` or `j`/`k`: move through a menu
- `Tab` / `Shift+Tab`: move between fields on a form
- `F2` (and `F3` on a few screens): cycle a mode/option without leaving the
  field text editable
- `Enter`: submit / run the current action
- `Esc`: back (to the previous menu, or quit from the Home screen)

## YubiKey setup (Linux)

PIV (smartcard) operations go through PC/SC:

```sh
sudo pacman -S pcsclite ykman   # Arch; use your distro's equivalents
sudo systemctl enable --now pcscd.socket
```

FIDO2 (hmac-secret) operations talk to the device over a raw HID
interface. On systemd-based distros this usually works out of the box --
modern udev rules tag the relevant `/dev/hidraw*` node with `uaccess`,
which grants the logged-in seat user access automatically. If FIDO2
device detection fails, check `udevadm info -q property -n /dev/hidrawN`
for a `TAGS=:seat:uaccess:` entry; if it's missing, you may need a udev
rule along the lines of Yubico's
[69-libfido2.rules](https://github.com/Yubico/libfido2/blob/main/udev/70-u2f.rules).

PIV key generation also needs the YubiKey's **management key**, not just
the PIN -- f-cipher uses the factory-default management key
(`MgmKey::get_default`, which picks 3DES or AES-192 depending on the
device's firmware version). If you've changed your management key away
from the default, PIV key generation will fail with an authentication
error; there's currently no UI to supply a custom management key.

Touch-gated PIV operations don't block waiting for the touch -- the
YubiKey returns an error immediately if untouched, so f-cipher polls for
about 15 seconds after you submit, giving you time to touch the device.

## Security notes

- The `yubikey` crate (PIV support) describes itself as experimental and
  not security-audited. Treat hardware-backed PIV signing here as a
  learning exercise, not a vetted production path.
- Secure delete overwrites file content before removing it, but this is
  **not a guarantee** of unrecoverable deletion: SSD wear-leveling and
  copy-on-write filesystems (btrfs, zfs, and similar) can retain old data
  blocks elsewhere on the device regardless of what gets written to a
  file's current location.
- The certificate trust model is single-level: a certificate is only
  trusted if its *direct issuer* is pinned locally. There's no multi-hop
  chain walking.
- The classic ciphers under Tools (Caesar, Vigenere, ROT13, Atbash, XOR,
  rail fence) are for curiosity/education only. They provide no real
  confidentiality -- use the password/recipient-key encryption screens for
  anything that actually needs to stay secret.
- X25519/Ed25519 identity private keys are stored unencrypted on disk
  (with `0600` permissions on Unix). Protecting them with a passphrase of
  their own is a known gap, not yet implemented.
