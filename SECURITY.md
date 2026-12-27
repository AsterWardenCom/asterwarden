# Security Policy

## Supported Versions

Security fixes are applied to the latest release series of Aster Warden:

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `< 1.1.0` | No |

## Security Architecture Summary

Aster Warden is designed with strict local zero-knowledge boundaries across all clients:

- **End-to-End Bitwarden / Vaultwarden Cryptography (V1 & V2)**: All vault items, passkeys, TOTP seeds, extended templates, custom fields, and Sends are encrypted and decrypted strictly on-device.
- **Process Isolation**: On Desktop, cryptographic operations, key storage, SQLite WAL ciphertext persistence, and OpenSSH Agent signing execute inside an isolated native Rust engine process (`asterwarden-engine`) separate from the Electron renderer.
- **Memory Zeroization**: Key material implements `zeroize::ZeroizeOnDrop` and is cleared immediately upon vault lock, system sleep, screen lock, or idle timeout.
- **Authenticated Local IPC**: Desktop ↔ `aw` CLI and Chrome Native Messaging use ephemeral loopback endpoints authenticated with a 256-bit random session token verified via constant-time comparison (`subtle::ConstantTimeEq`).
- **Closed Shadow DOM Autofill**: Browser extension inline autofill and Passkey confirmation overlays run inside closed Shadow DOM trees to isolate UI interactions from page scripts.
- **SHA-256 Verified Desktop Updates**: Desktop update checks fetch static JSON metadata (`https://www.asterwarden.com/updates/latest.json`) with zero telemetry and verify downloaded installers with constant-time `SHA-256` before launching.

For full architectural details, see [ARCHITECTURE.md](ARCHITECTURE.md) and [www.asterwarden.com/security/](https://www.asterwarden.com/security/).

## Reporting a Vulnerability

If you discover a security vulnerability in Aster Warden, **please do not open a public GitHub issue**.

Instead, please report it privately using one of the following channels:

1. **GitHub Private Security Advisories (Preferred)**: [https://github.com/AsterWardenCom/asterwarden/security/advisories/new](https://github.com/AsterWardenCom/asterwarden/security/advisories/new)
2. **Email**: `support@asterwarden.com`

Please include:
- Affected component(s) (Desktop, Extension, Android, CLI, or Rust Core) and version number
- Clear reproduction steps or proof-of-concept
- Potential security impact and suggested remediation (if known)

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
