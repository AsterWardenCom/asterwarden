# Aster Warden

> **Open-source Rust password & passkey manager suite — 100% compatible with [Bitwarden](https://bitwarden.com) Cloud and self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (Account Encryption V1 & V2).**

**[Website](https://www.asterwarden.com)** · **[Architecture](ARCHITECTURE.md)** · **[Security Policy](SECURITY.md)** · **[Releases](https://github.com/AsterWardenCom/asterwarden/releases)** · **[License (AGPL-3.0)](LICENSE)**

**English** · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## Overview

**Aster Warden** is a multi-platform, zero-knowledge password and passkey manager built around an isolated **Rust cryptographic core** (`crates/core` + `crates/engine`). It connects directly to official **Bitwarden Cloud (US/EU)** or your own self-hosted **Vaultwarden** server without any intermediate relay, adding native developer workflows, structured lossless templates, and strong process-isolation guarantees across **Desktop**, **Browser Extension**, **Android**, and **CLI (`aw`)**.

---

## Bitwarden & Vaultwarden Compatibility

Aster Warden natively implements both Bitwarden account encryption protocols and automatically detects your server version and account format at sign-in:

- **[Bitwarden Cloud & Self-Hosted](https://bitwarden.com)** (`bitwarden.com`, `bitwarden.eu`, and official self-hosted deployments)
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (alternative lightweight Rust server implementation of the Bitwarden API)

| Protocol / Capability | Support Status |
| :--- | :--- |
| **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`) | Full bidirectional read/write |
| **Account Encryption V2** (`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`) | Full bidirectional read/write across all 5 native cipher types, templates, encrypted attachments, folders, organizations, biometric/PIN unlock & Login with Device |
| **Native Cipher Types** | Login (TOTP + Passkeys), Payment Card, Identity, Secure Note, SSH Key |
| **Organizations & Collections** | Full nested collection tree, item assignment & collection filtering |
| **Encrypted Send** | End-to-end encrypted Text & File Sends |
| **Real-Time Sync & Login with Device** | SignalR WebSocket push sync + cross-device login approval requests |
| **Two-Step Login** | Authenticator TOTP, Email OTP, WebAuthn Passkey, API Key, Login with Device |

> **Zero Lock-In Guarantee:** Aster Warden's extended templates and custom template schemas are serialized into standard Bitwarden `type: 2 (SecureNote)` ciphers with standard `fields[]` (`aw:template` / `aw:template_def`), so every item remains completely readable and editable in official Bitwarden and Vaultwarden web/mobile/desktop clients.

---

## Highlights & Features

### Security Architecture
- **Process Isolation**: On Desktop, all Argon2id / PBKDF2 derivation, V1/V2 vault crypto, SQLite WAL storage, and SSH Agent signing run inside a standalone native Rust process (`asterwarden-engine`) — plaintext master keys never enter the Electron/V8 renderer heap.
- **Memory Hygiene**: Sensitive key buffers implement `zeroize::ZeroizeOnDrop` and are immediately wiped on vault lock, OS sleep/screen-lock, or idle timeout.
- **OS-Bound Secret Protection**: Biometric unlock keys and tokens are protected with Windows DPAPI / Windows Hello, macOS Keychain / Touch ID, Android Keystore (`BiometricPrompt`), and Linux Secret Service.
- **Closed Shadow DOM Autofill**: Browser extension inline autofill & Passkey overlays render inside closed Shadow DOM roots to prevent hostile page scripts from reading or spoofing UI elements.
- **SHA-256 Verified Updates**: Desktop update checks fetch static metadata (`https://www.asterwarden.com/updates/latest.json`) with zero telemetry, automatically re-check on foreground wakeup / sleep resume / screen unlock, display release notes in all 8 supported languages, and enforce constant-time `SHA-256` verification before launching any installer.
- **Sync Safety & Conflict Protection**: Enforces server `revisionDate` and independent local `localVersion` concurrency checks, provides read-only server reconciliation for unconfirmed creations without losing subsequent local password/passkey edits, and verifies Android passkey persistence directly against committed SQLite storage.

### Clients & Capabilities

| Client | Stack | Key Capabilities |
| :--- | :--- | :--- |
| **Desktop** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 3-pane virtualized vault, Quick Access global hotkey, built-in **OpenSSH Agent** (per-key toggle, `.pub` export, SSH Config generator & approval chime), **Desktop ↔ Extension bidirectional sync & biometric bridge** (V1/V2), bundled **`aw` CLI** with one-click PATH setup, 8-language UI, SHA-256 verified update checker |
| **Browser Extension** (`apps/extension`) | Manifest V3 + React + `@noble/*` | Virtualized vault list, on-demand inline autofill, **WebAuthn Passkey creation & sign-in**, live RFC 6238 TOTP ring, Argon2id PHC generator, **live Desktop ↔ Extension sync & biometric unlock** (V1/V2 via Native Messaging), Encrypted Attachments & Send, 8-language UI |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | System Autofill Service (6-mode URI matching), **Android 14+ Credential Manager** (Passwords & Passkeys Get/Create), monotonic-clock auto-lock in Rust FFI, Hardware BiometricPrompt & Argon2id local PIN (V1/V2), **FIDO CXF (Android 14+)** & Encrypted JSON import/export, 8-language UI, full V1/V2 & organization support |
| **Native CLI** (`crates/cli` → `aw`) | Pure Rust binary | 19 subcommands (`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export`, etc.) with V1 & V2 read/write parity; auto-connects to unlocked Desktop via 256-bit authenticated local IPC or runs standalone in headless servers/CI; `aw run --env-file .env -- <cmd>` injects `aw://<item>/<field>` strictly in child process memory |

### Extended Templates, Crypto Wallet & Generators
- **10 Built-in Extended Templates + Custom Templates**: Crypto Wallet, API Credential, Database (with auto-assembled URI), Server (with SSH command helper), Code Signing (Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS), Environment Variables (`.env`), Wi-Fi Router, Software License, Bank Account, Important Document, plus user-defined custom templates synced via vault notes.
- **Local BIP-39 Crypto Wallet Generator**: Offline 12/24-word mnemonic & keypair derivation for **EVM** (Ethereum/L2s), **Solana**, and **Bitcoin** (Native SegWit Bech32) with hidden private keys/mnemonics.
- **Unified Generators**: High-entropy random passwords, EFF passphrases, PINs, usernames, and **Argon2id PHC verifier hashes** with configurable memory (`m`), iterations (`t`), parallelism (`p`), key length, and salt length.
- **8-Language Localization**: Native UI support for English, Spanish, French, German, Simplified Chinese, Traditional Chinese, Korean, and Japanese across Desktop, Browser Extension, Android, and Website (with automatic OS language detection and English fallback).
- **Open Portability**: Cross-platform lossless round-trip import and export for **Bitwarden Encrypted/Plain JSON** (preserving URI match rules, all 4 custom field types & linked IDs, folders, archived status, password history, and full identity fields), **1Password (`.1pux` / CSV)**, **Bitwarden CSV**, and **Chrome CSV** on Desktop & Android, plus **FIDO CXF JSON on Android 14+ (API 34+)** (note: OS-level FIDO CXP depends on operating system support and is not available on all platforms).

---

## Repository Structure

```text
asterwarden/
├── crates/
│   ├── core/            # Rust zero-knowledge engine (V1 & V2 crypto, SQLite WAL, SignalR, templates, wallets, CXF)
│   ├── ipc/             # Authenticated local loopback IPC bridge (256-bit session token, constant-time verify)
│   ├── engine/          # Standalone Rust daemon for Desktop (JSON-RPC stdio + IPC + OpenSSH Agent + Native Messaging)
│   ├── cli/             # `aw` native Rust CLI binary
│   └── mobile-ffi/      # Rust JNI shared library (`libasterwarden_mobile.so`) for Android
├── packages/
│   └── shared/          # Shared TypeScript i18n, templates, collections tree, and picker logic
├── apps/
│   ├── desktop/         # Electron + React 19 Desktop client (bundles `asterwarden-engine` + `aw`)
│   ├── extension/       # Chrome / Edge Manifest V3 extension
│   ├── android/         # Native Android Jetpack Compose app
│   └── website/         # Official documentation & product website (builds into `site/`)
├── site/                # Static GitHub Pages output (`www.asterwarden.com`, `updates/latest.json`)
└── scripts/             # Version sync, Android FFI build, and update manifest generator
```

---

## Development & Building from Source

### Prerequisites
- **Rust** (stable toolchain, Edition 2024)
- **Node.js 22+** & npm
- **Android builds (optional)**: JDK 17, Android SDK 36, Android NDK `29.0.14206865`, and Rust targets `aarch64-linux-android` & `x86_64-linux-android`

### Quick Commands

```bash
# 1. Install JS workspace dependencies
npm install

# 2. Run Rust core unit tests & Chrome Extension unit tests
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Build Rust release binaries (Desktop Engine + aw CLI)
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. Build Desktop UI & launch Desktop locally
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Build Chrome / Edge Extension (load `apps/extension/dist` unpacked)
npm --prefix apps/extension run build

# 6. Build Official Website into `site/`
npm --prefix apps/website run build

# 7. Build Android JNI + Debug APK (Linux/macOS)
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### Packaging Desktop Installers

Desktop installers bundle both `asterwarden-engine` and `aw` (`resources/bin/aw`), with automatic PATH setup on Windows NSIS and Linux `.deb` plus one-click PATH management in **Settings → Command-Line Tool (`aw CLI`)**:

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## Disclaimer & Trademarks

Aster Warden is an independent, community-developed open-source project. It is **not affiliated with, endorsed by, or sponsored by Bitwarden, Inc. or the Vaultwarden project**.

- **Bitwarden** is a registered trademark of Bitwarden, Inc. ([bitwarden.com](https://bitwarden.com)).
- **Vaultwarden** is an independent open-source project ([github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)).

---

## License

Aster Warden is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full license text.
