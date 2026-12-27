# Changelog

All notable changes to **Aster Warden** will be documented in this file.

## [1.1.1] - 2026-12-28

### Added
- **Selectable Approval Prompt Chime (Desktop)**: Added 4 gentle, zero-dependency Web Audio sound presets (`Soft Chime`, `Water Drop`, `Subtle Tap`, `Silent`) with live Settings preview for SSH Agent signing and Login-with-Device approval dialogs.
- **Automated Release Version Guard & Update Feed Sync**: Added monorepo version verification across all Release workflows, automatic `CHANGELOG.md` release-note extraction in `generate-update-manifest.mjs`, and automatic `site/updates/latest.json` sync + GitHub Pages redeployment on stable releases.

### Fixed
- **SSH Agent Approval Race After Unlock**: Separated `lock_epoch` from background sync refreshes in `VaultService` so an in-flight post-unlock background sync no longer invalidates an open SSH signing approval prompt.
- **Linux `.deb` & macOS CI Releases**: Added Debian maintainer metadata for `.deb` packaging and migrated retired `macos-14` runner workflows to `macos-15` (with `macos-26` selection).

## [1.1.0] - 2026-12-27

### Added
- **Bitwarden & Vaultwarden V1 & V2 Account Parity**: Complete bidirectional read/write support across all 5 native cipher types (Login, Card, Identity, Secure Note, SSH Key), extended templates, folders, and organizations for both Account Encryption V1 and V2.
- **Browser Extension Passkey Creation & Authentication**: Full ES256 P-256 WebAuthn Passkey registration and sign-in (`navigator.credentials.create` / `get`) with closed Shadow DOM unlock & save prompts.
- **Desktop Bundled `aw` CLI & Automatic PATH Setup**: Windows NSIS, macOS DMG, and Linux `.deb`/AppImage now bundle `aw`; NSIS and `.deb` register `PATH` automatically, and Desktop Settings provides one-click PATH installation and removal.
- **Desktop Update Notifications with SHA-256 Verification**: Sidebar red-dot update indicator, localized release notes modal, anonymous static manifest checks (`https://www.asterwarden.com/updates/latest.json`), and mandatory constant-time `SHA-256` verification prior to launching downloaded installers.
- **10 Built-in Extended Templates & Custom Templates**: Lossless Bitwarden-compatible templates for Crypto Wallets (with offline BIP-39 EVM / Solana / Bitcoin generation), API Credentials, Databases, Servers, Environment Variables, 2FA Recovery Codes, Wi-Fi Routers, Software Licenses, Bank Accounts, and Important Documents, plus cross-client custom templates.
- **Argon2id PHC Generator**: Configurable memory, iterations, parallelism, output length, and salt length across Desktop, Extension, and Android.
- **Organizations & Nested Collection Trees**: Expandable organization/collection hierarchy, item collection assignment, and real-time SignalR sync.
- **Open Portability**: Support for FIDO CXP, Bitwarden Encrypted/Plain JSON, Bitwarden CSV, 1Password (`.1pux` / CSV), and Chrome CSV.
- **Unified Version & Compatibility Panels**: Consistent Client Version, Rust Core Version, and Server/Protocol Compatibility display across Desktop, Extension, and Android.
- **Open-Source Public Release Infrastructure**: Licensed under GNU AGPL-3.0, GitHub-hosted CI/CD and multi-platform Release workflows, and GitHub Pages documentation site (`https://www.asterwarden.com`).
