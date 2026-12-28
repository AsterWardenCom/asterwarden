# Changelog

All notable changes to **Aster Warden** will be documented in this file.

## [1.2.1] - 2026-12-28

### Improved
- **8-Language Localization Completeness**: Localized desktop OS approval notifications, localized vault search subtitle filtering, refreshed generator translations, and updated multilingual website screenshots and UI assets.
- **Auto-Lock Clarity (Desktop)**: Clarified the "Never (no timer)" idle auto-lock option and added a warning callout when both idle timer and OS lock-screen auto-lock are disabled.

### Fixed
- **Updater Platform Asset Guard**: Prevented the desktop updater from surfacing a one-click download/install prompt when the release manifest lacks a valid HTTPS installer URL and `SHA-256` checksum for the current OS/architecture.

## [1.2.0] - 2026-12-28

### Added
- **8-Language Support Across All Clients**: Added full UI localization for English, Simplified Chinese, Traditional Chinese, Japanese, Korean, Spanish, French, and German across Desktop, Browser Extension, Android, and Website.
- **Unified Auto-Lock Policy Options**: Aligned idle auto-lock intervals (`Immediately`, `5 min`, `15 min`, `30 min`, `1 hour`, `2 hours`, `4 hours`, and `Never`) consistently across Desktop, Extension, and Android.

### Fixed
- **Release Asset Naming & Manifest Sync**: Normalized GitHub Release download URLs for space-free installer filenames and enabled incremental `latest.json` merging across standalone platform release workflows.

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
