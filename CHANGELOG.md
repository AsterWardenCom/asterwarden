# Changelog

All notable changes to **Aster Warden** will be documented in this file.

## [1.3.13] - 2027-01-01

### Fixed
- **Google & Hybrid-Transport Passkey Sign-In**: Removed the overly eager `transports` pre-filter in `passkey-main.ts` so `allowCredentials` tagged with `transports: ["hybrid"]` always query the unlocked Aster Warden vault first and only fall back to OS/hardware authenticators when no stored credential matches (preserving hardware-only fallback when locked).
- **SPA Top-Frame Passkey Validation & Bridge Handshake**: Relaxed top-frame `isValidContentSender` / `isValidAutofillFrameSender` checks to strict same-origin matching (preventing false rejections during SPA `pushState`/hash transitions while still blocking cross-origin and subframe spoofing), ordered `content.js` ahead of `passkey-main.js` in `manifest.json`, and added `AW_PASSKEY_PORT_READY` ACK + single retry on `MessageChannel` startup.
- **Inline Autofill Popover Viewport & Scroll Optimization**: Switched the inline autofill dropdown to viewport-clamped `position: fixed` with automatic short-iframe height adaptation, scrollable password-generator placement when matches exist, isolated wheel scrolling (`overscroll-behavior: contain`), and scrollbar interaction fixes inside closed Shadow DOM.
- **2FA Verification Code Placeholder Clarity**: Separated Authenticator (TOTP) vs Email / New Device 2FA input placeholders across Desktop, Extension, and Android (`Enter 6-digit code` for TOTP vs `Enter 6-8 digit email code` for Email/New Device) with synchronized 8-language i18n.

## [1.3.12] - 2027-01-01

### Added
- **Bitwarden-Style Browser Extension Field Detection (`field-detector.ts`)**: Added two-tier username/login qualification (handling two-step logins without a password box present, Chinese/CJK/English login prompts, and identifiers such as `fm-login-id`), external `<label for>` / ancestor `<label>` / `aria-labelledby` / nearby-label extraction, open Shadow DOM traversal, scored `findFormPair` (skipping CAPTCHA, search, newsletter, and country dial-code boxes), revealed password (`type="text"` / `-webkit-text-security`) detection, and formless SPA login capture.
- **Hardened `all_frames: true` Subframe Autofill**: Enabled `all_frames: true` for `content.js` (keeping `passkey-main.js` top-frame-only) with strict `isValidAutofillFrameSender` validation that scopes subframe credential matching and filling strictly to the iframe's own verified HTTPS/localhost `sender.url` so cross-site iframes never receive top-level credentials while legitimate embedded login iframes (e.g., SSO and portal login widgets) work seamlessly.

### Fixed
- **Orphaned Inline Autofill Icon After Login / SPA Navigation**: Added active overlay lifecycle cleanup on fill completion, form/SPA submission, focus shift (`focusout` / unrelated `focusin`), `Escape`, `popstate` / `hashchange` / `pagehide` / `visibilitychange`, plus a scoped `MutationObserver` & URL/visibility watcher so the inline icon never lingers on logged-in or navigated SPA pages.
- **Inline Autofill Trigger Icon Polish**: Removed the drop `box-shadow` from the in-page autofill button for a cleaner flat appearance inside web inputs.

## [1.3.11] - 2026-12-29

### Added
- **Desktop → Browser Extension Single-Use Unlock Sync**: Unlocking Desktop (via Master Password, PIN, Biometrics, or `aw unlock`) now arms a single-use, lock-epoch-bound RAM handoff (`pending_extension_handoff`) claimed once over Native Messaging so Desktop ↔ Extension synchronization works in all 4 directions across Windows, macOS, and Linux without weakening `AW-138-H03` biometric checks.
- **Browser Extension Local PIN Unlock**: Added Argon2id-encrypted (`19 MiB`, 128-bit salt, Type 2 AES-256-CBC/HMAC-SHA256) local PIN unlock with 5-attempt persistent auto-wipe (`PIN_WIPED`), per-account storage, Settings management (`Security & Autofill`), lock-screen PIN/Master Password switcher, and desktop unlock sync on `UNLOCK_PIN`.
- **`aw unlock` CLI Command & IPC Support**: Added `aw unlock` (interactive hidden prompt, `--password-stdin`, `--pin`, `--pin-stdin`, `--biometric`) backed by authenticated `IpcCommand::UnlockPassword` and `IpcCommand::UnlockPin` while strictly disallowing cleartext secret CLI arguments (`AW-138-H19`).

### Fixed
- **Windows Auto-Updater Installer Disappearing on App Exit**: Switched Windows NSIS installer launch from non-detached `execFile` (which libuv places inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object) to `spawn(..., { detached: true, stdio: 'ignore', windowsHide: false, shell: false })` with `child.unref()` and `app.releaseSingleInstanceLock()` so the installer stays open after Electron exits.
- **Top-Right Window Controls Clickable During Active Updates**: Locked `setMinimizable(false)`, `setMaximizable(false)`, `setClosable(false)`, guarded `mainWindow.on('close')` and Linux window-control IPCs, dimmed Windows `titleBarOverlay` to match the modal backdrop during update downloads/verification, and cleanly unlocked before `app.quit()` or on failure.
- **Codemagic macOS `latest.json` Push HTTP 403**: Cleared preconfigured git credential helpers and GitHub extraheader (`-c credential.helper= -c http.https://github.com/.extraheader=`) when pushing `latest.json` via `GIT_ASKPASS` and `GH_TOKEN`.

## [1.3.10] - 2026-12-29

### Added
- **Linux `.deb` vs `.AppImage` Split Auto-Updates**: Added `linux-x64-deb` and `linux-arm64-deb` entries to Ed25519-signed `latest.json` manifests; Desktop automatically detects `.deb` vs AppImage installs, launches verified `.deb` updates directly via `shell.openPath`, and atomically replaces running AppImages (`chmod 0755` + single-instance lock release + relaunch) with folder fallback on read-only paths.

### Fixed
- **Desktop Unlock Crash (`Minified React error #310`)**: Moved `isRepromptRequiredError`, `isItemLoadedRepromptAuthorized`, and `promptRepromptForAction` `useCallback` hooks above early returns in `apps/desktop/src/App.tsx`, and added a TypeScript AST Rules-of-Hooks regression test across all desktop, extension, and website `.tsx` components.
- **Ubuntu / Linux Secret Service Login Without `secret-tool`**: Loaded `libsecret-1.so.0` + `libglib-2.0.so.0` directly via runtime `dlopen` (using the `org.freedesktop.Secret.Generic` schema interoperable with `secret-tool`), with `secret-tool` CLI fallback and a hardened `0o600` `.local.key` fallback inside `0o700` `data_dir` for headless/WSL Linux environments.
- **Ubuntu `.deb` Application Icon**: Added standard `16x16`–`512x512` Linux hicolor PNG icons (`apps/desktop/build/icons`), enabled `syncDesktopName: true` and `StartupWMClass: "aster-warden"`, and added `gtk-update-icon-cache` / `update-desktop-database` hooks in `linux-after-install.sh` and `linux-after-remove.sh`.

## [1.3.9] - 2026-12-29

### Security
- **Full v1.3.8 Security Audit Closure (93/93 Findings: 6 Critical, 32 High, 33 Medium, 17 Low, 5 Informational)**:
  - **Rust Core / Engine / IPC / CLI / Mobile FFI**: Enforced V1 unlock MAC verification (`verify_v1_user_key`) and account-scoped FFI unlock; locked down `aw serve` to loopback with 256-bit constant-time Bearer auth, Host/Origin/header limits, and concurrency caps; disabled redirects and enforced HTTPS/same-origin attachment & alias guards; added attachment filename sanitization, full `item.reprompt` & export master-password enforcement, fail-closed OS secret wrapping without `/tmp` fallback, atomic 5-attempt PIN lockout, strict KDF bounds, case-preserving export salts with legacy fallback, hardened SSH Agent Windows DACL / Unix `0o700`/`0o600` socket checks, IPC 16 MiB/timeout/concurrency limits, sleep-aware monotonic auto-lock, FFI `catch_unwind` + zeroizing free, and stdin/interactive CLI secret input.
  - **Browser Extension (MV3)**: Eliminated `VaultStateSnapshot` leakage and stripped Passkey private keys from non-signing payloads; restricted `DESKTOP_WEBAUTHN_RELAY` to top-level `/webauthn-connector.html` with strict origin/port/nonce checks; aligned embedded PSL matching across Rust/Extension/Android; raised passphrase defaults to 5 words / 60-bit minimum; hardened session isolation, WebAuthn/CBOR/V2 parsing, and desktop biometric handoff (`requireBiometric: true`).
  - **Electron Desktop & CI/CD**: Added Ed25519 canonical signing and fail-closed verification for `latest.json` plus split URL/redirect/extension allowlists and `0o700` staging; upgraded to Electron `45.8.2` + `electron-builder@26.18.0` + `@electron/fuses@2.1.3` with strict Fuses, `assertTrustedIpcSender` across all IPC handlers, minimal Quick Access preload, bounded engine stderr/backoff, strict CSP & proxied favicons, approval queue cooldowns, absolute PowerShell paths, deterministic root `package-lock.json`, SemVer release tag validation, and 40-char Commit SHA pinning across all GitHub Actions workflows.
  - **Android**: Added signed-browser allowlist verification (`BrowserAllowlist`), Digital Asset Links verification (`AssetLinksVerifier`), fresh biometric UV checks for Passkeys, `FLAG_SECURE` on sensitive activities, masked `isPasswordInputType` fix, redacted OTP notifications (`VISIBILITY_SECRET`), WebAuthn callback TTL gating, R8 minification & ProGuard rules, and stripped native JNI libraries.

### Fixed
- **Ubuntu 24.04 / 26.04 `.deb` Startup**: Updated `linux-after-install.sh` and `linux-after-remove.sh` to set `chrome-sandbox` to `root:root` `4755` and install/unload an AppArmor ABI 4.0 `userns` profile (`/etc/apparmor.d/aster-warden`).
- **Linux / AppImage Window Controls**: Added native-style Minimize, Maximize/Restore, and Close buttons (plus titlebar double-click maximize) on Linux via trusted main-window IPC (`window:minimize`, `window:toggle-maximize`, `window:close`, `window:is-maximized`).
- **Linux / AppImage Auto-Launch**: Implemented XDG Autostart (`~/.config/autostart/aster-warden.desktop`) using persistent `APPIMAGE` paths with Freedesktop `Exec` escaping and automatic path refresh on launch.
- **Linux / AppImage ↔ Brave & Chromium Native Messaging**: Added persistent AppImage host binary copying and startup refresh in `asterwarden-engine`, multi-browser Native Messaging manifest registration (Chrome, Brave, Chromium, Edge, Vivaldi on Linux and macOS), and Linux Snap/Flatpak sandbox guidance.
- **Browser Extension Linux Platform Adaptation**: Detected `win`/`mac`/`linux` via `chrome.runtime.getPlatformInfo` + `navigator`, hiding Windows Hello unlock buttons on Linux in both the popup lock screen and inline Passkey overlays while showing accurate `Touch ID` / `Windows Hello` labels on macOS / Windows.

## [1.3.8] - 2026-12-29

### Added
- **Per-SSH-Key Agent Toggle, `.pub` Export & SSH Config Generator (V1 & V2, All Platforms)**: Added per-key `aw:ssh_agent` opt-out filtering in `asterwarden-engine` (excluding disabled and archived SSH keys), one-click `.pub` public key export (`~/.ssh/<slug>.pub` on Desktop, file download on Extension), and copyable `IdentitiesOnly yes` SSH Config snippets across Desktop, Browser Extension, and Android.
- **Full V2 Biometric & Local PIN Unlock Across Desktop and Android**: Removed legacy V1-only guards on biometric and Argon2id local PIN unlock, added `AWV2:` COSE key wrapping in Rust Core and `v2:` Keystore handoff in Mobile FFI, and added a complete Local PIN configuration UI (`enablePin` / `disablePin`) inside Android Security Settings.
- **Desktop 2-Level Categorized Settings & Cross-Client About Links**: Reorganized Desktop Settings into 6 structured subpages (Account at top, General, Security & Unlock, Integrations, Data & Backup, About at bottom with update indicator), removed the duplicate encryption version badge next to the account name, dynamically displayed V1/V2 cipher protocols, and added Official Website and GitHub Repository links across Desktop, Extension, and Android.

### Fixed
- **Extension V2 Desktop-Sync Key Interop (`Trailing CBOR bytes: 1`)**: Normalized `bitwarden-crypto`'s PKCS7-style COSE key padding on export/import in Rust Core and added padded-key fallback parsing in Extension's `V2Session.fromSerializedKey()`.
- **Live Desktop ↔ Extension State Sync While Popup Is Open**: Added non-activity-extending `POLL_DESKTOP_SYNC` polling with mutation serialization so account switches, locks, and unlocks sync immediately while the Extension popup stays open without interfering with auto-lock timers or input focus.
- **Windows Hello Prompt Appearing Behind App Window**: Switched Windows biometric verification to an owned invisible `WS_EX_TOPMOST` STA helper window centered over the active foreground app with `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`, ensuring Windows Hello always opens in front of Desktop and Chrome/Edge.
- **Windows Auto-Launch Detection, Titlebar Hover & Approval Chime First-Play**: Fixed `isAutoLaunchEnabled()` on Windows to inspect `executableWillLaunchAtLogin` and `launchItems` for custom-named Run keys, restored native Minimize/Maximize hover highlights with opaque `titleBarOverlay` colors, and replaced live Web Audio oscillators with preloaded bundled WAV chimes featuring a 280ms sub-audible DAC wake-up pre-roll.
- **Website Privacy Policy 8-Language Localization & Zero-Data-Collection Wording**: Clarified Section 4 to state explicitly that Aster Warden collects and holds zero user data, upgraded the entire Privacy Policy page to full 8-language i18n, and closed all remaining missing i18n keys across Desktop, Extension, Android, and Website.

## [1.3.7] - 2026-12-29

### Added
- **Bidirectional Desktop ↔ Browser Extension Sync (V1 & V2)**: Added authenticated RAM-only V1 (`userKeyB64`) and V2 (`v2KeyB64` COSE) session key handoff over local Native Messaging IPC so Desktop and Browser Extension can seamlessly synchronize account switching, lock state, and unlock state for shared accounts (with configurable settings for sync toggle and optional biometric confirmation prompt).
- **Platform-Adaptive Code Signing Inputs & Android Template Dropdowns**: Upgraded Android's template editor to render dropdown menus (`EditorDropdownField`) and Material 3 date pickers for all 10 built-in templates (1:1 parity with Desktop and Extension), and added platform-aware labels, placeholders, full-width monospace SHA-256 fingerprint input, and attachment guidance for the `Code Signing` template across all platforms.

### Changed
- **Simplified Login Screen Across Desktop, Extension, and Android**: Replaced stacked double tab bars with a clean single-page sign-in form (Email + Master Password + primary Sign in button), tucked Server selection (`bitwarden.com`, `bitwarden.eu`, `Self-Hosted`) into a compact remembered selector, moved Device Login and API Key into clean secondary actions, and streamlined 2FA/Passkey prompts in all 8 languages.

### Fixed
- **Browser Extension Add-Account Immediate Re-Lock / Bounce**: Fixed a race condition where `chrome.storage.onChanged` triggered `GET_STATE` mid-login before in-memory keys were committed, and stopped `GET_STATE` from forcibly switching the Extension back to Desktop's active account when adding or using a different account; also cleared `addingAccount` on WebAuthn 2FA completion and targeted the exact active Extension account during Windows Hello / Touch ID unlock.

## [1.3.6] - 2026-12-29

### Added
- **Native Account Encryption V2 Encrypted Attachments**: Implemented end-to-end encrypted V2 attachment decryption, upload, download, and deletion across Rust Core (Desktop & Android via official `bitwarden-crypto` `COSE_Encrypt0` buffers) and Browser Extension (pure TypeScript V2 crypto), and enabled editing V2 items that have attachments while preserving attachment integrity.
- **Full V1/V2 Feature Parity**:
  - **V2 Login with Device Approval**: Implemented official `UnsignedSharedKey` / RSA-OAEP V2 user-key encapsulation in Rust Core and Browser Extension, enabling pending device login request polling and approval across Desktop, Extension, and Android for V2 accounts.
  - **V2 Batch Operations**: Added `BatchMoveFolder`, `BatchSoftDelete`, and `BatchPermanentDelete` for V2 personal and mixed organization selections with preflight & post-write confirmation, enabling multi-select batch actions on Desktop.
  - **V2 Duplicate Item**: Added one-click item duplication for V2 personal and organization ciphers (safely clearing cloned passkey private keys and history).
  - **V2 Passkey & Password History Org Share**: Enabled sharing personal V2 items containing Passkeys and password history to organizations losslessly (retaining a safety prompt only for items with binary attachments).
- **Premium Detection & Prominent Attachments UI**: Exposed `hasPremium` (`profile.premium || profile.premiumFromOrganization`) across all platforms, displayed the Encrypted Attachments card directly on Desktop item details, and added clear 8-language non-Premium guidance when uploading attachments on Bitwarden Free accounts (self-hosted Vaultwarden remains fully supported).

### Changed
- **Streamlined Built-in Templates**: Removed the redundant standalone `2FA Recovery Codes` built-in template from New Item pickers across Desktop, Extension, Android, and Website (existing items remain fully readable as standard Bitwarden Secure Notes), keeping a crisp set of 10 built-in templates.

## [1.3.5] - 2026-12-29

### Added
- **Built-in Code Signing Template (`code_signing`)**: Added an 11th Bitwarden-compatible smart template across Desktop, Browser Extension, Android, Rust Core, and Website to store Android Keystore, Apple (iOS/macOS), Windows Authenticode, GPG/PGP, and TLS/mTLS signing credentials (Platform, App/Team ID, Key Alias/ID, Store & Key Passwords, SHA-256 Fingerprint, PEM/Base64 key, and Expiry Date with automatic Watchtower expiry tracking) in all 8 languages.
- **Universal Master Password Reprompt Toggle**: Added a Master Password Reprompt toggle (default unchecked for new items) to the item editor across Desktop, Browser Extension, and Android for all native item types and templates, with full 8-language localization.

### Changed
- **Android Application ID (`com.asterwarden.app`)**: Standardized Android's `applicationId` to `com.asterwarden.app` to align with `asterwarden.com` and signed release APK distribution.

## [1.3.4] - 2026-12-29

### Fixed
- **Desktop Auto-Launch Persistence Across Upgrades**: Automatically restored the OS silent startup entry on launch whenever the user's saved `autoLaunch` preference is enabled, fixing Windows NSIS upgrades clearing the startup registry key.
- **Audible Approval Prompt Chimes**: Increased the loudness and clarity of all three Desktop approval chime presets (`soft_chime`, `water_drop`, `subtle_tap`) without clipping so SSH signing and Login-with-Device prompts are clearly audible on speakers.

## [1.3.3] - 2026-12-28

### Fixed
- **Strict Candidate Verification & Local-ID Overwrite Protection**: Excluded already-tracked local vault IDs from unconfirmed create server candidates, required full in-memory field & creation-window verification (including URIs, password/notes, and non-empty distinguishing fields) before marking a match as exact, refused linking a temp create to an already-owned local item ID, and displayed website, username, folder, and creation time on Desktop and Android candidate cards.
- **Local Concurrent Edit Protection (`localVersion`)**: Added an independent monotonic `localVersion` persisted across SQLite `account_cipher_deltas`, restarts, temp-ID remaps, and queue coalescing so a stale editor copy sharing the same server `revisionDate` can never overwrite a newer local password or secret edit.
- **Monotonic Create Attempts & Transactional Decision Tokens**: Stopped resetting `attempts` to `0` on retry, added monotonic `stateVersion` + SHA-256 dependent-op `decisionToken` re-verified inside SQLite transactions, and ensured stale discard/link confirmations after retry or queued edit changes are always rejected.
- **Malformed HTTP 200 Create Response Safety**: Kept `UNCONFIRMED_CREATE` paused whenever a create request fails with a decode error, empty body, or missing/empty ID (clearing unconfirmed state only on explicit client rejections), preventing duplicate item creation on subsequent syncs.
- **Android Disk-Backed Passkey Persistence Verification**: Added `verify_persisted_passkey` in Rust Mobile FFI to re-read and decrypt newly saved passkeys directly from committed SQLite storage before returning success to Android Credential Manager while preserving offline passkey creation.
- **V2 Explicit Rejection Marker Cleanup**: Preserved HTTP status codes in `send_project_change` and cleared `UnconfirmedWriteMarker` on explicit pre-write 4xx validation rejections while retaining the warning for uncertain network/timeout/5xx and post-write verification failures.
- **Codemagic macOS DMG Packaging**: Set `"publish": null` and `repository` in `apps/desktop/package.json` and isolated `GH_TOKEN` during `electron-builder` packaging in `codemagic.yaml`, fixing the `Cannot read properties of null (reading 'channel')` DMG build failure.

### Performance & UX
- **Partial SQLite Index for Unconfirmed Creates**: Added `idx_pending_ops_account_unconfirmed_seq` partial index (`WHERE unconfirmed = 1`) for O(1) unconfirmed-queue lookups regardless of total queue size.
- **Cleaner Reconciliation & Login UI**: Distinguished single unverified candidates from multiple matches in Desktop and Android dialogs, and removed the out-of-scope account registration tab from Desktop's login screen.

## [1.3.2] - 2026-12-28

### Added
- **Read-Only Server Reconciliation for Unconfirmed Creates**: Added `inspect_unconfirmed_create` across Rust Core, Engine, Mobile FFI, Desktop, and Android so users can inspect remote server candidates without flushing or overwriting local queues, then link to a verified remote ID while preserving all subsequent local password and passkey edits.
- **Automated macOS Apple Silicon Builds via Codemagic**: Added `codemagic.yaml` (`mac_mini_m2`) triggered automatically on `v*` tags to build, upload, checksum-merge, and sync macOS arm64 desktop & CLI releases.
- **Unified Master App Icons**: Standardized all Desktop (macOS/Linux native 1024×1024 full-bleed PNG, Windows multi-size `.ico`, tray PNGs), Extension, and Website icons directly from the 1024×1024 master square artwork, resolving macOS `electron-builder` packaging icon size requirements.

### Fixed
- **Protected Subsequent Local Edits & Stale Decision Guard**: Separated "Link & Keep Local Edits" from "Permanently Discard" across Core, Desktop, and Android, added item name + dependent edit count warnings, required explicit discard confirmation on both Desktop and Android, and rejected stale resolution requests inside SQLite transactions if queue state or attempt count changed.
- **Server-Confirmed Revision Propagation on V1 Updates**: Captured server-returned `revisionDate` on V1 `update_cipher` and `create_*` responses, atomically propagated it to subsequent queued updates and local deltas, and stopped writing local wall-clock timestamps into `revisionDate` so consecutive/interleaved edits always send the true server revision baseline.
- **Crash-Safe Create Intent Persistence**: Marked V1 create operations as `UNCONFIRMED_CREATE` atomically inside `outbox::claim` before network dispatch, propagated SQLite error-marking failures instead of swallowing them, persisted V2 unconfirmed write markers before dispatch, and cleared unconfirmed status on explicit 4xx rejections.
- **Android Offline Passkey Verification & Unsynced Logout Warning**: Verified persisted encrypted snapshot reload after Android Credential Manager passkey creation while keeping offline creation working, and added unsynced-change warnings before sign-out.
- **Out-of-Order Update Manifest Protection**: Added strict semver comparison, baseline integrity validation, downgrade refusal, and `--only-if-same-version` guards in `generate-update-manifest.mjs`, `codemagic.yaml`, and standalone desktop release workflows so older single-platform builds can never overwrite or drop production `latest.json` entries.

### Performance
- **Paused Background Sync Polling During Manual Review**: Skipped 15-second background flush loops in Engine and Android when the queue head is awaiting manual confirmation, surfaced a dedicated `Needs Review` sync status instead of `Offline`, and added a composite SQLite index on `pending_ops(account_id, target_id, op_type, seq)`.

## [1.3.1] - 2026-12-28

### Added
- **Desktop Foreground Wakeup Update Checks**: Automatically checks for updates when the main window returns to focus/show, on OS sleep resume, and on screen unlock (with a 10-minute cooldown).
- **8-Language Update Manifest & English GitHub Release Notes**: Populated `latest.json` with localized update notes across all 8 supported languages (`en`, `es`, `fr`, `de`, `zh-CN`, `zh-TW`, `ko`, `ja`), and configured GitHub Releases to publish formatted English changelog bodies directly instead of commit-range links.
- **Unconfirmed V1 Create Resolution UI (Desktop & Android)**: Exposed paused `UNCONFIRMED_CREATE` queue items in snapshots with banners allowing users to sync/verify on the server, retry upload, or safely discard pending creates (with atomic temp-ID remapping or cleanup).

### Fixed
- **Passkey Same-Length Replacement & Persistence Verification**: Replaced array-length heuristics with explicit `fido2CredentialsModified` tracking and credential-ID comparison across V1 (`mapper.rs`) and V2 (`v2/changes.rs`), and verified persisted `credentialId` in Android Credential Manager before reporting success to the OS.
- **Consecutive Offline V1 Edit Revision Baseline**: Preserved the earliest server-confirmed `lastKnownRevisionDate` across coalesced and post-restart offline V1 edits instead of overwriting it with local timestamps.
- **Imported Password History Preservation**: Encrypted and preserved imported `passwordHistory` entries (up to 5 entries with original `lastUsedDate`) when creating new V1 and V2 login items from Bitwarden JSON backups.
- **Android Standalone Unlock Background Auto-Lock**: Added process-wide `ActivityLifecycleCallbacks` visibility tracking in `AsterWardenApp` so standalone Autofill and Credential Manager unlocks start background lock timers accurately when exiting without interfering with a visible `MainActivity`.
- **V2 Read-Only Preview Script**: Added `--no-default-features` to `build:desktop:v2` in `package.json` so preview builds remain strictly read-only.

### Changed
- **macOS Release CI**: Removed macOS Intel (`x64`) packaging and migrated macOS Apple Silicon release workflows to `macos-latest`.

## [1.3.0] - 2026-12-28

### Added
- **Default Native V2 Releases Across All Platforms**: Enabled `v2-create` by default across `asterwarden-core`, `asterwarden-ipc`, `asterwarden-engine`, `asterwarden-cli`, and `asterwarden-mobile-ffi`, and updated all release workflows and Android FFI build scripts to compile and report verified `v2Read`/`v2Write` capabilities.
- **Full Android 14+ Credential Manager Provider**: Implemented complete system password and ES256 P-256 Passkey (`Get` & `Create`) handling via `AsterCredentialProviderActivity`, `PasskeyCrypto`, and Rust FIDO2 credential decryption/encryption with zeroization.
- **Android Encrypted JSON Import**: Added password-protected Bitwarden encrypted JSON detection and decryption prompt on Android alongside strict export output-stream verification.
- **CLI V2 Write Parity**: Unified `aw` CLI create, edit, delete, restore, and folder mutations through the V2 `ProjectChange` pipeline alongside Desktop.
- **CI Rust Feature Matrix**: Added automated `--locked` CI test coverage across `v2-create` (default), `--no-default-features` (V1-only), and `--no-default-features --features v2-preview` (V2 read-only).

### Security & Data Integrity
- **Lossless Bitwarden JSON Round-Trip**: Preserved all 4 custom field types and `linkedId`, per-URI `match` policies, all 18 identity fields, folder mappings, `archivedDate`, `passwordHistory`, and `fido2Credentials` across plaintext and password-protected JSON export/import, and reported accurate Chrome CSV exported/skipped counts.
- **Strict 6-Mode URI Matching & Archived/Trash Exclusion**: Enforced Bitwarden's 6 URI match modes (including `Never`, two-level public suffix handling, and strict `androidapp://` package matching) while excluding archived and trashed items from autofill suggestions.
- **Monotonic-Clock Auto-Lock in Rust FFI (Android)**: Moved Android background timeout enforcement into `crates/mobile-ffi` using monotonic `Instant` clocks checked on every sensitive FFI, Autofill, and Credential Manager entry point.
- **Sync Concurrency, Dedup & Safety Guards**: Added `lastKnownRevisionDate` optimistic concurrency checks on V1 and V2 organization updates, paused blind V1 create retries after uncertain transport errors (`UNCONFIRMED_CREATE`), added per-item batch import reporting, blocked unsafe V2 personal-to-org transfers when passkeys/attachments/password history would be dropped, persisted non-secret unconfirmed V2 write markers, surfaced partial-decrypt warnings across Desktop/Extension/Android (blocking degraded full exports by default), enforced read-only guards centrally in `VaultService`, and kept sticky conflict/unconfirmed resolution banners inside the Desktop item editor.
- **Session & Lock Stability**: Prevented Extension background sync/badge refreshes from extending auto-lock alarms, decoupled the Extension popup visibility port from i18n state changes, preserved `lock_epoch` across in-place V2 sync refreshes so active SSH Agent approvals are not disrupted, and validated `deleted_date` before permanent deletion.

### Performance
- **Virtualized Large-Vault Lists (Desktop & Extension)**: Replaced full-list DOM rendering with zero-dependency virtualized lists and precomputed search indexes on Desktop, and removed the 200-item display cap in the Browser Extension with full keyboard navigation.
- **Active-Tab-First Badge Cache (Extension)**: Scoped badge refresh queries to active tabs with exact-URL deduplication and bounded in-memory match caching invalidated immediately on vault state transitions.
- **V2 Decrypt Cache & Narrower Lock Scope**: Added session-scoped, zeroized-on-drop personal V2 cipher decryption caching and moved V2 verification/decryption outside the `VaultService` mutex during writes.
- **V1 Incremental SQLite Cipher Deltas**: Added an atomic `account_cipher_deltas` table so single-item V1 local edits no longer re-serialize the entire `sync_json` snapshot.
- **Android Main-Thread IO Offloading**: Offloaded SAF import/export/attachment/Send file operations to `Dispatchers.IO` with a 50 MiB import cap and non-blocking retryable i18n catalog loading.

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
