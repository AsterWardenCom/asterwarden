# Aster Warden Architecture

Aster Warden follows a **1Password-style Process-Isolated Rust Core** architecture across Desktop, CLI, and Mobile, paired with a self-contained WebCrypto Manifest V3 Extension that can optionally bridge to the Desktop Engine for hardware biometrics.

## High-Level System Overview

```mermaid
flowchart TB
    subgraph Clients["User Interfaces (Zero Master Keys Held Long-Term)"]
        Desktop["Desktop UI\n(Electron 35 + React 19)"]
        Ext["Chrome / Edge Extension\n(MV3 Service Worker + Shadow DOM)"]
        Android["Android App\n(Kotlin + Jetpack Compose)"]
        CLI["aw CLI\n(crates/cli)"]
    end

    subgraph NativeCore["Process-Isolated Rust Security Core"]
        Engine["asterwarden-engine\n(JSON-RPC stdio + Loopback IPC\n+ OpenSSH Agent + Native Messaging)"]
        FFI["asterwarden-mobile-ffi\n(Android JNI / iOS C-ABI)"]
        Core["asterwarden-core\n(Type 2 Crypto · SQLite WAL\nSync Queue · Watchtower · Send · CXF · 1PUX)"]
    end

    subgraph Storage["Encrypted Local Storage (Zero Plaintext)"]
        SQLite["SQLite WAL\n(Encrypted SyncResponse + DPAPI/Keystore Wrapped Keys)"]
        ChromeStore["chrome.storage.local (Ciphertext)\nchrome.storage.session (RAM Key Only)"]
    end

    subgraph Server["Bitwarden / Vaultwarden Server"]
        API["REST API (/identity, /api)"]
        WS["WebSocket / SignalR\nReal-Time Push"]
    end

    Desktop <-->|JSON-RPC stdio| Engine
    CLI <-->|Authenticated Loopback IPC| Engine
    Ext -.->|Native Messaging Biometric Bridge| Engine
    Android <-->|JNI Direct Calls| FFI

    Engine --> Core
    FFI --> Core
    Core <--> SQLite
    Ext <--> ChromeStore

    Core <-->|TLS + Rustls| API
    Core <-->|Real-Time Push| WS
    Ext <-->|Fetch HTTPS| API
```

## Key Subsystems

### 1. Rust Security Core (`crates/core`)
- **Dual Cryptography (`crypto.rs`, `v2.rs`, `v2/*`)**: Supports both Bitwarden **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + HKDF + Type 2 `AES-256-CBC + HMAC-SHA256`) and **Account Encryption V2** (`COSE_Key` + `XAES-256-GCM` + `CoseEncrypt0`), RSA-2048 OAEP-SHA1/SHA256 for Organization key unwrapping and Device Login approval, offline BIP-39 wallet derivation (`wallet.rs`), and explicit `zeroize` scrubbing on lock.
- **Offline-First SQLite WAL (`db.rs`, `vault.rs`)**: Every vault mutation updates the encrypted local SQLite database immediately (`0ms` UI latency) and enqueues an idempotent encrypted mutation in `pending_ops`, flushed asynchronously to the server.
- **Real-Time Sync (`realtime.rs`)**: Connects to Bitwarden / Vaultwarden WebSocket/SignalR notification hub for live vault updates and incoming Login-with-Device push approvals.
- **Portability (`portability.rs`, `cxf.rs`)**: Pure-Rust zero-dependency exporters/importers for Bitwarden Plain & Password-Protected Encrypted JSON, Bitwarden CSV, native 1Password `.1pux` (PKZIP archive), 1Password CSV, Chrome CSV, and FIDO Credential Exchange Format (`CXF`).

### 2. Desktop Shell & Engine (`apps/desktop`, `crates/engine`)
- Electron renders the 3-column resizable UI, frameless window, system tray, global Quick Access overlay (`Ctrl/Cmd+Shift+Space`), silent autostart (`--autostart`), bundled `aw` CLI PATH management, and zero-telemetry SHA-256 verified update notifications (`electron/updater.ts`).
- The renderer never touches disk or raw cryptographic keys; every operation passes over structured JSON-RPC to the child `asterwarden-engine` process.
- `asterwarden-engine` also hosts:
  - **Built-in OpenSSH Agent** (Windows Named Pipe / Unix Socket) that triggers a desktop approval modal before signing any `git`/`ssh` request.
  - **Chrome Native Messaging Host** (`com.asterwarden.desktop`) allowing the browser extension to unlock via Windows Hello / Touch ID.

### 3. Chrome / Edge MV3 Extension (`apps/extension`)
- **Service Worker (`background/service-worker.ts`, `vault-engine.ts`)**: Holds decrypted session keys exclusively in volatile `chrome.storage.session` (RAM) and enforces `sender.tab.url` anti-phishing checks on every autofill and Passkey request.
- **Passkey Interception (`content/passkey-main.ts`, `content/autofill.ts`, `core/passkey-crypto.ts`)**:
  - `passkey-main.js` runs at `document_start` in `world: "MAIN"` to intercept active `navigator.credentials.create` and `navigator.credentials.get` calls (skipping conditional UI and non-internal hardware-only transports).
  - `autofill.js` renders closed Shadow DOM overlays for locked-vault unlock prompts (with 1-click Desktop biometric bridge), Passkey save/create dialogs, and Passkey sign-in selection.
  - Private FIDO2 keys never leave the Service Worker; `signVaultPasskeyAssertion` produces W3C WebAuthn ASN.1 DER signatures and increments + persists non-zero `signCount` counters.

### 4. Native Android Client (`apps/android`, `crates/mobile-ffi`)
- Kotlin + Jetpack Compose Material 3 UI backed by `libasterwarden_mobile.so` (`arm64-v8a` & `x86_64`).
- Integrates Android `BiometricPrompt` + `AndroidKeyStore` hardware AES-GCM key wrapping, Android `AutofillService`, Chrome Custom Tabs for seamless WebAuthn 2FA deep-link callbacks (`bitwarden://webauthn-callback`), `OtpClipboardNotifier` auto-clear notifications, and SAF document pickers for encrypted attachments, file Sends, and vault import/export.
