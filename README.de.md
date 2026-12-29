# Aster Warden

> **Open-Source-Passwort- & Passkey-Manager-Suite in Rust — 100 % kompatibel mit [Bitwarden](https://bitwarden.com) Cloud und selbstgehostetem [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (Account Encryption V1 & V2).**

**[Website](https://www.asterwarden.com)** · **[Architektur](ARCHITECTURE.md)** · **[Sicherheit](SECURITY.md)** · **[Releases](https://github.com/AsterWardenCom/asterwarden/releases)** · **[Lizenz (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · **Deutsch** · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## Überblick

**Aster Warden** ist ein plattformübergreifender Zero-Knowledge-Passwort- und Passkey-Manager auf Basis eines isolierten **Rust-Kryptografiekerns** (`crates/core` + `crates/engine`). Die Clients verbinden sich ohne Zwischenserver direkt mit **Bitwarden Cloud (US/EU)** oder Ihrem selbstgehosteten **Vaultwarden**-Server und bieten Entwickler-Workflows, strukturierte verlustfreie Vorlagen und strikte Prozessisolation für **Desktop**, **Browser-Erweiterung**, **Android** und **CLI (`aw`)**.

---

## Bitwarden- & Vaultwarden-Kompatibilität

Aster Warden implementiert beide Bitwarden-Kontoverschlüsselungsprotokolle nativ und erkennt Serverversion sowie Kontoformat beim Anmelden automatisch:

- **[Bitwarden Cloud & Self-Hosted](https://bitwarden.com)** (`bitwarden.com`, `bitwarden.eu` und offizielle Self-Hosted-Instanzen)
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (schlanke Rust-Implementierung der Bitwarden-API)

| Protokoll / Funktion | Unterstützungsstatus |
| :--- | :--- |
| **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`) | Vollständiges bidirektionales Lesen/Schreiben |
| **Account Encryption V2** (`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`) | Vollständiges bidirektionales Lesen/Schreiben für alle 5 nativen Typen, Vorlagen, verschlüsselte Anhänge, Ordner, Organisationen, Biometrie/PIN & Geräte-Login |
| **Native Eintragstypen** | Login (TOTP + Passkeys), Zahlungskarte, Identität, Sichere Notiz, SSH-Schlüssel |
| **Organisationen & Sammlungen** | Vollständiger verschachtelter Sammlungsbaum, Zuweisung & Filterung |
| **Encrypted Send** | Ende-zu-Ende-verschlüsseltes Teilen von Texten und Dateien |
| **Echtzeit-Sync & Geräte-Login** | SignalR-WebSocket-Push-Sync + geräteübergreifende Anmeldefreigaben |
| **Zwei-Faktor-Anmeldung** | TOTP-Authenticator, E-Mail-OTP, WebAuthn-Passkey, API-Schlüssel, Geräte-Login |

> **Kein Vendor-Lock-in:** Alle integrierten und eigenen Vorlagen werden als reguläre Bitwarden-Einträge `type: 2 (SecureNote)` mit Standard-`fields[]` (`aw:template` / `aw:template_def`) gespeichert und bleiben in offiziellen Bitwarden- und Vaultwarden-Clients vollständig les- und bearbeitbar.

---

## Highlights & Funktionen

### Sicherheitsarchitektur
- **Prozessisolation**: Auf dem Desktop laufen Argon2id-/PBKDF2-Ableitung, V1/V2-Kryptografie, SQLite-WAL-Speicher und SSH-Agent-Signaturen in einem eigenständigen nativen Rust-Prozess (`asterwarden-engine`) — Master-Schlüssel gelangen nie in den Electron-/V8-Heap.
- **Speicherhygiene**: Sensible Schlüsselpuffer implementieren `zeroize::ZeroizeOnDrop` und werden beim Sperren, Ruhemodus/Bildschirmsperre oder Zeitüberschreitung sofort überschrieben.
- **OS-gebundener Geheimnisschutz**: Biometrie-Schlüssel und Token werden über Windows DPAPI / Windows Hello, macOS Keychain / Touch ID, Android Keystore (`BiometricPrompt`) bzw. Linux Secret Service geschützt.
- **Geschlossenes Shadow-DOM-Autofill**: Inline-Autofill- und Passkey-Overlays der Browser-Erweiterung laufen in geschlossenen Shadow-DOM-Wurzeln, sodass Seitenskripte sie weder auslesen noch fälschen können.
- **SHA-256-geprüfte Updates**: Ruft ohne Telemetrie nur statische Metadaten (`https://www.asterwarden.com/updates/latest.json`) ab, zeigt Release-Notes in 8 Sprachen und prüft Installationsdateien in konstanter Zeit per `SHA-256`.
- **Sync-Sicherheit & Konfliktschutz**: Prüft `revisionDate` des Servers zusammen mit einem lokalen `localVersion`-Zähler, bietet Nur-Lese-Abgleich für unbestätigte Neuanlagen und verifiziert Android-Passkeys direkt gegen SQLite.

### Clients & Funktionsumfang

| Client | Stack | Hauptfunktionen |
| :--- | :--- | :--- |
| **Desktop** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 3-Spalten-Tresor mit Virtualisierung, globaler Quick-Access-Hotkey, integrierter **OpenSSH Agent** (Schalter pro Schlüssel, `.pub`-Export, SSH-Config-Generator & Hinweiston), **bidirektionaler Live-Sync & Biometrie-Brücke Desktop ↔ Erweiterung** (V1/V2), gebündelte **`aw` CLI** mit Ein-Klick-PATH-Setup, 8-Sprachen-UI, SHA-256-Updater |
| **Browser-Erweiterung** (`apps/extension`) | Manifest V3 + React + `@noble/*` | Virtualisierte Liste, bedarfsgesteuertes Inline-Autofill, **WebAuthn-Passkey-Erstellung & -Anmeldung**, Live-RFC-6238-TOTP-Ring, Argon2id-PHC-Generator, **Live-Desktop-Sync & Biometrie-Entsperrung** (V1/V2 per Native Messaging), verschlüsselte Anhänge & Send, 8-Sprachen-UI |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | System-Autofill-Dienst (6 URI-Modi), **Android 14+ Credential Manager** (Passwörter & Passkeys), monotoner Auto-Lock-Timer in Rust FFI, Hardware-BiometricPrompt & lokale Argon2id-PIN (V1/V2), **FIDO CXF (Android 14+)** & verschlüsselter JSON-Import/Export, 8-Sprachen-UI, voller V1/V2- & Organisationssupport |
| **Native CLI** (`crates/cli` → `aw`) | Reines Rust-Binary | 19 Unterbefehle (`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export` usw.) mit V1/V2-Parität; nutzt entsperrten Desktop über 256-Bit-authentifiziertes lokales IPC oder läuft eigenständig auf Servern/CI; `aw run --env-file .env -- <cmd>` injiziert `aw://<item>/<field>` ausschließlich im Arbeitsspeicher |

### Vorlagen, Krypto-Wallet & Generatoren
- **10 integrierte Vorlagen + eigene Vorlagen**: Krypto-Wallet, API-Zugangsdaten, Datenbank, Server, Code-Signierung (Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS), Umgebungsvariablen (`.env`), WLAN-Router, Softwarelizenz, Bankkonto, Wichtiges Dokument sowie synchronisierte eigene Vorlagen.
- **Offline-BIP-39-Wallet-Generator**: Lokale 12/24-Wörter-Seed-Phrasen und Schlüsselpaare für **EVM** (Ethereum/L2), **Solana** und **Bitcoin** (Native SegWit Bech32).
- **Einheitliche Generatoren**: Zufallspasswörter, EFF-Passphrasen, PINs, Benutzernamen und **Argon2id-PHC**-Hashes.
- **8 Sprachen**: English, Español, Français, Deutsch, 简体中文, 繁體中文, 한국어 und 日本語 in allen Clients sowie auf der Website.
- **Offene Portabilität**: Plattformübergreifender Import/Export auf Desktop & Android für **Bitwarden JSON (verschlüsselt/Klartext)**, **1Password (`.1pux` / CSV)**, **Bitwarden CSV** und **Chrome CSV** sowie **FIDO CXF JSON auf Android 14+ (API 34+)** (Hinweis: FIDO CXP auf Betriebssystemebene wird nicht von allen Systemen unterstützt).

---

## Repository-Struktur

```text
asterwarden/
├── crates/
│   ├── core/            # Rust-Zero-Knowledge-Kern (V1/V2, SQLite WAL, SignalR, Vorlagen, Wallets, CXF)
│   ├── ipc/             # Authentifizierte lokale Loopback-IPC-Brücke (256-Bit-Token)
│   ├── engine/          # Eigenständiger Rust-Daemon für Desktop (JSON-RPC + IPC + SSH Agent + Native Messaging)
│   ├── cli/             # Natives Rust-CLI-Binary `aw`
│   └── mobile-ffi/      # Rust-JNI-Bibliothek für Android (`libasterwarden_mobile.so`)
├── packages/
│   └── shared/          # Geteiltes TypeScript: i18n, Vorlagen, Sammlungsbaum & Picker
├── apps/
│   ├── desktop/         # Electron + React 19 Desktop-Client
│   ├── extension/       # Chrome- / Edge-Manifest-V3-Erweiterung
│   ├── android/         # Native Android-App mit Jetpack Compose
│   └── website/         # Offizielle Website & Doku (Build nach `site/`)
├── site/                # Statische GitHub-Pages-Ausgabe (`www.asterwarden.com`)
└── scripts/             # Versionssynchronisierung, Android-FFI-Build & Update-Manifest
```

---

## Entwicklung & Build aus dem Quellcode

### Voraussetzungen
- **Rust** (Stable Toolchain, Edition 2024)
- **Node.js 22+** & npm
- **Android-Build (optional)**: JDK 17, Android SDK 36, Android NDK `29.0.14206865` sowie Rust-Targets `aarch64-linux-android` & `x86_64-linux-android`

### Schnellbefehle

```bash
# 1. JS-Workspace-Abhängigkeiten installieren
npm install

# 2. Rust-Core- und Erweiterungs-Unit-Tests ausführen
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Rust-Release-Binaries bauen (Desktop Engine + aw CLI)
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. Desktop-UI bauen und lokal starten
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Chrome-/Edge-Erweiterung bauen (`apps/extension/dist` entpackt laden)
npm --prefix apps/extension run build

# 6. Offizielle Website nach `site/` bauen
npm --prefix apps/website run build

# 7. Android JNI + Debug APK bauen (Linux/macOS)
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### Desktop-Installer paketieren

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## Haftungsausschluss & Marken

Aster Warden ist ein unabhängiges, von der Community entwickeltes Open-Source-Projekt. Es besteht **keine Verbindung, Unterstützung oder offizielle Partnerschaft mit Bitwarden, Inc. oder dem Vaultwarden-Projekt**.

- **Bitwarden** ist eine eingetragene Marke von Bitwarden, Inc. ([bitwarden.com](https://bitwarden.com)).
- **Vaultwarden** ist ein unabhängiges Open-Source-Projekt ([github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)).

---

## Lizenz

Aster Warden steht unter der **GNU Affero General Public License v3.0 (AGPL-3.0)**. Den vollständigen Lizenztext finden Sie in [LICENSE](LICENSE).
