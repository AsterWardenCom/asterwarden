# Aster Warden

> **Suite open source en Rust de gestion de mots de passe et de clés d'accès (Passkeys) — 100 % compatible avec [Bitwarden](https://bitwarden.com) Cloud et [Vaultwarden](https://github.com/dani-garcia/vaultwarden) auto-hébergé (Account Encryption V1 & V2).**

**[Site officiel](https://www.asterwarden.com)** · **[Architecture](ARCHITECTURE.md)** · **[Sécurité](SECURITY.md)** · **[Versions](https://github.com/AsterWardenCom/asterwarden/releases)** · **[Licence (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · **Français** · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## Présentation

**Aster Warden** est un gestionnaire multiplateforme de mots de passe et de Passkeys à connaissance nulle construit autour d'un **cœur cryptographique Rust isolé** (`crates/core` + `crates/engine`). Il se connecte directement à **Bitwarden Cloud (US/EU)** ou à votre serveur **Vaultwarden** auto-hébergé sans aucun relais intermédiaire, tout en offrant des workflows développeurs, des modèles structurés sans perte et une isolation forte des processus sur **Bureau**, **Extension navigateur**, **Android** et **CLI (`aw`)**.

---

## Compatibilité Bitwarden & Vaultwarden

Aster Warden implémente nativement les deux protocoles de chiffrement de compte Bitwarden et détecte automatiquement la version du serveur ainsi que le format du compte à la connexion :

- **[Bitwarden Cloud & auto-hébergé](https://bitwarden.com)** (`bitwarden.com`, `bitwarden.eu` et instances officielles)
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (implémentation légère en Rust de l'API Bitwarden)

| Protocole / Capacité | Prise en charge |
| :--- | :--- |
| **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`) | Lecture/écriture bidirectionnelle complète |
| **Account Encryption V2** (`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`) | Lecture/écriture bidirectionnelle complète : 5 types natifs, modèles, pièces jointes chiffrées, dossiers, organisations, biométrie/PIN et connexion par appareil |
| **Types natifs** | Identifiant (TOTP + Passkeys), Carte bancaire, Identité, Note sécurisée, Clé SSH |
| **Organisations & collections** | Arborescence imbriquée complète, attribution et filtrage |
| **Encrypted Send** | Partage chiffré de bout en bout de texte et fichiers |
| **Synchro temps réel & connexion par appareil** | SignalR WebSocket + approbations de connexion inter-appareils |
| **Double authentification (2FA)** | TOTP, code e-mail, Passkey WebAuthn, clé API, connexion par appareil |

> **Zéro verrouillage éditeur :** Les modèles intégrés et personnalisés sont sérialisés en éléments standards Bitwarden `type: 2 (SecureNote)` avec des champs `fields[]` standards (`aw:template` / `aw:template_def`), restant entièrement lisibles et modifiables dans les clients officiels Bitwarden et Vaultwarden.

---

## Points forts

### Architecture de sécurité
- **Isolation par processus** : Sur Bureau, la dérivation Argon2id/PBKDF2, la cryptographie V1/V2, le stockage SQLite WAL et les signatures de l'agent SSH s'exécutent dans un processus Rust natif indépendant (`asterwarden-engine`) ; les clés maîtresses n'entrent jamais dans le tas Electron/V8.
- **Hygiène mémoire** : Les tampons sensibles implémentent `zeroize::ZeroizeOnDrop` et sont effacés immédiatement lors du verrouillage, de la mise en veille ou du délai d'inactivité.
- **Protection liée au système** : Clés biométriques et jetons protégés par Windows DPAPI / Windows Hello, macOS Keychain / Touch ID, Android Keystore (`BiometricPrompt`) et Linux Secret Service.
- **Remplissage sous Shadow DOM fermé** : Les superpositions d'autofill et de Passkeys de l'extension s'affichent dans des racines Shadow DOM fermées afin d'empêcher toute lecture ou usurpation par les scripts de page.
- **Mises à jour vérifiées par SHA-256** : Récupère uniquement des métadonnées statiques (`https://www.asterwarden.com/updates/latest.json`) sans télémétrie, affiche les notes en 8 langues et impose une vérification `SHA-256` en temps constant avant l'installation.
- **Sécurité de synchronisation** : Contrôle `revisionDate` serveur et `localVersion` local, réconciliation en lecture seule des créations non confirmées et vérification directe SQLite des Passkeys sur Android.

### Clients et fonctionnalités

| Client | Pile technique | Fonctionnalités clés |
| :--- | :--- | :--- |
| **Bureau** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | Coffre virtualisé en 3 panneaux, raccourci global Quick Access, **OpenSSH Agent** intégré (interrupteur par clé, export `.pub`, extrait SSH Config et signal sonore), **synchro bidirectionnelle et pont biométrique Bureau ↔ Extension** (V1/V2), **`aw` CLI** intégrée avec ajout au PATH en un clic, interface 8 langues, mises à jour SHA-256 |
| **Extension** (`apps/extension`) | Manifest V3 + React + `@noble/*` | Liste virtualisée, remplissage à la demande, **création et connexion Passkeys WebAuthn**, anneau TOTP RFC 6238 en direct, générateur Argon2id PHC, **synchro en direct et déverrouillage biométrique avec Bureau** (V1/V2 Native Messaging), pièces jointes chiffrées et Send, interface 8 langues |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | Service Autofill système (6 modes URI), **Android 14+ Credential Manager** (mots de passe & Passkeys), verrouillage auto sur horloge monotone dans Rust FFI, BiometricPrompt matériel et PIN local Argon2id (V1/V2), import/export **FIDO CXF (Android 14+)** et JSON chiffré, interface 8 langues, support complet V1/V2 et organisations |
| **CLI native** (`crates/cli` → `aw`) | Binaire Rust pur | 19 sous-commandes (`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export`, etc.) en V1/V2 ; réutilise l'état déverrouillé du Bureau via IPC local authentifié 256 bits ou fonctionne en mode autonome ; `aw run --env-file .env -- <cmd>` injecte `aw://<item>/<field>` uniquement en mémoire |

### Modèles, portefeuilles crypto et générateurs
- **10 modèles intégrés + modèles personnalisés** : Portefeuille crypto, Identifiant API, Base de données, Serveur, Signature de code (Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS), Variables d'environnement (`.env`), Routeur Wi-Fi, Licence logicielle, Compte bancaire, Document important et modèles personnalisés synchronisés.
- **Générateur BIP-39 hors ligne** : Phrases de 12/24 mots et paires de clés pour **EVM** (Ethereum/L2), **Solana** et **Bitcoin** (Native SegWit Bech32).
- **Générateurs unifiés** : Mots de passe aléatoires, phrases secrètes EFF, codes PIN, identifiants et empreintes **Argon2id PHC**.
- **Interface en 8 langues** : English, Español, Français, Deutsch, 简体中文, 繁體中文, 한국어 et 日本語 sur tous les clients et le site web.
- **Portabilité ouverte** : Import/export multiplateforme sur Bureau et Android pour **Bitwarden JSON chiffré/clair**, **1Password (`.1pux` / CSV)**, **Bitwarden CSV** et **Chrome CSV**, ainsi que **FIDO CXF JSON sur Android 14+ (API 34+)** (remarque : le protocole FIDO CXP dépend de la prise en charge du système d'exploitation et n'est pas disponible sur toutes les plateformes).

---

## Structure du dépôt

```text
asterwarden/
├── crates/
│   ├── core/            # Cœur Rust zéro connaissance (V1/V2, SQLite WAL, SignalR, modèles, portefeuilles, CXF)
│   ├── ipc/             # Pont IPC local authentifié (jeton 256 bits)
│   ├── engine/          # Démon Rust autonome pour Bureau (JSON-RPC + IPC + SSH Agent + Native Messaging)
│   ├── cli/             # Binaire natif CLI `aw`
│   └── mobile-ffi/      # Bibliothèque JNI Rust pour Android (`libasterwarden_mobile.so`)
├── packages/
│   └── shared/          # TypeScript partagé : i18n, modèles, collections et sélecteur
├── apps/
│   ├── desktop/         # Client Electron + React 19
│   ├── extension/       # Extension Chrome / Edge Manifest V3
│   ├── android/         # Application native Android Jetpack Compose
│   └── website/         # Site web et documentation officielle (compilé dans `site/`)
├── site/                # Sortie statique GitHub Pages (`www.asterwarden.com`)
└── scripts/             # Synchronisation de version, build FFI et manifeste de mise à jour
```

---

## Développement et compilation

### Prérequis
- **Rust** (chaîne stable, Edition 2024)
- **Node.js 22+** & npm
- **Compilation Android (optionnelle)** : JDK 17, Android SDK 36, Android NDK `29.0.14206865` et cibles Rust `aarch64-linux-android` & `x86_64-linux-android`

### Commandes rapides

```bash
# 1. Installer les dépendances JS
npm install

# 2. Exécuter les tests unitaires Rust et Extension
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Compiler les binaires Rust release (Desktop Engine + aw CLI)
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. Compiler et lancer le client Bureau en local
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Compiler l'extension Chrome / Edge (charger `apps/extension/dist`)
npm --prefix apps/extension run build

# 6. Compiler le site officiel dans `site/`
npm --prefix apps/website run build

# 7. Compiler Android JNI + Debug APK (Linux/macOS)
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### Empaquetage des installeurs Bureau

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## Avertissement et marques déposées

Aster Warden est un projet open source indépendant développé par la communauté. **Il n'est ni affilié, ni parrainé, ni approuvé par Bitwarden, Inc. ou par le projet Vaultwarden**.

- **Bitwarden** est une marque déposée de Bitwarden, Inc. ([bitwarden.com](https://bitwarden.com)).
- **Vaultwarden** est un projet open source indépendant ([github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)).

---

## Licence

Aster Warden est distribué sous licence **GNU Affero General Public License v3.0 (AGPL-3.0)**. Voir [LICENSE](LICENSE) pour le texte intégral.
