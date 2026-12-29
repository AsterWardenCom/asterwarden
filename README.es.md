# Aster Warden

> **Suite de gestión de contraseñas y passkeys de código abierto en Rust — 100 % compatible con [Bitwarden](https://bitwarden.com) Cloud y [Vaultwarden](https://github.com/dani-garcia/vaultwarden) autoalojado (Account Encryption V1 y V2).**

**[Sitio web](https://www.asterwarden.com)** · **[Arquitectura](ARCHITECTURE.md)** · **[Seguridad](SECURITY.md)** · **[Lanzamientos](https://github.com/AsterWardenCom/asterwarden/releases)** · **[Licencia (AGPL-3.0)](LICENSE)**

[English](README.md) · **Español** · [Français](README.fr.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## Descripción general

**Aster Warden** es un gestor multiplataforma de contraseñas y passkeys de conocimiento cero construido alrededor de un **núcleo criptográfico aislado en Rust** (`crates/core` + `crates/engine`). Se conecta directamente a **Bitwarden Cloud (US/EU)** o a tu propio servidor **Vaultwarden** autoalojado sin intermediarios, aportando flujos nativos para desarrolladores, plantillas estructuradas sin pérdida y aislamiento de procesos en **Escritorio**, **Extensión de navegador**, **Android** y **CLI (`aw`)**.

---

## Compatibilidad con Bitwarden y Vaultwarden

Aster Warden implementa de forma nativa ambos protocolos de cifrado de cuenta de Bitwarden y detecta automáticamente la versión del servidor y el formato de la cuenta al iniciar sesión:

- **[Bitwarden Cloud y autoalojado](https://bitwarden.com)** (`bitwarden.com`, `bitwarden.eu` e instancias oficiales autoalojadas)
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (implementación ligera en Rust de la API de Bitwarden)

| Protocolo / Capacidad | Estado de soporte |
| :--- | :--- |
| **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`) | Lectura y escritura bidireccional completa |
| **Account Encryption V2** (`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`) | Lectura y escritura bidireccional completa en los 5 tipos nativos, plantillas, adjuntos cifrados, carpetas, organizaciones, biometría/PIN e inicio con dispositivo |
| **Tipos nativos** | Inicio de sesión (TOTP + Passkeys), Tarjeta de pago, Identidad, Nota segura, Clave SSH |
| **Organizaciones y colecciones** | Árbol completo de colecciones anidadas, asignación y filtrado |
| **Encrypted Send** | Envío cifrado de extremo a extremo de texto y archivos |
| **Sincronización en tiempo real e inicio por dispositivo** | Sincronización SignalR WebSocket + aprobaciones de inicio de sesión entre dispositivos |
| **Verificación en dos pasos** | TOTP, código por correo, Passkey WebAuthn, API Key, inicio con dispositivo |

> **Sin bloqueo de proveedor (Zero Lock-In):** Las plantillas integradas y personalizadas se serializan en elementos estándar `type: 2 (SecureNote)` de Bitwarden con `fields[]` estándar (`aw:template` / `aw:template_def`), por lo que siguen siendo totalmente legibles y editables en los clientes oficiales de Bitwarden y Vaultwarden.

---

## Características destacadas

### Arquitectura de seguridad
- **Aislamiento de procesos**: En Escritorio, la derivación Argon2id/PBKDF2, la criptografía V1/V2, el almacenamiento SQLite WAL y las firmas del SSH Agent se ejecutan en un proceso nativo independiente en Rust (`asterwarden-engine`); las claves maestras nunca entran en el heap de Electron/V8.
- **Higiene de memoria**: Los búferes sensibles implementan `zeroize::ZeroizeOnDrop` y se borran inmediatamente al bloquear, suspender el sistema o expirar el tiempo de inactividad.
- **Protección vinculada al SO**: Las claves biométricas y tokens se protegen mediante Windows DPAPI / Windows Hello, macOS Keychain / Touch ID, Android Keystore (`BiometricPrompt`) y Linux Secret Service.
- **Autocompletado en Shadow DOM cerrado**: Los paneles de autocompletado y Passkey de la extensión se renderizan dentro de raíces Shadow DOM cerradas para evitar que scripts maliciosos lean o suplanten la interfaz.
- **Actualizaciones verificadas con SHA-256**: Consulta únicamente metadatos estáticos (`https://www.asterwarden.com/updates/latest.json`) sin telemetría, muestra notas en 8 idiomas y verifica `SHA-256` en tiempo constante antes de instalar.
- **Protección contra conflictos de sincronización**: Valida `revisionDate` del servidor y `localVersion` local, ofrece conciliación de solo lectura para creaciones pendientes y verifica las Passkeys de Android directamente en SQLite.

### Clientes y capacidades

| Cliente | Tecnología | Capacidades principales |
| :--- | :--- | :--- |
| **Escritorio** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | Bóveda virtualizada en 3 paneles, acceso rápido global, **OpenSSH Agent** integrado (interruptor por clave, exportación `.pub`, generador SSH Config y aviso sonoro), **sincronización bidireccional y puente biométrico Escritorio ↔ Extensión** (V1/V2), **`aw` CLI** integrado con configuración PATH en un clic, interfaz en 8 idiomas, actualizaciones verificadas con SHA-256 |
| **Extensión** (`apps/extension`) | Manifest V3 + React + `@noble/*` | Lista virtualizada, autocompletado bajo demanda, **creación e inicio con Passkeys WebAuthn**, anillo TOTP RFC 6238 en vivo, generador Argon2id PHC, **sincronización en vivo y desbloqueo biométrico con Escritorio** (V1/V2 vía Native Messaging), adjuntos cifrados y Send, interfaz en 8 idiomas |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | Servicio de autocompletado del sistema (6 modos URI), **Android 14+ Credential Manager** (contraseñas y Passkeys), autobloqueo con reloj monotónico en Rust FFI, BiometricPrompt hardware y PIN local Argon2id (V1/V2), importación/exportación **FIDO CXF (Android 14+)** y JSON cifrado, interfaz en 8 idiomas, soporte completo V1/V2 y organizaciones |
| **CLI nativa** (`crates/cli` → `aw`) | Binario puro en Rust | 19 subcomandos (`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export`, etc.) con paridad V1/V2; se conecta automáticamente al Escritorio desbloqueado por IPC local autenticado de 256 bits o funciona de forma autónoma en servidores/CI; `aw run --env-file .env -- <cmd>` inyecta `aw://<item>/<field>` solo en memoria |

### Plantillas, billeteras cripto y generadores
- **10 plantillas integradas + plantillas personalizadas**: Billetera cripto, Credencial API, Base de datos, Servidor, Firma de código (Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS), Variables de entorno (`.env`), Router Wi-Fi, Licencia de software, Cuenta bancaria, Documento importante y plantillas personalizadas sincronizadas.
- **Generador BIP-39 sin conexión**: Frases semilla de 12/24 palabras y claves para **EVM** (Ethereum/L2), **Solana** y **Bitcoin** (Native SegWit Bech32).
- **Generadores unificados**: Contraseñas aleatorias, frases de paso EFF, PINs, nombres de usuario y hashes **Argon2id PHC**.
- **Localización en 8 idiomas**: English, Español, Français, Deutsch, 简体中文, 繁體中文, 한국어 y 日本語 en todos los clientes y el sitio web.
- **Portabilidad abierta**: Importación y exportación multiplataforma en Escritorio y Android para **Bitwarden JSON cifrado/plano**, **1Password (`.1pux` / CSV)**, **Bitwarden CSV** y **Chrome CSV**, además de **FIDO CXF JSON en Android 14+ (API 34+)** (nota: FIDO CXP a nivel de SO depende del soporte del sistema operativo y no está disponible en todas las plataformas).

---

## Estructura del repositorio

```text
asterwarden/
├── crates/
│   ├── core/            # Núcleo Rust de conocimiento cero (V1/V2, SQLite WAL, SignalR, plantillas, billeteras, CXF)
│   ├── ipc/             # Puente IPC local autenticado (token de 256 bits)
│   ├── engine/          # Demonio Rust independiente para Escritorio (JSON-RPC + IPC + SSH Agent + Native Messaging)
│   ├── cli/             # Binario nativo CLI `aw`
│   └── mobile-ffi/      # Biblioteca JNI Rust para Android (`libasterwarden_mobile.so`)
├── packages/
│   └── shared/          # TypeScript compartido: i18n, plantillas, colecciones y selector
├── apps/
│   ├── desktop/         # Cliente Electron + React 19
│   ├── extension/       # Extensión Chrome / Edge Manifest V3
│   ├── android/         # App nativa Android Jetpack Compose
│   └── website/         # Sitio web y documentación oficial (compila en `site/`)
├── site/                # Salida estática para GitHub Pages (`www.asterwarden.com`)
└── scripts/             # Sincronización de versión, compilación FFI y manifiesto de actualizaciones
```

---

## Desarrollo y compilación desde el código fuente

### Requisitos previos
- **Rust** (toolchain estable, Edition 2024)
- **Node.js 22+** y npm
- **Compilación Android (opcional)**: JDK 17, Android SDK 36, Android NDK `29.0.14206865` y targets Rust `aarch64-linux-android` y `x86_64-linux-android`

### Comandos rápidos

```bash
# 1. Instalar dependencias del espacio de trabajo JS
npm install

# 2. Ejecutar pruebas unitarias de Rust y la extensión
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Compilar binarios release de Rust (Desktop Engine + aw CLI)
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. Compilar y ejecutar Escritorio localmente
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Compilar extensión Chrome / Edge (cargar `apps/extension/dist`)
npm --prefix apps/extension run build

# 6. Compilar sitio web en `site/`
npm --prefix apps/website run build

# 7. Compilar Android JNI + Debug APK (Linux/macOS)
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### Empaquetado de instaladores de escritorio

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## Aviso legal y marcas registradas

Aster Warden es un proyecto independiente de código abierto desarrollado por la comunidad. **No está afiliado, patrocinado ni respaldado por Bitwarden, Inc. ni por el proyecto Vaultwarden**.

- **Bitwarden** es una marca registrada de Bitwarden, Inc. ([bitwarden.com](https://bitwarden.com)).
- **Vaultwarden** es un proyecto independiente de código abierto ([github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)).

---

## Licencia

Aster Warden se distribuye bajo la licencia **GNU Affero General Public License v3.0 (AGPL-3.0)**. Consulta [LICENSE](LICENSE) para ver el texto completo.
