# Aster Warden

> **오픈소스 Rust 비밀번호 및 패스키 관리자 스위트 — [Bitwarden](https://bitwarden.com) Cloud 및 자체 호스팅 [Vaultwarden](https://github.com/dani-garcia/vaultwarden)과 100% 호환 (Account Encryption V1 & V2 완전 지원).**

**[공식 웹사이트](https://www.asterwarden.com)** · **[아키텍처](ARCHITECTURE.md)** · **[보안 정책](SECURITY.md)** · **[릴리스](https://github.com/AsterWardenCom/asterwarden/releases)** · **[라이선스 (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · **한국어** · [日本語](README.ja.md)

---

## 개요

**Aster Warden**은 격리된 **Rust 암호화 코어**(`crates/core` + `crates/engine`)를 중심으로 구축된 멀티 플랫폼 영지식 비밀번호 및 패스키 관리자입니다. 중간 중계 서버 없이 공식 **Bitwarden Cloud (US/EU)** 또는 자체 호스팅 **Vaultwarden** 서버에 직접 연결하며, **데스크톱**, **브라우저 확장 프로그램**, **Android**, **CLI(`aw`)** 전반에서 프로세스 격리, 구조화 템플릿, 개발자 워크플로를 제공합니다.

---

## Bitwarden 및 Vaultwarden 호환성

Aster Warden은 Bitwarden의 두 세대 계정 암호화 프로토콜을 모두 네이티브로 구현하며 로그인 시 서버 버전과 계정 형식을 자동으로 감지합니다:

- **[Bitwarden Cloud & Self-Hosted](https://bitwarden.com)** (`bitwarden.com`, `bitwarden.eu` 및 공식 자체 호스팅)
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)** (경량 Rust 기반 Bitwarden 호환 서버)

| 프로토콜 / 기능 | 지원 상태 |
| :--- | :--- |
| **Account Encryption V1** (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`) | 완전한 양방향 읽기/쓰기 |
| **Account Encryption V2** (`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`) | 완전한 양방향 읽기/쓰기 (5가지 기본 항목, 템플릿, 암호화 첨부 파일, 폴더, 조직, 생체 인증/PIN 잠금 해제 및 기기 로그인 승인) |
| **기본 항목 유형** | 로그인(TOTP + 패스키), 결제 카드, 신원 정보, 보안 메모, SSH 키 |
| **조직 및 컬렉션** | 중첩 컬렉션 트리, 항목 할당 및 컬렉션 필터링 완전 지원 |
| **Encrypted Send** | 종단간 암호화 텍스트 및 파일 공유 |
| **실시간 동기화 및 기기 로그인** | SignalR WebSocket 푸시 동기화 + 기기 간 로그인 승인 요청 |
| **2단계 로그인** | TOTP 인증기, 이메일 OTP, WebAuthn 패스키, API 키, 기기 로그인 승인 |

> **종속성 없음(Zero Lock-In)**: Aster Warden의 확장 템플릿과 사용자 지정 템플릿은 표준 Bitwarden `type: 2 (SecureNote)` 및 표준 `fields[]`(`aw:template` / `aw:template_def`)로 저장되므로 공식 Bitwarden / Vaultwarden 클라이언트에서도 손실 없이 조회·편집할 수 있습니다.

---

## 주요 특징

### 보안 아키텍처
- **프로세스 격리**: 데스크톱에서 모든 Argon2id / PBKDF2 파생, V1/V2 암호화, SQLite WAL 저장 및 SSH Agent 서명을 독립된 네이티브 Rust 프로세스(`asterwarden-engine`)로 분리하여 마스터 키가 Electron/V8 힙에 노출되지 않습니다.
- **메모리 위생**: 민감한 키 버퍼는 `zeroize::ZeroizeOnDrop`을 구현하여 잠금, 절전/화면 잠금 또는 유휴 시간 초과 시 즉시 덮어쓰기 삭제됩니다.
- **OS 바인딩 비밀 보호**: 생체 인증 키와 토큰은 Windows DPAPI / Windows Hello, macOS Keychain / Touch ID, Android Keystore(`BiometricPrompt`), Linux Secret Service로 보호됩니다.
- **폐쇄형 Shadow DOM 자동 완성**: 브라우저 확장 프로그램의 인라인 자동 완성 및 패스키 UI는 Closed Shadow DOM에서 렌더링되어 악성 웹 스크립트의 접근이나 위조를 차단합니다.
- **SHA-256 검증 업데이트**: 텔레메트리 없이 정적 매니페스트(`https://www.asterwarden.com/updates/latest.json`)만 조회하며, 포그라운드 복귀 시 자동 확인, 8개 언어 릴리스 노트, 설치 전 상수 시간 `SHA-256` 검증을 수행합니다.
- **동기화 안전 및 충돌 방지**: 서버 `revisionDate`와 독립된 로컬 `localVersion`을 함께 검사하여 오래된 사본이 새 비밀번호를 덮어쓰는 것을 방지하고, 미확인 생성 항목의 읽기 전용 서버 대조 및 Android SQLite 패스키 저장 검증을 제공합니다.

### 클라이언트별 핵심 기능

| 클라이언트 | 기술 스택 | 핵심 기능 |
| :--- | :--- | :--- |
| **데스크톱** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 3단 가상화 금고, 전역 빠른 검색 단축키, 내장 **OpenSSH Agent**(키별 토글, `.pub` 내보내기, SSH Config 생성, 승인 알림음), **데스크톱 ↔ 확장 프로그램 양방향 실시간 동기화 및 생체 인증 브리지**(V1/V2), **`aw` CLI** 원클릭 PATH 등록, 8개 언어 UI, SHA-256 업데이트 검증 |
| **브라우저 확장 프로그램** (`apps/extension`) | Manifest V3 + React + `@noble/*` | 가상화 목록, 요청 시 인라인 자동 완성, **WebAuthn 패스키 생성 및 로그인**, 실시간 TOTP 링, Argon2id PHC 생성기, **데스크톱 실시간 연동 및 생체 인증 잠금 해제**(V1/V2 Native Messaging), 암호화 첨부 파일 및 Send, 8개 언어 UI |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | 시스템 자동 완성 서비스(6모드 URI 매칭), **Android 14+ Credential Manager**(비밀번호 및 패스키 조회/생성), Rust FFI 단조 시계 자동 잠금, 하드웨어 BiometricPrompt 및 Argon2id 로컬 PIN(V1/V2), **FIDO CXF (Android 14+)** 및 암호화 JSON 가져오기/내보내기, 8개 언어 UI, V1/V2 및 조직 완전 지원 |
| **네이티브 CLI** (`crates/cli` → `aw`) | 순수 Rust 단일 바이너리 | 19개 하위 명령(`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export` 등) V1/V2 양방향 지원. 256-bit 인증 로컬 IPC로 데스크톱 잠금 해제 상태를 공유하거나 헤드리스 서버에서 단독 실행. `aw run --env-file .env -- <cmd>`로 `aw://<item>/<field>`를 자식 프로세스 메모리에만 주입 |

### 확장 템플릿, 암호화폐 지갑 및 생성기
- **10가지 내장 템플릿 + 사용자 지정 템플릿**: 암호화폐 지갑, API 자격 증명, 데이터베이스(URI 자동 조립), 서버(SSH 명령 도우미), 코드 서명 인증서(Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS), 환경 변수(`.env`), Wi-Fi 라우터, 소프트웨어 라이선스, 은행 계좌, 중요 문서 및 동기화되는 사용자 지정 템플릿.
- **오프라인 BIP-39 암호화폐 지갑 생성**: **EVM**(Ethereum/L2), **Solana**, **Bitcoin**(Native SegWit Bech32)용 12/24단어 니모닉 및 키페어 로컬 생성.
- **통합 생성기**: 고엔트로피 비밀번호, EFF 암호문, PIN, 사용자 이름 및 **Argon2id PHC** 해시 생성기.
- **8개 언어 현지화**: English, Español, Français, Deutsch, 简体中文, 繁體中文, 한국어, 日本語를 전 플랫폼과 공식 웹사이트에서 기본 지원.
- **개방형 데이터 이동성**: 데스크톱 및 Android에서 **Bitwarden 암호화/평문 JSON**, **1Password (`.1pux` / CSV)**, **Bitwarden CSV**, **Chrome CSV** 양방향 가져오기/내보내기를 지원하며, **Android 14+ (API 34+)**에서는 **FIDO CXF JSON**도 추가로 지원합니다(참고: OS 수준 FIDO CXP는 운영체제 지원에 따라 달라지며 모든 시스템에서 사용 가능한 것은 아닙니다).

---

## 저장소 구조

```text
asterwarden/
├── crates/
│   ├── core/            # Rust 영지식 엔진 (V1/V2 암호화, SQLite WAL, SignalR, 템플릿, 지갑, CXF)
│   ├── ipc/             # 로컬 루프백 인증 IPC 브리지 (256-bit 토큰)
│   ├── engine/          # 데스크톱 독립 Rust 데몬 (JSON-RPC stdio + IPC + OpenSSH Agent + Native Messaging)
│   ├── cli/             # `aw` 네이티브 Rust CLI
│   └── mobile-ffi/      # Android용 Rust JNI 공유 라이브러리 (`libasterwarden_mobile.so`)
├── packages/
│   └── shared/          # 공유 TypeScript i18n, 템플릿, 컬렉션 트리
├── apps/
│   ├── desktop/         # Electron + React 19 데스크톱 앱
│   ├── extension/       # Chrome / Edge Manifest V3 확장 프로그램
│   ├── android/         # Android Jetpack Compose 앱
│   └── website/         # 공식 웹사이트 소스 (`site/`로 빌드)
├── site/                # GitHub Pages 정적 출력 (`www.asterwarden.com`, `updates/latest.json`)
└── scripts/             # 버전 동기화, Android FFI 빌드 및 업데이트 매니페스트 스크립트
```

---

## 개발 및 소스 빌드

### 사전 요구 사항
- **Rust** (stable 툴체인, Edition 2024)
- **Node.js 22+** & npm
- **Android 빌드(선택)**: JDK 17, Android SDK 36, Android NDK `29.0.14206865`, Rust 타깃 `aarch64-linux-android` & `x86_64-linux-android`

### 빠른 명령어

```bash
# 1. JS 워크스페이스 의존성 설치
npm install

# 2. Rust 코어 및 브라우저 확장 프로그램 단위 테스트 실행
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Rust 릴리스 바이너리(Desktop Engine + aw CLI) 빌드
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. 데스크톱 UI 빌드 및 로컬 실행
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Chrome / Edge 확장 프로그램 빌드 (`apps/extension/dist` 로드)
npm --prefix apps/extension run build

# 6. 공식 웹사이트 빌드 (`site/` 출력)
npm --prefix apps/website run build

# 7. Android JNI + Debug APK 빌드 (Linux/macOS)
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### 데스크톱 설치 파일 패키징

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## 면책 조항 및 상표

Aster Warden은 독립적인 커뮤니티 오픈소스 프로젝트이며 **Bitwarden, Inc. 또는 Vaultwarden 프로젝트와 제휴, 후원 또는 공식 보증 관계가 없습니다**.

- **Bitwarden**은 Bitwarden, Inc.의 등록 상표입니다([bitwarden.com](https://bitwarden.com)).
- **Vaultwarden**은 독립적인 오픈소스 프로젝트입니다([github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)).

---

## 라이선스

Aster Warden은 **GNU Affero General Public License v3.0 (AGPL-3.0)** 라이선스로 배포됩니다. 전체 라이선스 전문은 [LICENSE](LICENSE)를 참조하세요.
