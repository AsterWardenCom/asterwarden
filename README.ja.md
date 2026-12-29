# Aster Warden

> **オープンソースの Rust パスワード＆パスキーマネージャースイート — [Bitwarden](https://bitwarden.com) Cloud およびセルフホスト [Vaultwarden](https://github.com/dani-garcia/vaultwarden) と 100% 互換（Account Encryption V1 & V2 完全対応）。**

**[公式サイト](https://www.asterwarden.com)** · **[アーキテクチャ](ARCHITECTURE.md)** · **[セキュリティポリシー](SECURITY.md)** · **[リリース](https://github.com/AsterWardenCom/asterwarden/releases)** · **[ライセンス (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · **日本語**

---

## 概要

**Aster Warden** は、分離された **Rust 暗号コア**（`crates/core` + `crates/engine`）を基盤とするマルチプラットフォーム・ゼロ知識パスワード＆パスキーマネージャーです。中間リレーを介さず公式 **Bitwarden Cloud (US/EU)** またはセルフホスト **Vaultwarden** サーバーへ直接接続し、**デスクトップ**、**ブラウザ拡張機能**、**Android**、**CLI（`aw`）** 全体で強力なプロセス分離、構造化テンプレート、開発者向けワークフローを提供します。

---

## Bitwarden & Vaultwarden 互換性

Aster Warden は Bitwarden の両世代のアカウント暗号プロトコルをネイティブ実装し、サインイン時にサーバーバージョンとアカウント形式を自動判定します：

- **[Bitwarden Cloud & Self-Hosted](https://bitwarden.com)**（`bitwarden.com`、`bitwarden.eu`、公式セルフホスト環境）
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)**（軽量な Rust 製 Bitwarden 互換サーバー）

| プロトコル / 機能 | 対応状況 |
| :--- | :--- |
| **Account Encryption V1**（`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`） | 完全双方向読み書き |
| **Account Encryption V2**（`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`） | 完全双方向読み書き（全 5 種ネイティブ項目、テンプレート、暗号化添付ファイル、フォルダ、組織、生体認証 / PIN ロック解除、デバイスログイン承認） |
| **ネイティブ項目タイプ** | ログイン（TOTP + パスキー）、支払いカード、個人情報、セキュアノート、SSH キー |
| **組織とコレクション** | ネストされたコレクションツリー、項目割り当て、フィルタリングに完全対応 |
| **Encrypted Send** | エンドツーエンド暗号化テキスト＆ファイル共有 |
| **リアルタイム同期＆デバイス承認ログイン** | SignalR WebSocket プッシュ同期 + クロスデバイス承認リクエスト |
| **2 段階ログイン** | TOTP 認証アプリ、メール OTP、WebAuthn パスキー、API キー、デバイスログイン |

> **ベンダーロックインゼロ**：Aster Warden の拡張テンプレートとカスタムテンプレートは、標準の Bitwarden `type: 2 (SecureNote)` と標準 `fields[]`（`aw:template` / `aw:template_def`）として保存されるため、公式の Bitwarden / Vaultwarden クライアントでもそのまま閲覧・編集できます。

---

## 主な特徴

### セキュリティアーキテクチャ
- **プロセス分離**：デスクトップ版では Argon2id / PBKDF2 鍵導出、V1/V2 暗号処理、SQLite WAL キャッシュ、SSH Agent 署名を独立したネイティブ Rust プロセス（`asterwarden-engine`）に隔離し、マスターキーが Electron / V8 ヒープへ入ることを防ぎます。
- **メモリ衛生管理**：機密鍵バッファは `zeroize::ZeroizeOnDrop` を実装し、ロック・OS スリープ・画面ロック・無操作タイムアウト時に即座にゼロクリアされます。
- **OS 連動の秘密保護**：生体認証キーとトークンは Windows DPAPI / Windows Hello、macOS Keychain / Touch ID、Android Keystore（`BiometricPrompt`）、Linux Secret Service で保護されます。
- **閉鎖型 Shadow DOM 自動入力**：ブラウザ拡張機能のインライン自動入力やパスキーカードは Closed Shadow DOM 内に描画され、悪意あるページスクリプトによる読み取りやなりすましを防止します。
- **SHA-256 検証付きアップデート**：デスクトップ版の更新確認は静的マニフェスト（`https://www.asterwarden.com/updates/latest.json`）のみを匿名取得し（ゼロテレメトリ）、フォアグラウンド復帰時チェック・8 言語リリースノート・インストール前の定数時間 `SHA-256` 検証を実施します。
- **同期安全性と競合保護**：サーバーの `revisionDate` と独立したローカル `localVersion` を併用して古いコピーによる上書きを防止し、未確認作成項目の読み取り専用照合や Android SQLite パスキー永続化検証を備えています。

### クライアント一覧

| クライアント | 技術スタック | 主な機能 |
| :--- | :--- | :--- |
| **デスクトップ** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 3 ペイン仮想リスト、グローバルクイックアクセス、内蔵 **OpenSSH Agent**（キーごとの許可切替、`.pub` 書き出し、SSH Config 生成、承認通知音）、**デスクトップ ↔ 拡張機能の双方向ライブ同期＆生体認証ブリッジ**（V1/V2）、同梱 **`aw` CLI** のワンクリック PATH 設定、8 言語 UI、SHA-256 検証アップデータ |
| **ブラウザ拡張機能** (`apps/extension`) | Manifest V3 + React + `@noble/*` | 仮想スクロール保管庫、オンデマンド自動入力、**WebAuthn パスキー作成＆サインイン**、リアルタイム TOTP リング、Argon2id PHC 生成器、**デスクトップライブ連携＆生体認証ロック解除**（V1/V2 Native Messaging）、暗号化添付ファイル＆ Send、8 言語 UI |
| **Android** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | システム自動入力サービス（6 モード URI 一致）、**Android 14+ Credential Manager**（パスワード＆パスキー取得/作成）、Rust FFI 単調時計オートロック、ハードウェア BiometricPrompt ＆ Argon2id ローカル PIN（V1/V2）、**FIDO CXF (Android 14+)**・暗号化 JSON 入出力、8 言語 UI、V1/V2・組織完全対応 |
| **ネイティブ CLI** (`crates/cli` → `aw`) | 純 Rust 単一バイナリ | 19 個のサブコマンド（`status`, `login`, `sync`, `list`, `get`, `run`, `wallet`, `totp`, `gen`, `send`, `export` 等）で V1/V2 双方向対応。256-bit 認証ローカル IPC でデスクトップのロック解除状態を共有、またはヘッドレス環境で単体動作。`aw run --env-file .env -- <cmd>` は子プロセスメモリ内のみで `aw://<item>/<field>` を注入 |

### 拡張テンプレート・暗号ウォレット・ジェネレーター
- **10 種の内蔵拡張テンプレート + カスタムテンプレート**：暗号ウォレット、API 認証情報、データベース（接続 URI 自動生成）、サーバー（SSH コマンド補助）、コード署名証明書（Android Keystore / Apple iOS・macOS / Windows Authenticode / GPG / TLS）、環境変数（`.env`）、Wi-Fi ルーター、ソフトウェアライセンス、銀行口座、重要書類、および同期カスタムテンプレート。
- **オフライン BIP-39 暗号ウォレット生成**：12/24 語リカバリーフレーズと **EVM**（Ethereum/L2）、**Solana**、**Bitcoin**（Native SegWit Bech32）鍵ペアをローカル生成。
- **統合ジェネレーター**：高エントロピーパスワード、EFF パスフレーズ、PIN、ユーザー名、**Argon2id PHC** ハッシュ生成器。
- **8 言語ローカライズ**：English、Español、Français、Deutsch、简体中文、繁體中文、한국어、日本語を全クライアントおよび公式サイトでネイティブ対応。
- **オープンなデータ移行**：デスクトップおよび Android 間で **Bitwarden 暗号化/平文 JSON**、**1Password (`.1pux` / CSV)**、**Bitwarden CSV**、**Chrome CSV** の双方向入出力に対応し、さらに **Android 14+ (API 34+)** では **FIDO CXF JSON** の入出力にも対応します（注：OS レベルの FIDO CXP は OS のサポートに依存し、すべてのシステムで利用できるわけではありません）。

---

## リポジトリ構成

```text
asterwarden/
├── crates/
│   ├── core/            # Rust ゼロ知識コア（V1/V2 暗号、SQLite WAL、SignalR、テンプレート、ウォレット、CXF）
│   ├── ipc/             # 認証付きローカルループバック IPC ブリッジ（256-bit トークン）
│   ├── engine/          # デスクトップ用 Rust デーモン（JSON-RPC stdio + IPC + OpenSSH Agent + Native Messaging）
│   ├── cli/             # `aw` ネイティブ Rust CLI
│   └── mobile-ffi/      # Android 用 Rust JNI 共有ライブラリ（`libasterwarden_mobile.so`）
├── packages/
│   └── shared/          # 共有 TypeScript i18n、テンプレート定義、コレクションツリー
├── apps/
│   ├── desktop/         # Electron + React 19 デスクトップアプリ
│   ├── extension/       # Chrome / Edge Manifest V3 拡張機能
│   ├── android/         # Android Jetpack Compose アプリ
│   └── website/         # 公式サイトソース（`site/` へビルド）
├── site/                # GitHub Pages 静的出力（`www.asterwarden.com`、`updates/latest.json`）
└── scripts/             # バージョン同期、Android FFI ビルド、更新マニフェスト生成
```

---

## 開発とソースからのビルド

### 前提条件
- **Rust**（stable ツールチェーン、Edition 2024）
- **Node.js 22+** & npm
- **Android ビルド（任意）**：JDK 17、Android SDK 36、Android NDK `29.0.14206865`、Rust ターゲット `aarch64-linux-android` & `x86_64-linux-android`

### クイックコマンド

```bash
# 1. JS ワークスペース依存関係のインストール
npm install

# 2. Rust コアおよびブラウザ拡張機能のユニットテスト実行
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. Rust リリースバイナリ（Desktop Engine + aw CLI）のビルド
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. デスクトップ UI のビルドとローカル起動
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. Chrome / Edge 拡張機能のビルド（apps/extension/dist を読み込み）
npm --prefix apps/extension run build

# 6. 公式サイトのビルド（site/ へ出力）
npm --prefix apps/website run build

# 7. Android JNI + Debug APK のビルド（Linux/macOS）
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### デスクトップインストーラーの作成

```bash
# Windows (NSIS + Portable)
npm --prefix apps/desktop run package:win

# macOS Apple Silicon (.dmg)
npm --prefix apps/desktop run package:mac

# Linux (AppImage + .deb)
npm --prefix apps/desktop run package:linux
```

---

## 免責事項および商標

Aster Warden は独立したコミュニティ開発のオープンソースプロジェクトであり、**Bitwarden, Inc. および Vaultwarden プロジェクトとは提携・後援・公式承認の関係にありません**。

- **Bitwarden** は Bitwarden, Inc. の登録商標です（[bitwarden.com](https://bitwarden.com)）。
- **Vaultwarden** は独立したオープンソースプロジェクトです（[github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)）。

---

## ライセンス

Aster Warden は **GNU Affero General Public License v3.0 (AGPL-3.0)** の下でライセンスされています。全文は [LICENSE](LICENSE) をご覧ください。
