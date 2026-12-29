# Aster Warden

> **開源免費的 Rust 密碼與通行金鑰管理員套件 —— 原生相容 [Bitwarden](https://bitwarden.com) 雲端與自託管 [Vaultwarden](https://github.com/dani-garcia/vaultwarden)（完整支援 Account Encryption V1 & V2）。**

**[官方網站](https://www.asterwarden.com)** · **[架構文件](ARCHITECTURE.md)** · **[安全政策](SECURITY.md)** · **[版本發布](https://github.com/AsterWardenCom/asterwarden/releases)** · **[開源授權 (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md) · **繁體中文** · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## 專案簡介

**Aster Warden** 是一套以**獨立 Rust 密碼學核心**（`crates/core` + `crates/engine`）驅動的跨平台密碼與 Passkey 管理員，涵蓋 **桌面版**、**Chrome / Edge 瀏覽器擴充功能**、**Android 原生應用** 與 **命令列工具（`aw`）**。

用戶端直連您的官方 **Bitwarden Cloud（US / EU）** 或自託管 **Vaultwarden** 伺服器，無任何中間代理伺服器；在 100% 維持官方協定相容的同時，提供處理程序隔離、記憶體清零、無損擴充範本、BIP-39 加密錢包產生、內建 OpenSSH Agent 與零落盤金鑰注入等開發者能力。

---

## Bitwarden 與 Vaultwarden 協定相容性

Aster Warden 原生實作 Bitwarden 兩代帳號加密協定，登入時自動偵測伺服器版本與帳號加密格式：

- **[Bitwarden 官方雲端與自託管](https://bitwarden.com)**（`bitwarden.com` / `bitwarden.eu` 及官方自託管實例）
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)**（開源輕量級 Rust 實作的 Bitwarden 相容伺服器）

| 協定 / 能力 | 相容狀態 |
| :--- | :--- |
| **Account Encryption V1**（`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`） | 完整雙向讀寫 |
| **Account Encryption V2**（`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`） | 完整雙向讀寫（五種原生項目、擴充範本、加密附件、資料夾、組織集合、生物辨識 / PIN 解鎖與裝置登入核准） |
| **五種原生項目類型** | 登入帳號（含 TOTP 與 Passkey）、支付卡、身分資料、安全筆記、SSH 金鑰 |
| **組織與多層集合** | 完整支援組織集合樹、集合篩選與項目指派 |
| **Encrypted Send** | 端對端加密文字與檔案限時分享 |
| **即時推播同步與裝置登入核准** | SignalR WebSocket 即時同步 + 跨端 Login with Device 核准推播 |
| **多種兩步驟驗證** | TOTP 驗證器、電子郵件驗證碼、WebAuthn Passkey、API Key、裝置推播核准 |

> **零資料結構鎖定**：所有內建擴充範本與自訂範本均以標準 Bitwarden `type: 2 (SecureNote)` + 標準 `fields[]`（`aw:template` / `aw:template_def`）儲存，在 Bitwarden / Vaultwarden 官方用戶端中皆可正常檢視與編輯，不破壞原有資料結構。

---

## 核心特性

### 處理程序隔離與零知識安全架構
- **獨立 Rust 背景程序隔離**：桌面版將全部金鑰衍生、V1/V2 加解密、SQLite WAL 密文快取與 SSH Agent 簽章隔離在原生程序 `asterwarden-engine` 中，主金鑰絕不進入 Electron / V8 渲染程序堆積記憶體。
- **記憶體即時清零**：核心金鑰緩衝區實作 `zeroize::ZeroizeOnDrop`，在手動鎖定、閒置逾時、系統休眠或鎖屏時即時逐位元組覆寫清零。
- **系統級硬體綁定**：生物辨識金鑰與工作階段權杖由 Windows DPAPI / Windows Hello、macOS Keychain / Touch ID、Android Keystore（`BiometricPrompt`）或 Linux Secret Service 保護。
- **封閉式 Shadow DOM 自動填入**：瀏覽器擴充功能的內嵌自動填入浮層與 Passkey 確認視窗皆執行於 Closed Shadow DOM 內，防止惡意網頁指令碼讀取或偽造介面。
- **SHA-256 強校驗更新**：桌面版更新檢測僅匿名拉取靜態版本清單（`https://www.asterwarden.com/updates/latest.json`），零遙測，支援前景喚醒/休眠恢復/鎖屏解鎖自動檢測與 8 國語言更新日誌；下載安裝檔後執行常數時間 `SHA-256` 校驗。
- **同步安全與並發衝突保護**：同時校驗伺服器 `revisionDate` 與本機 `localVersion` 防止舊副本覆蓋新密碼；提供待確認新增項目的唯讀伺服器核對與安全關聯，並在 Android 端執行基於 SQLite 加密儲存的 Passkey 落盤直讀校驗。

### 全平台用戶端矩陣

| 用戶端 | 技術堆疊 | 核心能力 |
| :--- | :--- | :--- |
| **桌面版** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 三欄虛擬捲動密碼庫、全域快捷鍵速搜、內建 **OpenSSH Agent**（單金鑰開關、`.pub` 匯出、SSH Config 產生與審批提示音）、**桌面版 ↔ 擴充功能雙向即時同步與生物辨識橋接**（V1/V2）、內建 **`aw` CLI** 一鍵設定 PATH、8 國語言介面、SHA-256 校驗更新 |
| **瀏覽器擴充功能** (`apps/extension`) | Manifest V3 + React + `@noble/*` | 虛擬捲動清單、按需內嵌自動填入、**WebAuthn Passkey 建立與登入**、即時 TOTP 倒數環、Argon2id PHC 雜湊產生器、**桌面版即時聯動與生物辨識解鎖**（V1/V2 Native Messaging）、加密附件與 Send、8 國語言介面 |
| **Android App** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | 系統自動填入服務（6 模式 URI 比對）、**Android 14+ Credential Manager**（密碼與 Passkey 取得/建立）、Rust 單調時鐘自動鎖定、硬體生物辨識與 Argon2id 本機 PIN（V1/V2）、**FIDO CXF (Android 14+)** 與加密 JSON 匯入匯出、8 國語言介面、完整 V1/V2 與組織集合支援 |
| **原生 CLI** (`crates/cli` → `aw`) | 純 Rust 單一二進位檔 | 19 個子命令（`status` / `login` / `sync` / `list` / `get` / `run` / `wallet` / `totp` / `gen` / `send` / `export` 等），支援 V1/V2 雙向讀寫；透過 256-bit 鑑權本機 IPC 自動複用桌面版解鎖狀態，或於伺服器獨立執行；`aw run --env-file .env -- <cmd>` 僅於子程序記憶體注入 `aw://<item>/<field>`（零落盤） |

### 擴充範本、加密錢包與資料遷移
- **10 種內建擴充範本 + 自訂範本**：加密錢包、API 憑證、資料庫連線、伺服器主機、程式碼簽章憑證（Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS）、環境變數（`.env`）、Wi-Fi 路由器、軟體授權、銀行帳戶、重要證件，並支援跨端同步自訂範本。
- **離線 BIP-39 加密貨幣錢包產生**：本機離線產生 12/24 詞助記詞並衍生 **EVM**（Ethereum/L2）、**Solana** 與 **Bitcoin**（Native SegWit Bech32）地址，預設隱藏私鑰與助記詞。
- **全能產生器**：高熵隨機密碼、EFF 易記短語、PIN 碼、使用者名稱，以及參數可視化的 **Argon2id PHC** 伺服器端雜湊產生器。
- **8 國語言在地化**：桌面版、瀏覽器擴充功能、Android 與官網全面支援 English、Español、Français、Deutsch、简体中文、繁體中文、한국어、日本語，預設跟隨系統並自動回退英文。
- **高保真開放匯入匯出**：桌面版與 Android 全面支援 **Bitwarden 加密/明文 JSON** 無損往返、**1Password（`.1pux` / CSV）**、**Bitwarden CSV** 與 **Chrome CSV**，並在 **Android 14+ (API 34+)** 上額外提供 **FIDO CXF JSON** 匯入匯出（註：系統級 FIDO CXP 依賴作業系統支援，並非所有系統皆支援）。

---

## 儲存庫目錄結構

```text
asterwarden/
├── crates/
│   ├── core/            # Rust 零知識核心（V1/V2 密碼學、SQLite WAL、SignalR、範本、錢包、CXF）
│   ├── ipc/             # 本機迴路鑑權 IPC 橋接（256-bit 隨機權杖 + 常數時間比對）
│   ├── engine/          # 桌面版獨立 Rust 引擎程序（stdio JSON-RPC + IPC + OpenSSH Agent + Native Messaging）
│   ├── cli/             # `aw` 原生命令列工具
│   └── mobile-ffi/      # Android Rust JNI 動態程式庫（`libasterwarden_mobile.so`）
├── packages/
│   └── shared/          # 共用 TypeScript 國際化、範本規範、組織樹與選擇器邏輯
├── apps/
│   ├── desktop/         # Electron + React 19 桌面版（內建 `asterwarden-engine` 與 `aw`）
│   ├── extension/       # Chrome / Edge Manifest V3 瀏覽器擴充功能
│   ├── android/         # Android 原生 Jetpack Compose 應用
│   └── website/         # 官網原始碼（建置輸出至 `site/`）
├── site/                # GitHub Pages 靜態網站產物（`www.asterwarden.com`、`updates/latest.json`）
└── scripts/             # 版本號同步、Android FFI 編譯腳本、更新清單產生器
```

---

## 本機開發與原始碼建置

### 環境需求
- **Rust**（Stable 工具鏈，Edition 2024）
- **Node.js 22+** 與 npm
- **Android 建置（選用）**：JDK 17、Android SDK 36、Android NDK `29.0.14206865`，並安裝 Rust 目標 `aarch64-linux-android` 與 `x86_64-linux-android`

### 常用命令

```bash
# 1. 安裝前端工作區相依套件
npm install

# 2. 執行 Rust 核心與瀏覽器擴充功能單元測試
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. 編譯 Rust Release 核心引擎與 aw CLI
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. 建置並於本機啟動桌面版
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. 建置瀏覽器擴充功能（於 chrome://extensions 載入 apps/extension/dist）
npm --prefix apps/extension run build

# 6. 建置官網至 site/
npm --prefix apps/website run build

# 7. 建置 Android Rust JNI 與 Debug APK（Linux/macOS）
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### 桌面版安裝檔打包

```bash
# Windows（NSIS 安裝檔 + 可攜版）
npm --prefix apps/desktop run package:win

# macOS Apple Silicon（.dmg）
npm --prefix apps/desktop run package:mac

# Linux（AppImage + .deb）
npm --prefix apps/desktop run package:linux
```

---

## 商標與非官方隸屬聲明

Aster Warden 為獨立社群開發的開源專案，**與 Bitwarden, Inc. 及 Vaultwarden 專案無任何隸屬、贊助或官方背書關係**。

- **Bitwarden** 為 Bitwarden, Inc. 之註冊商標（[bitwarden.com](https://bitwarden.com)）。
- **Vaultwarden** 為獨立開源社群專案（[github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)）。

---

## 開源授權

Aster Warden 依據 **GNU Affero General Public License v3.0 (AGPL-3.0)** 授權條款開源釋出，完整內容請參閱 [LICENSE](LICENSE)。
