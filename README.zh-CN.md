# Aster Warden

> **开源免费的 Rust 密码与通行密钥管理器套件 —— 原生兼容 [Bitwarden](https://bitwarden.com) 云端与自托管 [Vaultwarden](https://github.com/dani-garcia/vaultwarden)（完整支持 Account Encryption V1 & V2）。**

**[官方网站](https://www.asterwarden.com)** · **[架构文档](ARCHITECTURE.md)** · **[安全政策](SECURITY.md)** · **[版本发布](https://github.com/AsterWardenCom/asterwarden/releases)** · **[开源协议 (AGPL-3.0)](LICENSE)**

[English](README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · **简体中文** · [繁體中文](README.zh-TW.md) · [한국어](README.ko.md) · [日本語](README.ja.md)

---

## 项目简介

**Aster Warden** 是一套以**独立 Rust 密码学核心**（`crates/core` + `crates/engine`）驱动的跨平台密码与 Passkey 管理器，覆盖 **桌面端**、**Chrome / Edge 浏览器扩展**、**Android 原生应用** 与 **命令行工具（`aw`）**。

客户端直连你的官方 **Bitwarden Cloud（US / EU）** 或自托管 **Vaultwarden** 服务器，无中间代理服务器；在 100% 保持官方协议兼容的同时，提供进程隔离、内存清零、无损扩展模板、BIP-39 加密钱包生成、内置 OpenSSH Agent 与零落盘密钥注入等开发者能力。

---

## Bitwarden 与 Vaultwarden 协议兼容性

Aster Warden 原生维护 Bitwarden 两代账户加密协议，登录时自动探测服务器版本与账户加密格式：

- **[Bitwarden 官方云端与自托管](https://bitwarden.com)**（`bitwarden.com` / `bitwarden.eu` 及官方自托管实例）
- **[Vaultwarden](https://github.com/dani-garcia/vaultwarden)**（开源轻量级 Rust 实现的 Bitwarden 兼容服务端）

| 协议 / 能力 | 兼容状态 |
| :--- | :--- |
| **Account Encryption V1**（`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`） | 完整双向读写 |
| **Account Encryption V2**（`COSE_Key` / `XAES-256-GCM` + `CoseEncrypt0`） | 完整双向读写（五种原生项目、扩展模板、加密附件、文件夹、组织集合、生物识别 / PIN 解锁与设备登录审批） |
| **五种原生项目类型** | 登录账号（含 TOTP 与 Passkey）、支付卡、身份资料、安全笔记、SSH 密钥 |
| **组织与多级集合** | 完整支持组织集合树、集合过滤与项目分配 |
| **Encrypted Send** | 端到端加密文本与文件限时分享 |
| **实时推送同步与设备登录审批** | SignalR WebSocket 实时同步 + 跨端 Login with Device 审批推送 |
| **多种两步验证** | TOTP 认证器、邮箱验证码、WebAuthn Passkey、API Key、设备推送批准 |

> **零数据结构锁定**：所有内置扩展模板与自定义模板均以标准 Bitwarden `type: 2 (SecureNote)` + 标准 `fields[]`（`aw:template` / `aw:template_def`）保存，在 Bitwarden / Vaultwarden 官方客户端中均可正常查看与编辑，不破坏原有数据结构。

---

## 核心特性

### 进程隔离与零知识安全架构
- **独立 Rust 守护进程隔离**：桌面端将全部密钥派生、V1/V2 加解密、SQLite WAL 密文缓存与 SSH Agent 签名隔离在原生进程 `asterwarden-engine` 中，主密钥绝不进入 Electron / V8 渲染进程堆内存。
- **内存即时清零**：核心密钥缓冲实现 `zeroize::ZeroizeOnDrop`，在手动锁定、空闲超时、系统休眠或锁屏时即时逐字节覆写清零。
- **系统级硬件绑定**：生物识别密钥与会话令牌由 Windows DPAPI / Windows Hello、macOS Keychain / Touch ID、Android Keystore（`BiometricPrompt`）或 Linux Secret Service 保护。
- **封闭式 Shadow DOM 自动填充**：浏览器扩展的内联自动填充浮层与 Passkey 确认窗均运行在 Closed Shadow DOM 内，防止恶意页面脚本读取或伪造交互界面。
- **SHA-256 强校验更新**：桌面端升级检测仅匿名拉取静态版本清单（`https://www.asterwarden.com/updates/latest.json`），零遥测，支持前台唤醒/休眠恢复/锁屏解锁自动检测与 8 国语言更新日志展示；下载安装包后执行常量时间 `SHA-256` 校验，不匹配立即删除文件。
- **同步安全与并发冲突保护**：同时校验服务端 `revisionDate` 与独立本地版本 `localVersion` 防止旧副本覆盖新密码；提供待确认创建项的只读服务器核对与安全关联（完整保留后续本地密码与 Passkey 修改），并在 Android 端执行基于 SQLite 加密存储的 Passkey 落盘直读校验。

### 全平台客户端矩阵

| 客户端 | 技术栈 | 核心能力 |
| :--- | :--- | :--- |
| **桌面端** (`apps/desktop`) | Electron + React + Rust `asterwarden-engine` | 三栏虚拟滚动密码库、全局快捷键速搜、内置 **OpenSSH Agent**（单密钥开关、`.pub` 导出、SSH Config 生成与审批提示音）、**桌面端 ↔ 插件双向实时同步与生物识别桥接**（V1/V2）、安装包内置 **`aw` CLI** 一键配置 PATH、8 国语言界面、SHA-256 校验更新 |
| **浏览器扩展** (`apps/extension`) | Manifest V3 + React + `@noble/*` | 虚拟滚动列表、按需内联自动填充、**WebAuthn Passkey 创建与登录**、实时 TOTP 倒计时环、Argon2id PHC 哈希生成器、**桌面端实时联动与生物识别解锁**（V1/V2 Native Messaging）、加密附件与 Send、8 国语言界面 |
| **Android App** (`apps/android`) | Kotlin + Jetpack Compose + Rust JNI (`crates/mobile-ffi`) | 系统自动填充服务（6 模式 URI 匹配）、**Android 14+ Credential Manager**（密码与 Passkey 获取/创建）、Rust 单调时钟自动锁定、硬件生物识别与 Argon2id 本地 PIN（V1/V2）、**FIDO CXF (Android 14+)** 与加密 JSON 导入导出、8 国语言界面、完整 V1/V2 与组织集合支持 |
| **原生 CLI** (`crates/cli` → `aw`) | 纯 Rust 单二进制 | 19 条子命令（`status` / `login` / `sync` / `list` / `get` / `run` / `wallet` / `totp` / `gen` / `send` / `export` 等），支持 V1/V2 双向读写；自动通过 256-bit 鉴权本地 IPC 复用桌面端解锁态，或无桌面独立运行；`aw run --env-file .env -- <cmd>` 将 `aw://<item>/<field>` 仅在子进程内存中注入（零落盘） |

### 扩展模板、加密钱包与数据迁移
- **10 种内置扩展模板 + 自定义模板**：加密钱包、API 密钥、数据库连接（自动拼装连接字符串）、服务器主机（快捷 SSH 命令）、代码签名证书（Android Keystore / Apple iOS & macOS / Windows Authenticode / GPG / TLS）、环境变量（`.env`）、Wi-Fi 路由器、软件许可证、银行账户、重要证件，并支持跨端同步自定义模板。
- **离线 BIP-39 加密货币钱包生成**：本地离线生成 12/24 词助记词并派生 **EVM**（Ethereum/L2）、**Solana** 与 **Bitcoin**（Native SegWit Bech32）地址，默认隐藏私钥与助记词。
- **全能生成器**：高熵随机密码、EFF 易记短语、PIN 码、用户名，以及参数可视化的 **Argon2id PHC** 服务端哈希生成器。
- **8 国语言本地化**：桌面端、浏览器扩展、Android 与官网全面支持 English、Español、Français、Deutsch、简体中文、繁體中文、한국어、日本語，默认跟随系统并自动回退英文。
- **高保真开放导入导出**：桌面端与 Android 全面支持 **Bitwarden 加密/明文 JSON** 无损往返（完整保留 URI 匹配策略、四类自定义字段及关联 ID、文件夹、归档状态、密码历史与完整身份字段）、**1Password（`.1pux` / CSV）**、**Bitwarden CSV** 与 **Chrome CSV**，并在 **Android 14+ (API 34+)** 上额外提供 **FIDO CXF JSON** 导入导出（注：系统级 FIDO CXP 依赖操作系统支持，并非所有系统均支持）。

---

## 仓库目录结构

```text
asterwarden/
├── crates/
│   ├── core/            # Rust 零知识核心（V1/V2 密码学、SQLite WAL、SignalR、模板、钱包、CXF）
│   ├── ipc/             # 本地回环鉴权 IPC 桥接（256-bit 随机令牌 + 常量时间比对）
│   ├── engine/          # 桌面端独立 Rust 引擎进程（stdio JSON-RPC + IPC + OpenSSH Agent + Native Messaging）
│   ├── cli/             # `aw` 原生命令行工具
│   └── mobile-ffi/      # Android Rust JNI 动态库（`libasterwarden_mobile.so`）
├── packages/
│   └── shared/          # 共享 TypeScript 国际化、模板规范、组织树与选择器逻辑
├── apps/
│   ├── desktop/         # Electron + React 19 桌面端（内置 `asterwarden-engine` 与 `aw`）
│   ├── extension/       # Chrome / Edge Manifest V3 浏览器扩展
│   ├── android/         # Android 原生 Jetpack Compose 应用
│   └── website/         # 官网源码（构建输出至 `site/`）
├── site/                # GitHub Pages 静态站点产物（`www.asterwarden.com`、`updates/latest.json`）
└── scripts/             # 版本号同步、Android FFI 编译脚本、更新清单生成器
```

---

## 本地开发与源码构建

### 环境要求
- **Rust**（Stable 工具链，Edition 2024）
- **Node.js 22+** 与 npm
- **Android 构建（可选）**：JDK 17、Android SDK 36、Android NDK `29.0.14206865`，并安装 Rust 目标 `aarch64-linux-android` 与 `x86_64-linux-android`

### 常用命令

```bash
# 1. 安装前端工作区依赖
npm install

# 2. 运行 Rust 核心与浏览器扩展单元测试
cargo test -p asterwarden-core
npm --prefix apps/extension run test

# 3. 编译 Rust Release 核心引擎与 aw CLI
cargo build --release -p asterwarden-engine -p asterwarden-cli

# 4. 构建并本地启动桌面端
npm --prefix apps/desktop run build
npm --prefix apps/desktop run start

# 5. 构建浏览器扩展（在 chrome://extensions 加载 apps/extension/dist）
npm --prefix apps/extension run build

# 6. 构建官网到 site/
npm --prefix apps/website run build

# 7. 构建 Android Rust JNI 与 Debug APK（Linux/macOS）
./scripts/build-android-ffi.sh
(cd apps/android && ./gradlew assembleDebug)
```

### 桌面端安装包打包

桌面端安装包会自动打包 `asterwarden-engine` 与 `aw` CLI（`resources/bin/aw`），Windows NSIS 与 Linux `.deb` 安装时自动配置 `PATH`，并可在桌面端「设置 → 命令行工具 (`aw CLI`)」中随时一键安装或移除：

```bash
# Windows（NSIS 安装包 + 便携版）
npm --prefix apps/desktop run package:win

# macOS Apple Silicon（.dmg）
npm --prefix apps/desktop run package:mac

# Linux（AppImage + .deb）
npm --prefix apps/desktop run package:linux
```

---

## 商标与非官方隶属声明

Aster Warden 是独立开源项目，**与 Bitwarden, Inc. 及 Vaultwarden 项目不存在任何隶属、赞助或官方背书关系**。

- **Bitwarden** 为 Bitwarden, Inc. 的注册商标（[bitwarden.com](https://bitwarden.com)）。
- **Vaultwarden** 为独立开源社区项目（[github.com/dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)）。

---

## 开源协议

Aster Warden 依据 **GNU Affero General Public License v3.0 (AGPL-3.0)** 许可证开源分发，完整条款请参阅 [LICENSE](LICENSE)。
