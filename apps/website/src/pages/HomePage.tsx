import React, { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Button, buttonVariants, Chip, Kbd, Tabs } from '@heroui/react';
import {
  ArrowRight,
  Building2,
  Chrome,
  Download,
  ExternalLink,
  KeyRound,
  Layers,
  Monitor,
  Send,
  Shield,
  Sliders,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { Aurora } from '../components/reactbits/Aurora';
import { DecryptedText } from '../components/reactbits/DecryptedText';
import { ShinyText } from '../components/reactbits/ShinyAndStar';
import { SecurityFlowCanvas } from '../components/SecurityFlowCanvas';
import { TemplateExplorer } from '../components/TemplateExplorer';
import { CliHelpTerminal } from '../components/CliHelpTerminal';
import { DownloadDialog } from '../components/DownloadDialog';

const CHROME_WEB_STORE_URL =
  'https://chromewebstore.google.com/detail/bjcfncfbjfcbofbicmbbbapdkcahfjbk';

export const HomePage: React.FC = () => {
  const { L } = useI18n();

  const [activeClient, setActiveClient] = useState<string>('desktop');
  const [downloadTarget, setDownloadTarget] = useState<string | null>(null);

  const desktopImg = '/screenshots/desktop-vault-en.png';
  const argonImg = '/screenshots/desktop-argon2-en.png';
  const extVaultImg = '/screenshots/extension-vault-en.png';
  const extGenImg = '/screenshots/extension-gen-en.png';

  return (
    <>
      {/* ================================================================
          1. ASYMMETRIC HERO — Open Source · Rust · Bitwarden & Vaultwarden V1 & V2
          ================================================================ */}
      <section className="relative overflow-hidden border-b border-white/[0.08] bg-[#030509] pt-16 pb-20 lg:pt-24 lg:pb-24">
        <Aurora
          colorStops={['#1d4ed8', '#06b6d4', '#4f46e5']}
          amplitude={0.95}
          blend={0.52}
          speed={0.42}
          className="absolute inset-x-0 top-0 h-[520px] opacity-65"
        />
        <div
          aria-hidden="true"
          className="arch-grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_75%_65%_at_50%_15%,#000_40%,transparent_100%)]"
        />

        <div className="relative z-10 mx-auto max-w-6xl px-5 sm:px-6">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12 lg:gap-10">
            {/* Left 6 cols: Prominent Bitwarden / Vaultwarden Compatibility + Rust Core */}
            <div className="lg:col-span-6">
              <div className="mb-5 flex flex-wrap items-center gap-2">
                <Chip size="sm" variant="soft" color="accent" className="font-mono text-[11px] font-bold">
                  {L('AGPL-3.0 开源免费', 'Open Source & Free · AGPL-3.0')}
                </Chip>
                <Chip size="sm" variant="soft" color="success" className="font-mono text-[11px] font-bold">
                  {L('Rust 隔离核心', 'Isolated Rust Core')}
                </Chip>
                <span className="inline-flex items-center px-1.5 py-0.5 font-mono text-[11.5px] font-semibold">
                  <ShinyText>Account Encryption V1 &amp; V2</ShinyText>
                </span>
              </div>

              <h1 className="text-3xl font-extrabold tracking-tight text-white sm:text-4xl lg:text-[44px] lg:leading-[1.14]">
                <DecryptedText
                  text={L('开源免费的 Rust 密码库', 'Open-Source Rust Vault')}
                  className="block"
                />
                <span className="mt-1.5 block bg-gradient-to-r from-blue-400 via-cyan-300 to-indigo-400 bg-clip-text text-transparent">
                  {L('100% 兼容 Bitwarden & Vaultwarden', 'for Bitwarden & Vaultwarden.')}
                </span>
              </h1>

              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-300/95">
                {L(
                  '原生兼容 Bitwarden 云端（US/EU）与自托管 Vaultwarden 的 V1 / V2 账户加密协议，并在此基础上构建进程隔离与内存清零的 Rust 安全架构，覆盖桌面端、浏览器扩展、Android 与 CLI。',
                  '100% compatible with Bitwarden Cloud (US/EU) and self-hosted Vaultwarden V1 & V2 accounts—built on a process-isolated Rust security architecture across Desktop, Browser, Android, and CLI.'
                )}
              </p>

              {/* HeroUI Action Row */}
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <a href="#download">
                  <Button variant="primary" size="lg" className="rounded-lg font-bold shadow-[0_0_28px_rgba(37,99,235,0.45)]">
                    <Download className="h-4 w-4" />
                    {L('下载各平台客户端', 'Download Clients')}
                  </Button>
                </a>
                <a href="#security-flow">
                  <Button variant="secondary" size="lg" className="rounded-lg border border-white/15 bg-white/[0.04] font-semibold text-slate-200 hover:bg-white/[0.08]">
                    <Shield className="h-4 w-4 text-emerald-400" />
                    {L('了解安全架构', 'Security Architecture')}
                  </Button>
                </a>
              </div>

              {/* Official Product Hunt Featured Badge */}
              <div className="mt-5">
                <a
                  href="https://www.producthunt.com/posts/aster-warden?embed=true&utm_source=badge-featured&utm_medium=badge&utm_campaign=badge-aster-warden"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-block transition-opacity hover:opacity-90"
                >
                  <img
                    src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1388880&theme=dark"
                    alt="Aster Warden - Open-Source Rust Client for Bitwarden & Vaultwarden | Product Hunt"
                    width={250}
                    height={54}
                    className="h-[46px] w-auto"
                  />
                </a>
              </div>

              {/* Compact Architectural Spec Strip */}
              <dl className="mt-9 grid grid-cols-3 divide-x divide-white/10 border-t border-white/10 pt-5">
                <div className="pr-4">
                  <dt className="font-mono text-[11px] text-slate-500 uppercase">COMPATIBILITY</dt>
                  <dd className="mt-1 text-sm font-bold text-white">V1 &amp; V2 Native</dd>
                </div>
                <div className="px-4">
                  <dt className="font-mono text-[11px] text-slate-500 uppercase">PORTABILITY</dt>
                  <dd className="mt-1 text-sm font-bold text-white">JSON · .1pux · CSV</dd>
                </div>
                <div className="pl-4">
                  <dt className="font-mono text-[11px] text-slate-500 uppercase">CLI &amp; AGENT</dt>
                  <dd className="mt-1 text-sm font-bold text-white"><code>aw</code> · OpenSSH</dd>
                </div>
              </dl>
            </div>

            {/* Right 6 cols: Layered Desktop + Android App Preview */}
            <div className="relative lg:col-span-6">
              <div className="relative border border-white/12 bg-[#070b15] p-1.5 shadow-[0_30px_90px_rgba(0,0,0,0.85)]">
                <img
                  src={desktopImg}
                  alt={L('Aster Warden 桌面端三栏密码库界面', 'Aster Warden Desktop vault interface')}
                  className="block w-full"
                />
              </div>

              <div className="mt-4 flex justify-center lg:mt-0 lg:block">
                <div className="w-[156px] overflow-hidden rounded-[22px] border-[4px] border-slate-800 bg-slate-950 shadow-[0_24px_60px_rgba(0,0,0,0.9)] lg:absolute lg:-right-4 lg:-bottom-10 lg:w-[172px]">
                  <img
                    src="/screenshots/android-vault.png"
                    alt={L('Aster Android 客户端界面', 'Aster Android app interface')}
                    className="block w-full"
                  />
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================
          2. MULTI-PLATFORM CLIENT INTERFACE SHOWCASE
          ================================================================ */}
      <section className="border-b border-white/[0.08] bg-[#04070f] py-20">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-8 flex flex-col gap-5">
            <div>
              <p className="font-mono text-xs font-bold tracking-widest text-cyan-400 uppercase">
                {L('全平台统一体验', 'Cross-Platform Suite')}
              </p>
              <h2 className="mt-2 text-2xl font-extrabold tracking-tight text-white sm:text-3xl">
                {L('桌面端、Android、浏览器扩展与 Argon2id', 'Desktop, Android, Browser Extension & Argon2id.')}
              </h2>
            </div>

            <Tabs
              selectedKey={activeClient}
              onSelectionChange={(k) => setActiveClient(String(k))}
              variant="secondary"
              className="w-fit max-w-full"
            >
              <Tabs.ListContainer>
                <Tabs.List aria-label={L('切换客户端平台', 'Switch client platform')} className="w-fit flex-nowrap">
                  <Tabs.Tab id="desktop" className="w-auto shrink-0 gap-1.5 whitespace-nowrap px-4 font-semibold">
                    <Monitor className="h-3.5 w-3.5 shrink-0" />
                    <span>{L('桌面端', 'Desktop')}</span>
                    <Tabs.Indicator />
                  </Tabs.Tab>
                  <Tabs.Tab id="android" className="w-auto shrink-0 gap-1.5 whitespace-nowrap px-4 font-semibold">
                    <Smartphone className="h-3.5 w-3.5 shrink-0" />
                    <span>Android App</span>
                    <Tabs.Indicator />
                  </Tabs.Tab>
                  <Tabs.Tab id="extension" className="w-auto shrink-0 gap-1.5 whitespace-nowrap px-4 font-semibold">
                    <Chrome className="h-3.5 w-3.5 shrink-0" />
                    <span>{L('浏览器扩展', 'Extension')}</span>
                    <Tabs.Indicator />
                  </Tabs.Tab>
                  <Tabs.Tab id="argon2" className="w-auto shrink-0 gap-1.5 whitespace-nowrap px-4 font-semibold">
                    <Sliders className="h-3.5 w-3.5 shrink-0" />
                    <span>Argon2id</span>
                    <Tabs.Indicator />
                  </Tabs.Tab>
                </Tabs.List>
              </Tabs.ListContainer>
            </Tabs>
          </div>

          <div className="border border-white/10 bg-[#060a14] p-3 sm:p-5">
            <AnimatePresence mode="wait">
              {activeClient === 'desktop' && (
                <motion.div
                  key="desktop"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.18 }}
                >
                  <img
                    src={desktopImg}
                    alt={L('Aster Warden 桌面端三栏密码库', 'Aster Warden Desktop three-column vault')}
                    className="block w-full border border-white/[0.08]"
                  />
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] pt-3 text-xs text-slate-400">
                    <span>
                      {L(
                        '三栏可调布局 · 组织嵌套集合树 · 2FA/Passkey · 内置 OpenSSH Agent · 全局 Quick Access',
                        'Resizable 3-column workspace · Nested Organization collections · 2FA/Passkeys · OpenSSH Agent · Quick Access'
                      )}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Kbd>Ctrl</Kbd><Kbd>Shift</Kbd><Kbd>Space</Kbd>
                    </div>
                  </div>
                </motion.div>
              )}

              {activeClient === 'android' && (
                <motion.div
                  key="android"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.18 }}
                >
                  <div className="grid grid-cols-1 items-start justify-items-center gap-6 py-4 md:grid-cols-3">
                    <figure className="flex flex-col items-center">
                      <div className="w-[248px] overflow-hidden rounded-[28px] border-[5px] border-slate-800 bg-black shadow-2xl">
                        <img
                          src="/screenshots/android-vault.png"
                          alt={L('Android 密码库与系统自动填充引导', 'Android Vault Home & System Password Manager')}
                          className="block w-full"
                        />
                      </div>
                      <figcaption className="mt-3 text-center text-xs font-medium text-slate-300">
                        {L('密码库主页 · 一键设为系统密码管理器', 'Vault Home · System Password Manager')}
                      </figcaption>
                    </figure>

                    <figure className="flex flex-col items-center">
                      <div className="w-[248px] overflow-hidden rounded-[28px] border-[5px] border-slate-800 bg-black shadow-2xl">
                        <img
                          src="/screenshots/android-templates.png"
                          alt={L('Android 10 种扩展智能模板', 'Android 10 Smart Templates')}
                          className="block w-full"
                        />
                      </div>
                      <figcaption className="mt-3 text-center text-xs font-medium text-slate-300">
                        {L('10 种内置扩展模板 · 含加密钱包、签名证书与 .env', '10 Smart Templates · Wallets, Code Signing, DB & .env')}
                      </figcaption>
                    </figure>

                    <figure className="flex flex-col items-center">
                      <div className="w-[248px] overflow-hidden rounded-[28px] border-[5px] border-slate-800 bg-black shadow-2xl">
                        <img
                          src="/screenshots/android-argon2.png"
                          alt={L('Android 端可视化 Argon2id PHC 生成器', 'Android Visual Argon2id PHC Generator')}
                          className="block w-full"
                        />
                      </div>
                      <figcaption className="mt-3 text-center text-xs font-medium text-slate-300">
                        {L('可视化 Argon2id PHC 哈希生成器', 'Visual Argon2id PHC Hash Generator')}
                      </figcaption>
                    </figure>
                  </div>
                  <div className="mt-2 border-t border-white/[0.08] pt-3 text-xs text-slate-400">
                    {L(
                      '原生 Jetpack Compose + Rust FFI (JNI) · Android Keystore 硬件生物解锁 · 系统自动填充 & Passkeys · 支持 Bitwarden JSON / .1pux / FIDO CXF (Android 14+)',
                      'Native Jetpack Compose + Rust FFI (JNI) · Android Keystore biometrics · System Autofill & Passkeys · Bitwarden JSON / .1pux / FIDO CXF (Android 14+)'
                    )}
                  </div>
                </motion.div>
              )}

              {activeClient === 'extension' && (
                <motion.div
                  key="extension"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.18 }}
                >
                  <div className="grid grid-cols-1 items-start justify-items-center gap-8 py-4 md:grid-cols-2">
                    <figure className="flex flex-col items-center">
                      <img
                        src={extVaultImg}
                        alt={L('Chrome / Edge 插件主界面', 'Chrome & Edge Extension Vault Popup')}
                        className="w-full max-w-[340px] border border-white/12 shadow-2xl"
                      />
                      <figcaption className="mt-3 text-xs text-slate-300">
                        {L('当前站点建议 · TOTP 倒计时环 · 组织与集合树', 'Current-site suggestions · TOTP ring · Organizations')}
                      </figcaption>
                    </figure>
                    <figure className="flex flex-col items-center">
                      <img
                        src={extGenImg}
                        alt={L('Chrome / Edge 插件密码生成器', 'Chrome & Edge Extension Generator')}
                        className="w-full max-w-[340px] border border-white/12 shadow-2xl"
                      />
                      <figcaption className="mt-3 text-xs text-slate-300">
                        {L('密码 / 短语 / 用户名三合一生成 · 熵值实时评估', 'Password / Passphrase / Username · Live entropy')}
                      </figcaption>
                    </figure>
                  </div>
                  <div className="mt-2 border-t border-white/[0.08] pt-3 text-xs text-slate-400">
                    {L(
                      'Manifest V3 · 封闭式 Shadow DOM 接管 Passkey 创建与登录 · Offscreen 自动清空剪贴板 · Native Messaging 联动桌面端生物识别',
                      'Manifest V3 · Closed Shadow DOM Passkey create & sign-in · Offscreen clipboard clear · Native Messaging desktop biometric bridge'
                    )}
                  </div>
                </motion.div>
              )}

              {activeClient === 'argon2' && (
                <motion.div
                  key="argon2"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.18 }}
                >
                  <img
                    src={argonImg}
                    alt={L('Aster Warden 桌面端 Argon2id PHC 参数配置与生成器', 'Aster Warden Desktop Argon2id PHC Generator')}
                    className="block w-full border border-white/[0.08]"
                  />
                  <div className="mt-4 border-t border-white/[0.08] pt-3 text-xs text-slate-400">
                    {L(
                      '全端支持可视化配置 Argon2id 内存 (m)、迭代 (t)、并行度 (p)、输出长度与盐值长度，一键生成并复制标准 PHC 服务端哈希字符串。',
                      'Configure Argon2id memory (m), iterations (t), parallelism (p), hash length, and salt length visually across Desktop, Extension, and Android.'
                    )}
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>
      </section>

      {/* ================================================================
          3. INTERACTIVE SECURITY & PROCESS ISOLATION ARCHITECTURE
          ================================================================ */}
      <section id="security-flow" className="pt-20">
        <div className="mx-auto mb-10 max-w-6xl px-5 sm:px-6">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-bold tracking-widest text-emerald-400 uppercase">
                {L('安全架构与进程隔离', 'Security Architecture')}
              </p>
              <h2 className="mt-2 text-2xl font-extrabold tracking-tight text-white sm:text-3xl lg:text-4xl">
                {L('建立在 Bitwarden 协议之上的 Rust 隔离架构', 'Process-isolated Rust core, built on Bitwarden crypto.')}
              </h2>
            </div>
            <a
              href="/security/"
              className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-cyan-400 hover:text-cyan-300"
            >
              <span>{L('完整密码学白皮书', 'Full Security Spec')}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </a>
          </div>
        </div>

        <SecurityFlowCanvas />
      </section>

      {/* ================================================================
          4. INTERACTIVE SMART TEMPLATES + CUSTOM TEMPLATES
          ================================================================ */}
      <section className="border-b border-white/[0.08] bg-[#030509] py-20">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-8 max-w-3xl">
            <p className="font-mono text-xs font-bold tracking-widest text-amber-400 uppercase">
              {L('扩展模板 & 自定义模板', 'Smart & Custom Templates')}
            </p>
            <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-white sm:text-4xl">
              {L('更丰富的结构化模板，100% 不破坏 Bitwarden 结构', 'Rich structured templates—without breaking Bitwarden.')}
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400 sm:text-base">
              {L(
                '点击下方任意模板，直接对比 Aster Warden 的结构化展示视图与底层标准 Bitwarden Cipher DTO。支持 10 种内置模板（含本地 BIP-39 加密钱包生成与代码签名证书）以及跨端同步的自定义模板。',
                'Click any template below to inspect both its Aster Warden structured view and the underlying standard Bitwarden Cipher DTO. Includes 10 built-in templates (with BIP-39 Wallets & Code Signing) plus synced Custom Templates.'
              )}
            </p>
          </div>

          <TemplateExplorer />
        </div>
      </section>

      {/* ================================================================
          5. CAPABILITIES LEDGER (Hairline Grid — V1/V2 · Portability · Send/Orgs · Argon2id/SSH)
          ================================================================ */}
      <section className="border-b border-white/[0.08] bg-[#04070f]">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="grid grid-cols-1 divide-y divide-white/[0.08] md:grid-cols-2 md:divide-x md:divide-y-0">
            <div className="py-10 md:border-b md:border-white/[0.08] md:pr-10">
              <div className="flex items-center gap-2.5 text-blue-400">
                <Layers className="h-4 w-4" />
                <span className="font-mono text-xs font-bold tracking-wider uppercase">
                  ACCOUNT ENCRYPTION V1 &amp; V2
                </span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('原生支持 Bitwarden Account Encryption V1 & V2', 'Native Bitwarden Account Encryption V1 & V2')}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                {L(
                  '登录时自动识别账户加密版本，引擎双栈维护 V1 与 V2 全部 5 类原生条目、扩展模板、文件夹、归档回收站与并发冲突保护，并在账号页清晰显示服务器版本与加密版本。',
                  'Automatically detects account encryption version on sign-in and natively supports all 5 item types, templates, folders, archive/trash, and conflict protection across both V1 and V2.'
                )}
              </p>
            </div>

            <div className="py-10 md:border-b md:border-white/[0.08] md:pl-10">
              <div className="flex items-center gap-2.5 text-cyan-400">
                <KeyRound className="h-4 w-4" />
                <span className="font-mono text-xs font-bold tracking-wider uppercase">
                  PORTABILITY · ZERO LOCK-IN
                </span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('多格式无损迁移与 FIDO CXF（Android 14+）', 'Multi-Format Lossless Portability & FIDO CXF (Android 14+)')}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                {L(
                  '桌面端与 Android 全面支持 Bitwarden 加密/明文 JSON、1Password (.1pux / CSV)、Bitwarden CSV 与 Chrome CSV 无损迁移；因系统级 FIDO CXP 并非所有操作系统都支持，我们在 Android 14+ (API 34+) 上额外提供 FIDO CXF JSON 导入导出。',
                  'Cross-platform migration via Bitwarden encrypted/plain JSON, 1Password (.1pux / CSV), Bitwarden CSV, and Chrome CSV on Desktop & Android. Because OS-level FIDO CXP is not supported on all operating systems, FIDO CXF JSON exchange is provided on Android 14+ (API 34+).'
                )}
              </p>
            </div>

            <div className="py-10 md:pr-10">
              <div className="flex items-center gap-2.5 text-indigo-400">
                <Building2 className="h-4 w-4" />
                <span className="font-mono text-xs font-bold tracking-wider uppercase">
                  ORGANIZATIONS &amp; ENCRYPTED SEND
                </span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('组织嵌套集合树 & 文本/文件加密 Send', 'Organizations, Nested Collections & Encrypted Send')}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                {L(
                  '全端支持组织与多级可折叠集合树，新建条目可直接归属指定组织集合，已有项目一键分配共享；内置端到端加密文本与文件 Send（解密密钥留于 URL 片段，不经服务器）。',
                  'Hierarchical collapsible organization collections with direct org creation and one-click item sharing, plus end-to-end encrypted Text & File Send with URL-fragment keys.'
                )}
              </p>
            </div>

            <div className="py-10 md:pl-10">
              <div className="flex items-center gap-2.5 text-emerald-400">
                <Send className="h-4 w-4" />
                <span className="font-mono text-xs font-bold tracking-wider uppercase">
                  ARGON2ID · PASSKEYS · OPENSSH AGENT
                </span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('Argon2id 参数生成、全流程 Passkeys 与 OpenSSH Agent', 'Argon2id PHC, Passkeys & Built-In OpenSSH Agent')}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                {L(
                  '全端可视化定制 Argon2id PHC 哈希参数；浏览器封闭 Shadow DOM 完整支持 Passkey 注册与登录；桌面端内置 OpenSSH Agent，Git / 服务器签名弹窗确认授权。',
                  'Visual Argon2id PHC parameter builder, full Passkey registration & sign-in inside closed Shadow DOM, and desktop GUI-approved OpenSSH Agent signing.'
                )}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================
          6. INTERACTIVE `aw --help` CLI EXPLORER
          ================================================================ */}
      <section id="cli" className="border-b border-white/[0.08] bg-[#030509] py-20">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-8 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-bold tracking-widest text-amber-400 uppercase">
                <Terminal className="mr-1.5 inline h-3.5 w-3.5" />
                {L('原生 RUST 命令行 · AW CLI', 'Native Rust CLI · aw')}
              </p>
              <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-white sm:text-4xl">
                {L('完整的 aw --help 命令一览', 'Explore every aw --help subcommand.')}
              </h2>
              <p className="mt-2 text-sm text-slate-400">
                {L(
                  '点击左侧任意子命令，立即查看真实参数、零落盘 .env 注入与输出示例。',
                  'Click any subcommand on the left to inspect its real flags, zero-disk .env injection, and sample output.'
                )}
              </p>
            </div>
            <a
              href="/features/"
              className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-cyan-400 hover:text-cyan-300"
            >
              <span>{L('查看完整使用指南', 'More Usage Guides')}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </a>
          </div>

          <CliHelpTerminal />
        </div>
      </section>

      {/* ================================================================
          7. CLEAN ARCHITECTURAL DOWNLOAD BAR (No release links yet)
          ================================================================ */}
      <section id="download" className="border-b border-white/[0.08] bg-[#04070f] py-20">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-10 max-w-2xl">
            <p className="font-mono text-xs font-bold tracking-widest text-blue-400 uppercase">
              {L('开源免费下载', 'Open Source · Free Forever')}
            </p>
            <h2 className="mt-2 text-3xl font-extrabold tracking-tight text-white sm:text-4xl">
              {L('全平台客户端下载', 'Download Aster Warden')}
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              {L(
                '所有客户端完全开源免费（AGPL-3.0）。点击任意平台即可前往 GitHub Releases 获取安装包与 SHA-256 校验值。',
                '100% open source and free under AGPL-3.0. Select any platform to get official builds and SHA-256 checksums on GitHub Releases.'
              )}
            </p>
          </div>

          <div className="grid grid-cols-1 divide-y divide-white/10 border border-white/10 bg-[#060a14] md:grid-cols-2 md:divide-y-0 lg:grid-cols-4 lg:divide-x">
            <div className="flex flex-col p-6 md:border-r md:border-b md:border-white/10 lg:border-r-0 lg:border-b-0">
              <div className="flex items-center gap-2 text-white">
                <Monitor className="h-4 w-4 text-blue-400" />
                <h3 className="text-base font-bold">{L('桌面端', 'Desktop')}</h3>
              </div>
              <p className="mt-2 min-h-[40px] text-xs leading-relaxed text-slate-400">
                {L('独立 Rust 引擎 · Windows Hello / Touch ID · OpenSSH Agent', 'Isolated Rust engine · Biometrics · OpenSSH Agent')}
              </p>
              <div className="mt-5 flex flex-col gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Windows 桌面端 (.exe / 便携版)', 'Desktop for Windows (.exe / Portable)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>Windows</span>
                  <span className="font-mono text-[11px] opacity-80">.exe</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('macOS 桌面端 (Apple Silicon .dmg)', 'Desktop for macOS (Apple Silicon .dmg)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>macOS (Apple Silicon)</span>
                  <span className="font-mono text-[11px] opacity-75">.dmg</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Linux 桌面端 (AppImage / .deb)', 'Desktop for Linux (AppImage / .deb)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>Linux</span>
                  <span className="font-mono text-[11px] opacity-75">AppImage / .deb</span>
                </Button>
              </div>
            </div>

            <div className="flex flex-col p-6 md:border-b md:border-white/10 lg:border-b-0">
              <div className="flex items-center gap-2 text-white">
                <Chrome className="h-4 w-4 text-cyan-400" />
                <h3 className="text-base font-bold">{L('浏览器扩展', 'Extension')}</h3>
              </div>
              <p className="mt-2 min-h-[40px] text-xs leading-relaxed text-slate-400">
                {L('Manifest V3 · Passkey 创建与登录 · 桌面端生物解锁桥接', 'Manifest V3 · Passkeys create & login · Biometric bridge')}
              </p>
              <div className="mt-5 flex flex-col gap-2">
                <a
                  href={CHROME_WEB_STORE_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`${buttonVariants({ variant: 'primary', size: 'sm', fullWidth: true })} justify-between rounded-md font-semibold no-underline`}
                >
                  <span className="inline-flex items-center gap-1.5">
                    <span>Chrome Web Store</span>
                    <ExternalLink className="h-3 w-3 opacity-80" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-[11px] opacity-80">MV3</span>
                </a>
                <Button
                  variant="secondary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Microsoft Edge 加载项 (MV3)', 'Microsoft Edge Add-ons (MV3)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>Microsoft Edge</span>
                  <span className="font-mono text-[11px] opacity-75">MV3</span>
                </Button>
              </div>
            </div>

            <div className="flex flex-col p-6 md:border-r md:border-white/10 lg:border-r-0">
              <div className="flex items-center gap-2 text-white">
                <Smartphone className="h-4 w-4 text-emerald-400" />
                <h3 className="text-base font-bold">Android</h3>
              </div>
              <p className="mt-2 min-h-[40px] text-xs leading-relaxed text-slate-400">
                {L('原生 Jetpack Compose + Rust FFI · 自动填充、Passkeys & FIDO CXF (Android 14+)', 'Native Compose + Rust FFI · Autofill, Passkeys & FIDO CXF (Android 14+)')}
              </p>
              <div className="mt-5 flex flex-col gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Google Play (Aster Android)', 'Google Play (Aster Android)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>Google Play</span>
                  <span className="font-mono text-[11px] opacity-80">Android 9+</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Android 官方签名 APK (arm64)', 'Android Signed APK (arm64)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>{L('直接下载 APK', 'Direct APK')}</span>
                  <span className="font-mono text-[11px] opacity-75">arm64</span>
                </Button>
              </div>
            </div>

            <div className="flex flex-col p-6">
              <div className="flex items-center gap-2 text-white">
                <Terminal className="h-4 w-4 text-amber-400" />
                <h3 className="text-base font-bold">CLI (<code>aw</code>)</h3>
              </div>
              <p className="mt-2 min-h-[40px] text-xs leading-relaxed text-slate-400">
                {L('纯 Rust 单二进制 · aw run 零落盘注入 · WSL / Linux', 'Native Rust binary · aw run zero-disk env · WSL / Linux')}
              </p>
              <div className="mt-5 flex flex-col gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  fullWidth
                  onPress={() => setDownloadTarget(L('Aster Warden CLI (Win / macOS / Linux)', 'Aster Warden CLI (Win / macOS / Linux)'))}
                  className="justify-between rounded-md font-semibold"
                >
                  <span>{L('下载 aw 二进制', 'Download aw')}</span>
                  <span className="font-mono text-[11px] opacity-80">x64 / arm64</span>
                </Button>
              </div>
            </div>
          </div>

          <div className="mt-10 flex flex-wrap items-center justify-between gap-4 border-t border-white/[0.08] pt-6 text-xs text-slate-400">
            <span className="font-mono uppercase tracking-wider text-slate-500">
              {L('商店合规与法律协议', 'Store Compliance & Legal')}
            </span>
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 font-medium">
              <a href="/privacy/" className="text-slate-300 transition hover:text-cyan-400">
                {L('隐私政策', 'Privacy Policy')} &rarr;
              </a>
              <a href="/terms/" className="text-slate-300 transition hover:text-cyan-400">
                {L('服务条款 (AGPL-3.0)', 'Terms of Service (AGPL-3.0)')} &rarr;
              </a>
              <a href="/security/" className="text-slate-300 transition hover:text-cyan-400">
                {L('安全架构', 'Security Architecture')} &rarr;
              </a>
              <a href="/data-deletion/" className="text-slate-300 transition hover:text-cyan-400">
                {L('账号与数据删除', 'Data Deletion')} &rarr;
              </a>
            </div>
          </div>
        </div>
      </section>

      <DownloadDialog targetLabel={downloadTarget} onClose={() => setDownloadTarget(null)} />
    </>
  );
};
