import React, { useState } from 'react';
import { Button, Chip } from '@heroui/react';
import { ChevronDown } from 'lucide-react';
import { useI18n } from '../i18n';
import {
  GitHubSupportLink,
  GITHUB_ISSUES_URL,
  GITHUB_PULLS_URL,
} from '../components/SiteLayout';

type DocKey = 'privacy' | 'terms' | 'data-deletion' | 'support';

const DOC_NAV: Array<{ key: DocKey; href: string; zh: string; en: string }> = [
  { key: 'privacy', href: '/privacy/', zh: '隐私政策', en: 'Privacy Policy' },
  { key: 'terms', href: '/terms/', zh: '服务条款', en: 'Terms of Service' },
  { key: 'data-deletion', href: '/data-deletion/', zh: '账号与数据删除', en: 'Data Deletion' },
  { key: 'support', href: '/support/', zh: '帮助与常见问题', en: 'Support & FAQ' },
];

/**
 * Crisp Editorial Documentation Layout (Stripe / HeroUI Docs style — zero giant rounded boxes!)
 */
const EditorialDocLayout: React.FC<{
  activeDoc: DocKey;
  kickerZh: string;
  kickerEn: string;
  titleZh: string;
  titleEn: string;
  metaZh: string;
  metaEn: string;
  children: React.ReactNode;
}> = ({ activeDoc, kickerZh, kickerEn, titleZh, titleEn, metaZh, metaEn, children }) => {
  const { L } = useI18n();

  return (
    <>
      <section className="relative overflow-hidden border-b border-white/[0.08] bg-[#030509] py-14">
        <div
          aria-hidden="true"
          className="arch-grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_75%_80%_at_50%_0%,#000_35%,transparent_100%)]"
        />
        <div className="relative z-10 mx-auto max-w-6xl px-5 sm:px-6">
          <Chip size="sm" variant="soft" color="accent" className="mb-3 font-mono text-[11px] font-bold">
            {L(kickerZh, kickerEn)}
          </Chip>
          <h1 className="text-3xl font-extrabold tracking-tight text-white sm:text-4xl">
            {L(titleZh, titleEn)}
          </h1>
          <p className="mt-2 font-mono text-xs text-slate-400">
            {L(metaZh, metaEn)}
          </p>
        </div>
      </section>

      <section className="bg-[#04070f]">
        <div className="mx-auto grid max-w-6xl grid-cols-1 px-5 sm:px-6 lg:grid-cols-12">
          {/* Left Sticky Sidebar Navigation */}
          <aside className="border-b border-white/[0.08] py-6 lg:col-span-3 lg:border-r lg:border-b-0 lg:py-12 lg:pr-8">
            <div className="lg:sticky lg:top-24">
              <div className="mb-3 font-mono text-[11px] font-bold tracking-wider text-slate-500 uppercase">
                {L('合规与帮助文档', 'Documentation')}
              </div>
              <nav aria-label="Documentation" className="flex flex-wrap gap-1 lg:flex-col">
                {DOC_NAV.map((item) => {
                  const active = item.key === activeDoc;
                  return (
                    <a
                      key={item.key}
                      href={item.href}
                      className={`border-l-2 px-3 py-2 text-sm font-medium transition ${
                        active
                          ? 'border-blue-500 bg-blue-500/10 text-white'
                          : 'border-transparent text-slate-400 hover:border-white/20 hover:text-slate-200'
                      }`}
                    >
                      {L(item.zh, item.en)}
                    </a>
                  );
                })}
                <a
                  href="/security/"
                  className="border-l-2 border-transparent px-3 py-2 text-sm font-medium text-slate-400 transition hover:border-white/20 hover:text-slate-200"
                >
                  {L('安全架构规范', 'Security Architecture')}
                </a>
              </nav>
            </div>
          </aside>

          {/* Right Editorial Prose Column */}
          <article className="py-10 lg:col-span-9 lg:py-12 lg:pl-12">
            <div className="max-w-3xl space-y-6 text-sm leading-relaxed text-slate-300 [&_code]:border [&_code]:border-white/10 [&_code]:bg-white/[0.04] [&_code]:px-1.5 [&_code]:py-0.5 [&_code]:text-xs [&_code]:text-cyan-300 [&_h2]:mt-10 [&_h2]:border-t [&_h2]:border-white/[0.08] [&_h2]:pt-8 [&_h2]:text-lg [&_h2]:font-bold [&_h2]:text-white [&_h3]:mt-6 [&_h3]:text-base [&_h3]:font-semibold [&_h3]:text-slate-100 [&_ol]:list-decimal [&_ol]:space-y-2 [&_ol]:pl-5 [&_strong]:text-white [&_ul]:list-disc [&_ul]:space-y-2.5 [&_ul]:pl-5">
              {children}
            </div>
          </article>
        </div>
      </section>
    </>
  );
};

export const PrivacyPage: React.FC = () => {
  const { L } = useI18n();

  return (
    <EditorialDocLayout
      activeDoc="privacy"
      kickerZh="商店合规 · 隐私说明"
      kickerEn="Store Compliance · Privacy"
      titleZh="隐私政策"
      titleEn="Privacy Policy"
      metaZh="生效日期：2026 年 12 月 27 日 · 适用范围：浏览器扩展、Android、桌面端与 CLI"
      metaEn="Effective: December 27, 2026 · Applies to: Browser Extension, Android, Desktop & CLI"
    >
      <p>
        {L(
          'Aster Warden 是一款开源、兼容 Bitwarden 云端与自托管 Vaultwarden 协议的密码与通行密钥管理器。本政策说明各端应用处理的数据范围、加密与隔离保护方式，以及各平台权限的具体用途。',
          'Aster Warden is an open-source password and passkey manager compatible with Bitwarden Cloud and self-hosted Vaultwarden. This policy details what data the clients handle, how local encryption and isolation protect it, and why each platform permission is requested.',
        )}
      </p>

      <h2>{L('1. 本地加解密与数据边界', '1. Local Cryptography & Data Boundaries')}</h2>
      <ul>
        <li>
          <strong>{L('仅在本地加解密：', 'Local Encryption Only: ')}</strong>
          {L(
            '所有密码库条目（登录凭据、Passkeys、TOTP 密钥、支付卡、身份信息、安全笔记、SSH 密钥、扩展模板、自定义字段、组织集合与文件附件）均仅在本地设备通过 Bitwarden V1 或 V2 协议完成加解密。',
            'All vault records—logins, passkeys (FIDO2/WebAuthn), TOTP secrets, cards, identities, secure notes, SSH keys, templates, custom fields, organization collections, and attachments—are encrypted and decrypted strictly on your device using Bitwarden V1 or V2 cryptography.',
          )}
        </li>
        <li>
          <strong>{L('开发者无法访问明文：', 'No Access to Secrets: ')}</strong>
          {L(
            'Aster Warden 不运营中心化用户数据服务器，无法接收、存储或解密你的主密码、加密密钥或任何明文内容。',
            'Aster Warden hosts no central vault servers and never receives, stores, or can decrypt your Master Password, keys, or plaintext items.',
          )}
        </li>
        <li>
          <strong>{L('无统计与广告 SDK：', 'No Analytics or Ad SDKs: ')}</strong>
          {L(
            '各端应用不含广告 SDK、行为分析埋点或第三方崩溃追踪器。',
            'Applications contain no advertising SDKs, behavioral analytics, or third-party crash trackers.',
          )}
        </li>
      </ul>

      <h2>{L('2. 数据处理与本地存储', '2. Data Handling & Local Storage')}</h2>
      <ul>
        <li>
          <strong>{L('服务端直连同步：', 'Direct Server Sync: ')}</strong>
          {L(
            '客户端仅直接与你选择的 Bitwarden Cloud（bitwarden.com / bitwarden.eu）或自托管 Vaultwarden 服务器通信，传输账号认证令牌与端到端加密密文。',
            'Clients connect directly to Bitwarden Cloud (bitwarden.com / bitwarden.eu) or your self-hosted Vaultwarden server to sync authentication tokens and end-to-end encrypted ciphertext.',
          )}
        </li>
        <li>
          <strong>{L('密文缓存与内存清零：', 'Ciphertext Cache & RAM Hygiene: ')}</strong>
          {L(
            '本地仅保存认证密文与非敏感偏好设置；解锁后的密钥仅驻留易失内存（chrome.storage.session 或独立 Rust 进程内存），锁定或退出立即清零。',
            'Only authenticated ciphertext and non-sensitive preferences touch disk; unlocked keys stay in volatile RAM (chrome.storage.session or the isolated Rust engine) and are wiped immediately on lock or exit.',
          )}
        </li>
        <li>
          <strong>{L('自动填充与网站图标：', 'Autofill & Website Favicons: ')}</strong>
          {L(
            '域名或应用包名匹配仅在本地内存执行，绝不记录浏览历史或按键内容。如启用“显示网站图标”（桌面端与各端设置中可随时开关），客户端会向 icons.bitwarden.net（或自托管服务端图标接口）请求对应公开域名图标，内网/保留 IP 与 .onion 等本地地址会被自动过滤，且请求不携带 Cookie 或 Referer。',
            'URL and app package matching runs strictly locally in memory—browsing history and keystrokes are never recorded or uploaded. When website favicons are enabled (configurable anytime in Settings across Desktop, Extension, and Android), the client requests public domain icons from icons.bitwarden.net (or your self-hosted server icon endpoint), automatically excluding RFC1918/private/internal and .onion hosts and omitting cookies and Referer headers.',
          )}
        </li>
        <li>
          <strong>{L('可选网络功能与桌面端更新检查：', 'Optional Network Features & Desktop Update Checks: ')}</strong>
          {L(
            '除密码库同步外，仅存在三类明确可控的外部请求：(1) 桌面端版本更新检查会定期请求 https://www.asterwarden.com/updates/latest.json（不含任何遥测、设备标识或账号信息，可在「设置 → 自动检查更新」随时关闭；用户确认下载时从 GitHub Releases 获取已签名校验的安装包）；(2) 当你主动触发密码安全体检 / 泄露检查时，仅将密码哈希前 5 位十六进制前缀发送至 Have I Been Pwned（api.pwnedpasswords.com）k-Anonymity 接口，完整密码或完整哈希绝不离开设备；(3) 当你主动配置邮箱别名服务（SimpleLogin、AnonAddy / addy.io、Firefox Relay 或 Fastmail）并点击生成时，仅使用你的令牌向所选服务商 API 发起请求。',
            'Outside vault sync, only three explicit, user-controllable network requests exist: (1) Aster Warden Desktop periodically checks https://www.asterwarden.com/updates/latest.json for updates with zero telemetry, device IDs, or account data (opt-outable anytime in Settings; user-approved installers download from GitHub Releases with Ed25519 + SHA-256 verification); (2) when you run Watchtower breach checks, only the first 5 hex characters (k-Anonymity prefix) of a password SHA-1 hash are sent to Have I Been Pwned (api.pwnedpasswords.com)—full passwords and full hashes never leave your device; (3) when you configure and trigger an email alias provider (SimpleLogin, AnonAddy / addy.io, Firefox Relay, or Fastmail), the client calls that provider API with your API key.',
          )}
        </li>
        <li>
          <strong>{L('生物识别：', 'Biometrics: ')}</strong>
          {L(
            'Windows Hello、macOS Touch ID、Linux Polkit 与 Android BiometricPrompt 均由操作系统安全模块完成，应用不接触原始生物特征数据。',
            'Windows Hello, Touch ID, Polkit, and Android BiometricPrompt execute inside your OS security subsystem; raw biometric data is never accessed.',
          )}
        </li>
      </ul>

      <h2>{L('3. 平台权限清单', '3. Platform Permissions')}</h2>
      <h3>{L('3.1 浏览器扩展（Manifest V3）', '3.1 Browser Extension (Manifest V3)')}</h3>
      <div className="overflow-x-auto border border-white/10 bg-[#050912]">
        <table className="w-full border-collapse text-left text-xs sm:text-sm">
          <thead>
            <tr className="border-b border-white/10 bg-white/[0.03] text-white">
              <th scope="col" className="px-4 py-3 font-mono text-xs uppercase">{L('权限', 'Permission')}</th>
              <th scope="col" className="px-4 py-3 font-mono text-xs uppercase">{L('用途说明', 'Purpose')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.08]">
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>storage</code> / <code>alarms</code></td>
              <td className="px-4 py-3">{L('保存本地密文缓存与偏好设置，在易失内存保管会话密钥，执行自动锁定与剪贴板定时清理。', 'Store encrypted vault cache & preferences, keep session keys in RAM (storage.session), and run auto-lock and clipboard-clear timers.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>activeTab</code> / <code>tabs</code> / <code>scripting</code></td>
              <td className="px-4 py-3">{L('匹配当前标签页网址、执行用户触发的自动填充，以及处理 Passkey 创建/登录与 2FA 流程。', 'Match active tab URLs for credentials, execute user-initiated autofill, and handle Passkey creation/sign-in & 2FA flows.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>clipboardWrite</code> / <code>offscreen</code></td>
              <td className="px-4 py-3">{L('按用户指令复制密码或验证码，并在设定超时后于后台自动清空剪贴板。', 'Copy secrets/TOTP on user action and clear the clipboard in the background after the configured timeout.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>contextMenus</code></td>
              <td className="px-4 py-3">{L('提供右键快捷填充与域名排除菜单。', 'Provide right-click shortcuts for autofill and per-domain exclusion.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>nativeMessaging</code></td>
              <td className="px-4 py-3">{L('可选的本地 IPC 桥接，用于联动桌面端实现系统生物识别解锁与账号切换同步。', 'Optional local IPC bridge with Aster Warden Desktop for OS biometric unlock and active account sync.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>host_permissions</code> {L('（所有网站与可选主机）', '(All URLs & Optional Hosts)')}</td>
              <td className="px-4 py-3">{L('Manifest V3 声明全站 host_permissions 用于在页面加载初期（document_start）本地注入 Passkey 拦截与封闭式 Shadow DOM 自动填充/保存浮层（不收集浏览历史或上传页面内容），以及连接你配置的 Bitwarden/Vaultwarden 服务器、可选邮箱别名服务、HIBP k-Anonymity 泄露检查与图标服务。', 'Manifest V3 declares host_permissions so content scripts can run locally at document_start for Passkey interception and closed Shadow DOM autofill/save overlays (without collecting browsing history or uploading page content), and to connect to your configured Bitwarden/Vaultwarden server, optional email alias APIs, HIBP k-Anonymity checks, and favicons.')}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h3>{L('3.2 Android 客户端', '3.2 Android Application')}</h3>
      <div className="overflow-x-auto border border-white/10 bg-[#050912]">
        <table className="w-full border-collapse text-left text-xs sm:text-sm">
          <thead>
            <tr className="border-b border-white/10 bg-white/[0.03] text-white">
              <th scope="col" className="px-4 py-3 font-mono text-xs uppercase">{L('权限 / 服务', 'Permission / Service')}</th>
              <th scope="col" className="px-4 py-3 font-mono text-xs uppercase">{L('用途说明', 'Purpose')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.08]">
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>INTERNET</code> / <code>ACCESS_NETWORK_STATE</code></td>
              <td className="px-4 py-3">{L('与你选定的 Bitwarden 或 Vaultwarden 服务器直接同步加密数据。', 'Sync encrypted vault data directly with your chosen Bitwarden or Vaultwarden server.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>USE_BIOMETRIC</code></td>
              <td className="px-4 py-3">{L('通过 Android Keystore 与系统生物识别解锁密码库。', 'Unlock your vault via Android Keystore and BiometricPrompt.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap">{L('自动填充服务与 Credential Manager', 'Autofill Service & Credential Manager')}</td>
              <td className="px-4 py-3">{L('在你主动选择后，为其他应用与浏览器填充账号密码及 Passkey。', 'Fill saved credentials and authenticate with Passkeys upon user selection.')}</td>
            </tr>
            <tr>
              <td className="px-4 py-3 whitespace-nowrap"><code>POST_NOTIFICATIONS</code> {L('（可选）', '(Optional)')}</td>
              <td className="px-4 py-3">{L('推送设备登录审批请求与自动复制两步验证码通知。', 'Deliver Login-with-Device approval alerts and auto-copied 2FA code notices.')}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>{L('4. 零数据收集、本地留存与联系', '4. Zero Data Collection, Local Retention & Contact')}</h2>
      <p>
        {L(
          'Aster Warden 不收集、不上传也不持有任何用户数据，你的密码库数据仅存在于你的设备与你自主选择的同步服务器之间。退出登录或卸载应用即可立即清除本机全部密文与密钥，详见 ',
          'Aster Warden collects, uploads, and holds zero user data—your vault data exists strictly between your device and the sync server you choose. Signing out or uninstalling immediately clears all local encrypted data and keys; see ',
        )}
        <a href="/data-deletion/" className="text-cyan-400 underline underline-offset-4">
          {L('账号与数据删除指引', 'Account & Data Deletion')}
        </a>
        {L(
          '。如有隐私疑问或改进建议，欢迎通过 GitHub 提交反馈或代码贡献：',
          '. For privacy questions or improvements, contribute via GitHub: ',
        )}
        <GitHubSupportLink href={GITHUB_ISSUES_URL} labelZh="提交 Issue" labelEn="GitHub Issues" />
        {' · '}
        <GitHubSupportLink href={GITHUB_PULLS_URL} labelZh="提交 PR" labelEn="Pull Requests" />
      </p>
    </EditorialDocLayout>
  );
};

export const TermsPage: React.FC = () => {
  const { isZh } = useI18n();

  return (
    <EditorialDocLayout
      activeDoc="terms"
      kickerZh="开源许可 · AGPL-3.0"
      kickerEn="Open Source · AGPL-3.0 License"
      titleZh="服务条款"
      titleEn="Terms of Service"
      metaZh="生效日期：2026 年 12 月 27 日 · 开源免费许可：GNU AGPL-3.0"
      metaEn="Effective: December 27, 2026 · License: GNU AGPL-3.0"
    >
      {isZh ? (
        <>
          <h2 className="!mt-0 !border-t-0 !pt-0">1. 开源许可与条款接受</h2>
          <p>Aster Warden 是完全开源免费的客户端软件，依据 GNU Affero General Public License v3.0 (AGPL-3.0) 许可证分发。源代码托管于 <a href="https://github.com/AsterWardenCom/asterwarden" target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">GitHub</a>。下载、安装或使用任意客户端，即表示你同意本条款与 <a href="/privacy/" className="text-cyan-400 underline underline-offset-4">隐私政策</a>。</p>
          <h2>2. 独立兼容性声明</h2>
          <p>Aster Warden 独立实现并兼容 Bitwarden 与 Vaultwarden 协议（V1 &amp; V2），与 Bitwarden, Inc. 或 Vaultwarden 项目不存在隶属、赞助或官方背书关系。</p>
          <h2>3. 主密码保管与数据备份</h2>
          <ul>
            <li><strong>主密码不可恢复：</strong>受严格本地加密架构约束，遗忘主密码后 Aster Warden 无法为你找回、重置或解密密码库。</li>
            <li><strong>自主备份：</strong>建议定期使用内置的 Bitwarden 加密 JSON（跨平台无损备份推荐）或 <code>.1pux</code> 导出功能做好离线备份；Android 14+ (API 34+) 设备亦支持 FIDO CXF JSON 导出。</li>
          </ul>
          <h2>4. 免责声明</h2>
          <p>本软件按“现状”提供，不附带任何明示或暗示的担保（包括适销性、特定用途适用性及不侵权担保）。在任何情况下，作者或版权持有人均不对使用本软件产生的直接或间接损失承担责任。</p>
        </>
      ) : (
        <>
          <h2 className="!mt-0 !border-t-0 !pt-0">1. Open-Source License &amp; Acceptance</h2>
          <p>Aster Warden is free, open-source software distributed under the GNU Affero General Public License v3.0 (AGPL-3.0), with full source code available on <a href="https://github.com/AsterWardenCom/asterwarden" target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">GitHub</a>. By downloading or using any client, you agree to these Terms and our <a href="/privacy/" className="text-cyan-400 underline underline-offset-4">Privacy Policy</a>.</p>
          <h2>2. Independent Compatibility Notice</h2>
          <p>Aster Warden independently implements compatibility with the Bitwarden and Vaultwarden protocols (V1 &amp; V2) and is not affiliated with, sponsored by, or endorsed by Bitwarden, Inc. or the Vaultwarden project.</p>
          <h2>3. Master Password &amp; Backups</h2>
          <ul>
            <li><strong>Unrecoverable Master Password:</strong> Because all encryption is performed strictly locally, lost or forgotten Master Passwords cannot be reset or recovered by Aster Warden.</li>
            <li><strong>Backups:</strong> Maintain periodic offline backups using built-in Bitwarden Encrypted JSON (recommended for lossless cross-platform backups) or <code>.1pux</code> export; Android 14+ (API 34+) also supports FIDO CXF JSON export.</li>
          </ul>
          <h2>4. Disclaimer of Warranties</h2>
          <p>THE SOFTWARE IS PROVIDED &quot;AS IS&quot;, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM USE OF THE SOFTWARE.</p>
        </>
      )}
    </EditorialDocLayout>
  );
};

export const DataDeletionPage: React.FC = () => {
  const { isZh } = useI18n();

  return (
    <EditorialDocLayout
      activeDoc="data-deletion"
      kickerZh="数据控制"
      kickerEn="Data Control"
      titleZh="账号与数据删除"
      titleEn="Account & Data Deletion"
      metaZh="更新日期：2026 年 12 月 27 日"
      metaEn="Last Updated: December 27, 2026"
    >
      {isZh ? (
        <>
          <p>Aster Warden 不在自有服务器托管账号或存储密码库数据。你的加密数据仅存在于本地设备以及你选择连接的 Bitwarden Cloud 或自托管 Vaultwarden 服务器。</p>
          <h2>1. 清除本地设备数据</h2>
          <h3>Android 客户端</h3>
          <ol>
            <li>打开 <strong>Aster</strong> &rarr; <strong>设置 &rarr; 账号</strong> &rarr; 点击 <strong>退出登录</strong> 并确认。</li>
            <li>或在系统 <strong>设置 &rarr; 应用 &rarr; Aster &rarr; 存储 &rarr; 清除数据</strong>，或直接卸载应用。</li>
          </ol>
          <h3>Chrome / Edge 浏览器扩展</h3>
          <ol>
            <li>打开扩展进入 <strong>设置 &rarr; 账号</strong>，点击 <strong>退出登录</strong> 立即清空 <code>chrome.storage.local</code> 与 <code>chrome.storage.session</code>。</li>
            <li>或从浏览器扩展管理页直接移除扩展。</li>
          </ol>
          <h3>桌面端与 CLI</h3>
          <ol>
            <li>点击左下角账号区域选择 <strong>退出登录</strong>，立即清除本地加密 SQLite 数据库与系统生物识别密钥。</li>
            <li>如需彻底移除配置目录，可删除 <code>%APPDATA%\AsterWarden</code>（Windows）、<code>~/Library/Application Support/AsterWarden</code>（macOS）或 <code>~/.config/asterwarden</code>（Linux）。</li>
          </ol>
          <h2>2. 永久注销服务端账号</h2>
          <ul>
            <li><strong>Bitwarden Cloud (US/EU)：</strong>登录官方 Web Vault &rarr; <strong>Account Settings &rarr; Danger Zone &rarr; Delete Account</strong>。</li>
            <li><strong>自托管 Vaultwarden：</strong>登录你的网页版密码库 &rarr; <strong>账号设置 &rarr; 删除账号</strong>，或联系管理员。</li>
          </ul>
          <p>Aster Warden 不提供邮件客服，也不会留存任何邮件沟通记录。如有疑问或改进建议，欢迎前往 <a href={GITHUB_ISSUES_URL} target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">GitHub Issues</a> 或提交 <a href={GITHUB_PULLS_URL} target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">Pull Request</a>。</p>
        </>
      ) : (
        <>
          <p>Aster Warden hosts no user accounts or vault servers of its own. Your encrypted data resides strictly on your local devices and your chosen Bitwarden Cloud or self-hosted Vaultwarden server.</p>
          <h2>1. Erase Local Data on Your Devices</h2>
          <h3>Android</h3>
          <ol>
            <li>Open <strong>Aster</strong> &rarr; <strong>Settings &rarr; Account</strong> &rarr; <strong>Sign Out</strong> to purge local ciphertext, tokens, and Android Keystore keys immediately.</li>
            <li>Alternatively, clear app storage in Android Settings or uninstall the app.</li>
          </ol>
          <h3>Chrome &amp; Edge Extension</h3>
          <ol>
            <li>Open the popup &rarr; <strong>Settings &rarr; Account</strong> &rarr; <strong>Sign Out</strong> to wipe <code>chrome.storage.local</code> and <code>chrome.storage.session</code>.</li>
            <li>Alternatively, remove the extension from your browser.</li>
          </ol>
          <h3>Desktop &amp; CLI</h3>
          <ol>
            <li>Click your account profile in the lower-left sidebar and choose <strong>Sign Out</strong> to purge the local encrypted SQLite database and OS biometric key.</li>
            <li>To delete all local config directories, remove <code>%APPDATA%\AsterWarden</code> (Windows), <code>~/Library/Application Support/AsterWarden</code> (macOS), or <code>~/.config/asterwarden</code> (Linux).</li>
          </ol>
          <h2>2. Permanently Delete Your Sync Server Account</h2>
          <ul>
            <li><strong>Bitwarden Cloud (US/EU):</strong> Sign in at your Bitwarden Web Vault &rarr; <strong>Account Settings &rarr; Danger Zone &rarr; Delete Account</strong>.</li>
            <li><strong>Self-Hosted Vaultwarden:</strong> Open your server Web Vault &rarr; <strong>Account Settings &rarr; Delete Account</strong>, or contact your server administrator.</li>
          </ul>
          <p>Aster Warden does not operate a support email inbox and retains no email correspondence. If you have questions or suggestions, please open a <a href={GITHUB_ISSUES_URL} target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">GitHub Issue</a> or <a href={GITHUB_PULLS_URL} target="_blank" rel="noopener noreferrer" className="text-cyan-400 underline underline-offset-4">Pull Request</a>.</p>
        </>
      )}
    </EditorialDocLayout>
  );
};

export const SupportPage: React.FC = () => {
  const { isZh, L } = useI18n();
  const [openIdx, setOpenIdx] = useState<number>(0);

  const faqs = isZh
    ? [
        ['如何连接自托管的 Vaultwarden 服务器？是否同时支持 V1 和 V2？', '在登录页选择「自托管」，输入 HTTPS 根地址（例如 https://vault.example.com）。客户端会自动检测服务器版本及 Account Encryption V1 / V2 协议，无需任何手工切换。'],
        ['扩展模板和自定义模板会破坏 Bitwarden 官方数据结构吗？', '完全不会。10 种内置模板（加密钱包、API 密钥、数据库、服务器、.env 等）与自定义模板底层均映射为标准 Bitwarden 安全笔记 (type: 2) 与加密自定义字段，在官方网页版与 App 中均可无损查看。'],
        ['浏览器扩展如何创建和登录 Passkey？', '在 GitHub、Cloudflare 等网站添加或登录 Passkey 时，封闭 Shadow DOM 卡片会自动激活：可将新 Passkey 保存到已有或新建项目，锁定态解锁后自动衔接，也可随时回退 Windows Hello 或硬件密钥。'],
        ['如何在浏览器插件里使用 Windows Hello / Touch ID？', '先登录 Aster Warden 桌面端并开启生物解锁，再将 Chrome / Edge 扩展 ID 填入桌面端「设置 → 浏览器生物解锁配对」即可完成桥接。'],
        ['如何迁移数据？支持 FIDO CXP 吗？', '系统级 FIDO CXP (Credential Exchange Protocol) 依赖操作系统支持，目前并非所有系统都支持。Aster Warden 桌面端与 Android 端均支持 Bitwarden 加密/明文 JSON、1Password (.1pux / CSV)、Bitwarden CSV 与 Chrome CSV 跨平台迁移；在 Android 14+ (API 34+) 上额外支持 FIDO CXF (Credential Exchange Format) JSON 导入导出。跨平台无损备份（含密码历史）推荐使用 Bitwarden 加密 JSON。'],
      ]
    : [
        ['How do I connect a self-hosted Vaultwarden server? Are V1 and V2 both supported?', 'Select Self-Hosted on Sign-In and enter your HTTPS base URL (e.g. https://vault.example.com). Server version and Account Encryption V1/V2 are detected automatically.'],
        ['Do Smart Templates or Custom Templates break official Bitwarden structure?', 'Never. All 10 built-in templates and synced Custom Templates store data as standard Bitwarden SecureNotes (type: 2) with encrypted custom fields—100% readable in official Bitwarden Web and Apps.'],
        ['How do Passkey creation and sign-in work in the browser extension?', 'When a site requests Add a passkey or Passkey login, a closed Shadow DOM overlay lets you save to an existing or new login, auto-unlock if locked, or fall back to Windows Hello / hardware keys anytime.'],
        ['How do I enable Windows Hello / Touch ID in the browser extension?', 'Sign in to Aster Warden Desktop, enable Biometric Unlock, and paste your Chrome/Edge Extension ID under Browser Biometric Pairing.'],
        ['How do I migrate my vault? Is FIDO CXP supported?', 'OS-level FIDO CXP (Credential Exchange Protocol) depends on operating system support and is not available on all platforms. Across Desktop and Android, Aster Warden supports Bitwarden Encrypted/Plain JSON, 1Password (.1pux / CSV), Bitwarden CSV, and Chrome CSV. On Android 14+ (API 34+), Aster Warden additionally supports FIDO CXF (Credential Exchange Format) JSON import/export. For lossless cross-platform backups including password history, Bitwarden Encrypted JSON is recommended.'],
      ];

  return (
    <EditorialDocLayout
      activeDoc="support"
      kickerZh="帮助中心"
      kickerEn="Help Center"
      titleZh="帮助与常见问题"
      titleEn="Support & FAQ"
      metaZh="Bitwarden / Vaultwarden 接入、Passkeys、模板与全平台排障"
      metaEn="Bitwarden / Vaultwarden setup, Passkeys, Templates & troubleshooting"
    >
      <div className="divide-y divide-white/[0.08] border-y border-white/[0.08]">
        {faqs.map(([q, a], idx) => {
          const open = openIdx === idx;
          return (
            <div key={q}>
              <button
                type="button"
                onClick={() => setOpenIdx(open ? -1 : idx)}
                aria-expanded={open}
                className="flex w-full cursor-pointer items-center justify-between gap-4 py-4 text-left text-sm font-semibold text-white transition hover:text-cyan-300"
              >
                <span>{q}</span>
                <ChevronDown
                  className={`h-4 w-4 shrink-0 text-slate-400 transition-transform duration-200 ${
                    open ? 'rotate-180 text-cyan-400' : ''
                  }`}
                />
              </button>
              {open && (
                <p className="pb-5 text-sm leading-relaxed text-slate-400">{a}</p>
              )}
            </div>
          );
        })}
      </div>

      <div className="pt-4 text-sm text-slate-400">
        {L(
          '仍需进一步帮助或有改进建议？欢迎前往 GitHub 提交 Issue 或 PR（请附上平台与版本号）：',
          'Still need help or want to contribute a fix? Open a GitHub Issue or Pull Request with your platform and app version: ',
        )}
        <GitHubSupportLink href={GITHUB_ISSUES_URL} labelZh="提交 Issue" labelEn="GitHub Issues" />
        {' · '}
        <GitHubSupportLink href={GITHUB_PULLS_URL} labelZh="提交 PR" labelEn="Pull Requests" />
      </div>
    </EditorialDocLayout>
  );
};

export const NotFoundPage: React.FC = () => {
  const { L } = useI18n();
  return (
    <div className="mx-auto max-w-lg px-5 py-28 text-center">
      <div className="border border-white/10 bg-[#060a14] p-10">
        <span className="font-mono text-xs font-bold tracking-widest text-blue-400 uppercase">
          ERROR 404
        </span>
        <h1 className="mt-3 text-2xl font-extrabold text-white">{L('页面不存在', 'Page Not Found')}</h1>
        <p className="mt-2 text-sm text-slate-400">
          {L('你访问的页面不存在或已移动。', 'The page you requested could not be found.')}
        </p>
        <div className="mt-6 flex justify-center gap-3">
          <a href="/">
            <Button variant="primary" size="sm" className="rounded-md font-semibold">
              {L('返回首页', 'Back to Home')}
            </Button>
          </a>
          <a href="/features/">
            <Button variant="secondary" size="sm" className="rounded-md font-semibold">
              {L('使用指南', 'Guides')}
            </Button>
          </a>
        </div>
      </div>
    </div>
  );
};
