import React from 'react';
import { Chip } from '@heroui/react';
import { Chrome, Monitor, Smartphone, Terminal } from 'lucide-react';
import { useI18n } from '../i18n';
import { CliHelpTerminal } from '../components/CliHelpTerminal';
import { CodeBlock } from '../components/CodeBlock';

export const GuidesPage: React.FC = () => {
  const { L } = useI18n();

  return (
    <>
      {/* Full-width Architectural Page Header */}
      <section className="relative overflow-hidden border-b border-white/[0.08] bg-[#030509] py-16">
        <div
          aria-hidden="true"
          className="arch-grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_75%_80%_at_50%_0%,#000_35%,transparent_100%)]"
        />
        <div className="relative z-10 mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <Chip size="sm" variant="soft" color="accent" className="font-mono text-[11px] font-bold">
              {L('开源免费 · 全平台指南', 'Open Source · Practical Guides')}
            </Chip>
            <Chip size="sm" variant="soft" color="success" className="font-mono text-[11px] font-bold">
              Bitwarden &amp; Vaultwarden V1 / V2
            </Chip>
          </div>
          <h1 className="max-w-3xl text-3xl font-extrabold tracking-tight text-white sm:text-5xl">
            {L('CLI、OpenSSH Agent 与跨端使用指南', 'aw CLI, OpenSSH Agent & Platform Guides')}
          </h1>
          <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-400">
            {L(
              '涵盖 aw 全部 19 个子命令、内置 OpenSSH Agent、Argon2id 生成器、多格式数据迁移、Send、组织集合与浏览器 Passkey 配置。',
              'Real commands for all 19 aw CLI subcommands, built-in OpenSSH Agent, Argon2id generator, multi-format portability, Send, Organizations, and browser Passkeys.'
            )}
          </p>
        </div>
      </section>

      {/* 1. Interactive `aw --help` Terminal */}
      <section className="border-b border-white/[0.08] bg-[#04070f] py-16">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-6 flex items-center gap-2.5">
            <Terminal className="h-5 w-5 text-amber-400" />
            <h2 className="text-2xl font-bold text-white">
              {L('1. 交互式 aw --help 命令手册', '1. Interactive aw --help Reference')}
            </h2>
          </div>
          <CliHelpTerminal />
        </div>
      </section>

      {/* 2. Desktop & OpenSSH Agent */}
      <section className="border-b border-white/[0.08] bg-[#030509] py-16">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-6 flex items-center gap-2.5">
            <Monitor className="h-5 w-5 text-blue-400" />
            <h2 className="text-2xl font-bold text-white">
              {L('2. 桌面端与内置 OpenSSH Agent', '2. Desktop & Built-In OpenSSH Agent')}
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <CodeBlock
              title="OpenSSH Agent Setup"
              code={`# 1. ${L('桌面端「设置 → SSH Agent」开启代理并新建/导入 Ed25519 密钥', 'Enable SSH Agent in Desktop Settings & add an Ed25519 key')}

# 2. macOS / Linux / WSL:
export SSH_AUTH_SOCK="$HOME/.asterwarden/ssh-agent.sock"

# 3. Windows (${L('自动监听标准 OpenSSH 命名管道', 'listens on native OpenSSH pipe')}):
ssh-add -L
ssh -T git@github.com`}
            />

            <div className="border border-white/10 bg-[#060a14] p-6">
              <h3 className="font-mono text-xs font-bold tracking-wider text-cyan-400 uppercase">
                {L('桌面端核心能力', 'Desktop Highlights')}
              </h3>
              <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-300">
                <li>
                  <strong className="text-white">Quick Access: </strong>
                  {L('全局快捷键 Ctrl/⌘ + Shift + Space 秒级搜索与复制。', 'Press Ctrl/⌘ + Shift + Space anywhere for instant fuzzy search.')}
                </li>
                <li>
                  <strong className="text-white">Argon2id PHC: </strong>
                  {L('可视化配置内存 (m)、迭代 (t)、并行度 (p)、哈希与盐值长度并一键复制。', 'Configure m, t, p, hash & salt lengths visually and copy standard PHC strings.')}
                </li>
                <li>
                  <strong className="text-white">{L('多格式无损迁移：', 'Multi-Format Portability: ')}</strong>
                  {L('支持 Bitwarden 加密/明文 JSON、1Password (.1pux / CSV)、Bitwarden CSV 与 Chrome CSV 导入导出。', 'Import/export via Bitwarden encrypted/plain JSON, 1Password (.1pux / CSV), Bitwarden CSV, and Chrome CSV.')}
                </li>
                <li>
                  <strong className="text-white">{L('组织与加密 Send：', 'Organizations & Send: ')}</strong>
                  {L('多级嵌套集合树 + 新建直接归属组织 + 文本与文件加密 Send。', 'Collapsible nested collections, direct org creation, and encrypted Text/File Send.')}
                </li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* 3. Extension, Android & Argon2id */}
      <section className="bg-[#04070f] py-16">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="grid grid-cols-1 divide-y divide-white/[0.08] border border-white/10 bg-[#060a14] md:grid-cols-2 md:divide-x md:divide-y-0">
            <div className="p-8">
              <div className="flex items-center gap-2.5 text-cyan-400">
                <Chrome className="h-4 w-4" />
                <span className="font-mono text-xs font-bold uppercase">Chrome / Edge MV3</span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('浏览器扩展：Passkeys 与生物解锁联动', 'Browser Extension: Passkeys & Biometrics')}
              </h3>
              <ul className="mt-4 list-disc space-y-2.5 pl-5 text-sm leading-relaxed text-slate-300">
                <li>{L('在桌面端「设置 → 浏览器生物解锁配对」填入扩展 ID，即可使用 Windows Hello / Touch ID 一键解锁。', 'Pair your Extension ID in Desktop Settings to unlock via Windows Hello or Touch ID.')}</li>
                <li>{L('在 GitHub 等网站创建或登录 Passkey 时，封闭 Shadow DOM 自动接管并支持保存至已有或新建项目。', 'Closed Shadow DOM handles both Passkey registration and sign-in across existing or new logins.')}</li>
                <li>{L('按 Ctrl/⌘ + Shift + F 按需填充，自动复制 TOTP 并在设定时间后通过 Offscreen 清空剪贴板。', 'Press Ctrl/⌘ + Shift + F for on-demand fill, auto-copied TOTP, and background clipboard clearing.')}</li>
              </ul>
            </div>

            <div className="p-8">
              <div className="flex items-center gap-2.5 text-emerald-400">
                <Smartphone className="h-4 w-4" />
                <span className="font-mono text-xs font-bold uppercase">Android · Compose + Rust FFI</span>
              </div>
              <h3 className="mt-3 text-xl font-bold text-white">
                {L('Android App：系统自动填充与实时同步', 'Android App: System Autofill & Sync')}
              </h3>
              <ul className="mt-4 list-disc space-y-2.5 pl-5 text-sm leading-relaxed text-slate-300">
                <li>{L('进入「设置 → 自动填充」一键设为系统默认密码管理器，在 App 与浏览器中直接填充账号和 Passkey。', 'Enable Aster under Settings → Autofill to fill passwords and Passkeys across all apps and browsers.')}</li>
                <li>{L('登录自动适配 V1 / V2 账户加密协议，前台 SignalR 推送 + 轻量版本号检测及时同步组织与条目。', 'Auto-detects V1/V2 encryption with foreground SignalR push + revision sync for instant updates.')}</li>
                <li>{L('完整支持 10 大模板（含代码签名证书）、自定义模板、Argon2id 生成器、文本/文件 Send，以及 Bitwarden JSON / .1pux / FIDO CXF (Android 14+) 导出。', 'Full support for 10 Smart Templates (including Code Signing), Custom Templates, Argon2id generator, Send, and Bitwarden JSON / .1pux / FIDO CXF (Android 14+) export.')}</li>
              </ul>
            </div>
          </div>

          <div className="mt-8 border border-white/10 bg-[#060a14] p-3">
            <img
              src="/screenshots/desktop-argon2-en.png"
              alt={L('Aster Warden Argon2id PHC 参数生成器界面', 'Aster Warden Argon2id PHC Generator interface')}
              className="block w-full border border-white/[0.08]"
            />
          </div>
        </div>
      </section>
    </>
  );
};
