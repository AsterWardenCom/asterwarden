import React, { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import { useI18n } from '../i18n';

interface AwCommand {
  name: string;
  zh: string;
  en: string;
  example: string;
  output: string;
}

/**
 * Exact real commands from `crates/cli/src/main.rs` (`aw --help`)
 */
const AW_COMMANDS: AwCommand[] = [
  {
    name: 'status',
    zh: '查看当前账号与桌面端 IPC 联动状态',
    en: 'Show active account & Desktop Engine IPC link status',
    example: 'aw status',
    output: '✓ Connected to asterwarden-engine via loopback IPC (<2ms)\n  Account: alex@acme.dev (Vaultwarden 1.38.0 · Encryption V2)\n  Status:  Unlocked · 1,067 items synced',
  },
  {
    name: 'login',
    zh: '登录 Bitwarden Cloud (US/EU) 或自托管 Vaultwarden',
    en: 'Sign in to Bitwarden Cloud (US/EU) or self-hosted Vaultwarden',
    example: 'aw login --server https://vault.acme.dev --email alex@acme.dev',
    output: 'Prelogin KDF: Argon2id (m=64MiB, t=3, p=4) · Encryption V2\n✓ Signed in & synced 1,067 items.',
  },
  {
    name: 'sync',
    zh: '同步最新密码库与组织集合',
    en: 'Sync latest vault items, folders & organization collections',
    example: 'aw sync',
    output: '✓ Synced in 148ms (revision 2026-12-27T12:20:00Z)',
  },
  {
    name: 'list',
    zh: '搜索并列出条目（支持 --template 按模板过滤）',
    en: 'Search & list items (supports --template filtering)',
    example: 'aw list --template database',
    output: 'ID        NAME              TEMPLATE   SUBTITLE\n4b8e21a9  Postgres Primary  database   pg-prod.internal.acme.dev:5432\n9c1f08d2  Redis Cache       database   redis.internal.acme.dev:6379',
  },
  {
    name: 'get',
    zh: '提取单字段（username|password|totp|uri|ssh|env|json|<自定义字段>）',
    en: 'Read field (username|password|totp|uri|ssh|env|json|<custom>)',
    example: 'aw get "Postgres Primary" --field uri',
    output: 'postgresql://app_writer:sK9$vR3!mP8@pg-prod.internal.acme.dev:5432/ledger_prod',
  },
  {
    name: 'run',
    zh: '解析 .env 中 aw://<item>/<field> 并直接注入子进程内存（零落盘）',
    en: 'Resolve aw://<item>/<field> in .env directly into process RAM',
    example: 'aw run --env-file .env -- npm run deploy',
    output: '✓ Resolved 3 secret references in memory (0 bytes written to disk)\n> Deploying production build...',
  },
  {
    name: 'wallet',
    zh: '本地生成标准 BIP-39 加密货币钱包（EVM / Solana / Bitcoin）',
    en: 'Generate offline BIP-39 crypto wallet (evm | sol | btc)',
    example: 'aw wallet --chain evm --words 24',
    output: 'Chain:   Ethereum / EVM (m/44\'/60\'/0\'/0/0)\nAddress: 0x71C7656EC7ab88b098defB751B7401B5f6d8976F\nSeed:    [24-word BIP-39 mnemonic generated offline]',
  },
  {
    name: 'totp',
    zh: '生成指定账号的实时 TOTP 两步验证码',
    en: 'Compute live RFC 6238 TOTP code for an item',
    example: 'aw totp "GitHub"',
    output: '482917  (valid for 23s)',
  },
  {
    name: 'gen',
    zh: '生成高强度随机密码 / 易记短语 / PIN',
    en: 'Generate CSPRNG password, EFF passphrase, or PIN',
    example: 'aw gen --length 24',
    output: 'vK8pQ#mX4rT!nZ9wB2@L5cH7  (157 bits)',
  },
  {
    name: 'send',
    zh: 'Send 加密分享管理（列出 / 创建 / 删除）',
    en: 'Manage encrypted Sends (list / create / delete)',
    example: 'aw send create --name "Deploy Token" --text "tok_live_..." --hours 24',
    output: '✓ Created encrypted Send (key stays in URL fragment):\n  https://vault.acme.dev/#/send/a9f3.../k8mX...',
  },
  {
    name: 'create',
    zh: '创建新登录条目（与桌面端 IPC 实时联动）',
    en: 'Create a new login item (syncs live with Desktop IPC)',
    example: 'aw create --name "Staging API" --username admin --uri https://stg.acme.dev',
    output: '✓ Created item 8d2a9f10 (encrypted locally & synced)',
  },
  {
    name: 'edit',
    zh: '编辑已有条目（自动保留 Bitwarden 密码历史）',
    en: 'Edit an existing item (preserves Bitwarden password history)',
    example: 'aw edit "Staging API" --password "$(aw gen --length 20)"',
    output: '✓ Updated item 8d2a9f10 (previous password archived in history)',
  },
  {
    name: 'delete',
    zh: '移入回收站（加 --permanent 彻底删除）',
    en: 'Move item to trash (or --permanent to purge)',
    example: 'aw delete 8d2a9f10',
    output: '✓ Moved 8d2a9f10 to Trash',
  },
  {
    name: 'restore',
    zh: '从回收站恢复条目',
    en: 'Restore a trashed item',
    example: 'aw restore 8d2a9f10',
    output: '✓ Restored 8d2a9f10 to vault',
  },
  {
    name: 'folder',
    zh: '文件夹管理 (list / create / rename / delete)',
    en: 'Manage vault folders (list / create / rename / delete)',
    example: 'aw folder list',
    output: 'f102a4  Engineering\nf930c1  Web3',
  },
  {
    name: 'attachment',
    zh: '下载并本地解密条目加密附件',
    en: 'Download & locally decrypt encrypted item attachment',
    example: 'aw attachment item-github att-1 --out ./recovery.txt',
    output: '✓ Decrypted & saved ./recovery.txt (1.2 KB)',
  },
  {
    name: 'export',
    zh: '导出密码库（支持 json / csv / encrypted_json）',
    en: 'Export vault (json / csv / encrypted_json)',
    example: 'aw export --format encrypted_json --out backup.json',
    output: '✓ Exported 1,067 items to password-encrypted backup.json',
  },
  {
    name: 'serve',
    zh: '启动兼容 Bitwarden 的本地 REST HTTP API 服务',
    en: 'Start Bitwarden-compatible local REST API (127.0.0.1)',
    example: 'aw serve --hostname 127.0.0.1 --port 8087',
    output: 'Listening on http://127.0.0.1:8087 (local loopback only)',
  },
  {
    name: 'lock',
    zh: '立即锁定桌面端与本地引擎并清零内存密钥',
    en: 'Immediately lock vault & zeroize all in-memory keys',
    example: 'aw lock',
    output: '✓ Vault locked & session keys zeroized.',
  },
];

export const CliHelpTerminal: React.FC = () => {
  const { L } = useI18n();
  const [selected, setSelected] = useState<AwCommand>(AW_COMMANDS[5]); // default to `run`
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(selected.example);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="grid grid-cols-1 border border-white/10 bg-[#050810] lg:grid-cols-12">
      {/* Left 7 cols: Authentic `aw --help` Interactive Command Table */}
      <div className="border-b border-white/10 lg:col-span-7 lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between border-b border-white/10 bg-white/[0.02] px-4 py-2.5 font-mono text-xs text-slate-400">
          <div className="flex items-center gap-2">
            <Terminal className="h-3.5 w-3.5 text-cyan-400" />
            <span>$ aw --help</span>
          </div>
          <span className="text-[11px] text-slate-500">
            {L('点击任意命令查看用法', 'Click any command to inspect')}
          </span>
        </div>

        <div className="max-h-[420px] overflow-y-auto px-3 py-3 font-mono text-xs">
          <div className="mb-2 px-2 text-[11px] text-slate-500">
            Usage: <span className="text-slate-200">aw [OPTIONS] &lt;COMMAND&gt;</span>
          </div>
          <div className="space-y-0.5">
            {AW_COMMANDS.map((cmd) => {
              const active = selected.name === cmd.name;
              return (
                <button
                  key={cmd.name}
                  type="button"
                  onClick={() => setSelected(cmd)}
                  className={`flex w-full cursor-pointer items-baseline gap-3 px-2.5 py-1.5 text-left transition ${
                    active
                      ? 'bg-blue-600/20 text-white'
                      : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                  }`}
                >
                  <span
                    className={`w-24 shrink-0 font-bold ${
                      active ? 'text-cyan-300' : 'text-blue-400'
                    }`}
                  >
                    {cmd.name}
                  </span>
                  <span className="truncate text-[11.5px]">{L(cmd.zh, cmd.en)}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Right 5 cols: Live Command Inspector & Copyable Example */}
      <div className="flex flex-col bg-[#03060c] lg:col-span-5">
        <div className="flex items-center justify-between border-b border-white/10 bg-white/[0.02] px-4 py-2.5">
          <span className="font-mono text-xs font-bold text-cyan-300">
            aw {selected.name}
          </span>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex cursor-pointer items-center gap-1.5 border border-white/10 bg-white/[0.04] px-2.5 py-1 font-mono text-[11px] text-slate-300 transition hover:border-white/25 hover:text-white"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span className="text-emerald-300">{L('已复制', 'Copied')}</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>{L('复制命令', 'Copy')}</span>
              </>
            )}
          </button>
        </div>

        <div className="flex flex-1 flex-col p-5">
          <p className="text-sm leading-relaxed text-slate-300">
            {L(selected.zh, selected.en)}
          </p>

          <div className="mt-4 border border-white/10 bg-black/70 p-3.5 font-mono text-xs text-slate-100">
            <div className="text-[10px] tracking-wider text-slate-500 uppercase">COMMAND</div>
            <div className="mt-1.5 break-all text-cyan-300">$ {selected.example}</div>
          </div>

          <div className="mt-3 flex-1 border border-white/10 bg-black/50 p-3.5 font-mono text-xs leading-relaxed text-emerald-300/90">
            <div className="mb-1.5 text-[10px] tracking-wider text-slate-500 uppercase">OUTPUT</div>
            <pre className="whitespace-pre-wrap">{selected.output}</pre>
          </div>

          <div className="mt-4 border-t border-white/[0.08] pt-3 font-mono text-[11px] text-slate-500">
            {L(
              '桌面端已解锁时通过本地 IPC 自动免密调用（<2ms）；无桌面环境也可在 Linux / WSL 独立运行。',
              'Automatically reuses unlocked Desktop IPC (<2ms); also runs standalone in headless Linux / WSL.'
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
