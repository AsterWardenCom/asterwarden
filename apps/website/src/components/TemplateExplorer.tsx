import React, { useState } from 'react';
import {
  BadgeCheck,
  CheckCircle2,
  CreditCard,
  Database,
  Eye,
  EyeOff,
  FileCode2,
  FileKey2,
  IdCard,
  KeyRound,
  Landmark,
  Server,
  ShieldCheck,
  Sparkles,
  Wallet,
  Wifi,
} from 'lucide-react';
import { useI18n } from '../i18n';

interface TemplateFieldPreview {
  name: string;
  labelZh: string;
  labelEn: string;
  value: string;
  hidden?: boolean;
}

interface TemplateDemo {
  id: string;
  zh: string;
  en: string;
  accent: string;
  itemNameZh: string;
  itemNameEn: string;
  icon: React.ComponentType<{ className?: string }>;
  highlightZh?: string;
  highlightEn?: string;
  fields: TemplateFieldPreview[];
  isCustomDef?: boolean;
}

const TEMPLATES: TemplateDemo[] = [
  {
    id: 'crypto_wallet',
    zh: '加密钱包',
    en: 'Crypto Wallet',
    accent: '#f59e0b',
    itemNameZh: '主网国库钱包 (EVM)',
    itemNameEn: 'Mainnet Treasury (EVM)',
    icon: Wallet,
    highlightZh: '内置标准 BIP-39 离线钱包生成器（EVM / Solana / Bitcoin）',
    highlightEn: 'Built-in offline BIP-39 wallet generator (EVM / Solana / Bitcoin)',
    fields: [
      { name: 'Network', labelZh: '区块链网络', labelEn: 'Network', value: 'EVM (Ethereum / L2)' },
      { name: 'Address', labelZh: '钱包地址', labelEn: 'Wallet Address', value: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F' },
      { name: 'Derivation Path', labelZh: '派生路径', labelEn: 'Derivation Path', value: "m/44'/60'/0'/0/0" },
      { name: 'Seed Phrase', labelZh: '助记词 (12/24 词)', labelEn: 'Seed Phrase', value: 'witch collapse practice feed shame open despair creek road again ice least', hidden: true },
      { name: 'Private Key', labelZh: '私钥', labelEn: 'Private Key', value: '0x4c0883a69102937d6231471b5dbb6204fe512961', hidden: true },
    ],
  },
  {
    id: 'api_key',
    zh: 'API 密钥',
    en: 'API Credential',
    accent: '#3b82f6',
    itemNameZh: 'OpenAI Production Key',
    itemNameEn: 'OpenAI Production Key',
    icon: KeyRound,
    highlightZh: '支持 `aw run` 直接通过环境变量名注入进程内存',
    highlightEn: 'Inject directly via `aw run` using its Env Var Name',
    fields: [
      { name: 'Provider', labelZh: '服务商', labelEn: 'Provider', value: 'OpenAI' },
      { name: 'Endpoint', labelZh: 'API 地址', labelEn: 'Endpoint URL', value: 'https://api.openai.com/v1' },
      { name: 'Env Var Name', labelZh: '环境变量名', labelEn: 'Env Var Name', value: 'OPENAI_API_KEY' },
      { name: 'Secret Key', labelZh: 'Secret / Token', labelEn: 'Secret / Token', value: 'sk-proj-9kX8vM2pQ4rT7wN1cL6bY5jK3dF0gH2a', hidden: true },
      { name: 'Scope', labelZh: '权限范围', labelEn: 'Scope', value: 'responses:write, models:read' },
    ],
  },
  {
    id: 'database',
    zh: '数据库连接',
    en: 'Database',
    accent: '#10b981',
    itemNameZh: 'Postgres Primary',
    itemNameEn: 'Postgres Primary',
    icon: Database,
    highlightZh: '自动拼装连接字符串：postgresql://app_writer:***@pg-prod.internal:5432/ledger_prod',
    highlightEn: 'Auto-formats connection URI: postgresql://app_writer:***@pg-prod.internal:5432/ledger_prod',
    fields: [
      { name: 'Engine', labelZh: '数据库引擎', labelEn: 'Engine', value: 'PostgreSQL 17' },
      { name: 'Host', labelZh: '主机地址', labelEn: 'Host', value: 'pg-prod.internal.acme.dev' },
      { name: 'Port', labelZh: '端口', labelEn: 'Port', value: '5432' },
      { name: 'Database', labelZh: '数据库名', labelEn: 'Database', value: 'ledger_prod' },
      { name: 'Username', labelZh: '用户名', labelEn: 'Username', value: 'app_writer' },
      { name: 'Password', labelZh: '密码', labelEn: 'Password', value: 'sK9$vR3!mP8#nX2@wQ6z', hidden: true },
    ],
  },
  {
    id: 'server',
    zh: '服务器主机',
    en: 'Server',
    accent: '#06b6d4',
    itemNameZh: 'Tokyo Edge Node 01',
    itemNameEn: 'Tokyo Edge Node 01',
    icon: Server,
    highlightZh: '一键复制 SSH 登录命令：ssh -p 2222 deploy@203.0.113.42',
    highlightEn: 'One-click SSH command: ssh -p 2222 deploy@203.0.113.42',
    fields: [
      { name: 'Hostname / IP', labelZh: '主机 / IP', labelEn: 'Hostname / IP', value: '203.0.113.42' },
      { name: 'SSH Port', labelZh: 'SSH 端口', labelEn: 'SSH Port', value: '2222' },
      { name: 'Username', labelZh: '用户名', labelEn: 'Username', value: 'deploy' },
      { name: 'Password', labelZh: '密码', labelEn: 'Password', value: 'tM4#vP9!kL2$xR8@nQ5w', hidden: true },
      { name: 'Panel URL', labelZh: '管理面板', labelEn: 'Panel URL', value: 'https://panel.acme.dev' },
    ],
  },
  {
    id: 'code_signing',
    zh: '代码签名证书',
    en: 'Code Signing',
    accent: '#f97316',
    itemNameZh: 'Android / iOS 发版签名证书',
    itemNameEn: 'App Release Signing Certificate',
    icon: FileKey2,
    highlightZh: '统一收纳 Android Keystore、Apple .p12/.p8、Windows .pfx 与到期提醒，支持 aw run 注入 CI',
    highlightEn: 'Store Android Keystore, Apple .p12/.p8, Windows .pfx & expiry tracking; inject into CI via aw run',
    fields: [
      { name: 'Platform', labelZh: '平台 / 类型', labelEn: 'Platform / Type', value: 'Android Keystore / Apple (iOS & macOS)' },
      { name: 'App / Team ID', labelZh: '包名 / Bundle / Team ID', labelEn: 'Package / Bundle / Team ID', value: 'com.acme.mobile · TEAM9X2K4P' },
      { name: 'Key Alias / ID', labelZh: '密钥别名 / Key ID', labelEn: 'Key Alias / Key ID', value: 'release-upload-key' },
      { name: 'Store / Cert Password', labelZh: '证书 / Keystore 密码', labelEn: 'Store / Certificate Password', value: 'vR9$kP2!mN7#xQ4@wL8z', hidden: true },
      { name: 'SHA-256 Fingerprint', labelZh: 'SHA-256 指纹', labelEn: 'SHA-256 Fingerprint', value: 'A4:9F:12:8E:3C:...:7B:0D' },
      { name: 'Expires At', labelZh: '证书到期日', labelEn: 'Expires At', value: '2029-12-31' },
    ],
  },
  {
    id: 'env_vars',
    zh: '环境变量 (.env)',
    en: 'Env Vars (.env)',
    accent: '#a855f7',
    itemNameZh: 'Production .env Secrets',
    itemNameEn: 'Production .env Secrets',
    icon: FileCode2,
    highlightZh: '支持整段 .env 安全存储与一键导出 / CLI 内存注入',
    highlightEn: 'Store full .env blocks encrypted and inject directly via CLI',
    fields: [
      { name: 'Project', labelZh: '项目名称', labelEn: 'Project', value: 'aster-api-prod' },
      { name: 'Environment', labelZh: '环境', labelEn: 'Environment', value: 'production' },
      { name: 'Variables', labelZh: '变量内容', labelEn: 'Variables', value: 'JWT_SECRET=9a8f...3c2e\nREDIS_PASS=kL4#vR9!', hidden: true },
    ],
  },
  {
    id: 'recovery_codes',
    zh: '2FA 恢复码',
    en: '2FA Recovery',
    accent: '#22c55e',
    itemNameZh: 'GitHub 2FA 备用恢复码',
    itemNameEn: 'GitHub 2FA Recovery Codes',
    icon: ShieldCheck,
    highlightZh: '自动网格化展示恢复码，支持逐条核销与复制',
    highlightEn: 'Structured recovery code grid with one-click copy per code',
    fields: [
      { name: 'Service', labelZh: '服务名称', labelEn: 'Service', value: 'GitHub' },
      { name: 'Account', labelZh: '关联账号', labelEn: 'Account', value: 'alex@acme.dev' },
      { name: 'Recovery Codes', labelZh: '恢复码列表', labelEn: 'Recovery Codes', value: 'a94f-2c18  7b3e-90d4  41cf-8e2a  d509-1a7c', hidden: true },
    ],
  },
  {
    id: 'wifi',
    zh: 'Wi-Fi 路由器',
    en: 'Wi-Fi / Router',
    accent: '#0ea5e9',
    itemNameZh: 'Studio Mesh 6E',
    itemNameEn: 'Studio Mesh 6E',
    icon: Wifi,
    highlightZh: '自动生成标准 WIFI:T:WPA3 二维码，手机扫码即连',
    highlightEn: 'Generates scannable WIFI:T:WPA3 QR code right in the detail view',
    fields: [
      { name: 'SSID', labelZh: 'Wi-Fi 名称 (SSID)', labelEn: 'Network Name (SSID)', value: 'AcmeStudio-6E' },
      { name: 'Security', labelZh: '加密方式', labelEn: 'Security', value: 'WPA3' },
      { name: 'Wi-Fi Password', labelZh: 'Wi-Fi 密码', labelEn: 'Wi-Fi Password', value: 'Orbit-Solar-9482!', hidden: true },
      { name: 'Admin URL', labelZh: '路由器后台', labelEn: 'Router Admin URL', value: 'https://192.168.1.1' },
    ],
  },
  {
    id: 'software_license',
    zh: '软件许可证',
    en: 'License',
    accent: '#8b5cf6',
    itemNameZh: 'JetBrains All Products',
    itemNameEn: 'JetBrains All Products',
    icon: BadgeCheck,
    fields: [
      { name: 'Software', labelZh: '软件名称', labelEn: 'Software', value: 'JetBrains Toolbox' },
      { name: 'Version', labelZh: '版本 / 套餐', labelEn: 'Version / Plan', value: 'All Products Pack' },
      { name: 'License Key', labelZh: '激活码', labelEn: 'License Key', value: 'JB94-K28X-M73Q-P10V-992A', hidden: true },
      { name: 'Expires At', labelZh: '到期日期', labelEn: 'Expires At', value: '2027-12-31' },
    ],
  },
  {
    id: 'bank_account',
    zh: '银行账户',
    en: 'Bank Account',
    accent: '#14b8a6',
    itemNameZh: 'Corporate Treasury Account',
    itemNameEn: 'Corporate Treasury Account',
    icon: Landmark,
    fields: [
      { name: 'Bank Name', labelZh: '银行名称', labelEn: 'Bank Name', value: 'Mercury / Silicon Valley' },
      { name: 'Account Holder', labelZh: '户名', labelEn: 'Account Holder', value: 'Acme Studio LLC' },
      { name: 'Account Number', labelZh: '账号 / 卡号', labelEn: 'Account Number', value: '4029 8810 4419 2081', hidden: true },
      { name: 'Routing / SWIFT / IBAN', labelZh: 'SWIFT / IBAN', labelEn: 'Routing / SWIFT', value: '084106768' },
    ],
  },
  {
    id: 'document',
    zh: '重要证件',
    en: 'ID Document',
    accent: '#6366f1',
    itemNameZh: 'International Passport',
    itemNameEn: 'International Passport',
    icon: IdCard,
    fields: [
      { name: 'Document Type', labelZh: '证件类型', labelEn: 'Document Type', value: 'Passport' },
      { name: 'Full Name', labelZh: '姓名', labelEn: 'Full Name', value: 'Alex Chen' },
      { name: 'Document Number', labelZh: '证件号码', labelEn: 'Document Number', value: 'E84920174', hidden: true },
      { name: 'Expiry Date', labelZh: '有效期至', labelEn: 'Expiry Date', value: '2032-08-15' },
    ],
  },
  {
    id: 'custom_tpl',
    zh: '+ 自定义模板',
    en: '+ Custom Template',
    accent: '#f59e0b',
    itemNameZh: '云主机运维模板 (自定义)',
    itemNameEn: 'Cloud Ops Runbook (Custom)',
    icon: Sparkles,
    isCustomDef: true,
    highlightZh: '自定义模板 Schema 加密同步至密码库，新增一次即全端生效',
    highlightEn: 'Custom template schemas sync encrypted in your vault across every client',
    fields: [
      { name: 'Region', labelZh: '可用区', labelEn: 'Region', value: 'ap-northeast-1 (Tokyo)' },
      { name: 'Cluster ID', labelZh: '集群 ID', labelEn: 'Cluster ID', value: 'k8s-prod-edge-02' },
      { name: 'Kubeconfig Token', labelZh: '集群令牌', labelEn: 'Kubeconfig Token', value: 'eyJhbGciOiJSUzI1NiIsInR5cCI6...', hidden: true },
    ],
  },
];

export const TemplateExplorer: React.FC = () => {
  const { L } = useI18n();
  const [selectedId, setSelectedId] = useState<string>('crypto_wallet');
  const [revealed, setRevealed] = useState(false);

  const tpl = TEMPLATES.find((t) => t.id === selectedId) || TEMPLATES[0];
  const Icon = tpl.icon;
  const walletImg = '/screenshots/desktop-wallet-en.png';

  const dtoJson = tpl.isCustomDef
    ? JSON.stringify(
        {
          type: 2,
          name: '[AW Template] Cloud Ops Runbook',
          fields: [{ name: 'aw:template_def', value: 'v1', type: 0 }],
          notes: '{"id":"custom:cloud_ops","icon":"server","fields":["Region","Cluster ID","Kubeconfig Token"]}',
        },
        null,
        2
      )
    : JSON.stringify(
        {
          type: 2,
          name: L(tpl.itemNameZh, tpl.itemNameEn),
          fields: [
            { name: 'aw:template', value: tpl.id, type: 0 },
            ...tpl.fields.map((f) => ({
              name: f.name,
              value: f.hidden ? '•••• (encrypted)' : f.value,
              type: f.hidden ? 1 : 0,
            })),
          ],
        },
        null,
        2
      );

  return (
    <div>
      {/* Interactive Clickable Template Pills */}
      <div
        role="tablist"
        aria-label={L('点击切换扩展模板预览', 'Select a template to preview')}
        className="mb-6 flex flex-wrap gap-2"
      >
        {TEMPLATES.map((t) => {
          const active = t.id === selectedId;
          const isCustom = Boolean(t.isCustomDef);
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => {
                setSelectedId(t.id);
                setRevealed(false);
              }}
              className={`cursor-pointer border px-3 py-1.5 font-mono text-xs transition ${
                active
                  ? isCustom
                    ? 'border-amber-400 bg-amber-500/20 font-bold text-amber-200'
                    : 'border-blue-400 bg-blue-500/20 font-bold text-white'
                  : isCustom
                    ? 'border-amber-500/40 bg-amber-500/10 font-semibold text-amber-300 hover:border-amber-400'
                    : 'border-white/10 bg-white/[0.03] text-slate-300 hover:border-white/25 hover:text-white'
              }`}
            >
              {L(t.zh, t.en)}
            </button>
          );
        })}
      </div>

      {/* Split Proof: Left = Template View, Right = Standard Bitwarden Cipher DTO */}
      <div className="grid grid-cols-1 items-stretch border border-white/10 bg-[#060a14] lg:grid-cols-12">
        <div className="flex flex-col border-b border-white/10 p-4 lg:col-span-7 lg:border-r lg:border-b-0">
          <div className="mb-3 flex items-center justify-between font-mono text-[11px] text-slate-400">
            <span className="flex items-center gap-2">
              <Icon className="h-3.5 w-3.5 text-cyan-400" />
              <span>
                {L('Aster Warden 模板视图', 'Aster Warden Template View')} &middot; {L(tpl.zh, tpl.en)}
              </span>
            </span>
            {tpl.id !== 'crypto_wallet' && (
              <button
                type="button"
                onClick={() => setRevealed((v) => !v)}
                className="inline-flex cursor-pointer items-center gap-1 border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[10.5px] text-slate-300 hover:text-white"
              >
                {revealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                <span>{revealed ? L('隐藏敏感字段', 'Mask secrets') : L('显示敏感字段', 'Reveal secrets')}</span>
              </button>
            )}
          </div>

          {tpl.id === 'crypto_wallet' ? (
            <img
              src={walletImg}
              alt={L('Aster Warden 加密钱包模板界面', 'Aster Warden Crypto Wallet Template view')}
              className="block w-full border border-white/[0.08]"
            />
          ) : (
            <div className="flex flex-1 flex-col border border-white/[0.08] bg-[#0b101d] p-5">
              <div className="flex items-center gap-3 border-b border-white/[0.08] pb-4">
                <span
                  className="inline-flex h-10 w-10 items-center justify-center rounded-xl text-white"
                  style={{ backgroundColor: `${tpl.accent}24`, color: tpl.accent }}
                >
                  <Icon className="h-5 w-5" />
                </span>
                <div>
                  <div className="text-base font-bold text-white">
                    {L(tpl.itemNameZh, tpl.itemNameEn)}
                  </div>
                  <div className="mt-0.5 flex items-center gap-2">
                    <span
                      className="rounded px-2 py-0.5 font-mono text-[10.5px] font-semibold"
                      style={{ backgroundColor: `${tpl.accent}22`, color: tpl.accent }}
                    >
                      {L(tpl.zh, tpl.en)}
                    </span>
                    <span className="font-mono text-[10.5px] text-slate-500">
                      {tpl.isCustomDef ? 'aw:template_def = v1' : `aw:template = ${tpl.id}`}
                    </span>
                  </div>
                </div>
              </div>

              {tpl.highlightZh && (
                <div className="mt-4 border-l-2 border-cyan-400/70 bg-cyan-500/[0.06] px-3 py-2 font-mono text-xs text-cyan-200">
                  {L(tpl.highlightZh, tpl.highlightEn || tpl.highlightZh)}
                </div>
              )}

              <div className="mt-4 divide-y divide-white/[0.06] border border-white/[0.08] bg-[#070b15]">
                {tpl.fields.map((f) => (
                  <div key={f.name} className="flex items-center justify-between gap-4 px-4 py-3">
                    <div className="min-w-0">
                      <div className="text-[11px] font-medium text-slate-500">
                        {L(f.labelZh, f.labelEn)}
                      </div>
                      <div className="mt-0.5 truncate font-mono text-xs text-slate-100">
                        {f.hidden && !revealed ? '••••••••••••••••••••••••' : f.value}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[10px] text-slate-500 uppercase">
                      {f.hidden ? 'Hidden' : 'Text'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Right: Exact Standard Bitwarden Cipher DTO JSON */}
        <div className="flex flex-col bg-[#04070e] p-5 lg:col-span-5">
          <div className="flex items-center justify-between border-b border-white/10 pb-3">
            <span className="font-mono text-xs font-bold text-emerald-400">
              Bitwarden Standard Cipher DTO
            </span>
            <span className="font-mono text-[10px] text-slate-500">ZERO SCHEMA LOCK-IN</span>
          </div>
          <pre className="mt-4 flex-1 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-slate-300">
            <code>{dtoJson}</code>
          </pre>
          <div className="mt-4 space-y-2 border-t border-white/10 pt-4 text-xs text-slate-300">
            <div className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
              <span>
                {L(
                  '底层为标准 Bitwarden type: 2 (SecureNote) 与加密 fields，官方网页与客户端原样无损读取。',
                  'Stored as standard Bitwarden type: 2 (SecureNote) + encrypted fields—readable natively in official Bitwarden.'
                )}
              </span>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
              <span>
                {L(
                  '自定义模板定义同样以标准加密条目同步，不依赖任何私有服务端扩展。',
                  'Custom template definitions sync as standard encrypted items—zero proprietary server changes required.'
                )}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
