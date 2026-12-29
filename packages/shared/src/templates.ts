/**
 * Bitwarden-Compatible Smart Templates & User Custom Templates
 *
 * Stored as standard Bitwarden SecureNote (type = 2) with encrypted custom `fields`:
 * - Template marker:        { name: "aw:template", value: "<templateId>", type: 0 }
 * - Custom template schema: { name: "aw:template_def", value: "v1", type: 0 } + JSON in `notes`
 *
 * 100% zero-dependency pure TypeScript shared across Desktop & Chrome Extension.
 */

import { translatePair, type ResolvedLocale } from './i18n';

export const TEMPLATE_FIELD_KEY = 'aw:template';
export const TEMPLATE_DEF_FIELD_KEY = 'aw:template_def';
export const CUSTOM_TEMPLATE_PREFIX = 'custom:';
export const SSH_AGENT_FIELD_KEY = 'aw:ssh_agent';

export type TemplateIconId =
  | 'wallet'
  | 'database'
  | 'key'
  | 'server'
  | 'file-code'
  | 'file-key'
  | 'shield-check'
  | 'wifi'
  | 'badge-check'
  | 'landmark'
  | 'id-card'
  | 'sparkles';

export const TEMPLATE_ICON_IDS: readonly TemplateIconId[] = [
  'wallet',
  'database',
  'key',
  'server',
  'file-code',
  'file-key',
  'shield-check',
  'wifi',
  'badge-check',
  'landmark',
  'id-card',
  'sparkles',
] as const;

const TEMPLATE_ICON_ID_SET = new Set<string>(TEMPLATE_ICON_IDS);
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export function sanitizeAccentColor(raw?: string | null, fallback = '#6366f1'): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed : fallback;
}

export function sanitizeTemplateIcon(
  raw?: string | null,
  fallback: TemplateIconId = 'sparkles',
): TemplateIconId {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (TEMPLATE_ICON_ID_SET.has(trimmed)) {
      return trimmed as TemplateIconId;
    }
  }
  return fallback;
}

export function isSafeTemplateUrl(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  if (/[\x00-\x1f\x7f]/.test(raw)) return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export interface TemplateFieldLike {
  name: string;
  value: string;
  hidden?: boolean;
  fieldType?: number;
  type?: number;
  linkedId?: number | null;
}

export interface TemplateItemLike {
  revisionDate?: string | null;
  id?: string;
  name: string;
  notes?: string;
  cipherType?: number | string;
  type?: number | string;
  fields?: TemplateFieldLike[];
}

export interface TemplateFieldSpec {
  name: string;
  labelZh: string;
  labelEn: string;
  /** 0 = Text, 1 = Hidden, 2 = Boolean */
  fieldType: 0 | 1 | 2;
  placeholderZh?: string;
  placeholderEn?: string;
  multiline?: boolean;
  options?: string[];
  kind?: 'date' | 'url' | 'seed' | 'recovery' | 'env' | 'text';
}

export interface VaultTemplateSpec {
  id: string;
  isCustom?: boolean;
  customItemId?: string;
  customRevision?: string | null;
  nameZh: string;
  nameEn: string;
  icon: TemplateIconId;
  accent: string;
  defaultReprompt?: boolean;
  fields: TemplateFieldSpec[];
}

export interface CustomTemplateDefinition {
  id: string;
  name: string;
  icon: TemplateIconId;
  color: string;
  fields: Array<{
    name: string;
    label?: string;
    fieldType: 0 | 1 | 2;
    placeholder?: string;
  }>;
}

export const BUILTIN_TEMPLATES: VaultTemplateSpec[] = [
  {
    id: 'crypto_wallet',
    nameZh: '加密钱包',
    nameEn: 'Crypto Wallet',
    icon: 'wallet',
    accent: '#f59e0b',
    fields: [
      {
        name: 'Network',
        labelZh: '区块链网络',
        labelEn: 'Network',
        fieldType: 0,
        options: ['EVM (Ethereum / L2)', 'Solana', 'Bitcoin (Native SegWit)', 'Multi-Chain'],
        placeholderZh: 'EVM (Ethereum / L2)',
        placeholderEn: 'EVM (Ethereum / L2)',
      },
      {
        name: 'Address',
        labelZh: '钱包地址 / 公钥',
        labelEn: 'Wallet Address',
        fieldType: 0,
        placeholderZh: '0x... / bc1q... / Solana Base58',
        placeholderEn: '0x... / bc1q... / Solana Base58',
      },
      {
        name: 'Public Key',
        labelZh: '公钥',
        labelEn: 'Public Key',
        fieldType: 0,
        placeholderZh: '压缩公钥 / Base58 公钥',
        placeholderEn: 'Compressed / Base58 Public Key',
      },
      {
        name: 'Derivation Path',
        labelZh: '派生路径',
        labelEn: 'Derivation Path',
        fieldType: 0,
        placeholderZh: "m/44'/60'/0'/0/0",
        placeholderEn: "m/44'/60'/0'/0/0",
      },
      {
        name: 'Private Key',
        labelZh: '私钥',
        labelEn: 'Private Key',
        fieldType: 1,
        placeholderZh: '0x... / WIF / Base58 私钥',
        placeholderEn: '0x... / WIF / Base58 Private Key',
      },
      {
        name: 'Seed Phrase',
        labelZh: '助记词 (12/24 词)',
        labelEn: 'Seed Phrase (12/24 words)',
        fieldType: 1,
        multiline: true,
        kind: 'seed',
        placeholderZh: '按空格分隔的 BIP-39 英文助记词',
        placeholderEn: 'Space-separated BIP-39 English mnemonic',
      },
      {
        name: 'Passphrase',
        labelZh: 'BIP-39 密码短语 (可选)',
        labelEn: 'BIP-39 Passphrase (Optional)',
        fieldType: 1,
        placeholderZh: '可选第 13/25 词密码短语',
        placeholderEn: 'Optional extra passphrase',
      },
    ],
  },
  {
    id: 'api_key',
    nameZh: 'API 密钥',
    nameEn: 'API Credential',
    icon: 'key',
    accent: '#2563eb',
    fields: [
      { name: 'Provider', labelZh: '服务商', labelEn: 'Provider', fieldType: 0, placeholderZh: 'OpenAI / Cloudflare / AWS', placeholderEn: 'OpenAI / Cloudflare / AWS' },
      { name: 'Endpoint', labelZh: 'API 地址', labelEn: 'Endpoint URL', fieldType: 0, kind: 'url', placeholderZh: 'https://api.example.com/v1', placeholderEn: 'https://api.example.com/v1' },
      { name: 'Env Var Name', labelZh: '环境变量名', labelEn: 'Env Var Name', fieldType: 0, placeholderZh: 'OPENAI_API_KEY', placeholderEn: 'OPENAI_API_KEY' },
      { name: 'Access Key', labelZh: 'Access Key / ID', labelEn: 'Access Key / ID', fieldType: 0, placeholderZh: 'AKIA... 或 Key ID', placeholderEn: 'AKIA... or Key ID' },
      { name: 'Secret Key', labelZh: 'Secret / Token', labelEn: 'Secret / Token', fieldType: 1, placeholderZh: 'sk-... 密钥', placeholderEn: 'sk-... secret token' },
      { name: 'Scope', labelZh: '权限范围', labelEn: 'Scope', fieldType: 0, placeholderZh: 'read:all, write:deploy', placeholderEn: 'read:all, write:deploy' },
      { name: 'Expires At', labelZh: '过期日期', labelEn: 'Expires At', fieldType: 0, kind: 'date', placeholderZh: 'YYYY-MM-DD', placeholderEn: 'YYYY-MM-DD' },
    ],
  },
  {
    id: 'database',
    nameZh: '数据库',
    nameEn: 'Database',
    icon: 'database',
    accent: '#059669',
    fields: [
      {
        name: 'Engine',
        labelZh: '数据库类型',
        labelEn: 'Engine',
        fieldType: 0,
        options: ['PostgreSQL', 'MySQL', 'Redis', 'MongoDB', 'SQLite'],
        placeholderZh: 'PostgreSQL',
        placeholderEn: 'PostgreSQL',
      },
      { name: 'Host', labelZh: '主机地址', labelEn: 'Host', fieldType: 0, placeholderZh: 'db.internal.example.com', placeholderEn: 'db.internal.example.com' },
      { name: 'Port', labelZh: '端口', labelEn: 'Port', fieldType: 0, placeholderZh: '5432', placeholderEn: '5432' },
      { name: 'Database', labelZh: '数据库名', labelEn: 'Database', fieldType: 0, placeholderZh: 'production', placeholderEn: 'production' },
      { name: 'Username', labelZh: '用户名', labelEn: 'Username', fieldType: 0, placeholderZh: 'postgres', placeholderEn: 'postgres' },
      { name: 'Password', labelZh: '密码', labelEn: 'Password', fieldType: 1, placeholderZh: '数据库密码', placeholderEn: 'Database password' },
      { name: 'SSL Mode', labelZh: 'SSL 模式', labelEn: 'SSL Mode', fieldType: 0, options: ['require', 'verify-full', 'prefer', 'disable'], placeholderZh: 'require', placeholderEn: 'require' },
    ],
  },
  {
    id: 'server',
    nameZh: '服务器',
    nameEn: 'Server',
    icon: 'server',
    accent: '#0284c7',
    fields: [
      { name: 'Hostname / IP', labelZh: '主机 / IP', labelEn: 'Hostname / IP', fieldType: 0, placeholderZh: '203.0.113.10', placeholderEn: '203.0.113.10' },
      { name: 'SSH Port', labelZh: 'SSH 端口', labelEn: 'SSH Port', fieldType: 0, placeholderZh: '22', placeholderEn: '22' },
      { name: 'Username', labelZh: '用户名', labelEn: 'Username', fieldType: 0, placeholderZh: 'root / ubuntu', placeholderEn: 'root / ubuntu' },
      { name: 'Password', labelZh: '密码', labelEn: 'Password', fieldType: 1, placeholderZh: '服务器登录密码', placeholderEn: 'Server password' },
      { name: 'Panel URL', labelZh: '管理面板地址', labelEn: 'Panel URL', fieldType: 0, kind: 'url', placeholderZh: 'https://panel.example.com', placeholderEn: 'https://panel.example.com' },
      { name: 'Provider', labelZh: '服务商 / 地区', labelEn: 'Provider / Region', fieldType: 0, placeholderZh: 'AWS Tokyo / Vultr', placeholderEn: 'AWS Tokyo / Vultr' },
      { name: 'Expires At', labelZh: '续费到期日', labelEn: 'Renewal / Expiry', fieldType: 0, kind: 'date', placeholderZh: 'YYYY-MM-DD', placeholderEn: 'YYYY-MM-DD' },
    ],
  },
  {
    id: 'code_signing',
    nameZh: '代码签名证书',
    nameEn: 'Code Signing',
    icon: 'file-key',
    accent: '#f97316',
    fields: [
      {
        name: 'Platform',
        labelZh: '平台 / 类型',
        labelEn: 'Platform / Type',
        fieldType: 0,
        options: [
          'Android Keystore',
          'Apple (iOS / macOS)',
          'Windows Authenticode',
          'GPG / PGP',
          'TLS / mTLS',
          'Other',
        ],
        placeholderZh: 'Android Keystore',
        placeholderEn: 'Android Keystore',
      },
      {
        name: 'Expires At',
        labelZh: '证书到期日',
        labelEn: 'Expires At',
        fieldType: 0,
        kind: 'date',
        placeholderZh: 'YYYY-MM-DD',
        placeholderEn: 'YYYY-MM-DD',
      },
      {
        name: 'App / Team ID',
        labelZh: '应用 / 团队标识',
        labelEn: 'App / Team ID',
        fieldType: 0,
        placeholderZh: 'com.example.app / Team ID',
        placeholderEn: 'com.example.app / Team ID',
      },
      {
        name: 'Key Alias / ID',
        labelZh: '密钥别名 / ID',
        labelEn: 'Key Alias / ID',
        fieldType: 0,
        placeholderZh: 'release-key / Key ID',
        placeholderEn: 'release-key / Key ID',
      },
      {
        name: 'Store / Cert Password',
        labelZh: '证书 / Keystore 密码',
        labelEn: 'Store / Certificate Password',
        fieldType: 1,
        placeholderZh: '.jks / .p12 / .pfx 保护密码',
        placeholderEn: '.jks / .p12 / .pfx password',
      },
      {
        name: 'Key Password',
        labelZh: '密钥密码（可选）',
        labelEn: 'Key Password (Optional)',
        fieldType: 1,
        placeholderZh: '私钥口令（如与证书密码不同）',
        placeholderEn: 'Private key password (if separate)',
      },
      {
        name: 'SHA-256 Fingerprint',
        labelZh: 'SHA-256 指纹',
        labelEn: 'SHA-256 Fingerprint',
        fieldType: 0,
        placeholderZh: 'AA:BB:CC:...（用于应用商店核验）',
        placeholderEn: 'AA:BB:CC:... (for store verification)',
      },
      {
        name: 'Private Key / PEM',
        labelZh: '私钥 / PEM / Base64（可选）',
        labelEn: 'Private Key / PEM / Base64 (Optional)',
        fieldType: 1,
        multiline: true,
        placeholderZh: '-----BEGIN PRIVATE KEY----- 或 CI Base64（也可保存后上传加密附件）',
        placeholderEn: '-----BEGIN PRIVATE KEY----- or Base64 (or attach cert files after saving)',
      },
    ],
  },
  {
    id: 'env_vars',
    nameZh: '环境变量 (.env)',
    nameEn: 'Environment (.env)',
    icon: 'file-code',
    accent: '#7c3aed',
    fields: [
      { name: 'Project', labelZh: '项目名称', labelEn: 'Project', fieldType: 0, placeholderZh: 'aster-api', placeholderEn: 'aster-api' },
      { name: 'Environment', labelZh: '运行环境', labelEn: 'Environment', fieldType: 0, options: ['Production', 'Staging', 'Development'], placeholderZh: 'Production', placeholderEn: 'Production' },
      { name: 'Variables', labelZh: '变量内容 (.env)', labelEn: 'Variables (.env)', fieldType: 1, multiline: true, kind: 'env', placeholderZh: 'DATABASE_URL=...\nAPI_SECRET=...', placeholderEn: 'DATABASE_URL=...\nAPI_SECRET=...' },
    ],
  },
  {
    id: 'wifi',
    nameZh: 'Wi-Fi 路由器',
    nameEn: 'Wi-Fi / Router',
    icon: 'wifi',
    accent: '#0ea5e9',
    fields: [
      { name: 'SSID', labelZh: 'Wi-Fi 名称 (SSID)', labelEn: 'Network Name (SSID)', fieldType: 0, placeholderZh: 'Home-5G', placeholderEn: 'Home-5G' },
      { name: 'Security', labelZh: '加密方式', labelEn: 'Security', fieldType: 0, options: ['WPA', 'WPA3', 'WEP', 'nopass'], placeholderZh: 'WPA', placeholderEn: 'WPA' },
      { name: 'Wi-Fi Password', labelZh: 'Wi-Fi 密码', labelEn: 'Wi-Fi Password', fieldType: 1, placeholderZh: '无线连接密码', placeholderEn: 'Wi-Fi password' },
      { name: 'Admin URL', labelZh: '后台地址', labelEn: 'Router Admin URL', fieldType: 0, kind: 'url', placeholderZh: 'http://192.168.1.1', placeholderEn: 'http://192.168.1.1' },
      { name: 'Admin Username', labelZh: '管理员账号', labelEn: 'Admin Username', fieldType: 0, placeholderZh: 'admin', placeholderEn: 'admin' },
      { name: 'Admin Password', labelZh: '管理员密码', labelEn: 'Admin Password', fieldType: 1, placeholderZh: '后台登录密码', placeholderEn: 'Admin password' },
    ],
  },
  {
    id: 'software_license',
    nameZh: '软件许可证',
    nameEn: 'Software License',
    icon: 'badge-check',
    accent: '#6366f1',
    fields: [
      { name: 'Software', labelZh: '软件名称', labelEn: 'Software', fieldType: 0, placeholderZh: 'JetBrains / Raycast', placeholderEn: 'JetBrains / Raycast' },
      { name: 'Version', labelZh: '版本 / 套餐', labelEn: 'Version / Plan', fieldType: 0, placeholderZh: 'Pro Annual', placeholderEn: 'Pro Annual' },
      { name: 'License Key', labelZh: '激活码 / 密钥', labelEn: 'License Key', fieldType: 1, placeholderZh: 'XXXX-XXXX-XXXX-XXXX', placeholderEn: 'XXXX-XXXX-XXXX-XXXX' },
      { name: 'Licensed Email', labelZh: '授权邮箱', labelEn: 'Licensed Email', fieldType: 0, placeholderZh: 'you@example.com', placeholderEn: 'you@example.com' },
      { name: 'Vendor', labelZh: '购买渠道', labelEn: 'Vendor', fieldType: 0, placeholderZh: 'Official Store', placeholderEn: 'Official Store' },
      { name: 'Expires At', labelZh: '到期日期', labelEn: 'Expires At', fieldType: 0, kind: 'date', placeholderZh: 'YYYY-MM-DD', placeholderEn: 'YYYY-MM-DD' },
    ],
  },
  {
    id: 'bank_account',
    nameZh: '银行账户',
    nameEn: 'Bank Account',
    icon: 'landmark',
    accent: '#14b8a6',
    fields: [
      { name: 'Bank Name', labelZh: '银行名称', labelEn: 'Bank Name', fieldType: 0, placeholderZh: '招商银行 / Chase', placeholderEn: 'Chase / HSBC' },
      { name: 'Account Holder', labelZh: '户名', labelEn: 'Account Holder', fieldType: 0, placeholderZh: '姓名', placeholderEn: 'Full name' },
      { name: 'Account Number', labelZh: '账号 / 卡号', labelEn: 'Account Number', fieldType: 1, placeholderZh: '账户号码', placeholderEn: 'Account number' },
      { name: 'Routing / SWIFT / IBAN', labelZh: 'SWIFT / IBAN / 联行号', labelEn: 'Routing / SWIFT / IBAN', fieldType: 0, placeholderZh: 'SWIFT 或路由号', placeholderEn: 'Routing / SWIFT / IBAN' },
      { name: 'Branch', labelZh: '开户行 / 支行', labelEn: 'Branch', fieldType: 0, placeholderZh: '开户网点', placeholderEn: 'Branch name' },
      { name: 'PIN', labelZh: '取款 / 查询密码', labelEn: 'PIN', fieldType: 1, placeholderZh: '••••••', placeholderEn: '••••••' },
    ],
  },
  {
    id: 'document',
    nameZh: '重要证件',
    nameEn: 'ID Document',
    icon: 'id-card',
    accent: '#ec4899',
    fields: [
      { name: 'Document Type', labelZh: '证件类型', labelEn: 'Document Type', fieldType: 0, options: ['Passport', 'National ID', 'Driver License', 'Residence Permit', 'Other'], placeholderZh: 'Passport / 身份证', placeholderEn: 'Passport / Driver License' },
      { name: 'Full Name', labelZh: '姓名', labelEn: 'Full Name', fieldType: 0, placeholderZh: '证件姓名', placeholderEn: 'Full legal name' },
      { name: 'Document Number', labelZh: '证件号码', labelEn: 'Document Number', fieldType: 1, placeholderZh: '证件编号', placeholderEn: 'Document number' },
      { name: 'Issuing Country', labelZh: '签发国家 / 地区', labelEn: 'Issuing Country', fieldType: 0, placeholderZh: 'China / United States', placeholderEn: 'United States / China' },
      { name: 'Issue Date', labelZh: '签发日期', labelEn: 'Issue Date', fieldType: 0, kind: 'date', placeholderZh: 'YYYY-MM-DD', placeholderEn: 'YYYY-MM-DD' },
      { name: 'Expiry Date', labelZh: '有效期至', labelEn: 'Expiry Date', fieldType: 0, kind: 'date', placeholderZh: 'YYYY-MM-DD', placeholderEn: 'YYYY-MM-DD' },
    ],
  },
];

export function isSshAgentEnabledForItem(fields?: TemplateFieldLike[]): boolean {
  if (!fields) return true;
  const f = fields.find((x) => x.name.toLowerCase() === SSH_AGENT_FIELD_KEY);
  if (!f) return true;
  const v = f.value.trim().toLowerCase();
  return v !== 'false' && v !== '0' && v !== 'off' && v !== 'no';
}

export function formatSshKeySlug(itemName: string): string {
  const slug = itemName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return slug || 'asterwarden-key';
}

export function formatSshPubFilename(itemName: string): string {
  return `${formatSshKeySlug(itemName)}.pub`;
}

export function formatSshConfigSnippet(itemName: string, identityFilePath?: string): string {
  const slug = formatSshKeySlug(itemName);
  const lower = itemName.toLowerCase();
  const isGitHub = lower.includes('github');
  const isGitLab = lower.includes('gitlab');
  const hostName = isGitHub ? 'github.com' : isGitLab ? 'gitlab.com' : 'example.com';
  const user = isGitHub || isGitLab ? 'git' : 'root';
  // Strip CR/LF/NUL/control characters and double quotes to prevent SSH config directive injection
  const sanitizedIdentityPath = (identityFilePath ?? '')
    .replace(/[\x00-\x1f\x7f"]/g, '')
    .trim();
  const idPath = sanitizedIdentityPath
    ? /\s/.test(sanitizedIdentityPath)
      ? `"${sanitizedIdentityPath}"`
      : sanitizedIdentityPath
    : `~/.ssh/${slug}.pub`;
  return [
    `Host ${slug}`,
    `    HostName ${hostName}`,
    `    User ${user}`,
    `    IdentityFile ${idPath}`,
    `    IdentitiesOnly yes`,
  ].join('\n');
}

export function isTemplateDefinitionItem(item: TemplateItemLike): boolean {
  return Boolean(
    item.fields?.some((f) => f.name === TEMPLATE_DEF_FIELD_KEY && f.value.trim().length > 0),
  );
}

export function resolveTemplateId(item: TemplateItemLike): string | null {
  if (isTemplateDefinitionItem(item)) return null;
  const marker = item.fields?.find((f) => f.name === TEMPLATE_FIELD_KEY);
  const val = marker?.value?.trim();
  return val ? val : null;
}

export function extractCustomTemplates(items: TemplateItemLike[]): VaultTemplateSpec[] {
  const out: VaultTemplateSpec[] = [];
  for (const item of items) {
    if (!isTemplateDefinitionItem(item)) continue;
    try {
      const parsed = JSON.parse((item.notes || '').trim()) as Partial<CustomTemplateDefinition>;
      if (!parsed || !parsed.id || !parsed.name) continue;
      const fullId = parsed.id.startsWith(CUSTOM_TEMPLATE_PREFIX)
        ? parsed.id
        : `${CUSTOM_TEMPLATE_PREFIX}${parsed.id}`;
      out.push({
        id: fullId,
        isCustom: true,
        customItemId: item.id,
        customRevision: item.revisionDate,
        nameZh: parsed.name,
        nameEn: parsed.name,
        icon: sanitizeTemplateIcon(parsed.icon, 'sparkles'),
        accent: sanitizeAccentColor(parsed.color, '#6366f1'),
        fields: (parsed.fields || [])
          .filter((f) => f.name && f.name.trim())
          .map((f) => ({
            name: f.name.trim(),
            labelZh: (f.label || f.name).trim(),
            labelEn: (f.label || f.name).trim(),
            fieldType: (f.fieldType === 1 || f.fieldType === 2 ? f.fieldType : 0) as 0 | 1 | 2,
            placeholderZh: f.placeholder || '',
            placeholderEn: f.placeholder || '',
          })),
      });
    } catch {
      // Ignore malformed definition items
    }
  }
  return out;
}

export function getAllTemplates(items: TemplateItemLike[]): VaultTemplateSpec[] {
  return [...BUILTIN_TEMPLATES, ...extractCustomTemplates(items)];
}

export function findTemplateSpec(
  templateId: string | null | undefined,
  allTemplates: VaultTemplateSpec[],
): VaultTemplateSpec | null {
  if (!templateId) return null;
  return allTemplates.find((t) => t.id === templateId) || null;
}

export function getTemplateName(spec: VaultTemplateSpec, localeOrIsEn: ResolvedLocale | boolean): string {
  if (typeof localeOrIsEn === 'boolean') {
    return localeOrIsEn ? spec.nameEn : spec.nameZh;
  }
  return translatePair(localeOrIsEn, spec.nameZh, spec.nameEn);
}

export function getTemplateFieldLabel(field: TemplateFieldSpec, locale: ResolvedLocale): string {
  return translatePair(locale, field.labelZh, field.labelEn);
}

export function getTemplateFieldPlaceholder(field: TemplateFieldSpec, locale: ResolvedLocale): string | undefined {
  if (!field.placeholderZh && !field.placeholderEn) return undefined;
  return translatePair(locale, field.placeholderZh ?? field.placeholderEn ?? '', field.placeholderEn ?? field.placeholderZh ?? '');
}

export interface TemplateFieldPresentation {
  labelZh: string;
  labelEn: string;
  placeholderZh?: string;
  placeholderEn?: string;
}

const CODE_SIGNING_PLATFORM_OVERRIDES: Record<
  string,
  Record<string, TemplateFieldPresentation>
> = {
  'Android Keystore': {
    'App / Team ID': {
      labelZh: '应用包名 (Package Name)',
      labelEn: 'Package Name',
      placeholderZh: 'com.example.app',
      placeholderEn: 'com.example.app',
    },
    'Key Alias / ID': {
      labelZh: '密钥别名 (Key Alias)',
      labelEn: 'Key Alias',
      placeholderZh: 'release-key',
      placeholderEn: 'release-key',
    },
    'Store / Cert Password': {
      labelZh: 'Keystore 密码',
      labelEn: 'Keystore Password',
      placeholderZh: 'storePassword（.jks / .keystore）',
      placeholderEn: 'storePassword (.jks / .keystore)',
    },
    'Key Password': {
      labelZh: '密钥密码（可选）',
      labelEn: 'Key Password (Optional)',
      placeholderZh: 'keyPassword（与 Keystore 密码相同时可留空）',
      placeholderEn: 'keyPassword (leave blank if same as keystore)',
    },
    'SHA-256 Fingerprint': {
      labelZh: 'SHA-256 签名指纹',
      labelEn: 'SHA-256 Signing Fingerprint',
      placeholderZh: 'AA:BB:CC:...（Google Play / 应用商店核验）',
      placeholderEn: 'AA:BB:CC:... (Play Console / store verification)',
    },
    'Private Key / PEM': {
      labelZh: 'Keystore Base64（可选）',
      labelEn: 'Keystore Base64 (Optional)',
      placeholderZh: 'CI 用 Base64（推荐保存后直接上传 .jks 加密附件）',
      placeholderEn: 'Base64 for CI (or upload .jks as an encrypted attachment after saving)',
    },
  },
  'Apple (iOS / macOS)': {
    'App / Team ID': {
      labelZh: 'Bundle ID / Team ID',
      labelEn: 'Bundle ID / Team ID',
      placeholderZh: 'com.example.app / TEAM9X2K4P',
      placeholderEn: 'com.example.app / TEAM9X2K4P',
    },
    'Key Alias / ID': {
      labelZh: 'Key ID / Issuer ID',
      labelEn: 'Key ID / Issuer ID',
      placeholderZh: 'App Store Connect Key ID / Issuer UUID',
      placeholderEn: 'App Store Connect Key ID / Issuer UUID',
    },
    'Store / Cert Password': {
      labelZh: '.p12 证书密码',
      labelEn: '.p12 Certificate Password',
      placeholderZh: '导出 .p12 证书时设置的保护密码',
      placeholderEn: 'Export password protecting the .p12 certificate',
    },
    'Key Password': {
      labelZh: '专用密码 / 公证口令（可选）',
      labelEn: 'App-Specific / Notary Password (Optional)',
      placeholderZh: 'Apple ID 专用密码或公证口令（可选）',
      placeholderEn: 'Apple ID app-specific or notarization password (optional)',
    },
    'SHA-256 Fingerprint': {
      labelZh: '证书 SHA-256 指纹',
      labelEn: 'Certificate SHA-256 Fingerprint',
      placeholderZh: 'AA:BB:CC:...',
      placeholderEn: 'AA:BB:CC:...',
    },
    'Private Key / PEM': {
      labelZh: '.p8 私钥 / Base64（可选）',
      labelEn: '.p8 Private Key / Base64 (Optional)',
      placeholderZh: '-----BEGIN PRIVATE KEY-----（.p12 / .mobileprovision 建议保存后上传附件）',
      placeholderEn: '-----BEGIN PRIVATE KEY----- (attach .p12 / .mobileprovision after saving)',
    },
  },
  'Windows Authenticode': {
    'App / Team ID': {
      labelZh: '发布者主体 (Subject CN)',
      labelEn: 'Publisher / Subject (CN)',
      placeholderZh: 'CN=Company LLC, O=Company',
      placeholderEn: 'CN=Company LLC, O=Company',
    },
    'Key Alias / ID': {
      labelZh: '证书名称 / 序列号',
      labelEn: 'Cert Name / Serial',
      placeholderZh: '证书容器名或序列号',
      placeholderEn: 'Certificate container name or serial number',
    },
    'Store / Cert Password': {
      labelZh: '.pfx / .p12 密码',
      labelEn: '.pfx / .p12 Password',
      placeholderZh: '.pfx 证书保护密码',
      placeholderEn: '.pfx certificate password',
    },
    'Key Password': {
      labelZh: '硬件令牌 PIN（可选）',
      labelEn: 'Hardware Token PIN (Optional)',
      placeholderZh: 'EV 代码签名 UKey / HSM PIN（可选）',
      placeholderEn: 'EV code-signing token / HSM PIN (optional)',
    },
    'SHA-256 Fingerprint': {
      labelZh: '证书指纹 (Thumbprint / SHA-256)',
      labelEn: 'Thumbprint / SHA-256',
      placeholderZh: 'AA:BB:CC:...',
      placeholderEn: 'AA:BB:CC:...',
    },
    'Private Key / PEM': {
      labelZh: '证书 Base64 / PEM（可选）',
      labelEn: 'Certificate Base64 / PEM (Optional)',
      placeholderZh: 'Base64 / PEM（.pfx 建议保存后上传加密附件）',
      placeholderEn: 'Base64 / PEM (attach .pfx after saving)',
    },
  },
  'GPG / PGP': {
    'App / Team ID': {
      labelZh: '用户标识 (UID / 邮箱)',
      labelEn: 'User ID / Email',
      placeholderZh: 'Release Bot <dev@example.com>',
      placeholderEn: 'Release Bot <dev@example.com>',
    },
    'Key Alias / ID': {
      labelZh: '密钥 ID (Key ID)',
      labelEn: 'Key ID',
      placeholderZh: '0xABCD1234EF567890',
      placeholderEn: '0xABCD1234EF567890',
    },
    'Store / Cert Password': {
      labelZh: '主私钥口令 (Passphrase)',
      labelEn: 'Primary Key Passphrase',
      placeholderZh: 'GPG 主私钥保护口令',
      placeholderEn: 'GPG primary private key passphrase',
    },
    'Key Password': {
      labelZh: '子密钥口令（可选）',
      labelEn: 'Subkey Passphrase (Optional)',
      placeholderZh: '如子密钥使用独立口令',
      placeholderEn: 'If subkey uses a separate passphrase',
    },
    'SHA-256 Fingerprint': {
      labelZh: '密钥指纹 (Fingerprint)',
      labelEn: 'Key Fingerprint',
      placeholderZh: '40 位十六进制 GPG 指纹',
      placeholderEn: '40-character GPG hex fingerprint',
    },
    'Private Key / PEM': {
      labelZh: 'ASCII 私钥块（可选）',
      labelEn: 'ASCII-Armored Private Key (Optional)',
      placeholderZh: '-----BEGIN PGP PRIVATE KEY BLOCK-----',
      placeholderEn: '-----BEGIN PGP PRIVATE KEY BLOCK-----',
    },
  },
  'TLS / mTLS': {
    'App / Team ID': {
      labelZh: '域名 / 通用名 (CN / SAN)',
      labelEn: 'Domain / Common Name (CN)',
      placeholderZh: '*.example.com',
      placeholderEn: '*.example.com',
    },
    'Key Alias / ID': {
      labelZh: '签发机构 / 序列号 (CA)',
      labelEn: 'CA / Serial Number',
      placeholderZh: "Let's Encrypt / DigiCert",
      placeholderEn: "Let's Encrypt / DigiCert",
    },
    'Store / Cert Password': {
      labelZh: '私钥 / PKCS#12 密码（可选）',
      labelEn: 'Private Key / PKCS#12 Password (Optional)',
      placeholderZh: '未加密私钥可留空',
      placeholderEn: 'Leave blank if private key is unencrypted',
    },
    'Key Password': {
      labelZh: '备用口令（可选）',
      labelEn: 'Secondary Passphrase (Optional)',
      placeholderZh: '可选',
      placeholderEn: 'Optional',
    },
    'SHA-256 Fingerprint': {
      labelZh: '证书 SHA-256 指纹',
      labelEn: 'Certificate SHA-256 Fingerprint',
      placeholderZh: 'AA:BB:CC:...',
      placeholderEn: 'AA:BB:CC:...',
    },
    'Private Key / PEM': {
      labelZh: '私钥 / 证书链 PEM（可选）',
      labelEn: 'Private Key / Chain PEM (Optional)',
      placeholderZh: '-----BEGIN PRIVATE KEY-----',
      placeholderEn: '-----BEGIN PRIVATE KEY-----',
    },
  },
};

export function resolveTemplateFieldPresentation(
  templateId: string | null | undefined,
  field: TemplateFieldSpec,
  currentFields?: TemplateFieldLike[],
): TemplateFieldPresentation {
  if (templateId === 'code_signing') {
    const platform = getTemplateFieldValue(currentFields, 'Platform');
    const override = CODE_SIGNING_PLATFORM_OVERRIDES[platform]?.[field.name];
    if (override) return override;
  }
  return {
    labelZh: field.labelZh,
    labelEn: field.labelEn,
    placeholderZh: field.placeholderZh,
    placeholderEn: field.placeholderEn,
  };
}

export function getTemplateFieldValue(
  fields: TemplateFieldLike[] | undefined,
  ...names: string[]
): string {
  if (!fields) return '';
  for (const target of names) {
    const found = fields.find((f) => f.name.toLowerCase() === target.toLowerCase());
    if (found && found.value.trim()) return found.value.trim();
  }
  return '';
}

export function buildInitialTemplateFields(spec: VaultTemplateSpec): Array<{
  name: string;
  value: string;
  hidden: boolean;
  fieldType: number;
  linkedId: null;
}> {
  return [
    {
      name: TEMPLATE_FIELD_KEY,
      value: spec.id,
      hidden: false,
      fieldType: 0,
      linkedId: null,
    },
    ...spec.fields.map((f) => ({
      name: f.name,
      value: f.options?.[0] ?? '',
      hidden: f.fieldType === 1,
      fieldType: f.fieldType,
      linkedId: null,
    })),
  ];
}

export function serializeCustomTemplateItem(def: CustomTemplateDefinition): {
  name: string;
  notes: string;
  fields: Array<{ name: string; value: string; hidden: boolean; fieldType: number; linkedId: null }>;
} {
  const cleanId = def.id
    .replace(/^custom:/, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_') || `tpl_${Date.now()}`;
  const payload: CustomTemplateDefinition = {
    id: cleanId,
    name: def.name.trim(),
    icon: sanitizeTemplateIcon(def.icon, 'sparkles'),
    color: sanitizeAccentColor(def.color, '#6366f1'),
    fields: def.fields
      .filter((f) => f.name.trim().length > 0)
      .map((f) => ({
        name: f.name.trim(),
        label: (f.label || f.name).trim(),
        fieldType: (f.fieldType === 1 || f.fieldType === 2 ? f.fieldType : 0) as 0 | 1 | 2,
        placeholder: f.placeholder?.trim() || undefined,
      })),
  };
  return {
    name: `[Template] ${payload.name}`,
    notes: JSON.stringify(payload, null, 2),
    fields: [
      {
        name: TEMPLATE_DEF_FIELD_KEY,
        value: 'v1',
        hidden: false,
        fieldType: 0,
        linkedId: null,
      },
    ],
  };
}

function isSafeNetworkHost(host: string): boolean {
  if (!host || host.length > 253 || host.startsWith('-')) return false;
  if (/[\s\x00-\x1f\x7f/?#@\\;'`"$&|><(){}]/.test(host)) return false;
  return /^(?:[A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9A-Fa-f:]*:[0-9A-Fa-f:]*\])$/.test(host);
}

function isSafeSshUser(user: string): boolean {
  if (!user || user.length > 128 || user.startsWith('-')) return false;
  return /^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(user);
}

function isSafePort(port: string): boolean {
  if (!/^\d{1,5}$/.test(port)) return false;
  const num = Number(port);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

function quotePosixSingle(value: string): string {
  return `'${value.replace(/\0/g, '').replace(/'/g, `'\\''`)}'`;
}

/** Format `postgres://user:pass@host:5432/db` URI for Database templates */
export function formatDatabaseUri(fields?: TemplateFieldLike[]): string | null {
  const host = getTemplateFieldValue(fields, 'Host', 'Hostname', 'Server');
  if (!host) return null;
  const engine = getTemplateFieldValue(fields, 'Engine', 'Type').toLowerCase();
  let scheme = 'postgres';
  let defaultPort = '5432';
  if (engine.includes('mysql') || engine.includes('maria')) {
    scheme = 'mysql';
    defaultPort = '3306';
  } else if (engine.includes('redis')) {
    scheme = 'redis';
    defaultPort = '6379';
  } else if (engine.includes('mongo')) {
    scheme = 'mongodb';
    defaultPort = '27017';
  } else if (engine.includes('sqlite')) {
    if (/[\r\n\0?#]/.test(host)) return null;
    return `sqlite:///${host}`;
  }
  if (!isSafeNetworkHost(host)) return null;
  const port = getTemplateFieldValue(fields, 'Port') || defaultPort;
  if (!isSafePort(port)) return null;
  const user = getTemplateFieldValue(fields, 'Username', 'User');
  const pass = getTemplateFieldValue(fields, 'Password');
  const db = getTemplateFieldValue(fields, 'Database', 'DB');
  const ssl = getTemplateFieldValue(fields, 'SSL Mode', 'SSL');

  const auth =
    user && pass
      ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@`
      : user
        ? `${encodeURIComponent(user)}@`
        : pass
          ? `:${encodeURIComponent(pass)}@`
          : '';
  let uri = `${scheme}://${auth}${host}:${port}${db ? `/${encodeURIComponent(db)}` : ''}`;
  if (ssl && ssl.toLowerCase() !== 'disable' && ssl.toLowerCase() !== 'none') {
    uri += `?sslmode=${encodeURIComponent(ssl)}`;
  }
  return uri;
}

/** Format `ssh -p port user@host` for Server templates */
export function formatServerSshCommand(fields?: TemplateFieldLike[]): string | null {
  const host = getTemplateFieldValue(fields, 'Hostname / IP', 'Host', 'IP', 'Hostname');
  if (!host || !isSafeNetworkHost(host)) return null;
  const user = getTemplateFieldValue(fields, 'Username', 'User') || 'root';
  if (!isSafeSshUser(user)) return null;
  const port = getTemplateFieldValue(fields, 'SSH Port', 'Port') || '22';
  if (!isSafePort(port)) return null;
  return port === '22' ? `ssh ${user}@${host}` : `ssh -p ${port} ${user}@${host}`;
}

/** Format API Key copy snippets (`export KEY=...` and `Authorization: Bearer ...`) */
export function formatApiSnippets(fields?: TemplateFieldLike[]): {
  envExport: string | null;
  bearerHeader: string | null;
} {
  const secret = getTemplateFieldValue(fields, 'Secret Key', 'Token', 'API Key');
  if (!secret) return { envExport: null, bearerHeader: null };
  const rawName = getTemplateFieldValue(fields, 'Env Var Name', 'Provider') || 'API_KEY';
  let envKey = rawName
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'API_KEY';
  if (/^[0-9]/.test(envKey)) {
    envKey = `KEY_${envKey}`;
  }
  return {
    envExport: `export ${envKey}=${quotePosixSingle(secret)}`,
    bearerHeader: `Authorization: Bearer ${secret.replace(/[\r\n\0]+/g, '')}`,
  };
}

/** Standard Wi-Fi QR Code string: `WIFI:T:WPA;S:<ssid>;P:<pass>;;` */
export function formatWifiQrPayload(fields?: TemplateFieldLike[]): string | null {
  const ssid = getTemplateFieldValue(fields, 'SSID', 'Network Name');
  if (!ssid) return null;
  const secRaw = getTemplateFieldValue(fields, 'Security') || 'WPA';
  const sec = secRaw.toUpperCase().startsWith('WPA')
    ? 'WPA'
    : secRaw.toUpperCase() === 'WEP'
      ? 'WEP'
      : 'nopass';
  const pass = getTemplateFieldValue(fields, 'Wi-Fi Password', 'Password');
  const esc = (s: string) => s.replace(/([\\;,:"])/g, '\\$1');
  return sec === 'nopass'
    ? `WIFI:T:nopass;S:${esc(ssid)};;`
    : `WIFI:T:${sec};S:${esc(ssid)};P:${esc(pass)};;`;
}

/** Parse 2FA Recovery Codes lines (`[x] CODE` = used, `CODE` = unused) */
export interface RecoveryCodeEntry {
  code: string;
  used: boolean;
}

export function parseRecoveryCodes(raw: string): RecoveryCodeEntry[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      if (/^\[x\]\s*/i.test(line)) {
        return { code: line.replace(/^\[x\]\s*/i, '').trim(), used: true };
      }
      if (/^\[\s\]\s*/.test(line)) {
        return { code: line.replace(/^\[\s\]\s*/, '').trim(), used: false };
      }
      return { code: line, used: false };
    })
    .filter((e) => e.code.length > 0);
}

export function serializeRecoveryCodes(entries: RecoveryCodeEntry[]): string {
  return entries.map((e) => (e.used ? `[x] ${e.code}` : e.code)).join('\n');
}

/** Parse BIP-39 Seed Phrase words into an indexed array */
export function splitSeedWords(raw: string): string[] {
  return raw
    .trim()
    .split(/[\s,]+/)
    .map((w) => w.trim())
    .filter(Boolean);
}

/** Extract expiry countdown status for template items with Expires At / Expiry Date */
export function getTemplateExpiryStatus(fields?: TemplateFieldLike[]): {
  dateStr: string;
  daysLeft: number;
  state: 'expired' | 'soon' | 'ok';
} | null {
  const raw = getTemplateFieldValue(
    fields,
    'Expires At',
    'Expiry Date',
    'Expiration Date',
    'Valid Until',
    'Renewal Date',
  );
  if (!raw) return null;
  const cleaned = raw.replace(/\//g, '-');
  const m = cleaned.match(/^(\d{4})-(\d{1,2})(?:-(\d{1,2}))?/);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = m[3] ? Number(m[3]) : 28;
  const target = new Date(Date.UTC(year, month - 1, day, 23, 59, 59));
  if (Number.isNaN(target.getTime())) return null;
  const daysLeft = Math.ceil((target.getTime() - Date.now()) / 86_400_000);
  const state = daysLeft < 0 ? 'expired' : daysLeft <= 90 ? 'soon' : 'ok';
  return {
    dateStr: `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`,
    daysLeft,
    state,
  };
}

/** Get a concise subtitle for template items in Vault lists */
export function getTemplateSubtitle(
  item: TemplateItemLike,
  spec: VaultTemplateSpec | null,
  localeOrIsEn: ResolvedLocale | boolean,
): string {
  const fields = item.fields;
  const resolved: ResolvedLocale =
    typeof localeOrIsEn === 'boolean' ? (localeOrIsEn ? 'en' : 'zh-CN') : localeOrIsEn;
  const isEnLike = resolved !== 'zh-CN' && resolved !== 'zh-TW';
  if (!spec) {
    return (
      (item.notes || '').split('\n')[0] ||
      translatePair(resolved, '安全笔记', 'Secure Note')
    );
  }
  switch (spec.id) {
    case 'crypto_wallet': {
      const net = getTemplateFieldValue(fields, 'Network');
      const addr = getTemplateFieldValue(fields, 'Address');
      const shortAddr =
        addr.length > 16 ? `${addr.slice(0, 8)}...${addr.slice(-6)}` : addr;
      return [net, shortAddr].filter(Boolean).join(' · ') || getTemplateName(spec, resolved);
    }
    case 'database': {
      const eng = getTemplateFieldValue(fields, 'Engine');
      const host = getTemplateFieldValue(fields, 'Host');
      return [eng, host].filter(Boolean).join(' · ') || getTemplateName(spec, resolved);
    }
    case 'api_key':
      return (
        getTemplateFieldValue(fields, 'Provider', 'Env Var Name', 'Endpoint') ||
        getTemplateName(spec, resolved)
      );
    case 'server':
      return (
        [
          getTemplateFieldValue(fields, 'Username'),
          getTemplateFieldValue(fields, 'Hostname / IP', 'Host'),
        ]
          .filter(Boolean)
          .join('@') || getTemplateName(spec, resolved)
      );
    case 'wifi':
      return getTemplateFieldValue(fields, 'SSID') || getTemplateName(spec, resolved);
    case 'code_signing':
      return (
        [
          getTemplateFieldValue(fields, 'Platform'),
          getTemplateFieldValue(fields, 'App / Team ID', 'Key Alias / ID'),
        ]
          .filter(Boolean)
          .join(' · ') || getTemplateName(spec, resolved)
      );
    case 'env_vars':
      return (
        [
          getTemplateFieldValue(fields, 'Project'),
          getTemplateFieldValue(fields, 'Environment'),
        ]
          .filter(Boolean)
          .join(' · ') || getTemplateName(spec, resolved)
      );
    case 'recovery_codes': {
      const svc = getTemplateFieldValue(fields, 'Service');
      const entries = parseRecoveryCodes(getTemplateFieldValue(fields, 'Recovery Codes'));
      const remain = entries.filter((e) => !e.used).length;
      const suffix =
        entries.length > 0
          ? isEnLike
            ? `${remain}/${entries.length} left`
            : resolved === 'zh-TW'
              ? `剩餘 ${remain}/${entries.length}`
              : `剩余 ${remain}/${entries.length}`
          : '';
      return [svc, suffix].filter(Boolean).join(' · ') || getTemplateName(spec, resolved);
    }
    case 'software_license':
      return (
        getTemplateFieldValue(fields, 'Software', 'Licensed Email') ||
        getTemplateName(spec, resolved)
      );
    case 'bank_account':
      return (
        getTemplateFieldValue(fields, 'Bank Name', 'Account Holder') ||
        getTemplateName(spec, resolved)
      );
    case 'document':
      return (
        [
          getTemplateFieldValue(fields, 'Document Type'),
          getTemplateFieldValue(fields, 'Full Name'),
        ]
          .filter(Boolean)
          .join(' · ') || getTemplateName(spec, resolved)
      );
    default: {
      const firstVisible = fields?.find(
        (f) => !f.name.startsWith('aw:') && !f.hidden && f.fieldType !== 1 && f.value.trim(),
      );
      return firstVisible ? firstVisible.value.trim() : getTemplateName(spec, resolved);
    }
  }
}
