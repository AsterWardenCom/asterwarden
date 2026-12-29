import React, { useEffect, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import QRCode from 'qrcode';
import {
  BadgeCheck,
  Check,
  CheckCircle2,
  ChevronDown,
  Circle,
  Copy,
  CreditCard,
  Database,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode,
  FileKey2,
  FileText,
  IdCard,
  KeyRound,
  Landmark,
  QrCode,
  RefreshCw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  User,
  Wallet,
  Wifi,
} from 'lucide-react';
import {
  formatApiSnippets,
  formatDatabaseUri,
  formatServerSshCommand,
  formatWifiQrPayload,
  getTemplateExpiryStatus,
  getTemplateFieldValue,
  getTemplateName,
  parseRecoveryCodes,
  resolveTemplateFieldPresentation,
  serializeRecoveryCodes,
  splitSeedWords,
  TEMPLATE_FIELD_KEY,
  type TemplateIconId,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import {
  deriveCryptoWalletFromMnemonic,
  generateCryptoWallet,
  type GeneratedCryptoWallet,
  type WalletChain,
} from '../../core/crypto-wallet';
import {
  DEFAULT_GENERATOR_OPTIONS,
  generateSecret,
  type PasswordOptions,
} from '../../core/generator';
import { CipherType, DecryptedField, FieldType, VaultItem } from '../../core/types';
import { useExtI18n } from '../i18n';

export const ExtTemplateIcon: React.FC<{
  icon: TemplateIconId;
  className?: string;
  style?: React.CSSProperties;
}> = ({ icon, className = 'w-4 h-4', style }) => {
  switch (icon) {
    case 'wallet':
      return <Wallet className={className} style={style} />;
    case 'database':
      return <Database className={className} style={style} />;
    case 'key':
      return <KeyRound className={className} style={style} />;
    case 'server':
      return <Server className={className} style={style} />;
    case 'file-code':
      return <FileCode className={className} style={style} />;
    case 'file-key':
      return <FileKey2 className={className} style={style} />;
    case 'shield-check':
      return <ShieldCheck className={className} style={style} />;
    case 'wifi':
      return <Wifi className={className} style={style} />;
    case 'badge-check':
      return <BadgeCheck className={className} style={style} />;
    case 'landmark':
      return <Landmark className={className} style={style} />;
    case 'id-card':
      return <IdCard className={className} style={style} />;
    default:
      return <Sparkles className={className} style={style} />;
  }
};

const ExtWifiQrCard: React.FC<{ payload: string; ssid: string }> = ({ payload, ssid }) => {
  const { L } = useExtI18n();
  const [svg, setSvg] = useState('');
  const [show, setShow] = useState(false);

  useEffect(() => {
    let active = true;
    if (!show) return;
    QRCode.toString(payload, {
      type: 'svg',
      margin: 1,
      width: 152,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((s) => {
        if (active) setSvg(s);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [payload, show]);

  return (
    <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-2.5">
      <div className="flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
          <QrCode className="w-3.5 h-3.5 text-sky-500" />
          {L('扫码连网二维码', 'Wi-Fi QR Code')}
        </span>
        <button
          type="button"
          onClick={() => setShow((v) => !v)}
          className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 cursor-pointer"
        >
          {show ? L('收起', 'Hide') : L('显示二维码', 'Show QR')}
        </button>
      </div>
      {show && svg && (
        <div className="mt-2.5 flex flex-col items-center gap-1.5">
          <div
            className="w-[148px] h-[148px] p-2 rounded-xl bg-white border border-slate-200 [&>svg]:w-full [&>svg]:h-full"
            dangerouslySetInnerHTML={{ __html: svg }}
          />
          <span className="text-[11px] text-slate-500">{ssid}</span>
        </div>
      )}
    </div>
  );
};
export function sanitizeSafeHttpUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || !/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function sanitizeHexAccent(raw: string | undefined, fallback = '#6366f1'): string {
  return raw && /^#[0-9a-fA-F]{6}$/.test(raw.trim()) ? raw.trim() : fallback;
}

export const ExtTemplateDetailSection: React.FC<{
  item: VaultItem;
  spec: VaultTemplateSpec;
  onCopy: (value: string, label: string) => void;
  onUpdateFields?: (fields: DecryptedField[]) => void;
}> = ({ item, spec, onCopy, onUpdateFields }) => {
  const { L, locale } = useExtI18n();
  const isEn = locale === 'en';
  const [revealed, setRevealed] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (revealed.size === 0) return;
    const hideAll = () => setRevealed(new Set());
    const timer = window.setTimeout(hideAll, 30_000);
    window.addEventListener('blur', hideAll);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('blur', hideAll);
    };
  }, [revealed]);

  const toggle = (key: string) => {
    setRevealed((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const expiry = getTemplateExpiryStatus(item.fields);
  const dbUri = spec.id === 'database' ? formatDatabaseUri(item.fields) : null;
  const sshCmd = spec.id === 'server' ? formatServerSshCommand(item.fields) : null;
  const apiSnips = spec.id === 'api_key' ? formatApiSnippets(item.fields) : null;
  const wifiQr = spec.id === 'wifi' ? formatWifiQrPayload(item.fields) : null;
  const visibleFields = item.fields.filter((f) => !f.name.startsWith('aw:'));
  const findSpec = (name: string) =>
    spec.fields.find((sf) => sf.name.toLowerCase() === name.toLowerCase());

  const toggleRecovery = (fieldName: string, codeIdx: number) => {
    if (!onUpdateFields) return;
    const f = item.fields.find((x) => x.name === fieldName);
    if (!f) return;
    const entries = parseRecoveryCodes(f.value);
    if (!entries[codeIdx]) return;
    entries[codeIdx] = { ...entries[codeIdx], used: !entries[codeIdx].used };
    const nextVal = serializeRecoveryCodes(entries);
    onUpdateFields(item.fields.map((x) => (x.name === fieldName ? { ...x, value: nextVal } : x)));
  };

  return (
    <div className="space-y-2.5">
      {expiry && (
        <div
          className={`px-3 py-2 rounded-xl text-[11px] font-semibold flex items-center justify-between border ${
            expiry.state === 'expired'
              ? 'bg-rose-500/10 border-rose-500/30 text-rose-600 dark:text-rose-300'
              : expiry.state === 'soon'
                ? 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300'
                : 'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
          }`}
        >
          <span>
            {expiry.state === 'expired'
              ? L(`已过期 ${Math.abs(expiry.daysLeft)} 天`, `Expired ${Math.abs(expiry.daysLeft)}d ago`)
              : expiry.state === 'soon'
                ? L(`距到期 ${expiry.daysLeft} 天`, `Expires in ${expiry.daysLeft}d`)
                : L('有效期正常', 'Active')}
          </span>
          <span className="font-mono-code">{expiry.dateStr}</span>
        </div>
      )}

      {(dbUri || sshCmd || apiSnips?.envExport || apiSnips?.bearerHeader) && (
        <div className="flex flex-wrap gap-1.5">
          {dbUri && (
            <button
              type="button"
              onClick={() => onCopy(dbUri, L('连接 URI', 'Connection URI'))}
              className="px-2.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
            >
              <Copy className="w-3 h-3" />
              {L('复制连接 URI', 'Copy URI')}
            </button>
          )}
          {sshCmd && (
            <button
              type="button"
              onClick={() => onCopy(sshCmd, L('SSH 命令', 'SSH Command'))}
              className="px-2.5 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold font-mono-code flex items-center gap-1 cursor-pointer"
            >
              <Terminal className="w-3 h-3" />
              {sshCmd}
            </button>
          )}
          {apiSnips?.envExport && (
            <button
              type="button"
              onClick={() => onCopy(apiSnips.envExport!, 'export')}
              className="px-2.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
            >
              <Copy className="w-3 h-3" />
              export
            </button>
          )}
          {apiSnips?.bearerHeader && (
            <button
              type="button"
              onClick={() => onCopy(apiSnips.bearerHeader!, 'Bearer')}
              className="px-2.5 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
            >
              <Copy className="w-3 h-3" />
              Bearer
            </button>
          )}
        </div>
      )}

      {wifiQr && (
        <ExtWifiQrCard payload={wifiQr} ssid={getTemplateFieldValue(item.fields, 'SSID')} />
      )}

      <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
        {visibleFields.map((f, idx) => {
          const sf = findSpec(f.name);
          const isHidden = f.type === FieldType.Hidden;
          const isRev = !isHidden || revealed.has(f.name);
          const pres = sf ? resolveTemplateFieldPresentation(spec.id, sf, item.fields) : null;
          const label = pres ? L(pres.labelZh, pres.labelEn) : f.name;
          const isSeed = sf?.kind === 'seed' || (spec.id === 'crypto_wallet' && /seed|mnemonic|助记词/i.test(f.name));
          const isRecovery = sf?.kind === 'recovery' || (spec.id === 'recovery_codes' && /recovery|恢复码/i.test(f.name));
          const isEnv = sf?.kind === 'env' || (spec.id === 'env_vars' && /variables|env/i.test(f.name));
          const isUrlField = sf?.kind === 'url' || /^https?:\/\//i.test(f.value.trim());
          const safeHref = isUrlField ? sanitizeSafeHttpUrl(f.value) : null;

          if (isSeed && f.value.trim()) {
            const words = splitSeedWords(f.value);
            return (
              <div key={`${f.name}-${idx}`} className="p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[11px] font-medium text-slate-500">
                    {label} ({words.length})
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => toggle(f.name)}
                      className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {isRev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => onCopy(f.value, label)}
                      className="px-2 py-0.5 rounded-lg bg-amber-500/15 text-amber-700 dark:text-amber-300 text-[10.5px] font-semibold cursor-pointer"
                    >
                      {L('复制', 'Copy')}
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-1.5">
                  {words.map((w, wi) => (
                    <div
                      key={wi}
                      className="px-2 py-1 rounded-lg bg-slate-50 dark:bg-slate-900 border border-slate-200/70 dark:border-slate-800 text-[11px] font-mono-code flex items-center gap-1"
                    >
                      <span className="text-[9.5px] text-slate-400 w-3.5 text-right">{wi + 1}.</span>
                      <span className="truncate font-semibold">{isRev ? w : '••••'}</span>
                    </div>
                  ))}
                </div>
              </div>
            );
          }

          if (isRecovery && f.value.trim()) {
            const entries = parseRecoveryCodes(f.value);
            return (
              <div key={`${f.name}-${idx}`} className="p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[11px] font-medium text-slate-500">{label}</span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => toggle(f.name)}
                      className="p-1 rounded-lg text-slate-400 hover:text-slate-700 cursor-pointer"
                    >
                      {isRev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(entries.filter((e) => !e.used).map((e) => e.code).join('\n'), label)
                      }
                      className="px-2 py-0.5 rounded-lg bg-blue-500/15 text-blue-600 dark:text-blue-300 text-[10.5px] font-semibold cursor-pointer"
                    >
                      {L('复制未用', 'Unused')}
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  {entries.map((entry, ci) => (
                    <div
                      key={ci}
                      className={`px-2 py-1.5 rounded-lg border text-[11px] font-mono-code flex items-center justify-between gap-1 ${
                        entry.used
                          ? 'opacity-50 bg-slate-50 dark:bg-slate-900 border-slate-200/60 dark:border-slate-800'
                          : 'bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => toggleRecovery(f.name, ci)}
                        className="flex items-center gap-1 min-w-0 cursor-pointer"
                      >
                        {entry.used ? (
                          <CheckCircle2 className="w-3 h-3 text-emerald-500 shrink-0" />
                        ) : (
                          <Circle className="w-3 h-3 text-slate-400 shrink-0" />
                        )}
                        <span className={entry.used ? 'line-through truncate' : 'truncate'}>
                          {isRev ? entry.code : '••••••'}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onCopy(entry.code, label)}
                        className="text-slate-400 hover:text-blue-500 cursor-pointer"
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            );
          }

          if (isEnv && f.value.trim()) {
            return (
              <div key={`${f.name}-${idx}`} className="p-3">
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[11px] font-medium text-slate-500">{label}</span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => toggle(f.name)}
                      className="p-1 text-slate-400 cursor-pointer"
                    >
                      {isRev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => onCopy(f.value, '.env')}
                      className="px-2 py-0.5 rounded-lg bg-violet-500/15 text-violet-600 dark:text-violet-300 text-[10.5px] font-semibold cursor-pointer"
                    >
                      {L('复制', 'Copy')}
                    </button>
                  </div>
                </div>
                <pre className="p-2 rounded-xl bg-slate-950 text-slate-200 text-[10.5px] font-mono-code overflow-x-auto max-h-36">
                  {isRev
                    ? f.value
                    : f.value
                        .split(/\r?\n/)
                        .map((l) => (l.includes('=') ? `${l.slice(0, l.indexOf('='))}=••••••` : '••••••'))
                        .join('\n')}
                </pre>
              </div>
            );
          }

          if (!f.value) return null;

          return (
            <div
              key={`${f.name}-${idx}`}
              className="px-3.5 py-2.5 flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/60"
            >
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {label}
                </div>
                <div className="mt-0.5 text-[12.5px] font-mono-code text-slate-900 dark:text-slate-100 break-all">
                  {f.type === FieldType.Boolean
                    ? f.value === 'true'
                      ? L('是', 'Yes')
                      : L('否', 'No')
                    : isRev
                      ? f.value
                      : '••••••••••••••••'}
                </div>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                {safeHref && (
                  <a
                    href={safeHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="p-1.5 rounded-lg text-slate-400 hover:text-blue-500"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
                {isHidden && (
                  <button
                    type="button"
                    onClick={() => toggle(f.name)}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    {isRev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => onCopy(f.value, label)}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-blue-500 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const ExtCryptoWalletGenerator: React.FC<{
  existingMnemonic?: string;
  onGenerated: (wallet: GeneratedCryptoWallet, passphrase: string) => void;
}> = ({ existingMnemonic, onGenerated }) => {
  const { L } = useExtI18n();
  const [chain, setChain] = useState<WalletChain>('evm');
  const [words, setWords] = useState<12 | 24>(12);
  const [passphrase, setPassphrase] = useState('');
  const [useExisting, setUseExisting] = useState(false);
  const [err, setErr] = useState('');

  const run = () => {
    setErr('');
    try {
      const w =
        useExisting && existingMnemonic?.trim()
          ? deriveCryptoWalletFromMnemonic(chain, existingMnemonic, passphrase)
          : generateCryptoWallet(chain, words, passphrase);
      onGenerated(w, passphrase);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="rounded-2xl border border-amber-500/30 bg-amber-500/[0.06] p-3 space-y-2">
      <div className="flex items-center justify-between text-[11px] font-bold text-amber-700 dark:text-amber-300">
        <span className="inline-flex items-center gap-1.5">
          <Wallet className="w-3.5 h-3.5" />
          {L('一键生成钱包', 'Generate Crypto Wallet')}
        </span>
        <span className="font-mono-code text-[10px] opacity-80">EVM / SOL / BTC</span>
      </div>
      <div className="grid grid-cols-2 gap-1.5">
        <AsterSelect
          compact
          value={chain}
          onChange={(v) => setChain(v as WalletChain)}
          className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-xl text-[11.5px] font-semibold bg-white dark:bg-[#1A1F2B] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100 cursor-pointer"
          options={[
            { value: 'evm', label: 'EVM (ETH / L2)' },
            { value: 'solana', label: 'Solana (SOL)' },
            { value: 'bitcoin', label: 'Bitcoin (bc1q)' },
          ]}
        />
        <AsterSelect
          compact
          value={String(words)}
          onChange={(v) => setWords(Number(v) as 12 | 24)}
          className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-xl text-[11.5px] font-semibold bg-white dark:bg-[#1A1F2B] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100 cursor-pointer"
          options={[
            { value: '12', label: L('12 词助记词', '12 Words') },
            { value: '24', label: L('24 词助记词', '24 Words') },
          ]}
        />
      </div>
      <div className="flex items-center gap-1.5">
        <input
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          placeholder={L('可选 BIP-39 短语', 'Optional passphrase')}
          className="flex-1 min-w-0 px-2.5 py-1.5 rounded-xl text-[11.5px] bg-white dark:bg-[#1A1F2B] border border-slate-200 dark:border-slate-700"
        />
        <button
          type="button"
          onClick={run}
          className="px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-white text-[11.5px] font-bold flex items-center gap-1 shrink-0 cursor-pointer"
        >
          <RefreshCw className="w-3 h-3" />
          {L('生成钱包', 'Generate')}
        </button>
      </div>
      {existingMnemonic && existingMnemonic.trim().split(/\s+/).length >= 12 && (
        <label className="flex items-center gap-1.5 text-[10.5px] text-slate-500 cursor-pointer">
          <input
            type="checkbox"
            checked={useExisting}
            onChange={(e) => setUseExisting(e.target.checked)}
          />
          {L('从下方已有助记词派生', 'Derive from existing Seed Phrase')}
        </label>
      )}
      {err && <div className="text-[11px] text-rose-500">{err}</div>}
    </div>
  );
};

export function applyExtWalletFields(
  current: DecryptedField[],
  w: GeneratedCryptoWallet,
  passphrase: string,
): DecryptedField[] {
  const map = new Map<string, DecryptedField>();
  for (const f of current) map.set(f.name.toLowerCase(), f);
  const put = (name: string, value: string, hidden: boolean) => {
    map.set(name.toLowerCase(), {
      name,
      value,
      type: hidden ? FieldType.Hidden : FieldType.Text,
      linkedId: null,
    });
  };
  put(TEMPLATE_FIELD_KEY, 'crypto_wallet', false);
  put('Network', w.network, false);
  put('Address', w.address, false);
  put('Public Key', w.publicKey, false);
  put('Derivation Path', w.derivationPath, false);
  put('Private Key', w.privateKey, true);
  put('Seed Phrase', w.mnemonic, true);
  if (passphrase) put('Passphrase', passphrase, true);
  const order = [
    TEMPLATE_FIELD_KEY,
    'network',
    'address',
    'public key',
    'derivation path',
    'private key',
    'seed phrase',
    'passphrase',
  ];
  const out: DecryptedField[] = [];
  for (const k of order) {
    const f = map.get(k);
    if (f) {
      out.push(f);
      map.delete(k);
    }
  }
  for (const rest of map.values()) out.push(rest);
  return out;
}

export const ExtTypePickerDropdown: React.FC<{
  itemType: CipherType;
  selectedTemplateId: string | null;
  templates: VaultTemplateSpec[];
  onSelectNative: (t: CipherType) => void;
  onSelectTemplate: (spec: VaultTemplateSpec) => void;
}> = ({ itemType, selectedTemplateId, templates, onSelectNative, onSelectTemplate }) => {
  const { L, locale } = useExtI18n();
  const isEn = locale === 'en';
  const [open, setOpen] = useState(false);

  const nativeOpts: Array<{
    type: CipherType;
    label: string;
    Icon: React.FC<{ className?: string }>;
    color: string;
  }> = [
    { type: CipherType.Login, label: L('登录账号', 'Login'), Icon: KeyRound, color: 'text-blue-500' },
    { type: CipherType.Card, label: L('支付卡', 'Card'), Icon: CreditCard, color: 'text-emerald-500' },
    { type: CipherType.Identity, label: L('身份资料', 'Identity'), Icon: User, color: 'text-violet-500' },
    { type: CipherType.SecureNote, label: L('安全笔记', 'Secure Note'), Icon: FileText, color: 'text-amber-500' },
    { type: CipherType.SshKey, label: L('SSH 密钥', 'SSH Key'), Icon: Terminal, color: 'text-sky-500' },
  ];

  const activeTemplate = selectedTemplateId
    ? templates.find((tpl) => tpl.id === selectedTemplateId) ?? null
    : null;
  const activeNative = nativeOpts.find((o) => o.type === itemType) ?? nativeOpts[0];

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full px-3 py-2 text-xs rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white flex items-center justify-between gap-2 hover:border-slate-300 dark:hover:border-slate-600 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 transition cursor-pointer"
      >
        <span className="flex items-center gap-2 min-w-0">
          {activeTemplate ? (
            <>
              <ExtTemplateIcon
                icon={activeTemplate.icon}
                className="w-3.5 h-3.5 shrink-0"
                style={{ color: sanitizeHexAccent(activeTemplate.accent) }}
              />
              <span className="truncate font-medium">{getTemplateName(activeTemplate, locale)}</span>
            </>
          ) : (
            <>
              <activeNative.Icon className={`w-3.5 h-3.5 ${activeNative.color} shrink-0`} />
              <span className="truncate font-medium">{activeNative.label}</span>
            </>
          )}
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 text-slate-400 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
          <div className="absolute left-0 right-0 mt-1.5 max-h-[300px] overflow-y-auto aw-scroll z-30 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 shadow-xl py-1 animate-fade-up">
            <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
              {L('基础类型', 'Standard Types')}
            </div>
            {nativeOpts.map(({ type, label, Icon, color }) => {
              const selected = !selectedTemplateId && itemType === type;
              return (
                <button
                  key={type}
                  type="button"
                  onClick={() => {
                    onSelectNative(type);
                    setOpen(false);
                  }}
                  className={`w-full flex items-center justify-between gap-2.5 px-3 py-1.5 text-xs transition cursor-pointer ${
                    selected
                      ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold'
                      : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-3.5 h-3.5 ${color} shrink-0`} />
                    <span className="truncate">{label}</span>
                  </span>
                  {selected && <Check className="w-3.5 h-3.5 shrink-0" />}
                </button>
              );
            })}
            {templates.length > 0 && (
              <>
                <div className="my-1 border-t border-slate-100 dark:border-slate-800" />
                <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  {L('扩展模板', 'Templates')}
                </div>
                {templates.map((tpl) => {
                  const selected = selectedTemplateId === tpl.id;
                  return (
                    <button
                      key={tpl.id}
                      type="button"
                      onClick={() => {
                        onSelectTemplate(tpl);
                        setOpen(false);
                      }}
                      className={`w-full flex items-center justify-between gap-2.5 px-3 py-1.5 text-xs transition cursor-pointer ${
                        selected
                          ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold'
                          : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <ExtTemplateIcon
                          icon={tpl.icon}
                          className="w-3.5 h-3.5 shrink-0"
                          style={{ color: sanitizeHexAccent(tpl.accent) }}
                        />
                        <span className="truncate">{getTemplateName(tpl, locale)}</span>
                      </span>
                      {selected && <Check className="w-3.5 h-3.5 shrink-0" />}
                    </button>
                  );
                })}
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
};

export const DEFAULT_EXT_INLINE_GEN: PasswordOptions = {
  ...DEFAULT_GENERATOR_OPTIONS,
  mode: 'password',
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  wordCount: 5,
  separator: '-',
  capitalize: true,
  includeNumber: true,
  pinLength: 6,
};

export const ExtInlinePasswordGenerator: React.FC<{
  options: PasswordOptions;
  onChange: (next: PasswordOptions) => void;
  onGenerate: (opts: PasswordOptions) => void;
}> = ({ options, onChange, onGenerate }) => {
  const { L } = useExtI18n();

  const apply = (patch: Partial<PasswordOptions>) => {
    const next: PasswordOptions = { ...options, ...patch };
    onChange(next);
    onGenerate(next);
  };

  const toggleCharset = (key: 'uppercase' | 'lowercase' | 'numbers' | 'symbols') => {
    const count = [options.uppercase, options.lowercase, options.numbers, options.symbols].filter(
      Boolean,
    ).length;
    if (options[key] && count <= 1) return;
    apply({ [key]: !options[key] });
  };

  return (
    <div className="mt-1.5 p-2.5 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 space-y-2">
      <div className="flex items-center justify-between gap-1.5">
        <div className="flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-200/75 dark:bg-slate-900">
          {(
            [
              ['password', L('随机密码', 'Password')],
              ['passphrase', L('短语', 'Phrase')],
              ['pin', 'PIN'],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              type="button"
              onClick={() => apply({ mode: m })}
              className={`px-2 py-0.5 rounded-md text-[10.5px] font-semibold transition cursor-pointer ${
                options.mode === m
                  ? 'bg-[#0A66FF] text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => onGenerate(options)}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-blue-500/12 text-blue-600 dark:text-blue-400 text-[10.5px] font-semibold cursor-pointer"
        >
          <RefreshCw className="w-3 h-3" />
          {L('换一个', 'Refresh')}
        </button>
      </div>

      {options.mode === 'passphrase' ? (
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="text-[10.5px] text-slate-500 w-14 shrink-0">
              {L(`词数: ${options.wordCount}`, `Words: ${options.wordCount}`)}
            </span>
            <input
              type="range"
              min={3}
              max={8}
              value={options.wordCount}
              onChange={(e) => apply({ wordCount: Number(e.target.value) })}
              className="flex-1 accent-blue-600 cursor-pointer"
            />
          </div>
          <div className="flex flex-wrap gap-1">
            <button
              type="button"
              onClick={() => apply({ capitalize: !options.capitalize })}
              className={`px-2 py-0.5 rounded-md text-[10.5px] font-semibold border cursor-pointer ${
                options.capitalize
                  ? 'bg-blue-500/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                  : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              {L('首字母大写', 'Capitalize')}
            </button>
            <button
              type="button"
              onClick={() => apply({ includeNumber: !options.includeNumber })}
              className={`px-2 py-0.5 rounded-md text-[10.5px] font-semibold border cursor-pointer ${
                options.includeNumber
                  ? 'bg-blue-500/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                  : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              {L('含数字', 'Number')}
            </button>
          </div>
        </div>
      ) : options.mode === 'pin' ? (
        <div className="flex items-center gap-2">
          <span className="text-[10.5px] text-slate-500 w-14 shrink-0">
            {L(`长度: ${options.pinLength}`, `Len: ${options.pinLength}`)}
          </span>
          <input
            type="range"
            min={4}
            max={12}
            value={options.pinLength}
            onChange={(e) => apply({ pinLength: Number(e.target.value) })}
            className="flex-1 accent-blue-600 cursor-pointer"
          />
        </div>
      ) : (
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="text-[10.5px] text-slate-500 w-14 shrink-0">
              {L(`长度: ${options.length}`, `Len: ${options.length}`)}
            </span>
            <input
              type="range"
              min={8}
              max={48}
              value={options.length}
              onChange={(e) => apply({ length: Number(e.target.value) })}
              className="flex-1 accent-blue-600 cursor-pointer"
            />
          </div>
          <div className="flex flex-wrap gap-1">
            {(
              [
                ['uppercase', 'A-Z'],
                ['lowercase', 'a-z'],
                ['numbers', '0-9'],
                ['symbols', '!@#'],
              ] as const
            ).map(([key, lbl]) => (
              <button
                key={key}
                type="button"
                onClick={() => toggleCharset(key)}
                className={`px-2 py-0.5 rounded-md text-[10.5px] font-semibold font-mono-code border cursor-pointer ${
                  options[key]
                    ? 'bg-blue-500/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                    : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-500'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export { generateSecret, SlidersHorizontal };
