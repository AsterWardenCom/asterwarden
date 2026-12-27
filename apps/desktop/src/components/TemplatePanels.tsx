import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { AsterSelect } from './AsterSelect';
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
  FileText,
  IdCard,
  KeyRound,
  Landmark,
  Plus,
  QrCode,
  RefreshCw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Trash2,
  User,
  Wallet,
  Wifi,
  X,
} from 'lucide-react';
import {
  BUILTIN_TEMPLATES,
  formatApiSnippets,
  formatDatabaseUri,
  formatServerSshCommand,
  formatWifiQrPayload,
  getTemplateExpiryStatus,
  getTemplateFieldValue,
  getTemplateName,
  parseRecoveryCodes,
  serializeCustomTemplateItem,
  serializeRecoveryCodes,
  splitSeedWords,
  TEMPLATE_FIELD_KEY,
  type CustomTemplateDefinition,
  type TemplateIconId,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import { useI18n } from '../i18n';
import type { CipherType, DecryptedField, VaultItem } from '../types';

export const TemplateIcon: React.FC<{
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

export const WifiQrCard: React.FC<{ payload: string; ssid: string }> = ({ payload, ssid }) => {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [svg, setSvg] = useState<string>('');
  const [open, setOpen] = useState(true);

  useEffect(() => {
    let active = true;
    QRCode.toString(payload, {
      type: 'svg',
      margin: 1,
      width: 156,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((res) => {
        if (active) setSvg(res);
      })
      .catch(() => {
        if (active) setSvg('');
      });
    return () => {
      active = false;
    };
  }, [payload]);

  if (!svg) return null;

  return (
    <div className="rounded-2xl border border-[var(--aw-border)] bg-[var(--aw-card)] p-4">
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-200">
          <QrCode className="w-4 h-4 text-sky-500" />
          <span>{isEn ? 'Wi-Fi Scan to Connect' : '扫码连接 Wi-Fi'}</span>
        </div>
        <button
          onClick={() => setOpen((v) => !v)}
          className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
        >
          {open ? (isEn ? 'Hide QR' : '收起二维码') : isEn ? 'Show QR' : '显示二维码'}
        </button>
      </div>
      {open && (
        <div className="flex items-center gap-4 pt-1">
          <div
            className="w-[144px] h-[144px] rounded-xl bg-white p-2 border border-slate-200 shrink-0 [&>svg]:w-full [&>svg]:h-full"
            dangerouslySetInnerHTML={{ __html: svg }}
          />
          <div className="text-xs text-slate-500 dark:text-slate-400 space-y-1">
            <div className="font-semibold text-slate-800 dark:text-slate-100">{ssid}</div>
            <div>
              {isEn
                ? 'Point your phone camera at this offline QR code to join the network instantly.'
                : '使用手机相机扫描此离线生成的二维码，即可直接加入该无线网络。'}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

interface TemplateDetailSectionProps {
  item: VaultItem;
  spec: VaultTemplateSpec;
  onCopy: (value: string, label: string) => void;
  onSaveItem?: (item: VaultItem) => void;
  requireReprompt: (action: () => void) => void;
}

export const TemplateDetailSection: React.FC<TemplateDetailSectionProps> = ({
  item,
  spec,
  onCopy,
  onSaveItem,
  requireReprompt,
}) => {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [revealed, setRevealed] = useState<Set<string>>(new Set());

  useEffect(() => {
    setRevealed(new Set());
  }, [item.id]);

  const guarded = (fn: () => void) => {
    if (item.reprompt) requireReprompt(fn);
    else fn();
  };

  const toggleReveal = (key: string) => {
    if (revealed.has(key)) {
      setRevealed((prev) => {
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    } else {
      guarded(() => {
        setRevealed((prev) => new Set(prev).add(key));
      });
    }
  };

  const expiry = getTemplateExpiryStatus(item.fields);
  const dbUri = spec.id === 'database' ? formatDatabaseUri(item.fields) : null;
  const sshCmd = spec.id === 'server' ? formatServerSshCommand(item.fields) : null;
  const apiSnips = spec.id === 'api_key' ? formatApiSnippets(item.fields) : null;
  const wifiQr = spec.id === 'wifi' ? formatWifiQrPayload(item.fields) : null;

  const displayFields = item.fields.filter((f) => !f.name.startsWith('aw:'));
  const findSpecField = (name: string) =>
    spec.fields.find((sf) => sf.name.toLowerCase() === name.toLowerCase());

  const handleToggleRecoveryCode = (fieldIndex: number, codeIdx: number) => {
    if (!onSaveItem) return;
    const targetField = displayFields[fieldIndex];
    if (!targetField) return;
    const entries = parseRecoveryCodes(targetField.value);
    if (!entries[codeIdx]) return;
    entries[codeIdx] = { ...entries[codeIdx], used: !entries[codeIdx].used };
    const nextValue = serializeRecoveryCodes(entries);
    const nextFields = item.fields.map((f) =>
      f.name === targetField.name ? { ...f, value: nextValue } : f,
    );
    onSaveItem({ ...item, fields: nextFields });
  };

  return (
    <div className="space-y-4">
      {/* Expiry Banner */}
      {expiry && (
        <div
          className={`rounded-2xl px-4 py-3 border text-xs flex items-center justify-between ${
            expiry.state === 'expired'
              ? 'bg-rose-500/10 border-rose-500/30 text-rose-600 dark:text-rose-300'
              : expiry.state === 'soon'
                ? 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300'
                : 'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
          }`}
        >
          <span className="font-semibold">
            {expiry.state === 'expired'
              ? isEn
                ? `Expired ${Math.abs(expiry.daysLeft)} days ago`
                : `已过期 ${Math.abs(expiry.daysLeft)} 天`
              : expiry.state === 'soon'
                ? isEn
                  ? `Expires in ${expiry.daysLeft} days`
                  : `距到期还有 ${expiry.daysLeft} 天`
                : isEn
                  ? `Valid until ${expiry.dateStr}`
                  : `有效期至 ${expiry.dateStr}`}
          </span>
          <span className="font-mono opacity-80">{expiry.dateStr}</span>
        </div>
      )}

      {/* Template Quick Actions Bar */}
      {(dbUri || sshCmd || apiSnips?.envExport || apiSnips?.bearerHeader) && (
        <div className="rounded-2xl border border-blue-500/25 bg-blue-500/[0.06] p-3.5 flex flex-wrap items-center gap-2">
          {dbUri && (
            <button
              onClick={() => guarded(() => onCopy(dbUri, isEn ? 'Connection URI' : '数据库连接 URI'))}
              className="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
              {isEn ? 'Copy Connection URI' : '一键复制连接 URI'}
            </button>
          )}
          {sshCmd && (
            <button
              onClick={() => onCopy(sshCmd, isEn ? 'SSH Command' : 'SSH 连接命令')}
              className="px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span className="font-mono">{sshCmd}</span>
            </button>
          )}
          {apiSnips?.envExport && (
            <button
              onClick={() => guarded(() => onCopy(apiSnips.envExport!, 'export'))}
              className="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
              {isEn ? 'Copy export' : '复制 export 语句'}
            </button>
          )}
          {apiSnips?.bearerHeader && (
            <button
              onClick={() => guarded(() => onCopy(apiSnips.bearerHeader!, 'Bearer Header'))}
              className="px-3 py-1.5 rounded-xl bg-slate-800 dark:bg-slate-700 hover:bg-slate-700 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
              {isEn ? 'Copy Bearer Header' : '复制 Bearer 请求头'}
            </button>
          )}
        </div>
      )}

      {/* Wi-Fi QR Code */}
      {wifiQr && (
        <WifiQrCard
          payload={wifiQr}
          ssid={getTemplateFieldValue(item.fields, 'SSID', 'Network Name')}
        />
      )}

      {/* Structured Template Fields */}
      <div className="rounded-2xl border border-[var(--aw-border)] bg-[var(--aw-card)] divide-y divide-[var(--aw-border)] overflow-hidden">
        {displayFields.map((f, idx) => {
          const sf = findSpecField(f.name);
          const isHidden = f.hidden || f.fieldType === 1;
          const isRevealed = !isHidden || revealed.has(f.name);
          const label = sf ? (isEn ? sf.labelEn : sf.labelZh) : f.name;
          const isSeed = sf?.kind === 'seed' || (spec.id === 'crypto_wallet' && /seed|mnemonic|助记词/i.test(f.name));
          const isRecovery = sf?.kind === 'recovery' || (spec.id === 'recovery_codes' && /recovery|恢复码/i.test(f.name));
          const isEnv = sf?.kind === 'env' || (spec.id === 'env_vars' && /variables|env/i.test(f.name));
          const isUrl = sf?.kind === 'url' || /^https?:\/\//i.test(f.value.trim());

          // Special Seed Phrase 12/24-Word Numbered Grid
          if (isSeed && f.value.trim()) {
            const words = splitSeedWords(f.value);
            return (
              <div key={`${f.name}-${idx}`} className="p-4">
                <div className="flex items-center justify-between mb-2.5">
                  <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    {label} ({words.length} {isEn ? 'words' : '词'})
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => toggleReveal(f.name)}
                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 cursor-pointer"
                    >
                      {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      {isRevealed ? (isEn ? 'Hide' : '隐藏') : isEn ? 'Reveal' : '查看助记词'}
                    </button>
                    <button
                      onClick={() => guarded(() => onCopy(f.value, label))}
                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-amber-500/15 hover:bg-amber-500/25 text-amber-700 dark:text-amber-300 flex items-center gap-1 cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      {isEn ? 'Copy Phrase' : '复制助记词'}
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {words.map((word, wi) => (
                    <div
                      key={wi}
                      className="px-2.5 py-1.5 rounded-xl bg-slate-100/80 dark:bg-slate-800/70 border border-[var(--aw-border)] flex items-center gap-2 text-xs font-mono"
                    >
                      <span className="text-[10px] text-slate-400 w-4 text-right select-none">
                        {wi + 1}.
                      </span>
                      <span className="font-semibold text-slate-800 dark:text-slate-100">
                        {isRevealed ? word : '•••••'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            );
          }

          // Special Interactive 2FA Recovery Codes Checklist
          if (isRecovery && f.value.trim()) {
            const entries = parseRecoveryCodes(f.value);
            const unused = entries.filter((e) => !e.used).length;
            return (
              <div key={`${f.name}-${idx}`} className="p-4">
                <div className="flex items-center justify-between mb-2.5">
                  <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    {label} · {isEn ? `${unused}/${entries.length} unused` : `剩余 ${unused}/${entries.length} 个可用`}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => toggleReveal(f.name)}
                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 cursor-pointer"
                    >
                      {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      {isRevealed ? (isEn ? 'Hide' : '隐藏') : isEn ? 'Reveal' : '显示'}
                    </button>
                    <button
                      onClick={() =>
                        guarded(() =>
                          onCopy(
                            entries
                              .filter((e) => !e.used)
                              .map((e) => e.code)
                              .join('\n'),
                            label,
                          ),
                        )
                      }
                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-blue-500/15 hover:bg-blue-500/25 text-blue-600 dark:text-blue-300 flex items-center gap-1 cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      {isEn ? 'Copy Unused' : '复制未用'}
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  {entries.map((entry, ci) => (
                    <div
                      key={ci}
                      className={`px-3 py-2 rounded-xl border flex items-center justify-between gap-2 text-xs font-mono transition ${
                        entry.used
                          ? 'bg-slate-100/50 dark:bg-slate-900/40 border-[var(--aw-border)] opacity-55'
                          : 'bg-slate-100/90 dark:bg-slate-800/70 border-[var(--aw-border)]'
                      }`}
                    >
                      <button
                        onClick={() => handleToggleRecoveryCode(idx, ci)}
                        className="flex items-center gap-2 min-w-0 text-left cursor-pointer"
                        title={isEn ? 'Mark used / unused' : '标记已使用 / 未使用'}
                      >
                        {entry.used ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                        ) : (
                          <Circle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        )}
                        <span className={entry.used ? 'line-through truncate' : 'truncate'}>
                          {isRevealed ? entry.code : '••••••••'}
                        </span>
                      </button>
                      <button
                        onClick={() => guarded(() => onCopy(entry.code, label))}
                        className="p-1 rounded hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            );
          }

          // Special Multiline `.env` Block
          if (isEnv && f.value.trim()) {
            return (
              <div key={`${f.name}-${idx}`} className="p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    {label}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => toggleReveal(f.name)}
                      className="px-2 py-1 rounded-lg text-[11px] bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 flex items-center gap-1 cursor-pointer"
                    >
                      {isRevealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                      {isRevealed ? (isEn ? 'Hide' : '隐藏') : isEn ? 'Reveal' : '显示'}
                    </button>
                    <button
                      onClick={() => guarded(() => onCopy(f.value, '.env'))}
                      className="px-2 py-1 rounded-lg text-[11px] bg-violet-500/15 text-violet-600 dark:text-violet-300 flex items-center gap-1 cursor-pointer"
                    >
                      <Copy className="w-3 h-3" />
                      {isEn ? 'Copy .env' : '复制 .env'}
                    </button>
                  </div>
                </div>
                <pre className="p-3 rounded-xl bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto max-h-56">
                  {isRevealed
                    ? f.value
                    : f.value
                        .split(/\r?\n/)
                        .map((l) => {
                          const eq = l.indexOf('=');
                          return eq > 0 ? `${l.slice(0, eq)}=••••••••` : '••••••••';
                        })
                        .join('\n')}
                </pre>
              </div>
            );
          }

          // Standard Field Row (Public Key / Address always visible, Private Key / Secret hidden!)
          return (
            <div
              key={`${f.name}-${idx}`}
              className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition"
            >
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {label}
                </div>
                <div className="text-sm font-mono text-slate-900 dark:text-slate-100 break-all mt-0.5">
                  {f.fieldType === 2 ? (
                    f.value === 'true' ? (isEn ? 'Yes' : '是') : isEn ? 'No' : '否'
                  ) : !f.value ? (
                    <span className="text-slate-400 italic text-xs font-sans">
                      {isEn ? '(empty)' : '（空）'}
                    </span>
                  ) : isRevealed ? (
                    f.value
                  ) : (
                    '••••••••••••••••••••'
                  )}
                </div>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                {isUrl && f.value.trim() && (
                  <button
                    onClick={() => window.asterwarden.openExternal(f.value.trim())}
                    className="p-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-700/70 text-slate-500 cursor-pointer"
                    title={isEn ? 'Open URL' : '打开链接'}
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                )}
                {isHidden && f.value && (
                  <button
                    onClick={() => toggleReveal(f.name)}
                    className="p-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-700/70 text-slate-500 cursor-pointer"
                    title={isRevealed ? (isEn ? 'Hide' : '隐藏') : isEn ? 'Reveal' : '显示'}
                  >
                    {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                )}
                {f.value && (
                  <button
                    onClick={() =>
                      isHidden ? guarded(() => onCopy(f.value, label)) : onCopy(f.value, label)
                    }
                    className="p-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-700/70 text-slate-500 hover:text-blue-500 cursor-pointer"
                    title={isEn ? 'Copy' : '复制'}
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

interface GeneratedWalletPayload {
  chain: string;
  network: string;
  address: string;
  publicKey: string;
  privateKey: string;
  mnemonic: string;
  derivationPath: string;
}

export const CryptoWalletGeneratorPanel: React.FC<{
  existingMnemonic?: string;
  onGenerated: (wallet: GeneratedWalletPayload, passphrase: string) => void;
  onToast: (msg: string) => void;
}> = ({ existingMnemonic, onGenerated, onToast }) => {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [chain, setChain] = useState<'evm' | 'solana' | 'bitcoin'>('evm');
  const [wordCount, setWordCount] = useState<12 | 24>(12);
  const [passphrase, setPassphrase] = useState('');
  const [deriveFromExisting, setDeriveFromExisting] = useState(false);
  const [busy, setBusy] = useState(false);

  const handleGenerate = async () => {
    setBusy(true);
    try {
      const res = await window.asterwarden.invoke<GeneratedWalletPayload>(
        'generate_crypto_wallet',
        {
          chain,
          wordCount,
          passphrase,
          mnemonic: deriveFromExisting && existingMnemonic ? existingMnemonic : undefined,
        },
      );
      onGenerated(res, passphrase);
      onToast(
        isEn
          ? `Generated ${res.network} wallet (${res.derivationPath})`
          : `已生成 ${res.network} 钱包（${res.derivationPath}）`,
      );
    } catch (e) {
      onToast(`${isEn ? 'Wallet generation failed' : '钱包生成失败'}: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-2xl border border-amber-500/30 bg-amber-500/[0.06] p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-bold text-amber-700 dark:text-amber-300">
          <Wallet className="w-4 h-4" />
          <span>{isEn ? 'One-Click Crypto Wallet Generator' : '一键生成标准加密货币钱包'}</span>
        </div>
        <span className="text-[10.5px] font-mono text-amber-600/80 dark:text-amber-400/80">
          BIP-39 · BIP-32 · SLIP-0010
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        <AsterSelect
          value={chain}
          onChange={(v) => setChain(v as 'evm' | 'solana' | 'bitcoin')}
          className="inline-flex items-center justify-between gap-2 px-3 py-2 rounded-xl text-xs font-semibold bg-[var(--aw-card)] border border-[var(--aw-border)] hover:border-amber-500/60 text-slate-800 dark:text-slate-100 cursor-pointer"
          options={[
            { value: 'evm', label: 'EVM (ETH / L2)' },
            { value: 'solana', label: 'Solana (SOL)' },
            { value: 'bitcoin', label: 'Bitcoin (Native SegWit bc1q)' },
          ]}
        />

        <AsterSelect
          value={String(wordCount)}
          onChange={(v) => setWordCount(Number(v) as 12 | 24)}
          className="inline-flex items-center justify-between gap-2 px-3 py-2 rounded-xl text-xs font-semibold bg-[var(--aw-card)] border border-[var(--aw-border)] hover:border-amber-500/60 text-slate-800 dark:text-slate-100 cursor-pointer"
          options={[
            { value: '12', label: isEn ? '12 Words (128-bit)' : '12 词助记词 (128-bit)' },
            { value: '24', label: isEn ? '24 Words (256-bit)' : '24 词助记词 (256-bit)' },
          ]}
        />

        <button
          type="button"
          disabled={busy}
          onClick={() => void handleGenerate()}
          className="px-3.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-60 text-white text-xs font-bold flex items-center justify-center gap-1.5 shadow-sm cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          {busy
            ? isEn
              ? 'Generating...'
              : '生成中...'
            : deriveFromExisting && existingMnemonic
              ? isEn
                ? 'Derive from Seed'
                : '从当前助记词派生'
              : isEn
                ? 'Generate Wallet'
                : '立即生成钱包'}
        </button>
      </div>

      <input
        type="password"
        value={passphrase}
        onChange={(e) => setPassphrase(e.target.value)}
        placeholder={isEn ? 'Optional BIP-39 passphrase' : '可选 BIP-39 密码短语（第 13/25 词）'}
        className="w-full px-3 py-1.5 rounded-xl text-xs bg-[var(--aw-card)] border border-[var(--aw-border)] focus:outline-none focus:border-amber-500"
      />

      {existingMnemonic && existingMnemonic.trim().split(/\s+/).length >= 12 && (
        <label className="flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400 cursor-pointer">
          <input
            type="checkbox"
            checked={deriveFromExisting}
            onChange={(e) => setDeriveFromExisting(e.target.checked)}
            className="rounded accent-amber-500"
          />
          {isEn
            ? 'Derive address & key from the existing Seed Phrase below (switch chain without replacing seed)'
            : '使用下方已有助记词派生目标链地址与私钥（可同一助记词切链派生）'}
        </label>
      )}
    </div>
  );
};

const ICON_CHOICES: TemplateIconId[] = [
  'sparkles',
  'wallet',
  'database',
  'key',
  'server',
  'file-code',
  'shield-check',
  'wifi',
  'badge-check',
  'landmark',
  'id-card',
];

const COLOR_CHOICES = ['#6366f1', '#2563eb', '#059669', '#f59e0b', '#ec4899', '#0ea5e9', '#7c3aed'];

export const CustomTemplateManagerModal: React.FC<{
  customTemplates: VaultTemplateSpec[];
  onSaveTemplate: (def: CustomTemplateDefinition, existingItemId?: string, revision?: string | null) => Promise<void | false>;
  onDeleteTemplate: (customItemId: string) => Promise<void>;
  onClose: () => void;
}> = ({ customTemplates, onSaveTemplate, onDeleteTemplate, onClose }) => {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [editingTemplate, setEditingTemplate] = useState<VaultTemplateSpec>();
  const [editingItemId, setEditingItemId] = useState<string | undefined>(undefined);
  const [name, setName] = useState('');
  const [icon, setIcon] = useState<TemplateIconId>('sparkles');
  const [color, setColor] = useState('#6366f1');
  const [fields, setFields] = useState<
    Array<{ name: string; fieldType: 0 | 1 | 2; placeholder: string }>
  >([
    { name: '', fieldType: 0, placeholder: '' },
    { name: '', fieldType: 1, placeholder: '' },
  ]);
  const [saving, setSaving] = useState(false);

  const loadForEdit = (tpl: VaultTemplateSpec) => {
    setEditingTemplate(tpl);
    setEditingItemId(tpl.customItemId);
    setName(tpl.nameZh);
    setIcon(tpl.icon);
    setColor(tpl.accent);
    setFields(
      tpl.fields.length > 0
        ? tpl.fields.map((f) => ({
            name: f.name,
            fieldType: f.fieldType,
            placeholder: f.placeholderZh || '',
          }))
        : [{ name: '', fieldType: 0, placeholder: '' }],
    );
  };

  const resetForm = () => {
    setEditingTemplate(undefined);
    setEditingItemId(undefined);
    setName('');
    setIcon('sparkles');
    setColor('#6366f1');
    setFields([
      { name: '', fieldType: 0, placeholder: '' },
      { name: '', fieldType: 1, placeholder: '' },
    ]);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    try {
      const def: CustomTemplateDefinition = {
        id: editingTemplate?.id ?? name.trim(),
        name: name.trim(),
        icon,
        color,
        fields: fields
          .filter((f) => f.name.trim())
          .map((f) => ({
            name: f.name.trim(),
            label: f.name.trim(),
            fieldType: f.fieldType,
            placeholder: f.placeholder.trim() || undefined,
          })),
      };
      if (await onSaveTemplate(def, editingItemId, editingTemplate?.customRevision) === false) return;
      resetForm();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/55 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-2xl max-h-[86vh] rounded-2xl bg-white dark:bg-[#171f2e] text-slate-900 dark:text-slate-100 border border-[var(--aw-border)] shadow-2xl flex flex-col overflow-hidden">
        <div className="px-5 py-4 border-b border-[var(--aw-border)] flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              {isEn ? 'Custom Templates' : '管理自定义模板'}
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              {isEn
                ? 'Synced end-to-end encrypted inside your Bitwarden vault as template definitions.'
                : '模板蓝图以端到端加密方式保存在你的密码库中，自动跨端同步。'}
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 grid grid-cols-1 md:grid-cols-5 gap-5">
          {/* Existing Custom Templates */}
          <div className="md:col-span-2 space-y-2">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
              {isEn ? `My Templates (${customTemplates.length})` : `我的模板（${customTemplates.length}）`}
            </div>
            {customTemplates.length === 0 ? (
              <div className="text-xs text-slate-400 p-3 rounded-xl border border-dashed border-[var(--aw-border)]">
                {isEn ? 'No custom templates yet. Create one on the right.' : '暂无自定义模板，可在右侧创建。'}
              </div>
            ) : (
              customTemplates.map((tpl) => (
                <div
                  key={tpl.id}
                  className="p-2.5 rounded-xl border border-[var(--aw-border)] flex items-center justify-between gap-2 hover:bg-slate-100/60 dark:hover:bg-slate-800/40"
                >
                  <button
                    type="button"
                    onClick={() => loadForEdit(tpl)}
                    className="flex items-center gap-2 min-w-0 text-left flex-1 cursor-pointer"
                  >
                    <span
                      className="w-7 h-7 rounded-lg flex items-center justify-center text-white shrink-0"
                      style={{ backgroundColor: tpl.accent }}
                    >
                      <TemplateIcon icon={tpl.icon} className="w-3.5 h-3.5" />
                    </span>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate">{tpl.nameZh}</div>
                      <div className="text-[10.5px] text-slate-400">
                        {tpl.fields.length} {isEn ? 'fields' : '个字段'}
                      </div>
                    </div>
                  </button>
                  {tpl.customItemId && (
                    <button
                      type="button"
                      onClick={() => void onDeleteTemplate(tpl.customItemId!)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                      title={isEn ? 'Delete template' : '删除模板'}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
            <div className="pt-2">
              <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400 mb-1.5">
                {isEn ? `Built-in (${BUILTIN_TEMPLATES.length})` : `内置模板（${BUILTIN_TEMPLATES.length}）`}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {BUILTIN_TEMPLATES.map((b) => (
                  <span
                    key={b.id}
                    className="px-2 py-0.5 rounded-md text-[10.5px] bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                  >
                    {getTemplateName(b, isEn)}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* Create / Edit Form */}
          <form onSubmit={(e) => void handleSubmit(e)} className="md:col-span-3 space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-bold">
                {editingItemId
                  ? isEn
                    ? 'Edit Custom Template'
                    : '编辑自定义模板'
                  : isEn
                    ? 'New Custom Template'
                    : '新建自定义模板'}
              </div>
              {editingItemId && (
                <button
                  type="button"
                  onClick={resetForm}
                  className="text-[11px] text-blue-500 hover:underline cursor-pointer"
                >
                  {isEn ? '+ Create New' : '+ 切换为新建'}
                </button>
              )}
            </div>

            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={isEn ? 'Template name (e.g. Home NAS, Domain)' : '模板名称（如：家庭 NAS、域名资产）'}
              className="w-full px-3 py-2 rounded-xl text-xs bg-slate-50 dark:bg-[#0d131f] text-slate-900 dark:text-white border border-[var(--aw-border)] focus:outline-none focus:border-blue-500"
            />

            <div className="flex flex-wrap items-center gap-1.5">
              {ICON_CHOICES.map((ic) => (
                <button
                  key={ic}
                  type="button"
                  onClick={() => setIcon(ic)}
                  className={`w-7 h-7 rounded-lg flex items-center justify-center border cursor-pointer ${
                    icon === ic
                      ? 'border-blue-500 bg-blue-500/15 text-blue-500'
                      : 'border-[var(--aw-border)] text-slate-400'
                  }`}
                >
                  <TemplateIcon icon={ic} className="w-3.5 h-3.5" />
                </button>
              ))}
              <span className="w-2" />
              {COLOR_CHOICES.map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setColor(c)}
                  className={`w-5 h-5 rounded-full cursor-pointer ${
                    color === c ? 'ring-2 ring-offset-2 ring-blue-500' : ''
                  }`}
                  style={{ backgroundColor: c }}
                />
              ))}
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
                <span>{isEn ? 'Template Fields' : '预设字段'}</span>
                <button
                  type="button"
                  onClick={() =>
                    setFields((prev) => [...prev, { name: '', fieldType: 0, placeholder: '' }])
                  }
                  className="text-blue-500 hover:underline flex items-center gap-0.5 cursor-pointer"
                >
                  <Plus className="w-3 h-3" />
                  {isEn ? 'Add Field' : '添加字段'}
                </button>
              </div>
              {fields.map((f, idx) => (
                <div key={idx} className="flex items-center gap-1.5">
                  <input
                    type="text"
                    value={f.name}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)),
                      )
                    }
                    placeholder={isEn ? 'Field name' : '字段名（如：IP 地址 / 密钥）'}
                    className="flex-1 px-2.5 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-[#0d131f] text-slate-900 dark:text-white border border-[var(--aw-border)]"
                  />
                  <AsterSelect
                    compact
                    value={String(f.fieldType)}
                    onChange={(v) =>
                      setFields((prev) =>
                        prev.map((x, i) =>
                          i === idx ? { ...x, fieldType: Number(v) as 0 | 1 | 2 } : x,
                        ),
                      )
                    }
                    className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-[#0d131f] text-slate-900 dark:text-white border border-[var(--aw-border)] cursor-pointer shrink-0"
                    options={[
                      { value: '0', label: isEn ? 'Text' : '文本' },
                      { value: '1', label: isEn ? 'Hidden' : '隐藏密文' },
                      { value: '2', label: isEn ? 'Boolean' : '开关' },
                    ]}
                  />
                  <button
                    type="button"
                    onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-rose-500 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>

            <div className="pt-2 flex justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3.5 py-2 rounded-xl text-xs font-semibold border border-[var(--aw-border)] cursor-pointer"
              >
                {isEn ? 'Close' : '关闭'}
              </button>
              <button
                type="submit"
                disabled={saving || !name.trim()}
                className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer"
              >
                <Check className="w-3.5 h-3.5" />
                {saving ? (isEn ? 'Saving...' : '保存中...') : isEn ? 'Save Template' : '保存模板'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};

export function applyWalletFields(
  currentFields: DecryptedField[],
  wallet: GeneratedWalletPayload,
  passphrase: string,
): DecryptedField[] {
  const map = new Map<string, DecryptedField>();
  for (const f of currentFields) {
    map.set(f.name.toLowerCase(), f);
  }
  const setF = (name: string, value: string, hidden: boolean) => {
    map.set(name.toLowerCase(), {
      name,
      value,
      hidden,
      fieldType: hidden ? 1 : 0,
      linkedId: null,
    });
  };
  setF(TEMPLATE_FIELD_KEY, 'crypto_wallet', false);
  setF('Network', wallet.network, false);
  setF('Address', wallet.address, false);
  setF('Public Key', wallet.publicKey, false);
  setF('Derivation Path', wallet.derivationPath, false);
  setF('Private Key', wallet.privateKey, true);
  setF('Seed Phrase', wallet.mnemonic, true);
  if (passphrase) {
    setF('Passphrase', passphrase, true);
  }
  const orderedKeys = [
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
  for (const k of orderedKeys) {
    const f = map.get(k);
    if (f) {
      out.push(f);
      map.delete(k);
    }
  }
  for (const rest of map.values()) out.push(rest);
  return out;
}

export const TypePickerDropdown: React.FC<{
  cipherType: CipherType;
  selectedTemplateId: string | null;
  templates: VaultTemplateSpec[];
  onSelectNative: (ct: CipherType) => void;
  onSelectTemplate: (spec: VaultTemplateSpec) => void;
}> = ({ cipherType, selectedTemplateId, templates, onSelectNative, onSelectTemplate }) => {
  const { L, t, locale } = useI18n();
  const isEn = locale === 'en';
  const [open, setOpen] = useState(false);

  const nativeOpts: Array<{
    type: CipherType;
    label: string;
    Icon: React.FC<{ className?: string }>;
    color: string;
  }> = [
    { type: 'Login', label: t('login'), Icon: KeyRound, color: 'text-blue-500' },
    { type: 'Card', label: t('card'), Icon: CreditCard, color: 'text-emerald-500' },
    { type: 'Identity', label: t('identity'), Icon: User, color: 'text-violet-500' },
    { type: 'SecureNote', label: t('secureNote'), Icon: FileText, color: 'text-amber-500' },
    { type: 'SshKey', label: t('sshKey'), Icon: Terminal, color: 'text-sky-500' },
  ];

  const activeTemplate = selectedTemplateId
    ? templates.find((tpl) => tpl.id === selectedTemplateId) ?? null
    : null;
  const activeNative = nativeOpts.find((o) => o.type === cipherType) ?? nativeOpts[0];

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white flex items-center justify-between gap-2 hover:border-slate-300 dark:hover:border-slate-600 focus:outline-none focus:ring-2 focus:ring-blue-500/40 focus:border-blue-500 transition cursor-pointer"
      >
        <span className="flex items-center gap-2.5 min-w-0">
          {activeTemplate ? (
            <>
              <TemplateIcon
                icon={activeTemplate.icon}
                className="w-4 h-4 shrink-0"
                style={{ color: activeTemplate.accent }}
              />
              <span className="truncate font-medium">{getTemplateName(activeTemplate, isEn)}</span>
            </>
          ) : (
            <>
              <activeNative.Icon className={`w-4 h-4 ${activeNative.color} shrink-0`} />
              <span className="truncate font-medium">{activeNative.label}</span>
            </>
          )}
        </span>
        <ChevronDown
          className={`w-4 h-4 text-slate-400 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-30" onClick={() => setOpen(false)} />
          <div className="absolute left-0 right-0 mt-1.5 max-h-[340px] overflow-y-auto z-40 rounded-2xl bg-white dark:bg-[#171f2e] border border-[var(--aw-border)] shadow-2xl py-1.5">
            <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
              {L('基础类型', 'Standard Types')}
            </div>
            {nativeOpts.map(({ type, label, Icon, color }) => {
              const selected = !selectedTemplateId && cipherType === type;
              return (
                <button
                  key={type}
                  type="button"
                  onClick={() => {
                    onSelectNative(type);
                    setOpen(false);
                  }}
                  className={`w-full px-3 py-1.5 flex items-center justify-between gap-2.5 text-xs transition cursor-pointer ${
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
                <div className="my-1 border-t border-[var(--aw-border)]" />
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
                      className={`w-full px-3 py-1.5 flex items-center justify-between gap-2.5 text-xs transition cursor-pointer ${
                        selected
                          ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold'
                          : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <TemplateIcon
                          icon={tpl.icon}
                          className="w-3.5 h-3.5 shrink-0"
                          style={{ color: tpl.accent }}
                        />
                        <span className="truncate">{getTemplateName(tpl, isEn)}</span>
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

export interface InlineGenConfig {
  mode: 'password' | 'passphrase' | 'pin';
  length: number;
  wordCount: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  capitalize: boolean;
  includeNumber: boolean;
}

export const DEFAULT_INLINE_GEN_CONFIG: InlineGenConfig = {
  mode: 'password',
  length: 20,
  wordCount: 5,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  capitalize: true,
  includeNumber: true,
};

export async function invokeInlineGenerate(cfg: InlineGenConfig): Promise<string> {
  const res = await window.asterwarden.invoke<{ secret: string }>('generate_secret', {
    mode: cfg.mode,
    length: cfg.mode === 'pin' ? Math.max(4, Math.min(12, cfg.length)) : cfg.length,
    uppercase: cfg.uppercase,
    lowercase: cfg.lowercase,
    numbers: cfg.numbers,
    symbols: cfg.symbols,
    wordCount: cfg.wordCount,
    separator: '-',
    capitalize: cfg.capitalize,
    includeNumber: cfg.includeNumber,
  });
  return res.secret;
}

export const InlinePasswordGeneratorPanel: React.FC<{
  config: InlineGenConfig;
  onChange: (next: InlineGenConfig) => void;
  onGenerate: (cfg: InlineGenConfig) => void;
}> = ({ config, onChange, onGenerate }) => {
  const { L } = useI18n();

  const apply = (patch: Partial<InlineGenConfig>) => {
    const next: InlineGenConfig = { ...config, ...patch };
    if (patch.mode === 'pin' && next.length > 12) next.length = 6;
    if (patch.mode === 'password' && next.length < 8) next.length = 20;
    onChange(next);
    onGenerate(next);
  };

  const toggleCharset = (key: 'uppercase' | 'lowercase' | 'numbers' | 'symbols') => {
    const activeCount = [config.uppercase, config.lowercase, config.numbers, config.symbols].filter(
      Boolean,
    ).length;
    if (config[key] && activeCount <= 1) return;
    apply({ [key]: !config[key] });
  };

  return (
    <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-200/70 dark:bg-slate-800">
          {(
            [
              ['password', L('随机密码', 'Password')],
              ['passphrase', L('密码短语', 'Passphrase')],
              ['pin', 'PIN'],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              type="button"
              onClick={() => apply({ mode: m })}
              className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition cursor-pointer ${
                config.mode === m
                  ? 'bg-blue-600 text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => onGenerate(config)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-600/10 hover:bg-blue-600/20 text-blue-600 dark:text-blue-400 text-[11px] font-semibold transition cursor-pointer"
        >
          <RefreshCw className="w-3 h-3" />
          {L('换一个', 'Refresh')}
        </button>
      </div>

      {config.mode === 'passphrase' ? (
        <div className="space-y-2">
          <div className="flex items-center gap-3">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 w-16 shrink-0">
              {L(`词数: ${config.wordCount}`, `Words: ${config.wordCount}`)}
            </span>
            <input
              type="range"
              min={3}
              max={8}
              value={config.wordCount}
              onChange={(e) => apply({ wordCount: Number(e.target.value) })}
              className="flex-1 accent-blue-600 cursor-pointer"
            />
          </div>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => apply({ capitalize: !config.capitalize })}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                config.capitalize
                  ? 'bg-blue-600/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                  : 'bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              {L('首字母大写', 'Capitalize')}
            </button>
            <button
              type="button"
              onClick={() => apply({ includeNumber: !config.includeNumber })}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                config.includeNumber
                  ? 'bg-blue-600/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                  : 'bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              {L('包含数字', 'Include Number')}
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-2">
          <div className="flex items-center gap-3">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 w-16 shrink-0">
              {L(`长度: ${config.length}`, `Len: ${config.length}`)}
            </span>
            <input
              type="range"
              min={config.mode === 'pin' ? 4 : 8}
              max={config.mode === 'pin' ? 12 : 48}
              value={config.length}
              onChange={(e) => apply({ length: Number(e.target.value) })}
              className="flex-1 accent-blue-600 cursor-pointer"
            />
          </div>
          {config.mode === 'password' && (
            <div className="flex flex-wrap gap-1.5">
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
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold font-mono border transition cursor-pointer ${
                    config[key]
                      ? 'bg-blue-600/12 border-blue-500/40 text-blue-600 dark:text-blue-400'
                      : 'bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-500'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export { serializeCustomTemplateItem, SlidersHorizontal };
