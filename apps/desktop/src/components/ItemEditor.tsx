import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { AsterSelect } from './AsterSelect';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Sparkles,
  Star,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import {
  buildInitialTemplateFields,
  findTemplateSpec,
  getTemplateName,
  isSshAgentEnabledForItem,
  resolveTemplateFieldPresentation,
  resolveTemplateId,
  SSH_AGENT_FIELD_KEY,
  TEMPLATE_FIELD_KEY,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import { useI18n } from '../i18n';
import type {
  CipherType,
  DecryptedField,
  DecryptedIdentity,
  DecryptedUri,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
} from '../types';
import {
  applyWalletFields,
  CryptoWalletGeneratorPanel,
  DEFAULT_INLINE_GEN_CONFIG,
  InlinePasswordGeneratorPanel,
  invokeInlineGenerate,
  SlidersHorizontal,
  TemplateIcon,
  TypePickerDropdown,
  type InlineGenConfig,
} from './TemplatePanels';

export type SaveItemOutcome =
  | void
  | {
      conflict?: string;
      unconfirmed?: string;
      error?: string;
    };

interface ItemEditorProps {
  initialItem: VaultItem | null; // null = create new
  defaultType: CipherType;
  defaultTemplateId?: string | null;
  defaultOrganizationId?: string | null;
  defaultCollectionIds?: string[];
  templates?: VaultTemplateSpec[];
  folders: VaultFolder[];
  organizations?: VaultOrganization[];
  collections?: VaultCollection[];
  onSave: (item: VaultItem) => Promise<SaveItemOutcome>;
  onReloadLatest?: () => Promise<void>;
  usernameOptions: string[];
  guard: React.RefObject<{dirty: boolean; saving: boolean}>;
  onCancel: () => void;
  onToast: (msg: string) => void;
}

export const REPROMPT_EDITOR_AUTO_HIDE_MS = 30_000;

export function shouldMaskEditorField(
  isRepromptItem: boolean,
  fieldKey: string,
  revealedFields: ReadonlySet<string>,
): boolean {
  if (!isRepromptItem) return false;
  return !revealedFields.has(fieldKey);
}

const emptyIdentity = (): DecryptedIdentity => ({
  title: '',
  firstName: '',
  middleName: '',
  lastName: '',
  company: '',
  email: '',
  phone: '',
  address1: '',
  address2: '',
  address3: '',
  city: '',
  state: '',
  postalCode: '',
  country: '',
  ssn: '',
  username: '',
  passportNumber: '',
  licenseNumber: '',
});

export const ItemEditor: React.FC<ItemEditorProps> = ({
  initialItem,
  usernameOptions,
  defaultType,
  defaultTemplateId = null,
  defaultOrganizationId = null,
  defaultCollectionIds = [],
  templates = [],
  folders,
  organizations = [],
  collections = [],
  onSave,
  onReloadLatest,
  guard,
  onCancel,
  onToast,
}) => {
  const { L, t, locale } = useI18n();
  const URI_MATCH_OPTIONS: { value: string; label: string }[] = [
    { value: '', label: L('默认检测', 'Default') },
    { value: '0', label: L('基础域名 (Base Domain)', 'Base Domain') },
    { value: '1', label: L('主机名 (Host)', 'Host') },
    { value: '2', label: L('开头匹配 (Starts With)', 'Starts With') },
    { value: '3', label: L('精确匹配 (Exact)', 'Exact') },
    { value: '4', label: L('正则表达式 (RegEx)', 'RegEx') },
    { value: '5', label: L('永不自动填充 (Never)', 'Never') },
  ];
  const isNew = !initialItem;
  const initialTplId = initialItem ? resolveTemplateId(initialItem) : defaultTemplateId;
  const initialTplSpec = findTemplateSpec(initialTplId, templates);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string | null>(initialTplId);
  const activeTemplate = findTemplateSpec(selectedTemplateId, templates);
  const [cipherType, setCipherType] = useState<CipherType>(
    initialItem?.cipherType ?? (initialTplSpec ? 'SecureNote' : defaultType),
  );
  const [name, setName] = useState(initialItem?.name ?? '');
  const [folderId, setFolderId] = useState<string>(initialItem?.folderId ?? '');
  const [organizationId, setOrganizationId] = useState<string>(
    initialItem?.organizationId ?? defaultOrganizationId ?? '',
  );
  const [collectionIds, setCollectionIds] = useState<string[]>(() => {
    if (initialItem?.collectionIds?.length) return initialItem.collectionIds;
    const initOrg = initialItem?.organizationId ?? defaultOrganizationId ?? '';
    if (!initOrg) return [];
    const valid = defaultCollectionIds.filter((cid) =>
      collections.some((c) => c.id === cid && c.organizationId === initOrg),
    );
    if (valid.length > 0) return valid;
    const first = collections.find((c) => c.organizationId === initOrg);
    return first ? [first.id] : [];
  });
  const orgCollections = collections.filter((c) => c.organizationId === organizationId);
  const [favorite, setFavorite] = useState(initialItem?.favorite ?? false);
  const [reprompt, setReprompt] = useState(initialItem?.reprompt ?? false);
  const linkedFields = cipherType === 'Login'
    ? [L('用户名', 'Username'), L('密码', 'Password')]
    : cipherType === 'Card'
      ? [
          L('持卡人', 'Cardholder'),
          L('到期月份', 'Expiration Month'),
          L('到期年份', 'Expiration Year'),
          L('安全码', 'Security Code'),
          L('品牌', 'Brand'),
          L('卡号', 'Number'),
        ]
      : cipherType === 'Identity'
        ? [
            L('称谓', 'Title'),
            L('中间名', 'Middle Name'),
            L('地址 1', 'Address 1'),
            L('地址 2', 'Address 2'),
            L('地址 3', 'Address 3'),
            L('城市', 'City'),
            L('州/省', 'State / Province'),
            L('邮编', 'Postal Code'),
            L('国家', 'Country'),
            L('公司', 'Company'),
            L('邮箱', 'Email'),
            L('电话', 'Phone'),
            L('社会保障号', 'SSN'),
            L('用户名', 'Username'),
            L('护照号', 'Passport Number'),
            L('驾照号', 'License Number'),
            L('名', 'First Name'),
            L('姓', 'Last Name'),
            L('全名', 'Full Name'),
          ]
        : [];
  const linkedBase = cipherType === 'Login' ? 100 : cipherType === 'Card' ? 300 : 400;
  const [notes, setNotes] = useState(initialItem?.notes ?? '');

  // Login fields
  const [suggesting, setSuggesting] = React.useState('');
  const hints = (field: string, value: string, choose: (name: string) => void) => {
    if (initialItem || suggesting !== field || !value.trim()) return null;
    return usernameOptions.filter(u => u !== value && u.toLowerCase().includes(value.trim().toLowerCase()))
      .slice(0, 5).map(u => (
        <button type="button" key={u}
          className="block w-full truncate rounded-lg px-3 py-1.5 text-left text-xs bg-slate-100 dark:bg-slate-800 hover:text-blue-500"
          onMouseDown={e => e.preventDefault()}
          onClick={() => { choose(u); setSuggesting(''); }}>{u}</button>
      ));
  };
  const hintEvents = (field: string) => ({
    autoComplete: 'off',
    onFocus: () => setSuggesting(field),
    onInput: () => setSuggesting(field),
    onBlur: () => setSuggesting(''),
  });
  const [username, setUsername] = useState(initialItem?.login?.username ?? '');
  const [password, setPassword] = useState(initialItem?.login?.password ?? '');
  const [totp, setTotp] = useState(initialItem?.login?.totp ?? '');
  const [uriItems, setUriItems] = useState<DecryptedUri[]>(() => {
    if (initialItem?.login?.uriItems?.length) return initialItem.login.uriItems;
    if (initialItem?.login?.uris?.length) {
      return initialItem.login.uris.map((u) => ({ uri: u, matchType: null }));
    }
    return [{ uri: '', matchType: null }];
  });

  // Card fields
  const [cardHolder, setCardHolder] = useState(initialItem?.card?.cardholderName ?? '');
  const [cardBrand, setCardBrand] = useState(initialItem?.card?.brand ?? '');
  const [cardNumber, setCardNumber] = useState(initialItem?.card?.number ?? '');
  const [expMonth, setExpMonth] = useState(initialItem?.card?.expMonth ?? '');
  const [expYear, setExpYear] = useState(initialItem?.card?.expYear ?? '');
  const [cardCode, setCardCode] = useState(initialItem?.card?.code ?? '');

  // Identity fields (Full 18 fields)
  const [identity, setIdentity] = useState<DecryptedIdentity>(() => ({
    ...emptyIdentity(),
    ...(initialItem?.identity ?? {}),
  }));
  const [showAdvancedId, setShowAdvancedId] = useState(false);

  // SSH Key fields
  const [sshPrivate, setSshPrivate] = useState(initialItem?.sshKey?.privateKey ?? '');
  const [sshPublic, setSshPublic] = useState(initialItem?.sshKey?.publicKey ?? '');
  const [sshFingerprint, setSshFingerprint] = useState(initialItem?.sshKey?.keyFingerprint ?? '');
  const [sshAgentAllowed, setSshAgentAllowed] = useState(() =>
    isSshAgentEnabledForItem(initialItem?.fields),
  );
  const [generatingSsh, setGeneratingSsh] = useState<string | null>(null);
  const isRepromptProtected = Boolean(initialItem?.reprompt);
  const [revealedFields, setRevealedFields] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    setRevealedFields(new Set());
  }, [initialItem?.id, initialItem?.reprompt]);

  useEffect(() => {
    if (revealedFields.size === 0) return;
    const hideAll = () => setRevealedFields(new Set());
    const timer = window.setTimeout(hideAll, REPROMPT_EDITOR_AUTO_HIDE_MS);
    window.addEventListener('blur', hideAll);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('blur', hideAll);
    };
  }, [revealedFields]);

  const toggleFieldReveal = (fieldKey: string) => {
    setRevealedFields((prev) => {
      const next = new Set(prev);
      if (next.has(fieldKey)) next.delete(fieldKey);
      else next.add(fieldKey);
      return next;
    });
  };

  // Custom fields (Text / Hidden / Boolean / Linked)
  const [fields, setFields] = useState<DecryptedField[]>(() => {
    if (initialItem?.fields?.length) return initialItem.fields;
    if (initialTplSpec) return buildInitialTemplateFields(initialTplSpec);
    return [];
  });

  const handleSelectNativeType = (ct: CipherType) => {
    setSelectedTemplateId(null);
    setCipherType(ct);
    setFields((prev) => prev.filter((f) => f.name !== TEMPLATE_FIELD_KEY));
  };

  const handleSelectTemplate = (spec: VaultTemplateSpec) => {
    setSelectedTemplateId(spec.id);
    setCipherType('SecureNote');
    setFields(buildInitialTemplateFields(spec));
  };

  const updateTemplateFieldValue = (fieldName: string, value: string, fieldType: 0 | 1 | 2) => {
    setFields((prev) => {
      const idx = prev.findIndex((f) => f.name.toLowerCase() === fieldName.toLowerCase());
      if (idx >= 0) {
        return prev.map((f, i) => (i === idx ? { ...f, value } : f));
      }
      return [
        ...prev,
        { name: fieldName, value, hidden: fieldType === 1, fieldType, linkedId: null },
      ];
    });
  };

  // Inline customizable password generator state (shared for Login password & template password fields)
  const [genConfig, setGenConfig] = useState<InlineGenConfig>(DEFAULT_INLINE_GEN_CONFIG);
  const [openGenTarget, setOpenGenTarget] = useState<string | null>(null);

  const generateWithConfig = async (cfg: InlineGenConfig, onValue: (secret: string) => void) => {
    try {
      const secret = await invokeInlineGenerate(cfg);
      onValue(secret);
    } catch (e) {
      onToast(String(e));
    }
  };

  const handleGenerateStrongPwd = async (overrideCfg?: InlineGenConfig) => {
    await generateWithConfig(overrideCfg ?? genConfig, (secret) => setPassword(secret));
  };

  // Hide internal `aw:*` keys and fields already rendered by the active template card
  const templateManagedNames = new Set(
    (activeTemplate?.fields ?? []).map((tf) => tf.name.toLowerCase()),
  );
  const extraCustomFields = fields
    .map((f, idx) => ({ f, idx }))
    .filter(
      ({ f }) =>
        !f.name.startsWith('aw:') &&
        !(activeTemplate && templateManagedNames.has(f.name.toLowerCase())),
    );

  const isTemplatePasswordField = (tplId: string, fieldName: string, fieldType: number) =>
    tplId !== 'crypto_wallet' && fieldType === 1 && /password|pin/i.test(fieldName);

  const handleGenerateSsh = async (algorithm: 'ed25519' | 'rsa4096' | 'rsa2048') => {
    setGeneratingSsh(algorithm);
    try {
      const kp = await window.asterwarden.invoke<{
        privateKey: string;
        publicKey: string;
        fingerprint: string;
        algorithmLabel: string;
      }>('generate_ssh_key', { algorithm });
      setSshPrivate(kp.privateKey);
      setSshPublic(kp.publicKey);
      setSshFingerprint(kp.fingerprint);
      if (!name.trim()) {
        setName(`SSH Key (${kp.algorithmLabel})`);
      }
      onToast(`${L('已生成 OpenSSH 密钥对', 'Generated OpenSSH key pair')}: ${kp.algorithmLabel}`);
    } catch (e) {
      onToast(`${L('生成 SSH 密钥失败', 'Failed to generate SSH key')}: ${e}`);
    } finally {
      setGeneratingSsh(null);
    }
  };

  const [saving, setSaving] = useState(false);
  const [saveBanner, setSaveBanner] = useState<{
    kind: 'conflict' | 'unconfirmed' | 'error';
    message: string;
  } | null>(null);
  const [reloadingLatest, setReloadingLatest] = useState(false);

  useEffect(() => {
    setSaveBanner(null);
  }, [initialItem?.id, initialItem?.revisionDate, initialItem?.localVersion]);

  const handleReloadLatest = async () => {
    if (!onReloadLatest || reloadingLatest) return;
    setReloadingLatest(true);
    try {
      await onReloadLatest();
      setSaveBanner(null);
    } finally {
      setReloadingLatest(false);
    }
  };

  // Track model changes (including generated passwords), not just input events.
  const draft = [
    selectedTemplateId, name, folderId, organizationId, collectionIds, favorite, notes, username, password, totp, uriItems,
    cardNumber, expMonth, expYear, sshPrivate, sshPublic, sshFingerprint, sshAgentAllowed, fields,
    cipherType, cardHolder, cardBrand, cardCode, identity
  ];
  const initial = React.useRef(draft);
  React.useLayoutEffect(() => {
    guard.current = { dirty: draft.some((value, i) => value !== initial.current[i]), saving };
  });
  React.useLayoutEffect(() => () => { guard.current = {dirty: false, saving: false}; }, [guard]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving || guard.current.saving) return;
    if (!name.trim()) {
      onToast(L('请输入项目名称', 'Please enter an item name'));
      return;
    }
    if (isNew && organizationId && collectionIds.length === 0) {
      onToast(L('请至少选择一个组织集合', 'Please select at least one collection'));
      return;
    }

    const cleanUris = uriItems
      .map((u) => ({ uri: u.uri.trim(), matchType: u.matchType }))
      .filter((u) => u.uri.length > 0);

    const item: VaultItem = {
      id: initialItem?.id ?? '',
      organizationId: isNew ? (organizationId || null) : (initialItem?.organizationId ?? null),
      archivedDate: initialItem?.archivedDate,
      folderId: folderId || null,
      collectionIds: isNew ? (organizationId ? collectionIds : []) : (initialItem?.collectionIds ?? []),
      cipherType,
      name: name.trim(),
      notes,
      favorite,
      reprompt,
      login:
        cipherType === 'Login'
          ? {
              username,
              password,
              totp: totp.trim(),
              uris: cleanUris.map((u) => u.uri),
              uriItems: cleanUris,
              hasPasskey: initialItem?.login?.hasPasskey ?? false,
              passwordRevisionDate: initialItem?.login?.passwordRevisionDate ?? null,
            }
          : null,
      card:
        cipherType === 'Card'
          ? {
              cardholderName: cardHolder,
              brand: cardBrand,
              number: cardNumber,
              expMonth,
              expYear,
              code: cardCode,
            }
          : null,
      identity: cipherType === 'Identity' ? identity : null,
      sshKey:
        cipherType === 'SshKey'
          ? {
              privateKey: sshPrivate,
              publicKey: sshPublic,
              keyFingerprint: sshFingerprint,
            }
          : null,
      fields: (() => {
        const cleaned = fields
          .filter((f) => f.name.toLowerCase() !== SSH_AGENT_FIELD_KEY)
          .filter((f) => f.name.trim().length > 0 || f.value.trim().length > 0 || f.fieldType === 3);
        if (cipherType === 'SshKey' && !sshAgentAllowed) {
          cleaned.push({
            name: SSH_AGENT_FIELD_KEY,
            value: 'false',
            hidden: false,
            fieldType: 0,
            linkedId: null,
          });
        }
        return cleaned;
      })(),
      passwordHistory: initialItem?.passwordHistory ?? [],
      attachments: initialItem?.attachments ?? [],
      creationDate: initialItem?.creationDate ?? null,
      revisionDate: initialItem?.revisionDate ?? null,
      localVersion: initialItem?.localVersion,
      deletedDate: null,
    };

    guard.current.saving = true;
    setSaving(true);
    setSaveBanner(null);
    try {
      const outcome = await onSave(item);
      if (outcome) {
        if (outcome.conflict) {
          setSaveBanner({ kind: 'conflict', message: outcome.conflict });
        } else if (outcome.unconfirmed) {
          setSaveBanner({ kind: 'unconfirmed', message: outcome.unconfirmed });
        } else if (outcome.error) {
          setSaveBanner({ kind: 'error', message: outcome.error });
        }
      }
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      if (raw.includes('V2_WRITE_UNCONFIRMED')) {
        setSaveBanner({ kind: 'unconfirmed', message: raw });
      } else if (/CONFLICT|changed elsewhere|其他设备变更/i.test(raw)) {
        setSaveBanner({ kind: 'conflict', message: raw });
      } else {
        setSaveBanner({ kind: 'error', message: raw });
      }
    } finally {
      guard.current.saving = false;
      setSaving(false);
    }
  };

  const inputCls =
    'w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40 focus:border-blue-500 transition';

  return (
    <motion.form
      data-vault-editor
      onSubmit={handleSubmit}
      initial={{ opacity: 0, x: 24 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: 16 }}
      transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
      className="aw-editor flex-1 h-full min-w-0 flex flex-col bg-[var(--aw-detail)] overflow-hidden"
    >
      {/* Top Action Header */}
      <div className="px-8 py-4 border-b border-[var(--aw-border)] flex items-center justify-between shrink-0 bg-[var(--aw-detail)]/80 backdrop-blur-md">
        <div className="flex min-w-0 items-center gap-2.5">
          <button
            type="button"
            onClick={onCancel}
            className="p-1.5 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
          <h2 className="truncate text-base font-bold text-slate-900 dark:text-white">
            {isNew ? L('新建加密项目', 'New Item') : `${L('编辑', 'Edit')} "${initialItem.name}"`}
          </h2>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 transition cursor-pointer"
          >
            {t('cancel')}
          </button>
          <button
            type="submit" disabled={saving || !name.trim() || (isNew && Boolean(organizationId) && collectionIds.length === 0)}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold shadow-sm shadow-blue-600/25 transition cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" />
            {saving ? L('保存中…','Saving…') : t('save')}
          </button>
        </div>
      </div>

      {/* Sticky Conflict / Unconfirmed / Error Banner */}
      {saveBanner && (
        <div
          role="alert"
          className={`px-8 py-3 border-b shrink-0 flex flex-wrap items-start justify-between gap-3 text-xs ${
            saveBanner.kind === 'error'
              ? 'bg-rose-500/10 border-rose-500/25 text-rose-800 dark:text-rose-200'
              : 'bg-amber-500/12 border-amber-500/30 text-amber-900 dark:text-amber-100'
          }`}
        >
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 mt-0.5 ${
                saveBanner.kind === 'error'
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            />
            <div className="min-w-0 space-y-0.5">
              <div className="font-semibold">
                {saveBanner.kind === 'conflict'
                  ? L('检测到版本冲突', 'Version Conflict Detected')
                  : saveBanner.kind === 'unconfirmed'
                    ? L('写入结果未确认', 'Write Unconfirmed')
                    : L('保存失败', 'Save Failed')}
              </div>
              <div className="opacity-90 break-words">{saveBanner.message}</div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSaveBanner(null)}
              className="px-3 py-1.5 rounded-lg bg-white/70 dark:bg-slate-900/50 border border-current/20 font-medium hover:bg-white dark:hover:bg-slate-900/80 transition cursor-pointer"
            >
              {L('继续编辑草稿', 'Keep Editing Draft')}
            </button>
            {onReloadLatest && (
              <button
                type="button"
                disabled={reloadingLatest}
                onClick={() => void handleReloadLatest()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-semibold transition cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${reloadingLatest ? 'animate-spin' : ''}`} />
                {reloadingLatest
                  ? L('正在加载…', 'Reloading…')
                  : L('同步并加载最新版本', 'Sync & Reload Latest')}
              </button>
            )}
          </div>
        </div>
      )}

      {/* Scrollable Body */}
      <div inert={saving} className="flex-1 overflow-y-auto px-8 py-6">
        <div className="max-w-2xl mx-auto space-y-5 pb-12">
          {/* 1. TOP BLOCK: Item Name (autoFocus) + Type Dropdown + Folder + Favorite / Reprompt */}
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {L('项目名称 *', 'Item Name *')}
              </label>
              <input
                type="text"
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={L('例如：GitHub、招商银行、生产数据库、主钱包', 'e.g. GitHub, Production DB, Main EVM Wallet')}
                className={inputCls}
              />
            </div>

            {/* 2. SECOND BLOCK: Styled Item Type / Template Dropdown (matching `+` menu) */}
            {isNew && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {L('项目类型', 'Item Type')}
                </label>
                <TypePickerDropdown
                  cipherType={cipherType}
                  selectedTemplateId={selectedTemplateId}
                  templates={templates}
                  onSelectNative={handleSelectNativeType}
                  onSelectTemplate={handleSelectTemplate}
                />
              </div>
            )}

            {/* Ownership & Collections selector (when creating and organizations exist) */}
            {isNew && organizations.length > 0 && (
              <div className="space-y-3 pt-1 border-t border-slate-200/70 dark:border-slate-800">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {L('所属保险库', 'Owner')}
                  </label>
                  <AsterSelect
                    value={organizationId}
                    onChange={(nextOrgId) => {
                      setOrganizationId(nextOrgId);
                      if (!nextOrgId) {
                        setCollectionIds([]);
                      } else {
                        const first = collections.find((c) => c.organizationId === nextOrgId);
                        setCollectionIds(first ? [first.id] : []);
                      }
                    }}
                    className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                    options={[
                      { value: '', label: L('个人密码库', 'My Vault') },
                      ...organizations.map((o) => ({ value: o.id, label: o.name })),
                    ]}
                  />
                </div>
                {organizationId && (
                  <div className="space-y-1.5">
                    <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                      {L('分配到集合 *', 'Collections *')}
                    </label>
                    {orgCollections.length === 0 ? (
                      <div className="text-xs text-amber-600 dark:text-amber-400">
                        {L('该组织暂无可用集合', 'No collections available in this organization')}
                      </div>
                    ) : (
                      <div className="max-h-36 overflow-y-auto space-y-1 p-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80">
                        {orgCollections.map((col) => {
                          const checked = collectionIds.includes(col.id);
                          return (
                            <label
                              key={col.id}
                              className="flex items-center gap-2 px-2 py-1 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800/80 text-xs text-slate-700 dark:text-slate-200 cursor-pointer"
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) =>
                                  setCollectionIds((prev) =>
                                    e.target.checked
                                      ? [...prev, col.id]
                                      : prev.filter((id) => id !== col.id),
                                  )
                                }
                                className="rounded accent-blue-600"
                              />
                              <span className="truncate">{col.name}</span>
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            <div className="grid grid-cols-3 gap-3">
              <div className="col-span-2 space-y-1.5">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {L('所属文件夹', 'Folder')}
                </label>
                <AsterSelect
                  value={folderId}
                  onChange={setFolderId}
                  className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                  options={[
                    { value: '', label: L('无文件夹', 'No Folder') },
                    ...folders.map((f) => ({ value: f.id, label: f.name })),
                  ]}
                />
              </div>
              <div className="flex items-end">
                <button
                  type="button"
                  onClick={() => setFavorite((v) => !v)}
                  className={`w-full py-2 px-3 rounded-xl border text-xs font-medium flex items-center justify-center gap-1.5 transition cursor-pointer ${
                    favorite
                      ? 'bg-amber-500/15 border-amber-500/40 text-amber-600 dark:text-amber-400'
                      : 'bg-slate-50 dark:bg-[#0d131f] border-slate-200 dark:border-slate-700 text-slate-500'
                  }`}
                >
                  <Star className={`w-3.5 h-3.5 ${favorite ? 'fill-amber-400' : ''}`} />
                  {L('收藏', 'Favorite')}
                </button>
              </div>
            </div>

            <label className="flex items-center justify-between gap-3 pt-3 border-t border-slate-200/70 dark:border-slate-800 cursor-pointer">
              <div className="flex items-start gap-2.5 min-w-0">
                <Lock className={`w-4 h-4 mt-0.5 shrink-0 ${reprompt ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400'}`} />
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                    {L('主密码二次确认', 'Master Password Reprompt')}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {L('查看或复制敏感信息时要求再次输入主密码', 'Require master password again to view or copy secrets')}
                  </div>
                </div>
              </div>
              <input
                type="checkbox"
                checked={reprompt}
                onChange={(e) => setReprompt(e.target.checked)}
                className="w-4 h-4 rounded accent-blue-600 shrink-0 cursor-pointer"
              />
            </label>
          </div>

          {/* 3. THIRD BLOCK: Type-specific inputs (Crypto Wallet Generator + Template Fields) */}
          {activeTemplate?.id === 'crypto_wallet' && (
            <CryptoWalletGeneratorPanel
              existingMnemonic={
                fields.find((f) => f.name.toLowerCase() === 'seed phrase')?.value ?? ''
              }
              onGenerated={(wallet, passphrase) => {
                setFields((prev) => applyWalletFields(prev, wallet, passphrase));
                if (!name.trim()) {
                  setName(`${wallet.network} Wallet`);
                }
              }}
              onToast={onToast}
            />
          )}

          {activeTemplate && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-100">
                <TemplateIcon
                  icon={activeTemplate.icon}
                  className="w-4 h-4"
                  style={{ color: activeTemplate.accent }}
                />
                <span>{getTemplateName(activeTemplate, locale)}</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {activeTemplate.fields.map((tf) => {
                  const val =
                    fields.find((f) => f.name.toLowerCase() === tf.name.toLowerCase())?.value ?? '';
                  const pres = resolveTemplateFieldPresentation(activeTemplate.id, tf, fields);
                  const label = L(pres.labelZh, pres.labelEn);
                  const placeholder =
                    pres.placeholderEn || pres.placeholderZh
                      ? L(pres.placeholderZh || pres.placeholderEn || '', pres.placeholderEn || pres.placeholderZh || '')
                      : undefined;
                  const fullSpan =
                    tf.multiline ||
                    tf.name === 'Address' ||
                    tf.name === 'Public Key' ||
                    tf.name === 'Private Key' ||
                    tf.name === 'SHA-256 Fingerprint' ||
                    isTemplatePasswordField(activeTemplate.id, tf.name, tf.fieldType);
                  const canGenPwd = isTemplatePasswordField(activeTemplate.id, tf.name, tf.fieldType);
                  const genKey = `tpl:${tf.name}`;
                  return (
                    <div
                      key={tf.name}
                      className={`space-y-1.5 ${fullSpan ? 'md:col-span-2' : ''}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                          <span>{label}</span>
                          {tf.fieldType === 1 && (
                            <span className="px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-600 dark:text-amber-300 text-[10px]">
                              {L('加密隐藏', 'Hidden')}
                            </span>
                          )}
                        </label>
                        {canGenPwd && (
                          <div className="flex items-center gap-2.5">
                            <button
                              type="button"
                              onClick={() => {
                                const isOpening = openGenTarget !== genKey;
                                if (isOpening && /pin/i.test(tf.name)) {
                                  setGenConfig((c) => ({ ...c, mode: 'pin', length: 6 }));
                                }
                                setOpenGenTarget(isOpening ? genKey : null);
                              }}
                              className={`inline-flex items-center gap-1 text-[11px] font-medium transition cursor-pointer ${
                                openGenTarget === genKey
                                  ? 'text-blue-600 dark:text-blue-400'
                                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                              }`}
                            >
                              <SlidersHorizontal className="w-3 h-3" />
                              {L('自定义格式', 'Options')}
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                const cfg = /pin/i.test(tf.name)
                                  ? { ...genConfig, mode: 'pin' as const, length: Math.min(12, Math.max(4, genConfig.length > 12 ? 6 : genConfig.length)) }
                                  : genConfig;
                                void generateWithConfig(cfg, (s) =>
                                  updateTemplateFieldValue(tf.name, s, tf.fieldType),
                                );
                              }}
                              className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                            >
                              <Sparkles className="w-3 h-3" />
                              {L('一键生成', 'Generate')}
                            </button>
                          </div>
                        )}
                      </div>
                      {tf.options ? (
                        <AsterSelect
                          value={val}
                          onChange={(nextVal) =>
                            updateTemplateFieldValue(tf.name, nextVal, tf.fieldType)
                          }
                          className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                          options={[
                            ...(!tf.options.includes(val) && val
                              ? [{ value: val, label: val }]
                              : []),
                            ...tf.options.map((opt) => ({ value: opt, label: opt })),
                          ]}
                        />
                      ) : tf.multiline ? (
                        tf.fieldType === 1 &&
                        shouldMaskEditorField(isRepromptProtected, genKey, revealedFields) ? (
                          <div className="flex items-center justify-between gap-3 px-3.5 py-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80">
                            <span className="font-mono text-xs text-slate-400 select-none">
                              ••••••••••••••••••••••••
                            </span>
                            <button
                              type="button"
                              onClick={() => toggleFieldReveal(genKey)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-200/80 dark:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-300/70 dark:hover:bg-slate-700 cursor-pointer shrink-0"
                            >
                              <Eye className="w-3.5 h-3.5" />
                              {L('显示并编辑', 'Reveal to Edit')}
                            </button>
                          </div>
                        ) : (
                          <div className="space-y-1.5">
                            {tf.fieldType === 1 && isRepromptProtected && (
                              <div className="flex justify-end">
                                <button
                                  type="button"
                                  onClick={() => toggleFieldReveal(genKey)}
                                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                                >
                                  <EyeOff className="w-3 h-3" />
                                  {L('隐藏', 'Hide')}
                                </button>
                              </div>
                            )}
                            <textarea
                              rows={tf.kind === 'seed' ? 3 : 4}
                              value={val}
                              onChange={(e) =>
                                updateTemplateFieldValue(tf.name, e.target.value, tf.fieldType)
                              }
                              placeholder={placeholder}
                              className={`${inputCls} font-mono text-xs resize-y`}
                            />
                          </div>
                        )
                      ) : tf.fieldType === 2 ? (
                        <label className="flex items-center gap-2 py-2 text-xs">
                          <input
                            type="checkbox"
                            checked={val === 'true'}
                            onChange={(e) =>
                              updateTemplateFieldValue(
                                tf.name,
                                e.target.checked ? 'true' : 'false',
                                2,
                              )
                            }
                          />
                          <span>{L('开启', 'Enabled')}</span>
                        </label>
                      ) : tf.fieldType === 1 && isRepromptProtected ? (
                        <div className="relative">
                          <input
                            type={
                              shouldMaskEditorField(isRepromptProtected, genKey, revealedFields)
                                ? 'password'
                                : 'text'
                            }
                            autoComplete="off"
                            value={val}
                            onChange={(e) =>
                              updateTemplateFieldValue(tf.name, e.target.value, tf.fieldType)
                            }
                            placeholder={placeholder}
                            className={`${inputCls} pr-10 font-mono text-xs`}
                          />
                          <button
                            type="button"
                            onClick={() => toggleFieldReveal(genKey)}
                            aria-label={
                              shouldMaskEditorField(isRepromptProtected, genKey, revealedFields)
                                ? L('显示', 'Reveal')
                                : L('隐藏', 'Hide')
                            }
                            className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                          >
                            {shouldMaskEditorField(isRepromptProtected, genKey, revealedFields) ? (
                              <Eye className="w-3.5 h-3.5" />
                            ) : (
                              <EyeOff className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      ) : (
                        <input
                          type={tf.kind === 'date' ? 'date' : 'text'}
                          {...(tf.fieldType === 0 && /^(admin )?username$/i.test(tf.name) ? hintEvents(genKey) : {})}
                          value={val}
                          onChange={(e) =>
                            updateTemplateFieldValue(tf.name, e.target.value, tf.fieldType)
                          }
                          placeholder={placeholder}
                          className={`${inputCls} ${tf.fieldType === 1 || tf.name === 'Address' || tf.name === 'Public Key' || tf.name === 'SHA-256 Fingerprint' ? 'font-mono text-xs' : ''}`}
                        />
                      )}
                      {tf.fieldType === 0 && /^(admin )?username$/i.test(tf.name) &&
                        hints(genKey, val, u => updateTemplateFieldValue(tf.name, u, tf.fieldType))}
                      {canGenPwd && openGenTarget === genKey && (
                        <InlinePasswordGeneratorPanel
                          config={genConfig}
                          onChange={setGenConfig}
                          onGenerate={(cfg) =>
                            void generateWithConfig(cfg, (s) =>
                              updateTemplateFieldValue(tf.name, s, tf.fieldType),
                            )
                          }
                        />
                      )}
                    </div>
                  );
                })}
              </div>
              {activeTemplate.id === 'code_signing' && (
                <div className="px-3 py-2 rounded-xl bg-orange-500/8 border border-orange-500/20 text-[11px] text-orange-700 dark:text-orange-300 leading-relaxed">
                  {L(
                    '二进制证书文件（.jks / .p12 / .p8 / .pfx / .mobileprovision）可在保存后直接通过详情页「加密附件」上传。',
                    'Binary certificate files (.jks, .p12, .p8, .pfx, .mobileprovision) can be uploaded via Encrypted Attachments in the item detail view after saving.',
                  )}
                </div>
              )}
            </div>
          )}

          {/* LOGIN FORM */}
          {cipherType === 'Login' && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {L('用户名 / 邮箱', 'Username / Email')}
                </label>
                <input
                  type="text"
                  value={username}
                  {...hintEvents('login')}
                  onChange={e => setUsername(e.target.value)}
                  placeholder="you@example.com"
                  className={inputCls}
                />
                {hints('login', username, setUsername)}
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {L('密码', 'Password')}
                  </label>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        const opening = openGenTarget !== 'login:password';
                        if (opening && !password) void handleGenerateStrongPwd();
                        setOpenGenTarget(opening ? 'login:password' : null);
                      }}
                      className={`inline-flex items-center gap-1 text-xs font-medium transition cursor-pointer ${
                        openGenTarget === 'login:password'
                          ? 'text-blue-600 dark:text-blue-400'
                          : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      <SlidersHorizontal className="w-3.5 h-3.5" />
                      {L('自定义格式', 'Options')}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleGenerateStrongPwd()}
                      className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      {L('一键生成', 'Generate')}
                    </button>
                  </div>
                </div>
                <div className="relative">
                  <input
                    type={
                      shouldMaskEditorField(isRepromptProtected, 'login:password', revealedFields)
                        ? 'password'
                        : 'text'
                    }
                    autoComplete="off"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={L('输入或生成密码', 'Enter or generate password')}
                    className={`${inputCls} ${isRepromptProtected ? 'pr-10' : ''} font-mono`}
                  />
                  {isRepromptProtected && (
                    <button
                      type="button"
                      onClick={() => toggleFieldReveal('login:password')}
                      aria-label={
                        shouldMaskEditorField(isRepromptProtected, 'login:password', revealedFields)
                          ? L('显示密码', 'Reveal password')
                          : L('隐藏密码', 'Hide password')
                      }
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {shouldMaskEditorField(isRepromptProtected, 'login:password', revealedFields) ? (
                        <Eye className="w-4 h-4" />
                      ) : (
                        <EyeOff className="w-4 h-4" />
                      )}
                    </button>
                  )}
                </div>
                {openGenTarget === 'login:password' && (
                  <InlinePasswordGeneratorPanel
                    config={genConfig}
                    onChange={setGenConfig}
                    onGenerate={(cfg) => void handleGenerateStrongPwd(cfg)}
                  />
                )}
              </div>

            <details open={Boolean(initialItem?.login?.totp)} className="aw-optional">
              <summary>{L('两步验证码 (TOTP)', 'Two-step verification (TOTP)')}</summary>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {L('两步验证密钥','Authenticator secret')}
                </label>
                <input
                  type="password" autoComplete="off"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                  placeholder={L('JBSWY3DPEHPK3PXP 或 otpauth://totp/...', 'JBSWY3DPEHPK3PXP or otpauth://totp/...')}
                  className={`${inputCls} font-mono`}
                />
              </div>

            </details>
              {/* Multi-URI with Per-URI Match Rules */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {L('网站地址','Website')}
                  </label>
                  <button
                    type="button"
                    onClick={() => setUriItems((prev) => [...prev, { uri: '', matchType: null }])}
                    className="inline-flex items-center gap-1 text-xs text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {L('添加网址', 'Add Website')}
                  </button>
                </div>
                <div className="space-y-2">
                  {uriItems.map((u, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <input
                        type="text"
                        value={u.uri}
                        onChange={(e) =>
                          setUriItems((prev) =>
                            prev.map((row, i) => (i === idx ? { ...row, uri: e.target.value } : row)),
                          )
                        }
                        placeholder="https://example.com"
                        className={`${inputCls} flex-1`}
                      />
                      <AsterSelect
                        value={u.matchType === null || u.matchType === undefined ? '' : String(u.matchType)}
                        onChange={(val) => {
                          const v = val === '' ? null : Number(val);
                          setUriItems((prev) =>
                            prev.map((row, i) => (i === idx ? { ...row, matchType: v } : row)),
                          );
                        }}
                        className="w-40 inline-flex items-center justify-between gap-1.5 px-2.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-700 dark:text-slate-200 cursor-pointer shrink-0"
                        options={URI_MATCH_OPTIONS}
                      />
                      {uriItems.length > 1 && (
                        <button
                          type="button"
                          onClick={() => setUriItems((prev) => prev.filter((_, i) => i !== idx))}
                          className="p-2 rounded-xl text-slate-400 hover:text-rose-500 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* CARD FORM */}
          {cipherType === 'Card' && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">{L('持卡人姓名', 'Cardholder Name')}</label>
                  <input
                    value={cardHolder}
                    onChange={(e) => setCardHolder(e.target.value)}
                    placeholder="ZHANG SAN"
                    className={inputCls}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">{L('卡组织', 'Brand')}</label>
                  <input
                    value={cardBrand}
                    onChange={(e) => setCardBrand(e.target.value)}
                    placeholder="Visa / Mastercard / UnionPay"
                    className={inputCls}
                  />
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-400">{L('银行卡号', 'Card Number')}</label>
                <div className="relative">
                  <input
                    type={
                      shouldMaskEditorField(isRepromptProtected, 'card:number', revealedFields)
                        ? 'password'
                        : 'text'
                    }
                    autoComplete="off"
                    value={cardNumber}
                    onChange={(e) => setCardNumber(e.target.value)}
                    placeholder="4242 4242 4242 4242"
                    className={`${inputCls} ${isRepromptProtected ? 'pr-10' : ''} font-mono`}
                  />
                  {isRepromptProtected && (
                    <button
                      type="button"
                      onClick={() => toggleFieldReveal('card:number')}
                      aria-label={
                        shouldMaskEditorField(isRepromptProtected, 'card:number', revealedFields)
                          ? L('显示卡号', 'Reveal card number')
                          : L('隐藏卡号', 'Hide card number')
                      }
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {shouldMaskEditorField(isRepromptProtected, 'card:number', revealedFields) ? (
                        <Eye className="w-4 h-4" />
                      ) : (
                        <EyeOff className="w-4 h-4" />
                      )}
                    </button>
                  )}
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">{L('到期月份', 'Expiration Month')}</label>
                  <input
                    value={expMonth}
                    onChange={(e) => setExpMonth(e.target.value)}
                    placeholder="01-12"
                    className={inputCls}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">{L('到期年份', 'Expiration Year')}</label>
                  <input
                    value={expYear}
                    onChange={(e) => setExpYear(e.target.value)}
                    placeholder="2029"
                    className={inputCls}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs text-slate-400">{L('安全码 (CVV)', 'Security Code (CVV)')}</label>
                  <input
                    type="password"
                    value={cardCode}
                    onChange={(e) => setCardCode(e.target.value)}
                    placeholder="123"
                    className={`${inputCls} font-mono`}
                  />
                </div>
              </div>
            </div>
          )}

          {/* FULL 18-FIELD IDENTITY FORM */}
          {cipherType === 'Identity' && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
              <div className="grid grid-cols-3 gap-3">
                <input
                  value={identity.title}
                  onChange={(e) => setIdentity({ ...identity, title: e.target.value })}
                  placeholder={L('称谓 (Mr./Ms.)', 'Title (Mr./Ms.)')}
                  className={inputCls}
                />
                <input
                  value={identity.firstName}
                  onChange={(e) => setIdentity({ ...identity, firstName: e.target.value })}
                  placeholder={L('名', 'First Name')}
                  className={inputCls}
                />
                <input
                  value={identity.lastName}
                  onChange={(e) => setIdentity({ ...identity, lastName: e.target.value })}
                  placeholder={L('姓', 'Last Name')}
                  className={inputCls}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <input
                  value={identity.company}
                  onChange={(e) => setIdentity({ ...identity, company: e.target.value })}
                  placeholder={L('公司 / 组织', 'Company')}
                  className={inputCls}
                />
                <input
                  value={identity.email}
                  onChange={(e) => setIdentity({ ...identity, email: e.target.value })}
                  placeholder={L('电子邮箱', 'Email')}
                  className={inputCls}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <input
                  value={identity.phone}
                  onChange={(e) => setIdentity({ ...identity, phone: e.target.value })}
                  placeholder={L('联系电话', 'Phone')}
                  className={inputCls}
                />
                <input
                  value={identity.username} {...hintEvents('identity')}
                  onChange={(e) => setIdentity({ ...identity, username: e.target.value })}
                  placeholder={L('用户名', 'Username')}
                  className={inputCls}
                />
                  {hints('identity', identity.username, u => setIdentity({ ...identity, username: u }))}
              </div>
              <input
                value={identity.address1}
                onChange={(e) => setIdentity({ ...identity, address1: e.target.value })}
                placeholder={L('街道地址 1', 'Address 1')}
                className={inputCls}
              />
              <div className="grid grid-cols-4 gap-2">
                <input
                  value={identity.city}
                  onChange={(e) => setIdentity({ ...identity, city: e.target.value })}
                  placeholder={L('城市', 'City')}
                  className={inputCls}
                />
                <input
                  value={identity.state}
                  onChange={(e) => setIdentity({ ...identity, state: e.target.value })}
                  placeholder={L('州 / 省', 'State / Province')}
                  className={inputCls}
                />
                <input
                  value={identity.postalCode}
                  onChange={(e) => setIdentity({ ...identity, postalCode: e.target.value })}
                  placeholder={L('邮编', 'Postal Code')}
                  className={inputCls}
                />
                <input
                  value={identity.country}
                  onChange={(e) => setIdentity({ ...identity, country: e.target.value })}
                  placeholder={L('国家', 'Country')}
                  className={inputCls}
                />
              </div>

              <button
                type="button"
                onClick={() => setShowAdvancedId((v) => !v)}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 cursor-pointer"
              >
                {showAdvancedId ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                {showAdvancedId
                  ? L('收起证件与扩展地址字段', 'Hide ID & extra address fields')
                  : L('展开证件号（护照 / 驾照 / SSN / 中间名 / 地址 2-3）', 'Show ID numbers & extra address fields (Passport / License / SSN / Middle Name)')}
              </button>

              {showAdvancedId && (
                <div className="space-y-3 pt-1">
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      value={identity.middleName}
                      onChange={(e) => setIdentity({ ...identity, middleName: e.target.value })}
                      placeholder={L('中间名', 'Middle Name')}
                      className={inputCls}
                    />
                    <input
                      value={identity.address2}
                      onChange={(e) => setIdentity({ ...identity, address2: e.target.value })}
                      placeholder={L('地址 2', 'Address 2')}
                      className={inputCls}
                    />
                    <input
                      value={identity.address3}
                      onChange={(e) => setIdentity({ ...identity, address3: e.target.value })}
                      placeholder={L('地址 3', 'Address 3')}
                      className={inputCls}
                    />
                  </div>
                  {isRepromptProtected && (
                    <div className="flex justify-end">
                      <button
                        type="button"
                        onClick={() => toggleFieldReveal('identity:ids')}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                      >
                        {shouldMaskEditorField(isRepromptProtected, 'identity:ids', revealedFields) ? (
                          <Eye className="w-3.5 h-3.5" />
                        ) : (
                          <EyeOff className="w-3.5 h-3.5" />
                        )}
                        {shouldMaskEditorField(isRepromptProtected, 'identity:ids', revealedFields)
                          ? L('显示证件号', 'Reveal ID numbers')
                          : L('隐藏证件号', 'Hide ID numbers')}
                      </button>
                    </div>
                  )}
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      type={
                        shouldMaskEditorField(isRepromptProtected, 'identity:ids', revealedFields)
                          ? 'password'
                          : 'text'
                      }
                      autoComplete="off"
                      value={identity.ssn}
                      onChange={(e) => setIdentity({ ...identity, ssn: e.target.value })}
                      placeholder={L('社保号 (SSN)', 'SSN')}
                      className={inputCls}
                    />
                    <input
                      type={
                        shouldMaskEditorField(isRepromptProtected, 'identity:ids', revealedFields)
                          ? 'password'
                          : 'text'
                      }
                      autoComplete="off"
                      value={identity.passportNumber}
                      onChange={(e) => setIdentity({ ...identity, passportNumber: e.target.value })}
                      placeholder={L('护照号', 'Passport Number')}
                      className={inputCls}
                    />
                    <input
                      type={
                        shouldMaskEditorField(isRepromptProtected, 'identity:ids', revealedFields)
                          ? 'password'
                          : 'text'
                      }
                      autoComplete="off"
                      value={identity.licenseNumber}
                      onChange={(e) => setIdentity({ ...identity, licenseNumber: e.target.value })}
                      placeholder={L('驾照号', 'License Number')}
                      className={inputCls}
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {/* SSH KEY FORM (with 1-Click Ed25519 / RSA Generator!) */}
          {cipherType === 'SshKey' && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-blue-500/8 border border-blue-500/20">
                <div className="flex items-center gap-2 text-xs font-medium text-blue-700 dark:text-blue-300">
                  <Terminal className="w-4 h-4" />
                  <span>{L('一键本地生成 OpenSSH 密钥对：', 'Generate OpenSSH key pair locally:')}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={!!generatingSsh}
                    onClick={() => handleGenerateSsh('ed25519')}
                    className="px-2.5 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {generatingSsh === 'ed25519' ? L('生成中...', 'Generating...') : L('Ed25519（推荐）', 'Ed25519 (Recommended)')}
                  </button>
                  <button
                    type="button"
                    disabled={!!generatingSsh}
                    onClick={() => handleGenerateSsh('rsa4096')}
                    className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-700 text-slate-800 dark:text-slate-100 text-xs font-medium cursor-pointer disabled:opacity-50"
                  >
                    {generatingSsh === 'rsa4096' ? L('生成中...', 'Generating...') : 'RSA-4096'}
                  </button>
                  <button
                    type="button"
                    disabled={!!generatingSsh}
                    onClick={() => handleGenerateSsh('rsa2048')}
                    className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-700 text-slate-800 dark:text-slate-100 text-xs font-medium cursor-pointer disabled:opacity-50"
                  >
                    {generatingSsh === 'rsa2048' ? L('生成中...', 'Generating...') : 'RSA-2048'}
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <label className="text-xs text-slate-400">{L('私钥 (OpenSSH PEM)', 'Private Key (OpenSSH PEM)')}</label>
                  {isRepromptProtected && (
                    <button
                      type="button"
                      onClick={() => toggleFieldReveal('ssh:private')}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {shouldMaskEditorField(isRepromptProtected, 'ssh:private', revealedFields) ? (
                        <Eye className="w-3.5 h-3.5" />
                      ) : (
                        <EyeOff className="w-3.5 h-3.5" />
                      )}
                      {shouldMaskEditorField(isRepromptProtected, 'ssh:private', revealedFields)
                        ? L('显示私钥', 'Reveal Private Key')
                        : L('隐藏私钥', 'Hide Private Key')}
                    </button>
                  )}
                </div>
                {shouldMaskEditorField(isRepromptProtected, 'ssh:private', revealedFields) ? (
                  <div className="flex items-center justify-between gap-3 px-3.5 py-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80">
                    <span className="font-mono text-xs text-slate-400 select-none">
                      ••••••••••••••••••••••••
                    </span>
                    <button
                      type="button"
                      onClick={() => toggleFieldReveal('ssh:private')}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-200/80 dark:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-300/70 dark:hover:bg-slate-700 cursor-pointer shrink-0"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      {L('显示并编辑', 'Reveal to Edit')}
                    </button>
                  </div>
                ) : (
                  <textarea
                    rows={5}
                    value={sshPrivate}
                    onChange={(e) => setSshPrivate(e.target.value)}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    className={`${inputCls} font-mono text-xs`}
                  />
                )}
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-400">{L('公钥 (Public Key)', 'Public Key')}</label>
                <input
                  value={sshPublic}
                  onChange={(e) => setSshPublic(e.target.value)}
                  placeholder="ssh-ed25519 AAAA..."
                  className={`${inputCls} font-mono text-xs`}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-400">{L('指纹 (Fingerprint)', 'Fingerprint')}</label>
                <input
                  value={sshFingerprint}
                  onChange={(e) => setSshFingerprint(e.target.value)}
                  placeholder="SHA256:..."
                  className={`${inputCls} font-mono text-xs`}
                />
              </div>
              <label className="flex items-center justify-between gap-3 pt-3 border-t border-slate-200/70 dark:border-slate-800 cursor-pointer">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                    {L('允许 SSH Agent 使用', 'Allow SSH Agent')}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {L(
                      '关闭后此密钥将不会暴露给 ssh 客户端试探，适合管理多把密钥避免超出服务器试探上限',
                      'Disable to exclude this key from SSH Agent probes and avoid hitting server MaxAuthTries limits',
                    )}
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={sshAgentAllowed}
                  onChange={(e) => setSshAgentAllowed(e.target.checked)}
                  className="w-4 h-4 rounded accent-blue-600 shrink-0 cursor-pointer"
                />
              </label>
            </div>
          )}

          <details className="aw-optional" open={Boolean(initialItem?.fields?.length)}>
            <summary>{L('自定义字段', 'Custom fields')}</summary>
          {/* EXTRA CUSTOM FIELDS (hides internal `aw:*` keys and fields already managed by the active template) */}
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                {activeTemplate
                  ? L('额外自定义字段', 'Additional Custom Fields')
                  : L('自定义字段（支持文本 / 隐藏 / 布尔开关 / 关联字段）', 'Custom Fields')}
              </span>
              <button
                type="button"
                onClick={() =>
                  setFields((prev) => [
                    ...prev,
                    { name: '', value: '', hidden: false, fieldType: 0, linkedId: null },
                  ])
                }
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                {L('添加字段', 'Add Field')}
              </button>
            </div>
            {extraCustomFields.map(({ f, idx }) => (
              <div key={idx} className="flex items-center gap-2">
                <AsterSelect
                  value={String(f.fieldType)}
                  onChange={(val) => {
                    const ft = Number(val);
                    setFields((prev) =>
                      prev.map((row, i) =>
                        i === idx
                          ? {
                              ...row,
                              fieldType: ft,
                              hidden: ft === 1,
                              value: ft === 2 ? 'true' : ft === 3 ? '' : row.value,
                              linkedId: ft === 3 ? linkedBase : null,
                            }
                          : row,
                      ),
                    );
                  }}
                  className="w-24 inline-flex items-center justify-between gap-1 px-2.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 cursor-pointer shrink-0"
                  options={[
                    { value: '0', label: L('文本', 'Text') },
                    { value: '1', label: L('隐藏', 'Hidden') },
                    { value: '2', label: L('布尔', 'Boolean') },
                    ...(linkedFields.length > 0 ? [{ value: '3', label: L('关联', 'Linked') }] : []),
                  ]}
                />
                <input
                  value={f.name}
                  onChange={(e) =>
                    setFields((prev) =>
                      prev.map((row, i) => (i === idx ? { ...row, name: e.target.value } : row)),
                    )
                  }
                  placeholder={L('字段名称', 'Field name')}
                  className={`${inputCls} flex-1`}
                />
                {f.fieldType === 2 ? (
                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={f.value === 'true'}
                      onChange={(e) =>
                        setFields((prev) =>
                          prev.map((row, i) =>
                            i === idx ? { ...row, value: e.target.checked ? 'true' : 'false' } : row,
                          ),
                        )
                      }
                      className="accent-blue-600"
                    />
                    {L('已开启', 'Enabled')}
                  </label>
                ) : f.fieldType === 3 ? (
                  <AsterSelect
                    value={String(f.linkedId ?? linkedBase)}
                    onChange={(val) =>
                      setFields((prev) =>
                        prev.map((row, i) =>
                          i === idx ? { ...row, linkedId: Number(val) } : row,
                        ),
                      )
                    }
                    className="w-36 inline-flex items-center justify-between gap-1.5 px-2.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 cursor-pointer shrink-0"
                    options={linkedFields.map((field, i) => ({
                      value: String(linkedBase + i),
                      label: field,
                    }))}
                  />
                ) : (
                  <input
                    type={f.fieldType === 1 ? 'password' : 'text'}
                    value={f.value}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((row, i) => (i === idx ? { ...row, value: e.target.value } : row)),
                      )
                    }
                    placeholder={L('字段值', 'Field value')}
                    className={`${inputCls} flex-1`}
                  />
                )}
                <button
                  type="button"
                  onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
                  className="p-2 rounded-xl text-slate-400 hover:text-rose-500 cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>

          </details>
          <details className="aw-optional" open={Boolean(initialItem?.notes) || (cipherType === 'SecureNote' && !activeTemplate)}>
            <summary>{L('安全备注', 'Secure notes')}</summary>
          {/* NOTES */}
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-1.5">
            <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {L('安全备注','Secure notes')}
            </label>
            <textarea
              rows={4}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={L('输入加密备注…','Add a secure note…')}
              className={inputCls}
            />
          </div>
          </details>
        </div>
      </div>

      <span className="hidden">
        <KeyRound />
      </span>
    </motion.form>
  );
};
