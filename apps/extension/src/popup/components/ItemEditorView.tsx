import React, { useState } from 'react';
import { AsterSelect } from './AsterSelect';
import {
  ArrowLeft,
  ChevronDown,
  ChevronUp,
  Dices,
  Eye,
  EyeOff,
  Lock,
  Plus,
  Save,
  Star,
  Terminal,
  Trash2,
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
import { generateSecret, type PasswordOptions } from '../../core/generator';
import {
  CipherType,
  DecryptedLoginUri,
  FieldType,
  SaveItemOptions,
  UriMatchType,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
} from '../../core/types';
import { getDisplayHost } from '../../core/uri-match';
import { useExtI18n } from '../i18n';
import {
  applyExtWalletFields,
  DEFAULT_EXT_INLINE_GEN,
  ExtCryptoWalletGenerator,
  ExtInlinePasswordGenerator,
  ExtTemplateIcon,
  ExtTypePickerDropdown,
  SlidersHorizontal,
} from './TemplatePanels';

const URI_MATCH_OPTIONS: Array<{ value: string; zh: string; en: string }> = [
  { value: '', zh: '默认检测', en: 'Default match' },
  { value: String(UriMatchType.Domain), zh: '基础域名', en: 'Base domain' },
  { value: String(UriMatchType.Host), zh: '主机名', en: 'Host' },
  { value: String(UriMatchType.StartsWith), zh: '开头匹配', en: 'Starts with' },
  { value: String(UriMatchType.Exact), zh: '精确匹配', en: 'Exact' },
  { value: String(UriMatchType.RegularExpression), zh: '正则', en: 'Regex' },
  { value: String(UriMatchType.Never), zh: '永不填充', en: 'Never' },
];

// Lightweight WebCrypto OpenSSH Ed25519 keypair generator (Chrome 137+ native WebCrypto)
async function generateWebCryptoEd25519Ssh(): Promise<{
  privateKey: string;
  publicKey: string;
  keyFingerprint: string;
}> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  // Ed25519 raw public key is last 32 bytes of SPKI; raw seed is last 32 bytes of PKCS8
  const pubRaw = spki.slice(-32);
  const seedRaw = pkcs8.slice(-32);
  const priv64 = new Uint8Array(64);
  priv64.set(seedRaw, 0);
  priv64.set(pubRaw, 32);

  const encStr = (s: string) => {
    const b = new TextEncoder().encode(s);
    const out = new Uint8Array(4 + b.length);
    new DataView(out.buffer).setUint32(0, b.length, false);
    out.set(b, 4);
    return out;
  };
  const encBytes = (b: Uint8Array) => {
    const out = new Uint8Array(4 + b.length);
    new DataView(out.buffer).setUint32(0, b.length, false);
    out.set(b, 4);
    return out;
  };
  const concat = (...parts: Uint8Array[]) => {
    const total = parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  };
  const toB64 = (bytes: Uint8Array) => {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  };

  const pubBlob = concat(encStr('ssh-ed25519'), encBytes(pubRaw));
  const publicKey = `ssh-ed25519 ${toB64(pubBlob)} asterwarden`;
  const fpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', pubBlob));
  const keyFingerprint = `SHA256:${toB64(fpHash).replace(/=+$/, '')}`;

  const checkInt = new Uint8Array(4);
  crypto.getRandomValues(checkInt);
  const privBodyUnpadded = concat(
    checkInt,
    checkInt,
    encStr('ssh-ed25519'),
    encBytes(pubRaw),
    encBytes(priv64),
    encStr('asterwarden')
  );
  const padLen = (8 - (privBodyUnpadded.length % 8)) % 8;
  const pad = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) pad[i] = i + 1;
  const privBlock = concat(privBodyUnpadded, pad);

  const magic = new TextEncoder().encode('openssh-key-v1\0');
  const numKeys = new Uint8Array([0, 0, 0, 1]);
  const fullPriv = concat(
    magic,
    encStr('none'),
    encStr('none'),
    encBytes(new Uint8Array(0)),
    numKeys,
    encBytes(pubBlob),
    encBytes(privBlock)
  );
  const b64Lines = toB64(fullPriv).match(/.{1,70}/g)?.join('\n') ?? '';
  const privateKey = `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64Lines}\n-----END OPENSSH PRIVATE KEY-----`;
  return { privateKey, publicKey, keyFingerprint };
}

export function ItemEditorView({
  initialItem,
  activeAccountKey,
  usernameOptions,
  initialType,
  initialTemplateId,
  defaultOrganizationId,
  defaultCollectionIds = [],
  templates = [],
  activeUrl,
  folders,
  organizations = [],
  collections = [],
  guard,
  onCancel,
  onSave,
}: {
  initialItem?: VaultItem;
  activeAccountKey?: string;
  initialType?: CipherType;
  initialTemplateId?: string;
  defaultOrganizationId?: string | null;
  defaultCollectionIds?: string[];
  templates?: VaultTemplateSpec[];
  activeUrl: string;
  folders: VaultFolder[];
  organizations?: VaultOrganization[];
  collections?: VaultCollection[];
  usernameOptions: string[];
  guard: React.RefObject<{dirty: boolean; saving: boolean}>;
  onCancel: () => void;
  onSave: (
    item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
    id?: string,
    options?: SaveItemOptions
  ) => Promise<{ ok: boolean; error?: string } | void>;
}) {
  const { L, locale, localizeError } = useExtI18n();
  const isEn = locale === 'en';
  const isNew = !initialItem;
  // D01 & D03: Immutable edit-start snapshot pinned when opening the editor
  const editSnapshotRef = React.useRef({
    itemId: initialItem?.id ?? null,
    expectedRevisionDate: initialItem?.revisionDate ?? null,
    expectedAccountKey: activeAccountKey ?? null,
  });
  const [saveError, setSaveError] = useState<string | null>(null);
  const initTplId = initialItem ? resolveTemplateId(initialItem) : (initialTemplateId ?? null);
  const initTplSpec = findTemplateSpec(initTplId, templates);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string | null>(initTplId);
  const activeTemplate = findTemplateSpec(selectedTemplateId, templates);
  const [itemType, setItemType] = useState<CipherType>(
    initialItem?.type ?? (initTplSpec ? CipherType.SecureNote : initialType) ?? CipherType.Login
  );

  const [name, setName] = useState(
    initialItem?.name || (isNew && !initTplSpec && itemType === CipherType.Login ? getDisplayHost(activeUrl) : '')
  );
  const [folderId, setFolderId] = useState<string>(initialItem?.folderId || '');
  const [organizationId, setOrganizationId] = useState<string>(
    initialItem?.organizationId || defaultOrganizationId || ''
  );
  const [collectionIds, setCollectionIds] = useState<string[]>(() => {
    if (initialItem?.collectionIds?.length) return initialItem.collectionIds;
    const initOrg = initialItem?.organizationId || defaultOrganizationId || '';
    if (!initOrg) return [];
    const valid = defaultCollectionIds.filter((cid) =>
      collections.some((c) => c.id === cid && c.organizationId === initOrg)
    );
    if (valid.length > 0) return valid;
    const first = collections.find((c) => c.organizationId === initOrg);
    return first ? [first.id] : [];
  });
  const orgCollections = collections.filter((c) => c.organizationId === organizationId);
  const [favorite, setFavorite] = useState(initialItem?.favorite || false);
  const [reprompt, setReprompt] = useState((initialItem?.reprompt ?? 0) > 0);
  const [notes, setNotes] = useState(initialItem?.notes || '');

  // Login fields (with per-URI match detection!)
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
  const [username, setUsername] = useState(initialItem?.login?.username || '');
  const [password, setPassword] = useState(initialItem?.login?.password || '');
  const [showPwd, setShowPwd] = useState(false);
  const [totp, setTotp] = useState(initialItem?.login?.totp || '');
  const [uriItems, setUriItems] = useState<DecryptedLoginUri[]>(
    initialItem?.login?.uris.length
      ? initialItem.login.uris
      : isNew && activeUrl && /^https?:\/\//i.test(activeUrl)
        ? [{ uri: new URL(activeUrl).origin, match: null }]
        : [{ uri: '', match: null }]
  );

  // Card fields
  const [cardholderName, setCardholderName] = useState(initialItem?.card?.cardholderName || '');
  const [brand, setBrand] = useState(initialItem?.card?.brand || 'Visa');
  const [cardNumber, setCardNumber] = useState(initialItem?.card?.number || '');
  const [expMonth, setExpMonth] = useState(initialItem?.card?.expMonth || '');
  const [expYear, setExpYear] = useState(initialItem?.card?.expYear || '');
  const [cvv, setCvv] = useState(initialItem?.card?.code || '');

  // Full 18-field Identity
  const [title, setTitle] = useState(initialItem?.identity?.title || '');
  const [firstName, setFirstName] = useState(initialItem?.identity?.firstName || '');
  const [middleName, setMiddleName] = useState(initialItem?.identity?.middleName || '');
  const [lastName, setLastName] = useState(initialItem?.identity?.lastName || '');
  const [idUsername, setIdUsername] = useState(initialItem?.identity?.username || '');
  const [idEmail, setIdEmail] = useState(initialItem?.identity?.email || '');
  const [phone, setPhone] = useState(initialItem?.identity?.phone || '');
  const [company, setCompany] = useState(initialItem?.identity?.company || '');
  const [address1, setAddress1] = useState(initialItem?.identity?.address1 || '');
  const [address2, setAddress2] = useState(initialItem?.identity?.address2 || '');
  const [address3, setAddress3] = useState(initialItem?.identity?.address3 || '');
  const [city, setCity] = useState(initialItem?.identity?.city || '');
  const [idState, setIdState] = useState(initialItem?.identity?.state || '');
  const [postalCode, setPostalCode] = useState(initialItem?.identity?.postalCode || '');
  const [country, setCountry] = useState(initialItem?.identity?.country || '');
  const [ssn, setSsn] = useState(initialItem?.identity?.ssn || '');
  const [passportNumber, setPassportNumber] = useState(initialItem?.identity?.passportNumber || '');
  const [licenseNumber, setLicenseNumber] = useState(initialItem?.identity?.licenseNumber || '');
  const [showAdvancedId, setShowAdvancedId] = useState(
    Boolean(
      initialItem?.identity?.middleName ||
        initialItem?.identity?.address2 ||
        initialItem?.identity?.ssn ||
        initialItem?.identity?.passportNumber ||
        initialItem?.identity?.licenseNumber
    )
  );

  // SSH Key fields
  const [sshPrivate, setSshPrivate] = useState(initialItem?.sshKey?.privateKey || '');
  const [sshPublic, setSshPublic] = useState(initialItem?.sshKey?.publicKey || '');
  const [sshFingerprint, setSshFingerprint] = useState(initialItem?.sshKey?.keyFingerprint || '');
  const [sshAgentAllowed, setSshAgentAllowed] = useState(() =>
    isSshAgentEnabledForItem(initialItem?.fields),
  );
  const [genSshBusy, setGenSshBusy] = useState(false);
  const [sshGenError, setSshGenError] = useState('');

  // Custom fields (Text / Hidden / Boolean / Linked)
  const [fields, setFields] = useState(() => {
    if (initialItem?.fields?.length) return initialItem.fields;
    if (initTplSpec) {
      return buildInitialTemplateFields(initTplSpec).map((f) => ({
        name: f.name,
        value: f.value,
        type: f.fieldType as FieldType,
        linkedId: null,
      }));
    }
    return [];
  });
  const [saving, setSaving] = useState(false);
  const [genOpts, setGenOpts] = useState<PasswordOptions>(DEFAULT_EXT_INLINE_GEN);
  const [openGenTarget, setOpenGenTarget] = useState<string | null>(null);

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

  const isTemplatePwdField = (tplId: string, fieldName: string, fieldType: number) =>
    tplId !== 'crypto_wallet' && fieldType === 1 && /password|pin/i.test(fieldName);

  const handleSelectNativeType = (t: CipherType) => {
    setSelectedTemplateId(null);
    setItemType(t);
    setFields((prev) => prev.filter((f) => f.name !== TEMPLATE_FIELD_KEY));
  };

  const handleSelectTemplate = (spec: VaultTemplateSpec) => {
    setSelectedTemplateId(spec.id);
    setItemType(CipherType.SecureNote);
    setFields(
      buildInitialTemplateFields(spec).map((f) => ({
        name: f.name,
        value: f.value,
        type: f.fieldType as FieldType,
        linkedId: null,
      }))
    );
  };

  const setTemplateFieldVal = (fieldName: string, value: string, ft: 0 | 1 | 2) => {
    setFields((prev) => {
      const idx = prev.findIndex((f) => f.name.toLowerCase() === fieldName.toLowerCase());
      if (idx >= 0) return prev.map((f, i) => (i === idx ? { ...f, value } : f));
      return [...prev, { name: fieldName, value, type: ft as FieldType, linkedId: null }];
    });
  };

  const handleGenerateEd25519 = async () => {
    setGenSshBusy(true);
    setSshGenError('');
    try {
      const kp = await generateWebCryptoEd25519Ssh();
      setSshPrivate(kp.privateKey);
      setSshPublic(kp.publicKey);
      setSshFingerprint(kp.keyFingerprint);
      if (!name.trim()) setName('SSH Key (Ed25519)');
    } catch {
      setSshGenError(
        L(
          '当前浏览器暂不支持 WebCrypto Ed25519，请在桌面端生成或手动粘贴密钥',
          'This browser does not support WebCrypto Ed25519. Generate on desktop or paste keys manually.'
        )
      );
    } finally {
      setGenSshBusy(false);
    }
  };

  // Track model changes (including generated passwords & reprompt toggle), not just input events.
  const draft = [
    selectedTemplateId, name, folderId, organizationId, collectionIds, favorite, reprompt, notes, username, password, totp, uriItems,
    cardNumber, expMonth, expYear, sshPrivate, sshPublic, sshFingerprint, sshAgentAllowed, fields,
    itemType, cardholderName, brand, cvv, title, firstName, middleName, lastName, idUsername, idEmail,
    phone, company, address1, address2, address3, city, idState, postalCode, country, ssn, passportNumber, licenseNumber
  ];
  const initial = React.useRef(draft);
  React.useLayoutEffect(() => {
    guard.current = { dirty: draft.some((value, i) => value !== initial.current[i]), saving };
  });
  React.useLayoutEffect(() => () => { guard.current = {dirty: false, saving: false}; }, [guard]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving || guard.current.saving) return;
    if (!name.trim()) return;
    if (isNew && organizationId && collectionIds.length === 0) return;
    setSaveError(null);
    guard.current.saving = true;
    setSaving(true);

    const snapshot = editSnapshotRef.current;
    const payload: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'> = {
      organizationId: isNew ? (organizationId || null) : (initialItem?.organizationId ?? null),
      collectionIds: isNew ? (organizationId ? collectionIds : []) : (initialItem?.collectionIds ?? []),
      archivedDate: initialItem?.archivedDate,
      revisionDate: isNew ? undefined : (snapshot.expectedRevisionDate ?? undefined),
      folderId: folderId || null,
      type: itemType,
      name: name.trim(),
      notes,
      favorite,
      reprompt: reprompt ? 1 : 0,
      fields: (() => {
        const cleaned = fields
          .filter((f) => f.name.toLowerCase() !== SSH_AGENT_FIELD_KEY)
          .filter((f) => f.name.trim() || f.value.trim() || f.type === FieldType.Linked);
        if (itemType === CipherType.SshKey && !sshAgentAllowed) {
          cleaned.push({
            name: SSH_AGENT_FIELD_KEY,
            value: 'false',
            type: FieldType.Text,
            linkedId: null,
          });
        }
        return cleaned;
      })(),
      hasCipherKey: initialItem?.hasCipherKey,
    };

    if (itemType === CipherType.Login) {
      payload.login = {
        username,
        password,
        totp,
        uris: uriItems
          .map((u) => ({ uri: u.uri.trim(), match: u.match }))
          .filter((u) => u.uri.length > 0),
      };
    } else if (itemType === CipherType.Card) {
      payload.card = {
        cardholderName,
        brand,
        number: cardNumber,
        expMonth,
        expYear,
        code: cvv,
      };
    } else if (itemType === CipherType.Identity) {
      payload.identity = {
        title,
        firstName,
        middleName,
        lastName,
        company,
        email: idEmail,
        phone,
        address1,
        address2,
        address3,
        city,
        state: idState,
        postalCode,
        country,
        ssn,
        username: idUsername,
        passportNumber,
        licenseNumber,
      };
    } else if (itemType === CipherType.SshKey) {
      payload.sshKey = {
        privateKey: sshPrivate,
        publicKey: sshPublic.trim(),
        keyFingerprint: sshFingerprint.trim(),
      };
    }

    try {
      const saveOpts: SaveItemOptions | undefined = snapshot.itemId
        ? {
            expectedRevisionDate: snapshot.expectedRevisionDate,
            expectedAccountKey: snapshot.expectedAccountKey,
          }
        : undefined;
      const result = await onSave(payload, snapshot.itemId ?? undefined, saveOpts);
      if (result && !result.ok) {
        setSaveError(result.error || L('保存失败，请重试', 'Save failed, please try again'));
      }
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : L('保存失败，请重试', 'Save failed, please try again'));
    } finally {
      guard.current.saving = false;
      setSaving(false);
    }
  };

  const inputCls =
    'w-full px-3 py-2 text-xs rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 transition';
  const labelCls = 'block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1';

  return (
    <form data-vault-editor onSubmit={handleSubmit} className="flex flex-col h-full animate-slide-in">
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          {L('取消','Cancel')}
        </button>

        <span className="text-xs font-semibold text-slate-900 dark:text-white truncate max-w-[160px]">
          {isNew ? L('新建项目', 'New item') : `${L('编辑', 'Edit')} ${initialItem.name}`}
        </span>

        <button
          type="submit"
          disabled={saving || !name.trim() || (isNew && Boolean(organizationId) && collectionIds.length === 0)}
          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-50 text-white text-xs font-semibold shadow-xs transition cursor-pointer"
        >
          <Save className="w-3.5 h-3.5" />
          {saving ? L('保存中…','Saving…') : L('保存','Save')}
        </button>
      </div>

      {/* Form Body */}
      <div inert={saving} className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
        {saveError && (
          <div
            role="alert"
            className="px-3 py-2.5 rounded-xl bg-rose-50 dark:bg-rose-500/12 border border-rose-200 dark:border-rose-500/30 text-[11.5px] text-rose-700 dark:text-rose-200 leading-relaxed"
          >
            {localizeError(saveError)}
          </div>
        )}
        {/* 1. TOP BLOCK: Item Name (autoFocus) + Favorite */}
        <div className="flex items-end gap-1.5">
          <div className="flex-1">
            <label className={labelCls}>{L('项目名称 *', 'Item Name *')}</label>
            <input
              type="text"
              required
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={L('例如：GitHub、招商银行、主钱包', 'e.g. GitHub, Main Wallet')}
              className={inputCls}
            />
          </div>
          <button
            type="button"
            onClick={() => setFavorite((v) => !v)}
            title={L('收藏', 'Favorite')}
            className={`p-2 rounded-xl border transition cursor-pointer ${
              favorite
                ? 'bg-amber-50 border-amber-200 text-amber-500 dark:bg-amber-500/15 dark:border-amber-500/30'
                : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-400'
            }`}
          >
            <Star className={`w-4 h-4 ${favorite ? 'fill-amber-400 text-amber-400' : ''}`} />
          </button>
        </div>

        {/* 2. SECOND BLOCK: Styled Item Type / Template Dropdown (matching `+` menu) */}
        {isNew && (
          <div>
            <label className={labelCls}>{L('项目类型', 'Item Type')}</label>
            <ExtTypePickerDropdown
              itemType={itemType}
              selectedTemplateId={selectedTemplateId}
              templates={templates}
              onSelectNative={handleSelectNativeType}
              onSelectTemplate={handleSelectTemplate}
            />
          </div>
        )}

        {isNew && organizations.length > 0 && (
          <div className="space-y-2.5">
            <div>
              <label className={labelCls}>{L('所属保险库', 'Owner')}</label>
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
              <div>
                <label className={labelCls}>{L('分配到集合 *', 'Collections *')}</label>
                {orgCollections.length === 0 ? (
                  <div className="text-[11px] text-amber-600 dark:text-amber-400">
                    {L('该组织暂无可用集合', 'No collections available in this organization')}
                  </div>
                ) : (
                  <div className="max-h-32 overflow-y-auto aw-scroll space-y-1 p-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700">
                    {orgCollections.map((col) => {
                      const checked = collectionIds.includes(col.id);
                      return (
                        <label
                          key={col.id}
                          className="flex items-center gap-2 px-1.5 py-1 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-xs text-slate-700 dark:text-slate-200 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) =>
                              setCollectionIds((prev) =>
                                e.target.checked
                                  ? [...prev, col.id]
                                  : prev.filter((id) => id !== col.id)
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

        <div>
          <label className={labelCls}>{L('所属文件夹', 'Folder')}</label>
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

        <label className="flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 cursor-pointer">
          <div className="flex items-start gap-2 min-w-0">
            <Lock className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${reprompt ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400'}`} />
            <div className="min-w-0">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                {L('主密码二次确认', 'Master Password Reprompt')}
              </div>
              <div className="text-[10.5px] text-slate-400 leading-snug">
                {L('查看或复制敏感信息时要求再次输入主密码', 'Require master password again to view or copy secrets')}
              </div>
            </div>
          </div>
          <input
            type="checkbox"
            checked={reprompt}
            onChange={(e) => setReprompt(e.target.checked)}
            className="w-3.5 h-3.5 rounded accent-blue-600 shrink-0 cursor-pointer"
          />
        </label>

        {/* 3. THIRD BLOCK: Type-specific inputs (Crypto Wallet Generator + Template Fields) */}
        {activeTemplate?.id === 'crypto_wallet' && (
          <ExtCryptoWalletGenerator
            existingMnemonic={
              fields.find((f) => f.name.toLowerCase() === 'seed phrase')?.value || ''
            }
            onGenerated={(w, passphrase) => {
              setFields((prev) => applyExtWalletFields(prev, w, passphrase));
              if (!name.trim()) setName(`${w.network} Wallet`);
            }}
          />
        )}

        {activeTemplate && (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 p-3 space-y-2.5">
            <div className="flex items-center gap-1.5 text-[11.5px] font-bold text-slate-700 dark:text-slate-200">
              <ExtTemplateIcon
                icon={activeTemplate.icon}
                className="w-3.5 h-3.5"
                style={{ color: activeTemplate.accent }}
              />
              {getTemplateName(activeTemplate, locale)}
            </div>
            {activeTemplate.fields.map((tf) => {
              const val =
                fields.find((f) => f.name.toLowerCase() === tf.name.toLowerCase())?.value || '';
              const pres = resolveTemplateFieldPresentation(activeTemplate.id, tf, fields);
              const lbl = L(pres.labelZh, pres.labelEn);
              const ph =
                pres.placeholderEn || pres.placeholderZh
                  ? L(pres.placeholderZh || pres.placeholderEn || '', pres.placeholderEn || pres.placeholderZh || '')
                  : undefined;
              const canGenPwd = isTemplatePwdField(activeTemplate.id, tf.name, tf.fieldType);
              const genKey = `tpl:${tf.name}`;
              return (
                <div key={tf.name}>
                  <div className="flex items-center justify-between gap-1 mb-1">
                    <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      {lbl}
                      {tf.fieldType === 1 && (
                        <span className="ml-1.5 px-1 rounded bg-amber-500/15 text-amber-600 dark:text-amber-300 text-[9.5px]">
                          {L('隐藏', 'Hidden')}
                        </span>
                      )}
                    </label>
                    {canGenPwd && (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            const opening = openGenTarget !== genKey;
                            if (opening && /pin/i.test(tf.name)) {
                              setGenOpts((o) => ({ ...o, mode: 'pin' }));
                            }
                            setOpenGenTarget(opening ? genKey : null);
                          }}
                          className={`inline-flex items-center gap-0.5 text-[10.5px] font-medium cursor-pointer ${
                            openGenTarget === genKey
                              ? 'text-blue-600 dark:text-blue-400'
                              : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                          }`}
                        >
                          <SlidersHorizontal className="w-3 h-3" />
                          {L('格式', 'Options')}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const opts = /pin/i.test(tf.name)
                              ? { ...genOpts, mode: 'pin' as const }
                              : genOpts;
                            setTemplateFieldVal(tf.name, generateSecret(opts), tf.fieldType);
                          }}
                          className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                        >
                          <Dices className="w-3 h-3" />
                          {L('生成', 'Gen')}
                        </button>
                      </div>
                    )}
                  </div>
                  {tf.options ? (
                    <AsterSelect
                      value={val}
                      onChange={(nextVal) => setTemplateFieldVal(tf.name, nextVal, tf.fieldType)}
                      className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                      options={[
                        ...(!tf.options.includes(val) && val ? [{ value: val, label: val }] : []),
                        ...tf.options.map((opt) => ({ value: opt, label: opt })),
                      ]}
                    />
                  ) : tf.multiline ? (
                    <textarea
                      rows={3}
                      value={val}
                      onChange={(e) => setTemplateFieldVal(tf.name, e.target.value, tf.fieldType)}
                      placeholder={ph}
                      className={`${inputCls} font-mono-code`}
                    />
                  ) : tf.fieldType === 2 ? (
                    <label className="flex items-center gap-2 py-1 text-xs">
                      <input
                        type="checkbox"
                        checked={val === 'true'}
                        onChange={(e) =>
                          setTemplateFieldVal(tf.name, e.target.checked ? 'true' : 'false', 2)
                        }
                      />
                      <span>{L('开启', 'Enabled')}</span>
                    </label>
                  ) : (
                    <input
                      type={tf.kind === 'date' ? 'date' : 'text'}
                          {...(tf.fieldType === 0 && /^(admin )?username$/i.test(tf.name) ? hintEvents(genKey) : {})}
                      value={val}
                      onChange={(e) => setTemplateFieldVal(tf.name, e.target.value, tf.fieldType)}
                      placeholder={ph}
                      className={`${inputCls} ${tf.fieldType === 1 || tf.name === 'Address' || tf.name === 'SHA-256 Fingerprint' ? 'font-mono-code' : ''}`}
                    />
                  )}
                  {tf.fieldType === 0 && /^(admin )?username$/i.test(tf.name) &&
                        hints(genKey, val, u => setTemplateFieldVal(tf.name, u, tf.fieldType))}
                      {canGenPwd && openGenTarget === genKey && (
                    <ExtInlinePasswordGenerator
                      options={genOpts}
                      onChange={setGenOpts}
                      onGenerate={(opts) =>
                        setTemplateFieldVal(tf.name, generateSecret(opts), tf.fieldType)
                      }
                    />
                  )}
                </div>
              );
            })}
            {activeTemplate.id === 'code_signing' && (
              <div className="px-2.5 py-2 rounded-xl bg-orange-500/8 border border-orange-500/20 text-[10.5px] text-orange-700 dark:text-orange-300 leading-relaxed">
                {L(
                  '二进制证书文件（.jks / .p12 / .p8 / .pfx / .mobileprovision）可在保存后直接通过详情页「加密附件」上传。',
                  'Binary certificate files (.jks, .p12, .p8, .pfx, .mobileprovision) can be uploaded via Encrypted Attachments in the item detail view after saving.',
                )}
              </div>
            )}
          </div>
        )}

        {/* Login Fields */}
        {itemType === CipherType.Login && (
          <div className="space-y-3 pt-1">
            <div>
              <label className={labelCls}>{L('用户名 / 邮箱', 'Username')}</label>
              <input
                type="text"
                value={username}
                  {...hintEvents('login')}
                  onChange={e => setUsername(e.target.value)}
                  placeholder="name@example.com"
                className={inputCls}
              />
                {hints('login', username, setUsername)}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {L('密码', 'Password')}
                </label>
                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => {
                      const opening = openGenTarget !== 'login:password';
                      if (opening && !password) {
                        setPassword(generateSecret(genOpts));
                        setShowPwd(true);
                      }
                      setOpenGenTarget(opening ? 'login:password' : null);
                    }}
                    className={`inline-flex items-center gap-1 text-[11px] font-medium cursor-pointer ${
                      openGenTarget === 'login:password'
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
                      setPassword(generateSecret(genOpts));
                      setShowPwd(true);
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    <Dices className="w-3 h-3" />
                    {L('一键生成', 'Generate')}
                  </button>
                </div>
              </div>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={L('输入或生成密码', 'Enter or generate password')}
                  className={`${inputCls} font-mono-code pr-9`}
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {openGenTarget === 'login:password' && (
                <ExtInlinePasswordGenerator
                  options={genOpts}
                  onChange={setGenOpts}
                  onGenerate={(opts) => {
                    setPassword(generateSecret(opts));
                    setShowPwd(true);
                  }}
                />
              )}
            </div>

            <details open={Boolean(initialItem?.login?.totp)} className="aw-optional">
              <summary>{L('两步验证码 (TOTP)', 'Two-step verification (TOTP)')}</summary>
            <div>
              <label className={labelCls}>{L('验证器密钥','Authenticator secret')}</label>
              <input
                type="password" autoComplete="off"
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
                className={`${inputCls} font-mono-code`}
              />
            </div>

            </details>
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {L('网站地址','Website')}
                </label>
                <button
                  type="button"
                  onClick={() => setUriItems((u) => [...u, { uri: '', match: null }])}
                  className="inline-flex items-center gap-0.5 text-[11px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                >
                  <Plus className="w-3 h-3" /> {L('添加 URL', 'Add URL')}
                </button>
              </div>
              <div className="space-y-2">
                {uriItems.map((u, idx) => (
                  <div key={idx} className="space-y-1">
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={u.uri}
                        onChange={(e) =>
                          setUriItems((prev) =>
                            prev.map((row, i) => (i === idx ? { ...row, uri: e.target.value } : row))
                          )
                        }
                        placeholder="https://example.com"
                        className={inputCls}
                      />
                      {uriItems.length > 1 && (
                        <button
                          type="button"
                          onClick={() => setUriItems((prev) => prev.filter((_, i) => i !== idx))}
                          className="p-2 text-slate-400 hover:text-rose-500 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                    <AsterSelect
                      compact
                      value={u.match === null || u.match === undefined ? '' : String(u.match)}
                      onChange={(val) => {
                        const v = val === '' ? null : (Number(val) as UriMatchType);
                        setUriItems((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, match: v } : row))
                        );
                      }}
                      className="w-full inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 text-[11px] rounded-lg bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
                      options={URI_MATCH_OPTIONS.map((opt) => ({
                        value: opt.value,
                        label: `${L('匹配规则：', 'Match: ')}${L(opt.zh, opt.en)}`,
                      }))}
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Card Fields */}
        {itemType === CipherType.Card && (
          <div className="space-y-3 pt-1">
            <div>
              <label className={labelCls}>{L('持卡人姓名', 'Cardholder Name')}</label>
              <input
                type="text"
                value={cardholderName}
                onChange={(e) => setCardholderName(e.target.value)}
                className={inputCls}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('发卡组织', 'Brand')}</label>
                <AsterSelect
                  value={brand}
                  onChange={setBrand}
                  className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                  options={['Visa', 'Mastercard', 'Amex', 'UnionPay', 'JCB', 'Discover', 'Other'].map((b) => ({
                    value: b,
                    label: b,
                  }))}
                />
              </div>
              <div>
                <label className={labelCls}>{L('安全码 (CVV)', 'Security Code (CVV)')}</label>
                <input
                  type="password"
                  value={cvv}
                  onChange={(e) => setCvv(e.target.value)}
                  className={`${inputCls} font-mono-code`}
                />
              </div>
            </div>
            <div>
              <label className={labelCls}>{L('卡号', 'Card Number')}</label>
              <input
                type="text"
                value={cardNumber}
                onChange={(e) => setCardNumber(e.target.value)}
                placeholder="4242 4242 4242 4242"
                className={`${inputCls} font-mono-code`}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('到期月份 (MM)', 'Expiration Month (MM)')}</label>
                <input
                  type="text"
                  value={expMonth}
                  onChange={(e) => setExpMonth(e.target.value)}
                  placeholder="08"
                  className={`${inputCls} font-mono-code`}
                />
              </div>
              <div>
                <label className={labelCls}>{L('到期年份 (YYYY)', 'Expiration Year (YYYY)')}</label>
                <input
                  type="text"
                  value={expYear}
                  onChange={(e) => setExpYear(e.target.value)}
                  placeholder="2029"
                  className={`${inputCls} font-mono-code`}
                />
              </div>
            </div>
          </div>
        )}

        {/* Full 18-Field Identity */}
        {itemType === CipherType.Identity && (
          <div className="space-y-2.5 pt-1">
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className={labelCls}>{L('称谓', 'Title')}</label>
                <input type="text" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Mr./Ms." className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('名', 'First Name')}</label>
                <input type="text" value={firstName} onChange={(e) => setFirstName(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('姓', 'Last Name')}</label>
                <input type="text" value={lastName} onChange={(e) => setLastName(e.target.value)} className={inputCls} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('公司', 'Company')}</label>
                <input type="text" value={company} onChange={(e) => setCompany(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('用户名', 'Username')}</label>
                <input type="text" value={idUsername} {...hintEvents('identity')} onChange={(e) => setIdUsername(e.target.value)} className={inputCls} />
                  {hints('identity', idUsername, setIdUsername)}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('电子邮箱', 'Email')}</label>
                <input type="email" value={idEmail} onChange={(e) => setIdEmail(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('电话', 'Phone')}</label>
                <input type="text" value={phone} onChange={(e) => setPhone(e.target.value)} className={inputCls} />
              </div>
            </div>
            <div>
              <label className={labelCls}>{L('详细地址 1', 'Address 1')}</label>
              <input type="text" value={address1} onChange={(e) => setAddress1(e.target.value)} className={inputCls} />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('城市', 'City')}</label>
                <input type="text" value={city} onChange={(e) => setCity(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('省 / 州', 'State / Province')}</label>
                <input type="text" value={idState} onChange={(e) => setIdState(e.target.value)} className={inputCls} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className={labelCls}>{L('邮编', 'Postal Code')}</label>
                <input type="text" value={postalCode} onChange={(e) => setPostalCode(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>{L('国家', 'Country')}</label>
                <input type="text" value={country} onChange={(e) => setCountry(e.target.value)} className={inputCls} />
              </div>
            </div>

            <button
              type="button"
              onClick={() => setShowAdvancedId((v) => !v)}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 cursor-pointer"
            >
              {showAdvancedId ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
              {showAdvancedId
                ? L('收起证件与扩展地址', 'Hide ID numbers & extra address')
                : L('展开证件号（护照 / 驾照 / SSN / 扩展地址）', 'Show ID numbers (Passport / License / SSN / Address)')}
            </button>

            {showAdvancedId && (
              <div className="space-y-2 pt-1">
                <input type="text" value={middleName} onChange={(e) => setMiddleName(e.target.value)} placeholder={L('中间名', 'Middle Name')} className={inputCls} />
                <div className="grid grid-cols-2 gap-2">
                  <input type="text" value={address2} onChange={(e) => setAddress2(e.target.value)} placeholder={L('地址 2', 'Address 2')} className={inputCls} />
                  <input type="text" value={address3} onChange={(e) => setAddress3(e.target.value)} placeholder={L('地址 3', 'Address 3')} className={inputCls} />
                </div>
                <input type="text" value={ssn} onChange={(e) => setSsn(e.target.value)} placeholder={L('社保号 (SSN)', 'Social Security Number (SSN)')} className={`${inputCls} font-mono-code`} />
                <div className="grid grid-cols-2 gap-2">
                  <input type="text" value={passportNumber} onChange={(e) => setPassportNumber(e.target.value)} placeholder={L('护照号', 'Passport Number')} className={`${inputCls} font-mono-code`} />
                  <input type="text" value={licenseNumber} onChange={(e) => setLicenseNumber(e.target.value)} placeholder={L('驾照号', 'License Number')} className={`${inputCls} font-mono-code`} />
                </div>
              </div>
            )}
          </div>
        )}

        {/* SSH Key Fields */}
        {itemType === CipherType.SshKey && (
          <div className="space-y-2.5 pt-1">
            <div className="flex items-center justify-between p-2.5 rounded-xl bg-blue-500/8 border border-blue-500/20">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-blue-700 dark:text-blue-300">
                <Terminal className="w-3.5 h-3.5" />
                {L('本地生成 OpenSSH 密钥', 'Generate OpenSSH key locally')}
              </span>
              <button
                type="button"
                disabled={genSshBusy}
                onClick={handleGenerateEd25519}
                className="px-2.5 py-1 rounded-lg bg-[#0A66FF] hover:bg-blue-600 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
              >
                {genSshBusy ? L('生成中...', 'Generating...') : L('生成 Ed25519', 'Generate Ed25519')}
              </button>
            </div>
            {sshGenError && <p className="text-[11px] text-rose-500">{sshGenError}</p>}
            <div>
              <label className={labelCls}>{L('SSH 私钥 (OpenSSH PEM)', 'SSH Private Key (OpenSSH PEM)')}</label>
              <textarea
                rows={4}
                value={sshPrivate}
                onChange={(e) => setSshPrivate(e.target.value)}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                className={`${inputCls} font-mono-code text-[11px]`}
              />
            </div>
            <div>
              <label className={labelCls}>{L('SSH 公钥 (Public Key)', 'SSH Public Key')}</label>
              <input
                type="text"
                value={sshPublic}
                onChange={(e) => setSshPublic(e.target.value)}
                placeholder="ssh-ed25519 AAAA..."
                className={`${inputCls} font-mono-code text-[11px]`}
              />
            </div>
            <div>
              <label className={labelCls}>{L('密钥指纹 (Fingerprint)', 'Key Fingerprint')}</label>
              <input
                type="text"
                value={sshFingerprint}
                onChange={(e) => setSshFingerprint(e.target.value)}
                placeholder="SHA256:..."
                className={`${inputCls} font-mono-code text-[11px]`}
              />
            </div>
            <label className="flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 cursor-pointer">
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                  {L('允许 SSH Agent 使用', 'Allow SSH Agent')}
                </div>
                <div className="text-[10.5px] text-slate-400 leading-snug">
                  {L(
                    '关闭后桌面端 SSH Agent 将跳过此密钥，避免多密钥超出服务器试探上限',
                    'Disable to exclude this key from Desktop SSH Agent probes',
                  )}
                </div>
              </div>
              <input
                type="checkbox"
                checked={sshAgentAllowed}
                onChange={(e) => setSshAgentAllowed(e.target.checked)}
                className="w-3.5 h-3.5 rounded accent-blue-600 shrink-0 cursor-pointer"
              />
            </label>
          </div>
        )}

          <details className="aw-optional" open={Boolean(initialItem?.fields?.length)}>
            <summary>{L('自定义字段', 'Custom fields')}</summary>
        {/* Custom Fields (Text / Hidden / Boolean / Linked — Desktop Parity!) */}
        <div className="pt-1">
          <div className="flex items-center justify-between mb-1.5">
            <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              {L('自定义字段（文本 / 隐藏 / 布尔 / 关联）', 'Custom Fields (Text / Hidden / Boolean / Linked)')}
            </label>
            <button
              type="button"
              onClick={() =>
                setFields((prev) => [
                  ...prev,
                  { name: '', value: '', type: FieldType.Text, linkedId: null },
                ])
              }
              className="inline-flex items-center gap-0.5 text-[11px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
            >
              <Plus className="w-3 h-3" /> {L('添加字段', 'Add Field')}
            </button>
          </div>
          {extraCustomFields.length > 0 && (
            <div className="space-y-2">
              {extraCustomFields.map(({ f, idx }) => (
                <div
                  key={idx}
                  className="p-2 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/70 dark:border-slate-700/70 space-y-1.5"
                >
                  <div className="flex items-center gap-1.5">
                    <AsterSelect
                      compact
                      value={String(f.type)}
                      onChange={(val) => {
                        const ft = Number(val) as FieldType;
                        setFields((prev) =>
                          prev.map((row, i) =>
                            i === idx
                              ? {
                                  ...row,
                                  type: ft,
                                  value: ft === FieldType.Boolean ? 'true' : row.value,
                                  linkedId: ft === FieldType.Linked ? 100 : null,
                                }
                              : row
                          )
                        );
                      }}
                      className="w-20 inline-flex items-center justify-between gap-1 px-2 py-1.5 text-[11px] rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer shrink-0"
                      options={[
                        { value: String(FieldType.Text), label: L('文本', 'Text') },
                        { value: String(FieldType.Hidden), label: L('隐藏', 'Hidden') },
                        { value: String(FieldType.Boolean), label: L('布尔', 'Boolean') },
                        { value: String(FieldType.Linked), label: L('关联', 'Linked') },
                      ]}
                    />
                    <input
                      type="text"
                      value={f.name}
                      onChange={(e) =>
                        setFields((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, name: e.target.value } : row))
                        )
                      }
                      placeholder={L('字段名', 'Field name')}
                      className={`${inputCls} flex-1 py-1.5`}
                    />
                    <button
                      type="button"
                      onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
                      className="p-1.5 text-slate-400 hover:text-rose-500 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  {f.type === FieldType.Boolean ? (
                    <label className="flex items-center gap-2 px-2 py-1 text-xs text-slate-700 dark:text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={f.value === 'true'}
                        onChange={(e) =>
                          setFields((prev) =>
                            prev.map((row, i) =>
                              i === idx ? { ...row, value: e.target.checked ? 'true' : 'false' } : row
                            )
                          )
                        }
                        className="accent-blue-600"
                      />
                      {L('已开启 (true)', 'Enabled (true)')}
                    </label>
                  ) : f.type === FieldType.Linked ? (
                    <AsterSelect
                      value={String(f.linkedId ?? 100)}
                      onChange={(val) =>
                        setFields((prev) =>
                          prev.map((row, i) =>
                            i === idx ? { ...row, linkedId: Number(val) } : row
                          )
                        )
                      }
                      className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                      options={[
                        { value: '100', label: L('关联：用户名 (100)', 'Linked: Username (100)') },
                        { value: '101', label: L('关联：密码 (101)', 'Linked: Password (101)') },
                      ]}
                    />
                  ) : (
                    <input
                      type={f.type === FieldType.Hidden ? 'password' : 'text'}
                      value={f.value}
                      onChange={(e) =>
                        setFields((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, value: e.target.value } : row))
                        )
                      }
                      placeholder={f.type === FieldType.Hidden ? L('隐藏值', 'Hidden value') : L('字段值', 'Field value')}
                      className={`${inputCls} py-1.5 ${f.type === FieldType.Hidden ? 'font-mono-code' : ''}`}
                    />
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

          </details>
          <details className="aw-optional" open={Boolean(initialItem?.notes) || (itemType === CipherType.SecureNote && !activeTemplate)}>
            <summary>{L('安全备注', 'Secure notes')}</summary>
        {/* Notes */}
        <div>
          <label className={labelCls}>{L('安全备注','Secure notes')}</label>
          <textarea
            rows={itemType === CipherType.SecureNote ? 8 : 3}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder={L('输入加密备注…','Add a secure note…')}
            className={`${inputCls} resize-none leading-relaxed`}
          />
        </div>
          </details>
      </div>
    </form>
  );
}
