import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { AsterSelect } from './AsterSelect';
import {
  Building2,
  Clock,
  Copy,
  CreditCard,
  Download,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  Folder,
  Globe,
  KeyRound,
  Lock,
  Maximize2,
  MoreHorizontal,
  Paperclip,
  RotateCcw,
  Share2,
  ShieldAlert,
  Star,
  Terminal,
  Trash2,
  Upload,
  User,
} from 'lucide-react';
import type {
  TotpResult,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
} from '../types';
import { formatLocalTime } from '../types';
import { useI18n } from '../i18n';
import {
  findTemplateSpec,
  formatSshConfigSnippet,
  formatSshPubFilename,
  getTemplateName,
  isSshAgentEnabledForItem,
  resolveTemplateId,
  SSH_AGENT_FIELD_KEY,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import { ColoredPassword, LargeTypeModal } from './ColoredPassword';
import { ItemAvatar } from './BrandMark';
import { ConfirmDialog, DANGER_BTN_CLS } from './ConfirmDialog';
import { TemplateDetailSection, TemplateIcon } from './TemplatePanels';

interface ItemDetailProps {
  readOnly?: boolean;
  hasPremium?: boolean;
  item: VaultItem;
  iconBaseUrl: string;
  showFavicons?: boolean;
  isTrashed: boolean;
  folders: VaultFolder[];
  organizations: VaultOrganization[];
  collections: VaultCollection[];
  sshAgentEnabled: boolean;
  templates?: VaultTemplateSpec[];
  onSaveItem?: (item: VaultItem) => void;
  onEdit: () => void;
  onDuplicate: () => void;
  onToggleFavorite: () => void;
  onArchive: () => void;
  onDelete: () => void;
  onRestore: () => void;
  onPermanentDelete: () => void;
  onCopy: (value: string, label: string) => void;
  onUploadAttachment: () => void;
  onDownloadAttachment: (attachmentId: string, fileName: string) => void;
  onDeleteAttachment: (attachmentId: string) => void;
  onShareToOrg: (orgId: string, collectionIds: string[]) => void;
  onUpdateCollections: (collectionIds: string[]) => void;
  requireReprompt: (action: () => void) => void;
}

function evalStrength(
  pwd: string,
  L: (zh: string, en: string) => string,
): { pct: number; label: string; color: string } {
  if (!pwd) return { pct: 0, label: L('空', 'Empty'), color: 'bg-slate-400' };
  let pool = 0;
  if (/[a-z]/.test(pwd)) pool += 26;
  if (/[A-Z]/.test(pwd)) pool += 26;
  if (/[0-9]/.test(pwd)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) pool += 32;
  const bits = Math.round(pwd.length * Math.log2(Math.max(pool, 2)));
  if (bits >= 95) return { pct: 100, label: L('极强', 'Very Strong'), color: 'bg-emerald-500' };
  if (bits >= 70) return { pct: 78, label: L('强', 'Strong'), color: 'bg-blue-500' };
  if (bits >= 52) return { pct: 55, label: L('中等', 'Fair'), color: 'bg-amber-500' };
  return { pct: 28, label: L('弱密码', 'Weak'), color: 'bg-rose-500' };
}

export const ItemDetail: React.FC<ItemDetailProps> = ({
  item,
  readOnly,
  hasPremium = true,
  iconBaseUrl,
  showFavicons = false,
  isTrashed,
  folders,
  organizations,
  collections,
  sshAgentEnabled,
  templates = [],
  onSaveItem,
  onEdit,
  onDuplicate,
  onToggleFavorite,
  onArchive,
  onDelete,
  onRestore,
  onPermanentDelete,
  onCopy,
  onUploadAttachment,
  onDownloadAttachment,
  onDeleteAttachment,
  onShareToOrg,
  onUpdateCollections,
  requireReprompt,
}) => {
  const { L, t, locale } = useI18n();
  const MATCH_LABELS: Record<number, string> = {
    0: L('基础域名', 'Base Domain'),
    1: L('主机名', 'Host'),
    2: L('开头匹配', 'Starts With'),
    3: L('精确匹配', 'Exact'),
    4: L('正则表达式', 'RegEx'),
    5: L('永不匹配', 'Never'),
  };
  const templateId = resolveTemplateId(item);
  const templateSpec = findTemplateSpec(templateId, templates);
  const isCodeSigning = templateId === 'code_signing';
  const canUploadAttachment = Boolean(hasPremium || item.organizationId);
  const [revealPwd, setRevealPwd] = useState(false);
  const [revealTotp, setRevealTotp] = useState(false);
  const [revealCardNum, setRevealCardNum] = useState(false);
  const [revealCvv, setRevealCvv] = useState(false);
  const [revealSshPriv, setRevealSshPriv] = useState(false);
  const [exportedPubPath, setExportedPubPath] = useState<string | null>(null);
  const [togglingSshAgent, setTogglingSshAgent] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [revealedHistoryIdx, setRevealedHistoryIdx] = useState<Set<number>>(new Set());
  const [revealedFields, setRevealedFields] = useState<Set<number>>(new Set());
  const [largeType, setLargeType] = useState(false);
  const [confirmDeleteMode, setConfirmDeleteMode] = useState<'trash' | 'permanent' | null>(null);
  const [totp, setTotp] = useState<TotpResult | null>(null);

  const [more, setMore] = useState(false);
  useEffect(() => {
    const hide = () => {
      setRevealPwd(false); setRevealTotp(false); setRevealCardNum(false);
      setRevealCvv(false); setRevealSshPriv(false); setLargeType(false);
      setRevealedFields(new Set()); setRevealedHistoryIdx(new Set());
    };
    if (!revealPwd && !revealTotp && !revealCardNum && !revealCvv && !revealSshPriv && !largeType && !revealedFields.size && !revealedHistoryIdx.size) return;
    const timer = window.setTimeout(hide, 30000);
    window.addEventListener('blur', hide);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', hide); };
  }, [revealPwd, revealTotp, revealCardNum, revealCvv, revealSshPriv, largeType, revealedFields, revealedHistoryIdx]);

  // Share to organization modal state
  const [showShareModal, setShowShareModal] = useState(false);
  const [shareOrgId, setShareOrgId] = useState('');
  const [shareColIds, setShareColIds] = useState<string[]>([]);

  useEffect(() => {
    setRevealPwd(false);
    setRevealTotp(false);
    setRevealCardNum(false);
    setRevealCvv(false);
    setRevealSshPriv(false);
    setExportedPubPath(null);
    setShowHistory(false);
    setMore(false);
    setRevealedHistoryIdx(new Set());
    setRevealedFields(new Set());
    setLargeType(false);
    setConfirmDeleteMode(null);
    setShowShareModal(false);
  }, [item.id]);

  // Live 1-second TOTP countdown
  useEffect(() => {
    const secret = item.login?.totp?.trim();
    if (!secret) {
      setTotp(null);
      return;
    }
    let alive = true;
    const tick = async () => {
      try {
        const res = await window.asterwarden.invoke<TotpResult>('generate_totp', { secret });
        if (alive) setTotp(res);
      } catch {
        if (alive) setTotp(null);
      }
    };
    void tick();
    const timer = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [item.id, item.login?.totp]);

  const guarded = (fn: () => void) => {
    if (item.reprompt) {
      requireReprompt(fn);
    } else {
      fn();
    }
  };

  const folderName = folders.find((f) => f.id === item.folderId)?.name;
  const orgName = organizations.find((o) => o.id === item.organizationId)?.name;

  const formatCardNum = (raw: string, masked: boolean) => {
    const digits = raw.replace(/\s+/g, '');
    if (!digits) return '—';
    if (masked && digits.length > 4) {
      return `••••  ••••  ••••  ${digits.slice(-4)}`;
    }
    return digits.replace(/(.{4})/g, '$1  ').trim();
  };

  const identityRows = item.identity
    ? [
        [L('称谓', 'Title'), item.identity.title],
        [
          L('姓名', 'Name'),
          [item.identity.firstName, item.identity.middleName, item.identity.lastName]
            .filter(Boolean)
            .join(' '),
        ],
        [L('用户名', 'Username'), item.identity.username],
        [L('公司 / 组织', 'Company'), item.identity.company],
        [L('电子邮箱', 'Email'), item.identity.email],
        [L('联系电话', 'Phone'), item.identity.phone],
        [L('地址 1', 'Address 1'), item.identity.address1],
        [L('地址 2', 'Address 2'), item.identity.address2],
        [L('地址 3', 'Address 3'), item.identity.address3],
        [L('城市 / 州省', 'City / State'), [item.identity.city, item.identity.state].filter(Boolean).join(', ')],
        [L('邮政编码', 'Postal Code'), item.identity.postalCode],
        [L('国家 / 地区', 'Country'), item.identity.country],
        [L('社保号 (SSN)', 'SSN'), item.identity.ssn],
        [L('护照号', 'Passport Number'), item.identity.passportNumber],
        [L('驾照号', 'License Number'), item.identity.licenseNumber],
      ].filter(([, v]) => v && v.trim())
    : [];

  return (
    <motion.div
      key={item.id}
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
      className="aw-detail min-w-0 flex-1 h-full overflow-y-auto bg-[var(--aw-detail)] px-8 py-7"
    >
      <div className="max-w-2xl mx-auto space-y-5 pb-10">
        {/* Header Bar */}
        <div className="aw-detail-head flex items-start justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            <ItemAvatar item={item} iconBaseUrl={iconBaseUrl} showFavicons={showFavicons} templates={templates} size="lg" />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h2 title={item.name} className="text-xl font-bold text-slate-900 dark:text-white break-all line-clamp-2">
                  {item.name}
                </h2>
                {item.reprompt && (
                  <span
                    title={L('此项目启用了主密码二次确认', 'Master password reprompt is enabled for this item')}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30 shrink-0"
                  >
                    <Lock className="w-2.5 h-2.5" />
                    {L('二次验证', 'Reprompt')}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 mt-1 text-xs text-slate-500 dark:text-slate-400">
                {folderName && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800">
                    <Folder className="w-3 h-3" />
                    {folderName}
                  </span>
                )}
                {orgName && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-blue-500/10 text-blue-600 dark:text-blue-400">
                    <Building2 className="w-3 h-3" />
                    {orgName}
                  </span>
                )}
                {isTrashed && (
                  <span className="px-2 py-0.5 rounded-md bg-rose-500/15 text-rose-600 dark:text-rose-400 font-medium">
                    {L('回收站中', 'In Trash')}
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Action Buttons */}
          {!readOnly && <div className="flex items-center gap-1.5 shrink-0">
            {isTrashed ? (
              <>
                <button
                  onClick={onRestore}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  {L('恢复项目', 'Restore')}
                </button>
                <button
                  onClick={() => setConfirmDeleteMode('permanent')}
                  className={DANGER_BTN_CLS}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {L('彻底删除', 'Delete Permanently')}
                </button>
              </>
            ) : (
              <>
                <button
                  onClick={onToggleFavorite}
                  title={item.favorite ? L('取消收藏', 'Unfavorite') : L('加入收藏', 'Favorite')}
                  className="p-2 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                >
                  <Star
                    className={`w-4 h-4 ${
                      item.favorite ? 'fill-amber-400 text-amber-400' : 'text-slate-400'
                    }`}
                  />
                </button>
                <button
                  onClick={() => guarded(onEdit)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-100 text-xs font-semibold transition cursor-pointer"
                >
                  <Edit3 className="w-3.5 h-3.5" />
                  {t('edit')}
                </button>
                <div className="relative" onKeyDown={e => { if (e.key === 'Escape') setMore(false); }}
                  onBlur={e => {if (!e.currentTarget.contains(e.relatedTarget)) setMore(false);}}>
                  <button type="button" aria-expanded={more} aria-label={L('更多操作','More actions')}
                    className="p-2 rounded-lg hover:bg-slate-500/10 cursor-pointer" onClick={() => setMore(v => !v)}>
                    <MoreHorizontal className="w-4 h-4"/>
                  </button>
                  {more && <div className="absolute z-20 right-0 top-full w-52 p-1.5 rounded-xl shadow-xl border border-[var(--aw-border)] bg-[var(--aw-card)] text-xs">
                    {organizations.length > 0 && (
                      <button
                        type="button"
                        className="aw-option"
                        onClick={() => {
                          setMore(false);
                          const targetOrg = item.organizationId || organizations[0].id;
                          setShareOrgId(targetOrg);
                          const existing = item.collectionIds || [];
                          if (existing.length > 0) {
                            setShareColIds(existing);
                          } else {
                            const firstCol = collections.find((c) => c.organizationId === targetOrg);
                            setShareColIds(firstCol ? [firstCol.id] : []);
                          }
                          setShowShareModal(true);
                        }}
                      >
                        <Building2 className="w-4 h-4 text-indigo-500" />
                        {item.organizationId
                          ? L('管理组织集合…', 'Manage Collections…')
                          : L('分配到组织集合…', 'Assign to Organization…')}
                      </button>
                    )}
                    <button type="button" className="aw-option" onClick={() => { setMore(false); guarded(onArchive); }}>
                      {item.archivedDate ? L('取消归档','Unarchive') : L('归档','Archive')}
                    </button>
                    <button onClick={() => { setMore(false); guarded(onDuplicate); }} className="aw-option">
                      <Copy className="w-4 h-4"/>{L('创建副本','Duplicate')}
                    </button>
                    <button
                      type="button"
                      disabled={!canUploadAttachment}
                      title={
                        !canUploadAttachment
                          ? L(
                              '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
                              'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments',
                            )
                          : undefined
                      }
                      onClick={() => {
                        if (!canUploadAttachment) return;
                        setMore(false);
                        guarded(onUploadAttachment);
                      }}
                      className={`aw-option ${!canUploadAttachment ? 'opacity-45 cursor-not-allowed' : ''}`}
                    >
                      <Upload className="w-4 h-4"/>{L('上传附件','Attach file')}
                    </button>
                    <button onClick={() => { setMore(false); setConfirmDeleteMode('trash'); }} className="aw-option text-rose-500">
                      <Trash2 className="w-4 h-4"/>{L('移入回收站', 'Move to Trash')}
                    </button>
                  </div>}
                </div>
              </>
            )}
          </div>}
        </div>

        <ConfirmDialog
          open={confirmDeleteMode !== null}
          title={
            confirmDeleteMode === 'permanent'
              ? L('彻底删除此项目', 'Delete Permanently')
              : L('移入回收站', 'Move to Trash')
          }
          description={
            confirmDeleteMode === 'permanent'
              ? `${L('确定彻底删除此项目吗？此操作不可撤销，且会同步到服务器。', 'Permanently delete this item? This action cannot be undone.')} (${item.name})`
              : `${L('确定将此项目移入回收站吗？您稍后可在回收站中恢复。', 'Move this item to Trash? You can restore it later from Trash.')} (${item.name})`
          }
          confirmLabel={
            confirmDeleteMode === 'permanent' ? L('彻底删除', 'Delete Forever') : L('确认删除', 'Move to Trash')
          }
          onCancel={() => setConfirmDeleteMode(null)}
          onConfirm={() => {
            const mode = confirmDeleteMode;
            setConfirmDeleteMode(null);
            if (mode === 'permanent') guarded(onPermanentDelete);
            else guarded(onDelete);
          }}
        />

        {/* LOGIN SECTION */}
        {item.login && (
          <>
            <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)] overflow-hidden shadow-xs">
              {/* Username */}
              {item.login.username && (
                <div className="px-4 py-3.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[11px] font-medium text-slate-400">{L('用户名 / 邮箱', 'Username / Email')}</div>
                    <div className="text-sm font-medium text-slate-900 dark:text-white mt-0.5 truncate select-text">
                      {item.login.username}
                    </div>
                  </div>
                  <button
                    onClick={() => guarded(() => onCopy(item.login!.username, L('用户名', 'Username')))}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 transition cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    {L('复制', 'Copy')}
                  </button>
                </div>
              )}

              {/* Password */}
              {item.login.password && (() => {
                const pwdStrength = evalStrength(item.login.password, L);
                return (
                <div className="px-4 py-3.5 space-y-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-[11px] text-slate-400">
                        <span className="font-medium">{L('密码', 'Password')}</span>
                        <span>·</span>
                        <span className="font-medium text-slate-500 dark:text-slate-300">
                          {pwdStrength.label}
                        </span>
                      </div>
                      <div className="mt-1">
                        <ColoredPassword
                          value={item.login.password}
                          masked={!revealPwd}
                          className="text-sm"
                        />
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {item.passwordHistory.length > 0 && (
                        <button
                          onClick={() => setShowHistory((v) => !v)}
                          className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-medium transition cursor-pointer ${
                            showHistory
                              ? 'bg-blue-600/15 text-blue-600 dark:text-blue-400'
                              : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          <Clock className="w-3.5 h-3.5" />
                          {L('历史', 'History')} ({item.passwordHistory.length})
                        </button>
                      )}
                      <button
                        onClick={() =>
                          guarded(() => setRevealPwd((v) => !v))
                        }
                        title={revealPwd ? L('隐藏密码', 'Hide Password') : L('显示密码', 'Show Password')}
                        className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                      >
                        {revealPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                      <button
                        onClick={() => guarded(() => setLargeType(true))}
                        title={L('放大显示 (Large Type)', 'Large Type')}
                        className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                      >
                        <Maximize2 className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => guarded(() => onCopy(item.login!.password, L('密码', 'Password')))}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm shadow-blue-600/20 transition cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        {L('复制', 'Copy')}
                      </button>
                    </div>
                  </div>
                  <div className="h-1 w-24 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all ${pwdStrength.color}`}
                      style={{ width: `${pwdStrength.pct}%` }}
                    />
                  </div>
                </div>
                );
              })()}
            </div>

            {/* Live 1-Second TOTP Card (Hidden by default) */}
            {totp && (
              <div className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2.5">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                      <Clock
                        className={`w-3.5 h-3.5 ${
                          totp.remainingSecs <= 5
                            ? 'text-rose-500'
                            : totp.remainingSecs <= 9
                              ? 'text-amber-500'
                              : 'text-blue-500'
                        }`}
                      />
                      <span>{L('一次性验证码 (TOTP)', 'One-Time Code (TOTP)')} · {totp.remainingSecs}s</span>
                    </div>
                    <div className="font-mono text-2xl font-bold tracking-[0.16em] text-slate-900 dark:text-white mt-1 select-text">
                      {revealTotp ? totp.formatted : '••• •••'}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => guarded(() => setRevealTotp((v) => !v))}
                      className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                    >
                      {revealTotp ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                    <button
                      onClick={() => guarded(() => onCopy(totp.code, L('一次性验证码', 'One-Time Code')))}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      {L('复制', 'Copy')}
                    </button>
                  </div>
                </div>
                <div className="h-1 w-24 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${
                      totp.remainingSecs <= 5
                        ? 'bg-rose-500'
                        : totp.remainingSecs <= 9
                          ? 'bg-amber-500'
                          : 'bg-blue-500'
                    }`}
                    style={{ width: `${Math.round(totp.progress * 100)}%` }}
                  />
                </div>
              </div>
            )}

            {/* Passkey Banner */}
            {item.login.hasPasskey && (
              <div className="px-4 py-3 rounded-2xl bg-blue-500/10 border border-blue-500/25 flex items-center gap-3">
                <Fingerprint className="w-5 h-5 text-blue-500 shrink-0" />
                <div>
                  <div className="text-xs font-semibold text-blue-600 dark:text-blue-400">
                    {L('已绑定 Passkey 通行密钥', 'Passkey Saved')}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {L('编辑此项目时将完整保留加密的 FIDO2 通行密钥凭证', 'Encrypted FIDO2 passkey credentials will be preserved when editing this item')}
                  </div>
                </div>
              </div>
            )}

            {/* Websites with Per-URI Match Rules */}
            {(item.login.uriItems?.length > 0 || item.login.uris?.length > 0) && (
              <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
                {(item.login.uriItems?.length
                  ? item.login.uriItems
                  : item.login.uris.map((u) => ({ uri: u, matchType: null }))
                ).map((u, idx) => (
                  <div key={idx} className="px-4 py-3 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Globe className="w-4 h-4 text-slate-400 shrink-0" />
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-[11px] text-slate-400">{L('网站地址', 'Website')}</span>
                          {u.matchType !== null && u.matchType !== undefined && (
                            <span className="px-1.5 py-0.2 rounded bg-slate-100 dark:bg-slate-800 text-[10px] text-slate-500 dark:text-slate-400">
                              {MATCH_LABELS[u.matchType] ?? L('默认', 'Default')}
                            </span>
                          )}
                        </div>
                        <div className="text-sm text-blue-600 dark:text-blue-400 truncate select-text">
                          {u.uri}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {/^https?:\/\//i.test(u.uri) && (
                        <button
                          onClick={() => void window.asterwarden.openExternal(u.uri)}
                          title={L('在浏览器中打开', 'Open in Browser')}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-blue-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </button>
                      )}
                      <button
                        onClick={() => guarded(() => onCopy(u.uri, L('网站地址', 'Website')))}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {/* CARD SECTION */}
        {item.card && (
          <div className="space-y-4">
            <div className="w-full max-w-sm rounded-3xl p-6 bg-gradient-to-br from-slate-900 via-slate-800 to-blue-950 text-white shadow-xl border border-white/10">
              <div className="flex items-center justify-between mb-7">
                <span className="text-xs font-bold tracking-widest uppercase text-blue-300">
                  {item.card.brand || 'BANK CARD'}
                </span>
                <CreditCard className="w-5 h-5 text-white/70" />
              </div>
              <div className="font-mono text-lg tracking-wider mb-6">
                {formatCardNum(item.card.number, !revealCardNum)}
              </div>
              <div className="flex items-end justify-between text-xs">
                <div>
                  <div className="text-[10px] text-slate-400 uppercase">{L('持卡人', 'Cardholder')}</div>
                  <div className="font-medium mt-0.5">{item.card.cardholderName || '—'}</div>
                </div>
                <div className="text-right">
                  <div className="text-[10px] text-slate-400 uppercase">{L('有效期', 'Expires')}</div>
                  <div className="font-mono mt-0.5">
                    {item.card.expMonth || '--'}/{item.card.expYear || '--'}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
              <div className="px-4 py-3 flex items-center justify-between">
                <div>
                  <div className="text-[11px] text-slate-400">{L('卡号', 'Card Number')}</div>
                  <div className="font-mono text-sm text-slate-900 dark:text-white mt-0.5">
                    {formatCardNum(item.card.number, !revealCardNum)}
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => guarded(() => setRevealCardNum((v) => !v))}
                    className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    {revealCardNum ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                  <button
                    onClick={() => guarded(() => onCopy(item.card!.number, L('银行卡号', 'Card Number')))}
                    className="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                  >
                    {L('复制', 'Copy')}
                  </button>
                </div>
              </div>
              <div className="px-4 py-3 flex items-center justify-between">
                <div>
                  <div className="text-[11px] text-slate-400">{L('安全码 (CVV / CVC)', 'Security Code (CVV / CVC)')}</div>
                  <div className="font-mono text-sm text-slate-900 dark:text-white mt-0.5">
                    {revealCvv ? item.card.code || '—' : '•••'}
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => guarded(() => setRevealCvv((v) => !v))}
                    className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    {revealCvv ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                  <button
                    onClick={() => guarded(() => onCopy(item.card!.code, L('安全码', 'Security Code')))}
                    className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-medium cursor-pointer"
                  >
                    {L('复制 CVV', 'Copy CVV')}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* IDENTITY SECTION (Full 18 fields) */}
        {identityRows.length > 0 && (
          <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
            {identityRows.map(([label, val]) => (
              <div key={label} className="px-4 py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[11px] text-slate-400">{label}</div>
                  <div className="text-sm text-slate-900 dark:text-white mt-0.5 break-all select-text">
                    {val}
                  </div>
                </div>
                <button
                  onClick={() => guarded(() => onCopy(val, label))}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}

        {/* SSH KEY SECTION */}
        {item.sshKey && (() => {
          const itemAgentAllowed = isSshAgentEnabledForItem(item.fields);
          const handleToggleItemSshAgent = async () => {
            if (!onSaveItem || readOnly || isTrashed || togglingSshAgent) return;
            setTogglingSshAgent(true);
            try {
              const nextAllowed = !itemAgentAllowed;
              const nextFields = item.fields.filter(
                (f) => f.name.toLowerCase() !== SSH_AGENT_FIELD_KEY,
              );
              if (!nextAllowed) {
                nextFields.push({
                  name: SSH_AGENT_FIELD_KEY,
                  value: 'false',
                  hidden: false,
                  fieldType: 0,
                  linkedId: null,
                });
              }
              await onSaveItem({ ...item, fields: nextFields });
            } finally {
              setTogglingSshAgent(false);
            }
          };
          const handleExportPub = async () => {
            if (!item.sshKey?.publicKey) return;
            const res = await window.asterwarden.saveSshPublicKey(
              formatSshPubFilename(item.name),
              item.sshKey.publicKey,
            );
            if (res?.path) {
              setExportedPubPath(res.path);
              onCopy(
                formatSshConfigSnippet(item.name, res.path),
                L('SSH Config 片段（已导出 .pub）', 'SSH Config snippet (.pub exported)'),
              );
            }
          };
          return (
          <div className="space-y-3">
            <div
              className={`px-4 py-3 rounded-2xl border flex items-center justify-between gap-3 text-xs ${
                sshAgentEnabled && itemAgentAllowed
                  ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
                  : !itemAgentAllowed
                    ? 'bg-amber-500/10 border-amber-500/25 text-amber-700 dark:text-amber-300'
                    : 'bg-slate-100 dark:bg-slate-800/70 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <Terminal className="w-4 h-4 shrink-0" />
                <span>
                  {!itemAgentAllowed
                    ? L('已对此密钥禁用 SSH Agent（不会参与 ssh 公钥试探）', 'Excluded from SSH Agent (will not be offered during ssh auth probes)')
                    : sshAgentEnabled
                      ? L('此 SSH 密钥已自动托管至本地 SSH Agent（ssh / git 签名时弹窗授权）', 'Managed by built-in SSH Agent (prompts for approval on ssh / git signing)')
                      : L('可在「设置 → 内置 SSH Agent」开启免剪贴板弹窗签名', 'Enable built-in SSH Agent in Settings for prompt-based signing without clipboard')}
                </span>
              </div>
              {onSaveItem && !readOnly && !isTrashed && (
                <button
                  type="button"
                  disabled={togglingSshAgent}
                  onClick={() => void handleToggleItemSshAgent()}
                  className="px-2.5 py-1 rounded-lg bg-white/80 dark:bg-slate-900/70 border border-current/20 text-[11px] font-semibold shrink-0 hover:opacity-85 transition cursor-pointer disabled:opacity-50"
                >
                  {itemAgentAllowed
                    ? L('停用此密钥', 'Disable for Agent')
                    : L('启用此密钥', 'Enable for Agent')}
                </button>
              )}
            </div>

            <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
              {item.sshKey.keyFingerprint && (
                <div className="px-4 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-slate-400">{L('密钥指纹 (Fingerprint)', 'Key Fingerprint')}</div>
                    <div className="font-mono text-xs text-slate-800 dark:text-slate-200 mt-0.5 truncate select-text">
                      {item.sshKey.keyFingerprint}
                    </div>
                  </div>
                  <button
                    onClick={() => onCopy(item.sshKey!.keyFingerprint, L('SSH 指纹', 'SSH Fingerprint'))}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
              {item.sshKey.publicKey && (
                <div className="px-4 py-3 space-y-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-[11px] text-slate-400">{L('SSH 公钥 (Public Key)', 'SSH Public Key')}</div>
                      <div className="font-mono text-xs text-slate-600 dark:text-slate-300 mt-0.5 truncate select-text">
                        {item.sshKey.publicKey}
                      </div>
                    </div>
                    <button
                      onClick={() => onCopy(item.sshKey!.publicKey, L('SSH 公钥', 'SSH Public Key'))}
                      className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer shrink-0"
                    >
                      {L('复制公钥', 'Copy Public Key')}
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <button
                      type="button"
                      onClick={() => void handleExportPub()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/20 text-blue-600 dark:text-blue-400 text-[11px] font-semibold transition cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      {L('导出 .pub 公钥', 'Export .pub')}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(
                          formatSshConfigSnippet(item.name, exportedPubPath || undefined),
                          L('SSH Config 片段', 'SSH Config snippet'),
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-[11px] font-medium transition cursor-pointer"
                    >
                      <FileText className="w-3.5 h-3.5" />
                      {L('复制 SSH Config 片段', 'Copy SSH Config')}
                    </button>
                    {exportedPubPath && (
                      <span className="text-[10.5px] text-emerald-600 dark:text-emerald-400 font-mono truncate max-w-[260px]" title={exportedPubPath}>
                        {exportedPubPath}
                      </span>
                    )}
                  </div>
                </div>
              )}
              {item.sshKey.privateKey && (
                <div className="p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] text-slate-400">{L('SSH 私钥 (OpenSSH PEM)', 'SSH Private Key (OpenSSH PEM)')}</span>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => guarded(() => setRevealSshPriv((v) => !v))}
                        className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        {revealSshPriv ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                      <button
                        onClick={() => guarded(() => onCopy(item.sshKey!.privateKey, L('SSH 私钥', 'SSH Private Key')))}
                        className="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                      >
                        {L('复制私钥', 'Copy Private Key')}
                      </button>
                    </div>
                  </div>
                  <pre className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] font-mono text-[11px] text-slate-700 dark:text-slate-300 overflow-x-auto max-h-44 whitespace-pre-wrap break-all select-text">
                    {revealSshPriv
                      ? item.sshKey.privateKey
                      : '••••••••••••••••••••••••••••••••••••••••••••••••••'}
                  </pre>
                </div>
              )}
            </div>
          </div>
          );
        })()}

        {/* SMART TEMPLATE RICH DETAIL (Crypto Wallet, Database, Server, API Key, Wi-Fi QR, Recovery Codes, Custom) */}
        {templateSpec && (
          <div className="space-y-2">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200">
              <TemplateIcon
                icon={templateSpec.icon}
                className="w-3.5 h-3.5"
                style={{ color: templateSpec.accent }}
              />
              <span>{getTemplateName(templateSpec, locale)}</span>
            </div>
            <TemplateDetailSection
              item={item}
              spec={templateSpec}
              onCopy={onCopy}
              onSaveItem={onSaveItem}
              requireReprompt={requireReprompt}
            />
          </div>
        )}

        {/* CUSTOM FIELDS (Text / Hidden / Boolean / Linked) — shown for non-template items */}
        {!templateSpec && item.fields.filter((f) => !f.name.startsWith('aw:')).length > 0 && (
          <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
            {item.fields
              .filter((f) => !f.name.startsWith('aw:'))
              .map((f, idx) => {
              const isHidden = f.fieldType === 1 || f.hidden;
              const isBool = f.fieldType === 2;
              const isLinked = f.fieldType === 3;
              const isRev = !isHidden || revealedFields.has(idx);
              return (
                <div key={idx} className="px-4 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-[11px] text-slate-400">
                      <span>{f.name || L('自定义字段', 'Custom Field')}</span>
                      {isBool && <span className="px-1.5 rounded bg-slate-100 dark:bg-slate-800">{L('开关', 'Boolean')}</span>}
                      {isLinked && <span className="px-1.5 rounded bg-blue-500/10 text-blue-500">{L('关联字段', 'Linked')}</span>}
                    </div>
                    <div className="text-sm text-slate-900 dark:text-white mt-0.5 break-all select-text">
                      {isBool
                        ? f.value === 'true'
                          ? L('已开启 (true)', 'Enabled (true)')
                          : L('未开启 (false)', 'Disabled (false)')
                        : isLinked
                          ? `Linked ID: ${f.linkedId ?? '—'}`
                          : isRev
                            ? f.value
                            : '••••••••••••'}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    {isHidden && (
                      <button
                        onClick={() =>
                          guarded(() => {
                            setRevealedFields((prev) => {
                              const next = new Set(prev);
                              if (next.has(idx)) next.delete(idx);
                              else next.add(idx);
                              return next;
                            });
                          })
                        }
                        className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        {isRev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    )}
                    {!isLinked && (
                      <button
                        onClick={() => guarded(() => onCopy(f.value, f.name || L('自定义字段', 'Custom Field')))}
                        className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* ENCRYPTED ATTACHMENTS (Upload + Download + Delete) */}
        {!isTrashed && (
          <div className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300">
                <Paperclip className="w-3.5 h-3.5 text-blue-500" />
                <span>{L('加密附件', 'Encrypted Attachments')} ({item.attachments.length})</span>
              </div>
              {!readOnly && (
                <button
                  type="button"
                  disabled={!canUploadAttachment}
                  title={
                    !canUploadAttachment
                      ? L(
                          '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
                          'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments',
                        )
                      : undefined
                  }
                  onClick={() => {
                    if (!canUploadAttachment) return;
                    guarded(onUploadAttachment);
                  }}
                  className={
                    canUploadAttachment
                      ? 'inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-600/10 hover:bg-blue-600/15 text-blue-600 dark:text-blue-400 text-xs font-medium transition cursor-pointer'
                      : 'inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 text-slate-400 dark:text-slate-500 text-xs font-medium cursor-not-allowed'
                  }
                >
                  <Upload className="w-3.5 h-3.5" />
                  {L('上传附件', 'Attach File')}
                </button>
              )}
            </div>
            {!canUploadAttachment && !readOnly && (
              <div className="flex items-center gap-1.5 text-[11px] text-amber-700 dark:text-amber-400 bg-amber-500/10 border border-amber-500/20 rounded-xl px-3 py-2">
                <Lock className="w-3.5 h-3.5 shrink-0" />
                <span>
                  {L(
                    '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
                    'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments',
                  )}
                </span>
              </div>
            )}
            {item.attachments.length === 0 && canUploadAttachment && (
              <div className="text-[11px] text-slate-400 dark:text-slate-500">
                {isCodeSigning
                  ? L(
                      '支持加密上传签名证书文件（.jks / .p12 / .p8 / .pfx / .mobileprovision）',
                      'Upload encrypted signing files (.jks, .p12, .p8, .pfx, .mobileprovision)',
                    )
                  : L(
                      '支持端到端加密存储证书、密钥等文件',
                      'End-to-end encrypted file storage for certificates, keys, and documents',
                    )}
              </div>
            )}
            {item.attachments.length > 0 && (
              <div className="space-y-1.5">
                {item.attachments.map((att) => (
                  <div
                    key={att.id}
                    className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <FileText className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                      <span className="text-slate-800 dark:text-slate-200 truncate">
                        {att.fileName}
                      </span>
                      <span className="text-slate-400 shrink-0">{att.sizeName}</span>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        onClick={() => guarded(() => onDownloadAttachment(att.id, att.fileName))}
                        title={L('解密下载附件', 'Decrypt & Download Attachment')}
                        className="p-1.5 rounded-lg text-blue-600 dark:text-blue-400 hover:bg-blue-500/10 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                      </button>
                      {!readOnly && (
                        <button
                          onClick={() => onDeleteAttachment(att.id)}
                          title={L('删除附件', 'Delete Attachment')}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* SECURE NOTES */}
        {item.notes.trim() && (
          <div className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">{L('安全备注', 'Secure Notes')}</span>
              <button
                onClick={() => guarded(() => onCopy(item.notes, L('安全备注', 'Secure Notes')))}
                className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-blue-500 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {L('复制', 'Copy')}
              </button>
            </div>
            <div className="text-sm text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words select-text leading-relaxed">
              {item.notes}
            </div>
          </div>
        )}

        {/* PASSWORD HISTORY (Bitwarden Standard 5 Entries) */}
        {item.passwordHistory.length > 0 && (
          <div className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2.5">
            <button
              onClick={() => setShowHistory((v) => !v)}
              className="w-full flex items-center justify-between text-xs cursor-pointer"
            >
              <span className="flex items-center gap-2 font-medium text-slate-600 dark:text-slate-300">
                <Clock className="w-3.5 h-3.5 text-blue-500" />
                {L('密码修改历史', 'Password History')} ({item.passwordHistory.length} / 5)
              </span>
              <span className="text-blue-600 dark:text-blue-400 font-medium">
                {showHistory ? L('收起', 'Collapse') : L('展开查看', 'Expand')}
              </span>
            </button>

            {showHistory && (
              <div className="space-y-1.5 pt-1">
                {item.passwordHistory.length === 0 ? (
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0e141f] text-xs text-slate-400">
                    {L('暂无历史密码。修改并保存新密码后，旧密码将自动加密归档于此（Bitwarden 协议最多保留最近 5 条）。', 'No password history yet. Previous passwords are automatically archived here when updated (up to 5 entries per Bitwarden protocol).')}
                  </div>
                ) : (
                  item.passwordHistory.map((h, idx) => {
                    const rev = revealedHistoryIdx.has(idx);
                    return (
                      <div
                        key={idx}
                        className="px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <ColoredPassword value={h.password} masked={!rev} className="text-xs" />
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {L('曾用至', 'Last used')} {formatLocalTime(h.lastUsedDate)}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            onClick={() =>
                              guarded(() => {
                                setRevealedHistoryIdx((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(idx)) next.delete(idx);
                                  else next.add(idx);
                                  return next;
                                });
                              })
                            }
                            className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            {rev ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                          <button
                            onClick={() => guarded(() => onCopy(h.password, L('历史密码', 'Previous Password')))}
                            className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-200/70 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            <Copy className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        )}

        {/* METADATA FOOTER */}
        <div className="px-1 flex flex-col gap-1 text-[11px] text-slate-400">
          <div className="flex flex-wrap gap-1 items-center justify-between">
            <span>{L('创建于', 'Created')} {formatLocalTime(item.creationDate)}</span>
            <span>{L('修改于', 'Updated')} {formatLocalTime(item.revisionDate)}</span>
          </div>
          {item.login?.passwordRevisionDate && (
            <span>{L('密码上次更新', 'Password updated')}: {formatLocalTime(item.login.passwordRevisionDate)}</span>
          )}
        </div>
      </div>

      {/* Large Type Modal */}
      {item.login?.password && (
        <LargeTypeModal
          open={largeType}
          title={item.name}
          secret={item.login.password}
          onClose={() => setLargeType(false)}
          onCopy={() => onCopy(item.login!.password, L('密码', 'Password'))}
        />
      )}

      {/* Share to Organization / Collections Modal */}
      {showShareModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4"
          onClick={() => setShowShareModal(false)}
        >
          <div
            className="w-full max-w-md rounded-2xl bg-white dark:bg-[#151d2b] border border-slate-200 dark:border-slate-700 p-5 space-y-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2">
              <Building2 className="w-5 h-5 text-blue-500" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                {item.organizationId ? L('编辑组织集合', 'Edit Collections') : L('共享项目到组织', 'Share Item to Organization')}
              </h3>
            </div>
            {!item.organizationId && (
              <div className="space-y-1">
                <label className="text-xs text-slate-500">{L('选择目标组织', 'Select Organization')}</label>
                <AsterSelect
                  value={shareOrgId}
                  onChange={(val) => {
                    setShareOrgId(val);
                    setShareColIds([]);
                  }}
                  className="w-full inline-flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700 text-sm text-slate-900 dark:text-white cursor-pointer"
                  options={organizations.map((o) => ({ value: o.id, label: o.name }))}
                />
              </div>
            )}
            <div className="space-y-1.5">
              <label className="text-xs text-slate-500">{L('分配集合', 'Collections')}</label>
              <div className="max-h-40 overflow-y-auto space-y-1">
                {collections
                  .filter((c) => c.organizationId === shareOrgId)
                  .map((c) => {
                    const checked = shareColIds.includes(c.id);
                    return (
                      <label
                        key={c.id}
                        className="flex items-center gap-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] text-xs text-slate-700 dark:text-slate-200 cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            setShareColIds((prev) =>
                              checked ? prev.filter((x) => x !== c.id) : [...prev, c.id],
                            )
                          }
                          className="accent-blue-600"
                        />
                        {c.name}
                      </label>
                    );
                  })}
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowShareModal(false)}
                className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                {L('取消', 'Cancel')}
              </button>
              <button
                onClick={() => {
                  if (item.organizationId) {
                    onUpdateCollections(shareColIds);
                  } else {
                    onShareToOrg(shareOrgId, shareColIds);
                  }
                  setShowShareModal(false);
                }}
                className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
              >
                {L('确认保存', 'Save')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Hidden icon reference guard */}
      <span className="hidden">
        <ShieldAlert />
      </span>
    </motion.div>
  );
};
