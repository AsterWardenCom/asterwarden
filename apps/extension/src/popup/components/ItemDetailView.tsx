import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  Building2,
  Check,
  Clock,
  Copy,
  Download,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Folder,
  Loader2,
  Lock,
  Maximize2,
  MoreHorizontal,
  Paperclip,
  Share2,
  ShieldAlert,
  Star,
  Terminal,
  Trash2,
  Upload,
  Wand2,
} from 'lucide-react';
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
import { evaluatePasswordStrength } from '../../core/generator';
import {
  CipherType,
  DecryptedAttachment,
  DecryptedField,
  FieldType,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
} from '../../core/types';
import { getDisplayHost } from '../../core/uri-match';
import { useExtI18n } from '../i18n';
import { AsterSelect } from './AsterSelect';
import { ItemAvatar } from './BrandIcon';
import { ColoredPassword, LargeTypeModal } from './ColoredPassword';
import { ConfirmDialog } from './ConfirmDialog';
import { ExtTemplateDetailSection, ExtTemplateIcon } from './TemplatePanels';
import { TotpCard } from './TotpBadge';

function localizeStrengthLabel(label: string, L: (zh: string, en: string) => string): string {
  switch (label) {
    case '极强':
      return L('极强', 'Excellent');
    case '强':
      return L('强', 'Strong');
    case '中等':
      return L('中等', 'Fair');
    case '弱':
    case '较弱':
      return L('弱密码', 'Weak');
    case '极弱':
      return L('极弱', 'Very Weak');
    case '空':
    case '空密码':
      return L('空', 'Empty');
    default:
      return label;
  }
}

function CopyFieldRow({
  label,
  value,
  mono = false,
  secret = false,
  onCopy,
  extraActions,
}: {
  label: string;
  value: string;
  mono?: boolean;
  secret?: boolean;
  onCopy: (val: string, label: string) => void;
  extraActions?: React.ReactNode;
}) {
  const { L } = useExtI18n();
  const [revealed, setRevealed] = useState(!secret);
  React.useEffect(() => {
    if (!secret || !revealed) return;
    const hide = () => setRevealed(false);
    const timeout = window.setTimeout(hide, 30000);
    window.addEventListener('blur', hide);
    return () => {window.clearTimeout(timeout); window.removeEventListener('blur', hide);};
  }, [secret, revealed]);
  const [copied, setCopied] = useState(false);

  if (!value) return null;

  const handleCopy = () => {
    onCopy(value, label);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div
      onClick={handleCopy}
      className="group flex items-center justify-between gap-2 px-3.5 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/70 transition cursor-pointer"
    >
      <div className="min-w-0 flex-1">
        <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{label}</div>
        <div
          className={`mt-0.5 text-[13px] text-slate-900 dark:text-slate-100 break-all ${
            mono ? 'font-mono-code' : ''
          }`}
        >
          {secret ? (
            <ColoredPassword value={value} masked={!revealed} />
          ) : (
            value
          )}
        </div>
      </div>

      <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
        {secret && (
          <button
            type="button"
            title={revealed ? L('隐藏', 'Hide') : L('显示', 'Reveal')}
            onClick={() => setRevealed((v) => !v)}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:hover:text-slate-200 dark:hover:bg-slate-700 transition cursor-pointer"
          >
            {revealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
          </button>
        )}
        {extraActions}
        <button
          type="button"
          title={`${L('复制', 'Copy')} ${label}`}
          onClick={handleCopy}
          className="p-1.5 rounded-lg text-slate-400 hover:text-blue-600 hover:bg-blue-50 dark:hover:text-blue-400 dark:hover:bg-blue-500/15 transition cursor-pointer"
        >
          {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
        </button>
      </div>
    </div>
  );
}

export function ItemDetailView({
  item,
  isV2 = false,
  repromptLocked = false,
  onAuthorizeReprompt,
  templates = [],
  folders,
  organizations = [],
  collections = [],
  iconBaseUrl,
  showFavicons,
  reusedCount,
  onBack,
  onEdit,
  onUpdateFields,
  onArchive,
  onDelete,
  onRestore,
  onToggleFavorite,
  onAutofill,
  onCopy,
  onShareToOrg,
  onUpdateCollections,
  hasPremium = true,
  onUploadAttachment,
  onDownloadAttachment,
  onDeleteAttachment,
}: {
  item: VaultItem;
  isV2?: boolean;
  repromptLocked?: boolean;
  onAuthorizeReprompt?: (masterPassword: string) => Promise<{ ok: boolean; error?: string }>;
  templates?: VaultTemplateSpec[];
  folders: VaultFolder[];
  organizations?: VaultOrganization[];
  collections?: VaultCollection[];
  iconBaseUrl: string;
  showFavicons: boolean;
  reusedCount: number;
  onBack: () => void;
  onEdit: () => void;
  onUpdateFields?: (fields: DecryptedField[]) => void;
  onArchive: () => void;
  onDelete: () => Promise<void>;
  onRestore?: () => Promise<void>;
  onToggleFavorite: () => void;
  onAutofill: () => void;
  onCopy: (val: string, label: string) => void;
  onShareToOrg?: (orgId: string, collectionIds: string[]) => Promise<void>;
  onUpdateCollections?: (collectionIds: string[]) => Promise<void>;
  hasPremium?: boolean;
  onUploadAttachment?: (file: File) => Promise<void>;
  onDownloadAttachment?: (att: DecryptedAttachment) => Promise<void>;
  onDeleteAttachment?: (attachmentId: string) => Promise<void>;
}) {
  const { locale, L, localizeError } = useExtI18n();
  const templateSpec = findTemplateSpec(resolveTemplateId(item), templates);
  const [repromptPwd, setRepromptPwd] = useState('');
  const [repromptBusy, setRepromptBusy] = useState(false);
  const [repromptError, setRepromptError] = useState('');
  const [showLargeType, setShowLargeType] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmDeleteAtt, setConfirmDeleteAtt] = useState<DecryptedAttachment | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [uploadingAtt, setUploadingAtt] = useState(false);
  const [downloadingAttId, setDownloadingAttId] = useState<string | null>(null);
  const [revealSshPriv, setRevealSshPriv] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [showShareModal, setShowShareModal] = useState(false);
  const [showMoreMenu, setShowMoreMenu] = useState(false);
  const [shareOrgId, setShareOrgId] = useState('');
  const [shareColIds, setShareColIds] = useState<string[]>([]);
  const [sharingOrg, setSharingOrg] = useState(false);
  const orgName = useMemo(
    () => organizations.find((o) => o.id === item.organizationId)?.name,
    [organizations, item.organizationId]
  );
  React.useEffect(() => {
    if (!showLargeType && !revealSshPriv && !showHistory) return;
    const hide = () => {setShowLargeType(false); setRevealSshPriv(false); setShowHistory(false);};
    const timeout = window.setTimeout(hide, 30000);
    window.addEventListener('blur', hide);
    return () => {window.clearTimeout(timeout); window.removeEventListener('blur', hide);};
  }, [showLargeType, revealSshPriv, showHistory]);
  const attFileInputRef = useRef<HTMLInputElement | null>(null);

  const folderName = useMemo(
    () => folders.find((f) => f.id === item.folderId)?.name,
    [folders, item.folderId]
  );

  const strength = useMemo(
    () => (item.login?.password ? evaluatePasswordStrength(item.login.password) : null),
    [item.login?.password]
  );

  const primaryHost = item.login?.uris[0]?.uri ? getDisplayHost(item.login.uris[0].uri) : '';
  const isLockedByReprompt = repromptLocked || Boolean(item.repromptRedacted);
  const v2EditBlocked = Boolean(isV2 && item.v2WebEditRequired);

  if (isLockedByReprompt) {
    const handleVerifyReprompt = async (e: React.FormEvent) => {
      e.preventDefault();
      if (!repromptPwd || repromptBusy || !onAuthorizeReprompt) return;
      setRepromptBusy(true);
      setRepromptError('');
      try {
        const res = await onAuthorizeReprompt(repromptPwd);
        if (res.ok) {
          setRepromptPwd('');
        } else {
          setRepromptError(res.error || L('主密码验证失败', 'Master password verification failed'));
        }
      } finally {
        setRepromptBusy(false);
      }
    };

    return (
      <div className="flex flex-col h-full animate-slide-in">
        <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-300 dark:hover:text-white dark:hover:bg-slate-800 transition cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>{L('返回', 'Back')}</span>
          </button>
          <span className="text-xs font-semibold text-slate-900 dark:text-white truncate max-w-[200px]">
            {item.name}
          </span>
          <span className="w-10" />
        </div>

        <div className="flex-1 overflow-y-auto aw-scroll px-4 py-6 flex flex-col justify-center">
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 p-5 shadow-xs space-y-4">
            <div className="flex flex-col items-center text-center space-y-2">
              <div className="w-12 h-12 rounded-2xl bg-blue-500/12 text-blue-600 dark:text-blue-400 flex items-center justify-center">
                <Lock className="w-6 h-6" />
              </div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                {L('需要主密码二次确认', 'Master Password Reprompt Required')}
              </h2>
              <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
                {L(
                  '此项目已开启主密码保护。请再次输入主密码以查看、复制、编辑或填充其敏感内容。',
                  'This item is protected by Master Password Reprompt. Re-enter your master password to view, copy, edit, or autofill its contents.'
                )}
              </p>
            </div>

            <form onSubmit={handleVerifyReprompt} className="space-y-3">
              <input
                type="password"
                autoFocus
                value={repromptPwd}
                onChange={(e) => {
                  setRepromptPwd(e.target.value);
                  if (repromptError) setRepromptError('');
                }}
                placeholder={L('请输入主密码', 'Enter master password')}
                className="w-full px-3 py-2 text-xs rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-500 transition"
              />
              {repromptError && (
                <div
                  role="alert"
                  className="px-2.5 py-2 rounded-xl bg-rose-50 dark:bg-rose-500/12 border border-rose-200 dark:border-rose-500/30 text-[11px] text-rose-700 dark:text-rose-200"
                >
                  {localizeError(repromptError)}
                </div>
              )}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onBack}
                  className="flex-1 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 transition cursor-pointer"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button
                  type="submit"
                  disabled={!repromptPwd || repromptBusy}
                  className="flex-1 py-2 rounded-xl bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-50 text-white text-xs font-semibold transition cursor-pointer"
                >
                  {repromptBusy ? L('验证中…', 'Verifying…') : L('验证并查看', 'Verify & View')}
                </button>
              </div>
            </form>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full animate-slide-in">
      {/* Top Action Header */}
      <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-300 dark:hover:text-white dark:hover:bg-slate-800 transition cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>{L('返回', 'Back')}</span>
        </button>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onToggleFavorite}
            title={item.favorite ? L('取消收藏', 'Unfavorite') : L('加入收藏', 'Favorite')}
            className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
          >
            <Star
              className={`w-4 h-4 ${
                item.favorite ? 'text-amber-400 fill-amber-400' : 'text-slate-400'
              }`}
            />
          </button>

          {item.deletedDate && onRestore && (
            <button
              type="button"
              onClick={() => void onRestore()}
              className="text-xs font-medium px-2.5 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 dark:hover:bg-emerald-500/25 text-emerald-700 dark:text-emerald-300 transition cursor-pointer"
            >
              {L('恢复项目', 'Restore')}
            </button>
          )}

          {!item.deletedDate && item.edit && !v2EditBlocked && (
            <button
              type="button"
              onClick={onEdit}
              title={L('编辑项目', 'Edit')}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
            >
              <Edit3 className="w-3.5 h-3.5" />
              <span>{L('编辑', 'Edit')}</span>
            </button>
          )}

          {!item.deletedDate && (
            <div className="relative">
              <button
                type="button"
                aria-expanded={showMoreMenu}
                aria-label={L('更多操作', 'More actions')}
                onClick={() => setShowMoreMenu((v) => !v)}
                className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-white dark:hover:bg-slate-800 transition cursor-pointer"
              >
                <MoreHorizontal className="w-4 h-4" />
              </button>
              {showMoreMenu && (
                <>
                  <div className="fixed inset-0 z-20" onClick={() => setShowMoreMenu(false)} />
                  <div className="absolute right-0 mt-1.5 w-48 z-30 p-1.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 shadow-xl text-xs space-y-0.5">
                    {organizations.length > 0 && (onShareToOrg || onUpdateCollections) && (
                      <button
                        type="button"
                        onClick={() => {
                          setShowMoreMenu(false);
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
                        className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer text-left"
                      >
                        <Building2 className="w-3.5 h-3.5 text-indigo-500 shrink-0" />
                        <span className="truncate">
                          {item.organizationId
                            ? L('管理组织集合…', 'Manage Collections…')
                            : L('分配到组织集合…', 'Assign to Organization…')}
                        </span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setShowMoreMenu(false);
                        onArchive();
                      }}
                      className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer text-left"
                    >
                      <Archive className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span>{item.archivedDate ? L('取消归档', 'Unarchive') : L('归档', 'Archive')}</span>
                    </button>
                    {item.edit && (
                      <button
                        type="button"
                        onClick={() => {
                          setShowMoreMenu(false);
                          setConfirmDelete(true);
                        }}
                        className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/10 transition cursor-pointer text-left"
                      >
                        <Trash2 className="w-3.5 h-3.5 shrink-0" />
                        <span>{L('移入回收站', 'Move to Trash')}</span>
                      </button>
                    )}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmDelete}
        title={L('移至回收站', 'Move to Trash')}
        description={`${item.name} — ${L('确定移至回收站吗？您稍后可在回收站中恢复。', 'Move this item to Trash? You can restore it later from Trash.')}`}
        confirmLabel={deleting ? L('删除中...', 'Deleting...') : L('确认删除', 'Delete')}
        busy={deleting}
        onCancel={() => setConfirmDelete(false)}
        onConfirm={async () => {
          setDeleting(true);
          await onDelete();
          setDeleting(false);
          setConfirmDelete(false);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteAtt)}
        title={L('删除附件', 'Delete Attachment')}
        description={`${confirmDeleteAtt?.fileName ?? ''} — ${L('确定永久删除此附件吗？此操作不可撤销。', 'Permanently delete this attachment? This cannot be undone.')}`}
        confirmLabel={deleting ? L('删除中...', 'Deleting...') : L('确认删除', 'Delete')}
        busy={deleting}
        onCancel={() => setConfirmDeleteAtt(null)}
        onConfirm={async () => {
          if (!confirmDeleteAtt || !onDeleteAttachment) return;
          setDeleting(true);
          await onDeleteAttachment(confirmDeleteAtt.id);
          setDeleting(false);
          setConfirmDeleteAtt(null);
        }}
      />

      {/* Main Scrollable Detail Body */}
      <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3.5">
        {/* Hero Identity Header */}
        <div className="flex items-start gap-3">
          <ItemAvatar
            item={item}
            iconBaseUrl={iconBaseUrl}
            showFavicons={showFavicons}
            templates={templates}
            size="lg"
          />
          <div className="min-w-0 flex-1">
            <h2 className="text-base font-bold text-slate-900 dark:text-white leading-snug break-words">
              {item.name}
            </h2>
            <div className="flex flex-wrap items-center gap-1.5 mt-1">
              {primaryHost && (
                <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {primaryHost}
                </span>
              )}
              {folderName && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-medium bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  <Folder className="w-2.5 h-2.5" />
                  {folderName}
                </span>
              )}
              {item.login?.hasPasskey && (
                <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300">
                  Passkey
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Primary Autofill CTA for Logins */}
        {v2EditBlocked && !item.deletedDate && (
          <div className="flex items-start gap-2 px-3 py-2.5 rounded-xl bg-amber-50/90 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/30 text-[11px] text-amber-900 dark:text-amber-200 leading-relaxed">
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <span>
              {L(
                '此 V2 附件项目使用旧版项目密钥，暂不支持在扩展内直接编辑，请在网页保险库中修改。',
                'This V2 attachment item uses a legacy item key and cannot be edited in the extension. Please edit it in Web Vault.'
              )}
            </span>
          </div>
        )}
        {item.type === CipherType.Login && (
          <button
            type="button"
            onClick={onAutofill}
            className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 active:scale-[0.99] text-white text-xs font-semibold shadow-sm shadow-blue-500/25 transition cursor-pointer"
          >
            <Wand2 className="w-3.5 h-3.5" />
            <span>{L('自动填充到当前网页', 'Autofill current page')}</span>
          </button>
        )}

        {/* Inline Watchtower Security Alerts */}
        {item.type === CipherType.Login && (strength?.score === 0 || strength?.score === 1 || reusedCount > 1) && (
          <div className="flex items-start gap-2.5 px-3 py-2.5 rounded-xl bg-amber-50/90 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/30">
            {reusedCount > 1 ? (
              <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            )}
            <div className="text-[11px] text-amber-900 dark:text-amber-200 leading-relaxed">
              {reusedCount > 1 && (
                <div>{L('此密码重复使用，存在撞库风险', 'This password is reused across multiple accounts')} ({reusedCount})</div>
              )}
              {strength && strength.score <= 1 && (
                <div>{L('密码强度偏弱，建议点击右上角编辑更换强密码', 'Weak password — click Edit above to replace with a stronger one')} ({localizeStrengthLabel(strength.label, L)} · {strength.entropyBits} bits)</div>
              )}
            </div>
          </div>
        )}

        {/* LOGIN DETAILS */}
        {item.type === CipherType.Login && item.login && (
          <>
            <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              <CopyFieldRow
                label={L('用户名 / 邮箱', 'Username')}
                value={item.login.username}
                onCopy={onCopy}
              />
              <CopyFieldRow
                label={L('密码', 'Password')}
                value={item.login.password}
                secret
                onCopy={onCopy}
                extraActions={
                  item.login.password ? (
                    <button
                      type="button"
                      title={L('放大显示 (Large Type)', 'Show in Large Type')}
                      onClick={() => setShowLargeType(true)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:hover:text-slate-200 dark:hover:bg-slate-700 transition cursor-pointer"
                    >
                      <Maximize2 className="w-3.5 h-3.5" />
                    </button>
                  ) : null
                }
              />
              {strength && (
                <div className="px-3.5 py-2 flex items-center justify-between bg-slate-50/70 dark:bg-slate-900/40">
                  <span className="text-[10px] text-slate-500 dark:text-slate-400">
                    {L('密码强度评估', 'Password Strength')}
                  </span>
                  <div className="flex items-center gap-2">
                    <div className="w-16 h-1.5 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all"
                        style={{
                          width: `${((strength.score + 1) / 5) * 100}%`,
                          backgroundColor: strength.color,
                        }}
                      />
                    </div>
                    <span
                      className="text-[10px] font-semibold"
                      style={{ color: strength.color }}
                    >
                      {localizeStrengthLabel(strength.label, L)}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {item.login.totp && (
              <TotpCard secret={item.login.totp} onCopy={(c) => onCopy(c, L('一次性验证码', 'OTP'))} />
            )}

            {item.login.uris.length > 0 && (
              <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                {item.login.uris.map((u, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5"
                  >
                    <div className="min-w-0">
                      <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        {L('网站地址', 'Website')} {item.login!.uris.length > 1 ? `#${idx + 1}` : ''}
                      </div>
                      <div className="text-xs text-blue-600 dark:text-blue-400 truncate mt-0.5">
                        {u.uri}
                      </div>
                    </div>
                    <a
                      href={/^https?:\/\//i.test(u.uri) ? u.uri : `https://${u.uri}`}
                      target="_blank"
                      rel="noreferrer"
                      title={L('在新标签页打开', 'Open URL')}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-500/15 transition"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {/* CARD DETAILS */}
        {item.type === CipherType.Card && item.card && (
          <>
            {/* 1Password-style Mini Card Preview */}
            <div className="p-4 rounded-2xl bg-gradient-to-br from-slate-800 via-slate-900 to-blue-950 text-white shadow-md relative overflow-hidden">
              <div className="absolute -right-8 -top-8 w-32 h-32 rounded-full bg-blue-500/20 blur-xl" />
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold opacity-80">{item.card.brand || 'Card'}</span>
                <span className="text-[10px] uppercase tracking-widest opacity-60">ENCRYPTED</span>
              </div>
              <div className="mt-4 font-mono-code text-base tracking-[0.18em]">
                {item.card.number
                  ? `•••• •••• •••• ${item.card.number.replace(/\s+/g, '').slice(-4)}`
                  : '•••• •••• •••• ••••'}
              </div>
              <div className="mt-4 flex items-end justify-between text-xs">
                <div>
                  <div className="text-[9px] uppercase opacity-50">Cardholder</div>
                  <div className="font-medium tracking-wide">
                    {item.card.cardholderName || '—'}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[9px] uppercase opacity-50">Expires</div>
                  <div className="font-mono-code">
                    {item.card.expMonth || '--'}/{item.card.expYear?.slice(-2) || '--'}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              <CopyFieldRow label={L('持卡人姓名', 'Cardholder Name')} value={item.card.cardholderName} onCopy={onCopy} />
              <CopyFieldRow label={L('卡号', 'Card Number')} value={item.card.number} secret mono onCopy={onCopy} />
              <CopyFieldRow
                label={L('有效期', 'Expiry Date')}
                value={
                  item.card.expMonth || item.card.expYear
                    ? `${item.card.expMonth}/${item.card.expYear}`
                    : ''
                }
                mono
                onCopy={onCopy}
              />
              <CopyFieldRow label={L('安全码 (CVV)', 'Security Code (CVV)')} value={item.card.code} secret mono onCopy={onCopy} />
            </div>
          </>
        )}

        {/* IDENTITY DETAILS (Full 18 fields) */}
        {item.type === CipherType.Identity && item.identity && (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
            <CopyFieldRow
              label={L('姓名', 'Full Name')}
              value={[item.identity.title, item.identity.firstName, item.identity.middleName, item.identity.lastName]
                .filter(Boolean)
                .join(' ')}
              onCopy={onCopy}
            />
            <CopyFieldRow label={L('用户名', 'Username')} value={item.identity.username} onCopy={onCopy} />
            <CopyFieldRow label={L('电子邮箱', 'Email')} value={item.identity.email} onCopy={onCopy} />
            <CopyFieldRow label={L('手机 / 电话', 'Phone')} value={item.identity.phone} onCopy={onCopy} />
            <CopyFieldRow label={L('公司 / 组织', 'Company')} value={item.identity.company} onCopy={onCopy} />
            <CopyFieldRow
              label={L('地址', 'Address')}
              value={[
                item.identity.address1,
                item.identity.address2,
                item.identity.address3,
                item.identity.city,
                item.identity.state,
                item.identity.postalCode,
                item.identity.country,
              ]
                .filter(Boolean)
                .join(', ')}
              onCopy={onCopy}
            />
            <CopyFieldRow label={L('社保号 (SSN)', 'Social Security Number (SSN)')} value={item.identity.ssn} secret mono onCopy={onCopy} />
            <CopyFieldRow label={L('护照号', 'Passport Number')} value={item.identity.passportNumber} secret mono onCopy={onCopy} />
            <CopyFieldRow label={L('驾照号', 'License Number')} value={item.identity.licenseNumber} secret mono onCopy={onCopy} />
          </div>
        )}

        {/* SSH KEY DETAILS */}
        {item.type === CipherType.SshKey && item.sshKey && (() => {
          const itemAgentAllowed = isSshAgentEnabledForItem(item.fields);
          const toggleAgent = () => {
            if (!onUpdateFields || !item.edit || item.deletedDate) return;
            const next = item.fields.filter(
              (f) => f.name.toLowerCase() !== SSH_AGENT_FIELD_KEY,
            );
            if (itemAgentAllowed) {
              next.push({
                name: SSH_AGENT_FIELD_KEY,
                value: 'false',
                type: FieldType.Text,
                linkedId: null,
              });
            }
            onUpdateFields(next);
          };
          const downloadPub = () => {
            if (!item.sshKey?.publicKey) return;
            const blob = new Blob([`${item.sshKey.publicKey.trim()}\n`], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = formatSshPubFilename(item.name);
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            onCopy(formatSshConfigSnippet(item.name), L('SSH Config 片段（已导出 .pub）', 'SSH Config snippet (.pub exported)'));
          };
          return (
          <div className="space-y-2.5">
            <div
              className={`px-3 py-2 rounded-xl border flex items-center justify-between gap-2 text-[11px] ${
                itemAgentAllowed
                  ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
                  : 'bg-amber-500/10 border-amber-500/25 text-amber-700 dark:text-amber-300'
              }`}
            >
              <span className="inline-flex items-center gap-1.5 min-w-0">
                <Terminal className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">
                  {itemAgentAllowed
                    ? L('允许桌面端 SSH Agent 托管', 'Allowed in SSH Agent')
                    : L('已停用 SSH Agent 托管', 'Excluded from SSH Agent')}
                </span>
              </span>
              {onUpdateFields && item.edit && !item.deletedDate && (
                <button
                  type="button"
                  onClick={toggleAgent}
                  className="px-2 py-0.5 rounded-lg bg-white/80 dark:bg-slate-900/70 border border-current/20 text-[10.5px] font-semibold shrink-0 cursor-pointer"
                >
                  {itemAgentAllowed ? L('停用', 'Disable') : L('启用', 'Enable')}
                </button>
              )}
            </div>
            <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              <CopyFieldRow label={L('SSH 指纹 (Fingerprint)', 'SSH Fingerprint')} value={item.sshKey.keyFingerprint} mono onCopy={onCopy} />
              <CopyFieldRow label={L('SSH 公钥 (Public Key)', 'SSH Public Key')} value={item.sshKey.publicKey} mono onCopy={onCopy} />
              {item.sshKey.publicKey && (
                <div className="px-3.5 py-2 flex flex-wrap items-center gap-2 bg-slate-50/60 dark:bg-slate-900/35">
                  <button
                    type="button"
                    onClick={downloadPub}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/20 text-blue-600 dark:text-blue-400 text-[11px] font-semibold cursor-pointer"
                  >
                    <Download className="w-3 h-3" />
                    {L('导出 .pub', 'Export .pub')}
                  </button>
                  <button
                    type="button"
                    onClick={() => onCopy(formatSshConfigSnippet(item.name), L('SSH Config 片段', 'SSH Config snippet'))}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-[11px] font-medium cursor-pointer"
                  >
                    <FileText className="w-3 h-3" />
                    {L('复制 SSH Config', 'Copy SSH Config')}
                  </button>
                </div>
              )}
              {item.sshKey.privateKey && (
                <div className="px-3.5 py-2.5 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      <Terminal className="w-3 h-3" />
                      {L('SSH 私钥 (OpenSSH PEM)', 'SSH Private Key (OpenSSH PEM)')}
                    </span>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => setRevealSshPriv((v) => !v)}
                        title={revealSshPriv ? L('隐藏私钥', 'Hide Private Key') : L('显示私钥', 'Reveal Private Key')}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:hover:text-slate-200 dark:hover:bg-slate-700 cursor-pointer"
                      >
                        {revealSshPriv ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                      <button
                        type="button"
                        onClick={() => onCopy(item.sshKey!.privateKey, L('SSH 私钥', 'SSH Private Key'))}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0A66FF] hover:bg-blue-600 text-white text-[11px] font-semibold cursor-pointer"
                      >
                        <Copy className="w-3 h-3" />
                        {L('复制私钥', 'Copy Private Key')}
                      </button>
                    </div>
                  </div>
                  <pre className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-900 font-mono-code text-[10.5px] text-slate-700 dark:text-slate-300 max-h-36 overflow-auto whitespace-pre-wrap break-all">
                    {revealSshPriv ? item.sshKey.privateKey : '••••••••••••••••••••••••••••••••••••'}
                  </pre>
                </div>
              )}
            </div>
          </div>
          );
        })()}

        {/* SMART TEMPLATE RICH DETAIL */}
        {templateSpec && (
          <div className="space-y-2">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-white dark:bg-slate-800 border border-slate-200/80 dark:border-slate-700 text-slate-700 dark:text-slate-200">
              <ExtTemplateIcon
                icon={templateSpec.icon}
                className="w-3.5 h-3.5"
                style={{ color: templateSpec.accent }}
              />
              <span>{getTemplateName(templateSpec, locale)}</span>
            </div>
            <ExtTemplateDetailSection
              item={item}
              spec={templateSpec}
              onCopy={onCopy}
              onUpdateFields={onUpdateFields}
            />
          </div>
        )}

        {/* CUSTOM FIELDS (Text / Hidden / Boolean / Linked) — shown for non-template items */}
        {!templateSpec && item.fields.filter((f) => !f.name.startsWith('aw:')).length > 0 && (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
            {item.fields
              .filter((f) => !f.name.startsWith('aw:'))
              .map((f, idx) => {
              if (f.type === FieldType.Boolean) {
                return (
                  <CopyFieldRow
                    key={idx}
                    label={`${f.name || `${L('字段', 'Field')} #${idx + 1}`} · ${L('布尔', 'Boolean')}`}
                    value={f.value === 'true' ? L('已开启 (true)', 'Enabled (true)') : L('未开启 (false)', 'Disabled (false)')}
                    onCopy={() => onCopy(f.value, f.name || L('自定义字段', 'Custom Field'))}
                  />
                );
              }
              if (f.type === FieldType.Linked) {
                return (
                  <div key={idx} className="px-3.5 py-2.5">
                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      {f.name || `${L('关联字段', 'Linked Field')} #${idx + 1}`}
                    </div>
                    <div className="mt-0.5 text-xs text-blue-600 dark:text-blue-400">
                      {f.linkedId === 101
                        ? L('关联：密码 (101)', 'Linked: Password (101)')
                        : `${L('关联：用户名', 'Linked: Username')} (${f.linkedId ?? 100})`}
                    </div>
                  </div>
                );
              }
              return (
                <CopyFieldRow
                  key={idx}
                  label={f.name || `${L('自定义字段', 'Custom Field')} #${idx + 1}`}
                  value={f.value}
                  secret={f.type === FieldType.Hidden}
                  onCopy={onCopy}
                />
              );
            })}
          </div>
        )}

        {/* ENCRYPTED ATTACHMENTS (Upload + Decrypt Download + Delete) */}
        {!item.deletedDate && (onUploadAttachment || (item.attachments?.length ?? 0) > 0) && (() => {
          const requiresPremiumForUpload = !hasPremium && !item.organizationId;
          return (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                <Paperclip className="w-3.5 h-3.5 text-blue-500" />
                {L('加密附件', 'Encrypted Attachments')} ({item.attachments?.length ?? 0})
              </span>
              {onUploadAttachment && item.edit && (
                <>
                  <input
                    ref={attFileInputRef}
                    type="file"
                    className="hidden"
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      e.target.value = '';
                      if (!f) return;
                      setUploadingAtt(true);
                      try {
                        await onUploadAttachment(f);
                      } finally {
                        setUploadingAtt(false);
                      }
                    }}
                  />
                  <button
                    type="button"
                    disabled={uploadingAtt || requiresPremiumForUpload}
                    title={
                      requiresPremiumForUpload
                        ? L(
                            '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
                            'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments'
                          )
                        : undefined
                    }
                    onClick={() => attFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-blue-500/10 hover:bg-blue-500/15 text-blue-600 dark:text-blue-400 text-[11px] font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {uploadingAtt ? <Loader2 className="w-3 h-3 animate-spin" /> : <Upload className="w-3 h-3" />}
                    {uploadingAtt ? L('上传中...', 'Uploading...') : L('上传附件', 'Attach file')}
                  </button>
                </>
              )}
            </div>
            {requiresPremiumForUpload && onUploadAttachment && item.edit && (
              <p className="text-[11px] leading-snug text-amber-600 dark:text-amber-400/90">
                {L(
                  '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
                  'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments'
                )}
              </p>
            )}
            {(item.attachments?.length ?? 0) > 0 && (
              <div className="space-y-1.5">
                {item.attachments!.map((att) => (
                  <div
                    key={att.id}
                    className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-800/60 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <FileText className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                      <span className="text-slate-800 dark:text-slate-100 truncate">{att.fileName}</span>
                      {att.sizeName && <span className="text-[10px] text-slate-400 shrink-0">{att.sizeName}</span>}
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {onDownloadAttachment && (
                        <button
                          type="button"
                          disabled={downloadingAttId === att.id}
                          onClick={async () => {
                            setDownloadingAttId(att.id);
                            try {
                              await onDownloadAttachment(att);
                            } finally {
                              setDownloadingAttId(null);
                            }
                          }}
                          title={L('解密下载', 'Decrypt & Download')}
                          className="p-1 rounded-lg text-blue-600 dark:text-blue-400 hover:bg-blue-500/10 cursor-pointer"
                        >
                          {downloadingAttId === att.id ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <Download className="w-3.5 h-3.5" />
                          )}
                        </button>
                      )}
                      {onDeleteAttachment && item.edit && (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteAtt(att)}
                          title={L('删除附件', 'Delete Attachment')}
                          className="p-1 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 cursor-pointer"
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
          );
        })()}

        {/* PASSWORD HISTORY */}
        {(item.passwordHistory?.length ?? 0) > 0 && (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-2.5 space-y-2">
            <button
              type="button"
              onClick={() => setShowHistory((v) => !v)}
              className="w-full flex items-center justify-between text-[11px] font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
            >
              <span className="inline-flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-blue-500" />
                {L('密码修改历史', 'Password History')} ({item.passwordHistory!.length}/5)
              </span>
              <span className="text-blue-600 dark:text-blue-400">{showHistory ? L('收起', 'Hide') : L('查看', 'View')}</span>
            </button>
            {showHistory && (
              <div className="space-y-1.5 pt-1 border-t border-slate-100 dark:border-slate-800">
                {item.passwordHistory!.map((h, i) => (
                  <div key={i} className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-400 font-mono-code">
                      {h.lastUsedDate ? h.lastUsedDate.slice(0, 19).replace('T', ' ') : `#${i + 1}`}
                    </span>
                    <button
                      type="button"
                      onClick={() => onCopy(h.password, L('历史密码', 'Previous Password'))}
                      className="text-blue-600 dark:text-blue-400 font-medium hover:underline cursor-pointer"
                    >
                      {L('复制', 'Copy')}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* NOTES */}
        {item.notes && (
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-3">
            <div className="flex items-center justify-between mb-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                {L('安全备注', 'Secure notes')}
              </span>
              <button
                type="button"
                onClick={() => onCopy(item.notes, L('备注', 'Notes'))}
                className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
              >
                {L('复制', 'Copy')}
              </button>
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-200 whitespace-pre-wrap leading-relaxed">
              {item.notes}
            </p>
          </div>
        )}

        {item.revisionDate && (
          <div className="text-center text-[10px] text-slate-400 pb-2">
            {L('最近更新', 'Updated')}: {new Date(item.revisionDate).toLocaleString(locale)}
          </div>
        )}
      </div>

      {showLargeType && item.login?.password && (
        <LargeTypeModal
          title={item.name}
          value={item.login.password}
          onClose={() => setShowLargeType(false)}
        />
      )}

      {showShareModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-3"
          onClick={() => setShowShareModal(false)}
        >
          <div
            className="w-full max-w-sm rounded-2xl bg-white dark:bg-[#171f2e] border border-slate-200 dark:border-slate-700 p-4 space-y-3 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2">
              <Building2 className="w-4 h-4 text-indigo-500" />
              <h3 className="text-xs font-bold text-slate-900 dark:text-white">
                {item.organizationId
                  ? `${L('管理组织集合', 'Manage Collections')}${orgName ? ` · ${orgName}` : ''}`
                  : L('共享项目到组织', 'Share to Organization')}
              </h3>
            </div>
            {!item.organizationId && (
              <div className="space-y-1">
                <label className="text-[11px] text-slate-500">{L('选择目标组织', 'Organization')}</label>
                <AsterSelect
                  value={shareOrgId}
                  onChange={(val) => {
                    setShareOrgId(val);
                    setShareColIds([]);
                  }}
                  className="w-full inline-flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700 text-xs text-slate-900 dark:text-white cursor-pointer"
                  options={organizations.map((o) => ({ value: o.id, label: o.name }))}
                />
              </div>
            )}
            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-500">{L('分配集合 (Collections)', 'Collections')}</label>
              <div className="max-h-36 overflow-y-auto aw-scroll space-y-1">
                {collections
                  .filter((c) => c.organizationId === shareOrgId)
                  .map((c) => {
                    const checked = shareColIds.includes(c.id);
                    return (
                      <label
                        key={c.id}
                        className="flex items-center gap-2 px-2.5 py-1.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] text-xs text-slate-700 dark:text-slate-200 cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setShareColIds((prev) =>
                              e.target.checked ? [...prev, c.id] : prev.filter((id) => id !== c.id)
                            )
                          }
                          className="accent-blue-600"
                        />
                        <span className="truncate">{c.name}</span>
                      </label>
                    );
                  })}
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowShareModal(false)}
                className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                {L('取消', 'Cancel')}
              </button>
              <button
                type="button"
                disabled={sharingOrg || shareColIds.length === 0}
                onClick={async () => {
                  setSharingOrg(true);
                  try {
                    if (item.organizationId && onUpdateCollections) {
                      await onUpdateCollections(shareColIds);
                    } else if (!item.organizationId && onShareToOrg) {
                      await onShareToOrg(shareOrgId, shareColIds);
                    }
                    setShowShareModal(false);
                  } finally {
                    setSharingOrg(false);
                  }
                }}
                className="px-3.5 py-1.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
              >
                {sharingOrg ? L('处理中…', 'Saving…') : L('确认保存', 'Save')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
