import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { AsterSelect } from './AsterSelect';
import {
  AlertTriangle,
  AtSign,
  CheckCircle2,
  Chrome,
  Copy,
  Database,
  Dices,
  Download,
  Edit3,
  ExternalLink,
  FileUp,
  Fingerprint,
  Globe,
  Info,
  KeyRound,
  Keyboard,
  Loader2,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  Send,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Terminal,
  Trash2,
  Upload,
  User,
  Volume2,
} from 'lucide-react';
import { getLanguageOptions, webVaultAddress, type LanguagePreference } from '@asterwarden/shared';
import { useI18n } from '../i18n';
import type {
  AppShellPrefs,
  ApprovalSoundPreset,
  BiometricAvailability,
  DesktopUpdateState,
  DesktopVersionInfo,
  IncomingAuthRequest,
  ThemePreference,
  VaultSend,
  VaultSnapshot,
  WatchtowerReport,
} from '../types';
import { formatLocalTime, formatShortcut, IS_MAC, MOD_SHORT } from '../types';
import { playApprovalSound } from '../lib/sound';
import { ColoredPassword } from './ColoredPassword';
import { ConfirmDialog, DANGER_BTN_CLS } from './ConfirmDialog';

// =============================================================================
// 1. DEDICATED WATCHTOWER STUDIO (Independent Sidebar Menu!)
// =============================================================================

export const WatchtowerStudio: React.FC<{
  snapshot: VaultSnapshot;
  onJumpToItem: (itemId: string) => void;
  onToast: (msg: string) => void;
}> = ({ snapshot, onJumpToItem, onToast }) => {
  const { L } = useI18n();
  const [report, setReport] = useState<WatchtowerReport | null>(null);
  const [checkingHibp, setCheckingHibp] = useState(false);
  const [hibpDone, setHibpDone] = useState(false);

  useEffect(() => {
    window.asterwarden
      .invoke<WatchtowerReport>('watchtower_report', { breaches: {} })
      .then(setReport)
      .catch(() => {});
  }, [snapshot.items]);

  const runHibp = async () => {
    setCheckingHibp(true);
    try {
      const res = await window.asterwarden.invoke<{ report: WatchtowerReport }>('check_hibp');
      setReport(res.report);
      setHibpDone(true);
      onToast(
        res.report.breachedCount > 0
          ? `${L('发现已泄露密码，请尽快修改', 'Breached passwords found, please change them immediately')}: ${res.report.breachedCount}`
          : L('HIBP 匿名泄露检测完成：未发现已知数据泄露', 'HIBP check complete: no known breaches found'),
      );
    } catch (e) {
      onToast(`${L('泄露检测失败', 'Breach check failed')}: ${e}`);
    } finally {
      setCheckingHibp(false);
    }
  };

  const score = report?.score ?? 100;
  const scoreColor =
    score >= 85 ? 'text-emerald-500' : score >= 60 ? 'text-amber-500' : 'text-rose-500';

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="flex-1 h-full overflow-y-auto bg-[var(--aw-detail)] p-8"
    >
      <div className="max-w-3xl mx-auto space-y-6 pb-10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-blue-600/12 flex items-center justify-center">
              <ShieldAlert className="w-6 h-6 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                {L('安全体检 (Watchtower)', 'Watchtower')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {L(
                  '实时扫描弱密码、复用密码、非 HTTPS 网址、到期银行卡与匿名泄露库 (HIBP k-Anonymity)',
                  'Scans for weak, reused, or breached passwords (HIBP k-Anonymity), HTTP URLs, missing 2FA, and expiring cards',
                )}
              </p>
            </div>
          </div>

          <button
            onClick={runHibp}
            disabled={checkingHibp}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm cursor-pointer disabled:opacity-60"
          >
            {checkingHibp ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <ShieldCheck className="w-4 h-4" />
            )}
            {hibpDone
              ? L('重新检测 HIBP 泄露库', 'Re-check HIBP Breaches')
              : L('匿名检测密码泄露 (HIBP)', 'Check Password Breaches (HIBP)')}
          </button>
        </div>

        {/* Score Banner */}
        <div className="p-6 rounded-3xl bg-[var(--aw-card)] border border-[var(--aw-border)] flex items-center justify-between gap-6">
          <div>
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {L('当前密码库综合安全评分', 'Overall Vault Security Score')}
            </div>
            <div className={`text-4xl font-extrabold mt-1 ${scoreColor}`}>
              {score} <span className="text-base font-medium text-slate-400">/ 100</span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 mt-2">
              {`${L('已扫描', 'Scanned')} ${report?.totalLogins ?? 0} · ${L('发现问题', 'Issues found')}: ${report?.issues.length ?? 0}`}
            </div>
          </div>
          <div className="grid grid-cols-3 gap-2.5">
            {[
              [L('弱密码', 'Weak'), report?.weakCount ?? 0, 'text-rose-500'],
              [L('重复使用', 'Reused'), report?.reusedCount ?? 0, 'text-amber-500'],
              [L('已泄露', 'Breached'), report?.breachedCount ?? 0, 'text-rose-600'],
              [L('明文 HTTP', 'Unsecured HTTP'), report?.unsecuredHttpCount ?? 0, 'text-amber-500'],
              [L('未设 2FA', 'Missing 2FA'), report?.missing2faCount ?? 0, 'text-blue-500'],
              [L('卡片过期', 'Expiring Cards'), report?.expiringCardsCount ?? 0, 'text-violet-500'],
            ].map(([label, count, color]) => (
              <div
                key={String(label)}
                className="px-3.5 py-2.5 rounded-2xl bg-slate-50 dark:bg-[#0e141f] border border-[var(--aw-border)] min-w-[92px]"
              >
                <div className="text-[11px] text-slate-400">{label}</div>
                <div className={`text-xl font-bold mt-0.5 ${Number(count) > 0 ? color : 'text-emerald-500'}`}>
                  {count}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Issues List */}
        <div className="rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[var(--aw-border)] text-xs font-semibold text-slate-600 dark:text-slate-300">
            {L('风险详情（点击条目立即跳转修复）', 'Security Issues (Click to fix)')}
          </div>
          {!report || report.issues.length === 0 ? (
            <div className="p-10 text-center space-y-2">
              <CheckCircle2 className="w-8 h-8 text-emerald-500 mx-auto" />
              <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                {L('太棒了！密码库目前没有发现安全风险', 'Great! No security issues found in your vault')}
              </div>
            </div>
          ) : (
            <div className="divide-y divide-[var(--aw-border)]">
              {report.issues.map((iss, idx) => (
                <div
                  key={`${iss.itemId}-${idx}`}
                  onClick={() => onJumpToItem(iss.itemId)}
                  className="px-5 py-3.5 flex items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <AlertTriangle
                      className={`w-4 h-4 shrink-0 ${
                        iss.severity === 'High'
                          ? 'text-rose-500'
                          : iss.severity === 'Medium'
                            ? 'text-amber-500'
                            : 'text-blue-500'
                      }`}
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                        {iss.itemName}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">{iss.message}</div>
                    </div>
                  </div>
                  <span className="text-xs font-medium text-blue-600 dark:text-blue-400 shrink-0">
                    {L('前往修复 →', 'Fix →')}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </motion.div>
  );
};

// =============================================================================
// 2. BITWARDEN SEND STUDIO (Text Send + File Send + Edit Send!)
// =============================================================================

export const SendStudio: React.FC<{
  snapshot: VaultSnapshot;
  onSnapshotUpdate: (snap: VaultSnapshot) => void;
  onCopy: (val: string, label: string) => void;
  onToast: (msg: string) => void;
}> = ({ snapshot, onSnapshotUpdate, onCopy, onToast }) => {
  const { L } = useI18n();
  const [sends, setSends] = useState<VaultSend[]>([]);
  useEffect(() => {
    let active = true;
    window.asterwarden.invoke<VaultSend[]>('list_sends', {accountId: snapshot.accountId})
      .then(rows => { if (active) setSends(rows); })
      .catch(() => { if (active) setSends([]); });
    return () => {active = false;};
  }, [snapshot.items, snapshot.accountId, snapshot.sendCount]);
  const [composerMode, setComposerMode] = useState<'none' | 'text' | 'file' | 'edit'>('none');
  const [editingSend, setEditingSend] = useState<VaultSend | null>(null);
  const [name, setName] = useState('');
  const [text, setText] = useState('');
  const [filePath, setFilePath] = useState('');
  const [password, setPassword] = useState('');
  const [hours, setHours] = useState(168);
  const [maxViews, setMaxViews] = useState<string>('');
  const [hidden, setHidden] = useState(true);
  const [disabled, setDisabled] = useState(false);
  const [hideEmail, setHideEmail] = useState(false);
  const [busy, setBusy] = useState(false);

  const resetForm = () => {
    setComposerMode('none');
    setEditingSend(null);
    setName('');
    setText('');
    setFilePath('');
    setPassword('');
    setHours(168);
    setMaxViews('');
    setHidden(true);
    setDisabled(false);
    setHideEmail(false);
  };

  const refreshSends = async () => {
    setBusy(true);
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('refresh_sends');
      onSnapshotUpdate(snap);
      onToast(L('已刷新 Send 实时访问次数', 'Refreshed Send access counts'));
    } catch (e) {
      onToast(`${L('刷新失败', 'Refresh failed')}: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const maxAccessCount = maxViews.trim() ? Number(maxViews.trim()) : null;
      if (composerMode === 'text') {
        const res = await window.asterwarden.invoke<{ send: VaultSend; snapshot: VaultSnapshot }>(
          'create_text_send',
          {
            name: name.trim() || L('加密文本分享', 'Encrypted Text Send'),
            text,
            notes: null,
            hidden,
            deletionHours: hours,
            maxAccessCount,
            password: password || null,
            hideEmail,
          },
        );
        onSnapshotUpdate(res.snapshot);
        onCopy(res.send.shareUrl, L('Send 分享链接', 'Send link'));
        resetForm();
      } else if (composerMode === 'file') {
        if (!filePath) {
          onToast(L('请先选择要加密分享的文件', 'Please choose a file to share'));
          setBusy(false);
          return;
        }
        const res = await window.asterwarden.invoke<{ send: VaultSend; snapshot: VaultSnapshot }>(
          'create_file_send',
          {
            name: name.trim(),
            filePath,
            notes: null,
            deletionHours: hours,
            maxAccessCount,
            password: password || null,
            hideEmail,
          },
        );
        onSnapshotUpdate(res.snapshot);
        onCopy(res.send.shareUrl, L('加密文件 Send 链接', 'Encrypted file Send link'));
        resetForm();
      } else if (composerMode === 'edit' && editingSend) {
        const res = await window.asterwarden.invoke<{ send: VaultSend; snapshot: VaultSnapshot }>(
          'update_send',
          {
            id: editingSend.id,
            name: name.trim() || editingSend.name,
            notes: editingSend.notes || null,
            text: editingSend.sendType === 0 ? text : null,
            hidden,
            deletionHours: hours > 0 ? hours : null,
            maxAccessCount,
            newPassword: password || null,
            disabled,
            hideEmail,
          },
        );
        onSnapshotUpdate(res.snapshot);
        onToast(L('Send 已更新', 'Send updated'));
        resetForm();
      }
    } catch (err) {
      onToast(`${L('操作失败', 'Operation failed')}: ${err}`);
    } finally {
      setBusy(false);
    }
  };

  const [confirmDeleteSend, setConfirmDeleteSend] = useState<VaultSend | null>(null);

  const handleDelete = async (id: string) => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('delete_send', { id });
      onSnapshotUpdate(snap);
      onToast(L('Send 已删除', 'Send deleted'));
    } catch (e) {
      onToast(`${L('删除失败', 'Delete failed')}: ${e}`);
    }
  };

  const startEdit = (s: VaultSend) => {
    setEditingSend(s);
    setComposerMode('edit');
    setName(s.name);
    setText(s.text);
    setPassword('');
    setHours(0); // keep existing unless changed
    setMaxViews(s.maxAccessCount ? String(s.maxAccessCount) : '');
    setHidden(s.hidden);
    setDisabled(s.disabled);
    setHideEmail(s.hideEmail);
  };

  const inputCls =
    'w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/40';

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="flex-1 h-full overflow-y-auto bg-[var(--aw-detail)] p-8"
    >
      <div className="max-w-3xl mx-auto space-y-6 pb-10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-blue-600/12 flex items-center justify-center">
              <Send className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">Send</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {L(
                  '端到端加密文本与文件阅后即焚分享（密钥仅存于链接 # 片段，服务器无法解密）',
                  'End-to-end encrypted ephemeral text and file sharing (key stays in the # URL fragment)',
                )}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={refreshSends}
              disabled={busy}
              className="p-2 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer"
              title={L('刷新访问计数', 'Refresh access counts')}
            >
              <RefreshCw className={`w-4 h-4 ${busy ? 'animate-spin' : ''}`} />
            </button>
            <button
              onClick={() => {
                resetForm();
                setComposerMode('file');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm cursor-pointer"
            >
              <FileUp className="w-3.5 h-3.5" />
              {L('分享文件', 'Share File')}
            </button>
            <button
              onClick={() => {
                resetForm();
                setComposerMode('text');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {L('新建文本 Send', 'New Text Send')}
            </button>
          </div>
        </div>

        {/* Composer / Editor Panel */}
        {composerMode !== 'none' && (
          <form
            onSubmit={handleSubmit}
            className="p-5 rounded-2xl bg-[var(--aw-card)] border border-blue-500/30 shadow-lg space-y-3.5"
          >
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              {composerMode === 'text'
                ? L('新建端到端加密文本 Send', 'New Encrypted Text Send')
                : composerMode === 'file'
                  ? L('新建端到端加密文件 Send', 'New Encrypted File Send')
                  : `${L('编辑 Send', 'Edit Send')}: ${editingSend?.name || ''}`}
            </div>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={L('Send 标题', 'Send title')}
              className={inputCls}
            />
            {(composerMode === 'text' || (composerMode === 'edit' && editingSend?.sendType === 0)) && (
              <textarea
                rows={4}
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder={L('输入要加密分享的敏感文本...', 'Enter sensitive text to share securely...')}
                className={inputCls}
              />
            )}
            {composerMode === 'file' && (
              <div className="flex items-center gap-2">
                <input
                  readOnly
                  value={filePath}
                  placeholder={L('点击右侧按钮选择本地文件...', 'Click the button to choose a local file...')}
                  className={`${inputCls} flex-1`}
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await window.asterwarden.pickFile({
                      title: L('选择要通过 Send 加密分享的文件', 'Choose File for Encrypted Send'),
                    });
                    if (p) setFilePath(p);
                  }}
                  className="px-3.5 py-2 rounded-xl bg-blue-600 text-white text-xs font-semibold cursor-pointer shrink-0"
                >
                  {L('选择文件', 'Choose File')}
                </button>
              </div>
            )}

            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-xs text-slate-400">{L('自动销毁期限', 'Deletion Date')}</label>
                <AsterSelect
                  value={String(hours)}
                  onChange={(v) => setHours(Number(v))}
                  className={`${inputCls} inline-flex items-center justify-between gap-2 cursor-pointer`}
                  options={[
                    ...(composerMode === 'edit' ? [{ value: '0', label: L('保持原有销毁时间', 'Keep existing deletion date') }] : []),
                    { value: '1', label: L('1 小时后', 'In 1 hour') },
                    { value: '24', label: L('1 天后', 'In 1 day') },
                    { value: '168', label: L('7 天后', 'In 7 days') },
                    { value: '720', label: L('30 天后', 'In 30 days') },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-400">{L('最大查看次数（留空不限）', 'Max views (optional)')}</label>
                <input
                  type="number"
                  min={1}
                  value={maxViews}
                  onChange={(e) => setMaxViews(e.target.value)}
                  placeholder={L('例如：1', 'e.g. 1')}
                  className={inputCls}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs text-slate-400">
                  {composerMode === 'edit'
                    ? L('重设访问密码（留空不变）', 'Reset password (leave blank to keep)')
                    : L('访问密码（选填）', 'Access password (optional)')}
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={L('选填', 'Optional')}
                  className={inputCls}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-300">
              {composerMode !== 'file' && (
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={hidden}
                    onChange={(e) => setHidden(e.target.checked)}
                    className="accent-blue-600"
                  />
                  {L('默认隐藏文本内容', 'Hide text by default')}
                </label>
              )}
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={hideEmail}
                  onChange={(e) => setHideEmail(e.target.checked)}
                  className="accent-blue-600"
                />
                {L('对接收者隐藏我的邮箱', 'Hide my email from recipients')}
              </label>
              {composerMode === 'edit' && (
                <label className="flex items-center gap-1.5 cursor-pointer text-rose-500">
                  <input
                    type="checkbox"
                    checked={disabled}
                    onChange={(e) => setDisabled(e.target.checked)}
                    className="accent-rose-600"
                  />
                  {L('暂停/禁用此分享链接', 'Disable this Send')}
                </label>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={resetForm}
                className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                {L('取消', 'Cancel')}
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-60"
              >
                {busy
                  ? L('处理中...', 'Working...')
                  : composerMode === 'edit'
                    ? L('保存修改', 'Save Changes')
                    : L('加密创建并复制链接', 'Encrypt & Copy Link')}
              </button>
            </div>
          </form>
        )}

        {/* Active Sends List */}
        <div className="space-y-3">
          {sends.length === 0 ? (
            <div className="p-10 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] text-center text-xs text-slate-400">
              {L(
                '还没有活跃的 Send，点击右上角创建加密文本或文件分享',
                'No active Sends yet. Create an encrypted text or file Send above.',
              )}
            </div>
          ) : (
            sends.map((s) => (
              <div
                key={s.id}
                className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] flex items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-blue-600/12 text-blue-600 dark:text-blue-400">
                      {s.sendType === 1 ? L('文件', 'File') : L('文本', 'Text')}
                    </span>
                    <span className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                      {s.name}
                    </span>
                    {s.disabled && (
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/15 text-rose-500">
                        {L('已停用', 'Disabled')}
                      </span>
                    )}
                    {s.hasPassword && (
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-amber-500/15 text-amber-600 dark:text-amber-400">
                        {L('密码保护', 'Password Protected')}
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 flex items-center gap-3">
                    {s.fileName && (
                      <span>{`${L('文件', 'File')}: ${s.fileName} (${s.fileSize || L('已加密', 'Encrypted')})`}</span>
                    )}
                    <span>
                      {`${L('已查看', 'Views')}: ${s.accessCount}${s.maxAccessCount ? ` / ${s.maxAccessCount}` : ''}`}
                    </span>
                    <span>{`${L('销毁于', 'Deletes at')} ${formatLocalTime(s.deletionDate)}`}</span>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => onCopy(s.shareUrl, L('Send 分享链接', 'Send link'))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    {L('复制链接', 'Copy Link')}
                  </button>
                  <button
                    onClick={() => startEdit(s)}
                    title={L('编辑 Send', 'Edit Send')}
                    className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <Edit3 className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => setConfirmDeleteSend(s)}
                    title={L('删除 Send', 'Delete Send')}
                    className="p-2 rounded-xl bg-rose-50/70 hover:bg-rose-100 dark:bg-rose-500/10 dark:hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 transition cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
      <ConfirmDialog
        open={confirmDeleteSend !== null}
        title={L('删除此 Send', 'Delete Send')}
        description={`${L(
          '确定删除此 Send 吗？删除后该分享链接将立即失效且不可恢复。',
          'Delete this Send? The share link will stop working immediately and cannot be recovered.',
        )}${confirmDeleteSend?.name ? ` (${confirmDeleteSend.name})` : ''}`}
        confirmLabel={L('确认删除', 'Delete')}
        onCancel={() => setConfirmDeleteSend(null)}
        onConfirm={() => {
          const target = confirmDeleteSend;
          setConfirmDeleteSend(null);
          if (target) void handleDelete(target.id);
        }}
      />
    </motion.div>
  );
};

// =============================================================================
// 3. PASSWORD + USERNAME GENERATOR STUDIO
// =============================================================================

export const GeneratorStudio: React.FC<{
  defaultEmail?: string;
  onCopy: (val: string, label: string) => void;
  onToast: (msg: string) => void;
}> = ({ defaultEmail = '', onCopy, onToast }) => {
  const { L } = useI18n();
  const [hashBusy, setHashBusy] = useState(false);
  const [hashError, setHashError] = useState('');
  const [showArgon2, setShowArgon2] = useState(false);
  const [argonMemoryMib, setArgonMemoryMib] = useState(64);
  const [argonIterations, setArgonIterations] = useState(3);
  const [argonParallelism, setArgonParallelism] = useState(1);
  const [argonHashLen, setArgonHashLen] = useState(32);
  const [argonSaltLen, setArgonSaltLen] = useState(16);
  const [argonHash, setArgonHash] = useState('');
  const alive = React.useRef(false);
  useEffect(() => { alive.current = true; return () => {alive.current = false;}; }, []);
  const [tab, setTab] = useState<'password' | 'passphrase' | 'username'>('password');

  // Unified Password & Passphrase state
  const [length, setLength] = useState(14);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [numbers, setNumbers] = useState(true);
  const [symbols, setSymbols] = useState(false);
  const [minNumbers, setMinNumbers] = useState(1);
  const [minSymbols, setMinSymbols] = useState(1);
  const [avoidAmbiguous, setAvoidAmbiguous] = useState(false);

  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState('-');
  const [capitalize, setCapitalize] = useState(false);
  const [includeNumber, setIncludeNumber] = useState(false);

  const [secret, setSecret] = useState('');
  const [strength, setStrength] = useState({ bits: 0, label: '' });
  const [history, setHistory] = useState<string[]>([]);

  // Username generator state
  const [userMode, setUserMode] = useState('plus');
  const [baseEmail, setBaseEmail] = useState(defaultEmail);
  const [catchallDomain, setCatchallDomain] = useState('');
  const [website, setWebsite] = useState('');
  const [aliasApiKey, setAliasApiKey] = useState('');
  const [aliasDomain, setAliasDomain] = useState('');
  const [userCap, setUserCap] = useState(false);
  const [userNum, setUserNum] = useState(true);
  const [generatedUser, setGeneratedUser] = useState('');
  const [genUserBusy, setGenUserBusy] = useState(false);

  const regenPassword = async (saveHistory = true) => {
    const mode = tab === 'passphrase' ? 'passphrase' : 'password';
    const res = await window.asterwarden.invoke<{ secret: string; bits: number; label: string }>(
      'generate_secret',
      {
        mode,
        length,
        uppercase,
        lowercase,
        numbers,
        symbols,
        minNumbers,
        minSymbols,
        avoidAmbiguous,
        wordCount,
        separator: separator || '-',
        capitalize,
        includeNumber,
      },
    );
    if (saveHistory && secret) {
      setHistory((prev) => [secret, ...prev.filter((x) => x !== secret)].slice(0, 8));
    }
    setSecret(res.secret);
    setStrength({ bits: res.bits, label: res.label });
  };

  useEffect(() => {
    if (tab === 'password' || tab === 'passphrase') {
      void regenPassword(false);
    }
  }, [
    tab,
    length,
    uppercase,
    lowercase,
    numbers,
    symbols,
    minNumbers,
    minSymbols,
    avoidAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ]);

  const regenUsername = async () => {
    setGenUserBusy(true);
    try {
      const res = await window.asterwarden.invoke<{ username: string }>('generate_username', {
        mode: userMode,
        capitalize: userCap,
        includeNumber: userNum,
        baseEmail: baseEmail || null,
        catchallDomain: catchallDomain || null,
        website: website || null,
        apiKey: aliasApiKey || null,
        serviceUrl: null,
        aliasDomain: aliasDomain || null,
      });
      setGeneratedUser(res.username);
    } catch (e) {
      onToast(String(e));
    } finally {
      setGenUserBusy(false);
    }
  };

  useEffect(() => {
    if (tab === 'username' && (userMode === 'word' || (userMode === 'plus' && baseEmail.includes('@')) || (userMode === 'catchall' && catchallDomain.includes('.')))) {
      void regenUsername();
    }
  }, [tab, userMode, userCap, userNum]);

  const inputCls =
    'w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white';

  useEffect(() => {
    setArgonHash('');
    setHashError('');
  }, [secret, argonMemoryMib, argonIterations, argonParallelism, argonHashLen, argonSaltLen]);

  const computeArgon2 = async (autoCopy = false) => {
    if (!secret) return;
    setHashBusy(true);
    setHashError('');
    try {
      const result = await window.asterwarden.invoke<string>('argon2id_verifier', {
        value: secret,
        memoryKib: argonMemoryMib * 1024,
        iterations: argonIterations,
        parallelism: argonParallelism,
        hashLen: argonHashLen,
        saltLen: argonSaltLen,
      });
      if (alive.current) {
        setArgonHash(result);
        if (autoCopy) onCopy(result, 'Argon2id PHC');
      }
    } catch {
      if (alive.current) setHashError(L('生成失败，请检查参数后重试', 'Generation failed'));
    } finally {
      if (alive.current) setHashBusy(false);
    }
  };

  const activeOutput = tab === 'username' ? generatedUser : secret;

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="flex-1 h-full overflow-y-auto bg-[var(--aw-detail)] p-8"
    >
      <div className="max-w-2xl mx-auto space-y-5 pb-10">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-blue-600/12 flex items-center justify-center">
              <Dices className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                {L('生成器', 'Generator')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {L('密码学级 CSPRNG · 统一支持密码、密码短语与用户名生成', 'CSPRNG Password, Passphrase & Username Generator')}
              </p>
            </div>
          </div>

          <div className="flex p-1 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-semibold">
            {(
              [
                ['password', L('密码', 'Password')],
                ['passphrase', L('密码短语', 'Passphrase')],
                ['username', L('用户名', 'Username')],
              ] as const
            ).map(([id, lbl]) => (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={`px-3 py-1.5 rounded-lg transition cursor-pointer ${
                  tab === id
                    ? 'bg-white dark:bg-slate-700 text-blue-600 dark:text-white shadow-sm'
                    : 'text-slate-500'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        {/* Unified Output Preview Card */}
        <div className="p-5 rounded-3xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] min-h-[68px] flex items-center justify-between gap-3">
            <div className="flex-1 min-w-0">
              {activeOutput ? (
                <ColoredPassword value={activeOutput} className="text-lg break-all" />
              ) : (
                <span className="text-xs text-slate-400">
                  {L('配置下方参数后点击生成', 'Configure options below to generate')}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                onClick={() => (tab === 'username' ? void regenUsername() : void regenPassword(true))}
                disabled={genUserBusy}
                title={L('换一个', 'Regenerate')}
                className="p-2.5 rounded-xl bg-white dark:bg-slate-800 border border-[var(--aw-border)] text-slate-700 dark:text-slate-200 hover:border-blue-500/40 cursor-pointer"
              >
                {genUserBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
              </button>
              <button
                disabled={!activeOutput}
                onClick={() =>
                  onCopy(activeOutput, tab === 'username' ? L('用户名', 'Username') : L('随机密码', 'Password'))
                }
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {L('复制', 'Copy')}
              </button>
            </div>
          </div>
          {tab !== 'username' && (
            <div className="flex items-center justify-between text-xs text-slate-500 px-1">
              <div>
                {L('熵值：', 'Entropy: ')}
                <strong className="text-slate-900 dark:text-white">{strength.bits} bits</strong> ·{' '}
                <span className="text-emerald-500 font-semibold">
                  {strength.label === '极强'
                    ? L('极强', 'Very Strong')
                    : strength.label === '强'
                      ? L('强', 'Strong')
                      : strength.label === '中等'
                        ? L('中等', 'Fair')
                        : strength.label === '弱' || strength.label === '较弱' || strength.label === '弱密码'
                          ? L('弱密码', 'Weak')
                          : strength.label === '极弱'
                            ? L('极弱', 'Very Weak')
                            : strength.label === '空' || strength.label === '空密码'
                              ? L('空', 'Empty')
                              : strength.label}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setShowArgon2((v) => !v)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-[11px] font-semibold text-blue-600 dark:text-blue-400 transition cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {showArgon2 ? L('收起 Argon2id 配置', 'Hide Argon2id') : L('Argon2id PHC 哈希配置', 'Argon2id PHC Config')}
              </button>
            </div>
          )}

          {tab !== 'username' && showArgon2 && (
            <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                  {L('Argon2id 参数设置（PHC 服务端哈希）', 'Argon2id PHC Parameters')}
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  m={argonMemoryMib * 1024}, t={argonIterations}, p={argonParallelism}, dk={argonHashLen}B
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-500">{L('内存 (m)', 'Memory')}</span>
                  <AsterSelect
                    value={String(argonMemoryMib)}
                    onChange={(v) => setArgonMemoryMib(Number(v))}
                    className="w-full inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 text-xs font-mono rounded-xl bg-white dark:bg-slate-900 border border-[var(--aw-border)] hover:border-blue-500/40 text-slate-900 dark:text-white cursor-pointer"
                    options={[
                      { value: '16', label: '16 MiB' },
                      { value: '32', label: '32 MiB' },
                      { value: '64', label: '64 MiB (OWASP)' },
                      { value: '128', label: '128 MiB' },
                      { value: '256', label: '256 MiB' },
                    ]}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-500">{L('迭代 (t)', 'Iterations')}</span>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={argonIterations}
                    onChange={(e) => setArgonIterations(Math.max(1, Math.min(20, Number(e.target.value) || 1)))}
                    className="w-full px-2.5 py-1.5 text-xs font-mono rounded-xl bg-white dark:bg-slate-900 border border-[var(--aw-border)] text-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-500">{L('并行 (p)', 'Parallelism')}</span>
                  <input
                    type="number"
                    min={1}
                    max={16}
                    value={argonParallelism}
                    onChange={(e) => setArgonParallelism(Math.max(1, Math.min(16, Number(e.target.value) || 1)))}
                    className="w-full px-2.5 py-1.5 text-xs font-mono rounded-xl bg-white dark:bg-slate-900 border border-[var(--aw-border)] text-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-500">{L('输出长度', 'Hash Len')}</span>
                  <AsterSelect
                    compact
                    value={String(argonHashLen)}
                    onChange={(v) => setArgonHashLen(Number(v))}
                    className="w-full inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 text-xs font-mono rounded-xl bg-white dark:bg-slate-900 border border-[var(--aw-border)] hover:border-blue-500/40 text-slate-900 dark:text-white cursor-pointer"
                    options={[
                      { value: '16', label: '16 B' },
                      { value: '32', label: '32 B' },
                      { value: '64', label: '64 B' },
                    ]}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-500">{L('盐值长度', 'Salt Len')}</span>
                  <AsterSelect
                    compact
                    value={String(argonSaltLen)}
                    onChange={(v) => setArgonSaltLen(Number(v))}
                    className="w-full inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 text-xs font-mono rounded-xl bg-white dark:bg-slate-900 border border-[var(--aw-border)] hover:border-blue-500/40 text-slate-900 dark:text-white cursor-pointer"
                    options={[
                      { value: '16', label: '16 B' },
                      { value: '24', label: '24 B' },
                      { value: '32', label: '32 B' },
                    ]}
                  />
                </label>
              </div>
              {argonHash && (
                <div className="p-2.5 rounded-xl bg-white dark:bg-slate-950 border border-[var(--aw-border)] font-mono text-[11px] text-slate-700 dark:text-slate-200 break-all select-all">
                  {argonHash}
                </div>
              )}
              {hashError && <div role="alert" className="text-xs text-rose-500">{hashError}</div>}
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={hashBusy || !secret}
                  onClick={() => void computeArgon2(false)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-white dark:bg-slate-800 border border-[var(--aw-border)] text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-blue-500/40 disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${hashBusy ? 'animate-spin text-blue-500' : ''}`} />
                  {hashBusy ? L('计算中…', 'Hashing…') : argonHash ? L('重新加盐', 'Resalt') : L('生成哈希', 'Generate Hash')}
                </button>
                <button
                  type="button"
                  disabled={hashBusy || !secret}
                  onClick={() => {
                    if (argonHash) onCopy(argonHash, 'Argon2id PHC');
                    else void computeArgon2(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white disabled:opacity-50 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {L('复制 Argon2id 哈希', 'Copy Argon2id Hash')}
                </button>
              </div>
            </div>
          )}
        </div>

        {tab === 'password' && (
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
            <div className="pb-3.5 flex items-center gap-4">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300 shrink-0">
                {L('长度', 'Length')}
              </span>
              <input
                type="range"
                min={5}
                max={64}
                value={length}
                onChange={(e) => setLength(Number(e.target.value))}
                className="flex-1 accent-blue-600 cursor-pointer"
              />
              <span className="w-8 text-right font-mono text-xs font-bold text-slate-900 dark:text-white">
                {length}
              </span>
            </div>
            {(
              [
                ['A-Z', uppercase, setUppercase],
                ['a-z', lowercase, setLowercase],
                ['0-9', numbers, setNumbers],
                ['!@#$%^&*', symbols, setSymbols],
              ] as const
            ).map(([lbl, val, setter]) => (
              <label key={lbl} className="py-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
                <span>{lbl}</span>
                <input
                  type="checkbox"
                  checked={val}
                  onChange={(e) => setter(e.target.checked)}
                  className="accent-blue-600 w-4 h-4"
                />
              </label>
            ))}
            <div className="py-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200">
              <span>{L('数字最少个数', 'Min numbers')}</span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  disabled={minNumbers <= 1}
                  onClick={() => setMinNumbers((n) => Math.max(1, n - 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  −
                </button>
                <span className="w-5 text-center font-mono font-bold">{minNumbers}</span>
                <button
                  type="button"
                  disabled={minNumbers >= 9}
                  onClick={() => setMinNumbers((n) => Math.min(9, n + 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  +
                </button>
              </div>
            </div>
            <div className="py-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200">
              <span>{L('特殊字符最少个数', 'Min symbols')}</span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  disabled={minSymbols <= 1}
                  onClick={() => setMinSymbols((n) => Math.max(1, n - 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  −
                </button>
                <span className="w-5 text-center font-mono font-bold">{minSymbols}</span>
                <button
                  type="button"
                  disabled={minSymbols >= 9}
                  onClick={() => setMinSymbols((n) => Math.min(9, n + 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  +
                </button>
              </div>
            </div>
            <label className="pt-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
              <span>{L('避免易混淆的字符 (I, l, 1, O, 0)', 'Avoid ambiguous chars')}</span>
              <input
                type="checkbox"
                checked={avoidAmbiguous}
                onChange={(e) => setAvoidAmbiguous(e.target.checked)}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
          </div>
        )}

        {tab === 'passphrase' && (
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] divide-y divide-[var(--aw-border)]">
            <div className="pb-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200">
              <span>{L('单词个数', 'Number of words')}</span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  disabled={wordCount <= 4}
                  onClick={() => setWordCount((n) => Math.max(4, n - 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  −
                </button>
                <span className="w-6 text-center font-mono font-bold">{wordCount}</span>
                <button
                  type="button"
                  disabled={wordCount >= 20}
                  onClick={() => setWordCount((n) => Math.min(20, n + 1))}
                  className="w-7 h-7 rounded-full bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 font-bold cursor-pointer"
                >
                  +
                </button>
              </div>
            </div>
            <div className="py-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200">
              <span>{L('单词分隔符', 'Word separator')}</span>
              <input
                type="text"
                maxLength={1}
                value={separator}
                onChange={(e) => setSeparator(e.target.value)}
                className="w-16 px-2.5 py-1 text-center font-mono rounded-lg bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white"
              />
            </div>
            <label className="py-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
              <span>{L('首字母大写', 'Capitalize')}</span>
              <input
                type="checkbox"
                checked={capitalize}
                onChange={(e) => setCapitalize(e.target.checked)}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <label className="pt-3 flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
              <span>{L('包含数字', 'Include number')}</span>
              <input
                type="checkbox"
                checked={includeNumber}
                onChange={(e) => setIncludeNumber(e.target.checked)}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
          </div>
        )}

        {tab === 'username' && (
          <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
            <div className="flex items-center justify-between gap-4">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                {L('用户名类型', 'Username Type')}
              </span>
              <AsterSelect
                value={userMode}
                onChange={setUserMode}
                options={[
                  { value: 'plus', label: L('附加地址电子邮箱', 'Plus-addressed email') },
                  { value: 'catchall', label: L('全收电子邮箱', 'Catch-all email') },
                  { value: 'word', label: L('随机词', 'Random word') },
                  { value: 'simplelogin', label: 'SimpleLogin' },
                  { value: 'anonaddy', label: 'addy.io' },
                  { value: 'duckduckgo', label: 'DuckDuckGo' },
                  { value: 'fastmail', label: 'Fastmail' },
                ]}
              />
            </div>

            {userMode === 'plus' && (
              <input
                value={baseEmail}
                onChange={(e) => setBaseEmail(e.target.value)}
                placeholder={L('电子邮箱（必填，例如 you@gmail.com）', 'Email (required, e.g. you@gmail.com)')}
                className={inputCls}
              />
            )}
            {userMode === 'catchall' && (
              <input
                value={catchallDomain}
                onChange={(e) => setCatchallDomain(e.target.value)}
                placeholder={L('域名（必填，例如 example.com）', 'Domain (required, e.g. example.com)')}
                className={inputCls}
              />
            )}
            {userMode === 'word' && (
              <div className="space-y-2.5 pt-1">
                <label className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-200 cursor-pointer">
                  <span>{L('首字母大写', 'Capitalize')}</span>
                  <input type="checkbox" checked={userCap} onChange={(e) => setUserCap(e.target.checked)} className="accent-blue-600 w-4 h-4" />
                </label>
                <label className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-200 cursor-pointer">
                  <span>{L('包含数字', 'Include number')}</span>
                  <input type="checkbox" checked={userNum} onChange={(e) => setUserNum(e.target.checked)} className="accent-blue-600 w-4 h-4" />
                </label>
              </div>
            )}
            {['simplelogin', 'anonaddy', 'duckduckgo', 'fastmail'].includes(userMode) && (
              <input
                type="password"
                value={aliasApiKey}
                onChange={(e) => setAliasApiKey(e.target.value)}
                placeholder={`${L('输入 API Key / Token', 'Enter API Key / Token')} (${userMode})`}
                className={inputCls}
              />
            )}
            {userMode === 'anonaddy' && (
              <input
                value={aliasDomain}
                onChange={(e) => setAliasDomain(e.target.value)}
                placeholder={L('addy.io 别名域名（例如 user.anonaddy.com）', 'addy.io alias domain (e.g. user.anonaddy.com)')}
                className={inputCls}
              />
            )}
            {userMode !== 'word' && (
              <input
                value={website}
                onChange={(e) => setWebsite(e.target.value)}
                placeholder={L('目标网站名称（选填）', 'Website hint (optional)')}
                className={inputCls}
              />
            )}
          </div>
        )}

        {tab !== 'username' && history.length > 0 && (
          <div className="p-4 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2">
            <div className="text-xs font-semibold text-slate-500">
              {L('本次会话生成历史（锁定即清空）', 'Session History (cleared on lock)')}
            </div>
            <div className="space-y-1.5">
              {history.slice(0, 5).map((h, i) => (
                <div
                  key={i}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] flex items-center justify-between gap-2 text-xs"
                >
                  <ColoredPassword value={h} className="truncate" />
                  <button
                    onClick={() => onCopy(h, L('历史生成密码', 'Previous password'))}
                    className="text-blue-600 dark:text-blue-400 hover:underline shrink-0 cursor-pointer"
                  >
                    {L('复制', 'Copy')}
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </motion.div>
  );
};

// =============================================================================
// 4. SETTINGS STUDIO (Biometric/PIN, Tray/Hotkey, SSH Agent, Chrome Pairing, Export/Import, Security Architecture)
// =============================================================================

export const SettingsStudio: React.FC<{
  snapshot: VaultSnapshot;
  themePref: ThemePreference;
  clipboardClearSecs: number;
  autoLockMins: number;
  showFavicons?: boolean;
  updateState?: DesktopUpdateState | null;
  onOpenUpdateModal?: () => void;
  onChangeTheme: (pref: ThemePreference) => void;
  onChangeClipboardSecs: (s: number) => void;
  onChangeAutoLockMins: (m: number) => void;
  onChangeShowFavicons?: (enabled: boolean) => void;
  onSnapshotUpdate: (snap: VaultSnapshot) => void;
  onLock: () => void;
  onLogout: () => void;
  onCopy: (val: string, label: string) => void;
  onToast: (msg: string) => void;
}> = ({
  snapshot,
  themePref,
  clipboardClearSecs,
  autoLockMins,
  showFavicons = false,
  updateState,
  onOpenUpdateModal,
  onChangeTheme,
  onChangeClipboardSecs,
  onChangeAutoLockMins,
  onChangeShowFavicons,
  onSnapshotUpdate,
  onLock,
  onLogout,
  onCopy,
  onToast,
}) => {
  const { languagePref, setLanguagePref, L, t } = useI18n();
  const [bioAvail, setBioAvail] = useState<BiometricAvailability | null>(null);
  const [versionInfo, setVersionInfo] = useState<DesktopVersionInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [cliStatus, setCliStatus] = useState<{
    available: boolean;
    binaryPath: string;
    installedInPath: boolean;
    installTarget: string;
    platform: string;
  } | null>(null);
  const [cliBusy, setCliBusy] = useState(false);
  const [shellPrefs, setShellPrefs] = useState<AppShellPrefs>({
    autoLaunch: true,
    closeToTray: true,
    lockOnSleep: true,
    hardwareAcceleration: true,
    globalHotkey: 'CommandOrControl+Shift+Space',
    showFavicons: false,
  });
  const [gpuChanged, setGpuChanged] = useState(false);
  const [pinDraft, setPinDraft] = useState('');
  const [extIdDraft, setExtIdDraft] = useState('');
  const [showExportModal, setShowExportModal] = useState(false);
  const [exportFormat, setExportFormat] = useState<'encrypted_json' | 'json' | 'csv' | '1pux' | '1password_csv' | 'chrome_csv'>('encrypted_json');
  const [exportPwd, setExportPwd] = useState('');
  const [exportMasterPwd, setExportMasterPwd] = useState('');
  const [exportMasterErr, setExportMasterErr] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [importPwd, setImportPwd] = useState('');
  const [confirmAction, setConfirmAction] = useState<'clear2fa' | 'logout' | null>(null);
  type SettingsSection = 'account' | 'general' | 'security' | 'integrations' | 'data' | 'about';
  const [activeSection, setActiveSection] = useState<SettingsSection>('account');

  useEffect(() => {
    setShowExportModal(false);
    setExportPwd('');
    setExportMasterPwd('');
    setExportMasterErr(null);
    setImportPwd('');
    setPinDraft('');
    setConfirmAction(null);
  }, [snapshot.accountId, snapshot.status]);

  useEffect(() => {
    window.asterwarden
      .invoke<BiometricAvailability>('biometric_status')
      .then(setBioAvail)
      .catch(() => {});
    window.asterwarden
      .getAppPrefs()
      .then(setShellPrefs)
      .catch(() => {});
    window.asterwarden
      .getCliStatus?.()
      .then(setCliStatus)
      .catch(() => {});
    window.asterwarden
      .getVersionInfo?.()
      .then(setVersionInfo)
      .catch(() => {});
  }, []);

  const handleManualCheckUpdates = async () => {
    if (checkingUpdate || !window.asterwarden.checkForUpdates) return;
    setCheckingUpdate(true);
    try {
      const st = await window.asterwarden.checkForUpdates();
      if (st.error) {
        onToast(`${L('检查更新失败', 'Update check failed')}: ${st.error}`);
      } else if (st.hasUpdate) {
        onOpenUpdateModal?.();
      } else {
        onToast(`${L('当前已是最新版本', 'You are up to date')} (v${st.currentVersion})`);
      }
    } catch (err) {
      onToast(String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const toggleCliInstall = async () => {
    if (cliBusy || !window.asterwarden.installCli || !window.asterwarden.uninstallCli) return;
    setCliBusy(true);
    try {
      const installing = !cliStatus?.installedInPath;
      const res = installing
        ? await window.asterwarden.installCli()
        : await window.asterwarden.uninstallCli();
      if (res.status) setCliStatus(res.status);
      if (!res.ok) {
        onToast(res.error || L('aw CLI 配置失败', 'Failed to configure aw CLI'));
      } else if (installing) {
        onToast(
          res.status.platform === 'win32'
            ? L('已将 aw 加入用户 PATH，新开终端即可运行 aw status', 'Added aw to User PATH. Open a new terminal and run aw status.')
            : `${L('已安装 aw 命令至', 'Installed aw CLI at')} ${res.status.installTarget}`,
        );
      } else {
        onToast(L('已从终端 PATH 移除 aw 命令', 'Removed aw CLI from PATH'));
      }
    } catch (err) {
      onToast(String(err));
    } finally {
      setCliBusy(false);
    }
  };

  const updateShellPref = async (patch: Partial<AppShellPrefs>) => {
    const next = { ...shellPrefs, ...patch };
    setShellPrefs(next);
    const res = await window.asterwarden.setAppPrefs(patch);
    if (!res.ok) {
      onToast(res.error || L('设置保存失败', 'Failed to save settings'));
    } else {
      onToast(L('系统集成设置已生效', 'System settings updated'));
    }
  };

  const toggleBiometric = async () => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>(
        snapshot.biometricEnabled ? 'disable_biometric' : 'enable_biometric',
      );
      onSnapshotUpdate(snap);
      onToast(
        snapshot.biometricEnabled
          ? L('已关闭生物识别解锁', 'Biometric unlock disabled')
          : L('已启用生物识别解锁', 'Biometric unlock enabled'),
      );
    } catch (e) {
      onToast(String(e));
    }
  };

  const handleSavePin = async () => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('enable_pin', { pin: pinDraft });
      setPinDraft('');
      onSnapshotUpdate(snap);
      onToast(L('已启用本地 Argon2id PIN 码解锁', 'Local Argon2id PIN unlock enabled'));
    } catch (e) {
      onToast(String(e));
    }
  };

  const handleDisablePin = async () => {
    const snap = await window.asterwarden.invoke<VaultSnapshot>('disable_pin');
    onSnapshotUpdate(snap);
    onToast(L('已移除本地 PIN 码', 'Local PIN removed'));
  };

  const toggleSshAgent = async () => {
    const next = !snapshot.sshAgent.enabled;
    try {
      await window.asterwarden.invoke('set_ssh_agent', { enabled: next });
      const snap = await window.asterwarden.invoke<VaultSnapshot>('get_snapshot');
      onSnapshotUpdate(snap);
      onToast(
        next
          ? L('已启动内置 SSH Agent 签名服务', 'Built-in SSH Agent started')
          : L('已停止 SSH Agent 服务', 'SSH Agent stopped'),
      );
    } catch (e) {
      onToast(String(e));
    }
  };

  const handleInstallNativeMessaging = async () => {
    try {
      const res = await window.asterwarden.invoke<{ manifestPath: string }>(
        'install_native_messaging',
        { extensionId: extIdDraft },
      );
      onToast(`${L('浏览器 Native Messaging 配对成功！', 'Browser Native Messaging paired!')} (${res.manifestPath})`);
    } catch (e) {
      onToast(String(e));
    }
  };

  const closeExportModal = () => {
    setShowExportModal(false);
    setExportPwd('');
    setExportMasterPwd('');
    setExportMasterErr(null);
  };

  const handleExport = async (
    format: 'json' | 'csv' | 'encrypted_json' | '1pux' | '1password_csv' | 'chrome_csv',
  ) => {
    if (exportBusy) return;
    if (!exportMasterPwd) {
      setExportMasterErr(L('请输入主密码', 'Please enter your master password'));
      return;
    }
    if (format === 'encrypted_json' && exportPwd.length < 4) {
      onToast(L('请设置至少 4 位加密导出密码', 'Please set an export password (4+ chars)'));
      return;
    }
    setExportBusy(true);
    setExportMasterErr(null);
    try {
      await window.asterwarden.invoke('verify_master_password', {
        password: exportMasterPwd,
      });
    } catch (e) {
      setExportMasterErr(e instanceof Error ? e.message : L('主密码错误', 'Invalid master password'));
      setExportBusy(false);
      return;
    }
    const defaultName =
      format === 'encrypted_json'
        ? 'asterwarden-export.encrypted.json'
        : format === 'json'
          ? 'asterwarden-export.json'
          : format === '1pux'
            ? 'asterwarden-1password.1pux'
            : format === '1password_csv'
              ? 'asterwarden-1password.csv'
              : format === 'chrome_csv'
                ? 'asterwarden-chrome.csv'
                : 'asterwarden-bitwarden.csv';
    try {
      const savePath = await window.asterwarden.pickSaveFile({
        title: L('选择密码库导出路径', 'Choose Vault Export Location'),
        defaultPath: defaultName,
      });
      if (!savePath) return;
      const res = await window.asterwarden.invoke<{ path: string; count: number }>('export_vault', {
        format,
        password: exportPwd,
        masterPassword: exportMasterPwd,
        savePath,
      });
      setExportPwd('');
      setExportMasterPwd('');
      setExportMasterErr(null);
      setShowExportModal(false);
      onToast(`${L('已导出项目', 'Exported items')}: ${res.count} -> ${res.path}`);
    } catch (e) {
      onToast(`${L('导出失败', 'Export failed')}: ${e}`);
    } finally {
      setExportBusy(false);
    }
  };

  const handleImport = async () => {
    const filePath = await window.asterwarden.pickFile({
      title: L('选择 Bitwarden JSON（明文或密码加密）', 'Select Bitwarden JSON (Plain or Encrypted)'),
      filters: [{ name: 'Bitwarden JSON', extensions: ['json'] }],
    });
    if (!filePath) return;
    try {
      const res = await window.asterwarden.invoke<{
        ok?: boolean;
        imported: number;
        failed?: number;
        unconfirmed?: number;
        total?: number;
        errors?: Array<{ index: number; status: string; reason: string }>;
        snapshot: VaultSnapshot;
      }>('import_vault', { filePath, password: importPwd || null });
      setImportPwd('');
      onSnapshotUpdate(res.snapshot);
      const failed = res.failed ?? 0;
      const unconfirmed = res.unconfirmed ?? 0;
      if (failed > 0 || unconfirmed > 0) {
        onToast(
          `${L('导入完成', 'Import finished')}: ${res.imported} · ${L('失败', 'Failed')}: ${failed} · ${L('待确认', 'Unconfirmed')}: ${unconfirmed}`,
        );
      } else {
        onToast(`${L('已本地导入项目并加入后台同步队列', 'Imported items locally and queued for sync')}: ${res.imported}`);
      }
    } catch (e) {
      onToast(`${L('导入失败', 'Import failed')}: ${e}`);
    }
  };

  const pillBtn = (active: boolean) =>
    `px-3 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
      active
        ? 'bg-blue-600 text-white shadow-sm'
        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
    }`;

  const sections: Array<{
    id: SettingsSection;
    label: string;
    subtitle: string;
    icon: React.FC<{ className?: string }>;
    badgeDot?: boolean;
  }> = [
    {
      id: 'account',
      label: L('账号', 'Account'),
      subtitle: L('当前账号、服务器信息与会话操作', 'Current account, server info & session actions'),
      icon: User,
    },
    {
      id: 'general',
      label: L('通用', 'General'),
      subtitle: L('界面语言、外观主题、系统托盘与提示音', 'Display language, theme, system tray & chimes'),
      icon: SlidersHorizontal,
    },
    {
      id: 'security',
      label: L('安全与解锁', 'Security & Unlock'),
      subtitle: L('生物识别、PIN 码、自动锁定与剪贴板安全', 'Biometrics, PIN, auto-lock & clipboard protection'),
      icon: Fingerprint,
    },
    {
      id: 'integrations',
      label: L('集成与开发', 'Integrations'),
      subtitle: L('浏览器插件联动、内置 SSH Agent 与命令行工具', 'Browser extension pairing, SSH Agent & aw CLI'),
      icon: Terminal,
    },
    {
      id: 'data',
      label: L('数据与备份', 'Data & Backup'),
      subtitle: L('加密备份导出与多格式密码库导入', 'Encrypted backup export & multi-format vault import'),
      icon: Database,
    },
    {
      id: 'about',
      label: L('关于', 'About'),
      subtitle: L('版本更新与零知识独立进程安全架构', 'Software updates & zero-knowledge security architecture'),
      icon: Info,
      badgeDot: Boolean(updateState?.hasUpdate),
    },
  ];
  const currentSection = sections.find((s) => s.id === activeSection) || sections[0];
  const CurrentSectionIcon = currentSection.icon;

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18 }}
      className="flex-1 h-full flex overflow-hidden bg-[var(--aw-detail)]"
    >
      {/* Left 2nd-Level Settings Sub-Navigation */}
      <nav className="w-52 shrink-0 h-full border-r border-[var(--aw-border)] bg-[var(--aw-list)]/70 p-4 flex flex-col">
        <div className="flex items-center gap-2.5 px-2.5 pt-1 pb-4 mb-2 border-b border-[var(--aw-border)]/70">
          <div className="w-8 h-8 rounded-xl bg-blue-600/12 flex items-center justify-center shrink-0">
            <Settings className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-bold text-slate-900 dark:text-white truncate">{t('settings')}</h2>
          </div>
        </div>
        <div className="space-y-1 flex-1 overflow-y-auto">
          {sections.map((sec) => {
            const Icon = sec.icon;
            const active = activeSection === sec.id;
            return (
              <button
                key={sec.id}
                type="button"
                onClick={() => setActiveSection(sec.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium transition cursor-pointer text-left ${
                  active
                    ? 'bg-blue-600/12 text-blue-600 dark:text-blue-400 font-semibold'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate flex-1">{sec.label}</span>
                {sec.badgeDot && (
                  <span className="w-2 h-2 rounded-full bg-rose-500 shrink-0" />
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Right Settings Content Pane */}
      <div className="flex-1 h-full overflow-y-auto p-8">
        <div className="max-w-2xl mx-auto space-y-5 pb-12">
          <div className="flex items-center gap-3.5">
            <div className="w-10 h-10 rounded-2xl bg-blue-600/12 flex items-center justify-center shrink-0">
              <CurrentSectionIcon className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {currentSection.label}
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {currentSection.subtitle}
              </p>
            </div>
          </div>

          {/* 1. ACCOUNT SECTION */}
          {activeSection === 'account' && (
            <>
              {snapshot.account && (() => {
                const acc = snapshot.account;
                const srvLabel =
                  acc.server.preset === 'us'
                    ? 'Bitwarden Cloud (US)'
                    : acc.server.preset === 'eu'
                      ? 'Bitwarden Cloud (EU)'
                      : acc.server.baseUrl || L('自托管服务器', 'Self-Hosted');
                const srvVer = snapshot.serverVersion || acc.serverVersion || L('未知', 'Unknown');
                const encVer = snapshot.encryptionVersion === 2 || snapshot.readOnly ? 2 : 1;
                const lastSyncText = acc.lastSync
                  ? new Date(acc.lastSync > 1_000_000_000_000 ? acc.lastSync : acc.lastSync * 1000).toLocaleString()
                  : '—';
                return (
                  <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3">
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-blue-700 text-white font-bold flex items-center justify-center shadow-xs shrink-0">
                        {(acc.name || acc.email).slice(0, 1).toUpperCase()}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-sm font-bold text-slate-900 dark:text-white truncate">
                          {acc.name || acc.email}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {acc.email}
                        </div>
                      </div>
                    </div>
                    <div className="pt-3 border-t border-[var(--aw-border)] space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-slate-500">{L('服务器', 'Server')}</span>
                        <span className="font-medium text-slate-800 dark:text-slate-200 truncate">{srvLabel}</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-slate-500">{L('服务器版本', 'Server Version')}</span>
                        <span className="font-medium font-mono text-[11.5px] text-slate-800 dark:text-slate-200">{srvVer}</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-slate-500">{L('加密版本', 'Encryption Version')}</span>
                        <span className={`font-semibold ${encVer === 2 ? 'text-blue-600 dark:text-blue-400' : 'text-slate-800 dark:text-slate-200'}`}>
                          {encVer === 2
                            ? L('版本 2 (XAES-256-GCM)', 'Version 2 (XAES-256-GCM)')
                            : L('版本 1 (AES-256-CBC)', 'Version 1 (AES-256-CBC)')}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-slate-500">{L('上次同步', 'Last Sync')}</span>
                        <span className="text-slate-600 dark:text-slate-300">{lastSyncText}</span>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {snapshot.readOnly && snapshot.account && (() => {
                const url = webVaultAddress(snapshot.account.server.preset, snapshot.account.server.baseUrl ?? '');
                if (!url) return null;
                return (
                  <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] flex items-center justify-between gap-4">
                    <div>
                      <div className="text-sm font-bold text-slate-900 dark:text-white">
                        {L('网页保险库', 'Web Vault')}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {L(
                          '加密附件与账号加密版本迁移可在服务器网页保险库中管理。',
                          'Use the web vault for encrypted attachments or account encryption migration.',
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void window.asterwarden.openExternal(url)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 shrink-0 cursor-pointer"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      {L('打开网页保险库', 'Open Web Vault')}
                    </button>
                  </div>
                );
              })()}

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] flex flex-wrap items-center justify-between gap-2">
                <button
                  onClick={() => setConfirmAction('clear2fa')}
                  className={DANGER_BTN_CLS}
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  {L('清除本机 2FA 记住令牌', 'Clear Remembered 2FA')}
                </button>
                <div className="flex items-center gap-2">
                  <button
                    onClick={onLock}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    {t('lockNow')} ({MOD_SHORT} + L)
                  </button>
                  <button
                    onClick={() => setConfirmAction('logout')}
                    className={DANGER_BTN_CLS}
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    {t('logoutAccount')}
                  </button>
                </div>
              </div>
            </>
          )}

          {/* 2. GENERAL SECTION */}
          {activeSection === 'general' && (
            <>
              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
                <div className="text-sm font-bold text-slate-900 dark:text-white">
                  {L('语言与外观', 'Language & Appearance')}
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-xs text-slate-500">
                    {L('界面语言', 'Display Language')}
                  </span>
                  <AsterSelect
                    value={languagePref}
                    onChange={(v) => void setLanguagePref(v as LanguagePreference)}
                    options={getLanguageOptions(t('languageAuto'))}
                  />
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-xs text-slate-500">
                    {L('外观主题', 'Theme')}
                  </span>
                  <AsterSelect
                    value={themePref}
                    onChange={(v) => onChangeTheme(v as ThemePreference)}
                    options={[
                      { value: 'system', label: t('themeSystem') },
                      { value: 'dark', label: t('themeDark') },
                      { value: 'light', label: t('themeLight') },
                    ]}
                  />
                </div>
                <label className="flex items-center justify-between gap-4 pt-2 border-t border-[var(--aw-border)]/70 cursor-pointer">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      {L('显示网站图标 (Favicon)', 'Show Website Favicons')}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {L(
                        '默认关闭以保护隐私；开启后仅通过独立引擎代理获取公网域名图标（自动跳过内网与演示条目）',
                        'Off by default for privacy. When enabled, fetches public-domain icons via the isolated engine only',
                      )}
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={Boolean(showFavicons)}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setShellPrefs((prev) => ({ ...prev, showFavicons: next }));
                      onChangeShowFavicons?.(next);
                    }}
                    className="accent-blue-600 w-4 h-4 shrink-0"
                  />
                </label>
              </div>

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
                <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <Keyboard className="w-4 h-4 text-blue-500" />
                  <span>{L('系统托盘、快捷键与提示音', 'System Tray, Shortcuts & Chimes')}</span>
                </div>
                {[
                  [L('关闭主窗口时最小化到系统托盘常驻', 'Minimize to system tray when closing window'), 'closeToTray'],
                  [L('开机静默启动到系统托盘（不弹出主窗口）', 'Launch silently in system tray at login'), 'autoLaunch'],
                  [L('开启 GPU 硬件加速（重启后生效）', 'Enable GPU hardware acceleration (requires restart)'), 'hardwareAcceleration'],
                ].map(([label, key]) => (
                  <label key={key} className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <span>{label}</span>
                    <input
                      type="checkbox"
                      checked={Boolean(shellPrefs[key as keyof AppShellPrefs])}
                      onChange={(e) => {
                        if (key === 'hardwareAcceleration') setGpuChanged(true);
                        void updateShellPref({ [key]: e.target.checked });
                      }}
                      className="accent-blue-600 w-4 h-4"
                    />
                  </label>
                ))}
                {gpuChanged && (
                  <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-blue-500/10 border border-blue-500/25 text-xs text-blue-600 dark:text-blue-400">
                    <span>{L('GPU 硬件加速设置已保存，重启桌面端后生效', 'GPU setting saved. Restart to apply.')}</span>
                    <button
                      type="button"
                      onClick={() => void window.asterwarden.relaunchApp()}
                      className="px-2.5 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold shrink-0 cursor-pointer"
                    >
                      {L('立即重启', 'Restart Now')}
                    </button>
                  </div>
                )}
                <div className="flex items-center justify-between pt-1">
                  <span className="text-xs text-slate-500">{L('全局 Quick Access 浮窗热键', 'Global Quick Access Shortcut')}</span>
                  <kbd className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-[var(--aw-border)] font-mono text-xs text-slate-700 dark:text-slate-200">
                    {formatShortcut(shellPrefs.globalHotkey)}
                  </kbd>
                </div>
                <div className="flex items-center justify-between gap-3 pt-2 border-t border-[var(--aw-border)]/70">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      {L('审批弹窗提示音（SSH 签名 / 设备登录）', 'Approval Prompt Chime (SSH / Device Login)')}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {L('已解锁状态下弹出授权窗时播放轻柔提示音', 'Plays a subtle chime when an approval prompt appears while unlocked')}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <div className="w-36">
                      <AsterSelect
                        value={shellPrefs.approvalSound || 'soft_chime'}
                        onChange={(v) => {
                          const preset = v as ApprovalSoundPreset;
                          void updateShellPref({ approvalSound: preset });
                          if (preset !== 'off') playApprovalSound(preset);
                        }}
                        options={[
                          { value: 'soft_chime', label: L('轻柔铃音（默认）', 'Soft Chime') },
                          { value: 'water_drop', label: L('水滴轻响', 'Water Drop') },
                          { value: 'subtle_tap', label: L('微弱轻点', 'Subtle Tap') },
                          { value: 'off', label: L('静音关闭', 'Silent (Off)') },
                        ]}
                      />
                    </div>
                    <button
                      type="button"
                      disabled={(shellPrefs.approvalSound || 'soft_chime') === 'off'}
                      onClick={() => playApprovalSound(shellPrefs.approvalSound || 'soft_chime')}
                      title={L('试听提示音', 'Preview chime')}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <Volume2 className="w-3.5 h-3.5" />
                      {L('试听', 'Test')}
                    </button>
                  </div>
                </div>
              </div>
            </>
          )}

          {/* 3. SECURITY & UNLOCK SECTION */}
          {activeSection === 'security' && (
            <>
              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
                <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <Fingerprint className="w-4 h-4 text-blue-500" />
                  <span>{L('生物识别与 PIN 码快速解锁', 'Biometric & PIN Quick Unlock')}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      {`${bioAvail?.label || 'Windows Hello'} · ${L('生物识别解锁（系统用户绑定）', 'Biometric Unlock (OS user-bound)')}`}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {bioAvail?.available
                        ? L(
                            '硬件生物识别已就绪，可用于桌面端及 Chrome 插件免密解锁',
                            'Hardware biometrics ready for desktop & Chrome extension unlock',
                          )
                        : bioAvail?.reason || L('正在检测硬件状态...', 'Checking hardware...')}
                    </div>
                  </div>
                  <button
                    onClick={toggleBiometric}
                    disabled={!bioAvail?.available && !snapshot.biometricEnabled}
                    className={pillBtn(snapshot.biometricEnabled)}
                  >
                    {snapshot.biometricEnabled
                      ? L('已启用（点击关闭）', 'Enabled (Disable)')
                      : L('启用生物识别', 'Enable')}
                  </button>
                </div>

                <div className="pt-3 border-t border-[var(--aw-border)] flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 flex-1">
                    <KeyRound className="w-4 h-4 text-slate-400 shrink-0" />
                    <input
                      type="password"
                      value={pinDraft}
                      onChange={(e) => setPinDraft(e.target.value)}
                      placeholder={
                        snapshot.pinEnabled
                          ? L('输入新 PIN 码以更新（至少 4 位）', 'Enter new PIN (min 4 chars)')
                          : L('设置本地 PIN 码（Argon2id 加密保护）', 'Set local PIN (Argon2id protected)')
                      }
                      className="flex-1 px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white"
                    />
                  </div>
                  <button
                    onClick={handleSavePin}
                    disabled={pinDraft.trim().length < 4}
                    className="px-3 py-1.5 rounded-xl bg-blue-600 text-white text-xs font-semibold disabled:opacity-40 cursor-pointer"
                  >
                    {L('保存 PIN', 'Save PIN')}
                  </button>
                  {snapshot.pinEnabled && (
                    <button
                      onClick={handleDisablePin}
                      className="px-3 py-1.5 rounded-xl bg-rose-500/12 text-rose-500 text-xs font-medium cursor-pointer"
                    >
                      {L('清除', 'Clear')}
                    </button>
                  )}
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3.5">
                <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <Lock className="w-4 h-4 text-blue-500" />
                  <span>{L('自动锁定与剪贴板保护', 'Auto-Lock & Clipboard Protection')}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-xs text-slate-500">{L('空闲自动锁定', 'Auto-Lock Timeout')}</span>
                  <AsterSelect
                    value={String(autoLockMins)}
                    onChange={(v) => onChangeAutoLockMins(Number(v))}
                    options={[
                      { value: '-1', label: L('立即（关闭窗口时）', 'Immediately (on close)') },
                      { value: '5', label: L('5 分钟', '5 min') },
                      { value: '15', label: L('15 分钟', '15 min') },
                      { value: '30', label: L('30 分钟', '30 min') },
                      { value: '60', label: L('1 小时', '1 hour') },
                      { value: '120', label: L('2 小时', '2 hours') },
                      { value: '240', label: L('4 小时', '4 hours') },
                      { value: '0', label: L('永不按时间锁定', 'Never (no timer)') },
                    ]}
                  />
                </div>
                <label className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <span>
                    {IS_MAC
                      ? L('系统锁屏或休眠时自动清零锁定', 'Auto-lock on screen lock or sleep')
                      : L('系统锁屏 (Win + L) 或休眠时自动清零锁定', 'Auto-lock on screen lock (Win + L) or sleep')}
                  </span>
                  <input
                    type="checkbox"
                    checked={Boolean(shellPrefs.lockOnSleep)}
                    onChange={(e) => void updateShellPref({ lockOnSleep: e.target.checked })}
                    className="accent-blue-600 w-4 h-4"
                  />
                </label>
                {autoLockMins === 0 && !shellPrefs.lockOnSleep && (
                  <div className="flex items-start gap-2 px-3 py-2.5 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-500" />
                    <span>
                      {L(
                        '已同时关闭定时锁定与系统锁屏锁定，密码库将保持解锁直至手动锁定或退出应用。',
                        'Both idle timer and OS lock-screen auto-lock are disabled. Your vault will stay unlocked until you lock or quit manually.',
                      )}
                    </span>
                  </div>
                )}
                <div className="flex items-center justify-between gap-4 pt-2 border-t border-[var(--aw-border)]/70">
                  <span className="text-xs text-slate-500">{L('剪贴板自动清空', 'Clear Clipboard After')}</span>
                  <AsterSelect
                    value={String(clipboardClearSecs)}
                    onChange={(v) => onChangeClipboardSecs(Number(v))}
                    options={[
                      { value: '15', label: L('15 秒', '15s') },
                      { value: '30', label: L('30 秒', '30s') },
                      { value: '60', label: L('60 秒', '60s') },
                      { value: '0', label: L('不清除', 'Never') },
                    ]}
                  />
                </div>
              </div>
            </>
          )}

          {/* 4. INTEGRATIONS & DEVELOPER SECTION */}
          {activeSection === 'integrations' && (
            <>
              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3">
                <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <Chrome className="w-4 h-4 text-blue-500" />
                  <span>
                    {window.asterwarden?.platform === 'linux'
                      ? L('浏览器插件联动 (Native Messaging)', 'Browser Extension Sync (Native Messaging)')
                      : L(
                          'Chrome / Brave / Edge 插件联动 (Native Messaging)',
                          'Chrome / Brave / Edge Extension Pairing (Native Messaging)',
                        )}
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {window.asterwarden?.platform === 'linux'
                    ? L(
                        '注册本地 Native Messaging 宿主后，Chrome / Brave / Chromium / Edge 扩展可与桌面端同步账号与锁定状态。（提示：Linux 下 Snap / Flatpak 沙箱版浏览器会拦截本地通信，建议使用官方 .deb / APT 版浏览器。）',
                        'Registers the local Native Messaging host so Chrome / Brave / Chromium / Edge extensions sync account and lock state with Desktop. (Note: Snap / Flatpak sandboxed browsers block Native Messaging on Linux; use the official .deb / APT package.)',
                      )
                    : L(
                        '注册本地 Native Messaging 宿主后，Chrome / Brave / Edge 插件可与桌面端同步账号状态并调用系统生物识别解锁。',
                        'Registers the local Native Messaging host so Chrome / Brave / Edge extensions can sync account state and unlock via desktop biometrics.',
                      )}
                </p>
                <div className="flex gap-2">
                  <input
                    value={extIdDraft}
                    onChange={(e) => setExtIdDraft(e.target.value)}
                    placeholder={L('粘贴浏览器插件 ID（在扩展管理页面查看）', 'Paste Extension ID from browser extensions page')}
                    className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white font-mono"
                  />
                  <button
                    onClick={handleInstallNativeMessaging}
                    className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer shrink-0"
                  >
                    {L('一键配对注册', 'Pair Extension')}
                  </button>
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                    <Terminal className="w-4 h-4 text-amber-500" />
                    <span>{L('内置 OpenSSH Agent（弹窗确认签名）', 'Built-in OpenSSH Agent (Approval Prompt)')}</span>
                  </div>
                  <button onClick={toggleSshAgent} className={pillBtn(snapshot.sshAgent.enabled)}>
                    {snapshot.sshAgent.enabled ? L('运行中（点击停止）', 'Running (Stop)') : L('启用 SSH Agent', 'Enable SSH Agent')}
                  </button>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {L(
                    '开启后，密码库内所有已解锁的 SSH 密钥自动托管给 git / ssh；每次签名均由桌面端弹窗确认，私钥永不进剪贴板。',
                    'Serves unlocked SSH keys to git/ssh with desktop approval prompts on every sign request. Private keys never touch the clipboard.',
                  )}
                </p>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] flex items-center justify-between gap-2">
                  <code className="text-[11px] font-mono text-slate-700 dark:text-slate-300 truncate">
                    $env:SSH_AUTH_SOCK = "{snapshot.sshAgent.endpoint}"
                  </code>
                  <button
                    onClick={() =>
                      onCopy(`$env:SSH_AUTH_SOCK = "${snapshot.sshAgent.endpoint}"`, 'PowerShell SSH_AUTH_SOCK')
                    }
                    className="text-xs text-blue-600 dark:text-blue-400 font-medium shrink-0 cursor-pointer"
                  >
                    {L('复制命令', 'Copy')}
                  </button>
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                    <Terminal className="w-4 h-4 text-emerald-500" />
                    <span>{L('命令行工具 (aw CLI)', 'Command-Line Tool (aw CLI)')}</span>
                  </div>
                  <button
                    onClick={toggleCliInstall}
                    disabled={cliBusy || !cliStatus?.available}
                    className={`${pillBtn(Boolean(cliStatus?.installedInPath))} disabled:opacity-50 disabled:cursor-not-allowed`}
                  >
                    {cliBusy
                      ? L('处理中…', 'Working…')
                      : !cliStatus?.available
                        ? L('未检测到内置 aw', 'aw Binary Not Found')
                        : cliStatus.installedInPath
                          ? L('已加入 PATH（点击移除）', 'In PATH (Remove)')
                          : L('安装 aw 到终端 PATH', 'Install aw in PATH')}
                  </button>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {L(
                    '安装后可在任意终端直接运行 aw 命令，自动通过本地鉴权 IPC 复用桌面端已解锁状态（免重输主密码），支持 aw run 内存密钥注入与钱包生成。',
                    'Exposes the bundled aw CLI in your terminal PATH. Automatically reuses the unlocked desktop vault via authenticated local IPC with zero password re-entry.',
                  )}
                </p>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <code className="block text-[11px] font-mono text-slate-700 dark:text-slate-300 truncate">
                      aw status
                    </code>
                    {cliStatus?.installTarget && (
                      <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                        {cliStatus.installedInPath
                          ? `${L('PATH 目录 / 链接', 'PATH / Link')}: ${cliStatus.installTarget}`
                          : `${L('内置位置', 'Bundled at')}: ${cliStatus.binaryPath}`}
                      </div>
                    )}
                  </div>
                  <button
                    onClick={() => onCopy('aw status', 'aw status')}
                    className="text-xs text-blue-600 dark:text-blue-400 font-medium shrink-0 cursor-pointer"
                  >
                    {L('复制命令', 'Copy')}
                  </button>
                </div>
              </div>
            </>
          )}

          {/* 5. DATA & BACKUP SECTION */}
          {activeSection === 'data' && (
            <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-bold text-slate-900 dark:text-white">
                    {L('数据备份、导出与导入', 'Backup, Export & Import')}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {L(
                      '支持 Bitwarden 加密/明文 JSON、Bitwarden CSV、1Password (.1pux / CSV) 与 Chrome CSV',
                      'Supports Bitwarden Encrypted/Plain JSON, Bitwarden CSV, 1Password (.1pux / CSV) & Chrome CSV',
                    )}
                  </div>
                </div>
                <button
                  onClick={() => setShowExportModal(true)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer shrink-0"
                >
                  <Upload className="w-3.5 h-3.5" />
                  {L('导出密码库', 'Export Vault')}
                </button>
              </div>
              <div className="flex items-center gap-2 pt-3 border-t border-[var(--aw-border)]">
                <input
                  type="password"
                  value={importPwd}
                  onChange={(e) => setImportPwd(e.target.value)}
                  placeholder={L('若导入加密 JSON，请先填解密密码（明文留空）', 'Password if importing encrypted JSON (leave blank for plain)')}
                  className="flex-1 px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white"
                />
                <button
                  onClick={handleImport}
                  className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 cursor-pointer shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  {L('导入密码库', 'Import Vault')}
                </button>
              </div>
            </div>
          )}

          {/* 6. ABOUT SECTION */}
          {activeSection === 'about' && (
            <>
              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-3 text-xs">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                    <ShieldCheck className="w-4 h-4 text-blue-500" />
                    <span>{L('版本信息与软件更新', 'Version & Software Updates')}</span>
                  </div>
                  {updateState?.hasUpdate ? (
                    <button
                      onClick={() => onOpenUpdateModal?.()}
                      className="relative inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer shrink-0"
                    >
                      <span className="w-2 h-2 rounded-full bg-rose-400" />
                      {`${L('发现新版本', 'Update available')} v${updateState.latestVersion}`}
                    </button>
                  ) : (
                    <button
                      onClick={() => void handleManualCheckUpdates()}
                      disabled={checkingUpdate}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 cursor-pointer shrink-0 disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`} />
                      {checkingUpdate ? L('检查中…', 'Checking…') : L('检查更新', 'Check for Updates')}
                    </button>
                  )}
                </div>

                <div className="space-y-1">
                  {[
                    [
                      L('客户端版本', 'Client Version'),
                      `Desktop v${versionInfo?.appVersion || '1.1.0'}`,
                    ],
                    [
                      L('Rust 核心版本', 'Rust Core Version'),
                      `Core v${versionInfo?.coreVersion || '1.1.0'}`,
                    ],
                    [
                      L('服务端兼容版本', 'Server Compatibility'),
                      `${snapshot.serverVersion || L('未连接', 'Not connected')} · ${
                        snapshot.encryptionVersion === 2 || snapshot.readOnly ? 'V2' : 'V1'
                      } (${versionInfo?.protocolSupport || 'Bitwarden V1 & V2'})`,
                    ],
                  ].map(([k, v]) => (
                    <div
                      key={k}
                      className="flex items-start justify-between gap-4 py-1 border-b border-[var(--aw-border)]/60 last:border-0"
                    >
                      <span className="text-slate-400 shrink-0">{k}</span>
                      <span className="text-right text-slate-700 dark:text-slate-200 font-mono text-[11px] break-all">
                        {v}
                      </span>
                    </div>
                  ))}
                </div>

                <div className="flex items-center justify-between gap-4 pt-2 border-t border-[var(--aw-border)]/60">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      {L('自动检查新版本', 'Automatically check for updates')}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {L(
                        '仅匿名拉取静态版本清单并强制校验 SHA-256，不上传任何账号或设备数据',
                        'Anonymously fetches static version metadata and enforces SHA-256 verification before install',
                      )}
                    </div>
                  </div>
                  <button
                    onClick={() =>
                      void updateShellPref({ autoCheckUpdates: shellPrefs.autoCheckUpdates === false })
                    }
                    className={pillBtn(shellPrefs.autoCheckUpdates !== false)}
                  >
                    {shellPrefs.autoCheckUpdates !== false ? L('已开启', 'On') : L('已关闭', 'Off')}
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-2.5 pt-3 border-t border-[var(--aw-border)]/60">
                  <button
                    type="button"
                    onClick={() => void window.asterwarden.openExternal('https://www.asterwarden.com')}
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] hover:bg-slate-100 dark:hover:bg-slate-800/80 border border-[var(--aw-border)] text-left transition cursor-pointer"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Globe className="w-4 h-4 text-blue-500 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-800 dark:text-slate-100 truncate">
                          {L('官方网站', 'Official Website')}
                        </div>
                        <div className="text-[10.5px] text-slate-400 font-mono truncate">
                          asterwarden.com
                        </div>
                      </div>
                    </div>
                    <ExternalLink className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void window.asterwarden.openExternal('https://github.com/AsterWardenCom/asterwarden')
                    }
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] hover:bg-slate-100 dark:hover:bg-slate-800/80 border border-[var(--aw-border)] text-left transition cursor-pointer"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Terminal className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-800 dark:text-slate-100 truncate">
                          {L('GitHub 仓库', 'GitHub Repository')}
                        </div>
                        <div className="text-[10.5px] text-slate-400 font-mono truncate">
                          AsterWardenCom/asterwarden
                        </div>
                      </div>
                    </div>
                    <ExternalLink className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  </button>
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] space-y-2.5 text-xs">
                <div className="text-sm font-bold text-slate-900 dark:text-white mb-1">
                  {L('零知识本地存储与独立进程安全架构', 'Zero-Knowledge Storage & Process Isolation')}
                </div>
                {[
                  [
                    L('安全进程隔离', 'Process Isolation'),
                    L(
                      '独立原生 Rust 引擎进程 (asterwarden-engine)，密钥不进入 Electron / V8 堆',
                      'Isolated native Rust engine (asterwarden-engine); keys never enter Electron / V8 heap',
                    ),
                  ],
                  [L('本地数据库路径', 'Local Database'), snapshot.dbPath],
                  [
                    L('密文协议', 'Cipher Protocol'),
                    snapshot.encryptionVersion === 2 || snapshot.readOnly
                      ? L(
                          'Bitwarden V2 (XAES-256-GCM + COSE) · 100% 兼容官方与 Vaultwarden',
                          'Bitwarden V2 (XAES-256-GCM + COSE) · Full Bitwarden / Vaultwarden parity',
                        )
                      : L(
                          'Bitwarden Type 2 (AES-256-CBC + HMAC-SHA256) · 100% 兼容官方与 Vaultwarden',
                          'Bitwarden Type 2 (AES-256-CBC + HMAC-SHA256) · Full Bitwarden / Vaultwarden parity',
                        ),
                  ],
                  [
                    L('令牌 & 生物识别保护', 'Token & Biometric Key'),
                    L('Windows DPAPI (CryptProtectData) 绑定当前系统用户加密', 'OS user-bound key protection (DPAPI / Keychain)'),
                  ],
                  [
                    L('内存清零策略', 'Memory Zeroization'),
                    L(
                      'Rust 引擎使用 ZeroizeOnDrop 在锁定/休眠/锁屏时覆写清零密钥；Electron 渲染层受 V8 GC 约束，不保存主密钥',
                      'Rust engine enforces ZeroizeOnDrop on lock/sleep/screen-lock; Electron renderer is subject to V8 GC and holds no master keys',
                    ),
                  ],
                  [
                    L('实时推送同步', 'Real-Time Sync'),
                    snapshot.syncStatus.realtimeConnected
                      ? L('SignalR WebSocket 已实时连接', 'SignalR WebSocket connected')
                      : L('已启用后台乐观同步队列', 'Background optimistic sync queue active'),
                  ],
                ].map(([k, v]) => (
                  <div key={k} className="flex items-start justify-between gap-4 py-1 border-b border-[var(--aw-border)]/60 last:border-0">
                    <span className="text-slate-400 shrink-0">{k}</span>
                    <span className="text-right text-slate-700 dark:text-slate-200 font-mono text-[11px] break-all">
                      {v}
                    </span>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* Export Format Picker Modal */}
          {showExportModal && (
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4"
              onClick={closeExportModal}
            >
              <div
                className="w-full max-w-md rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] shadow-2xl p-5 space-y-4"
                onClick={(e) => e.stopPropagation()}
              >
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    {L('选择导出格式', 'Choose Export Format')}
                  </h3>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    {L('明文格式请妥善保管，用完后及时删除', 'Handle plain-text exports carefully and delete after use')}
                  </p>
                </div>

                <div className="space-y-1.5">
                  {(
                    [
                      [
                        'encrypted_json',
                        L('Bitwarden 加密 JSON（推荐）', 'Bitwarden Encrypted JSON (Recommended)'),
                        L('使用自定义密码加密，安全备份全部字段', 'Password-encrypted full vault backup'),
                      ],
                      [
                        'json',
                        L('Bitwarden JSON（明文）', 'Bitwarden JSON (Plain)'),
                        L('完整保留所有项目、自定义字段与文件夹', 'Preserves all items, fields & folders'),
                      ],
                      [
                        'csv',
                        'Bitwarden CSV',
                        L('通用 Bitwarden 标准 CSV 表格格式', 'Standard Bitwarden CSV format'),
                      ],
                      [
                        '1pux',
                        '1Password (.1pux)',
                        L('1Password 官方完整导出格式（含 TOTP / 卡片 / 笔记 / 文件夹）', 'Native 1Password .1pux archive (full fields & TOTP)'),
                      ],
                      [
                        '1password_csv',
                        '1Password CSV',
                        L('兼容 1Password CSV 导入格式', 'Compatible with 1Password CSV import'),
                      ],
                      [
                        'chrome_csv',
                        'Chrome / Edge CSV',
                        L('兼容主流浏览器密码导入', 'Compatible with Chrome / Edge browsers'),
                      ],
                    ] as const
                  ).map(([fmt, title, desc]) => {
                    const active = exportFormat === fmt;
                    return (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => setExportFormat(fmt)}
                        className={`w-full text-left px-3 py-2.5 rounded-xl border transition cursor-pointer flex items-center gap-2.5 ${
                          active
                            ? 'bg-blue-600/10 border-blue-500 text-slate-900 dark:text-white'
                            : 'bg-slate-50 dark:bg-[#0d131f] border-[var(--aw-border)] text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600'
                        }`}
                      >
                        <span
                          className={`w-3.5 h-3.5 rounded-full border-2 shrink-0 ${
                            active ? 'border-blue-600 bg-blue-600' : 'border-slate-400'
                          }`}
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold">{title}</div>
                          <div className="text-[10.5px] text-slate-400">{desc}</div>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {exportFormat === 'encrypted_json' && (
                  <input
                    type="password"
                    value={exportPwd}
                    onChange={(e) => setExportPwd(e.target.value)}
                    placeholder={L('设置导出加密密码（至少 4 位）', 'Set export encryption password (4+ chars)')}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white"
                  />
                )}

                <div className="space-y-1.5">
                  <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {L('主密码', 'Master Password')}
                  </label>
                  <input
                    type="password"
                    value={exportMasterPwd}
                    onChange={(e) => {
                      setExportMasterPwd(e.target.value);
                      if (exportMasterErr) setExportMasterErr(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleExport(exportFormat);
                    }}
                    placeholder={L('重新输入主密码...', 'Re-enter master password...')}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white"
                  />
                  {exportMasterErr && (
                    <div className="text-[11px] text-rose-500">{exportMasterErr}</div>
                  )}
                </div>

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={closeExportModal}
                    className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                  >
                    {L('取消', 'Cancel')}
                  </button>
                  <button
                    type="button"
                    disabled={exportBusy}
                    onClick={() => void handleExport(exportFormat)}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    {L('开始导出', 'Export')}
                  </button>
                </div>
              </div>
            </div>
          )}

          <ConfirmDialog
            open={confirmAction !== null}
            title={
              confirmAction === 'clear2fa'
                ? L('清除本机 2FA 记住令牌', 'Clear Remembered 2FA Token')
                : L('退出当前账号', 'Sign Out')
            }
            description={
              confirmAction === 'clear2fa'
                ? L(
                    '清除后，下次在这台电脑登录此账号时，服务器将重新要求进行两步验证。',
                    'Next time you sign in on this device, the server will require two-step verification again.',
                  )
                : snapshot.syncStatus.pendingCount
                  ? `${L('未上传的修改', 'Pending changes')}: ${snapshot.syncStatus.pendingCount}. ${L('退出会丢失这些修改并清除本机缓存和解锁设置，建议先同步。', 'Signing out will lose these changes and clear the local cache and unlock settings. Sync first to keep your changes.')}`
                  : L(
                      '退出后将清除本机加密缓存、生物识别与 PIN 绑定，下次需重新登录。',
                      'Local encrypted cache, biometric and PIN unlock will be cleared. You will need to sign in again.',
                    )
            }
            confirmLabel={
              confirmAction === 'clear2fa' ? L('确认清除', 'Clear Token') : L('确认退出', 'Sign Out')
            }
            onCancel={() => setConfirmAction(null)}
            onConfirm={async () => {
              const act = confirmAction;
              setConfirmAction(null);
              if (act === 'clear2fa') {
                try {
                  await window.asterwarden.invoke('clear_remembered_2fa');
                  onToast(L('已清除本机记住的 2FA 信任令牌', 'Cleared remembered 2FA device token'));
                } catch (e) {
                  onToast(String(e));
                }
              } else if (act === 'logout') {
                onLogout();
              }
            }}
          />
        </div>
      </div>
    </motion.div>
  );
};

// =============================================================================
// 5. DEVICE LOGIN REQUESTS STUDIO (Approve / Deny Push Logins from Other Clients)
// =============================================================================

export const DeviceRequestsStudio: React.FC<{
  requests: IncomingAuthRequest[];
  loading: boolean;
  onRefresh: () => void;
  onRespond: (req: IncomingAuthRequest, approved: boolean) => Promise<void>;
}> = ({ requests, loading, onRefresh, onRespond }) => {
  const { L } = useI18n();
  const [busyId, setBusyId] = useState<string | null>(null);

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="flex-1 h-full overflow-y-auto bg-[var(--aw-detail)] p-8"
    >
      <div className="max-w-2xl mx-auto space-y-5 pb-12">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-blue-600/12 flex items-center justify-center">
              <Smartphone className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                {L('设备推送登录请求', 'Device Login Requests')}
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {L('查看并批准其他设备的无密码推送登录请求', 'Approve Login-with-Device requests from other clients')}
              </p>
            </div>
          </div>
          <button
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 transition cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-blue-500' : ''}`} />
            {L('刷新', 'Refresh')}
          </button>
        </div>

        {requests.length === 0 ? (
          <div className="p-10 rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] text-center space-y-2.5">
            <div className="w-12 h-12 mx-auto rounded-2xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
              <Smartphone className="w-6 h-6 text-slate-400" />
            </div>
            <div className="text-sm font-semibold text-slate-800 dark:text-slate-100">
              {L('当前暂无待批准的设备登录请求', 'No pending device login requests')}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              {L(
                '当你在手机端或其他设备点击「设备推送批准」登录时，请求会通过 SignalR 实时推送到这里并弹出系统通知。',
                'When another device requests Login with Device, it will appear here in real time with a matching 5-word fingerprint phrase.',
              )}
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {requests.map((req) => {
              const busy = busyId === req.id;
              return (
                <div
                  key={req.id}
                  className="p-5 rounded-2xl bg-[var(--aw-card)] border border-blue-500/30 shadow-sm space-y-3.5"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-slate-900 dark:text-white">
                          {req.requestDeviceType}
                        </span>
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-blue-500/12 text-blue-600 dark:text-blue-400">
                          {L('待批准', 'Pending')}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                        IP: {req.requestIpAddress} · {formatLocalTime(req.creationDate)}
                      </div>
                    </div>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] flex items-center justify-between gap-3">
                    <span className="text-xs text-slate-500">{L('指纹校验短语', 'Fingerprint Phrase')}</span>
                    <span className="font-mono text-xs font-bold text-blue-600 dark:text-blue-400">
                      {req.fingerprintPhrase}
                    </span>
                  </div>

                  <div className="flex justify-end gap-2">
                    <button
                      disabled={busy}
                      onClick={async () => {
                        setBusyId(req.id);
                        try {
                          await onRespond(req, false);
                        } finally {
                          setBusyId(null);
                        }
                      }}
                      className="px-4 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer disabled:opacity-50"
                    >
                      {L('拒绝', 'Deny')}
                    </button>
                    <button
                      disabled={busy}
                      onClick={async () => {
                        setBusyId(req.id);
                        try {
                          await onRespond(req, true);
                        } finally {
                          setBusyId(null);
                        }
                      }}
                      className="px-5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm cursor-pointer disabled:opacity-50"
                    >
                      {L('批准登录', 'Approve Login')}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </motion.div>
  );
};
