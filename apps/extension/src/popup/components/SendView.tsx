import React, { useMemo, useRef, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Eye,
  EyeOff,
  File as FileIcon,
  FileText,
  Link2,
  Lock,
  Paperclip,
  Plus,
  RefreshCw,
  Search,
  Send as SendIcon,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { SendType, VaultSend } from '../../core/types';
import { CreateFileSendPayload, CreateTextSendPayload } from '../../shared/messages';
import { useExtI18n } from '../i18n';
import { ConfirmDialog } from './ConfirmDialog';

function formatRemaining(isoDate: string, L: (zh: string, en: string) => string): string {
  const diffMs = new Date(isoDate).getTime() - Date.now();
  if (diffMs <= 0) return L('已过期', 'Expired');
  const hours = Math.floor(diffMs / 3600_000);
  if (hours < 1) return `${Math.max(1, Math.floor(diffMs / 60_000))} ${L('分钟后销毁', 'min left')}`;
  if (hours < 24) return `${hours} ${L('小时后销毁', 'hours left')}`;
  const days = Math.ceil(hours / 24);
  return `${days} ${L('天后销毁', 'days left')}`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function fileToBase64(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function SendView({
  sends,
  refreshing,
  onRefresh,
  onCreateTextSend,
  onCreateFileSend,
  onDeleteSend,
  onCopy,
}: {
  sends: VaultSend[];
  refreshing: boolean;
  onRefresh: () => void;
  onCreateTextSend: (payload: CreateTextSendPayload) => Promise<boolean>;
  onCreateFileSend: (payload: CreateFileSendPayload) => Promise<boolean>;
  onDeleteSend: (id: string) => Promise<void>;
  onCopy: (text: string, label: string) => void;
}) {
  const { L } = useExtI18n();
  const [composerMode, setComposerMode] = useState<'none' | 'text' | 'file'>('none');
  const [showTypePicker, setShowTypePicker] = useState(false);
  const [showExtra, setShowExtra] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteSend, setConfirmDeleteSend] = useState<VaultSend | null>(null);

  // Form state
  const [name, setName] = useState('');
  const [text, setText] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [notes, setNotes] = useState('');
  const [deletionHours, setDeletionHours] = useState(168); // 7 days
  const [maxAccessCount, setMaxAccessCount] = useState('');
  const [password, setPassword] = useState('');
  const [hidden, setHidden] = useState(false);
  const [hideEmail, setHideEmail] = useState(true);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const filteredSends = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return sends;
    return sends.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.fileName.toLowerCase().includes(q) ||
        s.notes.toLowerCase().includes(q),
    );
  }, [sends, searchQuery]);

  const resetForm = () => {
    setName('');
    setText('');
    setSelectedFile(null);
    setFileError(null);
    setNotes('');
    setDeletionHours(168);
    setMaxAccessCount('');
    setPassword('');
    setHidden(false);
    setHideEmail(true);
    setShowExtra(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (composerMode === 'text' && (!name.trim() || !text.trim())) return;
    if (composerMode === 'file' && (!name.trim() || !selectedFile)) return;

    setSubmitting(true);
    let ok = false;
    try {
      const maxViews = maxAccessCount ? Math.max(1, Number(maxAccessCount)) : null;
      if (composerMode === 'text') {
        ok = await onCreateTextSend({
          name: name.trim(),
          text,
          notes: notes.trim() || undefined,
          hidden,
          deletionHours,
          maxAccessCount: maxViews,
          password: password || undefined,
          hideEmail,
        });
      } else if (composerMode === 'file' && selectedFile) {
        const fileBase64 = await fileToBase64(selectedFile);
        ok = await onCreateFileSend({
          name: name.trim(),
          fileName: selectedFile.name,
          fileBase64,
          notes: notes.trim() || undefined,
          deletionHours,
          maxAccessCount: maxViews,
          password: password || undefined,
          hideEmail,
        });
      }
    } finally {
      setSubmitting(false);
    }

    if (ok) {
      resetForm();
      setComposerMode('none');
    }
  };

  const handleCopyLink = (send: VaultSend) => {
    onCopy(send.shareUrl, L('Send 分享链接', 'Send Link'));
    setCopiedId(send.id);
    setTimeout(() => setCopiedId(null), 1400);
  };

  const inputCls =
    'w-full px-3 py-2 text-xs rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700/80 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500 transition';

  if (composerMode !== 'none') {
    const isFile = composerMode === 'file';
    const canSubmit = isFile
      ? Boolean(name.trim() && selectedFile && !fileError)
      : Boolean(name.trim() && text.trim());

    return (
      <form onSubmit={handleSubmit} className="flex flex-col h-full animate-slide-in">
        <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
          <button
            type="button"
            onClick={() => {
              resetForm();
              setComposerMode('none');
            }}
            className="w-7 h-7 rounded-full hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 flex items-center justify-center cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
          <span className="text-xs font-bold text-slate-900 dark:text-white">
            {isFile ? L('新增文件 Send', 'New File Send') : L('新增文本 Send', 'New Text Send')}
          </span>
          <button
            type="submit"
            disabled={submitting || !canSubmit}
            className="w-7 h-7 rounded-full bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-45 text-white flex items-center justify-center shadow-xs transition cursor-pointer"
          >
            {submitting ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Check className="w-4 h-4" />
            )}
          </button>
        </div>

        <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
          <div className="text-[10.5px] font-bold uppercase tracking-wide text-slate-400 px-0.5">
            {L('Send 详细信息', 'Send Details')}
          </div>

          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={L('Send 名称（必填）', 'Send name (required)')}
            className={inputCls}
          />

          {isFile ? (
            <div className="space-y-1.5">
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  if (!f) return;
                  if (f.size > 25 * 1024 * 1024) {
                    setSelectedFile(null);
                    setFileError(L('浏览器插件文件最大支持 25 MB（更大文件请用桌面端/App）', 'Max 25 MB in browser extension'));
                  } else {
                    setFileError(null);
                    setSelectedFile(f);
                    if (!name.trim()) setName(f.name);
                  }
                }}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="w-full py-2.5 px-3 rounded-xl border border-blue-500/60 bg-blue-50/40 dark:bg-blue-500/10 hover:bg-blue-50 dark:hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 text-xs font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer"
              >
                <Paperclip className="w-3.5 h-3.5" />
                {selectedFile
                  ? `${selectedFile.name} (${formatBytes(selectedFile.size)})`
                  : L('选择文件', 'Choose File')}
              </button>
              <div className="text-[10.5px] text-slate-400 px-0.5">
                {fileError ? (
                  <span className="text-rose-500">{fileError}</span>
                ) : (
                  L('必填。浏览器插件单文件最大 25 MB（端到端加密上传）。', 'Required. Max 25 MB in extension (end-to-end encrypted).')
                )}
              </div>
            </div>
          ) : (
            <>
              <textarea
                rows={4}
                required
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder={L('要分享的文本（必填）', 'Text to share (required)')}
                className={`${inputCls} resize-none`}
              />
              <label className="flex items-center justify-between px-3 py-2.5 rounded-xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 cursor-pointer">
                <span className="text-xs text-slate-700 dark:text-slate-200">
                  {L('访问此 Send 时，默认隐藏文本内容', 'Hide text by default when viewed')}
                </span>
                <input
                  type="checkbox"
                  checked={hidden}
                  onChange={(e) => setHidden(e.target.checked)}
                  className="accent-[#0A66FF] w-4 h-4"
                />
              </label>
            </>
          )}

          {/* Deletion Date Selection */}
          <div className="p-3 rounded-xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-200">
                {L('删除日期', 'Deletion Date')}
              </span>
              <AsterSelect
                compact
                value={String(deletionHours)}
                onChange={(v) => setDeletionHours(Number(v))}
                options={[
                  { value: '1', label: L('1 小时', '1 hour') },
                  { value: '24', label: L('1 天', '1 day') },
                  { value: '48', label: L('2 天', '2 days') },
                  { value: '72', label: L('3 天', '3 days') },
                  { value: '168', label: L('7 天', '7 days') },
                  { value: '720', label: L('30 天', '30 days') },
                ]}
              />
            </div>
            <div className="text-[10.5px] text-slate-400">
              {L('此 Send 将在指定时间后被永久删除。', 'This Send will be permanently deleted after the chosen period.')}
            </div>
          </div>

          {/* Collapsible Additional Options */}
          <button
            type="button"
            onClick={() => setShowExtra((v) => !v)}
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#0A66FF] dark:text-blue-400 px-0.5 cursor-pointer"
          >
            <span>{L('附加选项', 'Additional options')}</span>
            {showExtra ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>

          {showExtra && (
            <div className="space-y-2.5 p-3 rounded-xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 animate-fade-up">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[10.5px] text-slate-500 mb-1">
                    {L('最大访问次数', 'Max access count')}
                  </label>
                  <input
                    type="number"
                    min={1}
                    value={maxAccessCount}
                    onChange={(e) => setMaxAccessCount(e.target.value)}
                    placeholder={L('不限', 'Unlimited')}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className="block text-[10.5px] text-slate-500 mb-1">
                    {L('访问密码（选填）', 'Password (optional)')}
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
              <input
                type="text"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder={L('私人备注（仅自己可见）', 'Private notes (only visible to you)')}
                className={inputCls}
              />
              <label className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-200 cursor-pointer pt-0.5">
                <span>{L('对接收者隐藏我的邮箱', 'Hide my email from recipients')}</span>
                <input
                  type="checkbox"
                  checked={hideEmail}
                  onChange={(e) => setHideEmail(e.target.checked)}
                  className="accent-[#0A66FF] w-4 h-4"
                />
              </label>
            </div>
          )}
        </div>
      </form>
    );
  }

  return (
    <div className="flex flex-col h-full animate-fade-up relative">
      {/* Header + Search Bar */}
      <div className="px-3.5 pt-3 pb-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80 space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
            <SendIcon className="w-4 h-4 text-[#0A66FF]" />
            <span>Send</span>
          </div>

          <div className="flex items-center gap-1.5 relative">
            <button
              type="button"
              onClick={onRefresh}
              disabled={refreshing}
              title={L('刷新 Send 状态', 'Refresh Sends')}
              className="w-8 h-8 rounded-xl text-slate-500 hover:text-slate-800 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 flex items-center justify-center transition cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-blue-500' : ''}`} />
            </button>
            <button
              type="button"
              onClick={() => setShowTypePicker((v) => !v)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 text-white text-xs font-semibold shadow-xs shadow-blue-500/25 transition cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {L('新增 Send', 'New Send')}
            </button>

            {showTypePicker && (
              <>
                <div className="fixed inset-0 z-20" onClick={() => setShowTypePicker(false)} />
                <div className="absolute right-0 top-9 w-36 z-30 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 shadow-xl py-1 animate-fade-up">
                  <button
                    type="button"
                    onClick={() => {
                      setShowTypePicker(false);
                      resetForm();
                      setComposerMode('text');
                    }}
                    className="w-full flex items-center gap-2 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <FileText className="w-3.5 h-3.5 text-blue-500" />
                    {L('文本', 'Text')}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShowTypePicker(false);
                      resetForm();
                      setComposerMode('file');
                    }}
                    className="w-full flex items-center gap-2 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <FileIcon className="w-3.5 h-3.5 text-indigo-500" />
                    {L('文件', 'File')}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={L('搜索 Send...', 'Search Sends...')}
            className="w-full pl-8 pr-7 py-1.5 text-xs rounded-xl bg-slate-100/90 dark:bg-slate-800/90 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Send List */}
      <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-2.5">
        {filteredSends.length === 0 ? (
          <div className="py-12 px-5 text-center rounded-2xl bg-white dark:bg-[#1A1F2B] border border-dashed border-slate-200 dark:border-slate-800">
            <div className="w-11 h-11 mx-auto rounded-2xl bg-blue-50 dark:bg-blue-500/15 text-blue-600 dark:text-blue-400 flex items-center justify-center">
              <SendIcon className="w-5 h-5" />
            </div>
            <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
              {L('安全地发送敏感信息', 'Send sensitive info securely')}
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              {L(
                '在任何平台上安全地分享文件和文本，支持阅后即焚、访问次数与密码保护，全程端到端加密。',
                'Share encrypted text or files with expiration, max access count, and optional password protection.',
              )}
            </p>
            <button
              type="button"
              onClick={() => setShowTypePicker(true)}
              className="mt-4 inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0A66FF] hover:bg-blue-600 text-white text-xs font-semibold shadow-xs transition cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {L('新增 Send', 'New Send')}
            </button>
          </div>
        ) : (
          filteredSends.map((s) => {
            const expanded = expandedId === s.id;
            const isFile = s.type === SendType.File;
            return (
              <div
                key={s.id}
                className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden"
              >
                <div className="p-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div
                        className={`w-8 h-8 rounded-[9px] shrink-0 text-white flex items-center justify-center ${
                          isFile
                            ? 'bg-gradient-to-br from-indigo-500 to-violet-600'
                            : 'bg-gradient-to-br from-blue-500 to-indigo-600'
                        }`}
                      >
                        {isFile ? <FileIcon className="w-4 h-4" /> : <FileText className="w-4 h-4" />}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-semibold bg-blue-50 dark:bg-blue-500/15 text-blue-600 dark:text-blue-400 shrink-0">
                            {isFile ? L('文件', 'File') : L('文本', 'Text')}
                          </span>
                          <span className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                            {s.name}
                          </span>
                          {s.hasPassword && (
                            <Lock className="w-3 h-3 text-amber-500 shrink-0" />
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 mt-0.5 text-[10px] text-slate-500 dark:text-slate-400 truncate">
                          {isFile && s.fileName && (
                            <>
                              <span className="truncate max-w-[110px]">{s.fileName}</span>
                              {s.fileSizeName && <span>({s.fileSizeName})</span>}
                              <span>·</span>
                            </>
                          )}
                          <span className="inline-flex items-center gap-0.5 shrink-0">
                            <Clock className="w-2.5 h-2.5" />
                            {formatRemaining(s.deletionDate, L)}
                          </span>
                          <span>·</span>
                          <span className="shrink-0">
                            {s.accessCount}
                            {s.maxAccessCount ? `/${s.maxAccessCount}` : ''}
                          </span>
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      title={L('删除此 Send', 'Delete Send')}
                      onClick={() => setConfirmDeleteSend(s)}
                      className="p-1.5 rounded-lg bg-rose-50/70 hover:bg-rose-100 dark:bg-rose-500/10 dark:hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 transition cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="mt-2.5 flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleCopyLink(s)}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2.5 rounded-lg bg-blue-50 hover:bg-blue-100 dark:bg-blue-500/15 dark:hover:bg-blue-500/25 text-blue-700 dark:text-blue-300 text-[11px] font-semibold transition cursor-pointer"
                    >
                      {copiedId === s.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                      ) : (
                        <Link2 className="w-3.5 h-3.5" />
                      )}
                      <span>{copiedId === s.id ? L('链接已复制', 'Link Copied') : L('复制分享链接', 'Copy Share Link')}</span>
                    </button>

                    {!isFile && s.text && (
                      <button
                        type="button"
                        onClick={() => setExpandedId(expanded ? null : s.id)}
                        className="inline-flex items-center gap-1 py-1.5 px-2.5 rounded-lg bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 text-[11px] font-medium transition cursor-pointer"
                      >
                        {expanded ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        <span>{expanded ? L('收起', 'Hide') : L('查看', 'View')}</span>
                      </button>
                    )}
                  </div>

                  {expanded && s.text && (
                    <div className="mt-2.5 p-2.5 rounded-xl bg-slate-50 dark:bg-slate-900/70 border border-slate-200/70 dark:border-slate-800">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[10px] text-slate-400">{L('加密文本内容', 'Encrypted text')}</span>
                        <button
                          type="button"
                          onClick={() => onCopy(s.text, L('文本内容', 'Text'))}
                          className="inline-flex items-center gap-0.5 text-[10px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                        >
                          <Copy className="w-3 h-3" /> {L('复制', 'Copy')}
                        </button>
                      </div>
                      <p className="text-xs font-mono-code text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all">
                        {s.text}
                      </p>
                    </div>
                  )}
                </div>
              </div>
            );
          })
        )}

        <div className="pt-1 flex items-center justify-center gap-1.5 text-[10px] text-slate-400">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
          <span>{L('密钥仅包含在链接 # 片段中，服务器无法解密 Send 内容', 'Key stays in URL fragment — zero-knowledge E2EE')}</span>
        </div>
      </div>

      <ConfirmDialog
        open={confirmDeleteSend !== null}
        title={L('删除此 Send', 'Delete Send')}
        description={`${confirmDeleteSend?.name || ''} — ${L(
          '删除后该分享链接将立即失效且不可恢复。',
          'The share link will stop working immediately and cannot be recovered.',
        )}`}
        confirmLabel={L('确认删除', 'Delete')}
        onCancel={() => setConfirmDeleteSend(null)}
        onConfirm={() => {
          const target = confirmDeleteSend;
          setConfirmDeleteSend(null);
          if (target) void onDeleteSend(target.id);
        }}
      />
    </div>
  );
}
