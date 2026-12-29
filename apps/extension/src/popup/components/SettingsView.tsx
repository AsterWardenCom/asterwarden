import {
  getLanguageOptions,
  LANGUAGE_LABELS,
  webVaultAddress,
  type ResolvedLocale,
} from '@asterwarden/shared';
import React, { useEffect, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import {
  ArrowLeft,
  BellRing,
  ChevronRight,
  ClipboardCheck,
  ExternalLink,
  FolderPlus,
  KeyRound,
  Keyboard,
  Lock,
  LogOut,
  Palette,
  Pencil,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { normalizeServerKey } from '../../core/api';
import {
  detectOsFromNavigator,
  getDesktopBiometricLabel,
  normalizeRuntimePlatformOs,
  type ExtensionOs,
} from '../../shared/platform';
import {
  AccountInfo,
  DesktopAccountHint,
  KdfType,
  LanguagePreference,
  ServerConfig,
  StoredAccountSummary,
  ThemeMode,
  UserSettings,
  VaultFolder,
} from '../../core/types';
import { vaultClient } from '../../shared/chrome-client';
import { useExtI18n } from '../i18n';
import { ConfirmDialog, EXT_DANGER_BTN_CLS } from './ConfirmDialog';

type SettingsSubPage = 'root' | 'account' | 'appearance' | 'security' | 'advanced';

export function SettingsView({
  account,
  accounts = [],
  desktopAccount = null,
  isV2 = false,
  pinEnabled = false,
  folders = [],
  settings,
  syncing,
  watchtowerScore,
  watchtowerIssues,
  onOpenWatchtower,
  onOpenDeviceRequests,
  onSwitchAccount,
  onAddAccount,
  onUpdateSettings,
  onEnablePin,
  onDisablePin,
  onSync,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
  onLock,
  onLogout,
  onToast,
}: {
  account: AccountInfo;
  accounts?: StoredAccountSummary[];
  desktopAccount?: DesktopAccountHint | null;
  isV2?: boolean;
  pinEnabled?: boolean;
  folders?: VaultFolder[];
  settings: UserSettings;
  syncing: boolean;
  watchtowerScore: number;
  watchtowerIssues: number;
  onOpenWatchtower: () => void;
  onOpenDeviceRequests: () => void;
  onSwitchAccount?: (accountId: string) => Promise<void>;
  onAddAccount?: (prefill?: { email?: string; server?: ServerConfig }) => void;
  onUpdateSettings: (partial: Partial<UserSettings>) => void;
  onEnablePin?: (pin: string) => Promise<{ ok: boolean; error?: string }>;
  onDisablePin?: () => Promise<{ ok: boolean; error?: string }>;
  onSync: () => void;
  onCreateFolder: (name: string) => Promise<void>;
  onRenameFolder?: (id: string, name: string) => Promise<void>;
  onDeleteFolder?: (id: string) => Promise<void>;
  onLock: () => void;
  onLogout: () => void;
  onToast?: (msg: string, kind?: 'ok' | 'err') => void;
}) {
  const { locale, L, t } = useExtI18n();
  const [subPage, setSubPage] = useState<SettingsSubPage>('root');
  const [newFolderName, setNewFolderName] = useState('');
  const [addingFolder, setAddingFolder] = useState(false);
  const [renamingFolderId, setRenamingFolderId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');
  const [pendingRequestCount, setPendingRequestCount] = useState(0);
  const [confirmAction, setConfirmAction] = useState<'clear2fa' | 'logout' | null>(null);
  const [detectedOs, setDetectedOs] = useState<ExtensionOs>(() => detectOsFromNavigator());
  const [editingPin, setEditingPin] = useState(false);
  const [pinDraft, setPinDraft] = useState('');
  const [pinConfirm, setPinConfirm] = useState('');
  const [pinSaving, setPinSaving] = useState(false);

  useEffect(() => {
    if (typeof chrome !== 'undefined' && chrome.runtime?.getPlatformInfo) {
      chrome.runtime.getPlatformInfo((info) => {
        if (info?.os) {
          setDetectedOs(normalizeRuntimePlatformOs(info.os));
        }
      });
    }
  }, []);

  useEffect(() => {
    vaultClient.listPendingAuthRequests().then((res) => {
      if (res.ok) setPendingRequestCount(res.data.length);
    });
  }, []);

  useEffect(() => {
    if (subPage === 'root') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setSubPage('root');
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [subPage]);

  const serverLabel = account.isDemo
    ? L('本地加密演示库 (Offline AES-256)', 'Local Encrypted Demo Vault (Offline AES-256)')
    : account.server.preset === 'us'
      ? 'Bitwarden Cloud (US)'
      : account.server.preset === 'eu'
        ? 'Bitwarden Cloud (EU)'
        : account.server.baseUrl || L('自托管服务器', 'Self-Hosted Server');

  const kdfLabel =
    account.kdf.kdf === KdfType.Argon2id
      ? `Argon2id (${account.kdf.kdfMemory || 64} MiB · ${account.kdf.kdfIterations} iter)`
      : `PBKDF2-SHA256 (${account.kdf.kdfIterations.toLocaleString()} iter)`;

  const langPref = settings.language ?? 'auto';
  const langSummary =
    langPref === 'auto'
      ? t('languageAuto')
      : LANGUAGE_LABELS[langPref as ResolvedLocale] ?? t('languageAuto');

  const themeSummary =
    settings.theme === 'dark'
      ? t('themeDark')
      : settings.theme === 'light'
        ? t('themeLight')
        : t('themeSystem');

  const lockSummary =
    settings.autoLockMinutes === -1
      ? L('立即', 'Immediately')
      : settings.autoLockMinutes === 0
        ? L('无限', 'Unlimited')
        : settings.autoLockMinutes === 60
          ? L('1 小时', '1 hour')
          : settings.autoLockMinutes === 120
            ? L('2 小时', '2 hours')
            : settings.autoLockMinutes === 240
              ? L('4 小时', '4 hours')
              : L(`${settings.autoLockMinutes} 分钟`, `${settings.autoLockMinutes}m`);

  const handleAddFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    setAddingFolder(true);
    try {
      await onCreateFolder(newFolderName.trim());
      setNewFolderName('');
    } finally {
      setAddingFolder(false);
    }
  };

  const confirmModal = (
    <ConfirmDialog
      open={confirmAction !== null}
      title={
        confirmAction === 'clear2fa'
          ? L('清除本机 2FA 记住令牌', 'Clear Remembered 2FA')
          : L('退出当前账号', 'Sign Out')
      }
      description={
        confirmAction === 'clear2fa'
          ? L(
              '清除后，下次在此浏览器登录时服务器将重新要求进行两步验证。',
              'Next time you sign in on this browser, two-step verification will be required again.',
            )
          : L(
              '退出后将清除本浏览器中的加密缓存，下次使用需重新登录。',
              'Local encrypted cache in this browser will be cleared. You will need to sign in again.',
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
          const res = await vaultClient.clearRemembered2fa();
          if (res.ok) {
            onToast?.(L('已清除本浏览器记住的 2FA 信任令牌', 'Cleared remembered 2FA device token'));
          } else {
            onToast?.(res.error, 'err');
          }
        } else if (act === 'logout') {
          onLogout();
        }
      }}
    />
  );

  const subHeader = (title: string) => (
    <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80 shrink-0">
      <button
        type="button"
        onClick={() => setSubPage('root')}
        className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer"
      >
        <ArrowLeft className="w-4 h-4" />
        {L('返回设置', 'Settings')}
      </button>
      <span className="text-xs font-semibold text-slate-900 dark:text-white">{title}</span>
      <span className="w-12" />
    </div>
  );

  // --- SUB-PAGE: ACCOUNT ---
  if (subPage === 'account') {
    return (
      <div className="flex flex-col h-full animate-slide-in">
        {subHeader(L('账号与同步', 'Account & Sync'))}
        <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
          <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs space-y-3">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 text-white font-bold flex items-center justify-center shadow-xs">
                {(account.name || account.email).slice(0, 1).toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-sm font-bold text-slate-900 dark:text-white truncate">
                  {account.name || account.email}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {account.email}
                </div>
              </div>
            </div>

            <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800 space-y-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1 shrink-0">
                  <Server className="w-3 h-3" /> {L('服务器', 'Server')}
                </span>
                <span className="font-medium text-slate-700 dark:text-slate-300 truncate">
                  {serverLabel}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="shrink-0">{L('客户端版本', 'Client Version')}</span>
                <span className="font-mono-code text-[10.5px] font-medium text-slate-700 dark:text-slate-300">
                  Extension v{typeof chrome !== 'undefined' && chrome.runtime?.getManifest ? chrome.runtime.getManifest().version : '1.1.0'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="shrink-0">{L('核心版本', 'Core Version')}</span>
                <span className="font-mono-code text-[10.5px] font-medium text-slate-700 dark:text-slate-300">
                  Core v{typeof chrome !== 'undefined' && chrome.runtime?.getManifest ? chrome.runtime.getManifest().version : '1.1.0'} · Bitwarden V1 &amp; V2
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="shrink-0">{L('服务器版本', 'Server Version')}</span>
                <span className="font-mono-code text-[10.5px] font-medium text-slate-700 dark:text-slate-300 truncate">
                  {account.serverVersion || L('未知', 'Unknown')}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="shrink-0">{L('加密版本', 'Encryption Version')}</span>
                <span className={`font-semibold text-[10.5px] ${isV2 ? 'text-blue-600 dark:text-blue-400' : 'text-slate-700 dark:text-slate-300'}`}>
                  {isV2
                    ? L('版本 2 (XAES-256-GCM)', 'Version 2 (XAES-256-GCM)')
                    : L('版本 1 (AES-256-CBC)', 'Version 1 (AES-256-CBC)')}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1 shrink-0">
                  <ShieldCheck className="w-3 h-3 text-emerald-500" /> {L('密钥派生', 'KDF')}
                </span>
                <span className="font-mono-code text-[10px] text-slate-700 dark:text-slate-300">
                  {kdfLabel}
                </span>
              </div>
              {account.lastSync && (
                <div className="flex items-center justify-between">
                  <span>{L('上次同步', 'Last Sync')}</span>
                  <span>{new Date(account.lastSync).toLocaleTimeString(locale)}</span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={onSync}
              disabled={syncing}
              className="w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 transition cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin text-blue-500' : ''}`} />
              {L('立即同步密码库', 'Sync Vault Now')}
            </button>
          </div>

          {isV2 && (() => {
            const webUrl = webVaultAddress(account.server.preset, account.server.baseUrl || '');
            return webUrl ? (
              <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2">
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  {L('网页保险库', 'Web Vault')}
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {L(
                    '账号加密版本迁移及高级设置可在服务器网页保险库中处理。',
                    'Account encryption migration and advanced vault settings can be managed in the Web Vault.',
                  )}
                </p>
                <a
                  href={webUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-xl bg-blue-50 hover:bg-blue-100 dark:bg-blue-500/15 dark:hover:bg-blue-500/25 text-xs font-semibold text-blue-600 dark:text-blue-400 transition"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  {L('打开网页保险库', 'Open Web Vault')}
                </a>
              </div>
            ) : null;
          })()}

          <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {L('多账号与桌面端联动', 'Accounts & Desktop Sync')}
              </div>
              {desktopAccount && (
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 font-medium">
                  {L('桌面端在线', 'Desktop linked')}
                </span>
              )}
            </div>

            <div className="space-y-2 pt-0.5">
              <label className="flex items-center justify-between gap-2.5 cursor-pointer">
                <div className="min-w-0">
                  <div className="text-[11.5px] font-medium text-slate-800 dark:text-slate-200">
                    {L('与桌面端同步账号与解锁状态', 'Sync accounts & unlock state with Desktop')}
                  </div>
                  <div className="text-[10px] text-slate-400 leading-snug">
                    {L(
                      '双向同步账号切换、锁定，以及已登录账号的解锁状态（V1/V2，密钥仅驻留内存）',
                      'Bidirectionally sync account switches, lock state, and unlock state for shared accounts (V1/V2, RAM-only)',
                    )}
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={settings.syncWithDesktop !== false}
                  onChange={(e) => onUpdateSettings({ syncWithDesktop: e.target.checked })}
                  className="w-3.5 h-3.5 rounded accent-blue-600 shrink-0 cursor-pointer"
                />
              </label>

              {settings.syncWithDesktop !== false && (() => {
                const bioLabel = getDesktopBiometricLabel(detectedOs);
                return (
                  <div className="flex items-start gap-2 pl-2.5 border-l-2 border-emerald-500/40 py-0.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <div className="text-[11px] font-medium text-slate-700 dark:text-slate-300">
                        {bioLabel
                          ? L('同步解锁始终要求生物识别确认', 'Biometric prompt always required for key handoff')
                          : L('Linux 桌面端状态联动说明', 'Linux Desktop Sync Note')}
                      </div>
                      <div className="text-[10px] text-slate-400 leading-snug">
                        {bioLabel
                          ? L(
                              `桌面端解锁后会通过一次性内存凭据自动联动解锁扩展；手动从扩展发起生物识别同步时始终需要 ${bioLabel} 验证`,
                              `Unlocking Desktop syncs to Extension via a single-use RAM handoff; manual biometric unlock always requires ${bioLabel} verification`,
                            )
                          : L(
                              '支持与桌面端双向同步账号切换、锁定与解锁状态（也可在「安全与自动填充」中设置本地 PIN 码快速解锁）。Snap / Flatpak 沙箱版浏览器会拦截 Native Messaging，建议使用官方 .deb / APT 版浏览器。',
                              'Bidirectionally syncs account switches, lock, and unlock state with Desktop (you can also enable Local PIN Unlock in Security & Autofill). Snap / Flatpak browsers block Native Messaging; use the official .deb / APT package.',
                            )}
                      </div>
                    </div>
                  </div>
                );
              })()}
            </div>

            {desktopAccount &&
              (desktopAccount.email.trim().toLowerCase() !== account.email.trim().toLowerCase() ||
                normalizeServerKey(desktopAccount.server) !== normalizeServerKey(account.server)) &&
              (() => {
                const matchedLocal = accounts.find(
                  (a) =>
                    a.email.trim().toLowerCase() === desktopAccount.email.trim().toLowerCase() &&
                    normalizeServerKey(a.server) === normalizeServerKey(desktopAccount.server)
                );
                if (matchedLocal && onSwitchAccount) {
                  return (
                    <button
                      type="button"
                      onClick={() => onSwitchAccount(matchedLocal.id)}
                      className="w-full p-2.5 rounded-xl bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/25 text-[11px] text-blue-700 dark:text-blue-300 text-left transition cursor-pointer"
                    >
                      {L(
                        `桌面端当前账号为 ${desktopAccount.email}，点击切换同步`,
                        `Desktop active account is ${desktopAccount.email}. Click to switch.`,
                      )}
                    </button>
                  );
                }
                return onAddAccount ? (
                  <button
                    type="button"
                    onClick={() =>
                      onAddAccount({
                        email: desktopAccount.email,
                        server: desktopAccount.server,
                      })
                    }
                    className="w-full p-2.5 rounded-xl bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/25 text-[11px] text-blue-700 dark:text-blue-300 text-left transition cursor-pointer"
                  >
                    {L(
                      `桌面端当前账号为 ${desktopAccount.email}，点击登录以同步`,
                      `Desktop active account is ${desktopAccount.email}. Click to sign in.`,
                    )}
                  </button>
                ) : null;
              })()}

            {accounts.length > 0 && (
              <div className="space-y-1.5">
                {accounts.map((acc) => (
                  <button
                    key={acc.id}
                    type="button"
                    disabled={acc.isActive}
                    onClick={() => onSwitchAccount?.(acc.id)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl text-left text-xs transition ${
                      acc.isActive
                        ? 'bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 font-semibold'
                        : 'bg-slate-50 hover:bg-slate-100 dark:bg-slate-800/70 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate">{acc.email}</div>
                      <div className="text-[10px] opacity-70 truncate">
                        {acc.server.preset === 'custom'
                          ? acc.server.baseUrl
                          : acc.server.preset.toUpperCase()}
                      </div>
                    </div>
                    <span className="text-[10px] shrink-0">
                      {acc.isActive ? L('当前', 'Active') : L('切换', 'Switch')}
                    </span>
                  </button>
                ))}
              </div>
            )}

            {onAddAccount && (
              <button
                type="button"
                onClick={() => onAddAccount()}
                className="w-full py-2 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 transition cursor-pointer"
              >
                + {t('addAnotherAccount')}
              </button>
            )}
          </div>

          <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2.5">
            <div className="text-xs font-semibold text-slate-900 dark:text-white">
              {L('退出登录', 'Sign Out')}
            </div>
            <p className="text-[11px] text-slate-400">
              {L('退出后将清除本浏览器的本地加密缓存。', 'Clears the local encrypted cache in this browser.')}
            </p>
            <button
              type="button"
              onClick={() => setConfirmAction('logout')}
              className={`w-full ${EXT_DANGER_BTN_CLS}`}
            >
              <LogOut className="w-3.5 h-3.5" />
              {t('logoutAccount')}
            </button>
          </div>
        </div>
        {confirmModal}
      </div>
    );
  }

  // --- SUB-PAGE: APPEARANCE & LANGUAGE ---
  if (subPage === 'appearance') {
    return (
      <div className="flex flex-col h-full animate-slide-in">
        {subHeader(L('语言与外观', 'Language & Appearance'))}
        <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-1.5 divide-y divide-slate-100 dark:divide-slate-800/80">
            <div className="py-2.5 flex items-center justify-between gap-2">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-100">
                {L('界面语言', 'Language')}
              </div>
              <AsterSelect
                value={settings.language ?? 'auto'}
                onChange={(v) => onUpdateSettings({ language: v as LanguagePreference })}
                options={getLanguageOptions(t('languageAuto'))}
              />
            </div>

            <div className="py-2.5 flex items-center justify-between gap-2">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-100">
                {t('theme')}
              </div>
              <AsterSelect
                value={settings.theme}
                onChange={(v) => onUpdateSettings({ theme: v as ThemeMode })}
                options={[
                  { value: 'system', label: t('themeSystem') },
                  { value: 'light', label: t('themeLight') },
                  { value: 'dark', label: t('themeDark') },
                ]}
              />
            </div>

            {(
              [
                {
                  key: 'showFavicons',
                  title: L('显示网站品牌图标', 'Show website icons'),
                  desc: L('通过图标服务加载对应域名图标', 'Load site favicons for matching domains'),
                },
                {
                  key: 'showBadgeCount',
                  title: L('扩展图标显示匹配数量角标', 'Show match count badge on icon'),
                  desc: L('关闭后不在浏览器工具栏图标显示数字', 'Hide numeric badge count on toolbar icon'),
                },
              ] as const
            ).map((item) => {
              const checked = settings[item.key];
              return (
                <div key={item.key} className="py-2.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400">{item.desc}</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={checked}
                    onClick={() => onUpdateSettings({ [item.key]: !checked })}
                    className={`shrink-0 relative w-9 h-5 rounded-full transition-colors cursor-pointer ${
                      checked ? 'bg-[#0A66FF]' : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white shadow-xs transition-transform ${
                        checked ? 'translate-x-4' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    );
  }

  // --- SUB-PAGE: SECURITY & AUTOFILL ---
  if (subPage === 'security') {
    return (
      <div className="flex flex-col h-full animate-slide-in">
        {subHeader(L('安全与自动填充', 'Security & Autofill'))}
        <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-1.5 divide-y divide-slate-100 dark:divide-slate-800/80">
            <div className="py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-medium text-slate-800 dark:text-slate-100">
                  {L('自动锁定时间', 'Auto-Lock Timeout')}
                </div>
                <div className="text-[10px] text-slate-400">
                  {L('超时自动清除内存主密钥', 'Clears in-memory key after timeout')}
                </div>
              </div>
              <AsterSelect
                value={String(settings.autoLockMinutes)}
                onChange={(v) => onUpdateSettings({ autoLockMinutes: Number(v) })}
                options={[
                  { value: '-1', label: L('立即（关闭弹窗时）', 'Immediately (on close)') },
                  { value: '5', label: L('5 分钟', '5 min') },
                  { value: '15', label: L('15 分钟', '15 min') },
                  { value: '30', label: L('30 分钟', '30 min') },
                  { value: '60', label: L('1 小时', '1 hour') },
                  { value: '120', label: L('2 小时', '2 hours') },
                  { value: '240', label: L('4 小时', '4 hours') },
                  { value: '0', label: L('无限（关闭浏览器时）', 'Unlimited (browser close)') },
                ]}
              />
            </div>

            <div className="py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-medium text-slate-800 dark:text-slate-100 flex items-center gap-1">
                  <ClipboardCheck className="w-3.5 h-3.5 text-blue-500" />
                  {L('剪贴板自动清除', 'Clear Clipboard')}
                </div>
                <div className="text-[10px] text-slate-400">
                  {L('复制密码后定时清空', 'Automatically clears copied secrets')}
                </div>
              </div>
              <AsterSelect
                value={String(settings.clipboardClearSeconds)}
                onChange={(v) => onUpdateSettings({ clipboardClearSeconds: Number(v) })}
                options={[
                  { value: '15', label: L('15 秒', '15s') },
                  { value: '30', label: L('30 秒', '30s') },
                  { value: '60', label: L('60 秒', '60s') },
                  { value: '0', label: L('不自动清除', 'Never') },
                ]}
              />
            </div>

            {(
              [
                {
                  key: 'passkeyAutofill',
                  title: L('网站 Passkey 拦截授权', 'Website Passkey interception'),
                  desc: L('在支持通行密钥的网站弹出授权卡片', 'Prompt passkey authorization on supported sites'),
                },
                {
                  key: 'inlineAutofill',
                  title: L('网页内嵌快捷填充按钮', 'Inline autofill button'),
                  desc: L('在登录框右侧显示隔离的快捷填充按钮', 'Show isolated quick-fill button inside login fields'),
                },
                {
                  key: 'saveLoginPrompt',
                  title: L('提交新账号时询问保存', 'Prompt to save new logins'),
                  desc: L('检测到新登录表单提交后提示一键保存', 'Ask to save new credentials after submission'),
                },
              ] as const
            ).map((item) => {
              const checked = settings[item.key];
              return (
                <div key={item.key} className="py-2.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400">{item.desc}</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={checked}
                    onClick={() => onUpdateSettings({ [item.key]: !checked })}
                    className={`shrink-0 relative w-9 h-5 rounded-full transition-colors cursor-pointer ${
                      checked ? 'bg-[#0A66FF]' : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white shadow-xs transition-transform ${
                        checked ? 'translate-x-4' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>
              );
            })}
          </div>

          {/* Local PIN Unlock Card (Argon2id + 5-attempt auto-wipe) */}
          {(onEnablePin || onDisablePin) && (
            <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 min-w-0">
                  <KeyRound className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-100 truncate">
                    {L('本地 PIN 码快速解锁', 'Local PIN Unlock')}
                  </span>
                </div>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-full font-medium shrink-0 ${
                    pinEnabled
                      ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {pinEnabled ? L('已启用', 'Enabled') : L('未设置', 'Off')}
                </span>
              </div>
              <p className="text-[10.5px] text-slate-400 leading-relaxed">
                {L(
                  '使用 Argon2id 加密保护本地会话密钥，支持跨平台（含 Linux）免输长主密码解锁；连续输错 5 次自动擦除 PIN。',
                  'Protects your local session key with Argon2id for fast cross-platform unlock (including Linux). Automatically wiped after 5 failed attempts.',
                )}
              </p>

              {editingPin ? (
                <form
                  className="space-y-2 pt-0.5"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!onEnablePin) return;
                    const p1 = pinDraft.trim();
                    const p2 = pinConfirm.trim();
                    if (p1.length < 4) {
                      onToast?.(L('PIN 码至少需要 4 位', 'PIN must be at least 4 characters'), 'err');
                      return;
                    }
                    if (p1 !== p2) {
                      onToast?.(L('两次输入的 PIN 码不一致', 'PINs do not match'), 'err');
                      return;
                    }
                    setPinSaving(true);
                    const res = await onEnablePin(p1);
                    setPinSaving(false);
                    if (res.ok) {
                      setPinDraft('');
                      setPinConfirm('');
                      setEditingPin(false);
                      onToast?.(L('本地 PIN 码已保存', 'Local PIN saved'));
                    } else {
                      onToast?.(res.error || L('设置 PIN 码失败', 'Failed to set PIN'), 'err');
                    }
                  }}
                >
                  <input
                    type="password"
                    autoFocus
                    autoComplete="off"
                    value={pinDraft}
                    onChange={(e) => setPinDraft(e.target.value)}
                    placeholder={L('输入新 PIN 码（至少 4 位）', 'Enter new PIN (min 4 chars)')}
                    className="w-full px-2.5 py-1.5 text-xs rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                  <input
                    type="password"
                    autoComplete="off"
                    value={pinConfirm}
                    onChange={(e) => setPinConfirm(e.target.value)}
                    placeholder={L('再次输入确认 PIN 码', 'Confirm PIN')}
                    className="w-full px-2.5 py-1.5 text-xs rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                  <div className="flex items-center gap-2">
                    <button
                      type="submit"
                      disabled={pinSaving || pinDraft.trim().length < 4}
                      className="flex-1 py-1.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 text-white text-xs font-semibold disabled:opacity-50 transition cursor-pointer"
                    >
                      {pinSaving ? L('正在加密保存…', 'Encrypting…') : L('保存 PIN 码', 'Save PIN')}
                    </button>
                    <button
                      type="button"
                      disabled={pinSaving}
                      onClick={() => {
                        setEditingPin(false);
                        setPinDraft('');
                        setPinConfirm('');
                      }}
                      className="px-3 py-1.5 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 transition cursor-pointer"
                    >
                      {L('取消', 'Cancel')}
                    </button>
                  </div>
                </form>
              ) : (
                <div className="flex items-center gap-2">
                  {onEnablePin && (
                    <button
                      type="button"
                      onClick={() => {
                        setPinDraft('');
                        setPinConfirm('');
                        setEditingPin(true);
                      }}
                      className="flex-1 py-1.5 rounded-xl bg-blue-50 hover:bg-blue-100 dark:bg-blue-500/15 dark:hover:bg-blue-500/25 text-xs font-semibold text-blue-600 dark:text-blue-400 transition cursor-pointer"
                    >
                      {pinEnabled ? L('修改 PIN 码', 'Change PIN') : L('设置本地 PIN 码', 'Set Local PIN')}
                    </button>
                  )}
                  {pinEnabled && onDisablePin && (
                    <button
                      type="button"
                      disabled={pinSaving}
                      onClick={async () => {
                        setPinSaving(true);
                        const res = await onDisablePin();
                        setPinSaving(false);
                        if (res.ok) {
                          onToast?.(L('已移除本地 PIN 码', 'Local PIN removed'));
                        } else {
                          onToast?.(res.error || L('移除 PIN 码失败', 'Failed to remove PIN'), 'err');
                        }
                      }}
                      className="px-3 py-1.5 rounded-xl bg-rose-500/10 hover:bg-rose-500/15 text-xs font-semibold text-rose-600 dark:text-rose-400 transition cursor-pointer disabled:opacity-50"
                    >
                      {L('移除', 'Remove')}
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Shortcuts */}
          <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-1.5">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400 mb-1">
              <Keyboard className="w-3.5 h-3.5" />
              {L('快捷操作', 'Shortcuts')}
            </div>
            {(() => {
              const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
              const mod = isMac ? 'Command' : 'Ctrl';
              return [
                { label: L('打开 Aster Warden', 'Open Aster Warden'), keys: `${mod} + Shift + Y` },
                { label: L('当前页面快速填充', 'Autofill current page'), keys: `${mod} + Shift + F` },
                { label: L('立即锁定密码库', 'Lock vault'), keys: `${mod} + Shift + L` },
                { label: L('聚焦搜索框', 'Focus search'), keys: `${mod} + K` },
              ];
            })().map((s) => (
              <div key={s.label} className="flex items-center justify-between text-[11px]">
                <span className="text-slate-600 dark:text-slate-300">{s.label}</span>
                <kbd className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono-code text-[10px] text-slate-600 dark:text-slate-300">
                  {s.keys}
                </kbd>
              </div>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setConfirmAction('clear2fa')}
            className={`w-full ${EXT_DANGER_BTN_CLS}`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            {L('清除本机已记住的 2FA 信任令牌', 'Clear Remembered 2FA Trust')}
          </button>
        </div>
        {confirmModal}
      </div>
    );
  }

  // --- SUB-PAGE: FOLDERS & DESKTOP PAIRING ---
  if (subPage === 'advanced') {
    return (
      <div className="flex flex-col h-full animate-slide-in">
        {subHeader(L('文件夹与桌面端联动', 'Folders & Desktop Pairing'))}
        <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3">
          <form
            onSubmit={handleAddFolder}
            className="p-3 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 flex items-center gap-2"
          >
            <FolderPlus className="w-4 h-4 text-slate-400 shrink-0" />
            <input
              type="text"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder={L('新建加密文件夹...', 'New encrypted folder...')}
              className="flex-1 text-xs bg-transparent text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
            />
            <button
              type="submit"
              disabled={addingFolder || !newFolderName.trim()}
              className="px-2.5 py-1 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 text-[11px] font-semibold disabled:opacity-40 cursor-pointer"
            >
              {L('创建', 'Create')}
            </button>
          </form>

          {folders.length > 0 && (
            <div className="p-3 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-1.5">
              <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 mb-1">
                {L(`已有文件夹 (${folders.length})`, `Folders (${folders.length})`)}
              </div>
              {folders.map((f) => (
                <div
                  key={f.id}
                  className="flex items-center justify-between gap-2 px-2 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-800/60 text-xs"
                >
                  {renamingFolderId === f.id ? (
                    <form
                      className="flex-1 flex items-center gap-1.5"
                      onSubmit={async (e) => {
                        e.preventDefault();
                        const next = renameDraft.trim();
                        if (!next || !onRenameFolder) return;
                        await onRenameFolder(f.id, next);
                        setRenamingFolderId(null);
                      }}
                    >
                      <input
                        autoFocus
                        value={renameDraft}
                        onChange={(e) => setRenameDraft(e.target.value)}
                        className="flex-1 min-w-0 px-2 py-0.5 rounded bg-white dark:bg-slate-900 border border-blue-400 text-xs focus:outline-none"
                      />
                      <button
                        type="submit"
                        className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 cursor-pointer"
                      >
                        {L('保存', 'Save')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setRenamingFolderId(null)}
                        className="text-[11px] text-slate-400 cursor-pointer"
                      >
                        {L('取消', 'Cancel')}
                      </button>
                    </form>
                  ) : (
                    <>
                      <span className="truncate text-slate-800 dark:text-slate-100">{f.name}</span>
                      <div className="flex items-center gap-1 shrink-0">
                        {onRenameFolder && (
                          <button
                            type="button"
                            title={L('重命名', 'Rename')}
                            onClick={() => {
                              setRenamingFolderId(f.id);
                              setRenameDraft(f.name);
                            }}
                            className="p-1 rounded text-slate-400 hover:text-blue-600 cursor-pointer"
                          >
                            <Pencil className="w-3 h-3" />
                          </button>
                        )}
                        {onDeleteFolder && (
                          <button
                            type="button"
                            title={L('删除文件夹', 'Delete folder')}
                            onClick={() => void onDeleteFolder(f.id)}
                            className="p-1 rounded text-slate-400 hover:text-rose-500 cursor-pointer"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2.5">
            <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
              {L('桌面端联动与自动填充黑名单', 'Desktop Pairing & Autofill Blocklist')}
            </div>
            {typeof chrome !== 'undefined' && chrome.runtime?.id && (
              <div className="flex items-center justify-between gap-2 text-[11px] bg-slate-50 dark:bg-slate-800/70 px-2.5 py-2 rounded-xl">
                <span className="text-slate-500 truncate">
                  {L('插件 ID：', 'Extension ID: ')}
                  {chrome.runtime.id}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(chrome.runtime.id);
                    onToast?.(L('已复制插件 ID', 'Copied Extension ID'));
                  }}
                  className="text-blue-600 dark:text-blue-400 font-semibold shrink-0 cursor-pointer"
                >
                  {L('复制 ID', 'Copy ID')}
                </button>
                <a className="rounded-lg bg-blue-600 text-white px-2 py-1.5 shrink-0"
                  href={`asterwarden://pair/${chrome.runtime.id}`}>
                  {L('唤醒并配对','Pair desktop')}
                </a>
              </div>
            )}
            <div className="space-y-1">
              <div className="text-[11px] text-slate-500">
                {L('已禁用自动填充的域名（右键网页可一键添加）', 'Blocked domains (right-click any page to add)')}
              </div>
              {(settings.blockedDomains || []).length === 0 ? (
                <div className="text-[11px] text-slate-400">{L('暂无黑名单域名', 'No blocked domains')}</div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {(settings.blockedDomains || []).map((domain) => (
                    <span
                      key={domain}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-[11px] text-slate-700 dark:text-slate-200"
                    >
                      {domain}
                      <button
                        type="button"
                        onClick={() =>
                          onUpdateSettings({
                            blockedDomains: (settings.blockedDomains || []).filter((d) => d !== domain),
                          })
                        }
                        className="text-slate-400 hover:text-rose-500 cursor-pointer"
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // --- LEVEL 1 ROOT SETTINGS ---
  return (
    <div className="flex flex-col h-full overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3 animate-fade-up">
      {/* 1. Clickable Account Summary Card -> Account Sub-Page */}
      <div
        onClick={() => setSubPage('account')}
        className="p-3.5 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 hover:border-blue-400/60 dark:hover:border-blue-500/50 shadow-2xs flex items-center gap-3 transition cursor-pointer"
      >
        <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 text-white font-bold flex items-center justify-center shadow-xs shrink-0">
          {(account.name || account.email).slice(0, 1).toUpperCase()}
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-slate-900 dark:text-white truncate">
            {account.name || account.email}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
            {account.email}
          </div>
          <div className="text-[10px] text-slate-400 truncate">{serverLabel}</div>
        </div>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSync();
          }}
          disabled={syncing}
          title={L('立即同步', 'Sync now')}
          className="p-2 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-200 transition cursor-pointer shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin text-blue-500' : ''}`} />
        </button>
        <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
      </div>

      {/* 2. Push & Security Health Group */}
      <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs divide-y divide-slate-100 dark:divide-slate-800/80 overflow-hidden">
        <button
          type="button"
          onClick={onOpenDeviceRequests}
          className="w-full p-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 flex items-center justify-between gap-3 transition text-left cursor-pointer"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-500/15 dark:text-blue-400 flex items-center justify-center shrink-0">
              <BellRing className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  {L('设备登录推送', 'Device Login Requests')}
                </span>
                {pendingRequestCount > 0 && (
                  <span className="px-1.5 py-0.5 rounded-full bg-blue-600 text-white text-[10px] font-bold leading-none">
                    {pendingRequestCount}
                  </span>
                )}
              </div>
              <div className="text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                {pendingRequestCount > 0
                  ? L(`${pendingRequestCount} 条待批准请求`, `${pendingRequestCount} pending approval`)
                  : L('查看并批准其他设备的登录请求', 'Review & approve login requests')}
              </div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
        </button>

        <button
          type="button"
          onClick={onOpenWatchtower}
          className="w-full p-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 flex items-center justify-between gap-3 transition text-left cursor-pointer"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 ${
                watchtowerIssues > 0
                  ? 'bg-amber-50 text-amber-600 dark:bg-amber-500/15 dark:text-amber-400'
                  : 'bg-emerald-50 text-emerald-600 dark:bg-emerald-500/15 dark:text-emerald-400'
              }`}
            >
              {watchtowerIssues > 0 ? (
                <ShieldAlert className="w-4 h-4" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {L('安全体检 (Watchtower)', 'Vault Watchtower')}
              </div>
              <div className="text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                {L(`安全分 ${watchtowerScore}`, `Score ${watchtowerScore}`)} ·{' '}
                {watchtowerIssues > 0
                  ? L(`${watchtowerIssues} 项待优化`, `${watchtowerIssues} issues found`)
                  : L('状态良好', 'All good')}
              </div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
        </button>
      </div>

      {/* 3. Categorized Preferences Sub-Pages */}
      <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs divide-y divide-slate-100 dark:divide-slate-800/80 overflow-hidden">
        <button
          type="button"
          onClick={() => setSubPage('appearance')}
          className="w-full p-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 flex items-center justify-between gap-3 transition text-left cursor-pointer"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-sky-50 text-sky-600 dark:bg-sky-500/15 dark:text-sky-400 flex items-center justify-center shrink-0">
              <Palette className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {L('语言与外观', 'Language & Appearance')}
              </div>
              <div className="text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                {langSummary} · {themeSummary}
              </div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
        </button>

        <button
          type="button"
          onClick={() => setSubPage('security')}
          className="w-full p-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 flex items-center justify-between gap-3 transition text-left cursor-pointer"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-400 flex items-center justify-center shrink-0">
              <Lock className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {L('安全与自动填充', 'Security & Autofill')}
              </div>
              <div className="text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                {L(`自动锁定 ${lockSummary}`, `Auto-lock ${lockSummary}`)}
              </div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
        </button>

        <button
          type="button"
          onClick={() => setSubPage('advanced')}
          className="w-full p-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 flex items-center justify-between gap-3 transition text-left cursor-pointer"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300 flex items-center justify-center shrink-0">
              <SlidersHorizontal className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {L('文件夹与桌面端联动', 'Folders & Desktop Pairing')}
              </div>
              <div className="text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                {L(
                  `黑名单域名 ${(settings.blockedDomains || []).length} 个 · 桌面配对`,
                  `${(settings.blockedDomains || []).length} blocked · desktop pairing`,
                )}
              </div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
        </button>
      </div>

      {/* 4. Quick Lock Button */}
      <button
        type="button"
        onClick={onLock}
        className="w-full flex items-center justify-center gap-1.5 py-2.5 rounded-xl bg-slate-200/75 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 transition cursor-pointer"
      >
        <Lock className="w-3.5 h-3.5" />
        {t('lockNow')}
      </button>

      <div className="text-center text-[10px] text-slate-400 pb-1 space-y-0.5">
        <div>
          Aster Warden v
          {typeof chrome !== 'undefined' && chrome.runtime?.getManifest
            ? chrome.runtime.getManifest().version
            : '1.1.0'}{' '}
          · Core v
          {typeof chrome !== 'undefined' && chrome.runtime?.getManifest
            ? chrome.runtime.getManifest().version
            : '1.1.0'}
        </div>
        <div>
          {L('兼容 Bitwarden / Vaultwarden V1 & V2', 'Bitwarden / Vaultwarden V1 & V2 Compatible')}
          {account.serverVersion ? ` · ${account.serverVersion}` : ''}
        </div>
        <div className="pt-1 flex items-center justify-center gap-3 text-[10.5px]">
          <a
            href="https://www.asterwarden.com"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline"
          >
            {L('官方网站', 'Official Website')}
            <ExternalLink className="w-2.5 h-2.5" />
          </a>
          <span className="text-slate-300 dark:text-slate-600">·</span>
          <a
            href="https://github.com/AsterWardenCom/asterwarden"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline"
          >
            GitHub
            <ExternalLink className="w-2.5 h-2.5" />
          </a>
        </div>
      </div>
      {confirmModal}
    </div>
  );
}
