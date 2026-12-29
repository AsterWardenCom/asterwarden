import React, { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Copy, ExternalLink, Fingerprint, Lock, Search } from 'lucide-react';
import type { CipherType } from '../types';
import { IS_MAC, MOD_SHORT } from '../types';
import { useI18n } from '../i18n';
interface QuickItem {
  id: string;
  name: string;
  type: CipherType;
  username: string;
  hosts: string[];
  reprompt: boolean;
  hasTotp: boolean;
  hasPasskey: boolean;
}
interface QuickSnapshot {
  accountId: string | null;
  unlocked: boolean;
  biometricEnabled: boolean;
  items: QuickItem[];
}
const EMPTY: QuickSnapshot = {accountId: null, unlocked: false, biometricEnabled: false, items: []};

export function formatQuickCopyStatus(
  clearSecs: number,
  L: (zh: string, en: string) => string,
): string {
  if (clearSecs > 0) {
    return L(
      `已复制，${clearSecs} 秒后清空剪贴板`,
      `Copied. Clipboard clears in ${clearSecs} seconds.`,
    );
  }
  return L('已复制', 'Copied.');
}

export const QuickAccessWindow: React.FC = () => {
  const { L } = useI18n();
  const [snapshot, setSnapshot] = useState(EMPTY);
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [clipboardClearSecs, setClipboardClearSecs] = useState<number>(30);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let version = 0;
    const refreshPrefs = () => {
      window.asterwarden
        .getAppPrefs()
        .then((prefs) => {
          if (typeof prefs?.clipboardClearSecs === 'number') {
            setClipboardClearSecs(prefs.clipboardClearSecs);
          }
        })
        .catch(() => {});
    };
    const syncLatest = async () => {
      const request = ++version;
      refreshPrefs();
      try {
        const data = await window.asterwarden.invoke<QuickSnapshot>('quick_snapshot');
        if (request !== version) return;
        setSnapshot(data);
        if (!data.unlocked) { setQuery(''); setStatusMsg(null); }
        requestAnimationFrame(() => inputRef.current?.focus());
      } catch { if (request === version) setSnapshot(EMPTY); }
    };
    const clear = () => {
      ++version;
      setSnapshot(EMPTY); setQuery(''); setSelectedIdx(0); setStatusMsg(null);
    };
    const unsub = window.asterwarden.onOpenQuickAccess(() => { clear(); void syncLatest(); });
    const stop = window.asterwarden.onEngineEvent(({event}) => {
      if (event === 'quick_clear') clear();
      if (event === 'quick_refresh' && !document.hidden) void syncLatest();
    });
    if (!document.hidden) void syncLatest();
    else refreshPrefs();
    return () => { ++version; unsub(); stop(); };
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return snapshot.items.slice(0, 20);
    return snapshot.items
      .filter(
        (i) =>
          i.name.toLowerCase().includes(q) ||
          i.username.toLowerCase().includes(q) ||
          i.hosts.some((u) => u.toLowerCase().includes(q)),
      )
      .slice(0, 20);
  }, [snapshot.items, query]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  const copy = async (item: QuickItem, field: 'primary' | 'username' | 'totp') => {
    if (item.reprompt) return window.asterwarden.showMainWindow(item.id);
    try {
      await window.asterwarden.invoke('quick_copy', {
        accountId: snapshot.accountId,
        id: item.id,
        field,
        clearSecs: clipboardClearSecs,
      });
      setStatusMsg(formatQuickCopyStatus(clipboardClearSecs, L));
      setTimeout(() => void window.asterwarden.hideQuickAccess(), 320);
    } catch {
      setStatusMsg(L('无法复制，请打开主窗口查看', 'Cannot copy. Open the main window.'));
    }
  };
  const copyPrimarySecret = (item: QuickItem) => copy(item,'primary');
  const copyUsername = (item: QuickItem) => copy(item,'username');
  const copyTotp = (item: QuickItem) => copy(item,'totp');

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      void window.asterwarden.hideQuickAccess();
      return;
    }
    if (!snapshot.unlocked || filtered.length === 0) return;

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIdx((i) => Math.min(i + 1, filtered.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIdx((i) => Math.max(i - 1, 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const target = filtered[selectedIdx];
      if (!target) return;
      if (e.ctrlKey || e.metaKey) {
        void window.asterwarden.showMainWindow(target.id);
      } else {
        void copyPrimarySecret(target);
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'u') {
      e.preventDefault();
      const target = filtered[selectedIdx];
      if (target) void copyUsername(target);
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 't') {
      e.preventDefault();
      const target = filtered[selectedIdx];
      if (target) void copyTotp(target);
    }
  };

  const quickBiometricUnlock = async () => {
    try {
      await window.asterwarden.invoke('unlock_biometric');
      setTimeout(() => inputRef.current?.focus(), 40);
    } catch (e) {
      setStatusMsg(String(e));
    }
  };

  const bioName = IS_MAC ? 'Touch ID' : 'Windows Hello';

  return (
    <div className="h-full w-full p-2.5 flex flex-col" onKeyDown={handleKeyDown}>
      <motion.div
        initial={{ opacity: 0, scale: 0.97, y: -6 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ duration: 0.14 }}
        className="flex-1 flex flex-col rounded-2xl bg-white/95 dark:bg-[#111827]/95 backdrop-blur-2xl border border-slate-200/90 dark:border-slate-700/80 shadow-2xl overflow-hidden"
      >
        {/* Search header */}
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-200/80 dark:border-slate-800 app-drag">
          <Search className="w-5 h-5 text-blue-500 shrink-0 app-no-drag" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={
              snapshot.unlocked
                ? L(
                    'Aster Warden 快速访问 — 搜索账号、网址、银行卡、SSH 密钥...',
                    'Aster Warden Quick Access — Search logins, cards, SSH keys...',
                  )
                : L(
                    '密码库已锁定 — 请解锁后使用快速访问',
                    'Vault is locked — Unlock to use Quick Access',
                  )
            }
            disabled={!snapshot.unlocked}
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none app-no-drag"
          />
          <kbd className="px-1.5 py-0.5 rounded-md text-[10px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-500 border border-slate-200 dark:border-slate-700">
            ESC
          </kbd>
        </div>

        {/* Body */}
        {!snapshot.unlocked ? (
          <div className="flex-1 flex flex-col items-center justify-center p-6 text-center gap-3">
            <div className="w-12 h-12 rounded-2xl bg-blue-600/12 flex items-center justify-center">
              <Lock className="w-6 h-6 text-blue-500" />
            </div>
            <div className="text-sm font-semibold text-slate-900 dark:text-white">
              {L('Aster Warden 当前已锁定', 'Aster Warden is locked')}
            </div>
            <div className="flex gap-2">
              {snapshot.biometricEnabled && (
                <button
                  onClick={quickBiometricUnlock}
                  className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                >
                  <Fingerprint className="w-4 h-4" />
                  {L(`${bioName} 解锁`, `Unlock with ${bioName}`)}
                </button>
              )}
              <button
                onClick={() => void window.asterwarden.showMainWindow()}
                className="px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold cursor-pointer"
              >
                {L('打开主窗口解锁', 'Open Main Window')}
              </button>
            </div>
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto p-2 space-y-0.5">
            {filtered.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-400">
                {L(`没有匹配「${query}」的项目`, `No items matching "${query}"`)}
              </div>
            ) : (
              filtered.map((item, idx) => {
                const active = idx === selectedIdx;
                return (
                  <div
                    key={item.id}
                    onMouseEnter={() => setSelectedIdx(idx)}
                    onClick={() => void copyPrimarySecret(item)}
                    className={`px-3 py-2.5 rounded-xl flex items-center justify-between gap-3 cursor-pointer transition ${
                      active
                        ? 'bg-blue-600/12 dark:bg-blue-500/20 ring-1 ring-blue-500/30'
                        : 'hover:bg-slate-100/70 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-600 grid place-items-center font-semibold">
                        {item.reprompt ? <Lock className="w-4 h-4"/> : item.name.slice(0,1).toUpperCase()}
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="text-sm font-medium text-slate-900 dark:text-white truncate">
                            {item.name}
                          </span>
                          {item.hasTotp && (
                            <span className="shrink-0 px-1 py-0.2 rounded text-[9px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-400">
                              2FA
                            </span>
                          )}
                          {item.hasPasskey && (
                            <span className="shrink-0 px-1 py-0.2 rounded text-[9px] font-semibold bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300">
                              Passkey
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                          {item.reprompt ? L('需在主窗口验证', 'Verify in main window') : item.username || item.hosts[0] || item.type}
                        </div>
                      </div>
                    </div>

                    <div
                      className="flex items-center gap-1 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {item.username && (
                        <button
                          onClick={() => void copyUsername(item)}
                          title={L(`复制用户名 (${MOD_SHORT} + U)`, `Copy username (${MOD_SHORT} + U)`)}
                          className="px-2 py-1 rounded-lg text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer"
                        >
                          {L('账号', 'User')}
                        </button>
                      )}
                      {item.hasTotp && (
                        <button
                          onClick={() => void copyTotp(item)}
                          title={L(`复制 TOTP (${MOD_SHORT} + T)`, `Copy OTP (${MOD_SHORT} + T)`)}
                          className="px-2 py-1 rounded-lg text-[11px] font-medium bg-blue-600/12 text-blue-600 dark:text-blue-400 hover:bg-blue-600/20 cursor-pointer"
                        >
                          OTP
                        </button>
                      )}
                      {!item.reprompt && <button
                        onClick={() => void copyPrimarySecret(item)}
                        title={L('复制密码 (Enter)', 'Copy password (Enter)')}
                        className="p-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>}
                      <button
                        onClick={() => void window.asterwarden.showMainWindow(item.id)}
                        title={L(`在主窗口查看 (${MOD_SHORT} + Enter)`, `Open in main window (${MOD_SHORT} + Enter)`)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {/* Footer hints */}
        <div className="px-4 py-2 border-t border-slate-200/80 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/60 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
          {statusMsg ? (
            <span className="text-emerald-600 dark:text-emerald-400 font-medium">{statusMsg}</span>
          ) : (
            <div className="flex items-center gap-3">
              <span>↵ {L('复制密码', 'Copy secret')}</span>
              <span>
                {MOD_SHORT} + U {L('账号', 'User')}
              </span>
              <span>
                {MOD_SHORT} + T {L('验证码', 'OTP')}
              </span>
              <span>
                {MOD_SHORT} + ↵ {L('打开详情', 'Open')}
              </span>
            </div>
          )}
          <span className="font-mono text-[10px] opacity-70">Quick Access</span>
        </div>
      </motion.div>
    </div>
  );
};
