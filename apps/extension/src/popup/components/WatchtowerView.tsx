import React, { useMemo } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ChevronRight,
  CopyCheck,
  GlobeLock,
  KeyRound,
  ShieldCheck,
  ShieldEllipsis,
} from 'lucide-react';
import { VaultItem } from '../../core/types';
import { analyzeVaultSecurity } from '../../core/watchtower';
import { useExtI18n } from '../i18n';
import { ItemAvatar } from './BrandIcon';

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

export function WatchtowerView({
  items,
  iconBaseUrl,
  showFavicons,
  onSelectItem,
  onBack,
}: {
  items: VaultItem[];
  iconBaseUrl: string;
  showFavicons: boolean;
  onSelectItem: (item: VaultItem) => void;
  onBack?: () => void;
}) {
  const { L } = useExtI18n();
  const report = useMemo(() => analyzeVaultSecurity(items), [items]);

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - report.score / 100);
  const scoreColor =
    report.score >= 85 ? '#10B981' : report.score >= 60 ? '#F59E0B' : '#EF4444';
  const scoreTitle =
    report.score >= 85
      ? L('密码库健康状态极佳', 'Excellent vault health')
      : report.score >= 60
        ? L('存在可优化的安全项', 'Some security improvements available')
        : L('建议尽快加固弱密码', 'Action recommended for weak passwords');

  const allClean =
    report.weakItems.length === 0 &&
    report.reusedGroups.length === 0 &&
    report.unsecuredHttpItems.length === 0 &&
    report.missing2faItems.length === 0;

  return (
    <div className="flex flex-col h-full animate-slide-in">
      {onBack && (
        <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            {L('返回设置', 'Back to Settings')}
          </button>
          <span className="text-xs font-semibold text-slate-900 dark:text-white">
            {L('安全体检 · Watchtower', 'Vault Watchtower')}
          </span>
          <span className="w-12" />
        </div>
      )}
      <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3.5">
      {/* Score Hero Card */}
      <div className="p-4 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-xs flex items-center gap-4">
        <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
          <svg className="w-20 h-20 -rotate-90" viewBox="0 0 80 80">
            <circle
              cx="40"
              cy="40"
              r={radius}
              fill="none"
              stroke="currentColor"
              strokeWidth="6.5"
              className="text-slate-100 dark:text-slate-800"
            />
            <circle
              cx="40"
              cy="40"
              r={radius}
              fill="none"
              stroke={scoreColor}
              strokeWidth="6.5"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className="transition-all duration-700 ease-out"
            />
          </svg>
          <div className="absolute text-center">
            <div className="text-xl font-bold font-mono-code text-slate-900 dark:text-white leading-none">
              {report.score}
            </div>
            <div className="text-[9px] text-slate-400 mt-0.5">{L('安全分', 'Score')}</div>
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-slate-900 dark:text-white">{scoreTitle}</div>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
            {L('已本地安全体检登录账号（零数据上传）', 'Logins scanned locally (zero data uploaded)')}: {report.totalLogins}
          </p>
          <div className="mt-2 inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-50 dark:bg-emerald-500/15 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="w-3 h-3" />
            {L('Watchtower 本地零知识扫描', 'Watchtower local zero-knowledge scan')}
          </div>
        </div>
      </div>

      {allClean && (
        <div className="p-6 text-center rounded-2xl bg-emerald-50/70 dark:bg-emerald-500/10 border border-emerald-200/70 dark:border-emerald-500/25">
          <ShieldCheck className="w-9 h-9 mx-auto text-emerald-500" />
          <div className="mt-2 text-sm font-semibold text-emerald-900 dark:text-emerald-200">
            {L('所有账号均处于良好防护状态', 'All accounts are well protected')}
          </div>
          <p className="mt-1 text-xs text-emerald-700/80 dark:text-emerald-300/80">
            {L('未发现弱密码、重复密码或不安全链接。', 'No weak passwords, reused passwords, or insecure links found.')}
          </p>
        </div>
      )}

      {/* Weak Passwords */}
      {report.weakItems.length > 0 && (
        <section>
          <div className="flex items-center justify-between px-1 mb-1.5">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-rose-600 dark:text-rose-400">
              <AlertTriangle className="w-3.5 h-3.5" />
              {L('弱密码', 'Weak Passwords')} ({report.weakItems.length})
            </span>
          </div>
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
            {report.weakItems.map(({ item, label, entropyBits }) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectItem(item)}
                className="w-full flex items-center gap-2.5 px-3 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition text-left cursor-pointer"
              >
                <ItemAvatar
                  item={item}
                  iconBaseUrl={iconBaseUrl}
                  showFavicons={showFavicons}
                  size="sm"
                />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                    {item.name}
                  </div>
                  <div className="text-[11px] text-rose-500 dark:text-rose-400">
                    {L('强度', 'Strength')}: {localizeStrengthLabel(label, L)} ({entropyBits} bits)
                  </div>
                </div>
                <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Reused Passwords */}
      {report.reusedGroups.length > 0 && (
        <section>
          <div className="flex items-center justify-between px-1 mb-1.5">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-amber-600 dark:text-amber-400">
              <CopyCheck className="w-3.5 h-3.5" />
              {L('重复使用的密码', 'Reused Passwords')} ({report.reusedGroups.reduce((a, g) => a + g.count, 0)})
            </span>
          </div>
          <div className="space-y-2">
            {report.reusedGroups.map((group, gIdx) => (
              <div
                key={gIdx}
                className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80"
              >
                <div className="px-3 py-1.5 bg-amber-50/70 dark:bg-amber-500/10 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                  {L('共用同一密码的账号', 'Accounts sharing this password')}: {group.count}
                </div>
                {group.items.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onSelectItem(item)}
                    className="w-full flex items-center gap-2.5 px-3 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition text-left cursor-pointer"
                  >
                    <ItemAvatar
                      item={item}
                      iconBaseUrl={iconBaseUrl}
                      showFavicons={showFavicons}
                      size="sm"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                        {item.name}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {item.login?.username || L('无用户名', 'No username')}
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                  </button>
                ))}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Unsecured HTTP */}
      {report.unsecuredHttpItems.length > 0 && (
        <section>
          <div className="flex items-center gap-1.5 px-1 mb-1.5 text-[11px] font-semibold text-orange-600 dark:text-orange-400">
            <GlobeLock className="w-3.5 h-3.5" />
            {L('未加密 HTTP 网站', 'Unsecured HTTP Websites')} ({report.unsecuredHttpItems.length})
          </div>
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
            {report.unsecuredHttpItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectItem(item)}
                className="w-full flex items-center gap-2.5 px-3 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition text-left cursor-pointer"
              >
                <ItemAvatar
                  item={item}
                  iconBaseUrl={iconBaseUrl}
                  showFavicons={showFavicons}
                  size="sm"
                />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                    {item.name}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {item.login?.uris[0]?.uri}
                  </div>
                </div>
                <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Missing 2FA on Major Sites */}
      {report.missing2faItems.length > 0 && (
        <section>
          <div className="flex items-center gap-1.5 px-1 mb-1.5 text-[11px] font-semibold text-blue-600 dark:text-blue-400">
            <ShieldEllipsis className="w-3.5 h-3.5" />
            {L('建议开启 2FA 两步验证', '2FA Recommended')} ({report.missing2faItems.length})
          </div>
          <div className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
            {report.missing2faItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectItem(item)}
                className="w-full flex items-center gap-2.5 px-3 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition text-left cursor-pointer"
              >
                <ItemAvatar
                  item={item}
                  iconBaseUrl={iconBaseUrl}
                  showFavicons={showFavicons}
                  size="sm"
                />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                    {item.name}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {L('支持 TOTP 验证器 · 点击添加密钥', 'Supports TOTP · Click to add secret')}
                  </div>
                </div>
                <KeyRound className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              </button>
            ))}
          </div>
        </section>
      )}
      </div>
    </div>
  );
}
