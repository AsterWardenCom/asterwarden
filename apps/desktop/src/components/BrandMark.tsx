import React, { useEffect, useState } from 'react';
import { CreditCard, FileText, KeyRound, Terminal, User } from 'lucide-react';
import {
  BUILTIN_TEMPLATES,
  findTemplateSpec,
  resolveTemplateId,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import type { AccountMetadata, VaultItem, VaultItemSummary } from '../types';
import { TemplateIcon } from './TemplatePanels';

/**
 * AsterWarden Iconic `*` (6-Spoke Geometric Asterisk) Brand Mark
 */
export const AsterLogo: React.FC<{ size?: number; className?: string }> = ({
  size = 24,
  className = '',
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={`shrink-0 ${className}`}
  >
    <defs>
      <linearGradient id="aw-ast-grad" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#3B82F6" />
        <stop offset="55%" stopColor="#2563EB" />
        <stop offset="100%" stopColor="#1D4ED8" />
      </linearGradient>
    </defs>
    <rect x="2" y="2" width="60" height="60" rx="14" fill="url(#aw-ast-grad)" />
    <rect
      x="2.75"
      y="2.75"
      width="58.5"
      height="58.5"
      rx="13.25"
      stroke="white"
      strokeOpacity="0.18"
      strokeWidth="1.5"
    />
    <g stroke="#FFFFFF" strokeWidth="7.25" strokeLinecap="round">
      <line x1="32" y1="13" x2="32" y2="51" />
      <line x1="15.5" y1="22.5" x2="48.5" y2="41.5" />
      <line x1="48.5" y1="22.5" x2="15.5" y2="41.5" />
    </g>
  </svg>
);

export function resolveIconBaseUrl(account: AccountMetadata | null): string {
  if (!account || account.isDemo) return 'https://icons.bitwarden.net';
  if (account.server.preset === 'eu') return 'https://icons.bitwarden.eu';
  if (account.server.preset === 'custom' && account.server.baseUrl) {
    const clean = account.server.baseUrl.trim().replace(/\/+$/, '');
    return `${clean}/icons`;
  }
  return 'https://icons.bitwarden.net';
}

export function extractFaviconHost(item: VaultItem | VaultItemSummary): string | null {
  if (item.cipherType !== 'Login') return null;
  const raw = ('subtitle' in item ? undefined : item.login?.uriItems?.[0]?.uri) || item.login?.uris?.[0];
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('androidapp://') || trimmed.startsWith('iosapp://')) {
    return null;
  }
  try {
    const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const host = new URL(normalized).hostname;
    if (!host || !host.includes('.') || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      return null;
    }
    return host;
  } catch {
    return null;
  }
}

interface ItemAvatarProps {
  item: VaultItem | VaultItemSummary;
  iconBaseUrl: string;
  templates?: VaultTemplateSpec[];
  selected?: boolean;
  size?: 'sm' | 'lg';
}

export const ItemAvatar: React.FC<ItemAvatarProps> = ({
  item,
  iconBaseUrl,
  templates = BUILTIN_TEMPLATES,
  selected = false,
  size = 'sm',
}) => {
  const host = extractFaviconHost(item);
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
  }, [host, item.id]);

  const boxCls =
    size === 'lg'
      ? 'w-13 h-13 rounded-2xl'
      : 'w-8 h-8 rounded-lg';

  const iconSize = size === 'lg' ? 'w-6 h-6' : 'w-4 h-4';

  // Extended Template Badge (unified across Desktop, Extension & Android!)
  const templateSpec = findTemplateSpec(resolveTemplateId(item), templates);
  if (templateSpec) {
    if (size === 'lg') {
      return (
        <div
          className={`${boxCls} shrink-0 flex items-center justify-center shadow-lg text-white`}
          style={{
            background: `linear-gradient(135deg, ${templateSpec.accent}, ${templateSpec.accent}cc)`,
          }}
        >
          <TemplateIcon icon={templateSpec.icon} className={iconSize} />
        </div>
      );
    }
    return (
      <div
        className={`${boxCls} shrink-0 flex items-center justify-center ${
          selected ? 'bg-white/22 text-white' : ''
        }`}
        style={
          selected
            ? undefined
            : {
                backgroundColor: `${templateSpec.accent}1f`,
                border: `1px solid ${templateSpec.accent}33`,
                color: templateSpec.accent,
              }
        }
      >
        <TemplateIcon icon={templateSpec.icon} className={iconSize} />
      </div>
    );
  }

  // Website Favicon for Login items (crisp light backing so dark logos stay sharp in dark mode & selected blue rows!)
  if (host && !imgFailed && iconBaseUrl) {
    const src = `${iconBaseUrl.replace(/\/+$/, '')}/${encodeURIComponent(host)}/icon.png`;
    return (
      <div
        className={`${boxCls} shrink-0 flex items-center justify-center overflow-hidden ${
          selected
            ? 'bg-white shadow-sm ring-1 ring-white/40'
            : 'bg-white dark:bg-slate-100 border border-slate-200/80 dark:border-slate-700/60 shadow-2xs'
        }`}
      >
        <img
          src={src}
          alt=""
          loading="lazy"
          onError={() => setImgFailed(true)}
          className={size === 'lg' ? 'w-8 h-8 object-contain' : 'w-5 h-5 object-contain'}
        />
      </div>
    );
  }

  if (item.cipherType === 'Login' && item.name.trim()) {
    const colors = ['#365eaa','#5f55b5','#0f8174','#9c4a68','#945023','#306077'];
    const hash = Array.from(item.name).reduce((n, c) => (31 * n + c.charCodeAt(0)) >>> 0, 0);
    return <span aria-hidden className={`${boxCls} grid place-items-center font-semibold text-white ${size === 'lg' ? 'text-xl' : 'text-sm'}`}
      style={{backgroundColor: selected ? 'rgb(255 255 255 / 22%)' : colors[hash % colors.length]}}>
      {Array.from(item.name.trim())[0].toUpperCase()}
    </span>;
  }

  // Large gradient badge for Detail Header
  if (size === 'lg') {
    const grad =
      item.cipherType === 'Login'
        ? 'from-blue-500 to-indigo-600'
        : item.cipherType === 'Card'
          ? 'from-emerald-500 to-teal-600'
          : item.cipherType === 'Identity'
            ? 'from-violet-500 to-purple-600'
            : item.cipherType === 'SshKey'
              ? 'from-amber-500 to-orange-600'
              : 'from-slate-500 to-slate-700';

    return (
      <div
        className={`${boxCls} shrink-0 bg-gradient-to-br ${grad} flex items-center justify-center shadow-lg text-white`}
      >
        {item.cipherType === 'Login' && <KeyRound className={iconSize} />}
        {item.cipherType === 'Card' && <CreditCard className={iconSize} />}
        {item.cipherType === 'Identity' && <User className={iconSize} />}
        {item.cipherType === 'SshKey' && <Terminal className={iconSize} />}
        {item.cipherType === 'SecureNote' && <FileText className={iconSize} />}
      </div>
    );
  }

  // Compact list icon (pure white with frosted white/20 backing when selected for maximum contrast!)
  const iconColor = selected
    ? 'text-white'
    : item.cipherType === 'Login'
      ? 'text-blue-500'
      : item.cipherType === 'Card'
        ? 'text-emerald-500'
        : item.cipherType === 'Identity'
          ? 'text-violet-500'
          : item.cipherType === 'SshKey'
            ? 'text-amber-500'
            : 'text-slate-400';

  return (
    <div
      className={`${boxCls} shrink-0 flex items-center justify-center ${
        selected
          ? 'bg-white/22 text-white'
          : 'bg-white dark:bg-[#171f2e] border border-[var(--aw-border)]'
      }`}
    >
      {item.cipherType === 'Login' && <KeyRound className={`${iconSize} ${iconColor}`} />}
      {item.cipherType === 'Card' && <CreditCard className={`${iconSize} ${iconColor}`} />}
      {item.cipherType === 'Identity' && <User className={`${iconSize} ${iconColor}`} />}
      {item.cipherType === 'SshKey' && <Terminal className={`${iconSize} ${iconColor}`} />}
      {item.cipherType === 'SecureNote' && <FileText className={`${iconSize} ${iconColor}`} />}
    </div>
  );
};
