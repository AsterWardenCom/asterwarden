import React, { useState } from 'react';
import { CreditCard, FileText, Globe, Terminal, User } from 'lucide-react';
import {
  BUILTIN_TEMPLATES,
  findTemplateSpec,
  resolveTemplateId,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import { CipherType, UriMatchType, VaultItem } from '../../core/types';
import { isIpLiteral } from '../../core/psl';
import { getDisplayHost, parseUrlSafe } from '../../core/uri-match';
import { ExtTemplateIcon } from './TemplatePanels';

const BLOCKED_FAVICON_SUFFIXES = [
  '.local',
  '.internal',
  '.lan',
  '.corp',
  '.home',
  '.arpa',
  '.onion',
  '.localhost',
  '.localdomain',
  '.example.org',
];

export function sanitizeAccentColor(raw: string | undefined, fallback = '#6366f1'): string {
  return raw && /^#[0-9a-fA-F]{6}$/.test(raw.trim()) ? raw.trim() : fallback;
}

export function extractSafeFaviconHost(
  rawUri: string,
  matchType?: UriMatchType | null
): string | null {
  if (!rawUri || matchType === UriMatchType.RegularExpression) return null;
  const parsed = parseUrlSafe(rawUri);
  if (!parsed || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) return null;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || !host.includes('.') || host === 'localhost') return null;
  if (isIpLiteral(host)) return null;
  if (BLOCKED_FAVICON_SUFFIXES.some((suffix) => host.endsWith(suffix))) return null;
  return host.replace(/^www\./i, '');
}

export function AsterLogo({ size = 36, className = '' }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
    >
      <defs>
        <linearGradient id="aw-bg-grad" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="55%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#1D4ED8" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="14" fill="url(#aw-bg-grad)" />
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
}

const GRADIENT_PALETTES = [
  'from-blue-500 to-indigo-600',
  'from-emerald-500 to-teal-600',
  'from-violet-500 to-purple-600',
  'from-amber-500 to-orange-600',
  'from-rose-500 to-pink-600',
  'from-cyan-500 to-sky-600',
  'from-slate-600 to-slate-800',
];

function hashString(str: string): number {
  let h = 0;
  for (let i = 0; i < str.length; i++) {
    h = (h * 31 + str.charCodeAt(i)) >>> 0;
  }
  return h;
}

export function ItemAvatar({
  item,
  iconBaseUrl,
  showFavicons,
  templates = BUILTIN_TEMPLATES,
  size = 'md',
}: {
  item: VaultItem;
  iconBaseUrl: string;
  showFavicons: boolean;
  templates?: VaultTemplateSpec[];
  size?: 'sm' | 'md' | 'lg';
}) {
  const [imgError, setImgError] = useState(false);

  const dims =
    size === 'sm'
      ? 'w-8 h-8 rounded-[9px] text-xs'
      : size === 'lg'
        ? 'w-11 h-11 rounded-[13px] text-base'
        : 'w-9 h-9 rounded-[10px] text-sm';

  // Extended Template Badge (unified with Desktop & Android!)
  const templateSpec = findTemplateSpec(resolveTemplateId(item), templates);
  if (templateSpec) {
    const accent = sanitizeAccentColor(templateSpec.accent);
    const iconCls = size === 'lg' ? 'w-5 h-5' : 'w-4 h-4';
    if (size === 'lg') {
      return (
        <div
          className={`${dims} shrink-0 flex items-center justify-center text-white shadow-xs`}
          style={{
            background: `linear-gradient(135deg, ${accent}, ${accent}cc)`,
          }}
        >
          <ExtTemplateIcon icon={templateSpec.icon} className={iconCls} />
        </div>
      );
    }
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center`}
        style={{
          backgroundColor: `${accent}1f`,
          border: `1px solid ${accent}33`,
          color: accent,
        }}
      >
        <ExtTemplateIcon icon={templateSpec.icon} className={iconCls} />
      </div>
    );
  }

  if (item.type === CipherType.Card) {
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center bg-gradient-to-br from-emerald-500 to-teal-600 text-white shadow-xs`}
      >
        <CreditCard className={size === 'lg' ? 'w-5 h-5' : 'w-4 h-4'} />
      </div>
    );
  }

  if (item.type === CipherType.Identity) {
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center bg-gradient-to-br from-violet-500 to-indigo-600 text-white shadow-xs`}
      >
        <User className={size === 'lg' ? 'w-5 h-5' : 'w-4 h-4'} />
      </div>
    );
  }

  if (item.type === CipherType.SecureNote) {
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center bg-gradient-to-br from-amber-500 to-orange-500 text-white shadow-xs`}
      >
        <FileText className={size === 'lg' ? 'w-5 h-5' : 'w-4 h-4'} />
      </div>
    );
  }

  if (item.type === CipherType.SshKey) {
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center bg-gradient-to-br from-slate-700 to-slate-900 text-amber-400 shadow-xs`}
      >
        <Terminal className={size === 'lg' ? 'w-5 h-5' : 'w-4 h-4'} />
      </div>
    );
  }

  // Login item: try Bitwarden icons server favicon if enabled
  const firstUri = item.login?.uris[0];
  const rawUri = firstUri?.uri || '';
  const host = getDisplayHost(rawUri);
  const safeFaviconHost = extractSafeFaviconHost(rawUri, firstUri?.match);
  const canFetchIcon = Boolean(showFavicons && !imgError && safeFaviconHost);

  if (canFetchIcon && safeFaviconHost) {
    return (
      <div
        className={`${dims} shrink-0 flex items-center justify-center bg-white dark:bg-slate-800 border border-slate-200/80 dark:border-slate-700/80 shadow-xs overflow-hidden p-1.5`}
      >
        <img
          src={`${iconBaseUrl}/${encodeURIComponent(safeFaviconHost)}/icon.png`}
          alt=""
          referrerPolicy="no-referrer"
          className="w-full h-full object-contain rounded-[4px]"
          loading="lazy"
          decoding="async"
          onError={() => setImgError(true)}
        />
      </div>
    );
  }

  const label = (item.name || host || '?').trim();
  const initial = label.slice(0, 1).toUpperCase();
  const palette = GRADIENT_PALETTES[hashString(label) % GRADIENT_PALETTES.length];

  return (
    <div
      className={`${dims} shrink-0 flex items-center justify-center bg-gradient-to-br ${palette} text-white font-semibold shadow-xs select-none`}
    >
      {initial || <Globe className="w-4 h-4" />}
    </div>
  );
}
