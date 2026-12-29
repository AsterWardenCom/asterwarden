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

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const SAFE_FAVICON_DATA_URI_RE =
  /^data:image\/(?:png|jpeg|jpg|webp|gif|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=]+$/i;
const PRIVATE_OR_INTERNAL_TLDS = [
  '.localhost',
  '.local',
  '.internal',
  '.lan',
  '.corp',
  '.home',
  '.arpa',
  '.onion',
  '.intranet',
  '.localdomain',
  '.invalid',
  '.test',
  '.example',
];
const MAX_FAVICON_CACHE_ENTRIES = 400;
const faviconCache = new Map<string, string | null>();
const faviconInFlight = new Map<string, Promise<string | null>>();

export function sanitizeHexColor(raw: unknown, fallback = '#6366f1'): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed : fallback;
}

export function isSafeFaviconDataUri(raw: unknown): raw is string {
  return typeof raw === 'string' && SAFE_FAVICON_DATA_URI_RE.test(raw.trim());
}

export function clearFaviconCache(): void {
  faviconCache.clear();
  faviconInFlight.clear();
}

export function isPublicFaviconHost(rawHost: string): boolean {
  if (typeof rawHost !== 'string') return false;
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!host || host.length > 253) return false;
  if (/[\s\u0000-\u001F\u007F[\]:]/.test(host)) return false;
  if (!host.includes('.') || host === 'localhost') return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) return false;
  if (PRIVATE_OR_INTERNAL_TLDS.some((suffix) => host.endsWith(suffix))) return false;
  const labels = host.split('.');
  if (labels.some((label) => !label || label.length > 63 || !/^[a-z0-9-]+$/.test(label))) {
    return false;
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) return false;
  return true;
}

export function resolveIconBaseUrl(account: AccountMetadata | null): string {
  if (!account || account.isDemo) return '';
  if (account.server.preset === 'eu') return 'https://icons.bitwarden.eu';
  if (account.server.preset === 'custom' && account.server.baseUrl) {
    const clean = account.server.baseUrl.trim().replace(/\/+$/, '');
    try {
      const parsed = new URL(clean);
      if (parsed.protocol !== 'https:' || !isPublicFaviconHost(parsed.hostname)) {
        return '';
      }
      return `${clean}/icons`;
    } catch {
      return '';
    }
  }
  return 'https://icons.bitwarden.net';
}

export function extractFaviconHost(
  item: VaultItem | VaultItemSummary,
  account?: AccountMetadata | null,
): string | null {
  if (account?.isDemo) return null;
  if (item.cipherType !== 'Login') return null;
  const uriItem = 'subtitle' in item ? undefined : item.login?.uriItems?.[0];
  if (uriItem?.matchType === 4) return null;
  const raw = uriItem?.uri || item.login?.uris?.[0];
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('androidapp://') || trimmed.startsWith('iosapp://')) {
    return null;
  }
  if (/^[\\^$.*+?()[\]{}|]/.test(trimmed)) {
    return null;
  }
  try {
    const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const host = new URL(normalized).hostname;
    if (!isPublicFaviconHost(host)) {
      return null;
    }
    return host.toLowerCase();
  } catch {
    return null;
  }
}

function setBoundedFaviconCache(key: string, value: string | null) {
  if (faviconCache.has(key)) {
    faviconCache.delete(key);
  } else if (faviconCache.size >= MAX_FAVICON_CACHE_ENTRIES) {
    const oldest = faviconCache.keys().next().value;
    if (oldest !== undefined) faviconCache.delete(oldest);
  }
  faviconCache.set(key, value);
}

async function fetchFaviconDataUri(host: string, iconBaseUrl: string): Promise<string | null> {
  const cacheKey = `${iconBaseUrl}|${host}`;
  if (faviconCache.has(cacheKey)) {
    return faviconCache.get(cacheKey) ?? null;
  }
  const existing = faviconInFlight.get(cacheKey);
  if (existing) return existing;

  const url = `${iconBaseUrl.replace(/\/+$/, '')}/${encodeURIComponent(host)}/icon.png`;
  const req = (async () => {
    try {
      const res = await window.asterwarden.invoke<{ dataUri?: string | null }>('fetch_favicon', {
        host,
        iconBaseUrl,
        url,
      });
      const uri = isSafeFaviconDataUri(res?.dataUri) ? res.dataUri.trim() : null;
      setBoundedFaviconCache(cacheKey, uri);
      return uri;
    } catch {
      setBoundedFaviconCache(cacheKey, null);
      return null;
    } finally {
      faviconInFlight.delete(cacheKey);
    }
  })();

  faviconInFlight.set(cacheKey, req);
  return req;
}

interface ItemAvatarProps {
  item: VaultItem | VaultItemSummary;
  iconBaseUrl: string;
  showFavicons?: boolean;
  templates?: VaultTemplateSpec[];
  selected?: boolean;
  size?: 'sm' | 'lg';
}

export const ItemAvatar: React.FC<ItemAvatarProps> = ({
  item,
  iconBaseUrl,
  showFavicons = false,
  templates = BUILTIN_TEMPLATES,
  selected = false,
  size = 'sm',
}) => {
  const host = showFavicons && iconBaseUrl ? extractFaviconHost(item) : null;
  const [imgFailed, setImgFailed] = useState(false);
  const [faviconDataUri, setFaviconDataUri] = useState<string | null>(() => {
    if (!showFavicons || !host || !iconBaseUrl) return null;
    return faviconCache.get(`${iconBaseUrl}|${host}`) ?? null;
  });

  useEffect(() => {
    setImgFailed(false);
    if (!showFavicons || !host || !iconBaseUrl) {
      setFaviconDataUri(null);
      return;
    }
    const cached = faviconCache.get(`${iconBaseUrl}|${host}`);
    if (cached !== undefined) {
      setFaviconDataUri(cached);
      if (cached === null) setImgFailed(true);
      return;
    }
    let alive = true;
    setFaviconDataUri(null);
    void fetchFaviconDataUri(host, iconBaseUrl).then((uri) => {
      if (!alive) return;
      if (uri) {
        setFaviconDataUri(uri);
      } else {
        setImgFailed(true);
      }
    });
    return () => {
      alive = false;
    };
  }, [showFavicons, host, iconBaseUrl, item.id]);

  const boxCls =
    size === 'lg'
      ? 'w-13 h-13 rounded-2xl'
      : 'w-8 h-8 rounded-lg';

  const iconSize = size === 'lg' ? 'w-6 h-6' : 'w-4 h-4';

  // Extended Template Badge (unified across Desktop, Extension & Android!)
  const templateSpec = findTemplateSpec(resolveTemplateId(item), templates);
  if (templateSpec) {
    const safeAccent = sanitizeHexColor(templateSpec.accent);
    if (size === 'lg') {
      return (
        <div
          className={`${boxCls} shrink-0 flex items-center justify-center shadow-lg text-white`}
          style={{
            background: `linear-gradient(135deg, ${safeAccent}, ${safeAccent}cc)`,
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
                backgroundColor: `${safeAccent}1f`,
                border: `1px solid ${safeAccent}33`,
                color: safeAccent,
              }
        }
      >
        <TemplateIcon icon={templateSpec.icon} className={iconSize} />
      </div>
    );
  }

  // Website Favicon for Login items (fetched via isolated Rust engine as data: URI)
  if (showFavicons && host && !imgFailed && faviconDataUri && isSafeFaviconDataUri(faviconDataUri)) {
    return (
      <div
        className={`${boxCls} shrink-0 flex items-center justify-center overflow-hidden ${
          selected
            ? 'bg-white shadow-sm ring-1 ring-white/40'
            : 'bg-white dark:bg-slate-100 border border-slate-200/80 dark:border-slate-700/60 shadow-2xs'
        }`}
      >
        <img
          src={faviconDataUri}
          alt=""
          loading="lazy"
          referrerPolicy="no-referrer"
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
