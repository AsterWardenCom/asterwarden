/**
 * Bitwarden URI Matching Engine (Anti-Phishing Safe Domain/Host/Exact/Regex Matcher)
 */

import { CipherType, UriMatchType, VaultItem } from './types';

// Common multi-part public suffixes to prevent phishing across co.uk, com.cn, etc.
const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.hk', 'com.tw', 'org.tw', 'edu.tw',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp',
  'com.au', 'net.au', 'org.au',
  'co.kr', 'co.nz', 'com.sg', 'com.br', 'com.mx', 'co.in',
  'github.io', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev',
]);

export function parseUrlSafe(input: string): URL | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  try {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      return new URL(trimmed);
    }
    if (trimmed.includes('.') || trimmed.startsWith('localhost')) {
      return new URL(`https://${trimmed}`);
    }
    return null;
  } catch {
    return null;
  }
}

export function extractBaseDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (!clean) return '';
  if (clean === 'localhost' || /^(\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function getDisplayHost(uri: string): string {
  const parsed = parseUrlSafe(uri);
  if (!parsed) return uri;
  return parsed.hostname.replace(/^www\./i, '');
}

export function isUriMatch(
  pageUrl: string,
  itemUri: string,
  matchType: UriMatchType | null = UriMatchType.Domain
): boolean {
  const effectiveMatch = matchType ?? UriMatchType.Domain;
  if (effectiveMatch === UriMatchType.Never) return false;

  const page = parseUrlSafe(pageUrl);
  if (!page) return false;

  if (effectiveMatch === UriMatchType.RegularExpression) {
    try {
      return new RegExp(itemUri, 'i').test(pageUrl);
    } catch {
      return false;
    }
  }

  if (effectiveMatch === UriMatchType.StartsWith) {
    return pageUrl.toLowerCase().startsWith(itemUri.toLowerCase());
  }

  if (effectiveMatch === UriMatchType.Exact) {
    return pageUrl === itemUri;
  }

  const target = parseUrlSafe(itemUri);
  if (!target) return false;

  if (effectiveMatch === UriMatchType.Host) {
    return page.host.toLowerCase() === target.host.toLowerCase();
  }

  // Default: UriMatchType.Domain (base domain / eTLD+1 match)
  const pageBase = extractBaseDomain(page.hostname);
  const targetBase = extractBaseDomain(target.hostname);
  return Boolean(pageBase && targetBase && pageBase === targetBase);
}

/**
 * Find matching login items for the active page URL, ranked by match specificity.
 */
export function matchItemsForUrl(items: VaultItem[], pageUrl: string): VaultItem[] {
  if (!pageUrl) return [];
  const page = parseUrlSafe(pageUrl);
  if (!page || (page.protocol !== 'https:' && page.protocol !== 'http:')) {
    return [];
  }

  const scored: Array<{ item: VaultItem; score: number }> = [];

  for (const item of items) {
    if (item.deletedDate || item.archivedDate || item.type !== CipherType.Login || !item.login?.uris?.length) continue;
    let bestScore = 0;
    for (const u of item.login.uris) {
      if (!isUriMatch(pageUrl, u.uri, u.match)) continue;
      const target = parseUrlSafe(u.uri);
      let score = 10;
      if (target && target.host.toLowerCase() === page.host.toLowerCase()) {
        score = 30;
      }
      if (u.uri === pageUrl) {
        score = 50;
      }
      if (item.favorite) score += 5;
      bestScore = Math.max(bestScore, score);
    }
    if (bestScore > 0) {
      scored.push({ item, score: bestScore });
    }
  }

  scored.sort((a, b) => b.score - a.score || a.item.name.localeCompare(b.item.name));
  return scored.map((s) => s.item);
}
