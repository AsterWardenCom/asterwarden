/**
 * Bitwarden URI Matching Engine (Anti-Phishing Safe Domain/Host/Exact/Regex Matcher)
 */

import { getBaseDomain as pslGetBaseDomain } from './psl';
import { CipherType, UriMatchType, VaultItem } from './types';

export function getBaseDomain(hostname: string): string {
  return pslGetBaseDomain(hostname);
}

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
  return pslGetBaseDomain(hostname);
}

export function getDisplayHost(uri: string): string {
  const parsed = parseUrlSafe(uri);
  if (!parsed) return uri;
  return parsed.hostname.replace(/^www\./i, '');
}

const MAX_REGEX_PATTERN_LENGTH = 256;
const MAX_REGEX_QUANTIFIERS = 5;

function effectivePort(u: URL): string {
  if (u.port) return u.port;
  if (u.protocol === 'https:') return '443';
  if (u.protocol === 'http:') return '80';
  return '';
}

interface ParsedQuantifier {
  endIdx: number;
  min: number;
  max: number;
}

function readBraceQuantifier(pattern: string, startIdx: number): ParsedQuantifier | null {
  if (pattern[startIdx] !== '{') return null;
  let i = startIdx + 1;
  let minStr = '';
  while (i < pattern.length && pattern[i] >= '0' && pattern[i] <= '9') {
    minStr += pattern[i++];
  }
  if (!minStr) return null;
  let maxStr = minStr;
  if (i < pattern.length && pattern[i] === ',') {
    i++;
    maxStr = '';
    while (i < pattern.length && pattern[i] >= '0' && pattern[i] <= '9') {
      maxStr += pattern[i++];
    }
  }
  if (i >= pattern.length || pattern[i] !== '}') return null;
  const minVal = Number(minStr);
  const maxVal = maxStr === '' ? Infinity : Number(maxStr);
  if (!Number.isFinite(minVal) || minVal > 100 || (Number.isFinite(maxVal) && maxVal > 100)) {
    return { endIdx: i, min: minVal, max: Infinity };
  }
  return { endIdx: i, min: minVal, max: maxVal };
}

function readQuantifierAt(pattern: string, idx: number): ParsedQuantifier | null {
  if (idx >= pattern.length) return null;
  const ch = pattern[idx];
  let q: ParsedQuantifier | null = null;
  if (ch === '*') {
    q = { endIdx: idx, min: 0, max: Infinity };
  } else if (ch === '+') {
    q = { endIdx: idx, min: 1, max: Infinity };
  } else if (ch === '?') {
    q = { endIdx: idx, min: 0, max: 1 };
  } else if (ch === '{') {
    q = readBraceQuantifier(pattern, idx);
  }
  if (!q) return null;
  // Consume optional single lazy modifier '?'
  if (q.endIdx + 1 < pattern.length && pattern[q.endIdx + 1] === '?') {
    q = { ...q, endIdx: q.endIdx + 1 };
  }
  return q;
}

type AtomInfo =
  | { kind: 'wildcard' }
  | { kind: 'literal'; value: string }
  | { kind: 'shorthand'; value: string }
  | { kind: 'class'; raw?: string }
  | { kind: 'group' };

interface DecodedEscape {
  nextIdx: number;
  kind: 'literal' | 'shorthand' | 'wildcard' | 'boundary' | 'backref';
  value: string;
}

function decodeRegexEscape(str: string, backslashIdx: number, inCharClass: boolean): DecodedEscape | null {
  if (backslashIdx + 1 >= str.length) return null;
  const esc = str[backslashIdx + 1];

  if (!inCharClass && (esc === 'b' || esc === 'B')) {
    return { nextIdx: backslashIdx + 2, kind: 'boundary', value: esc };
  }
  if (inCharClass && esc === 'b') {
    return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\b' };
  }

  if (!inCharClass && esc >= '1' && esc <= '9') {
    return { nextIdx: backslashIdx + 2, kind: 'backref', value: esc };
  }
  if (!inCharClass && esc === 'k' && str[backslashIdx + 2] === '<') {
    const closeAngle = str.indexOf('>', backslashIdx + 3);
    if (closeAngle === -1) return null;
    return { nextIdx: closeAngle + 1, kind: 'backref', value: str.slice(backslashIdx + 3, closeAngle) };
  }

  if (esc === 'd' || esc === 'D' || esc === 'w' || esc === 'W' || esc === 's' || esc === 'S') {
    return { nextIdx: backslashIdx + 2, kind: 'shorthand', value: esc };
  }

  if (esc === 'p' || esc === 'P') {
    if (str[backslashIdx + 2] === '{') {
      const closeBrace = str.indexOf('}', backslashIdx + 3);
      if (closeBrace === -1) return null;
      return { nextIdx: closeBrace + 1, kind: 'wildcard', value: '' };
    }
    return { nextIdx: backslashIdx + 2, kind: 'literal', value: esc };
  }

  if (esc === 'x') {
    const hex = str.slice(backslashIdx + 2, backslashIdx + 4);
    if (/^[0-9a-fA-F]{2}$/.test(hex)) {
      return {
        nextIdx: backslashIdx + 4,
        kind: 'literal',
        value: String.fromCharCode(parseInt(hex, 16)),
      };
    }
    return { nextIdx: backslashIdx + 2, kind: 'literal', value: 'x' };
  }

  if (esc === 'u') {
    if (str[backslashIdx + 2] === '{') {
      const closeBrace = str.indexOf('}', backslashIdx + 3);
      if (closeBrace === -1) return null;
      const hex = str.slice(backslashIdx + 3, closeBrace);
      if (/^[0-9a-fA-F]+$/.test(hex)) {
        const cp = parseInt(hex, 16);
        if (cp <= 0x10ffff) {
          return {
            nextIdx: closeBrace + 1,
            kind: 'literal',
            value: String.fromCodePoint(cp),
          };
        }
      }
      return { nextIdx: closeBrace + 1, kind: 'wildcard', value: '' };
    }
    const hex4 = str.slice(backslashIdx + 2, backslashIdx + 6);
    if (/^[0-9a-fA-F]{4}$/.test(hex4)) {
      return {
        nextIdx: backslashIdx + 6,
        kind: 'literal',
        value: String.fromCharCode(parseInt(hex4, 16)),
      };
    }
    return { nextIdx: backslashIdx + 2, kind: 'literal', value: 'u' };
  }

  if (esc === 'c') {
    const ctrl = str[backslashIdx + 2];
    if (ctrl && /[a-zA-Z]/.test(ctrl)) {
      return {
        nextIdx: backslashIdx + 3,
        kind: 'literal',
        value: String.fromCharCode(ctrl.toUpperCase().charCodeAt(0) - 64),
      };
    }
    return { nextIdx: backslashIdx + 2, kind: 'literal', value: 'c' };
  }

  switch (esc) {
    case 'n':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\n' };
    case 'r':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\r' };
    case 't':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\t' };
    case 'f':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\f' };
    case 'v':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\v' };
    case '0':
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: '\0' };
    default:
      return { nextIdx: backslashIdx + 2, kind: 'literal', value: esc };
  }
}

function parseCharClassEscape(
  body: string,
  idx: number
): { nextIdx: number; ch?: string; shorthand?: string; wildcard?: boolean } {
  const decoded = decodeRegexEscape(body, idx, true);
  if (!decoded) return { nextIdx: idx + 1, ch: '\\' };
  if (decoded.kind === 'shorthand') return { nextIdx: decoded.nextIdx, shorthand: decoded.value };
  if (decoded.kind === 'wildcard') return { nextIdx: decoded.nextIdx, wildcard: true };
  return { nextIdx: decoded.nextIdx, ch: decoded.value };
}

function charClassMatchesLiteral(raw: string, literalChar: string): boolean {
  const negated = raw.startsWith('^');
  const body = negated ? raw.slice(1) : raw;
  const litLower = literalChar.toLowerCase();
  const litUpper = literalChar.toUpperCase();
  const origCode = literalChar.charCodeAt(0);
  const codeLower = litLower.charCodeAt(0);
  const codeUpper = litUpper.charCodeAt(0);

  let matched = false;
  let k = 0;
  while (k < body.length) {
    let itemCh: string | undefined;
    let itemShorthand: string | undefined;
    if (body[k] === '\\') {
      const parsed = parseCharClassEscape(body, k);
      if (parsed.wildcard) {
        return true;
      }
      k = parsed.nextIdx;
      itemCh = parsed.ch;
      itemShorthand = parsed.shorthand;
    } else {
      itemCh = body[k++];
    }

    if (itemShorthand) {
      if (literalOverlapsShorthand(literalChar, itemShorthand)) {
        matched = true;
        break;
      }
      continue;
    }

    if (itemCh !== undefined && k + 1 < body.length && body[k] === '-' && body[k + 1] !== ']') {
      let endCh: string | undefined;
      let endIdx = k + 1;
      if (body[endIdx] === '\\') {
        const parsedEnd = parseCharClassEscape(body, endIdx);
        endIdx = parsedEnd.nextIdx;
        endCh = parsedEnd.ch;
      } else {
        endCh = body[endIdx++];
      }
      k = endIdx;
      if (endCh !== undefined) {
        const lo = Math.min(itemCh.charCodeAt(0), endCh.charCodeAt(0));
        const hi = Math.max(itemCh.charCodeAt(0), endCh.charCodeAt(0));
        if (
          (origCode >= lo && origCode <= hi) ||
          (codeLower >= lo && codeLower <= hi) ||
          (codeUpper >= lo && codeUpper <= hi)
        ) {
          matched = true;
          break;
        }
        continue;
      }
    }

    if (itemCh !== undefined && itemCh.toLowerCase() === litLower) {
      matched = true;
      break;
    }
  }

  return negated ? !matched : matched;
}

function shorthandsOverlap(a: string, b: string): boolean {
  const pair = [a, b].sort().join(':');
  // Disjoint standard shorthand classes
  if (pair === 'd:s' || pair === 's:w' || pair === 'D:d' || pair === 'S:s' || pair === 'W:w') {
    return false;
  }
  return true;
}

function literalOverlapsShorthand(lit: string, shorthand: string): boolean {
  const isDigit = lit >= '0' && lit <= '9';
  const isSpace = /\s/.test(lit);
  const isWord = /[a-zA-Z0-9_]/.test(lit);
  switch (shorthand) {
    case 'd':
      return isDigit;
    case 'D':
      return !isDigit;
    case 's':
      return isSpace;
    case 'S':
      return !isSpace;
    case 'w':
      return isWord;
    case 'W':
      return !isWord;
    default:
      return true;
  }
}

function atomsOverlap(a: AtomInfo, b: AtomInfo): boolean {
  if (a.kind === 'wildcard' || b.kind === 'wildcard') return true;
  if (a.kind === 'group' || b.kind === 'group') return true;
  if (a.kind === 'literal' && b.kind === 'literal') {
    return a.value === b.value;
  }
  if (a.kind === 'shorthand' && b.kind === 'shorthand') {
    return shorthandsOverlap(a.value, b.value);
  }
  if (a.kind === 'literal' && b.kind === 'shorthand') {
    return literalOverlapsShorthand(a.value, b.value);
  }
  if (a.kind === 'shorthand' && b.kind === 'literal') {
    return literalOverlapsShorthand(b.value, a.value);
  }
  if (a.kind === 'class' && b.kind === 'literal') {
    return a.raw === undefined ? true : charClassMatchesLiteral(a.raw, b.value);
  }
  if (a.kind === 'literal' && b.kind === 'class') {
    return b.raw === undefined ? true : charClassMatchesLiteral(b.raw, a.value);
  }
  // Bracket char classes conservatively overlap with shorthands and other classes
  return true;
}

/**
 * Guard against ReDoS before compiling user-supplied `RegularExpression` URI patterns:
 * - Caps length to <= 256 and total quantifiers to <= 5
 * - Rejects nested quantifiers (e.g. `(a+)+`, `(a*)*`, `(a|a)+`, `(.*a){2,}`)
 * - Rejects consecutive/adjacent variable quantifiers on overlapping/unbounded atoms
 *   (e.g. `.*.*`, `.+.+`, `a+a+`, `a+b*a+`)
 * - Rejects stacked quantifiers and large repeat bounds (> 100)
 */
export function isSafeRegexPattern(pattern: string): boolean {
  if (!pattern || pattern.length > MAX_REGEX_PATTERN_LENGTH) return false;

  interface GroupFrame {
    hasQuantifier: boolean;
    hasAlternation: boolean;
    entryActive: AtomInfo[];
    activePrevQuantified: AtomInfo[];
    exitActive: AtomInfo[];
    branchEmpty: boolean;
    anyBranchEmpty: boolean;
  }

  const stack: GroupFrame[] = [];
  let topActivePrevQuantified: AtomInfo[] = [];
  let quantifierCount = 0;

  const getActiveList = (): AtomInfo[] =>
    stack.length > 0 ? stack[stack.length - 1].activePrevQuantified : topActivePrevQuantified;

  const setActiveList = (next: AtomInfo[]): void => {
    if (stack.length > 0) {
      stack[stack.length - 1].activePrevQuantified = next;
    } else {
      topActivePrevQuantified = next;
    }
  };

  const applyAtomAndQuantifier = (
    atom: AtomInfo | null,
    q: ParsedQuantifier | null,
    groupEmpty = false
  ): boolean => {
    if (q) {
      quantifierCount++;
      if (quantifierCount > MAX_REGEX_QUANTIFIERS) return false;
      if (!Number.isFinite(q.max) && q.min > 100) return false;
      if (q.max > 100 && q.max !== Infinity) return false;
      for (const frame of stack) frame.hasQuantifier = true;
    }

    if (!atom) return true;

    const isVariable = q !== null && q.max > 1 && q.min !== q.max;
    const canMatchEmpty = groupEmpty || (q !== null && q.min === 0);

    if (isVariable) {
      const prev = getActiveList();
      if (prev.some((p) => atomsOverlap(p, atom))) {
        return false;
      }
      if (canMatchEmpty) {
        setActiveList([...prev, atom]);
      } else {
        setActiveList([atom]);
        if (stack.length > 0) stack[stack.length - 1].branchEmpty = false;
      }
    } else if (!canMatchEmpty) {
      setActiveList(getActiveList().filter((p) => atomsOverlap(p, atom)));
      if (stack.length > 0) stack[stack.length - 1].branchEmpty = false;
    }

    return true;
  };

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];

    // Bare quantifier without preceding atom (invalid regex / stacked quantifier)
    if (ch === '*' || ch === '+' || ch === '?') {
      return false;
    }

    if (ch === '(') {
      let nextIdx = i + 1;
      if (nextIdx < pattern.length && pattern[nextIdx] === '?') {
        if (pattern.startsWith('?:', nextIdx) || pattern.startsWith('?=', nextIdx) || pattern.startsWith('?!', nextIdx)) {
          i += 2;
        } else if (pattern.startsWith('?<=', nextIdx) || pattern.startsWith('?<!', nextIdx)) {
          i += 3;
        } else if (pattern.startsWith('?<', nextIdx)) {
          const closeAngle = pattern.indexOf('>', nextIdx + 2);
          if (closeAngle === -1) return false;
          i = closeAngle;
        } else {
          return false;
        }
      }
      const entryActive = [...getActiveList()];
      stack.push({
        hasQuantifier: false,
        hasAlternation: false,
        entryActive,
        activePrevQuantified: [...entryActive],
        exitActive: [],
        branchEmpty: true,
        anyBranchEmpty: false,
      });
      continue;
    }

    if (ch === '|') {
      if (stack.length > 0) {
        const top = stack[stack.length - 1];
        top.hasAlternation = true;
        top.exitActive.push(...top.activePrevQuantified);
        if (top.branchEmpty) top.anyBranchEmpty = true;
        top.branchEmpty = true;
        top.activePrevQuantified = [...top.entryActive];
      } else {
        topActivePrevQuantified = [];
      }
      continue;
    }

    if (ch === ')') {
      const closed = stack.pop();
      if (!closed) return false;
      const closedCanMatchEmpty = closed.anyBranchEmpty || closed.branchEmpty;
      const branchEndActive = [...closed.exitActive, ...closed.activePrevQuantified];
      const q = readQuantifierAt(pattern, i + 1);
      if (q) {
        i = q.endIdx;
        if (readQuantifierAt(pattern, i + 1)) return false;
        if (!Number.isFinite(q.max) && (closed.hasQuantifier || closed.hasAlternation)) {
          return false;
        }
        if (q.max > 1 && (closed.hasQuantifier || closed.hasAlternation)) {
          return false;
        }
        // Reset active list to entryActive before applying the quantified group atom
        // (branchEndActive includes entryActive when optional, so check group itself against entryActive)
        setActiveList([...closed.entryActive]);
        if (!applyAtomAndQuantifier({ kind: 'group' }, q, closedCanMatchEmpty)) {
          return false;
        }
        if (q.min === 0 && branchEndActive.length > 0) {
          setActiveList([...getActiveList(), ...branchEndActive]);
        }
      } else {
        if (closedCanMatchEmpty) {
          setActiveList([...closed.entryActive, ...branchEndActive]);
        } else {
          setActiveList(branchEndActive);
          if (stack.length > 0) stack[stack.length - 1].branchEmpty = false;
        }
      }
      continue;
    }

    // Anchors are zero-width assertions
    if (ch === '^' || ch === '$') {
      if (readQuantifierAt(pattern, i + 1)) return false;
      continue;
    }

    let atom: AtomInfo;
    if (ch === '\\') {
      const decoded = decodeRegexEscape(pattern, i, false);
      if (!decoded) return false;
      if (decoded.kind === 'backref') return false;
      i = decoded.nextIdx - 1;
      if (decoded.kind === 'boundary') {
        if (readQuantifierAt(pattern, i + 1)) return false;
        continue;
      }
      if (decoded.kind === 'shorthand') {
        atom = { kind: 'shorthand', value: decoded.value };
      } else if (decoded.kind === 'wildcard') {
        atom = { kind: 'wildcard' };
      } else {
        atom = { kind: 'literal', value: decoded.value.toLowerCase() };
      }
    } else if (ch === '[') {
      let j = i + 1;
      let closedClass = false;
      while (j < pattern.length) {
        if (pattern[j] === '\\') {
          j += 2;
          continue;
        }
        if (pattern[j] === ']') {
          closedClass = true;
          break;
        }
        j++;
      }
      if (!closedClass) return false;
      const rawClass = pattern.slice(i + 1, j);
      i = j;
      atom = { kind: 'class', raw: rawClass };
    } else if (ch === '.') {
      atom = { kind: 'wildcard' };
    } else {
      atom = { kind: 'literal', value: ch.toLowerCase() };
    }

    const q = readQuantifierAt(pattern, i + 1);
    if (q) {
      i = q.endIdx;
      if (readQuantifierAt(pattern, i + 1)) return false;
    }
    if (!applyAtomAndQuantifier(atom, q)) {
      return false;
    }
  }

  if (stack.length !== 0) return false;
  return true;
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
    if (!isSafeRegexPattern(itemUri)) return false;
    try {
      return new RegExp(itemUri, 'i').test(pageUrl);
    } catch {
      return false;
    }
  }

  const target = parseUrlSafe(itemUri);
  // Block HTTPS item URIs from matching plaintext HTTP pages (anti-downgrade)
  if (page.protocol === 'http:' && target && target.protocol === 'https:') {
    return false;
  }

  if (effectiveMatch === UriMatchType.StartsWith) {
    return pageUrl.toLowerCase().startsWith(itemUri.toLowerCase());
  }

  if (effectiveMatch === UriMatchType.Exact) {
    return pageUrl === itemUri;
  }

  if (!target) return false;

  if (effectiveMatch === UriMatchType.Host) {
    return (
      page.hostname.toLowerCase() === target.hostname.toLowerCase() &&
      effectivePort(page) === effectivePort(target)
    );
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
