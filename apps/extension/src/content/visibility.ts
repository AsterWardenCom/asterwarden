export interface VisibilityCheckOptions {
  excludedHosts?: Set<HTMLElement>;
}

const ZERO_CLIP_PATTERNS = [
  /^inset\(\s*(?:50|100)%/i,
  /^circle\(\s*0(?:px|%|em|rem)?(?:\s|$)/i,
  /^ellipse\(\s*0(?:px|%|em|rem)?[\s,]+0/i,
  /^polygon\(\s*0(?:px)?\s+0(?:px)?(?:\s*,\s*0(?:px)?\s+0(?:px)?)*\s*\)$/i,
];

function isClippedToZero(style: CSSStyleDeclaration): boolean {
  const clipPath = (style.clipPath || '').trim();
  if (clipPath && clipPath !== 'none') {
    if (ZERO_CLIP_PATTERNS.some((re) => re.test(clipPath))) return true;
    const insetMatch = clipPath.match(/^inset\(([^)]+)\)$/i);
    if (insetMatch) {
      const parts = insetMatch[1].split(/\s+/).filter(Boolean);
      const pcts = parts.map((p) => (p.endsWith('%') ? parseFloat(p) : NaN));
      if (parts.length === 1 && pcts[0] >= 50) return true;
      if (parts.length === 2 && (pcts[0] >= 50 || pcts[1] >= 50)) return true;
      if (parts.length >= 4 && (pcts[0] + pcts[2] >= 100 || pcts[1] + pcts[3] >= 100)) return true;
    }
  }
  const clip = (style.clip || '').trim();
  if (clip) {
    const rectMatch = clip.match(/^rect\(\s*([^)]+)\s*\)$/i);
    if (rectMatch) {
      const parts = rectMatch[1].split(/[\s,]+/).filter(Boolean);
      if (parts.length === 4 && parts.every((p) => /^-?(?:\d+\.?\d*|\.\d+)(?:px)?$/i.test(p))) {
        const [top, right, bottom, left] = parts.map((p) => parseFloat(p));
        if (bottom <= top || right <= left || bottom - top <= 1 || right - left <= 1) {
          return true;
        }
      }
    }
  }
  return false;
}

function establishesFixedContainingBlock(style: CSSStyleDeclaration): boolean {
  const transform = (style.transform || '').trim();
  if (transform && transform !== 'none') return true;
  const filter = (style.filter || '').trim();
  if (filter && filter !== 'none') return true;
  const perspective = (style.perspective || '').trim();
  if (perspective && perspective !== 'none') return true;
  const contain = (style.contain || '').trim().toLowerCase();
  if (contain && contain !== 'none') {
    const tokens = contain.split(/\s+/);
    if (
      tokens.includes('layout') ||
      tokens.includes('paint') ||
      tokens.includes('strict') ||
      tokens.includes('content')
    ) {
      return true;
    }
  }
  return false;
}

export function isElementVisible(
  el: HTMLElement,
  opts?: VisibilityCheckOptions
): boolean {
  if (typeof el.checkVisibility === 'function') {
    try {
      if (!el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
        return false;
      }
    } catch {
      // ignore if mock throws
    }
  }

  const rect = el.getBoundingClientRect();
  if (rect.width < 22 || rect.height < 18) return false;

  const style = window.getComputedStyle(el);
  if (
    style.visibility === 'hidden' ||
    style.visibility === 'collapse' ||
    style.display === 'none' ||
    Number(style.opacity) <= 0
  ) {
    return false;
  }
  if (isClippedToZero(style)) return false;

  const vw =
    typeof window.innerWidth === 'number' && window.innerWidth > 0
      ? window.innerWidth
      : document.documentElement?.clientWidth || 0;
  const vh =
    typeof window.innerHeight === 'number' && window.innerHeight > 0
      ? window.innerHeight
      : document.documentElement?.clientHeight || 0;

  if (rect.right <= 0 || rect.bottom <= 0) return false;
  if (vw > 0 && rect.left >= vw) return false;
  if (vh > 0 && rect.top >= vh) return false;

  let skipOverflowUntilContainingBlock = style.position === 'fixed';
  let cur: HTMLElement | null = el.parentElement;
  let depth = 0;
  while (cur && depth < 64) {
    const curStyle = window.getComputedStyle(cur);
    if (
      curStyle.display === 'none' ||
      curStyle.visibility === 'hidden' ||
      curStyle.visibility === 'collapse' ||
      Number(curStyle.opacity) <= 0 ||
      isClippedToZero(curStyle)
    ) {
      return false;
    }
    if (skipOverflowUntilContainingBlock && establishesFixedContainingBlock(curStyle)) {
      skipOverflowUntilContainingBlock = false;
    }
    const clipsOverflow =
      !skipOverflowUntilContainingBlock &&
      (curStyle.overflow === 'hidden' ||
        curStyle.overflow === 'clip' ||
        curStyle.overflowX === 'hidden' ||
        curStyle.overflowX === 'clip' ||
        curStyle.overflowY === 'hidden' ||
        curStyle.overflowY === 'clip');
    if (clipsOverflow && typeof cur.getBoundingClientRect === 'function') {
      const curRect = cur.getBoundingClientRect();
      if (curRect.width <= 1 || curRect.height <= 1) return false;
      if (
        rect.right <= curRect.left ||
        rect.left >= curRect.right ||
        rect.bottom <= curRect.top ||
        rect.top >= curRect.bottom
      ) {
        return false;
      }
    }
    if (curStyle.position === 'fixed') {
      skipOverflowUntilContainingBlock = true;
    }
    cur = cur.parentElement;
    depth++;
  }

  if (typeof document.elementFromPoint === 'function') {
    const visibleLeft = Math.max(0, rect.left);
    const visibleRight = vw > 0 ? Math.min(vw, rect.right) : rect.right;
    const visibleTop = Math.max(0, rect.top);
    const visibleBottom = vh > 0 ? Math.min(vh, rect.bottom) : rect.bottom;
    if (visibleRight <= visibleLeft || visibleBottom <= visibleTop) return false;

    const cx = visibleLeft + (visibleRight - visibleLeft) / 2;
    const cy = visibleTop + (visibleBottom - visibleTop) / 2;
    const hit = document.elementFromPoint(cx, cy);
    if (hit === null) {
      if (vw > 0 && vh > 0) return false;
    } else if (hit !== el && !el.contains(hit)) {
      const isExcluded = Boolean(opts?.excludedHosts?.has(hit as HTMLElement));
      const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : null;
      const isShadowHost = Boolean(
        rootNode && 'host' in rootNode && (rootNode as ShadowRoot).host === hit
      );
      if (isShadowHost && rootNode && typeof (rootNode as ShadowRoot).elementFromPoint === 'function') {
        const innerHit = (rootNode as ShadowRoot).elementFromPoint(cx, cy);
        if (innerHit && innerHit !== el && !el.contains(innerHit)) {
          return false;
        }
      } else if (!isExcluded && !isShadowHost) {
        return false;
      }
    }
  }

  return true;
}
