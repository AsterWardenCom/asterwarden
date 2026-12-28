export const VIRTUAL_ROW_HEIGHT = 58;
export const VIRTUAL_OVERSCAN = 6;
export const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 440;

export interface VirtualWindow {
  totalHeight: number;
  startIndex: number;
  endIndex: number;
  firstVisibleIndex: number;
}

export function computeVirtualWindow(
  totalCount: number,
  scrollTop: number,
  viewportHeight: number,
  rowHeight = VIRTUAL_ROW_HEIGHT,
  overscan = VIRTUAL_OVERSCAN
): VirtualWindow {
  if (totalCount <= 0) {
    return { totalHeight: 0, startIndex: 0, endIndex: 0, firstVisibleIndex: 0 };
  }
  const safeRowHeight = Math.max(1, rowHeight);
  const totalHeight = totalCount * safeRowHeight;
  const effectiveViewport = viewportHeight > 0 ? viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT;
  const maxScrollTop = Math.max(0, totalHeight - effectiveViewport);
  const clampedScrollTop = Math.max(0, Math.min(scrollTop, maxScrollTop));

  const firstVisibleIndex = Math.min(
    totalCount - 1,
    Math.max(0, Math.floor(clampedScrollTop / safeRowHeight))
  );
  const visibleCount = Math.ceil(effectiveViewport / safeRowHeight);
  const startIndex = Math.max(0, firstVisibleIndex - overscan);
  const endIndex = Math.min(totalCount, firstVisibleIndex + visibleCount + overscan);

  return {
    totalHeight,
    startIndex,
    endIndex,
    firstVisibleIndex,
  };
}

export function computeScrollTopForIndex(
  index: number,
  totalCount: number,
  currentScrollTop: number,
  viewportHeight: number,
  rowHeight = VIRTUAL_ROW_HEIGHT,
  align: 'nearest' | 'center' = 'nearest'
): number {
  if (totalCount <= 0 || index < 0) return 0;
  const safeRowHeight = Math.max(1, rowHeight);
  const clampedIndex = Math.min(totalCount - 1, Math.max(0, index));
  const totalHeight = totalCount * safeRowHeight;
  const effectiveViewport = viewportHeight > 0 ? viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT;
  const maxScrollTop = Math.max(0, totalHeight - effectiveViewport);
  const rowTop = clampedIndex * safeRowHeight;
  const rowBottom = rowTop + safeRowHeight;

  if (align === 'center') {
    const centered = rowTop - (effectiveViewport - safeRowHeight) / 2;
    return Math.max(0, Math.min(maxScrollTop, Math.round(centered)));
  }

  if (rowTop < currentScrollTop) {
    return Math.max(0, Math.min(maxScrollTop, rowTop));
  }
  if (rowBottom > currentScrollTop + effectiveViewport) {
    return Math.max(0, Math.min(maxScrollTop, rowBottom - effectiveViewport));
  }
  return Math.max(0, Math.min(maxScrollTop, currentScrollTop));
}
