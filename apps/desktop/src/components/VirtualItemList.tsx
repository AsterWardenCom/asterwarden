import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';

export interface VirtualOptionAttributes {
  id: string;
  role: 'option';
  'aria-selected': boolean;
  'aria-posinset': number;
  'aria-setsize': number;
}

export interface VirtualItemListProps<T> {
  items: readonly T[];
  getItemKey: (item: T) => string;
  rowHeight: number;
  overscan?: number;
  paddingY?: number;
  selectedId?: string | null;
  scrollSignal?: number;
  isItemSelected?: (item: T, index: number) => boolean;
  onSelectIndex?: (index: number, item: T) => void;
  onActivateIndex?: (index: number, item: T) => void;
  ariaLabel?: string;
  ariaMultiselectable?: boolean;
  className?: string;
  emptyState?: React.ReactNode;
  renderRow: (item: T, index: number, optionAttrs: VirtualOptionAttributes) => React.ReactNode;
}

export function VirtualItemList<T>({
  items,
  getItemKey,
  rowHeight,
  overscan = 8,
  paddingY = 8,
  selectedId = null,
  scrollSignal = 0,
  isItemSelected,
  onSelectIndex,
  onActivateIndex,
  ariaLabel,
  ariaMultiselectable,
  className = '',
  emptyState,
  renderRow,
}: VirtualItemListProps<T>): React.ReactElement {
  const listId = useId();
  const containerRef = useRef<HTMLDivElement>(null);
  const [viewportHeight, setViewportHeight] = useState(0);
  const [firstRow, setFirstRow] = useState(0);

  const syncFirstRow = useCallback(() => {
    const el = containerRef.current;
    if (!el) return;
    const next = Math.floor(Math.max(0, el.scrollTop - paddingY) / rowHeight);
    setFirstRow((prev) => (prev === next ? prev : next));
  }, [paddingY, rowHeight]);

  useLayoutEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => {
      const h = el.clientHeight;
      setViewportHeight((prev) => (prev === h ? prev : h));
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useLayoutEffect(() => {
    syncFirstRow();
  }, [items.length, syncFirstRow]);

  const totalCount = items.length;
  const totalHeight = totalCount * rowHeight;
  const effectiveViewportHeight = viewportHeight > 0 ? viewportHeight : 600;
  const visibleCount = Math.ceil(effectiveViewportHeight / rowHeight) + 1;
  const maxFirstRow = Math.max(0, totalCount - 1);
  const clampedFirstRow = Math.min(firstRow, maxFirstRow);
  const startIndex = totalCount === 0 ? 0 : Math.max(0, clampedFirstRow - overscan);
  const endIndex = totalCount === 0 ? -1 : Math.min(totalCount - 1, clampedFirstRow + visibleCount + overscan);

  const selectedIndex = useMemo(() => {
    if (!selectedId) return -1;
    return items.findIndex((item) => getItemKey(item) === selectedId);
  }, [items, selectedId, getItemKey]);

  const prevScrollKeyRef = useRef<{ id: string | null; signal: number } | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const prev = prevScrollKeyRef.current;
    const isInitialMount = prev === null;
    const changed = !prev || prev.id !== selectedId || prev.signal !== scrollSignal;
    prevScrollKeyRef.current = { id: selectedId, signal: scrollSignal };

    if (!changed && !isInitialMount) return;
    if (selectedIndex < 0) return;

    const viewHeight = el.clientHeight;
    if (viewHeight <= 0) return;

    const rowTop = paddingY + selectedIndex * rowHeight;
    const rowBottom = rowTop + rowHeight;
    const viewTop = el.scrollTop;
    const viewBottom = viewTop + viewHeight;

    let targetTop: number | null = null;
    if (rowTop < viewTop + paddingY) {
      targetTop = Math.max(0, rowTop - paddingY);
    } else if (rowBottom > viewBottom - paddingY) {
      targetTop = Math.max(0, rowBottom - viewHeight + paddingY);
    }

    if (targetTop !== null) {
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
      const behavior: ScrollBehavior = isInitialMount || reducedMotion ? 'auto' : 'smooth';
      if (typeof el.scrollTo === 'function') {
        el.scrollTo({ top: targetTop, behavior });
      } else {
        el.scrollTop = targetTop;
      }
    }
  }, [selectedId, selectedIndex, scrollSignal, rowHeight, paddingY]);

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (totalCount === 0) return;
      const target = e.target as HTMLElement | null;
      if (target && target !== e.currentTarget && target.closest('button, a, input, select, textarea')) {
        return;
      }
      const cur = selectedIndex >= 0 ? selectedIndex : 0;
      let nextIdx: number | null = null;
      if (e.key === 'ArrowDown') {
        nextIdx = selectedIndex < 0 ? 0 : Math.min(totalCount - 1, cur + 1);
      } else if (e.key === 'ArrowUp') {
        nextIdx = selectedIndex < 0 ? totalCount - 1 : Math.max(0, cur - 1);
      } else if (e.key === 'Home') {
        nextIdx = 0;
      } else if (e.key === 'End') {
        nextIdx = totalCount - 1;
      } else if (e.key === 'PageDown') {
        const pageStep = Math.max(1, Math.floor(effectiveViewportHeight / rowHeight));
        nextIdx = Math.min(totalCount - 1, cur + pageStep);
      } else if (e.key === 'PageUp') {
        const pageStep = Math.max(1, Math.floor(effectiveViewportHeight / rowHeight));
        nextIdx = Math.max(0, cur - pageStep);
      } else if (e.key === 'Enter' || e.key === ' ') {
        if (selectedIndex >= 0 && onActivateIndex) {
          e.preventDefault();
          onActivateIndex(selectedIndex, items[selectedIndex]);
        }
        return;
      }

      if (nextIdx !== null && onSelectIndex) {
        e.preventDefault();
        onSelectIndex(nextIdx, items[nextIdx]);
      }
    },
    [totalCount, selectedIndex, effectiveViewportHeight, rowHeight, onSelectIndex, onActivateIndex, items],
  );

  const activeOptionId =
    selectedIndex >= 0 && selectedIndex >= startIndex && selectedIndex <= endIndex
      ? `${listId}-opt-${selectedIndex}`
      : undefined;

  const visibleNodes: React.ReactNode[] = [];
  for (let i = startIndex; i <= endIndex; i++) {
    const item = items[i];
    const key = getItemKey(item);
    const isSelected = isItemSelected ? isItemSelected(item, i) : key === selectedId;
    const optionAttrs: VirtualOptionAttributes = {
      id: `${listId}-opt-${i}`,
      role: 'option',
      'aria-selected': isSelected,
      'aria-posinset': i + 1,
      'aria-setsize': totalCount,
    };
    visibleNodes.push(
      <div
        key={key}
        style={{
          position: 'absolute',
          top: i * rowHeight,
          left: 0,
          right: 0,
          height: rowHeight,
        }}
        className="pb-0.5"
      >
        {renderRow(item, i, optionAttrs)}
      </div>,
    );
  }

  return (
    <div
      ref={containerRef}
      role="listbox"
      aria-label={ariaLabel}
      aria-multiselectable={ariaMultiselectable || undefined}
      aria-activedescendant={activeOptionId}
      tabIndex={totalCount > 0 ? 0 : -1}
      onScroll={syncFirstRow}
      onKeyDown={handleKeyDown}
      className={className}
    >
      {totalCount === 0 ? (
        emptyState
      ) : (
        <div style={{ height: totalHeight, position: 'relative', width: '100%' }}>
          {visibleNodes}
        </div>
      )}
    </div>
  );
}
