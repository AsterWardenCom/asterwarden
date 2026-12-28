import { describe, expect, it } from 'vitest';
import {
  VIRTUAL_OVERSCAN,
  VIRTUAL_ROW_HEIGHT,
  computeScrollTopForIndex,
  computeVirtualWindow,
} from '../src/popup/components/virtual-list';

describe('Virtualized Vault List Windowing (U05)', () => {
  it('renders only a small bounded window for 2,000+ items while allowing access to every item beyond #200', () => {
    const total = 2500;
    const viewportHeight = 440;

    // Top of list
    const top = computeVirtualWindow(total, 0, viewportHeight);
    expect(top.totalHeight).toBe(total * VIRTUAL_ROW_HEIGHT);
    expect(top.startIndex).toBe(0);
    expect(top.endIndex - top.startIndex).toBeLessThanOrEqual(22);

    // Item #201 (previously cut off by the 200-item hard cap)
    const at201 = computeVirtualWindow(total, 201 * VIRTUAL_ROW_HEIGHT, viewportHeight);
    expect(at201.startIndex).toBe(201 - VIRTUAL_OVERSCAN);
    expect(at201.endIndex).toBeGreaterThan(201);
    expect(at201.endIndex - at201.startIndex).toBeLessThanOrEqual(22);

    // Bottom of list (item #2499)
    const atBottom = computeVirtualWindow(total, total * VIRTUAL_ROW_HEIGHT, viewportHeight);
    expect(atBottom.endIndex).toBe(total);
    expect(atBottom.startIndex).toBeLessThan(total);
    expect(atBottom.endIndex - atBottom.startIndex).toBeLessThanOrEqual(22);
  });

  it('computes scroll offsets to keep keyboard-navigated and re-sorted active items visible', () => {
    const total = 1000;
    const viewportHeight = 406; // exactly 7 rows of 58px

    // Already visible -> no jump
    expect(computeScrollTopForIndex(3, total, 0, viewportHeight, VIRTUAL_ROW_HEIGHT, 'nearest')).toBe(0);

    // Moving down past viewport bottom -> scrolls just enough to reveal row 7
    const downTop = computeScrollTopForIndex(7, total, 0, viewportHeight, VIRTUAL_ROW_HEIGHT, 'nearest');
    expect(downTop).toBe(8 * VIRTUAL_ROW_HEIGHT - viewportHeight);

    // Moving up above viewport top -> aligns row top to scrollTop
    const upTop = computeScrollTopForIndex(2, total, 10 * VIRTUAL_ROW_HEIGHT, viewportHeight, VIRTUAL_ROW_HEIGHT, 'nearest');
    expect(upTop).toBe(2 * VIRTUAL_ROW_HEIGHT);

    // Switching sort order moves active item to index 600 -> centers cleanly inside viewport
    const centered = computeScrollTopForIndex(600, total, 0, viewportHeight, VIRTUAL_ROW_HEIGHT, 'center');
    const rowTop = 600 * VIRTUAL_ROW_HEIGHT;
    expect(centered).toBeLessThanOrEqual(rowTop);
    expect(centered + viewportHeight).toBeGreaterThanOrEqual(rowTop + VIRTUAL_ROW_HEIGHT);
  });

  it('handles empty and small lists cleanly', () => {
    expect(computeVirtualWindow(0, 0, 440)).toEqual({
      totalHeight: 0,
      startIndex: 0,
      endIndex: 0,
      firstVisibleIndex: 0,
    });
    const small = computeVirtualWindow(3, 0, 440);
    expect(small.totalHeight).toBe(3 * VIRTUAL_ROW_HEIGHT);
    expect(small.startIndex).toBe(0);
    expect(small.endIndex).toBe(3);
  });
});
