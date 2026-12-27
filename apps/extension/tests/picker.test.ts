import { describe, expect, it, vi } from 'vitest';
import { matchesType, navigatePicker, frequentUsernames, itemComparator, webVaultAddress } from '../../../packages/shared/src/picker';

describe('vault type picker', () => {
  it('matches words across translated labels regardless of order and case', () => {
    expect(matchesType(' DATABASE  数据 ', '数据库', 'Database')).toBe(true);
    expect(matchesType('  ', '数据库')).toBe(true);
    expect(matchesType('database user', '数据库', 'Database')).toBe(false);
  });

  it('leaves keyboard input to the IME while composing', () => {
    const close = vi.fn();
    navigatePicker({} as HTMLElement, { isComposing: true, key: 'Escape' } as KeyboardEvent, close);
    expect(close).not.toHaveBeenCalled();
  });

  it('navigates from search to the first result and safely handles empty results', () => {
    const option = { focus: vi.fn(), click: vi.fn() };
    const search = { focus: vi.fn() };
    const options = [option];
    const container = { querySelectorAll: () => options, querySelector: () => search } as unknown as HTMLElement;
    const close = vi.fn();
    const key = (key: string) => navigatePicker(container, {
      key, preventDefault: vi.fn(), stopPropagation: vi.fn(),
    } as unknown as KeyboardEvent, close);
    const doc = { activeElement: search };
    vi.stubGlobal('document', doc);
    try {
      key('ArrowDown');
      expect(option.focus).toHaveBeenCalledOnce();
      doc.activeElement = option;
      key('ArrowUp');
      expect(search.focus).toHaveBeenCalledOnce();
      doc.activeElement = search;
      key('Enter');
      options.length = 0;
      key('ArrowDown');
      key('Enter');
      expect(option.click).toHaveBeenCalledOnce();
      key('Escape');
      expect(close).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('vault list and account isolation', () => {
  it('orders names naturally and dates chronologically in both directions', () => {
    const rows = [{id:'1', name:'A10', revisionDate:'2025-01-01T01:00:00+03:00'},
                  {id:'2', name:'A2', revisionDate:'2024-12-31T23:30:00Z'}];
    expect(rows.sort(itemComparator('nameAsc'))[0].id).toBe('2');
    expect(rows.sort(itemComparator('nameDesc'))[0].id).toBe('1');
    expect(rows.sort(itemComparator('modifiedAsc'))[0].id).toBe('1');
    expect(rows.sort(itemComparator('modifiedDesc'))[0].id).toBe('2');
  });

  it('never suggests protected, deleted or archived usernames', () => {
    const login = {username:'hidden'};
    expect(frequentUsernames([{login,reprompt:true},{login,deletedDate:'today'},{login,archivedDate:'today'},
      {login:{username:'a'}},{login:{username:'b'}},{login:{username:'b'}}])).toEqual(['b','a']);
  });

  it('restricts the web vault handoff to configured TLS addresses', () => {
    expect(webVaultAddress('custom','example.com/vault')).toBe('https://example.com/vault/');
    for (const url of ['javascript://example.com','https://user@example.com','http://example.com','https://example.com/?login=1']) {
      expect(webVaultAddress('custom',url)).toBeNull();
    }
  });
});
