/** Search both display languages, including native and custom item types. */
export function matchesType(query: string, ...labels: string[]): boolean {
  const words = query.toLowerCase().trim().split(/\s+/);
  const text = labels.join(' ').toLowerCase();
  return words.every(word => text.includes(word));
}

export function navigatePicker(container: HTMLElement, event: KeyboardEvent, close: () => void) {
  if (event.isComposing) return;
  const options = Array.from(container.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'));
  const current = options.findIndex(button => button === document.activeElement);
  switch (event.key) {
    case 'Escape': close(); break;
    case 'ArrowDown': options[(current + 1) % options.length]?.focus(); break;
    case 'ArrowUp':
      if (current === 0) container.querySelector('input')?.focus();
      else options[current < 0 ? options.length - 1 : current - 1]?.focus();
      break;
    case 'Enter':
      if (current >= 0) return;
      options[0]?.click();
      break;
    default: return;
  }
  event.preventDefault();
  event.stopPropagation();
}

export const sortChoices = ['nameAsc', 'nameDesc', 'modifiedDesc', 'modifiedAsc'] as const;
export type SortChoice = (typeof sortChoices)[number];
export function currentSort(): SortChoice {
  return sortChoices.find(s => s === localStorage.getItem('aw_list_sort')) ?? 'nameAsc';
}
export function itemComparator(sort: SortChoice) {
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  type Row = { id: string; name: string; revisionDate?: string | null };
  return (a: Row, b: Row) => {
    const names = collator.compare(a.name, b.name);
    if (sort.startsWith('modified')) {
      const x = Date.parse(a.revisionDate ?? '');
      const y = Date.parse(b.revisionDate ?? '');
      if (Number.isFinite(x) !== Number.isFinite(y)) return Number.isFinite(x) ? -1 : 1;
      if (x !== y && Number.isFinite(x)) return sort === 'modifiedDesc' ? y - x : x - y;
    }
    return (sort === 'nameDesc' ? -names : names) || a.id.localeCompare(b.id);
  };
}

export function frequentUsernames(items: ReadonlyArray<{
  reprompt?: number | boolean; deletedDate?: string | null; archivedDate?: string | null;
  login?: { username?: string | null } | null;
}>) {
  const counts = new Map<string, number>();
  for (const item of items) {
    const name = item.login?.username?.trim();
    if (name && !item.reprompt && !item.deletedDate && !item.archivedDate)
      counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts.keys()].sort((a, b) => counts.get(b)! - counts.get(a)! || a.localeCompare(b));
}

/** Resolve only the configured HTTPS web vault. Never forward credentials or query parameters. */
export function webVaultAddress(preset: string, custom: string) {
  if (preset === 'us') return 'https://vault.bitwarden.com/';
  if (preset === 'eu') return 'https://vault.bitwarden.eu/';
  if (preset !== 'custom' || !custom.trim()) return null;
  const input = custom.trim();
  try {
    const u = new URL(input.includes('://') ? input : 'https://' + input);
    if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return null;
    return u.href.replace(/\/+$/, '') + '/';
  } catch { return null; }
}
