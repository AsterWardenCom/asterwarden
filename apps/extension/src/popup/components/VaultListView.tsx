import { currentSort, itemComparator, sortChoices } from '@asterwarden/shared';
import { matchesType, navigatePicker } from '@asterwarden/shared';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import {
  DEFAULT_VIRTUAL_VIEWPORT_HEIGHT,
  VIRTUAL_ROW_HEIGHT,
  computeScrollTopForIndex,
  computeVirtualWindow,
} from './virtual-list';
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  Building2,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Copy,
  CreditCard,
  FileText,
  Folder,
  Globe,
  KeyRound,
  Layers,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Star,
  Terminal,
  Timer,
  Trash2,
  User,
  Wand2,
  X,
} from 'lucide-react';
import {
  buildOrganizationTree,
  findTemplateSpec,
  getTemplateName,
  getTemplateSubtitle,
  isTemplateDefinitionItem,
  resolveTemplateId,
  type CollectionTreeNode,
  type VaultTemplateSpec,
} from '@asterwarden/shared';
import { CipherType, VaultCollection, VaultFolder, VaultItem, VaultOrganization } from '../../core/types';
import { generateTotp } from '../../core/totp';
import { getDisplayHost, matchItemsForUrl } from '../../core/uri-match';
import { useExtI18n } from '../i18n';
import { ItemAvatar } from './BrandIcon';
import { ExtTemplateIcon } from './TemplatePanels';
import { TotpRingButton } from './TotpBadge';

const IS_MAC =
  typeof navigator !== 'undefined' &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
const MOD_LABEL = IS_MAC ? 'Command' : 'Ctrl';

type VaultBucket =
  | { kind: 'favorites' }
  | { kind: 'type'; type: CipherType }
  | { kind: 'template'; templateId: string }
  | { kind: 'folder'; id: string; name: string }
  | { kind: 'collection'; id: string; name: string }
  | { kind: 'collection_group'; key: string; name: string; collectionIds: string[] }
  | { kind: 'organization'; id: string; name: string }
  | { kind: 'no_folder' }
  | { kind: 'archive' }
  | { kind: 'trash' };

export const VaultListView = React.memo(function VaultListView({
  items,
  trashedItems,
  folders,
  organizations = [],
  collections = [],
  activeUrl,
  iconBaseUrl,
  showFavicons,
  syncing,
  searchInputRef,
  onSync,
  onLock,
  onSelectItem,
  onCreateItem,
  templates = [],
  partialDecryptCount = 0,
  onAutofill,
  onCopy,
}: {
  items: VaultItem[];
  trashedItems: VaultItem[];
  folders: VaultFolder[];
  organizations?: VaultOrganization[];
  collections?: VaultCollection[];
  activeUrl: string;
  iconBaseUrl: string;
  showFavicons: boolean;
  syncing: boolean;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  onSync: () => void;
  onLock: () => void;
  onSelectItem: (item: VaultItem) => void;
  onCreateItem: (
    type: CipherType,
    templateId?: string,
    orgContext?: { organizationId?: string | null; collectionIds?: string[] }
  ) => void;
  templates?: VaultTemplateSpec[];
  partialDecryptCount?: number;
  onAutofill: (item: VaultItem) => void;
  onCopy: (text: string, label: string) => void;
}) {
  const { L, locale } = useExtI18n();
  const userLabel = L('用户名', 'Username');
  const pwdLabel = L('密码', 'Password');
  const [query, setQuery] = useState('');
  const [bucket, setBucket] = useState<VaultBucket | null>(null);
  const [templatesOpen, setTemplatesOpen] = useState(true);
  const [sortOrder, setSortOrder] = useState(currentSort);
  const [foldersOpen, setFoldersOpen] = useState(true);
  const [collectionsOpen, setCollectionsOpen] = useState(true);
  const [collapsedOrgIds, setCollapsedOrgIds] = useState<Set<string>>(() => new Set());
  const [expandedColKeys, setExpandedColKeys] = useState<Set<string>>(() => new Set());
  const [hiddenOpen, setHiddenOpen] = useState(false);
  const [typeQuery, setTypeQuery] = useState('');
  const [showCreateMenu, setShowCreateMenu] = useState(false);
  useEffect(() => { if (!showCreateMenu) setTypeQuery(''); }, [showCreateMenu]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listScrollRef = useRef<HTMLDivElement | null>(null);
  const [listScrollTop, setListScrollTop] = useState(0);
  const [listViewportHeight, setListViewportHeight] = useState(DEFAULT_VIRTUAL_VIEWPORT_HEIGHT);
  const [activeItemId, setActiveItemId] = useState<string | null>(null);
  const pendingFocusItemIdRef = useRef<string | null>(null);
  const prevSortOrderRef = useRef(sortOrder);

  useEffect(() => {
    if (!bucket || showCreateMenu) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !query && menuRef.current?.getClientRects().length) {
        e.stopPropagation();
        setBucket(null);
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [bucket, query, showCreateMenu]);

  const activeHost = useMemo(() => getDisplayHost(activeUrl), [activeUrl]);
  const siteMatches = useMemo(() => matchItemsForUrl(items.filter(item => !item.archivedDate && !item.deletedDate), activeUrl), [items, activeUrl]);

  // Fast single-pass counts for Directory Home View
  const counts = useMemo(() => {
    let fav = 0;
    let login = 0;
    let card = 0;
    let identity = 0;
    let note = 0;
    let ssh = 0;
    let noFolder = 0;
    let archived = 0;
    const byFolder = new Map<string, number>();
    const byTemplate = new Map<string, number>();
    const byCollection = new Map<string, number>();
    const byOrg = new Map<string, number>();

    for (const item of items) {
      if (isTemplateDefinitionItem(item)) continue;
      if (item.archivedDate) {
        archived++;
        continue;
      }
      if (item.favorite) fav++;
      const tplId = resolveTemplateId(item);
      if (tplId) {
        byTemplate.set(tplId, (byTemplate.get(tplId) || 0) + 1);
      } else if (item.type === CipherType.Login) login++;
      else if (item.type === CipherType.Card) card++;
      else if (item.type === CipherType.Identity) identity++;
      else if (item.type === CipherType.SecureNote) note++;
      else if (item.type === CipherType.SshKey) ssh++;

      if (item.folderId) {
        byFolder.set(item.folderId, (byFolder.get(item.folderId) || 0) + 1);
      } else {
        noFolder++;
      }
      if (item.organizationId) {
        byOrg.set(item.organizationId, (byOrg.get(item.organizationId) || 0) + 1);
      }
      for (const cid of item.collectionIds || []) {
        byCollection.set(cid, (byCollection.get(cid) || 0) + 1);
      }
    }
    return { fav, login, card, identity, note, ssh, noFolder, archived, byFolder, byTemplate, byCollection, byOrg };
  }, [items]);

  const orgTree = useMemo(
    () =>
      buildOrganizationTree(
        organizations,
        collections,
        items.filter((i) => !isTemplateDefinitionItem(i)),
        L('组织', 'Organization'),
      ),
    [organizations, collections, items, L],
  );

  const toggleOrgExpand = (orgId: string) => {
    setCollapsedOrgIds((prev) => {
      const next = new Set(prev);
      if (next.has(orgId)) next.delete(orgId);
      else next.add(orgId);
      return next;
    });
  };

  const toggleColExpand = (key: string) => {
    setExpandedColKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const renderExtCollectionNode = (node: CollectionTreeNode): React.ReactNode => {
    const hasChildren = node.children.length > 0;
    const isExpanded = expandedColKeys.has(node.key);
    const displayCount = node.collectionId ? node.directCount : node.totalCount;
    return (
      <React.Fragment key={node.key}>
        <div
          className="flex items-center min-h-[40px] hover:bg-slate-50 dark:hover:bg-slate-800/60 transition"
          style={{ paddingLeft: `${20 + node.depth * 16}px` }}
        >
          {hasChildren ? (
            <button
              type="button"
              onClick={() => toggleColExpand(node.key)}
              aria-label={isExpanded ? L('收起子集合', 'Collapse') : L('展开子集合', 'Expand')}
              className="w-6 h-8 flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0 cursor-pointer"
            >
              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
          ) : (
            <span className="w-6 shrink-0" />
          )}
          <button
            type="button"
            onClick={() =>
              node.collectionId
                ? setBucket({ kind: 'collection', id: node.collectionId, name: node.fullPath })
                : setBucket({
                    kind: 'collection_group',
                    key: node.key,
                    name: node.fullPath,
                    collectionIds: node.descendantCollectionIds,
                  })
            }
            className="flex-1 min-w-0 py-2.5 pr-3.5 pl-1 flex items-center justify-between gap-2 text-left cursor-pointer"
          >
            <span className="flex items-center gap-2 min-w-0 text-[12px] font-normal text-slate-600 dark:text-slate-300">
              <Layers className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="truncate">{node.label}</span>
            </span>
            <span className="flex items-center gap-1 text-[11.5px] text-slate-400 font-mono-code shrink-0">
              {displayCount}
              <ChevronRight className="w-3.5 h-3.5 opacity-55" />
            </span>
          </button>
        </div>
        {hasChildren && isExpanded && node.children.map((child) => renderExtCollectionNode(child))}
      </React.Fragment>
    );
  };

  const trimmedQuery = query.trim().toLowerCase();
  const showDirectory = !trimmedQuery && bucket === null;

  const filteredItems = useMemo(() => {
    if (showDirectory) return [];
    const source = bucket?.kind === 'trash' && !trimmedQuery ? trashedItems : items;
    return source.filter((item) => {
      if (isTemplateDefinitionItem(item)) return false;
      const tplId = resolveTemplateId(item);
      if (bucket && !trimmedQuery) {
        if (bucket.kind === 'trash') return true;
        if (bucket.kind === 'archive') return Boolean(item.archivedDate);
        if (item.archivedDate) return false;
        if (bucket.kind === 'favorites' && !item.favorite) return false;
        if (bucket.kind === 'template') return tplId === bucket.templateId;
        if (bucket.kind === 'type') {
          if (bucket.type === CipherType.SecureNote) return item.type === bucket.type && !tplId;
          return item.type === bucket.type;
        }
        if (bucket.kind === 'folder' && item.folderId !== bucket.id) return false;
        if (bucket.kind === 'collection' && !(item.collectionIds || []).includes(bucket.id)) return false;
        if (bucket.kind === 'collection_group' && !(item.collectionIds || []).some((cid) => bucket.collectionIds.includes(cid))) return false;
        if (bucket.kind === 'organization' && item.organizationId !== bucket.id) return false;
        if (bucket.kind === 'no_folder' && item.folderId) return false;
      }
      if (!trimmedQuery) return true;
      const haystack = [
        item.name,
        item.login?.username,
        ...(item.login?.uris.map((u) => u.uri) || []),
        item.card?.cardholderName,
        item.card?.brand,
        item.identity?.email,
        item.identity?.firstName,
        item.identity?.lastName,
        item.sshKey?.keyFingerprint,
        item.sshKey?.publicKey,
        ...item.fields.filter((f) => !f.name.startsWith('aw:')).map((f) => f.value),
        item.notes,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(trimmedQuery);
    }).sort(itemComparator(sortOrder));
  }, [items, trashedItems, bucket, trimmedQuery, showDirectory, sortOrder]);

  const activeIndex = useMemo(
    () => (activeItemId ? filteredItems.findIndex((item) => item.id === activeItemId) : -1),
    [activeItemId, filteredItems]
  );

  const virtualWindow = useMemo(
    () => computeVirtualWindow(filteredItems.length, listScrollTop, listViewportHeight),
    [filteredItems.length, listScrollTop, listViewportHeight]
  );

  const visibleItems = useMemo(
    () => filteredItems.slice(virtualWindow.startIndex, virtualWindow.endIndex),
    [filteredItems, virtualWindow.startIndex, virtualWindow.endIndex]
  );

  const scrollToIndex = useCallback(
    (index: number, align: 'nearest' | 'center' = 'nearest') => {
      const el = listScrollRef.current;
      const currentTop = el ? el.scrollTop : listScrollTop;
      const viewport = el && el.clientHeight > 0 ? el.clientHeight : listViewportHeight;
      const nextTop = computeScrollTopForIndex(
        index,
        filteredItems.length,
        currentTop,
        viewport,
        VIRTUAL_ROW_HEIGHT,
        align
      );
      if (el && el.scrollTop !== nextTop) {
        el.scrollTop = nextTop;
      }
      setListScrollTop(nextTop);
    },
    [filteredItems.length, listScrollTop, listViewportHeight]
  );

  // Track viewport size of the virtualized list container
  const hasListItems = !showDirectory && filteredItems.length > 0;
  useEffect(() => {
    if (!hasListItems) return;
    const el = listScrollRef.current;
    if (!el) return;
    const measure = () => {
      const h = el.clientHeight;
      if (h > 0) setListViewportHeight(h);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [hasListItems]);

  // Reset active selection and scroll when switching directory/bucket
  useEffect(() => {
    setActiveItemId(null);
    pendingFocusItemIdRef.current = null;
    if (listScrollRef.current) {
      listScrollRef.current.scrollTop = 0;
    }
    setListScrollTop(0);
  }, [bucket, showDirectory]);

  // Reset scroll to top when search query changes and active item is no longer present
  useEffect(() => {
    if (showDirectory) return;
    if (activeItemId && filteredItems.some((item) => item.id === activeItemId)) return;
    if (activeItemId) setActiveItemId(null);
    if (listScrollRef.current) {
      listScrollRef.current.scrollTop = 0;
    }
    setListScrollTop(0);
  }, [trimmedQuery, showDirectory]);

  // Keep active/focused item visible and usable when switching sort order
  useEffect(() => {
    if (prevSortOrderRef.current === sortOrder) return;
    prevSortOrderRef.current = sortOrder;
    if (showDirectory || filteredItems.length === 0) return;

    const el = listScrollRef.current;
    if (activeItemId) {
      const newIdx = filteredItems.findIndex((item) => item.id === activeItemId);
      if (newIdx >= 0) {
        const hadFocusInsideList = Boolean(el && el.contains(document.activeElement));
        if (hadFocusInsideList) {
          pendingFocusItemIdRef.current = activeItemId;
        }
        const currentTop = el ? el.scrollTop : listScrollTop;
        const viewport = el && el.clientHeight > 0 ? el.clientHeight : listViewportHeight;
        const rowTop = newIdx * VIRTUAL_ROW_HEIGHT;
        const rowBottom = rowTop + VIRTUAL_ROW_HEIGHT;
        const outOfView = rowTop < currentTop || rowBottom > currentTop + viewport;
        if (outOfView) {
          scrollToIndex(newIdx, 'center');
        }
        return;
      }
    }

    if (el) el.scrollTop = 0;
    setListScrollTop(0);
  }, [sortOrder, filteredItems, activeItemId, showDirectory, listScrollTop, listViewportHeight, scrollToIndex]);

  // Restore focus to a newly mounted virtualized row after keyboard navigation or sort change
  useEffect(() => {
    const targetId = pendingFocusItemIdRef.current;
    if (!targetId || showDirectory) return;
    const el = listScrollRef.current;
    if (!el) return;
    const rows = el.querySelectorAll<HTMLElement>('[data-vault-row-id]');
    for (const row of rows) {
      if (row.dataset.vaultRowId === targetId) {
        pendingFocusItemIdRef.current = null;
        row.focus({ preventScroll: true });
        break;
      }
    }
  }, [visibleItems, showDirectory]);

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (showDirectory || filteredItems.length === 0 || e.nativeEvent.isComposing) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = activeIndex < 0 ? 0 : Math.min(filteredItems.length - 1, activeIndex + 1);
      const nextItem = filteredItems[nextIdx];
      if (!nextItem) return;
      setActiveItemId(nextItem.id);
      scrollToIndex(nextIdx, 'nearest');
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (activeIndex > 0) {
        const nextIdx = activeIndex - 1;
        setActiveItemId(filteredItems[nextIdx].id);
        scrollToIndex(nextIdx, 'nearest');
      } else if (activeIndex === 0) {
        setActiveItemId(null);
      }
    } else if (e.key === 'Enter' && activeIndex >= 0 && filteredItems[activeIndex]) {
      e.preventDefault();
      onSelectItem(filteredItems[activeIndex]);
    }
  };

  const handleListKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (filteredItems.length === 0 || e.nativeEvent.isComposing) return;

    const moveFocusTo = (nextIdx: number) => {
      const clamped = Math.max(0, Math.min(filteredItems.length - 1, nextIdx));
      const target = filteredItems[clamped];
      if (!target) return;
      setActiveItemId(target.id);
      pendingFocusItemIdRef.current = target.id;
      scrollToIndex(clamped, 'nearest');
    };

    const baseIndex = activeIndex >= 0 ? activeIndex : virtualWindow.firstVisibleIndex;
    const pageStep = Math.max(1, Math.floor(listViewportHeight / VIRTUAL_ROW_HEIGHT));

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      moveFocusTo(activeIndex < 0 ? virtualWindow.firstVisibleIndex : activeIndex + 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (activeIndex === 0) {
        setActiveItemId(null);
        pendingFocusItemIdRef.current = null;
        searchInputRef.current?.focus();
      } else {
        moveFocusTo(activeIndex < 0 ? virtualWindow.firstVisibleIndex : activeIndex - 1);
      }
    } else if (e.key === 'Home') {
      e.preventDefault();
      moveFocusTo(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      moveFocusTo(filteredItems.length - 1);
    } else if (e.key === 'PageDown') {
      e.preventDefault();
      moveFocusTo(baseIndex + pageStep);
    } else if (e.key === 'PageUp') {
      e.preventDefault();
      moveFocusTo(baseIndex - pageStep);
    } else if (
      (e.key === 'Enter' || e.key === ' ') &&
      e.target instanceof HTMLElement &&
      e.target.hasAttribute('data-vault-row-id')
    ) {
      e.preventDefault();
      if (activeIndex >= 0 && filteredItems[activeIndex]) {
        onSelectItem(filteredItems[activeIndex]);
      }
    }
  };

  const currentOrgContext = useMemo(() => {
    if (!bucket) return undefined;
    if (bucket.kind === 'organization') {
      const first = collections.find((c) => c.organizationId === bucket.id);
      return { organizationId: bucket.id, collectionIds: first ? [first.id] : [] };
    }
    if (bucket.kind === 'collection') {
      const col = collections.find((c) => c.id === bucket.id);
      return col ? { organizationId: col.organizationId, collectionIds: [col.id] } : undefined;
    }
    if (bucket.kind === 'collection_group') {
      const first = collections.find((c) => bucket.collectionIds.includes(c.id));
      return first ? { organizationId: first.organizationId, collectionIds: [first.id] } : undefined;
    }
    return undefined;
  }, [bucket, collections]);

  const bucketTitle = useMemo(() => {
    if (!bucket) return '';
    if (bucket.kind === 'favorites') return L('收藏', 'Favorites');
    if (bucket.kind === 'no_folder') return L('无文件夹', 'No Folder');
    if (bucket.kind === 'archive') return L('归档', 'Archive');
    if (bucket.kind === 'trash') return L('回收站', 'Trash');
    if (bucket.kind === 'folder') return bucket.name;
    if (bucket.kind === 'collection') return bucket.name;
    if (bucket.kind === 'collection_group') return bucket.name;
    if (bucket.kind === 'organization') return bucket.name;
    if (bucket.kind === 'template') {
      const spec = findTemplateSpec(bucket.templateId, templates);
      return spec ? getTemplateName(spec, locale) : bucket.templateId;
    }
    switch (bucket.type) {
      case CipherType.Login:
        return L('登录', 'Login');
      case CipherType.Card:
        return L('支付卡', 'Card');
      case CipherType.Identity:
        return L('身份', 'Identity');
      case CipherType.SecureNote:
        return L('安全笔记', 'Secure Note');
      case CipherType.SshKey:
        return L('SSH 密钥', 'SSH Key');
    }
  }, [bucket, L]);

  const triggerQuickCopy = (e: React.MouseEvent, id: string, value: string, label: string) => {
    e.stopPropagation();
    onCopy(value, label);
    setCopiedId(`${id}-${label}`);
    setTimeout(() => setCopiedId(null), 1200);
  };

  const triggerQuickCopyTotp = async (e: React.MouseEvent, id: string, secret: string) => {
    e.stopPropagation();
    const res = await generateTotp(secret);
    if (!res) return;
    onCopy(res.code, L('一次性验证码', 'OTP'));
    setCopiedId(`${id}-OTP`);
    setTimeout(() => setCopiedId(null), 1200);
  };

  const getSubtitle = (item: VaultItem): string => {
    const tplId = resolveTemplateId(item);
    if (tplId) {
      return getTemplateSubtitle(item, findTemplateSpec(tplId, templates), locale);
    }
    if (item.type === CipherType.Login) {
      return item.login?.username || getDisplayHost(item.login?.uris[0]?.uri || '') || L('登录项', 'Login');
    }
    if (item.type === CipherType.Card) {
      const last4 = item.card?.number?.replace(/\s+/g, '').slice(-4);
      return [item.card?.brand, last4 ? `•••• ${last4}` : ''].filter(Boolean).join(' · ') || L('支付卡', 'Card');
    }
    if (item.type === CipherType.Identity) {
      const fullName = [item.identity?.firstName, item.identity?.lastName].filter(Boolean).join(' ');
      return item.identity?.email || fullName || L('身份资料', 'Identity');
    }
    if (item.type === CipherType.SshKey) {
      return item.sshKey?.keyFingerprint || item.sshKey?.publicKey?.slice(0, 36) || L('SSH 密钥', 'SSH Key');
    }
    return item.notes.split('\n')[0] || L('安全笔记', 'Secure Note');
  };

  return (
    <div className="flex flex-col h-full">
      {/* Top Command Bar */}
      <div className="relative z-10 px-3.5 pt-3 pb-2.5 bg-white dark:bg-[#171B24] border-b border-slate-200/75 dark:border-slate-800/80">
        {bucket && !trimmedQuery && (
          <div className="flex items-center justify-between mb-2">
            <button
              type="button"
              onClick={() => setBucket(null)}
              className="inline-flex items-center gap-1 px-1.5 py-0.5 -ml-1.5 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              {L('我的密码库', 'My Vault')}
            </button>
            <span className="text-xs font-bold text-slate-900 dark:text-white truncate max-w-[170px]">
              {bucketTitle}
            </span>
            <span className="text-[11px] font-mono-code text-slate-400">
              {filteredItems.length}
            </span>
          </div>
        )}

        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              ref={searchInputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleSearchKeyDown}
              aria-activedescendant={!showDirectory && activeIndex >= 0 ? `aw-vault-row-${activeIndex}` : undefined}
              placeholder={`${L('搜索', 'Search')} ${items.length} ${L('项', 'items')}... (${MOD_LABEL} + K)`}
              className="w-full pl-8 pr-7 py-2 text-xs rounded-xl bg-slate-100/90 dark:bg-slate-800/90 border border-transparent focus:border-blue-500/60 focus:bg-white dark:focus:bg-slate-900 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 transition"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-full text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/* Quick Create Menu */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setShowCreateMenu((v) => !v)}
              title={L('新建项目', 'New item')}
              className="w-8 h-8 rounded-xl bg-[#0A66FF] hover:bg-blue-600 text-white flex items-center justify-center shadow-xs shadow-blue-500/25 transition cursor-pointer"
            >
              <Plus className="w-4 h-4" />
            </button>
            {showCreateMenu && (
              <>
                <div className="fixed inset-0 z-20" onClick={() => setShowCreateMenu(false)} />
                <div data-type-picker role="group" aria-label={L('新建项目', 'New item')}
                  onKeyDown={e => navigatePicker(e.currentTarget, e.nativeEvent, () => setShowCreateMenu(false))}
                  className="absolute right-0 mt-1.5 w-60 max-h-[380px] overflow-y-auto aw-scroll z-30 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 shadow-xl py-1 animate-fade-up">
                  <div className="sticky top-0 z-10 px-2 pb-2 bg-white dark:bg-slate-900">
                    <input autoFocus type="text" placeholder={L('搜索类型或模板…','Search types or templates…')}
                      value={typeQuery} onChange={e => setTypeQuery(e.target.value)}
                      className="w-full rounded-lg bg-slate-100 dark:bg-slate-800 px-2.5 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/40"/>
                  </div>
                  <div className="aw-no-types px-3 py-2 text-xs text-slate-500">{L('未找到类型或模板', 'No matching types or templates')}</div>
                  <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    {L('基础类型', 'Standard Types')}
                  </div>
                  {(
                    [
                      { type: CipherType.Login, label: L('登录账号', 'Login'), icon: KeyRound, color: 'text-blue-500' },
                      { type: CipherType.Card, label: L('支付卡', 'Card'), icon: CreditCard, color: 'text-emerald-500' },
                      { type: CipherType.Identity, label: L('身份资料', 'Identity'), icon: User, color: 'text-violet-500' },
                      { type: CipherType.SecureNote, label: L('安全笔记', 'Secure Note'), icon: FileText, color: 'text-amber-500' },
                      { type: CipherType.SshKey, label: L('SSH 密钥', 'SSH Key'), icon: Terminal, color: 'text-sky-500' },
                    ] as const
                  ).filter(opt => matchesType(typeQuery, opt.label, CipherType[opt.type])).map((opt) => (
                    <button
                      key={opt.type}
                      type="button"
                      onClick={() => {
                        setShowCreateMenu(false);
                        onCreateItem(opt.type, undefined, currentOrgContext);
                      }}
                      className="w-full flex items-center gap-2.5 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                    >
                      <opt.icon className={`w-3.5 h-3.5 ${opt.color} shrink-0`} />
                      <span className="truncate">{opt.label}</span>
                    </button>
                  ))}
                  {templates.some(tpl => matchesType(typeQuery, tpl.nameZh, tpl.nameEn, tpl.id)) && (
                    <>
                      <div className="my-1 border-t border-slate-100 dark:border-slate-800" />
                      <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                        {L('扩展模板', 'Templates')}
                      </div>
                      {templates.filter(tpl => matchesType(typeQuery, tpl.nameZh, tpl.nameEn, tpl.id)).map((tpl) => (
                        <button
                          key={tpl.id}
                          type="button"
                          onClick={() => {
                            setShowCreateMenu(false);
                            onCreateItem(CipherType.SecureNote, tpl.id, currentOrgContext);
                          }}
                          className="w-full flex items-center gap-2.5 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                        >
                          <span
                            className="w-5 h-5 rounded-md flex items-center justify-center shrink-0"
                            style={{
                              backgroundColor: `${tpl.accent}1a`,
                              color: tpl.accent,
                            }}
                          >
                            <ExtTemplateIcon icon={tpl.icon} className="w-3.5 h-3.5" />
                          </span>
                          <span className="truncate">{getTemplateName(tpl, locale)}</span>
                        </button>
                      ))}
                    </>
                  )}
                </div>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={onSync}
            disabled={syncing}
            title={L('立即同步', 'Sync now')}
            className="w-8 h-8 rounded-xl text-slate-500 hover:text-slate-800 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 flex items-center justify-center transition cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin text-blue-500' : ''}`} />
          </button>

          <button
            type="button"
            onClick={onLock}
            title={`${L('立即锁定', 'Lock vault')} (${MOD_LABEL} + Shift + L)`}
            className="w-8 h-8 rounded-xl text-slate-500 hover:text-rose-600 hover:bg-rose-50 dark:text-slate-400 dark:hover:text-rose-400 dark:hover:bg-rose-500/10 flex items-center justify-center transition cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div
        className={
          showDirectory
            ? 'flex-1 overflow-y-auto aw-scroll px-3 py-3 space-y-3'
            : 'flex-1 min-h-0 flex flex-col px-3 py-3 gap-2'
        }
      >
        {partialDecryptCount > 0 && (
          <div
            role="status"
            className="shrink-0 flex items-start gap-2 rounded-xl border border-amber-300/80 dark:border-amber-500/35 bg-amber-50/90 dark:bg-amber-500/10 px-2.5 py-2 text-[11px] leading-snug text-amber-800 dark:text-amber-200"
          >
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <span className="min-w-0 flex-1">
              {`${L('部分项目未能解密，请检查同步状态或前往网页端核对', 'Some items could not be decrypted. Check sync status or verify in Web Vault.')} (${partialDecryptCount})`}
            </span>
          </div>
        )}
        {showDirectory ? (
          <>
            {/* Context-Aware Suggestions for Active Browser Tab */}
            {siteMatches.length > 0 && (
              <section className="animate-fade-up">
                <div className="flex items-center justify-between px-1 mb-1.5">
                  <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-blue-600 dark:text-blue-400">
                    <Sparkles className="w-3 h-3" />
                    {L('当前网站建议', 'Suggestions')} · {activeHost}
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {siteMatches.length} {L('项匹配', 'matched')}
                  </span>
                </div>

                <div className="rounded-2xl bg-gradient-to-b from-blue-50/80 to-white dark:from-blue-500/10 dark:to-slate-900/90 border border-blue-200/80 dark:border-blue-500/25 shadow-xs overflow-hidden divide-y divide-blue-100/80 dark:divide-slate-800">
                  {siteMatches.map((item) => {
                    const userCopied = copiedId === `sug-${item.id}-${userLabel}`;
                    const pwdCopied = copiedId === `sug-${item.id}-${pwdLabel}`;
                    const needsReprompt = (item.reprompt ?? 0) > 0 || Boolean(item.repromptRedacted);

                    return (
                      <div
                        key={item.id}
                        onClick={() => onSelectItem(item)}
                        className="group flex items-center gap-2 px-2.5 py-2 hover:bg-blue-50/60 dark:hover:bg-blue-500/10 transition cursor-pointer"
                      >
                        <ItemAvatar
                          item={item}
                          iconBaseUrl={iconBaseUrl}
                          showFavicons={showFavicons}
                          size="sm"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1">
                            <span className="text-[12.5px] font-semibold text-slate-900 dark:text-white truncate">
                              {item.name}
                            </span>
                            {needsReprompt && (
                              <Lock className="w-3 h-3 text-blue-500 shrink-0" />
                            )}
                            {item.favorite && (
                              <Star className="w-3 h-3 text-amber-400 fill-amber-400 shrink-0" />
                            )}
                            {item.login?.hasPasskey && (
                              <span className="shrink-0 px-1 py-0.2 rounded text-[9px] font-semibold bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300">
                                Passkey
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {item.login?.username || L('无用户名', 'No username')}
                          </div>
                        </div>

                        <div className="flex items-center gap-1 shrink-0">
                          {needsReprompt ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectItem(item);
                              }}
                              title={L('需要验证主密码', 'Master password required')}
                              className="h-7 shrink-0 inline-flex items-center gap-1 px-2 rounded-lg bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-[11px] font-semibold transition cursor-pointer"
                            >
                              <Lock className="w-3 h-3" />
                              {L('验证', 'Verify')}
                            </button>
                          ) : (
                            <>
                              <button
                                type="button"
                                disabled={!item.login?.username}
                                title={userCopied ? L('已复制用户名', 'Copied') : L('复制用户名', 'Copy username')}
                                onClick={(e) =>
                                  item.login?.username &&
                                  triggerQuickCopy(e, `sug-${item.id}`, item.login.username, userLabel)
                                }
                                className="w-7 h-7 inline-flex items-center justify-center rounded-lg bg-white/90 hover:bg-blue-50 dark:bg-slate-800/90 dark:hover:bg-blue-500/20 disabled:opacity-35 border border-slate-200/80 dark:border-slate-700/80 text-slate-600 hover:text-blue-600 dark:text-slate-300 dark:hover:text-blue-400 transition cursor-pointer"
                              >
                                {userCopied ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <User className="w-3.5 h-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                disabled={!item.login?.password}
                                title={pwdCopied ? L('已复制密码', 'Copied') : L('复制密码', 'Copy password')}
                                onClick={(e) =>
                                  item.login?.password &&
                                  triggerQuickCopy(e, `sug-${item.id}`, item.login.password, pwdLabel)
                                }
                                className="w-7 h-7 inline-flex items-center justify-center rounded-lg bg-white/90 hover:bg-blue-50 dark:bg-slate-800/90 dark:hover:bg-blue-500/20 disabled:opacity-35 border border-slate-200/80 dark:border-slate-700/80 text-slate-600 hover:text-blue-600 dark:text-slate-300 dark:hover:text-blue-400 transition cursor-pointer"
                              >
                                {pwdCopied ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <KeyRound className="w-3.5 h-3.5" />
                                )}
                              </button>
                              {item.login?.totp && (
                                <TotpRingButton
                                  iconOnly
                                  secret={item.login.totp}
                                  onCopy={(c) => onCopy(c, L('一次性验证码', 'OTP'))}
                                />
                              )}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onAutofill(item);
                                }}
                                title={L('自动填充到当前网页', 'Autofill')}
                                className="h-7 shrink-0 inline-flex items-center gap-1 px-2 rounded-lg bg-[#0A66FF] hover:bg-blue-600 text-white text-[11px] font-semibold shadow-xs transition cursor-pointer"
                              >
                                <Wand2 className="w-3 h-3" />
                                {L('填充', 'Fill')}
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}

            {activeHost && /^https?:/.test(activeUrl) && (
              <button type="button" onClick={() => onCreateItem(CipherType.Login)}
                className="w-full flex items-center justify-center gap-1.5 rounded-xl border border-dashed border-blue-300 dark:border-blue-700 px-3 py-2 text-xs font-medium text-blue-600 dark:text-blue-300 hover:bg-blue-500/10 cursor-pointer">
                <Plus className="w-4 h-4 shrink-0" /><span className="truncate">{L('新建登录账号', 'Add login')}: {activeHost}</span>
              </button>
            )}
            {/* Collapsible Organizations & Nested Collections Section (Above Categories, Collapsed by Default) */}
            {orgTree.length > 0 && (
              <section>
                <button
                  type="button"
                  onClick={() => setCollectionsOpen((v) => !v)}
                  className="w-full flex items-center justify-between px-1.5 py-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400 cursor-pointer"
                >
                  <span>{L('组织', 'Organizations')}</span>
                  <span className="inline-flex items-center gap-1">
                    <span className="font-mono-code">{orgTree.length}</span>
                    {collectionsOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </span>
                </button>

                {collectionsOpen && (
                  <div className="mt-1 space-y-2">
                    {orgTree.map((org) => {
                      const hasCols = org.collections.length > 0;
                      const isOrgExpanded = !collapsedOrgIds.has(org.organizationId);
                      return (
                        <div
                          key={org.organizationId}
                          className="rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80"
                        >
                          <div className="flex items-center min-h-[50px] hover:bg-slate-50 dark:hover:bg-slate-800/60 transition">
                            {hasCols ? (
                              <button
                                type="button"
                                onClick={() => toggleOrgExpand(org.organizationId)}
                                aria-label={isOrgExpanded ? L('收起集合', 'Collapse collections') : L('展开集合', 'Expand collections')}
                                className="pl-2.5 pr-1 py-3 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0 cursor-pointer"
                              >
                                {isOrgExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                              </button>
                            ) : (
                              <span className="w-3 shrink-0" />
                            )}
                            <button
                              type="button"
                              onClick={() =>
                                setBucket({
                                  kind: 'organization',
                                  id: org.organizationId,
                                  name: org.organizationName,
                                })
                              }
                              className="flex-1 min-w-0 py-3 pr-3.5 pl-1 flex items-center justify-between gap-2 text-left cursor-pointer"
                            >
                              <span className="flex items-center gap-2.5 min-w-0">
                                <span className="w-7 h-7 rounded-lg bg-indigo-500/12 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0">
                                  <Building2 className="w-4 h-4" />
                                </span>
                                <span className="text-[13.5px] font-semibold text-slate-900 dark:text-white truncate">
                                  {org.organizationName}
                                </span>
                              </span>
                              <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code shrink-0">
                                {org.itemCount}
                                <ChevronRight className="w-4 h-4 opacity-60" />
                              </span>
                            </button>
                          </div>
                          {hasCols && isOrgExpanded && (
                            <div className="bg-slate-50/55 dark:bg-slate-900/35 divide-y divide-slate-100/80 dark:divide-slate-800/60">
                              {org.collections.map((node) => renderExtCollectionNode(node))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            )}

            {/* Types Directory Card (with clear Categories header so it never merges visually with Organizations) */}
            <section>
              <div className="flex items-center justify-between px-1.5 py-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                <span>{L('分类', 'Categories')}</span>
                <span className="font-mono-code">
                  {counts.login + counts.card + counts.identity + counts.note + counts.ssh}
                </span>
              </div>
              <div className="mt-1 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              {counts.fav > 0 && (
                <button
                  type="button"
                  onClick={() => setBucket({ kind: 'favorites' })}
                  className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                >
                  <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
                    <Star className="w-[18px] h-[18px] text-amber-400 fill-amber-400" />
                    {L('收藏', 'Favorites')}
                  </span>
                  <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code">
                    {counts.fav}
                    <ChevronRight className="w-4 h-4 opacity-60" />
                  </span>
                </button>
              )}
              {(
                [
                  { type: CipherType.Login, label: L('登录', 'Login'), icon: Globe, count: counts.login },
                  { type: CipherType.Card, label: L('支付卡', 'Card'), icon: CreditCard, count: counts.card },
                  { type: CipherType.Identity, label: L('身份', 'Identity'), icon: User, count: counts.identity },
                  { type: CipherType.SecureNote, label: L('安全笔记', 'Secure Note'), icon: FileText, count: counts.note },
                  { type: CipherType.SshKey, label: L('SSH 密钥', 'SSH Key'), icon: Terminal, count: counts.ssh },
                ] as const
              ).filter(row => row.count > 0).map((row) => (
                <button
                  key={row.type}
                  type="button"
                  onClick={() => setBucket({ kind: 'type', type: row.type })}
                  className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                >
                  <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
                    <row.icon className="w-[18px] h-[18px] text-slate-500 dark:text-slate-400" />
                    {row.label}
                  </span>
                  <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code">
                    {row.count}
                    <ChevronRight className="w-4 h-4 opacity-60" />
                  </span>
                </button>
              ))}
              </div>
            </section>

            {/* Collapsible Smart Templates Section */}
            {templates.length > 0 && (
              <section>
                <button
                  type="button"
                  onClick={() => setTemplatesOpen((v) => !v)}
                  className="w-full flex items-center justify-between px-1.5 py-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400 cursor-pointer"
                >
                  <span>{L('扩展模板', 'Templates')}</span>
                  <span className="inline-flex items-center gap-1">
                    <span className="font-mono-code">{templates.length}</span>
                    {templatesOpen ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </span>
                </button>

                {templatesOpen && (
                  <div className="mt-1 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                    {templates.map((tpl) => {
                      const cnt = counts.byTemplate.get(tpl.id) || 0;
                      return (
                        <button
                          key={tpl.id}
                          type="button"
                          onClick={() =>
                            cnt > 0
                              ? setBucket({ kind: 'template', templateId: tpl.id })
                              : onCreateItem(CipherType.SecureNote, tpl.id)
                          }
                          className="w-full min-h-[48px] px-3.5 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                        >
                          <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
                            <span
                              className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                              style={{
                                backgroundColor: `${tpl.accent}1a`,
                                border: `1px solid ${tpl.accent}2e`,
                                color: tpl.accent,
                              }}
                            >
                              <ExtTemplateIcon icon={tpl.icon} className="w-4 h-4" />
                            </span>
                            <span className="truncate">{getTemplateName(tpl, locale)}</span>
                          </span>
                          <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code shrink-0">
                            {cnt > 0 ? cnt : <Plus className="w-3.5 h-3.5 text-blue-500" />}
                            <ChevronRight className="w-4 h-4 opacity-60" />
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>
            )}

            {/* Collapsible Folders Section */}
            <section>
              <button
                type="button"
                onClick={() => setFoldersOpen((v) => !v)}
                className="w-full flex items-center justify-between px-1.5 py-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400 cursor-pointer"
              >
                <span>{L('文件夹', 'Folders')}</span>
                <span className="inline-flex items-center gap-1">
                  <span className="font-mono-code">{folders.length + 1}</span>
                  {foldersOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </span>
              </button>

              {foldersOpen && (
                <div className="mt-1 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                  {folders.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setBucket({ kind: 'folder', id: f.id, name: f.name })}
                      className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                    >
                      <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
                        <Folder className="w-[18px] h-[18px] text-slate-500 dark:text-slate-400 shrink-0" />
                        <span className="truncate">{f.name}</span>
                      </span>
                      <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code shrink-0">
                        {counts.byFolder.get(f.id) || 0}
                        <ChevronRight className="w-4 h-4 opacity-60" />
                      </span>
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setBucket({ kind: 'no_folder' })}
                    className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                  >
                    <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
                      <Folder className="w-[18px] h-[18px] text-slate-400" />
                      {L('无文件夹', 'No Folder')}
                    </span>
                    <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code">
                      {counts.noFolder}
                      <ChevronRight className="w-4 h-4 opacity-60" />
                    </span>
                  </button>
                </div>
              )}
            </section>

            {/* Collapsible Hidden Items Section (Archive + Trash — aligned with Bitwarden) */}
            <section>
              <button
                type="button"
                onClick={() => setHiddenOpen((v) => !v)}
                className="w-full flex items-center justify-between px-1.5 py-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400 cursor-pointer"
              >
                <span>{L('隐藏的项目', 'Hidden Items')}</span>
                <span className="inline-flex items-center gap-1">
                  <span className="font-mono-code">2</span>
                  {hiddenOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </span>
              </button>

              {hiddenOpen && (
                <div className="mt-1 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs overflow-hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                  <button
                    type="button"
                    onClick={() => setBucket({ kind: 'archive' })}
                    className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                  >
                    <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
                      <Archive className="w-[18px] h-[18px] text-slate-500 dark:text-slate-400" />
                      {L('归档', 'Archive')}
                    </span>
                    <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code">
                      {counts.archived}
                      <ChevronRight className="w-4 h-4 opacity-60" />
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setBucket({ kind: 'trash' })}
                    className="w-full min-h-[50px] px-3.5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between transition cursor-pointer"
                  >
                    <span className="flex items-center gap-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
                      <Trash2 className="w-[18px] h-[18px] text-slate-500 dark:text-slate-400" />
                      {L('回收站', 'Trash')}
                    </span>
                    <span className="flex items-center gap-1.5 text-[12.5px] text-slate-400 font-mono-code">
                      {trashedItems.length}
                      <ChevronRight className="w-4 h-4 opacity-60" />
                    </span>
                  </button>
                </div>
              )}
            </section>
          </>
        ) : (
          /* Filtered Search Results OR Drilled-Down Category/Folder List (Virtualized) */
          <section className="flex-1 min-h-0 flex flex-col animate-slide-in">
            <div className="flex items-center justify-between gap-2 px-1 mb-1.5 shrink-0">
              {trimmedQuery ? (
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                  {L('搜索结果', 'Search Results')} · {filteredItems.length}
                </div>
              ) : (
                <div />
              )}
              <AsterSelect
                compact
                ariaLabel={L('项目排序', 'Sort items')}
                value={sortOrder}
                onChange={(val) => {
                  const next = sortChoices.find((c) => c === val) ?? 'nameAsc';
                  localStorage.setItem('aw_list_sort', next);
                  setSortOrder(next);
                }}
                className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                options={[
                  { value: 'nameAsc', label: L('名称 ↑', 'Name ↑') },
                  { value: 'nameDesc', label: L('名称 ↓', 'Name ↓') },
                  { value: 'modifiedDesc', label: L('修改时间 ↓', 'Modified ↓') },
                  { value: 'modifiedAsc', label: L('修改时间 ↑', 'Modified ↑') },
                ]}
              />
            </div>
            {filteredItems.length === 0 ? (
              <div className="py-12 px-4 text-center rounded-2xl bg-white dark:bg-slate-900/60 border border-dashed border-slate-200 dark:border-slate-800">
                <div className="w-10 h-10 mx-auto rounded-xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center text-slate-400">
                  <Search className="w-5 h-5" />
                </div>
                <p className="mt-2.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                  {trimmedQuery ? L('没有找到匹配的项目', 'No matching items') : L('此分类下暂无项目', 'No items in this category')}
                </p>
              </div>
            ) : (
              <div
                ref={listScrollRef}
                role="listbox"
                aria-label={trimmedQuery ? L('搜索结果', 'Search Results') : bucketTitle}
                onScroll={(e) => setListScrollTop(e.currentTarget.scrollTop)}
                onKeyDown={handleListKeyDown}
                className="min-h-0 max-h-full overflow-y-auto aw-scroll rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs"
              >
                <div style={{ height: `${virtualWindow.totalHeight}px`, position: 'relative' }}>
                  {visibleItems.map((item, offset) => {
                    const index = virtualWindow.startIndex + offset;
                    const isActive = index === activeIndex;
                    const isFocusable =
                      activeIndex >= virtualWindow.startIndex && activeIndex < virtualWindow.endIndex
                        ? isActive
                        : index === virtualWindow.firstVisibleIndex;
                    const subtitle = getSubtitle(item);
                    const copyPwdKey = `${item.id}-${pwdLabel}`;
                    const copyUserKey = `${item.id}-${userLabel}`;
                    const copyOtpKey = `${item.id}-OTP`;
                    const needsReprompt = (item.reprompt ?? 0) > 0 || Boolean(item.repromptRedacted);

                    return (
                      <div
                        key={item.id}
                        id={`aw-vault-row-${index}`}
                        role="option"
                        aria-selected={isActive}
                        data-vault-row-id={item.id}
                        tabIndex={isFocusable ? 0 : -1}
                        onFocus={() => setActiveItemId(item.id)}
                        onClick={() => onSelectItem(item)}
                        style={{
                          position: 'absolute',
                          top: `${index * VIRTUAL_ROW_HEIGHT}px`,
                          left: 0,
                          right: 0,
                          height: `${VIRTUAL_ROW_HEIGHT}px`,
                        }}
                        className={`group box-border flex items-center gap-2.5 px-3 hover:bg-slate-50/90 dark:hover:bg-slate-800/60 focus:outline-none transition cursor-pointer ${
                          index < filteredItems.length - 1
                            ? 'border-b border-slate-100 dark:border-slate-800/80'
                            : ''
                        } ${
                          isActive
                            ? 'bg-blue-50/80 dark:bg-blue-500/15 ring-1 ring-inset ring-blue-500/40'
                            : ''
                        }`}
                      >
                        <ItemAvatar
                          item={item}
                          iconBaseUrl={iconBaseUrl}
                          showFavicons={showFavicons}
                          templates={templates}
                          size="md"
                        />

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                              {item.name}
                            </span>
                            {needsReprompt && (
                              <Lock className="w-3 h-3 text-blue-500 shrink-0" />
                            )}
                            {item.favorite && (
                              <Star className="w-3 h-3 text-amber-400 fill-amber-400 shrink-0" />
                            )}
                            {!needsReprompt && item.login?.totp && (
                              <span className="shrink-0 px-1.5 py-0.2 rounded text-[9px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-400">
                                2FA
                              </span>
                            )}
                            {item.login?.hasPasskey && (
                              <span className="shrink-0 px-1.5 py-0.2 rounded text-[9px] font-semibold bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300">
                                Passkey
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                            {subtitle}
                          </div>
                        </div>

                        {item.type === CipherType.Login && !needsReprompt && (
                          <div
                            className={`flex items-center gap-1 transition shrink-0 ${
                              isActive
                                ? 'opacity-100'
                                : 'opacity-0 group-hover:opacity-100 focus-within:opacity-100'
                            }`}
                          >
                            {item.login?.username && (
                              <button
                                type="button"
                                title={L('复制用户名', 'Copy username')}
                                onClick={(e) =>
                                  triggerQuickCopy(e, item.id, item.login!.username, userLabel)
                                }
                                className="p-1.5 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-blue-600 dark:text-slate-300 dark:hover:text-blue-400 transition cursor-pointer"
                              >
                                {copiedId === copyUserKey ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <User className="w-3.5 h-3.5" />
                                )}
                              </button>
                            )}
                            {item.login?.password && (
                              <button
                                type="button"
                                title={L('复制密码', 'Copy password')}
                                onClick={(e) =>
                                  triggerQuickCopy(e, item.id, item.login!.password, pwdLabel)
                                }
                                className="p-1.5 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-blue-600 dark:text-slate-300 dark:hover:text-blue-400 transition cursor-pointer"
                              >
                                {copiedId === copyPwdKey ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                            )}
                            {item.login?.totp && (
                              <button
                                type="button"
                                title={L('复制一次性验证码 (OTP)', 'Copy OTP')}
                                onClick={(e) => void triggerQuickCopyTotp(e, item.id, item.login!.totp)}
                                className="p-1.5 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-emerald-600 hover:bg-emerald-50 dark:text-emerald-400 dark:hover:bg-emerald-500/15 transition cursor-pointer"
                              >
                                {copiedId === copyOtpKey ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <Timer className="w-3.5 h-3.5" />
                                )}
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        )}
      </div>
    </div>
  );
});
