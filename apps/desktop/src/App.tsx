import { frequentUsernames, webVaultAddress } from '@asterwarden/shared';
import { currentSort, itemComparator, sortChoices } from '@asterwarden/shared';
import { matchesType, navigatePicker } from '@asterwarden/shared';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  AlertTriangle,
  Archive,
  ArrowDownUp,
  Building2,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Clock,
  Check,
  Cloud,
  CloudOff,
  CreditCard,
  Dices,
  Download,
  ExternalLink,
  FileText,
  Folder,
  FolderPlus,
  Globe,
  Layers,
  Link2,
  Pencil,
  KeyRound,
  LayoutGrid,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  Search,
  Send,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Square,
  Star,
  Terminal,
  Timer,
  Trash2,
  User,
  X,
} from 'lucide-react';
import {
  buildOrganizationTree,
  createTranslator,
  detectSystemLocale,
  extractCustomTemplates,
  findTemplateSpec,
  getAllTemplates,
  getTemplateName,
  getTemplateSubtitle,
  isTemplateDefinitionItem,
  resolveLocale,
  resolveTemplateId,
  serializeCustomTemplateItem,
  type CollectionTreeNode,
  type CustomTemplateDefinition,
  type LanguagePreference,
  type ResolvedLocale,
} from '@asterwarden/shared';
import { DesktopI18nProvider } from './i18n';
import { WindowControls } from './components/WindowControls';
import type {
  ApprovalSoundPreset,
  CipherType,
  DesktopUpdateState,
  IncomingAuthRequest,
  ResolveUnconfirmedOpOptions,
  SshSignApprovalRequest,
  ThemePreference,
  UnconfirmedCreateCheckResult,
  UnconfirmedPendingOp,
  VaultItem,
  VaultItemSummary,
  VaultSnapshot,
} from './types';
import { formatLocalTime, IS_MAC, itemSubtitle, MOD_SHORT } from './types';
import { playApprovalSound, warmupApprovalAudio } from './lib/sound';
import {
  APPROVAL_COOLDOWN_MS,
  dequeueById,
  enqueueUnique,
  formatPeerContext,
} from './lib/approvalQueue';
import { AuthScreen } from './components/AuthScreen';
import {
  AsterLogo,
  clearFaviconCache,
  ItemAvatar,
  resolveIconBaseUrl,
  sanitizeHexColor,
} from './components/BrandMark';
import { AsterSelect } from './components/AsterSelect';
import { ConfirmDialog } from './components/ConfirmDialog';
import { ItemDetail } from './components/ItemDetail';
import { QuickAccessWindow } from './components/QuickAccessWindow';
import { VirtualItemList } from './components/VirtualItemList';
import {
  CustomTemplateManagerModal,
  TemplateIcon,
} from './components/TemplatePanels';

const ItemEditor = React.lazy(() => import('./components/ItemEditor').then(m => ({ default: m.ItemEditor })));
const DeviceRequestsStudio = React.lazy(() => import('./components/Studios').then(m => ({ default: m.DeviceRequestsStudio })));
const GeneratorStudio = React.lazy(() => import('./components/Studios').then(m => ({ default: m.GeneratorStudio })));
const SendStudio = React.lazy(() => import('./components/Studios').then(m => ({ default: m.SendStudio })));
const SettingsStudio = React.lazy(() => import('./components/Studios').then(m => ({ default: m.SettingsStudio })));
const WatchtowerStudio = React.lazy(() => import('./components/Studios').then(m => ({ default: m.WatchtowerStudio })));

type NavKey =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'recent' }
  | { kind: 'category'; type: CipherType }
  | { kind: 'template'; templateId: string }
  | { kind: 'folder'; id: string }
  | { kind: 'organization'; id: string }
  | { kind: 'collection'; id: string }
  | { kind: 'collection_group'; key: string; label: string; collectionIds: string[] }
  | { kind: 'archive' }
  | { kind: 'trash' }
  | { kind: 'watchtower' }
  | { kind: 'sends' }
  | { kind: 'generator' }
  | { kind: 'device_requests' }
  | { kind: 'settings' };

const EMPTY_SNAPSHOT: VaultSnapshot = {
  status: 'logged_out',
  account: null,
  accounts: [],
  items: [],
  trashedItems: [],
  folders: [],
  organizations: [],
  collections: [],
  accountId: null,
  sendCount: 0,
  biometricEnabled: false,
  pinEnabled: false,
  syncStatus: {
    state: 'synced',
    pendingCount: 0,
    realtimeConnected: false,
    lastSync: null,
    lastError: null,
  },
  dbPath: '',
  sshAgent: { enabled: false, endpoint: '' },
};

export const App: React.FC = () => {
  const isQuickMode = useMemo(
    () => new URLSearchParams(window.location.search).get('mode') === 'quick',
    [],
  );

  const [snapshot, setSnapshot] = useState<VaultSnapshot>(EMPTY_SNAPSHOT);
  const [themePref, setThemePref] = useState<ThemePreference>('system');
  const [systemDark, setSystemDark] = useState<boolean>(true);
  const [languagePref, setLanguagePref] = useState<LanguagePreference>('auto');
  const [locale, setLocale] = useState<ResolvedLocale>(() => detectSystemLocale());
  const [addingAccount, setAddingAccount] = useState(false);

  const { L, t, localizeError } = useMemo(() => createTranslator(locale), [locale]);

  const changeLanguagePref = useCallback(async (pref: LanguagePreference) => {
    setLanguagePref(pref);
    const localResolved = resolveLocale(pref);
    setLocale(localResolved);
    try {
      const res = await window.asterwarden.setAppPrefs({ language: pref });
      if (res.resolvedLocale) setLocale(res.resolvedLocale);
    } catch {
      // ignore
    }
  }, []);

  // Draggable 3-column widths (with min/max bounds & localStorage persistence)
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => {
    const saved = Number(window.localStorage.getItem('aw_sidebar_w'));
    return Number.isFinite(saved) && saved >= 188 && saved <= 340 ? saved : 232;
  });
  const [listWidth, setListWidth] = useState<number>(() => {
    const saved = Number(window.localStorage.getItem('aw_list_w'));
    return Number.isFinite(saved) && saved >= 240 && saved <= 520 ? saved : 308;
  });
  const [draggingPane, setDraggingPane] = useState<'sidebar' | 'list' | null>(null);

  const [nav, setNav] = useState<NavKey>({ kind: 'all' });
  const [search, setSearch] = useState('');
  const [sortOrder, setSortOrder] = useState(currentSort);
  const [recentIds, setRecentIds] = useState<string[]>([]);
  const rememberItem = useCallback((id: string) => {
    setRecentIds(prev => [id, ...prev.filter(value => value !== id)].slice(0, 20));
  }, []);
  const [copiedAction, setCopiedAction] = useState('');
  const [compact, setCompact] = useState(() => localStorage.getItem('aw_density') === 'compact');
  const [windowWidth, setWindowWidth] = useState(window.innerWidth);
  useEffect(() => {
    const onResize = () => setWindowWidth(window.innerWidth);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);
  const sidebarSize = Math.min(sidebarWidth, Math.max(188, windowWidth - 732));
  const listSize = Math.min(listWidth, Math.max(240, windowWidth - sidebarSize - 444));
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [listScrollSignal, setListScrollSignal] = useState(0);
  const [editorMode, setEditorMode] = useState<{
    open: boolean;
    item: VaultItem | null;
    defaultType?: CipherType;
    defaultTemplateId?: string | null;
  }>({
    open: false,
    item: null,
  });
  const editorGuard = useRef({dirty: false, saving: false});
  const [discard, setDiscard] = useState<(() => void) | null>(null);
  const leaveEditor = useCallback((action: () => void) => {
    if (editorGuard.current.saving) return;
    if (editorGuard.current.dirty) { setDiscard(() => action); return; }
    action();
  }, []);
  const [editorKey, setEditorKey] = useState(0);
  const [typeQuery, setTypeQuery] = useState('');
  const [showCreateMenu, setShowCreateMenu] = useState(false);
  useEffect(() => { if (!showCreateMenu) setTypeQuery(''); }, [showCreateMenu]);

  // Batch Multi-Select Mode
  const [batchMode, setBatchMode] = useState(false);
  const [batchSelected, setBatchSelected] = useState<Set<string>>(new Set());

  // Inline Quick Access (`Ctrl+K`) inside main window
  const [showInAppQuick, setShowInAppQuick] = useState(false);
  const [inAppQuickQuery, setInAppQuickQuery] = useState('');
  const inAppQuickRef = useRef<HTMLInputElement>(null);

  // Account Switcher Popover
  const [showAccountMenu, setShowAccountMenu] = useState(false);
  const [confirmAppAction, setConfirmAppAction] = useState<'logout' | 'empty_trash' | null>(null);

  // Inline New Folder Input
  const [creatingFolder, setCreatingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [orgsOpen, setOrgsOpen] = useState(true);
  const [collapsedOrgIds, setCollapsedOrgIds] = useState<Set<string>>(() => new Set());
  const [expandedColKeys, setExpandedColKeys] = useState<Set<string>>(() => new Set());
  const [templatesOpen, setTemplatesOpen] = useState(() => localStorage.getItem('aw_templates_expanded_v2') !== '0');
  useEffect(() => { localStorage.setItem('aw_templates_expanded_v2', templatesOpen ? '1' : '0'); }, [templatesOpen]);
  const [showTemplateManager, setShowTemplateManager] = useState(false);

  // Master Password Reprompt Modal
  const [repromptModal, setRepromptModal] = useState<{
    open: boolean;
    password: string;
    error: string | null;
    detailFor?: VaultItemSummary;
    authorizeIds?: string[];
    onAuthorized?: () => Promise<void> | void;
  }>({ open: false, password: '', error: null });

  // Built-in SSH Agent Approval FIFO Queue + 700ms Approve Cooldown
  const [sshApprovalQueue, setSshApprovalQueue] = useState<SshSignApprovalRequest[]>([]);
  const sshApproval = sshApprovalQueue[0] ?? null;
  const [sshApproveReady, setSshApproveReady] = useState(false);
  const sshDenyRef = useRef<HTMLButtonElement>(null);

  // Incoming Login-with-Device Push Approval FIFO Queue + Dedicated Requests List
  const [incomingAuthQueue, setIncomingAuthQueue] = useState<IncomingAuthRequest[]>([]);
  const incomingAuthReq = incomingAuthQueue[0] ?? null;
  const [authApproveReady, setAuthApproveReady] = useState(false);
  const authDenyRef = useRef<HTMLButtonElement>(null);
  const [pendingAuthRequests, setPendingAuthRequests] = useState<IncomingAuthRequest[]>([]);
  const [loadingAuthRequests, setLoadingAuthRequests] = useState(false);
  const [authReqBusy, setAuthReqBusy] = useState(false);

  // Preferences & Auto-Lock
  const [clipboardClearSecs, setClipboardClearSecs] = useState(30);
  const [autoLockMins, setAutoLockMins] = useState(15);
  const [showFavicons, setShowFavicons] = useState(false);
  const lastActivityRef = useRef<number>(Date.now());
  const approvalSoundRef = useRef<ApprovalSoundPreset>('soft_chime');
  const prevAccountIdRef = useRef<string | null>(null);

  // Software Update Notification (Plan A: static latest.json + SHA-256 verified installer)
  const [updateState, setUpdateState] = useState<DesktopUpdateState | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);

  useEffect(() => {
    window.asterwarden.getUpdateState?.().then(setUpdateState).catch(() => {});
    const off = window.asterwarden.onUpdateState?.((st) => setUpdateState(st));
    window.asterwarden.getAppPrefs?.().then((p) => {
      if (p?.approvalSound) approvalSoundRef.current = p.approvalSound;
    }).catch(() => {});
    const offSound = window.asterwarden.onApprovalSoundChange?.((preset) => {
      approvalSoundRef.current = preset;
    });
    const onFirstGesture = () => {
      warmupApprovalAudio();
      window.removeEventListener('pointerdown', onFirstGesture);
      window.removeEventListener('keydown', onFirstGesture);
    };
    window.addEventListener('pointerdown', onFirstGesture, { passive: true });
    window.addEventListener('keydown', onFirstGesture, { passive: true });
    return () => {
      off?.();
      offSound?.();
      window.removeEventListener('pointerdown', onFirstGesture);
      window.removeEventListener('keydown', onFirstGesture);
    };
  }, []);

  // Toast
  const [toast, setToast] = useState<{ id: number; message: string; undoId?: string; accountId?: string | null } | null>(null);
  const toastTimer = useRef<number | null>(null);

  const showToast = useCallback((message: string, undoId?: string) => {
    setToast({ id: Date.now(), message, undoId, accountId: snapshot.accountId });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), undoId ? 7000 : 3200);
  }, [snapshot.accountId]);

  const refreshPendingAuthRequests = useCallback(
    async (silent = true) => {
      setLoadingAuthRequests(true);
      try {
        const list = await window.asterwarden.invoke<IncomingAuthRequest[]>(
          'list_pending_auth_requests',
        );
        const arr = Array.isArray(list) ? list : [];
        setPendingAuthRequests(arr);
        if (!silent) {
          showToast(
            arr.length > 0
              ? `${L('已刷新，待批准请求', 'Refreshed, pending requests')}: ${arr.length}`
              : L('已刷新，暂无待批准的设备登录请求', 'Refreshed: no pending device login requests'),
          );
        }
      } catch (e) {
        if (!silent) {
          showToast(localizeError(e));
        }
      } finally {
        setLoadingAuthRequests(false);
      }
    },
    [L, localizeError, showToast],
  );

  useEffect(() => {
    if (snapshot.status === 'unlocked') {
      void refreshPendingAuthRequests(true);
    } else {
      setPendingAuthRequests([]);
    }
  }, [snapshot.status, nav.kind === 'device_requests', refreshPendingAuthRequests]);

  // Theme application (Default follows system!)
  const systemDarkRef = useRef(systemDark);
  systemDarkRef.current = systemDark;
  const themeChangeSeqRef = useRef(0);
  const isDark = themePref === 'system' ? systemDark : themePref === 'dark';
  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
  }, [isDark]);

  useEffect(() => {
    window.asterwarden
      .getSystemTheme()
      .then((dark) => {
        if (themeChangeSeqRef.current === 0) setSystemDark(dark);
      })
      .catch(() => {});
    window.asterwarden
      .getAppPrefs()
      .then((prefs) => {
        if (typeof prefs.autoLockMins === "number") setAutoLockMins(prefs.autoLockMins);
        if (typeof prefs.clipboardClearSecs === "number") setClipboardClearSecs(prefs.clipboardClearSecs);
        if (typeof prefs.showFavicons === 'boolean') setShowFavicons(prefs.showFavicons);
        if (prefs.language) setLanguagePref(prefs.language);
        if (prefs.resolvedLocale) setLocale(prefs.resolvedLocale);
        if (
          themeChangeSeqRef.current === 0 &&
          (prefs.theme === 'system' || prefs.theme === 'dark' || prefs.theme === 'light')
        ) {
          setThemePref(prefs.theme);
        }
      })
      .catch(() => {});
    const unsubTheme = window.asterwarden.onSystemThemeChange(setSystemDark);
    const unsubThemePref = window.asterwarden.onThemePrefChange?.(({ pref, isDark: resolvedDark }) => {
      setThemePref(pref);
      if (pref === 'system') setSystemDark(resolvedDark);
    });
    const unsubLang = window.asterwarden.onLanguageChange(({ pref, locale: loc }) => {
      setLanguagePref(pref);
      setLocale(loc);
    });
    const unsubSelect = window.asterwarden.onSelectItem((id) => leaveEditor(() => {
      setNav({ kind: 'all' });
      setEditorMode({ open: false, item: null });
      setSearch(''); setSelectedItemId(id); setListScrollSignal((n) => n + 1); rememberItem(id);
    }));
    const unsubEngine = window.asterwarden.onEngineEvent(({ event, data }) => {
      if (event === 'ready' || event === 'vault_updated') {
        const incoming = data as VaultSnapshot;
        setSnapshot((prev) => {
          if (prev.accountId !== incoming.accountId || prev.status !== incoming.status) {
            setAddingAccount(false);
            setShowAccountMenu(false);
          }
          return incoming;
        });
      } else if (event === 'sync_status') {
        setSnapshot((prev) => ({
          ...prev,
          syncStatus: data as VaultSnapshot['syncStatus'],
        }));
      } else if (event === 'ssh_sign_request') {
        setSshApprovalQueue((prev) =>
          enqueueUnique(prev, data as SshSignApprovalRequest, (r) => r.requestId),
        );
        playApprovalSound(approvalSoundRef.current);
      } else if (event === 'pending_auth_requests') {
        const list = Array.isArray(data) ? (data as IncomingAuthRequest[]) : [];
        setPendingAuthRequests(list);
      } else if (event === 'auth_request_push') {
        const pushed = data as IncomingAuthRequest;
        setIncomingAuthQueue((prev) => enqueueUnique(prev, pushed, (r) => r.id));
        playApprovalSound(approvalSoundRef.current);
        setPendingAuthRequests((prev) =>
          prev.some((r) => r.id === pushed.id) ? prev : [pushed, ...prev],
        );
      }
    });

    if (isQuickMode) return () => {
      unsubTheme(); unsubThemePref?.(); unsubLang(); unsubSelect(); unsubEngine();
    };
    // Initial snapshot fetch (in case `ready` fired before React mounted)
    window.asterwarden
      .invoke<VaultSnapshot>('get_snapshot')
      .then((snap) => {
        setSnapshot(snap);
        if (snap.items.length > 0) setSelectedItemId(snap.items[0].id);
      })
      .catch(() => {});

    return () => {
      unsubTheme();
      unsubThemePref?.();
      unsubLang();
      unsubSelect();
      unsubEngine();
    };
  }, []);

  const changeThemePref = useCallback(async (pref: ThemePreference) => {
    const seq = ++themeChangeSeqRef.current;
    let resolvedDark =
      pref === 'dark' ? true : pref === 'light' ? false : systemDarkRef.current;
    try {
      resolvedDark = await window.asterwarden.setWindowTheme(pref);
    } catch {
      // fall back to local estimate
    }
    if (seq !== themeChangeSeqRef.current) return;

    const apply = () => {
      flushSync(() => {
        setThemePref(pref);
        if (pref === 'system') setSystemDark(resolvedDark);
      });
      document.documentElement.classList.toggle('dark', resolvedDark);
    };

    const doc = document as Document & {
      startViewTransition?: (cb: () => void) => unknown;
    };
    if (typeof doc.startViewTransition === 'function') {
      doc.startViewTransition(apply);
    } else {
      apply();
    }
  }, []);

  const startResize = (which: 'sidebar' | 'list') => (e: React.MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const initialW = which === 'sidebar' ? sidebarSize : listSize;
    setDraggingPane(which);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';

    const onMove = (ev: MouseEvent) => {
      const delta = ev.clientX - startX;
      if (which === 'sidebar') {
        const clamped = Math.max(188, Math.min(340, initialW + delta));
        setSidebarWidth(clamped);
        window.localStorage.setItem('aw_sidebar_w', String(clamped));
      } else {
        const maxAllowed = Math.min(520, Math.max(260, window.innerWidth - sidebarSize - 444));
        const clamped = Math.max(240, Math.min(maxAllowed, initialW + delta));
        setListWidth(clamped);
        window.localStorage.setItem('aw_list_w', String(clamped));
      }
    };
    const onUp = () => {
      setDraggingPane(null);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const cycleTheme = () => {
    const next: ThemePreference =
      themePref === 'system' ? 'dark' : themePref === 'dark' ? 'light' : 'system';
    void changeThemePref(next);
  };

  const handleLock = useCallback(async () => {
    const snap = await window.asterwarden.invoke<VaultSnapshot>('lock');
    setSnapshot(snap);
    setEditorMode({ open: false, item: null });
    setShowInAppQuick(false);
    setBatchMode(false);
    setBatchSelected(new Set());
    setAddingAccount(false);
  }, []);

  const handleLogout = useCallback(async () => {
    const snap = await window.asterwarden.invoke<VaultSnapshot>('logout');
    setSnapshot(snap);
    setEditorMode({ open: false, item: null });
    setAddingAccount(false);
    showToast(L('已安全退出当前账号', 'Signed out securely'));
  }, [L, showToast]);

  const [renamingFolder, setRenamingFolder] = useState<string | null>(null);
  const writing = useRef(false);
  const uncertain = useRef<string | null>(null);
  const [localUnconfirmed, setLocalUnconfirmed] = useState<string | null>(null);
  const [clearingUnconfirmed, setClearingUnconfirmed] = useState(false);
  const [resolvingUnconfirmedSeq, setResolvingUnconfirmedSeq] = useState<number | null>(null);
  const [confirmRetryUnconfirmedOp, setConfirmRetryUnconfirmedOp] =
    useState<UnconfirmedPendingOp | null>(null);
  const [confirmDiscardUnconfirmedOp, setConfirmDiscardUnconfirmedOp] =
    useState<UnconfirmedPendingOp | null>(null);
  const [inspectUnconfirmedModal, setInspectUnconfirmedModal] = useState<{
    op: UnconfirmedPendingOp;
    loading: boolean;
    result: UnconfirmedCreateCheckResult | null;
    error: string | null;
  } | null>(null);
  const active = useRef(snapshot);
  active.current = snapshot;
  const [manualSync, setManualSync] = useState(false);
  const handleSync = useCallback(async () => {
    if (manualSync || snapshot.syncStatus.state === 'syncing') return;
    setManualSync(true);
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('sync');
      setSnapshot(snap);
      if (snap.status === 'unlocked' && snap.accountId === uncertain.current && (snap.unconfirmedWrites?.length ?? 0) === 0) {
        uncertain.current = null;
        setLocalUnconfirmed(null);
      }
      showToast(L('同步完成','Sync complete'));
    } catch (e) {
      showToast(localizeError(e));
    } finally { setManualSync(false); }
  }, [manualSync, snapshot.syncStatus.state, showToast, L, localizeError]);

  const handleClearUnconfirmedWrites = useCallback(async () => {
    if (clearingUnconfirmed) return;
    setClearingUnconfirmed(true);
    try {
      const res = await window.asterwarden.invoke<VaultSnapshot | { snapshot?: VaultSnapshot }>(
        'clear_unconfirmed_writes',
      );
      uncertain.current = null;
      setLocalUnconfirmed(null);
      if (res && typeof res === 'object' && 'status' in res && 'items' in res) {
        setSnapshot(res as VaultSnapshot);
      } else if (res && typeof res === 'object' && 'snapshot' in res && res.snapshot) {
        setSnapshot(res.snapshot);
      } else {
        const fresh = await window.asterwarden.invoke<VaultSnapshot>('get_snapshot');
        setSnapshot(fresh);
      }
      showToast(L('已清除待确认写入提醒', 'Marked unconfirmed writes as checked'));
    } catch (e) {
      showToast(localizeError(e));
    } finally {
      setClearingUnconfirmed(false);
    }
  }, [clearingUnconfirmed, L, localizeError, showToast]);

  const getUnconfirmedOpDisplayName = useCallback(
    (op: UnconfirmedPendingOp): string => {
      const explicitName = op.itemName?.trim();
      if (explicitName) return explicitName;
      if (op.targetId) {
        const localName =
          snapshot.items.find((it) => it.id === op.targetId)?.name ??
          snapshot.folders.find((f) => f.id === op.targetId)?.name;
        if (localName?.trim()) return localName.trim();
        return op.targetId;
      }
      return `#${op.seq}`;
    },
    [snapshot.items, snapshot.folders],
  );

  const handleInspectUnconfirmedCreate = useCallback(
    async (op: UnconfirmedPendingOp) => {
      setInspectUnconfirmedModal({
        op,
        loading: true,
        result: null,
        error: null,
      });
      try {
        const result = await window.asterwarden.inspectUnconfirmedCreate(op.seq);
        setInspectUnconfirmedModal((prev) =>
          prev && prev.op.seq === op.seq
            ? { ...prev, loading: false, result, error: null }
            : prev,
        );
      } catch (e) {
        setInspectUnconfirmedModal((prev) =>
          prev && prev.op.seq === op.seq
            ? { ...prev, loading: false, result: null, error: localizeError(e) }
            : prev,
        );
      }
    },
    [localizeError],
  );

  const handleResolveUnconfirmedOp = useCallback(
    async (seq: number, discard: boolean, options?: ResolveUnconfirmedOpOptions) => {
      if (resolvingUnconfirmedSeq !== null) return;
      setResolvingUnconfirmedSeq(seq);
      try {
        const res = await window.asterwarden.resolveUnconfirmedOp(seq, discard, options);
        if (res && typeof res === 'object' && 'status' in res && 'items' in res) {
          setSnapshot(res);
        } else {
          const fresh = await window.asterwarden.invoke<VaultSnapshot>('get_snapshot');
          setSnapshot(fresh);
        }
        setInspectUnconfirmedModal((prev) => (prev && prev.op.seq === seq ? null : prev));
        if (discard && options?.matchedRemoteId) {
          showToast(
            L(
              '已关联到服务器项目并保留本地修改',
              'Linked to server item and kept local edits',
            ),
          );
        } else if (discard) {
          showToast(L('已永久丢弃本地新建项', 'Permanently discarded local item'));
        } else {
          showToast(L('已恢复队列，正在重新上传…', 'Queue resumed, retrying upload…'));
        }
      } catch (e) {
        const rawMsg = e instanceof Error ? e.message : String(e ?? '');
        if (rawMsg.toLowerCase().includes('stale decision')) {
          setInspectUnconfirmedModal(null);
          setConfirmRetryUnconfirmedOp(null);
          setConfirmDiscardUnconfirmedOp(null);
          try {
            const fresh = await window.asterwarden.invoke<VaultSnapshot>('get_snapshot');
            setSnapshot(fresh);
          } catch {
            // ignore refresh failure
          }
          showToast(
            L(
              '该待确认项状态已更新，已刷新最新状态，请重新检查后再操作。',
              'This item changed before your action was applied. Refreshed to the latest state—please review and try again.',
            ),
          );
        } else {
          showToast(localizeError(e));
        }
      } finally {
        setResolvingUnconfirmedSeq(null);
      }
    },
    [resolvingUnconfirmedSeq, L, localizeError, showToast],
  );

  useEffect(() => {
    const accountChanged = prevAccountIdRef.current !== snapshot.accountId;
    prevAccountIdRef.current = snapshot.accountId;
    if (snapshot.status !== 'unlocked' || accountChanged) {
      setCreatingFolder(false); setNewFolderName(''); setRenamingFolder(null); setBatchMode(false);
      setSshApprovalQueue([]); setPendingAuthRequests([]); setIncomingAuthQueue([]);
      setDiscard(null); setToast(null); setEditorMode({open: false, item: null});
      setRepromptModal({open: false, password: '', error: null});
      setLoaded(null);
      setShowCreateMenu(false); setShowInAppQuick(false); setShowTemplateManager(false);
      setRecentIds([]); setCopiedAction(''); setShowAccountMenu(false); setConfirmAppAction(null);
      setSearch(''); setInAppQuickQuery(''); setBatchSelected(new Set());
      clearFaviconCache();
      uncertain.current = null; setLocalUnconfirmed(null);
      setConfirmRetryUnconfirmedOp(null);
      setConfirmDiscardUnconfirmedOp(null);
      setInspectUnconfirmedModal(null);
    }
  }, [snapshot.status, snapshot.accountId]);

  useEffect(() => {
    if (!sshApproval?.requestId) {
      setSshApproveReady(false);
      return;
    }
    setSshApproveReady(false);
    const raf = window.requestAnimationFrame(() => sshDenyRef.current?.focus());
    const timer = window.setTimeout(() => setSshApproveReady(true), APPROVAL_COOLDOWN_MS);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(timer);
    };
  }, [sshApproval?.requestId]);

  useEffect(() => {
    if (!incomingAuthReq?.id) {
      setAuthApproveReady(false);
      return;
    }
    setAuthApproveReady(false);
    const raf = window.requestAnimationFrame(() => authDenyRef.current?.focus());
    const timer = window.setTimeout(() => setAuthApproveReady(true), APPROVAL_COOLDOWN_MS);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(timer);
    };
  }, [incomingAuthReq?.id]);

  useEffect(() => {
    const changes = snapshot.idChanges;
    if (!changes || !Object.keys(changes).length) return;
    const resolve = (id: string) => changes[id] || id;
    setSelectedItemId(prev => prev ? resolve(prev) : null);
    setRecentIds(prev => prev.map(resolve));
    setBatchSelected(prev => new Set([...prev].map(resolve)));
    setNav(prev => prev.kind === 'folder' && changes[prev.id] ? {...prev, id: resolve(prev.id)} : prev);
  }, [snapshot.idChanges]);

  // Idle auto-lock watcher
  useEffect(() => {
    if (isQuickMode) return;
    const onAct = () => {
      lastActivityRef.current = Date.now();
    };
    if (snapshot.status === 'unlocked') onAct();
    window.addEventListener('mousemove', onAct);
    window.addEventListener('keydown', onAct);
    const timer = window.setInterval(() => {
      if (snapshot.status === 'unlocked' && autoLockMins > 0) {
        if (Date.now() - lastActivityRef.current >= autoLockMins * 60 * 1000) {
          void handleLock();
          showToast(L('因长时间无操作，密码库已自动清零锁定', 'Vault automatically locked due to inactivity'));
        }
      }
    }, 5000);
    return () => {
      window.removeEventListener('mousemove', onAct);
      window.removeEventListener('keydown', onAct);
      window.clearInterval(timer);
    };
  }, [isQuickMode, snapshot.status, autoLockMins, handleLock, L, showToast]);

  // Global in-window keyboard shortcuts (100% reliable regardless of focused input!)
  useEffect(() => {
    if (isQuickMode) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing) return;
      if (discard) {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') e.preventDefault();
        if (e.key === 'Escape') setDiscard(null);
        return;
      }
      if (e.key === 'Escape') {
        if (confirmDiscardUnconfirmedOp && resolvingUnconfirmedSeq === null) {
          setConfirmDiscardUnconfirmedOp(null);
          return;
        }
        if (confirmRetryUnconfirmedOp && resolvingUnconfirmedSeq === null) {
          setConfirmRetryUnconfirmedOp(null);
          return;
        }
        if (inspectUnconfirmedModal && resolvingUnconfirmedSeq === null) {
          setInspectUnconfirmedModal(null);
          return;
        }
        if (showCreateMenu) { setShowCreateMenu(false); return; }
        if (showInAppQuick) {
          setShowInAppQuick(false);
          return;
        }
        if (repromptModal.open) {
          setRepromptModal({ open: false, password: '', error: null });
          return;
        }
        if (editorMode.open) {
          leaveEditor(() => setEditorMode({ open: false, item: null }));
          return;
        }
      }
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
      if (snapshot.status !== 'unlocked') return;

      const k = e.key.toLowerCase();
      if (k === 's' && editorMode.open) {
        e.preventDefault();
        document.querySelector<HTMLFormElement>('[data-vault-editor]')?.requestSubmit();
      } else if (k === 'k') {
        e.preventDefault();
        setShowInAppQuick((v) => {
          const next = !v;
          if (next) {
            setInAppQuickQuery('');
            setTimeout(() => inAppQuickRef.current?.focus(), 40);
          }
          return next;
        });
      } else if (k === 'n' && !snapshot.readOnly) {
        e.preventDefault();
        leaveEditor(() => { setEditorMode({ open: true, item: null }); setEditorKey(k => k + 1); });
      } else if (k === 'l') {
        e.preventDefault();
        leaveEditor(() => void handleLock());
      } else if (k === 'r') {
        e.preventDefault();
        void handleSync();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [
    isQuickMode,
    snapshot.v2Create,
    snapshot.status,
    snapshot.readOnly,
    showInAppQuick,
    repromptModal.open,
    editorMode.open,
    handleLock,
    handleSync,
    showCreateMenu,
    discard,
    leaveEditor,
    confirmDiscardUnconfirmedOp,
    confirmRetryUnconfirmedOp,
    inspectUnconfirmedModal,
    resolvingUnconfirmedSeq,
  ]);

  // Filtered vault list & Quick Access matches (MUST be called before any early returns per React Rules of Hooks!)
  const allTemplates = useMemo(() => getAllTemplates(snapshot.items), [snapshot.items]);
  const customTemplates = useMemo(() => extractCustomTemplates(snapshot.items), [snapshot.items]);
  const activeItems = useMemo(
    () => snapshot.items.filter((i) => !i.archivedDate && !isTemplateDefinitionItem(i)),
    [snapshot.items],
  );
  const archivedItems = useMemo(
    () => snapshot.items.filter((i) => Boolean(i.archivedDate) && !isTemplateDefinitionItem(i)),
    [snapshot.items],
  );
  const orgTree = useMemo(
    () =>
      buildOrganizationTree(
        snapshot.organizations,
        snapshot.collections,
        activeItems,
        L('组织', 'Organization'),
      ),
    [snapshot.organizations, snapshot.collections, activeItems, L],
  );
  const counts = useMemo(() => {
    const types = new Map<string,number>();
    const templates = new Map<string,number>();
    let favorites = 0;
    for (const item of activeItems) {
      if (item.favorite) favorites++;
      const template = resolveTemplateId(item);
      const map = template ? templates : types;
      const key = template || item.cipherType;
      map.set(key, (map.get(key) ?? 0) + 1);
    }
    return {types, templates, favorites};
  }, [activeItems]);

  const trashedItems = useMemo(
    () => snapshot.trashedItems.filter((i) => !isTemplateDefinitionItem(i)),
    [snapshot.trashedItems],
  );
  const searchIndex = useMemo(() => {
    const tplById = new Map(allTemplates.map((tpl) => [tpl.id, tpl]));
    const index = new Map<string, string>();
    const addItem = (item: VaultItemSummary) => {
      const parts: string[] = [];
      if (item.name) parts.push(item.name);
      if (item.subtitle) parts.push(item.subtitle);
      const computedSubtitle = itemSubtitle(item, locale);
      if (computedSubtitle && computedSubtitle !== item.subtitle) {
        parts.push(computedSubtitle);
      }
      if (item.login?.username) parts.push(item.login.username);
      if (item.login?.uris?.length) {
        for (const uri of item.login.uris) {
          if (uri) parts.push(uri);
        }
      }
      const tplId = resolveTemplateId(item);
      if (tplId) {
        const tpl = tplById.get(tplId);
        if (tpl) {
          parts.push(getTemplateName(tpl, locale));
        }
      }
      index.set(item.id, parts.join('\0').toLowerCase());
    };
    for (const item of snapshot.items) addItem(item);
    for (const item of snapshot.trashedItems) addItem(item);
    return index;
  }, [snapshot.items, snapshot.trashedItems, allTemplates, locale]);

  const activeSource =
    nav.kind === 'trash'
      ? trashedItems
      : nav.kind === 'archive'
        ? archivedItems
        : activeItems;
  const [extraMatches, setExtraMatches] = useState<{query:string; ids:Set<string>} | null>(null);
  useEffect(() => {
    const query = search.trim().toLowerCase();
    if (!query || !snapshot.accountId || snapshot.status !== 'unlocked') {setExtraMatches(null); return;}
    let active = true;
    const timer = window.setTimeout(() => {
      window.asterwarden.invoke<string[]>('search_ids', {accountId: snapshot.accountId, query})
        .then(ids => {if(active) setExtraMatches({query,ids:new Set(ids)});}).catch(() => {});
    }, 140);
    return () => { active = false; window.clearTimeout(timer); };
  }, [search, snapshot.accountId, snapshot.items, snapshot.status]);
  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    const hasExtra = Boolean(q && extraMatches?.query === q);
    const recentSet = nav.kind === 'recent' ? new Set(recentIds) : null;
    const colGroupSet = nav.kind === 'collection_group' ? new Set(nav.collectionIds) : null;
    const list = activeSource.filter((item) => {
      const navOk = (() => {
        switch (nav.kind) {
          case 'recent':
            return recentSet!.has(item.id);
          case 'favorites':
            return item.favorite;
          case 'category':
            if (nav.type === 'SecureNote') {
              return item.cipherType === 'SecureNote' && !resolveTemplateId(item);
            }
            return item.cipherType === nav.type;
          case 'template':
            return resolveTemplateId(item) === nav.templateId;
          case 'folder':
            return item.folderId === nav.id;
          case 'organization':
            return item.organizationId === nav.id;
          case 'collection':
            return item.collectionIds.includes(nav.id);
          case 'collection_group':
            return item.collectionIds.some((cid) => colGroupSet!.has(cid));
          default:
            return true;
        }
      })();
      if (!navOk) return false;
      if (!q) return true;
      return (
        (searchIndex.get(item.id) ?? '').includes(q) ||
        (hasExtra && extraMatches!.ids.has(item.id))
      );
    });
    const compare = itemComparator(sortOrder);
    return [...list].sort((a, b) => {
      if (nav.kind === 'recent') return recentIds.indexOf(a.id) - recentIds.indexOf(b.id);
      return compare(a, b);
    });
  }, [activeSource, nav, search, sortOrder, recentIds, extraMatches, searchIndex]);

  const inAppQuickMatches = useMemo(() => {
    const q = inAppQuickQuery.trim().toLowerCase();
    return activeItems
      .filter((i) => !q || (searchIndex.get(i.id) ?? '').includes(q))
      .slice(0, 12);
  }, [activeItems, inAppQuickQuery, searchIndex]);

  const getItemKey = useCallback((item: VaultItemSummary) => item.id, []);
  const handleSelectListItem = useCallback(
    (_index: number, item: VaultItemSummary) => {
      if (batchMode) {
        setSelectedItemId(item.id);
      } else {
        leaveEditor(() => {
          setSelectedItemId(item.id);
          if (nav.kind !== 'recent') rememberItem(item.id);
          setEditorMode({ open: false, item: null });
        });
      }
    },
    [batchMode, leaveEditor, nav.kind, rememberItem],
  );
  const handleActivateListItem = useCallback(
    (_index: number, item: VaultItemSummary) => {
      if (batchMode) {
        setBatchSelected((prev) => {
          const next = new Set(prev);
          if (next.has(item.id)) next.delete(item.id);
          else next.add(item.id);
          return next;
        });
      } else {
        leaveEditor(() => {
          setSelectedItemId(item.id);
          rememberItem(item.id);
          setEditorMode({ open: false, item: null });
        });
      }
    },
    [batchMode, leaveEditor, rememberItem],
  );

  const selectedRow = filteredItems.find(i => i.id === selectedItemId) ?? filteredItems[0] ?? null;
  const [loaded, setLoaded] = useState<{ accountId: string; id: string; revision: string; item: VaultItem } | null>(null);
  const loadedRef = useRef(loaded);
  loadedRef.current = loaded;
  const [detailFailed, setDetailFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const selectedRowId = selectedRow?.id ?? null;
  const selectedRowRevision = selectedRow?.revisionDate ?? '';
  const selectedRowReprompt = Boolean(selectedRow?.reprompt);
  const selectedItem =
    selectedRow &&
    loaded &&
    loaded.accountId === (snapshot.accountId ?? '') &&
    loaded.id === selectedRow.id &&
    (!selectedRow.reprompt || loaded.revision === selectedRowRevision)
      ? loaded.item
      : null;
  const canInspect = ['all','favorites','recent','category','template','organization','collection','collection_group','folder','trash','archive'].includes(nav.kind)
    && snapshot.status === 'unlocked' && !editorMode.open && !addingAccount && !isQuickMode;
  useEffect(() => {
    setDetailFailed(false);
    const accId = snapshot.accountId ?? '';
    if (!canInspect || !selectedRowId) {
      setLoaded(null);
      return;
    }
    if (selectedRowReprompt) {
      if (loadedRef.current && (loadedRef.current.id !== selectedRowId || loadedRef.current.accountId !== accId || loadedRef.current.revision !== selectedRowRevision)) {
        setLoaded(null);
      }
      return;
    }
    const cur = loadedRef.current;
    // Keep existing detail mounted on background sync when item ID & revision did not change (zero flicker!)
    if (cur && cur.accountId === accId && cur.id === selectedRowId && cur.revision === selectedRowRevision && reload === 0) {
      return;
    }
    // Only clear immediately when switching to a different item or account
    if (cur && (cur.id !== selectedRowId || cur.accountId !== accId)) {
      setLoaded(null);
    }
    let alive = true;
    window.asterwarden.invoke<VaultItem>('item_detail', { accountId: snapshot.accountId, id: selectedRowId })
      .then(item => {
        if (alive && item?.id === selectedRowId) {
          setLoaded({ accountId: accId, id: selectedRowId, revision: selectedRowRevision, item });
        }
      })
      .catch(() => { if (alive) setDetailFailed(true); });
    return () => { alive = false; };
  }, [canInspect, selectedRowId, selectedRowRevision, selectedRowReprompt, snapshot.accountId, reload]);
  useEffect(() => {
    if (!selectedItem?.reprompt) return;
    const hide = () => setLoaded(null);
    const timer = window.setTimeout(hide, 30000);
    window.addEventListener('blur', hide);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', hide); };
  }, [selectedItem]);

  const detailRequest = useRef({modal: repromptModal, row: selectedRow, canInspect});
  React.useLayoutEffect(() => {
    detailRequest.current = {modal: repromptModal, row: selectedRow, canInspect};
  }, [repromptModal, selectedRow, canInspect]);

  const isRepromptRequiredError = useCallback(
    (err: unknown): boolean =>
      /REPROMPT_REQUIRED/i.test(err instanceof Error ? err.message : String(err ?? '')),
    [],
  );

  const isItemLoadedRepromptAuthorized = useCallback(
    (id: string): boolean =>
      Boolean(
        loaded &&
          loaded.accountId === (snapshot.accountId ?? '') &&
          loaded.id === id &&
          loaded.item.reprompt,
      ),
    [loaded, snapshot.accountId],
  );

  const promptRepromptForAction = useCallback(
    (itemIds: string[], onAuthorized: () => Promise<void> | void) => {
      const uniqueIds = Array.from(new Set(itemIds.filter(Boolean)));
      setRepromptModal({
        open: true,
        password: '',
        error: null,
        authorizeIds: uniqueIds,
        onAuthorized,
      });
    },
    [],
  );

  // Quick Access Floating Window Mode
  if (isQuickMode) {
    return (
      <DesktopI18nProvider
        languagePref={languagePref}
        locale={locale}
        setLanguagePref={changeLanguagePref}
      >
        <QuickAccessWindow />
      </DesktopI18nProvider>
    );
  }

  // Auth / Locked Screen Mode
  if (snapshot.status !== 'unlocked' || addingAccount) {
    return (
      <DesktopI18nProvider
        languagePref={languagePref}
        locale={locale}
        setLanguagePref={changeLanguagePref}
      >
        <AuthScreen
          snapshot={snapshot}
          addingAccount={addingAccount}
          onCancelAddAccount={() => setAddingAccount(false)}
          onStartAddAccount={() => setAddingAccount(true)}
          onSnapshotUpdate={(snap) => {
            setSnapshot(snap);
            setAddingAccount(false);
            if (snap.items.length > 0) setSelectedItemId(snap.items[0].id);
          }}
          onToast={showToast}
        />
      </DesktopI18nProvider>
    );
  }

  const copySecret = async (value: string, label: string) => {
    try {
      await window.asterwarden.invoke('copy_secret', {
        value,
        clearSecs: clipboardClearSecs,
      });
      showToast(
        clipboardClearSecs
          ? `${L('已复制', 'Copied')} ${label} (${clipboardClearSecs}s)`
          : `${L('已复制', 'Copied')} ${label}`,
      );
    } catch (e) {
      showToast(`${L('复制失败', 'Copy failed')}: ${e}`);
    }
  };

  // Guarded actions share the verified detail's lifetime, ending on blur or timeout.
  const requireReprompt = (action: () => void) => {
    const current = detailRequest.current;
    if (
      current.canInspect &&
      loaded &&
      current.row &&
      loaded.id === current.row.id &&
      loaded.accountId === (snapshot.accountId ?? '') &&
      loaded.item.reprompt
    ) {
      action();
    }
  };

  const verifyReprompt = async (e: React.FormEvent) => {
    e.preventDefault();
    const modalSnapshot = repromptModal;
    try {
      const row = modalSnapshot.detailFor;
      if (row) {
        const item = await window.asterwarden.invoke<VaultItem>('item_detail', {
          accountId: snapshot.accountId, id: row.id, password: modalSnapshot.password,
        });
        const current = detailRequest.current;
        if (current.modal !== modalSnapshot) return;
        if (current.canInspect && current.row?.id === row.id && item.id === row.id) {
          setLoaded({
            accountId: snapshot.accountId ?? '',
            id: row.id,
            revision: row.revisionDate ?? '',
            item,
          });
        }
        setRepromptModal({ open: false, password: '', error: null });
        return;
      }

      const idsToAuthorize = modalSnapshot.authorizeIds ?? [];
      if (idsToAuthorize.length > 0) {
        for (const id of idsToAuthorize) {
          await window.asterwarden.invoke('authorize_item_reprompt', {
            accountId: snapshot.accountId,
            id,
            password: modalSnapshot.password,
          });
        }
      } else {
        await window.asterwarden.invoke('verify_master_password', {
          password: modalSnapshot.password,
        });
      }
      if (detailRequest.current.modal !== modalSnapshot) return;
      const retryAction = modalSnapshot.onAuthorized;
      setRepromptModal({ open: false, password: '', error: null });
      if (retryAction) {
        await retryAction();
      }
    } catch (err) {
      if (detailRequest.current.modal !== modalSnapshot) return;
      setRepromptModal((prev) => ({
        ...prev,
        error: err instanceof Error ? err.message : L('主密码错误', 'Invalid master password'),
      }));
    }
  };

  const copyFromList = (item: VaultItemSummary, field: 'username'|'password'|'totp') => {
    const action = async () => {
      try {
        await window.asterwarden.invoke('copy_item_field', {
          accountId: snapshot.accountId, id:item.id, field:field === 'password' ? 'primary' : field, clearSecs: clipboardClearSecs,
        });
        rememberItem(item.id);
        const target = item.id + field;
        setCopiedAction(target);
        setTimeout(() => setCopiedAction(prev => prev === target ? '' : prev), 1500);
        showToast(clipboardClearSecs ? `${L('已复制', 'Copied')} (${clipboardClearSecs}s)` : L('已复制', 'Copied'));
      } catch { showToast(L('复制失败','Copy failed')); }
    };
    if (!item.reprompt) void action();
  };

  // V2 operations always wait for a verified readback. A lost reply must
  // never turn into a second POST on a double-click or an automatic retry.
  const projectChangeDetailed = async (
    change: Record<string, unknown>,
  ): Promise<{ id?: string; conflict?: string; unconfirmed?: string; repromptRequired?: boolean; error?: string }> => {
    const { accountId } = snapshot;
    if (!snapshot.v2Create || !accountId || writing.current) return {};
    if (uncertain.current === accountId || (snapshot.unconfirmedWrites?.length ?? 0) > 0) {
      const msg = L(
        '请先手动同步并检查项目，避免重复提交。',
        'Sync and check the vault before submitting again.',
      );
      showToast(msg);
      return { unconfirmed: msg };
    }
    writing.current = true;
    try {
      const res = await window.asterwarden.invoke<{ id: string; snapshot: VaultSnapshot }>(
        'v2_project_change',
        { accountId, change },
      );
      if (
        active.current.accountId !== accountId ||
        active.current.status !== 'unlocked' ||
        res.snapshot.accountId !== accountId ||
        res.snapshot.status !== 'unlocked'
      ) {
        return {};
      }
      setSnapshot(res.snapshot);
      return { id: res.id };
    } catch (e) {
      const message = String(e);
      if (message.includes('REPROMPT_REQUIRED')) {
        return { repromptRequired: true, error: message };
      } else if (message.includes('V2_WRITE_UNCONFIRMED')) {
        uncertain.current = accountId;
        setLocalUnconfirmed(accountId);
        window.asterwarden.invoke<VaultSnapshot>('get_snapshot').then(setSnapshot).catch(() => {});
        const msg = L(
          '写入结果未确认，请先同步并检查项目，避免重复提交。',
          'Write unconfirmed. Sync and check the vault before retrying.',
        );
        showToast(msg);
        return { unconfirmed: msg };
      } else if (/CONFLICT|changed elsewhere|其他设备变更/i.test(message)) {
        const msg = L(
          '项目或文件夹已变更。请同步后重新打开，当前修改未提交。',
          'Item or folder changed. Sync and reopen it. Your changes were not submitted.',
        );
        showToast(msg);
        return { conflict: msg };
      } else if (message.includes('V2_WEB_EDIT')) {
        const msg = L(
          '此项目含有受保护或暂不支持的内容，请在网页保险库编辑。',
          'Use the web vault to edit this item with protected or unsupported content.',
        );
        showToast(msg);
        return { error: msg };
      } else {
        const msg = localizeError(e);
        showToast(msg);
        return { error: msg };
      }
    } finally {
      writing.current = false;
    }
  };

  const projectChange = async (change: Record<string, unknown>) => {
    const res = await projectChangeDetailed(change);
    return res.id ?? null;
  };

  const handleSaveItem = async (
    item: VaultItem,
  ): Promise<{ conflict?: string; unconfirmed?: string; error?: string } | void> => {
    if (snapshot.v2Create) {
      const res = await projectChangeDetailed({ action: 'save', item });
      if (!res.id) {
        return {
          conflict: res.conflict,
          unconfirmed: res.unconfirmed,
          error: res.error,
        };
      }
      setSelectedItemId(res.id);
      setEditorMode({ open: false, item: null });
      rememberItem(res.id);
      showToast(L('项目已保存', 'Item saved'));
      return;
    }
    try {
      const res = await window.asterwarden.invoke<{ item: VaultItemSummary; snapshot: VaultSnapshot }>(
        'save_item',
        { item },
      );
      setSnapshot(res.snapshot);
      setSelectedItemId(res.item.id);
      setEditorMode({ open: false, item: null });
      rememberItem(res.item.id);
      showToast(
        res.snapshot.syncStatus.pendingCount
          ? L('已保存到本机，等待同步', 'Saved locally. Sync pending.')
          : L('项目已保存', 'Item saved'),
      );
    } catch (e) {
      const raw = String(e);
      const msg = localizeError(e);
      if (raw.includes('V2_WRITE_UNCONFIRMED')) {
        if (snapshot.accountId) {
          uncertain.current = snapshot.accountId;
          setLocalUnconfirmed(snapshot.accountId);
        }
        window.asterwarden.invoke<VaultSnapshot>('get_snapshot').then(setSnapshot).catch(() => {});
        const unconfirmedMsg = L(
          '写入结果未确认，请先同步并检查项目，避免重复提交。',
          'Write unconfirmed. Sync and check the vault before retrying.',
        );
        showToast(unconfirmedMsg);
        return { unconfirmed: unconfirmedMsg };
      }
      if (/CONFLICT|changed elsewhere|其他设备变更/i.test(raw)) {
        showToast(msg);
        return { conflict: msg };
      }
      showToast(`${L('保存失败', 'Save failed')}: ${msg}`);
      return { error: msg };
    }
  };

  const handleReloadLatestForEditor = async () => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('sync');
      setSnapshot(snap);
      if (snap.status !== 'unlocked') {
        setEditorMode({ open: false, item: null });
        return;
      }
      const editingId = editorMode.item?.id;
      if (!editingId) {
        showToast(L('同步完成', 'Sync complete'));
        return;
      }
      const resolvedId = snap.idChanges?.[editingId] ?? editingId;
      const summary = snap.items.find((i) => i.id === resolvedId);
      if (!summary) {
        setEditorMode({ open: false, item: null });
        showToast(L('该项目已在其他设备删除', 'This item was deleted on another device'));
        return;
      }
      if (summary.reprompt) {
        setEditorMode({ open: false, item: null });
        setSelectedItemId(summary.id);
        setRepromptModal({
          open: true,
          password: '',
          error: null,
          detailFor: summary,
        });
        showToast(L('请重新验证主密码以加载最新版本', 'Verify master password to reload this protected item'));
        return;
      }
      const latestItem = await window.asterwarden.invoke<VaultItem>('item_detail', {
        accountId: snap.accountId,
        id: resolvedId,
      });
      setSelectedItemId(latestItem.id);
      setEditorMode((prev) => ({ ...prev, open: true, item: latestItem }));
      setEditorKey((k) => k + 1);
      showToast(L('已同步并加载最新版本', 'Loaded latest version from server'));
    } catch (e) {
      showToast(localizeError(e));
    }
  };

  const handleToggleFavorite = async (id: string) => {
    if (snapshot.v2Create) {
      const item = snapshot.items.find(i => i.id === id);
      if (item && await projectChange({action:'favorite',id,favorite:!item.favorite}))
        showToast(item.favorite ? L('已移出收藏夹','Removed from favorites') : L('已加入收藏夹','Added to favorites'));
      return;
    }
    const res = await window.asterwarden.invoke<{ item: VaultItemSummary; snapshot: VaultSnapshot }>(
      'toggle_favorite',
      { id },
    );
    setSnapshot(res.snapshot);
    showToast(res.item.favorite ? L('已加入收藏夹', 'Added to favorites') : L('已移出收藏夹', 'Removed from favorites'));
  };

  const handleDuplicate = async (id: string) => {
    try {
      const res = await window.asterwarden.invoke<{ item: VaultItemSummary; snapshot: VaultSnapshot }>(
        'duplicate_item',
        { id },
      );
      setSnapshot(res.snapshot);
      setSelectedItemId(res.item.id);
      showToast(`${L('已创建副本', 'Duplicated')}: ${res.item.name}`);
    } catch (e) {
      showToast(localizeError(e));
    }
  };

  const handleDelete = async (id: string, bypassProactivePrompt = false) => {
    const target = snapshot.items.find((i) => i.id === id);
    if (!bypassProactivePrompt && target?.reprompt && !isItemLoadedRepromptAuthorized(id)) {
      promptRepromptForAction([id], () => handleDelete(id, true));
      return;
    }
    try {
      if (snapshot.v2Create) {
        const res = await projectChangeDetailed({ action: 'trash', id, deleted: true });
        if (res.repromptRequired) {
          promptRepromptForAction([id], () => handleDelete(id, true));
          return;
        }
        if (!res.id) return;
      } else {
        const snap = await window.asterwarden.invoke<VaultSnapshot>('delete_item', { id });
        setSnapshot(snap);
      }
      showToast(L('已移入回收站', 'Moved to Trash'), id);
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction([id], () => handleDelete(id, true));
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handleRestore = async (id: string, bypassProactivePrompt = false) => {
    const target =
      trashedItems.find((i) => i.id === id) ?? snapshot.items.find((i) => i.id === id);
    if (!bypassProactivePrompt && target?.reprompt && !isItemLoadedRepromptAuthorized(id)) {
      promptRepromptForAction([id], () => handleRestore(id, true));
      return;
    }
    try {
      if (snapshot.v2Create) {
        const res = await projectChangeDetailed({ action: 'trash', id, deleted: false });
        if (res.repromptRequired) {
          promptRepromptForAction([id], () => handleRestore(id, true));
          return;
        }
        if (!res.id) return;
      } else {
        const snap = await window.asterwarden.invoke<VaultSnapshot>('restore_item', { id });
        setSnapshot(snap);
      }
      showToast(L('已从回收站恢复', 'Restored from Trash'));
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction([id], () => handleRestore(id, true));
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handlePermanentDelete = async (id: string, bypassProactivePrompt = false) => {
    const target =
      trashedItems.find((i) => i.id === id) ?? snapshot.items.find((i) => i.id === id);
    if (!bypassProactivePrompt && target?.reprompt && !isItemLoadedRepromptAuthorized(id)) {
      promptRepromptForAction([id], () => handlePermanentDelete(id, true));
      return;
    }
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('permanent_delete_item', { id });
      setSnapshot(snap);
      showToast(L('已彻底删除', 'Permanently deleted'));
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction([id], () => handlePermanentDelete(id, true));
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handleEmptyTrash = async (bypassProactivePrompt = false) => {
    const repromptTrashIds = trashedItems.filter((i) => i.reprompt).map((i) => i.id);
    if (!bypassProactivePrompt && repromptTrashIds.length > 0) {
      promptRepromptForAction(repromptTrashIds, () => handleEmptyTrash(true));
      return;
    }
    try {
      const res = await window.asterwarden.invoke<{ count: number; snapshot: VaultSnapshot }>(
        'empty_trash',
      );
      setSnapshot(res.snapshot);
      showToast(`${L('已清空回收站', 'Trash emptied')} (${res.count})`);
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction(repromptTrashIds, () => handleEmptyTrash(true));
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handleBatchMove = async (folderId: string | null, bypassProactivePrompt = false) => {
    const ids = Array.from(batchSelected);
    if (ids.length === 0) return;
    const repromptIds = ids.filter(
      (id) => snapshot.items.find((i) => i.id === id)?.reprompt,
    );
    if (!bypassProactivePrompt && repromptIds.length > 0) {
      promptRepromptForAction(repromptIds, () => handleBatchMove(folderId, true));
      return;
    }
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('batch_move_folder', {
        ids,
        folderId,
      });
      setSnapshot(snap);
      setBatchSelected(new Set());
      setBatchMode(false);
      showToast(`${L('已批量移动项目', 'Moved items')}: ${ids.length}`);
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction(repromptIds.length > 0 ? repromptIds : ids, () =>
          handleBatchMove(folderId, true),
        );
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handleBatchDelete = async (bypassProactivePrompt = false) => {
    const ids = Array.from(batchSelected);
    if (ids.length === 0) return;
    const repromptIds = ids.filter(
      (id) => snapshot.items.find((i) => i.id === id)?.reprompt,
    );
    if (!bypassProactivePrompt && repromptIds.length > 0) {
      promptRepromptForAction(repromptIds, () => handleBatchDelete(true));
      return;
    }
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('batch_delete_items', { ids });
      setSnapshot(snap);
      setBatchSelected(new Set());
      setBatchMode(false);
      showToast(`${L('已批量移入回收站', 'Moved to Trash')}: ${ids.length}`);
    } catch (e) {
      if (isRepromptRequiredError(e)) {
        promptRepromptForAction(repromptIds.length > 0 ? repromptIds : ids, () =>
          handleBatchDelete(true),
        );
        return;
      }
      showToast(localizeError(e));
    }
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    const action = renamingFolder ? 'rename_folder' : 'create_folder';
    const params = {id:renamingFolder ?? undefined, name:newFolderName.trim()};
    if (snapshot.v2Create) {
      if (!await projectChange({action,...params})) return;
    } else {
      const res = await window.asterwarden.invoke<{snapshot: VaultSnapshot}>(action, params);
      setSnapshot(res.snapshot);
    }
    setNewFolderName('');
    setCreatingFolder(false);
    setRenamingFolder(null);
    showToast(renamingFolder ? L('文件夹已重命名','Folder renamed') : L('文件夹已创建','Folder created'));
  };

  const handleDeleteFolder = async (id: string) => {
    if (!window.confirm(L('删除此文件夹？其中的项目将保留。','Delete this folder? Its items will be kept.'))) return;
    if (snapshot.v2Create) {
      if (!await projectChange({action:'delete_folder',id})) return;
    } else {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('delete_folder', { id });
      setSnapshot(snap);
    }
    if (nav.kind === 'folder' && nav.id === id) setNav({ kind: 'all' });
    showToast(L('文件夹已删除', 'Folder deleted'));
  };

  const handleUploadAttachment = async (cipherId: string) => {
    const filePath = await window.asterwarden.pickFile({ title: L('选择要加密上传的附件', 'Select file to encrypt and attach') });
    if (!filePath) return;
    try {
      showToast(L('正在端到端加密上传附件...', 'Encrypting and uploading attachment...'));
      const res = await window.asterwarden.invoke<{ snapshot: VaultSnapshot }>('upload_attachment', {
        cipherId,
        filePath,
      });
      setSnapshot(res.snapshot);
      showToast(L('加密附件上传成功', 'Encrypted attachment uploaded'));
    } catch (e) {
      const msg = String(e ?? '');
      if (/premium/i.test(msg)) {
        showToast(
          L(
            '非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能',
            'Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments',
          ),
        );
      } else {
        showToast(`${L('附件上传失败', 'Attachment upload failed')}: ${e}`);
      }
    }
  };

  const handleDownloadAttachment = async (cipherId: string, attachmentId: string, fileName: string) => {
    const savePath = await window.asterwarden.pickSaveFile({
      title: L('保存解密后的附件', 'Save decrypted attachment'),
      defaultPath: fileName,
    });
    if (!savePath) return;
    try {
      const res = await window.asterwarden.invoke<{ savedPath: string }>('download_attachment', {
        cipherId,
        attachmentId,
        savePath,
      });
      showToast(`${L('附件已解密保存至', 'Attachment decrypted and saved to')} ${res.savedPath}`);
    } catch (e) {
      showToast(`${L('附件下载失败', 'Attachment download failed')}: ${e}`);
    }
  };

  const handleDeleteAttachment = async (cipherId: string, attachmentId: string) => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('delete_attachment', {
        cipherId,
        attachmentId,
      });
      setSnapshot(snap);
      showToast(L('附件已删除', 'Attachment deleted'));
    } catch (e) {
      showToast(`${L('删除附件失败', 'Failed to delete attachment')}: ${e}`);
    }
  };

  const handleShareToOrg = async (itemId: string, orgId: string, collectionIds: string[]) => {
    try {
      const res = await window.asterwarden.invoke<{ snapshot: VaultSnapshot }>('share_item_to_org', {
        itemId,
        organizationId: orgId,
        collectionIds,
      });
      setSnapshot(res.snapshot);
      showToast(L('已使用组织密钥重加密并共享到组织', 'Re-encrypted and shared with organization'));
    } catch (e) {
      const raw = String(e ?? '');
      if (raw.includes('UNSUPPORTED_ORG_TRANSFER')) {
        showToast(
          L(
            '含二进制附件的 V2 项目请前往网页保险库共享到组织',
            'V2 items with binary attachments must be shared to an organization in the Web Vault.',
          ),
        );
      } else {
        showToast(`${L('共享失败', 'Share failed')}: ${localizeError(e)}`);
      }
    }
  };

  const handleUpdateCollections = async (itemId: string, collectionIds: string[]) => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('update_item_collections', {
        itemId,
        collectionIds,
      });
      setSnapshot(snap);
      showToast(L('组织集合已更新', 'Collections updated'));
    } catch (e) {
      showToast(`${L('更新集合失败', 'Failed to update collections')}: ${e}`);
    }
  };

  const isStudioView =
    nav.kind === 'watchtower' ||
    nav.kind === 'sends' ||
    nav.kind === 'generator' ||
    nav.kind === 'device_requests' ||
    nav.kind === 'settings';

  const handleSaveCustomTemplate = async (
    def: CustomTemplateDefinition,
    existingItemId?: string,
    revision?: string | null,
  ) => {
    const payload = serializeCustomTemplateItem(def);
    const item: VaultItem = {
      id: existingItemId ?? '',
      organizationId: null,
      folderId: null,
      collectionIds: [],
      cipherType: 'SecureNote',
      name: payload.name,
      notes: payload.notes,
      favorite: false,
      reprompt: false,
      login: null,
      card: null,
      identity: null,
      sshKey: null,
      fields: payload.fields,
      passwordHistory: [],
      attachments: [],
      creationDate: null,
      revisionDate: null,
      deletedDate: null,
    };
    if (snapshot.v2Create) {
      let draft = item;
      if (existingItemId) {
        try {
          const source = await window.asterwarden.invoke<VaultItem>('item_detail', {accountId:snapshot.accountId,id:existingItemId});
          if (!revision || source.revisionDate !== revision || source.reprompt) {
            showToast(L('模板已变更或受保护，请同步后重新打开。','Template changed or is protected. Sync and reopen it.'));
            return false as const;
          }
          draft = {...source,name:item.name,notes:item.notes};
        } catch (e) { showToast(localizeError(e)); return false as const; }
      }
      if (!await projectChange({action:'save',item:draft})) return false as const;
      showToast(L('自定义模板已保存','Custom template saved'));
      return;
    }
    const res = await window.asterwarden.invoke<{ item: VaultItemSummary; snapshot: VaultSnapshot }>(
      'save_item',
      { item },
    );
    setSnapshot(res.snapshot);
    showToast(L('自定义模板已保存到本机', 'Custom template saved'));
  };

  const handleDeleteCustomTemplate = async (customItemId: string) => {
    if (snapshot.v2Create) return handleDelete(customItemId);
    const snap = await window.asterwarden.invoke<VaultSnapshot>('delete_item', {
      id: customItemId,
      permanent: true,
    });
    setSnapshot(snap);
    showToast(L('自定义模板已删除', 'Custom template deleted'));
  };

  const navBtnCls = (active: boolean) =>
    `w-full px-2.5 py-1.5 rounded-xl flex items-center justify-between text-xs font-medium transition cursor-pointer ${
      active
        ? 'bg-blue-600/12 dark:bg-blue-500/20 text-blue-600 dark:text-blue-400 font-semibold'
        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-200/60 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
    }`;

  const itemIcon = (type: CipherType) => {
    switch (type) {
      case 'Login':
        return <KeyRound className="w-4 h-4 text-blue-500" />;
      case 'Card':
        return <CreditCard className="w-4 h-4 text-emerald-500" />;
      case 'Identity':
        return <User className="w-4 h-4 text-violet-500" />;
      case 'SshKey':
        return <Terminal className="w-4 h-4 text-amber-500" />;
      default:
        return <FileText className="w-4 h-4 text-slate-400" />;
    }
  };

  const iconBaseUrl = resolveIconBaseUrl(snapshot.account);
  const isV2 = snapshot.encryptionVersion === 2;
  const readOnly = Boolean(snapshot.readOnly || (isV2 && snapshot.v2Write === false));
  const persistentUnconfirmedWrites = snapshot.unconfirmedWrites ?? [];
  const hasUnconfirmedWrites =
    persistentUnconfirmedWrites.length > 0 ||
    (localUnconfirmed !== null && localUnconfirmed === snapshot.accountId);
  const unconfirmedCount = Math.max(
    persistentUnconfirmedWrites.length,
    localUnconfirmed !== null && localUnconfirmed === snapshot.accountId ? 1 : 0,
  );
  const unconfirmedPendingOps = snapshot.unconfirmedPendingOps ?? [];
  const partialDecryptCount = snapshot.partialDecryptCount ?? 0;
  const webVault = isV2 && snapshot.account
    ? webVaultAddress(snapshot.account.server.preset, snapshot.account.server.baseUrl ?? '') : null;
  const { state: syncState, pendingCount, realtimeConnected, lastError, lastSync } = snapshot.syncStatus;
  const syncNeedsAttention = syncState === 'needs_attention';
  const syncFailed = syncState === 'offline' || syncState === 'error';
  const syncLabel = syncState === 'syncing' ? L('同步中…', 'Syncing…')
    : syncNeedsAttention ? (pendingCount ? `${L('需要确认', 'Needs Review')} · ${pendingCount}` : L('需要确认', 'Needs Review'))
    : syncFailed ? (pendingCount ? `${L('同步失败', 'Sync failed')} · ${pendingCount} ${L('待上传', 'pending')}` : L('同步失败', 'Sync failed'))
    : pendingCount ? `${pendingCount} ${L('待同步', 'pending')}`
    : snapshot.account?.isDemo ? L('本地演示库', 'Local demo')
    : lastSync ? (realtimeConnected ? L('已实时同步', 'Live synced') : L('已同步', 'Synced')) : L('尚未同步', 'Not yet synced');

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

  const renderDesktopCollectionNode = (node: CollectionTreeNode): React.ReactNode => {
    const hasChildren = node.children.length > 0;
    const isExpanded = expandedColKeys.has(node.key);
    const isSelected = node.collectionId
      ? nav.kind === 'collection' && nav.id === node.collectionId
      : nav.kind === 'collection_group' && nav.key === node.key;
    const displayCount = node.collectionId ? node.directCount : node.totalCount;

    return (
      <div key={node.key}>
        <div
          className={`flex items-center rounded-lg transition ${
            isSelected
              ? 'bg-blue-600/12 dark:bg-blue-500/20 text-blue-600 dark:text-blue-400 font-medium'
              : 'text-slate-500 dark:text-slate-400 hover:bg-slate-200/60 dark:hover:bg-slate-800/70 hover:text-slate-800 dark:hover:text-slate-200'
          }`}
          style={{ paddingLeft: `${10 + node.depth * 14}px` }}
        >
          {hasChildren ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                toggleColExpand(node.key);
              }}
              aria-label={isExpanded ? L('收起子集合', 'Collapse') : L('展开子集合', 'Expand')}
              className="w-5 h-6 flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0 cursor-pointer"
            >
              {isExpanded ? (
                <ChevronDown className="w-3 h-3" />
              ) : (
                <ChevronRight className="w-3 h-3" />
              )}
            </button>
          ) : (
            <span className="w-5 shrink-0" />
          )}
          <button
            type="button"
            onClick={() =>
              leaveEditor(() => {
                if (node.collectionId) {
                  setNav({ kind: 'collection', id: node.collectionId });
                } else {
                  setNav({
                    kind: 'collection_group',
                    key: node.key,
                    label: node.fullPath,
                    collectionIds: node.descendantCollectionIds,
                  });
                }
                setEditorMode({ open: false, item: null });
              })
            }
            className="flex-1 min-w-0 py-1 pr-2.5 flex items-center justify-between gap-1.5 text-[11.5px] cursor-pointer text-left"
          >
            <span className="flex items-center gap-1.5 min-w-0">
              <Layers className="w-3 h-3 shrink-0 opacity-65" />
              <span className="truncate">{node.label}</span>
            </span>
            {displayCount > 0 && (
              <span className="text-[10.5px] opacity-65 font-mono shrink-0">{displayCount}</span>
            )}
          </button>
        </div>
        {hasChildren && isExpanded && (
          <div className="space-y-0.5 mt-0.5">
            {node.children.map((child) => renderDesktopCollectionNode(child))}
          </div>
        )}
      </div>
    );
  };

  return (
    <DesktopI18nProvider
      languagePref={languagePref}
      locale={locale}
      setLanguagePref={changeLanguagePref}
    >
    <div className="h-full w-full flex flex-col bg-[var(--aw-sidebar)] text-slate-900 dark:text-slate-100 overflow-hidden">
      {/* MINIMAL FRAMELESS TITLEBAR (macOS keeps traffic lights clean without overlapping logo/title; Linux renders window controls) */}
      <div
        onDoubleClick={() => {
          const updating =
            updateState?.status === 'downloading' || updateState?.status === 'verifying';
          if (window.asterwarden?.platform === 'linux' && !updating) {
            void window.asterwarden.windowToggleMaximize?.();
          }
        }}
        className="h-9 w-full app-drag flex items-center pl-3.5 pr-0 gap-2 border-b border-[var(--aw-border)] shrink-0 bg-[var(--aw-sidebar)]"
      >
        {!(window.asterwarden?.platform === 'darwin' || IS_MAC) && (
          <>
            <AsterLogo size={18} />
            <span className="text-xs font-semibold tracking-tight text-slate-700 dark:text-slate-300">
              Aster Warden
            </span>
          </>
        )}
        <WindowControls
          disabled={updateState?.status === 'downloading' || updateState?.status === 'verifying'}
        />
      </div>
      {readOnly && (
        <div role="status" className="flex items-center justify-center gap-3 px-4 py-2 text-xs bg-blue-500/10 text-blue-800 dark:text-blue-200 border-b border-[var(--aw-border)]">
          <span>{L('V2 只读预览 · 个人项目', 'V2 read-only preview · Personal items')}</span>
          {webVault && <button className="underline cursor-pointer font-medium" onClick={() => void window.asterwarden.openExternal(webVault)}>
            {L('打开网页保险库', 'Open web vault')}
          </button>}
        </div>
      )}
      {hasUnconfirmedWrites && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 px-4 py-2 text-xs bg-amber-500/12 text-amber-800 dark:text-amber-200 border-b border-amber-500/25 shrink-0"
        >
          <span className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <span>
              {L(
                '有未确认的写入操作，请先同步并检查项目，避免重复提交。',
                'Unconfirmed write operation detected. Sync and inspect your vault before retrying.',
              )}
              {unconfirmedCount > 0 ? ` (${unconfirmedCount})` : ''}
            </span>
          </span>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={manualSync || syncState === 'syncing'}
              onClick={() => void handleSync()}
              className="px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-semibold transition cursor-pointer"
            >
              {L('同步并检查', 'Sync & Inspect')}
            </button>
            <button
              type="button"
              disabled={clearingUnconfirmed}
              onClick={() => void handleClearUnconfirmedWrites()}
              className="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-900 dark:text-amber-100 font-semibold transition cursor-pointer disabled:opacity-50"
            >
              {L('标记已检查', 'Mark Checked')}
            </button>
          </div>
        </div>
      )}
      {unconfirmedPendingOps.length > 0 && (
        <div
          role="alert"
          className="px-4 py-2.5 text-xs bg-amber-500/12 text-amber-900 dark:text-amber-100 border-b border-amber-500/25 shrink-0 space-y-2"
        >
          <div className="flex items-center gap-2 font-medium text-amber-800 dark:text-amber-200">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <span>
              {L(
                '同步队列已暂停：存在未确认的新建项目请求，需要您核对以避免重复创建。',
                'Sync queue paused: unconfirmed create request(s) require your review to prevent duplicates.',
              )}
              {unconfirmedPendingOps.length > 1 ? ` (${unconfirmedPendingOps.length})` : ''}
            </span>
          </div>
          <div className="space-y-1.5 max-h-44 overflow-y-auto">
            {unconfirmedPendingOps.map((op) => {
              const displayName = getUnconfirmedOpDisplayName(op);
              const createdLabel = new Date(op.createdAt * 1000).toLocaleString();
              const isInspectingThis =
                inspectUnconfirmedModal?.op.seq === op.seq && inspectUnconfirmedModal.loading;
              const isResolvingThis = resolvingUnconfirmedSeq === op.seq;
              const busy = resolvingUnconfirmedSeq !== null;

              return (
                <div
                  key={op.seq}
                  className="flex flex-wrap items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-white/65 dark:bg-slate-900/50 border border-amber-500/25"
                  title={op.lastError || undefined}
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className="font-semibold text-slate-900 dark:text-white truncate max-w-[260px]">
                      {displayName}
                    </span>
                    <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                      {createdLabel}
                    </span>
                    {op.dependentEditCount > 0 && (
                      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-500/25">
                        {L('+{count} 项后续本地修改已排队', '+{count} local edits queued').replace(
                          '{count}',
                          String(op.dependentEditCount),
                        )}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      disabled={busy || isInspectingThis}
                      onClick={() => void handleInspectUnconfirmedCreate(op)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-semibold transition cursor-pointer"
                    >
                      <Search className="w-3 h-3" />
                      {L('检查服务器', 'Check Server')}
                    </button>
                    <button
                      type="button"
                      disabled={busy || isResolvingThis}
                      onClick={() => setConfirmRetryUnconfirmedOp(op)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-900 dark:text-amber-100 font-semibold transition cursor-pointer disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3 h-3 ${isResolvingThis ? 'animate-spin' : ''}`} />
                      {L('重试上传', 'Retry Upload')}
                    </button>
                    <span
                      className="w-px h-4 bg-amber-500/30 mx-0.5 hidden sm:inline-block"
                      aria-hidden="true"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmDiscardUnconfirmedOp(op)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/12 hover:bg-rose-500/20 border border-rose-500/30 text-rose-700 dark:text-rose-300 font-semibold transition cursor-pointer disabled:opacity-50"
                    >
                      <Trash2 className="w-3 h-3" />
                      {L('永久丢弃', 'Permanently Discard')}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {partialDecryptCount > 0 && (
        <div
          role="alert"
          className="flex items-center justify-center gap-2 px-4 py-2 text-xs bg-amber-500/12 text-amber-800 dark:text-amber-200 border-b border-amber-500/25 shrink-0"
        >
          <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
          <span>
            {L(
              '部分项目未能解密，请勿将当前视图作为完整备份导出。',
              'Some items failed to decrypt. Do not treat this view as a complete backup.',
            )}
            {` (${partialDecryptCount})`}
          </span>
        </div>
      )}

      {/* MAIN 3-COLUMN RESIZABLE WORKSPACE */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* LEFT SIDEBAR */}
        <aside
          style={{ width: sidebarSize }}
          className="shrink-0 flex flex-col border-r border-[var(--aw-border)] bg-[var(--aw-sidebar)]"
        >
          <div className="flex-1 overflow-y-auto px-2.5 py-3 space-y-4">
            {/* Primary Vault Nav */}
            <div className="space-y-0.5">
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'all' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'all')}
              >
                <span className="flex items-center gap-2">
                  <LayoutGrid className="w-3.5 h-3.5" />
                  {t('allItems')}
                </span>
                <span className="text-[11px] opacity-70 font-mono">{activeItems.length}</span>
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'favorites' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'favorites')}
              >
                <span className="flex items-center gap-2">
                  <Star className="w-3.5 h-3.5" />
                  {t('favorites')}
                </span>
                <span className="text-[11px] opacity-70 font-mono">
                  {counts.favorites}
                </span>
              </button>
              <button onClick={() => leaveEditor(() => {
                setNav({kind:'recent'}); setSearch(''); setEditorMode({open:false,item:null});
              })} className={navBtnCls(nav.kind === 'recent')}>
                <span className="flex items-center gap-2"><Clock className="w-3.5 h-3.5"/>{L('最近使用', 'Recently used')}</span>
              </button>
            </div>

            {/* Organizations & Nested Collections (Above Categories, Collapsed by Default) */}
            {orgTree.length > 0 && (
              <div className="space-y-0.5">
                <button
                  type="button"
                  onClick={() => setOrgsOpen((v) => !v)}
                  className="w-full px-2.5 pb-1 flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400 hover:text-slate-600 dark:hover:text-slate-300 cursor-pointer"
                >
                  <span className="flex items-center gap-1">
                    <ChevronDown
                      className={`w-3 h-3 transition-transform ${orgsOpen ? '' : '-rotate-90'}`}
                    />
                    {L('组织', 'Organizations')}
                  </span>
                  <span className="font-mono text-[10px] opacity-80">{orgTree.length}</span>
                </button>
                {orgsOpen && (
                  <div className="space-y-1">
                    {orgTree.map((org) => {
                      const hasCols = org.collections.length > 0;
                      const isOrgExpanded = !collapsedOrgIds.has(org.organizationId);
                      const isOrgSelected =
                        nav.kind === 'organization' && nav.id === org.organizationId;
                      return (
                        <div key={org.organizationId} className="space-y-0.5">
                          <div
                            className={`flex items-center rounded-xl transition ${
                              isOrgSelected
                                ? 'bg-blue-600/12 dark:bg-blue-500/20 text-blue-600 dark:text-blue-400'
                                : 'text-slate-800 dark:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-slate-800/70'
                            }`}
                          >
                            {hasCols ? (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleOrgExpand(org.organizationId);
                                }}
                                aria-label={isOrgExpanded ? L('收起集合', 'Collapse collections') : L('展开集合', 'Expand collections')}
                                className="pl-1.5 pr-0.5 py-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0 cursor-pointer"
                              >
                                {isOrgExpanded ? (
                                  <ChevronDown className="w-3.5 h-3.5" />
                                ) : (
                                  <ChevronRight className="w-3.5 h-3.5" />
                                )}
                              </button>
                            ) : (
                              <span className="w-2 shrink-0" />
                            )}
                            <button
                              type="button"
                              onClick={() =>
                                leaveEditor(() => {
                                  setNav({ kind: 'organization', id: org.organizationId });
                                  setEditorMode({ open: false, item: null });
                                })
                              }
                              className="flex-1 min-w-0 py-1.5 pr-2.5 pl-1 flex items-center justify-between gap-2 text-[12.5px] font-semibold cursor-pointer text-left"
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <span className="w-5 h-5 rounded-md bg-indigo-500/12 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0">
                                  <Building2 className="w-3.5 h-3.5" />
                                </span>
                                <span className="truncate">{org.organizationName}</span>
                              </span>
                              <span className="text-[11px] opacity-70 font-mono font-normal shrink-0">
                                {org.itemCount}
                              </span>
                            </button>
                          </div>
                          {hasCols && isOrgExpanded && (
                            <div className="space-y-0.5 pl-1">
                              {org.collections.map((node) => renderDesktopCollectionNode(node))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* Categories */}
            <div className="space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {L('分类', 'Categories')}
              </div>
              {(
                [
                  ['Login', t('login'), KeyRound],
                  ['Card', t('card'), CreditCard],
                  ['Identity', t('identity'), User],
                  ['SecureNote', t('secureNote'), FileText],
                  ['SshKey', t('sshKey'), Terminal],
                ] as const
              ).map(([ct, label, Icon]) => (
                <button
                  key={ct}
                  onClick={() => leaveEditor(() => {
                    setNav({ kind: 'category', type: ct });
                    setEditorMode({ open: false, item: null });
                  })}
                  className={navBtnCls(nav.kind === 'category' && nav.type === ct)}
                >
                  <span className="flex items-center gap-2">
                    <Icon className="w-3.5 h-3.5" />
                    {label}
                  </span>
                  <span className="text-[11px] opacity-70 font-mono">{counts.types.get(ct) ?? 0}</span>
                </button>
              ))}
            </div>

            {/* Smart Templates (Bitwarden-compatible custom field templates) */}
            <div className="space-y-0.5">
              <div className="px-2.5 pb-1 flex items-center justify-between">
                <button
                  type="button"
                  onClick={() => setTemplatesOpen((v) => !v)}
                  className="text-[10px] font-bold uppercase tracking-wider text-slate-400 hover:text-slate-600 dark:hover:text-slate-300 flex items-center gap-1 cursor-pointer"
                >
                  <ChevronDown
                    className={`w-3 h-3 transition-transform ${templatesOpen ? '' : '-rotate-90'}`}
                  />
                  {L('扩展模板', 'Templates')}
                </button>
                <button
                  hidden={readOnly}
                  type="button"
                  onClick={() => setShowTemplateManager(true)}
                  className="text-[10px] font-semibold text-blue-500 hover:underline cursor-pointer"
                  title={L('管理自定义模板', 'Manage Custom Templates')}
                >
                  {L('+ 管理', '+ Manage')}
                </button>
              </div>
              {templatesOpen &&
                [...allTemplates].sort((a,b) => (counts.templates.get(b.id) ?? 0) - (counts.templates.get(a.id) ?? 0)).map((tpl) => {
                  const cnt = counts.templates.get(tpl.id) ?? 0;
                  return (
                    <button
                      key={tpl.id}
                      onClick={() => leaveEditor(() => {
                        setNav({ kind: 'template', templateId: tpl.id });
                        setEditorMode({ open: false, item: null });
                      })}
                      className={navBtnCls(nav.kind === 'template' && nav.templateId === tpl.id)}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-5 h-5 rounded-md flex items-center justify-center shrink-0"
                          style={{
                            backgroundColor: `${sanitizeHexColor(tpl.accent)}1a`,
                            color: sanitizeHexColor(tpl.accent),
                          }}
                        >
                          <TemplateIcon icon={tpl.icon} className="w-3.5 h-3.5" />
                        </span>
                        <span className="truncate">
                          {getTemplateName(tpl, locale)}
                        </span>
                      </span>
                      {cnt > 0 && (
                        <span className="text-[11px] opacity-70 font-mono">{cnt}</span>
                      )}
                    </button>
                  );
                })}
            </div>

            {/* Dedicated Tools (Watchtower separate from Settings, Send has NO noisy badge!) */}
            <div className="space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {L('工具与安全', 'Tools & Security')}
              </div>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'watchtower' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'watchtower')}
              >
                <span className="flex items-center gap-2">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  {t('watchtower')}
                </span>
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'sends' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'sends')}
              >
                <span className="flex items-center gap-2">
                  <Send className="w-3.5 h-3.5" />
                  {t('send')}
                </span>
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'generator' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'generator')}
              >
                <span className="flex items-center gap-2">
                  <Dices className="w-3.5 h-3.5" />
                  {t('generator')}
                </span>
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'device_requests' });
                  setEditorMode({ open: false, item: null });
                  void refreshPendingAuthRequests();
                })}
                className={navBtnCls(nav.kind === 'device_requests')}
              >
                <span className="flex items-center gap-2">
                  <Smartphone className="w-3.5 h-3.5" />
                  {L('设备登录推送', 'Device Requests')}
                </span>
                {pendingAuthRequests.length > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full text-[10px] font-bold bg-blue-600 text-white">
                    {pendingAuthRequests.length}
                  </span>
                )}
              </button>
            </div>

            {/* Folders */}
            <div className="space-y-0.5">
              <div className="px-2.5 pb-1 flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  {t('folders')}
                </span>
                {!readOnly && <button
                  onClick={() => { setRenamingFolder(null); setNewFolderName(''); setCreatingFolder(v => !v || !!renamingFolder); }}
                  title={L('新建文件夹', 'New folder')}
                  className="p-0.5 rounded text-slate-400 hover:text-blue-500 cursor-pointer"
                >
                  <FolderPlus className="w-3.5 h-3.5" />
                </button>}
              </div>
              {creatingFolder && !readOnly && (
                <form onSubmit={handleCreateFolder} className="px-1 pb-1.5">
                  <input
                    autoFocus
                    key={renamingFolder ?? 'create'}
                    onKeyDown={e => { if (e.key === 'Escape') setCreatingFolder(false); }}
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    onBlur={() => {
                      if (!newFolderName.trim()) setCreatingFolder(false);
                    }}
                    placeholder={L('文件夹名 (回车确认)', 'Folder name (Enter)')}
                    className="w-full px-2.5 py-1 rounded-lg bg-white dark:bg-[#0e141f] border border-blue-500/50 text-xs text-slate-900 dark:text-white focus:outline-none"
                  />
                </form>
              )}
              {snapshot.folders.map((f) => (
                <div key={f.id} className="group flex items-center">
                  <button
                    onClick={() => leaveEditor(() => {
                      setNav({ kind: 'folder', id: f.id });
                      setEditorMode({ open: false, item: null });
                    })}
                    className={`${navBtnCls(nav.kind === 'folder' && nav.id === f.id)} flex-1 min-w-0`}
                  >
                    <span className="flex items-center gap-2 truncate">
                      <Folder className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{f.name}</span>
                    </span>
                  </button>
                  {!readOnly && <button
                    title={L('重命名文件夹','Rename folder')}
                    className="opacity-0 group-hover:opacity-100 focus:opacity-100 p-1 rounded text-slate-400 hover:text-blue-500 cursor-pointer"
                    onClick={() => { setRenamingFolder(f.id); setNewFolderName(f.name); setCreatingFolder(true); }}
                  ><Pencil className="w-3 h-3" /></button>}
                  {!readOnly && <button
                    onClick={() => handleDeleteFolder(f.id)}
                    title={L('删除文件夹', 'Delete folder')}
                    className="opacity-0 group-hover:opacity-100 p-1 rounded text-slate-400 hover:text-rose-500 transition cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>}
                </div>
              ))}
            </div>

            {/* Hidden Items (Archive + Trash — aligned with Bitwarden) */}
            <div className="pt-2 border-t border-[var(--aw-border)] space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {L('隐藏的项目', 'Hidden Items')}
              </div>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'archive' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'archive')}
              >
                <span className="flex items-center gap-2">
                  <Archive className="w-3.5 h-3.5" />
                  {L('归档', 'Archive')}
                </span>
                <span className="text-[11px] opacity-70 font-mono">
                  {archivedItems.length}
                </span>
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'trash' });
                  setEditorMode({ open: false, item: null });
                })}
                className={navBtnCls(nav.kind === 'trash')}
              >
                <span className="flex items-center gap-2">
                  <Trash2 className="w-3.5 h-3.5" />
                  {t('trash')}
                </span>
                <span className="text-[11px] opacity-70 font-mono">
                  {snapshot.trashedItems.length}
                </span>
              </button>
            </div>
          </div>

          {/* BOTTOM-LEFT QUICK TOOLBAR (Sync / Theme / Lock) ABOVE ACCOUNT STRIP */}
          <div className="p-2.5 border-t border-[var(--aw-border)] space-y-2 relative">
            <div
              className={`px-2 py-1.5 rounded-lg flex items-center justify-between text-[11px] ${
                syncNeedsAttention
                  ? 'bg-amber-500/15 border border-amber-500/35 text-amber-800 dark:text-amber-200 font-medium'
                  : syncFailed
                    ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                    : 'bg-slate-200/50 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
              }`}
            >
              <span role="status" className="flex items-center gap-1.5 min-w-0 truncate" title={lastError || (lastSync ? new Date(lastSync*1000).toLocaleString() : '')}>
                {syncNeedsAttention ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                ) : syncFailed ? (
                  <CloudOff className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <Cloud className={`w-3.5 h-3.5 shrink-0 ${pendingCount ? 'text-amber-500' : 'text-emerald-500'}`} />
                )}
                <span className="truncate">{syncLabel}</span>
              </span>
              {syncFailed && <button type="button" className="underline shrink-0 cursor-pointer" onClick={handleSync}>{L('重试','Retry')}</button>}
              {snapshot.sshAgent.enabled && (
                <span className="text-amber-500 font-semibold shrink-0" title={L('SSH Agent 运行中', 'SSH Agent running')}>
                  SSH
                </span>
              )}
            </div>

            {/* 4-Button Icon-Only Action Bar (Sync / Web Vault / Settings / Lock) */}
            <div className="grid grid-cols-4 gap-1.5">
              <button
                onClick={handleSync}
                disabled={manualSync || syncState === 'syncing'}
                title={`${t('syncNow')} (${MOD_SHORT} + R)`}
                aria-label={t('syncNow')}
                className="h-8 rounded-xl bg-white dark:bg-[#171f2e] border border-[var(--aw-border)] hover:border-blue-500/40 hover:text-blue-600 dark:hover:text-blue-400 flex items-center justify-center text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${(manualSync || syncState === 'syncing') ? 'animate-spin text-blue-500' : ''}`}
                />
              </button>
              <button
                onClick={() => {
                  const acc = snapshot.account;
                  const url = acc
                    ? webVaultAddress(acc.server.preset, acc.server.baseUrl ?? '')
                    : 'https://vault.bitwarden.com/';
                  if (url) void window.asterwarden.openExternal(url);
                }}
                title={L('打开网页保险库', 'Open Web Vault')}
                aria-label={L('打开网页保险库', 'Open Web Vault')}
                className="h-8 rounded-xl bg-white dark:bg-[#171f2e] border border-[var(--aw-border)] hover:border-blue-500/40 hover:text-blue-600 dark:hover:text-blue-400 flex items-center justify-center text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                <Globe className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => leaveEditor(() => {
                  setNav({ kind: 'settings' });
                  setEditorMode({ open: false, item: null });
                })}
                title={
                  updateState?.hasUpdate && !updateState.skipped
                    ? `${t('settings')} (${L('发现新版本', 'Update available')}: v${updateState.latestVersion})`
                    : t('settings')
                }
                aria-label={t('settings')}
                className={`relative h-8 rounded-xl border flex items-center justify-center cursor-pointer transition ${
                  nav.kind === 'settings'
                    ? 'bg-blue-600/12 border-blue-500/50 text-blue-600 dark:text-blue-400'
                    : 'bg-white dark:bg-[#171f2e] border-[var(--aw-border)] hover:border-blue-500/40 hover:text-blue-600 dark:hover:text-blue-400 text-slate-600 dark:text-slate-300'
                }`}
              >
                <Settings className="w-3.5 h-3.5" />
                {updateState?.hasUpdate && !updateState.skipped && (
                  <span
                    className="absolute top-1 right-1.5 w-2 h-2 rounded-full bg-rose-500 ring-2 ring-white dark:ring-[#171f2e]"
                    aria-hidden="true"
                  />
                )}
              </button>
              <button
                onClick={() => leaveEditor(() => void handleLock())}
                title={`${t('lockNow')} (${MOD_SHORT} + L)`}
                aria-label={t('lockNow')}
                className="h-8 rounded-xl bg-white dark:bg-[#171f2e] border border-[var(--aw-border)] hover:border-rose-500/40 hover:text-rose-500 flex items-center justify-center text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Multi-Account Switcher Strip (Displays Username instead of Email!) */}
            <button
              onClick={() => leaveEditor(() => { setEditorMode({open:false,item:null}); setShowAccountMenu(true); })}
              className="w-full p-1.5 rounded-xl hover:bg-slate-200/70 dark:hover:bg-slate-800/70 flex items-center justify-between gap-2 transition cursor-pointer"
            >
              <div className="flex items-center gap-2 min-w-0">
                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-blue-500 to-indigo-600 text-white text-xs font-bold flex items-center justify-center shrink-0">
                  {((snapshot.account?.name || snapshot.account?.email || 'A')[0]).toUpperCase()}
                </div>
                <div className="min-w-0 text-left">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100 truncate">
                    {snapshot.account?.name?.trim() || snapshot.account?.email}
                  </div>
                  <div className="text-[10px] text-slate-400 truncate">
                    {snapshot.account?.server.baseUrl || snapshot.account?.server.preset.toUpperCase()}
                  </div>
                </div>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            </button>

            {/* Click-Away Backdrop + Account Switcher Popover */}
            <AnimatePresence>
              {showAccountMenu && (
                <>
                  <div
                    className="fixed inset-0 z-30"
                    onClick={() => setShowAccountMenu(false)}
                  />
                  <motion.div
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 6 }}
                    className="absolute bottom-14 left-2.5 right-2.5 z-40 rounded-2xl bg-white dark:bg-[#161e2e] border border-[var(--aw-border)] shadow-2xl p-2 space-y-1"
                  >
                    <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-400">
                      {L('切换账号', 'Accounts')} ({snapshot.accounts.length})
                    </div>
                    {snapshot.accounts.map((acc) => (
                      <button
                        key={acc.id}
                        onClick={async () => {
                          setShowAccountMenu(false);
                          if (!acc.isActive) {
                            const snap = await window.asterwarden.invoke<VaultSnapshot>(
                              'switch_account',
                              { accountId: acc.id },
                            );
                            setSnapshot(snap);
                          }
                        }}
                        className={`w-full px-2.5 py-2 rounded-xl text-left text-xs transition cursor-pointer ${
                          acc.isActive
                            ? 'bg-blue-600/12 text-blue-600 dark:text-blue-400 font-semibold'
                            : 'hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200'
                        }`}
                      >
                        <div className="truncate">{acc.name?.trim() || acc.email}</div>
                        <div className="text-[10px] opacity-70 truncate">
                          {acc.email} · {acc.itemCount} {L('项', 'items')}
                        </div>
                      </button>
                    ))}
                    <button
                      onClick={() => {
                        setShowAccountMenu(false);
                        setAddingAccount(true);
                      }}
                      className="w-full px-2.5 py-2 rounded-xl text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-500/10 flex items-center gap-1.5 cursor-pointer"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      {t('addAnotherAccount')}
                    </button>
                    <div className="pt-1 mt-1 border-t border-[var(--aw-border)]">
                      <button
                        onClick={() => {
                          setShowAccountMenu(false);
                          setConfirmAppAction('logout');
                        }}
                        className="w-full px-2.5 py-2 rounded-xl text-xs font-semibold text-rose-600 dark:text-rose-400 bg-rose-50/70 hover:bg-rose-100 dark:bg-rose-500/10 dark:hover:bg-rose-500/20 flex items-center gap-1.5 cursor-pointer"
                      >
                        <LogOut className="w-3.5 h-3.5" />
                        {t('logoutAccount')}
                      </button>
                    </div>
                  </motion.div>
                </>
              )}
            </AnimatePresence>
          </div>
        </aside>

        {/* Sidebar <-> List Drag Resizer */}
        <div
          onMouseDown={startResize('sidebar')}
          title={L('拖动调整侧边栏宽度', 'Drag to resize sidebar')}
          className={`w-1 -ml-[2px] z-20 cursor-col-resize shrink-0 transition-colors ${
            draggingPane === 'sidebar' ? 'bg-blue-500/70' : 'hover:bg-blue-500/40'
          }`}
        />

        {/* MIDDLE LIST COLUMN (hidden when viewing dedicated Studios) */}
        {!isStudioView && (
          <>
          <section
            style={{ width: listSize }}
            className="shrink-0 flex flex-col border-r border-[var(--aw-border)] bg-[var(--aw-list)]"
          >
            {/* Search + High-Contrast Blue `+` Add Button */}
            <div className="p-3 border-b border-[var(--aw-border)] space-y-2">
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.nativeEvent.isComposing || filteredItems.length === 0) return;
                      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                        e.preventDefault();
                        const curIdx = selectedRow ? filteredItems.findIndex((i) => i.id === selectedRow.id) : -1;
                        const nextIdx =
                          e.key === 'ArrowDown'
                            ? curIdx < 0
                              ? 0
                              : Math.min(filteredItems.length - 1, curIdx + 1)
                            : curIdx <= 0
                              ? 0
                              : curIdx - 1;
                        handleSelectListItem(nextIdx, filteredItems[nextIdx]);
                      }
                    }}
                    placeholder={`${L('搜索密码库...', 'Search vault...')} (${MOD_SHORT} + K)`}
                    className="w-full pl-8 pr-3 py-1.5 rounded-xl bg-white dark:bg-[#161e2d] border border-[var(--aw-border)] text-xs text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                </div>
                <div hidden={readOnly} className="relative shrink-0">
                  <button
                    type="button"
                    onClick={() => leaveEditor(() => { setEditorMode({open:false,item:null}); setShowCreateMenu(true); })}
                    title={`${L('新建项目', 'New item')} (${MOD_SHORT} + N)`}
                    className="w-8 h-8 rounded-xl bg-blue-600 hover:bg-blue-500 text-white flex items-center justify-center shadow-sm shadow-blue-600/30 transition cursor-pointer"
                  >
                    <Plus className="w-4 h-4 stroke-[2.5]" />
                  </button>
                  {showCreateMenu && (
                    <>
                      <div
                        className="fixed inset-0 z-30"
                        onClick={() => setShowCreateMenu(false)}
                      />
                      <div data-type-picker role="group" aria-label={L('新建项目', 'New item')}
                  onKeyDown={e => navigatePicker(e.currentTarget, e.nativeEvent, () => setShowCreateMenu(false))}
                  className="absolute right-0 mt-1.5 w-60 max-h-[420px] overflow-y-auto z-40 rounded-2xl bg-white dark:bg-[#171f2e] border border-[var(--aw-border)] shadow-2xl py-1.5">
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
                            ['Login', t('login'), KeyRound, 'text-blue-500'],
                            ['Card', t('card'), CreditCard, 'text-emerald-500'],
                            ['Identity', t('identity'), User, 'text-violet-500'],
                            ['SecureNote', t('secureNote'), FileText, 'text-amber-500'],
                            ['SshKey', t('sshKey'), Terminal, 'text-sky-500'],
                          ] as const
                        ).filter(([ct, label]) => matchesType(typeQuery, ct, label)).map(([ct, label, Icon, color]) => (
                          <button
                            key={ct}
                            type="button"
                            onClick={() => {
                              setShowCreateMenu(false);
                              setEditorMode({
                                open: true,
                                item: null,
                                defaultType: ct,
                                defaultTemplateId: null,
                              });
                            }}
                            className="w-full px-3 py-1.5 flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                          >
                            <Icon className={`w-3.5 h-3.5 ${color} shrink-0`} />
                            <span className="truncate">{label}</span>
                          </button>
                        ))}
                        {allTemplates.some(tpl => matchesType(typeQuery, tpl.nameZh, tpl.nameEn, tpl.id)) && (
                          <>
                            <div className="my-1 border-t border-[var(--aw-border)]" />
                            <div className="px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                              {L('扩展模板', 'Templates')}
                            </div>
                            {allTemplates.filter(tpl => matchesType(typeQuery, tpl.nameZh, tpl.nameEn, tpl.id)).map((tpl) => (
                              <button
                                key={tpl.id}
                                type="button"
                                onClick={() => {
                                  setShowCreateMenu(false);
                                  setEditorMode({
                                    open: true,
                                    item: null,
                                    defaultType: 'SecureNote',
                                    defaultTemplateId: tpl.id,
                                  });
                                }}
                                className="w-full px-3 py-1.5 flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                              >
                                <span
                                  className="w-5 h-5 rounded-md flex items-center justify-center shrink-0"
                                  style={{
                                    backgroundColor: `${sanitizeHexColor(tpl.accent)}1a`,
                                    color: sanitizeHexColor(tpl.accent),
                                  }}
                                >
                                  <TemplateIcon icon={tpl.icon} className="w-3.5 h-3.5" />
                                </span>
                                <span className="truncate">
                                  {getTemplateName(tpl, locale)}
                                </span>
                              </button>
                            ))}
                          </>
                        )}
                      </div>
                    </>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400 px-0.5">
                <span>{filteredItems.length} {L('个项目', 'items')}</span>
                <div className="flex items-center gap-2">
                  {nav.kind === 'trash' && snapshot.trashedItems.length > 0 ? (
                    <button
                      onClick={() => setConfirmAppAction('empty_trash')}
                      className="text-rose-600 dark:text-rose-400 hover:underline font-semibold cursor-pointer"
                    >
                      {L('清空回收站', 'Empty Trash')}
                    </button>
                  ) : (
                    <>
                      {!readOnly && <button
                        onClick={() => {
                          setBatchMode((v) => !v);
                          setBatchSelected(new Set());
                        }}
                        className={`hover:text-blue-500 transition cursor-pointer ${
                          batchMode ? 'text-blue-600 dark:text-blue-400 font-semibold' : ''
                        }`}
                      >
                        {batchMode ? L('退出多选', 'Done') : L('批量操作', 'Select')}
                      </button>}
                      <button className="hover:text-blue-500 cursor-pointer" onClick={() => {
                        localStorage.setItem('aw_density', compact ? 'normal' : 'compact'); setCompact(!compact);
                      }}>{compact ? L('舒适','Roomy') : L('紧凑','Compact')}</button>
                      {nav.kind !== 'recent' && (
                        <AsterSelect
                          compact
                          ariaLabel={L('项目排序', 'Sort items')}
                          value={sortOrder}
                          onChange={(val) => {
                            const next = sortChoices.find((c) => c === val) ?? 'nameAsc';
                            localStorage.setItem('aw_list_sort', next);
                            setSortOrder(next);
                          }}
                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-lg text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
                          options={[
                            { value: 'nameAsc', label: L('名称 ↑', 'Name ↑') },
                            { value: 'nameDesc', label: L('名称 ↓', 'Name ↓') },
                            { value: 'modifiedDesc', label: L('修改时间 ↓', 'Modified ↓') },
                            { value: 'modifiedAsc', label: L('修改时间 ↑', 'Modified ↑') },
                          ]}
                        />
                      )}

                    </>
                  )}
                </div>
              </div>

              {/* Batch Operation Bar */}
              {batchMode && batchSelected.size > 0 && (
                <div className="p-2 rounded-xl bg-blue-600/10 border border-blue-500/25 flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-blue-600 dark:text-blue-400">
                    {L('已选', 'Selected')} {batchSelected.size}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <AsterSelect
                      compact
                      value=""
                      placeholder={L('移至文件夹...', 'Move to folder...')}
                      onChange={(val) => {
                        if (val !== '') {
                          void handleBatchMove(val === '__none__' ? null : val);
                        }
                      }}
                      className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1 rounded-lg bg-white dark:bg-slate-800 border border-[var(--aw-border)] text-[11px] text-slate-700 dark:text-slate-200 cursor-pointer"
                      options={[
                        { value: '__none__', label: L('移出文件夹', 'No Folder') },
                        ...snapshot.folders.map((f) => ({ value: f.id, label: f.name })),
                      ]}
                    />
                    <button
                      onClick={() => void handleBatchDelete()}
                      className="px-2 py-1 rounded-lg bg-rose-600 text-white text-[11px] font-semibold cursor-pointer"
                    >
                      {L('删除', 'Delete')}
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Scrollable Virtualized Item List */}
            <VirtualItemList
              items={filteredItems}
              getItemKey={getItemKey}
              rowHeight={compact ? 48 : 66}
              overscan={8}
              paddingY={8}
              selectedId={selectedRow?.id ?? null}
              scrollSignal={listScrollSignal}
              isItemSelected={(item) =>
                batchMode ? batchSelected.has(item.id) : selectedRow?.id === item.id && !editorMode.open
              }
              onSelectIndex={handleSelectListItem}
              onActivateIndex={handleActivateListItem}
              ariaLabel={L('密码库项目列表', 'Vault items')}
              ariaMultiselectable={batchMode}
              className="flex-1 overflow-y-auto p-2"
              emptyState={
                <div className="h-full flex flex-col items-center justify-center text-center px-4 text-xs text-slate-400 gap-2">
                  <span>{!search && nav.kind === 'recent' ? L('本次解锁后打开的项目将显示在这里','Items opened during this session appear here.') : L('暂无匹配项目', 'No matching items')}</span>
                  {search && <button className="text-blue-600 cursor-pointer" onClick={() => setSearch('')}>{L('清除搜索','Clear search')}</button>}
                </div>
              }
              renderRow={(item, _idx, optionAttrs) => {
                const isSel = selectedRow?.id === item.id && !editorMode.open;
                const isChecked = batchSelected.has(item.id);
                return (
                  <div
                    {...optionAttrs}
                    onClick={() => {
                      if (batchMode) {
                        setSelectedItemId(item.id);
                        setBatchSelected((prev) => {
                          const next = new Set(prev);
                          if (next.has(item.id)) next.delete(item.id);
                          else next.add(item.id);
                          return next;
                        });
                      } else {
                        leaveEditor(() => { setSelectedItemId(item.id); rememberItem(item.id); setEditorMode({open:false,item:null}); });
                      }
                    }}
                    className={`aw-row group h-full px-3 rounded-xl flex items-center gap-2.5 cursor-pointer transition ${
                      isSel
                        ? 'bg-blue-600 text-white shadow-sm shadow-blue-600/25'
                        : 'hover:bg-slate-200/60 dark:hover:bg-slate-800/60 text-slate-900 dark:text-slate-100'
                    }`}
                  >
                    {batchMode && (
                      <span className="shrink-0">
                        {isChecked ? (
                          <CheckSquare className={`w-4 h-4 ${isSel ? 'text-white' : 'text-blue-500'}`} />
                        ) : (
                          <Square className={`w-4 h-4 ${isSel ? 'text-blue-100' : 'text-slate-400'}`} />
                        )}
                      </span>
                    )}
                    <ItemAvatar
                      item={item}
                      iconBaseUrl={iconBaseUrl}
                      showFavicons={showFavicons}
                      templates={allTemplates}
                      selected={isSel}
                      size="sm"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1">
                        <span className="text-[13px] font-semibold truncate">{item.name}</span>
                        {item.favorite && (
                          <Star
                            className={`w-3 h-3 shrink-0 ${
                              isSel ? 'fill-amber-300 text-amber-300' : 'fill-amber-400 text-amber-400'
                            }`}
                          />
                        )}
                        {item.login?.hasTotp && (
                          <span
                            className={`shrink-0 px-1 py-0.2 rounded text-[9px] font-semibold ${
                              isSel
                                ? 'bg-white/20 text-white'
                                : 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-400'
                            }`}
                          >
                            2FA
                          </span>
                        )}
                        {item.login?.hasPasskey && (
                          <span
                            className={`shrink-0 px-1 py-0.2 rounded text-[9px] font-semibold ${
                              isSel
                                ? 'bg-white/20 text-white'
                                : 'bg-indigo-50 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300'
                            }`}
                          >
                            Passkey
                          </span>
                        )}
                      </div>
                      <div
                        className={`text-[11px] truncate mt-0.5 ${
                          isSel ? 'text-blue-100' : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {itemSubtitle(item, locale)}
                      </div>
                    </div>
                    {!batchMode && nav.kind !== 'trash' && !item.reprompt && item.login && (
                      <div className="aw-row-actions shrink-0 gap-0.5">
                        {([
                          ['username', User, L('复制用户名','Copy username'), Boolean(item.login.username)],
                          ['password', KeyRound, L('复制密码','Copy password'), item.login.hasPassword],
                          ['totp', Timer, L('复制验证码','Copy OTP'), item.login.hasTotp],
                        ] as const).map(([field,Icon,label,avail]) => avail && (
                          <button key={field} title={label} aria-label={label} type="button"
                            onClick={e => {e.stopPropagation(); copyFromList(item,field);}}
                            className={`p-1.5 rounded-lg cursor-pointer ${isSel ? 'hover:bg-white/20' : 'hover:bg-blue-500/10 hover:text-blue-600'}`}>
                            {copiedAction === item.id + field ? <Check className="w-3.5 h-3.5"/> : <Icon className="w-3.5 h-3.5"/>}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              }}
            />
          </section>
          {/* List <-> Detail Drag Resizer */}
          <div
            onMouseDown={startResize('list')}
            title={L('拖动调整项目列表宽度', 'Drag to resize item list')}
            className={`w-1 -ml-[2px] z-20 cursor-col-resize shrink-0 transition-colors ${
              draggingPane === 'list' ? 'bg-blue-500/70' : 'hover:bg-blue-500/40'
            }`}
          />
          </>
        )}

        {/* RIGHT PANE: STUDIO / EDITOR / DETAIL INSPECTOR */}
        <main className="flex-1 min-w-[360px] flex flex-col overflow-hidden bg-[var(--aw-detail)]">
          <React.Suspense fallback={<div className="m-auto p-6 text-center text-sm text-slate-500" role="status">{L('正在加载…', 'Loading…')}</div>}>
          {nav.kind === 'watchtower' ? (
            <WatchtowerStudio
                snapshot={snapshot}
                onJumpToItem={(id) => {
                  setNav({ kind: 'all' });
                  setSearch('');
                  setSelectedItemId(id);
                  setListScrollSignal((n) => n + 1);
                }}
                onToast={showToast}
              />
            ) : nav.kind === 'sends' ? (
              <SendStudio
                snapshot={snapshot}
                onSnapshotUpdate={setSnapshot}
                onCopy={copySecret}
                onToast={showToast}
              />
            ) : nav.kind === 'generator' ? (
              <GeneratorStudio
                defaultEmail={snapshot.account?.email || ''}
                onCopy={copySecret}
                onToast={showToast}
              />
            ) : nav.kind === 'device_requests' ? (
              <DeviceRequestsStudio
                requests={pendingAuthRequests}
                loading={loadingAuthRequests}
                onRefresh={() => void refreshPendingAuthRequests(false)}
                onRespond={async (req, approved) => {
                  try {
                    await window.asterwarden.invoke('respond_auth_request', {
                      requestId: req.id,
                      publicKey: req.publicKey,
                      approved,
                    });
                    setPendingAuthRequests((prev) => prev.filter((r) => r.id !== req.id));
                    setIncomingAuthQueue((prev) => dequeueById(prev, req.id, (r) => r.id));
                    showToast(
                      approved
                        ? L('已批准新设备登录（端到端 RSA 加密传输密钥）', 'Approved device login')
                        : L('已拒绝该设备登录请求', 'Denied login request'),
                    );
                  } catch (e) {
                    const raw = String(e).toLowerCase();
                    if (raw.includes('already exists') || raw.includes("doesn't exist")) {
                      setPendingAuthRequests((prev) => prev.filter((r) => r.id !== req.id));
                      setIncomingAuthQueue((prev) => dequeueById(prev, req.id, (r) => r.id));
                    }
                    showToast(localizeError(e));
                  }
                }}
              />
            ) : nav.kind === 'settings' ? (
              <SettingsStudio
                snapshot={snapshot}
                themePref={themePref}
                clipboardClearSecs={clipboardClearSecs}
                autoLockMins={autoLockMins}
                showFavicons={showFavicons}
                updateState={updateState}
                onOpenUpdateModal={() => setShowUpdateModal(true)}
                onChangeTheme={(p) => void changeThemePref(p)}
                onChangeClipboardSecs={(secs) => {
                  setClipboardClearSecs(secs);
                  void window.asterwarden.setAppPrefs({ clipboardClearSecs: secs });
                }}
                onChangeAutoLockMins={mins => { setAutoLockMins(mins); void window.asterwarden.setAppPrefs({autoLockMins:mins}); }}
                onChangeShowFavicons={(enabled) => {
                  setShowFavicons(enabled);
                  if (!enabled) clearFaviconCache();
                  void window.asterwarden.setAppPrefs({ showFavicons: enabled });
                }}
                onSnapshotUpdate={setSnapshot}
                onLock={() => void handleLock()}
                onLogout={() => void handleLogout()}
                onCopy={copySecret}
                onToast={showToast}
              />
            ) : editorMode.open ? (
              (() => {
                let defaultOrgId: string | null = null;
                let defaultColIds: string[] = [];
                if (!editorMode.item) {
                  if (nav.kind === 'organization') {
                    defaultOrgId = nav.id;
                    const first = snapshot.collections.find((c) => c.organizationId === nav.id);
                    if (first) defaultColIds = [first.id];
                  } else if (nav.kind === 'collection') {
                    const col = snapshot.collections.find((c) => c.id === nav.id);
                    if (col) {
                      defaultOrgId = col.organizationId;
                      defaultColIds = [col.id];
                    }
                  } else if (nav.kind === 'collection_group') {
                    const first = snapshot.collections.find((c) => nav.collectionIds.includes(c.id));
                    if (first) {
                      defaultOrgId = first.organizationId;
                      defaultColIds = [first.id];
                    }
                  }
                }
                return (
              <ItemEditor
                guard={editorGuard}
                usernameOptions={frequentUsernames(snapshot.items)}
                key={`${editorKey}:${editorMode.item?.id ?? 'new'}:${editorMode.item?.revisionDate ?? ''}:${editorMode.item?.localVersion ?? ''}:${editorMode.defaultType ?? ''}:${editorMode.defaultTemplateId ?? ''}:${defaultOrgId ?? ''}:${defaultColIds.join(',')}`}
                initialItem={editorMode.item}
                defaultType={editorMode.defaultType ?? (nav.kind === 'category' ? nav.type : 'Login')}
                defaultTemplateId={
                  editorMode.defaultTemplateId !== undefined
                    ? editorMode.defaultTemplateId
                    : nav.kind === 'template'
                      ? nav.templateId
                      : null
                }
                defaultOrganizationId={defaultOrgId}
                defaultCollectionIds={defaultColIds}
                templates={allTemplates}
                folders={snapshot.folders}
                organizations={snapshot.organizations}
                collections={snapshot.collections}
                onSave={handleSaveItem}
                onReloadLatest={handleReloadLatestForEditor}
                onCancel={() => leaveEditor(() => setEditorMode({ open: false, item: null }))}
                onToast={showToast}
              />
                );
              })()
            ) : selectedItem ? (
              <ItemDetail
                readOnly={readOnly}
                hasPremium={snapshot.hasPremium ?? true}
                item={selectedItem}
                iconBaseUrl={iconBaseUrl}
                showFavicons={showFavicons}
                isTrashed={nav.kind === 'trash'}
                folders={snapshot.folders}
                organizations={snapshot.organizations}
                collections={snapshot.collections}
                sshAgentEnabled={snapshot.sshAgent.enabled}
                templates={allTemplates}
                onSaveItem={readOnly ? undefined : handleSaveItem}
                onEdit={() => setEditorMode({ open: true, item: selectedItem })}
                onDuplicate={() => void handleDuplicate(selectedItem.id)}
                onToggleFavorite={() => void handleToggleFavorite(selectedItem.id)}
                onArchive={async () => {
                  try {
                    const archived = !selectedItem.archivedDate;
                    if (snapshot.v2Create) {
                      if (!await projectChange({action:'archive', id:selectedItem.id, archived})) return;
                    } else {
                    const next = await window.asterwarden.invoke<VaultSnapshot>('set_archived', {
                      id: selectedItem.id, accountId: snapshot.accountId, archived,
                    });
                    setSnapshot(next);
                    }
                    showToast(archived ? L('已归档','Archived') : L('已取消归档','Unarchived'));
                  } catch (e) { showToast(localizeError(e)); }
                }}
                onDelete={() => void handleDelete(selectedItem.id)}
                onRestore={() => void handleRestore(selectedItem.id)}
                onPermanentDelete={() => void handlePermanentDelete(selectedItem.id)}
                onCopy={copySecret}
                onUploadAttachment={() => void handleUploadAttachment(selectedItem.id)}
                onDownloadAttachment={(attId, fname) =>
                  void handleDownloadAttachment(selectedItem.id, attId, fname)
                }
                onDeleteAttachment={(attId) => void handleDeleteAttachment(selectedItem.id, attId)}
                onShareToOrg={(orgId, cols) => void handleShareToOrg(selectedItem.id, orgId, cols)}
                onUpdateCollections={(cols) => void handleUpdateCollections(selectedItem.id, cols)}
                requireReprompt={requireReprompt}
              />
            ) : selectedRow ? (
              <div className="flex-1 grid place-content-center text-center gap-3 p-6 text-sm text-slate-500">
                {selectedRow.reprompt ? <>
                  <Lock className="mx-auto h-7 w-7 text-blue-500"/>
                  <strong className="break-all text-slate-900 dark:text-white">{selectedRow.name}</strong>
                  <button className="px-4 py-2 rounded-xl bg-blue-600 text-white cursor-pointer"
                    onClick={() => setRepromptModal({open:true,password:'',error:null,detailFor:selectedRow})}>
                    {L('验证主密码以查看','Verify master password to view')}
                  </button>
                </> : detailFailed ? <button onClick={() => setReload(v => v+1)}>{L('加载失败，点击重试','Could not load. Retry')}</button>
                  : <span role="status">{L('正在加载…','Loading…')}</span>}
              </div>
            ) : (
              <div className="flex-1 flex flex-col items-center justify-center text-center p-8 gap-3 text-slate-400">
                <AsterLogo size={48} className="opacity-35 grayscale" />
                <div className="text-sm font-medium">
                  {nav.kind === 'trash'
                    ? L('回收站为空', 'Trash is empty')
                    : `${L('选择左侧项目查看详情，或按快捷键快速搜索', 'Select an item on the left, or press shortcut to search')} (${MOD_SHORT} + K)`}
                </div>
                {!readOnly && nav.kind !== 'trash' && (
                  <button
                    onClick={() => setEditorMode({ open: true, item: null })}
                    className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                  >
                    {L('新建项目', 'New item')}
                  </button>
                )}
              </div>
            )}
          </React.Suspense>
        </main>
      </div>

      {/* CUSTOM TEMPLATE MANAGER MODAL */}
      {showTemplateManager && (
        <CustomTemplateManagerModal
          customTemplates={customTemplates}
          onSaveTemplate={handleSaveCustomTemplate}
          onDeleteTemplate={handleDeleteCustomTemplate}
          onClose={() => setShowTemplateManager(false)}
        />
      )}

      {/* IN-APP QUICK ACCESS MODAL (`Ctrl+K`) */}
      <AnimatePresence>
        {showInAppQuick && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            className="fixed inset-0 z-50 bg-slate-950/55 backdrop-blur-sm flex items-start justify-center pt-20 p-4"
            onClick={() => setShowInAppQuick(false)}
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: -10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.97, y: -6 }}
              transition={{ duration: 0.16 }}
              className="w-full max-w-xl rounded-2xl bg-white dark:bg-[#141c2b] border border-[var(--aw-border)] shadow-2xl overflow-hidden"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center gap-3 px-4 py-3 border-b border-[var(--aw-border)]">
                <Search className="w-4 h-4 text-blue-500" />
                <input
                  ref={inAppQuickRef}
                  value={inAppQuickQuery}
                  onChange={(e) => setInAppQuickQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && inAppQuickMatches[0]) {
                      setNav({ kind: 'all' });
                      setSearch('');
                      setSelectedItemId(inAppQuickMatches[0].id);
                      setListScrollSignal((n) => n + 1);
                      rememberItem(inAppQuickMatches[0].id);
                      setEditorMode({ open: false, item: null });
                      setShowInAppQuick(false);
                    }
                  }}
                  placeholder={L('快速跳转到任意密码库条目... (回车打开 · Esc 关闭)', 'Jump to any vault item... (Enter to open · Esc to close)')}
                  className="flex-1 bg-transparent text-sm text-slate-900 dark:text-white focus:outline-none"
                />
                <button
                  onClick={() => setShowInAppQuick(false)}
                  className="p-1 rounded-lg text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="max-h-80 overflow-y-auto p-2 space-y-0.5">
                {inAppQuickMatches.map((item) => (
                  <div
                    key={item.id}
                    onClick={() => {
                      setNav({ kind: 'all' });
                      setSearch('');
                      setSelectedItemId(item.id);
                      setListScrollSignal((n) => n + 1);
                      rememberItem(item.id);
                      setEditorMode({ open: false, item: null });
                      setShowInAppQuick(false);
                    }}
                    className="px-3 py-2 rounded-xl hover:bg-blue-600/10 flex items-center justify-between gap-3 cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {itemIcon(item.cipherType)}
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                          {item.name}
                        </div>
                        <div className="text-[11px] text-slate-400 truncate">
                          {itemSubtitle(item, locale)}
                        </div>
                      </div>
                    </div>
                    {!item.reprompt && item.login?.hasPassword && (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          copyFromList(item, 'password');
                          setShowInAppQuick(false);
                        }}
                        className="px-2.5 py-1 rounded-lg bg-blue-600 text-white text-[11px] font-semibold cursor-pointer"
                      >
                        {L('复制密码','Copy password')}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* MASTER PASSWORD REPROMPT MODAL */}
      <AnimatePresence>
        {repromptModal.open && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <motion.form
              onSubmit={verifyReprompt}
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.96 }}
              className="w-full max-w-sm rounded-2xl bg-white dark:bg-[#151d2b] border border-[var(--aw-border)] shadow-2xl p-5 space-y-4"
            >
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-amber-500/15 flex items-center justify-center">
                  <Lock className="w-4 h-4 text-amber-500" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    {L('需要主密码二次确认', 'Master Password Reprompt')}
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    {L('此敏感项目已开启主密码二次确认保护', 'This sensitive item requires master password verification')}
                  </p>
                </div>
              </div>
              <input
                type="password"
                autoFocus
                value={repromptModal.password}
                onChange={(e) =>
                  setRepromptModal((prev) => ({ ...prev, password: e.target.value, error: null }))
                }
                placeholder={L('重新输入主密码...', 'Re-enter master password...')}
                className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
              />
              {repromptModal.error && (
                <div className="text-xs text-rose-500">{repromptModal.error}</div>
              )}
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setRepromptModal({ open: false, password: '', error: null })
                  }
                  className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-600 dark:text-slate-300 cursor-pointer"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                >
                  {L('验证继续', 'Verify & Continue')}
                </button>
              </div>
            </motion.form>
          </motion.div>
        )}
      </AnimatePresence>

      {/* BUILT-IN SSH AGENT SIGNING APPROVAL MODAL */}
      <AnimatePresence>
        {sshApproval && (() => {
          const peerContext = formatPeerContext(sshApproval);
          const reqId = sshApproval.requestId;
          return (
          <motion.div
            key={reqId}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-slate-950/65 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96 }}
              className="w-full max-w-md rounded-2xl bg-white dark:bg-[#151d2b] border border-amber-500/40 shadow-2xl p-6 space-y-4"
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-2xl bg-amber-500/15 flex items-center justify-center">
                    <Terminal className="w-5 h-5 text-amber-500" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                      {L('SSH Agent 签名授权请求', 'SSH Agent Signing Request')}
                    </h3>
                    <p className="text-xs text-slate-400">
                      {L('本机 SSH / Git 进程正在请求使用以下密钥完成身份签名', 'A local SSH / Git process is requesting a signature using this key')}
                    </p>
                  </div>
                </div>
                {sshApprovalQueue.length > 1 && (
                  <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-amber-500/15 text-amber-700 dark:text-amber-300 shrink-0">
                    1 / {sshApprovalQueue.length}
                  </span>
                )}
              </div>
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] space-y-1.5 text-xs">
                <div className="font-semibold text-slate-900 dark:text-white">
                  {sshApproval.keyName} ({sshApproval.algorithm})
                </div>
                <div className="font-mono text-[11px] text-slate-500 break-all">
                  {sshApproval.fingerprint}
                </div>
                {peerContext && (
                  <div className="pt-1 border-t border-[var(--aw-border)] text-[11px] text-slate-600 dark:text-slate-300 flex items-center justify-between gap-2">
                    <span className="text-slate-400">{L('请求进程', 'Caller Process')}</span>
                    <span className="font-mono truncate">{peerContext}</span>
                  </div>
                )}
              </div>
              <div className="flex justify-end gap-2">
                <button
                  ref={sshDenyRef}
                  type="button"
                  onClick={async () => {
                    try {
                      await window.asterwarden.invoke('respond_ssh_sign', {
                        requestId: reqId,
                        approved: false,
                      });
                    } finally {
                      setSshApprovalQueue((prev) => dequeueById(prev, reqId, (r) => r.requestId));
                    }
                  }}
                  className="px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                >
                  {L('拒绝', 'Deny')}
                </button>
                <button
                  type="button"
                  disabled={!sshApproveReady}
                  onClick={async () => {
                    try {
                      await window.asterwarden.invoke('respond_ssh_sign', {
                        requestId: reqId,
                        approved: true,
                      });
                      showToast(L('已批准 SSH 密钥签名', 'Approved SSH key signature'));
                    } finally {
                      setSshApprovalQueue((prev) => dequeueById(prev, reqId, (r) => r.requestId));
                    }
                  }}
                  className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-semibold shadow-sm cursor-pointer"
                >
                  {L('批准本次签名', 'Approve Signature')}
                </button>
              </div>
            </motion.div>
          </motion.div>
          );
        })()}
      </AnimatePresence>

      {/* INCOMING LOGIN-WITH-DEVICE PUSH APPROVAL MODAL */}
      <AnimatePresence>
        {incomingAuthReq && (() => {
          const authId = incomingAuthReq.id;
          return (
          <motion.div
            key={authId}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-slate-950/65 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96 }}
              className="w-full max-w-md rounded-2xl bg-white dark:bg-[#151d2b] border border-blue-500/40 shadow-2xl p-6 space-y-4"
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-2xl bg-blue-500/15 flex items-center justify-center">
                    <Smartphone className="w-5 h-5 text-blue-500" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                      {L('新设备推送登录请求', 'Login with Device Request')}
                    </h3>
                    <p className="text-xs text-slate-400">
                      {L(
                        '请核对另一台设备上的指纹短语是否一致，确认后再批准',
                        'Verify the fingerprint phrase matches the requesting device before approving',
                      )}
                    </p>
                  </div>
                </div>
                {incomingAuthQueue.length > 1 && (
                  <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-300 shrink-0">
                    1 / {incomingAuthQueue.length}
                  </span>
                )}
              </div>

              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">{L('请求设备', 'Device')}</span>
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {incomingAuthReq.requestDeviceType}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">{L('来源 IP', 'IP Address')}</span>
                  <span className="font-mono text-[11px] text-slate-700 dark:text-slate-200">
                    {incomingAuthReq.requestIpAddress}
                  </span>
                </div>
                <div className="pt-2 border-t border-[var(--aw-border)] text-center">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                    {L('指纹校验短语', 'Fingerprint Phrase')}
                  </div>
                  <div className="font-mono text-sm font-bold text-blue-600 dark:text-blue-400 py-1.5 px-3 rounded-lg bg-blue-500/10 inline-block">
                    {incomingAuthReq.fingerprintPhrase}
                  </div>
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  ref={authDenyRef}
                  type="button"
                  disabled={authReqBusy}
                  onClick={async () => {
                    setAuthReqBusy(true);
                    try {
                      await window.asterwarden.invoke('respond_auth_request', {
                        requestId: authId,
                        publicKey: incomingAuthReq.publicKey,
                        approved: false,
                      });
                      setPendingAuthRequests((prev) => prev.filter((r) => r.id !== authId));
                      setIncomingAuthQueue((prev) => dequeueById(prev, authId, (r) => r.id));
                      showToast(L('已拒绝该设备登录请求', 'Denied login request'));
                    } catch (e) {
                      const raw = String(e).toLowerCase();
                      if (raw.includes('already exists') || raw.includes("doesn't exist")) {
                        setPendingAuthRequests((prev) => prev.filter((r) => r.id !== authId));
                        setIncomingAuthQueue((prev) => dequeueById(prev, authId, (r) => r.id));
                      }
                      showToast(localizeError(e));
                    } finally {
                      setAuthReqBusy(false);
                    }
                  }}
                  className="px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                >
                  {L('拒绝', 'Deny')}
                </button>
                <button
                  type="button"
                  disabled={authReqBusy || !authApproveReady}
                  onClick={async () => {
                    setAuthReqBusy(true);
                    try {
                      await window.asterwarden.invoke('respond_auth_request', {
                        requestId: authId,
                        publicKey: incomingAuthReq.publicKey,
                        approved: true,
                      });
                      setPendingAuthRequests((prev) => prev.filter((r) => r.id !== authId));
                      setIncomingAuthQueue((prev) => dequeueById(prev, authId, (r) => r.id));
                      showToast(L('已批准新设备登录（端到端 RSA 加密传输密钥）', 'Approved device login securely'));
                    } catch (e) {
                      const raw = String(e).toLowerCase();
                      if (raw.includes('already exists') || raw.includes("doesn't exist")) {
                        setPendingAuthRequests((prev) => prev.filter((r) => r.id !== authId));
                        setIncomingAuthQueue((prev) => dequeueById(prev, authId, (r) => r.id));
                      }
                      showToast(localizeError(e));
                    } finally {
                      setAuthReqBusy(false);
                    }
                  }}
                  className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-semibold shadow-sm cursor-pointer"
                >
                  {L('批准登录', 'Approve Login')}
                </button>
              </div>
            </motion.div>
          </motion.div>
          );
        })()}
      </AnimatePresence>

      {/* ANIMATED TOAST */}
      <AnimatePresence>
        {toast && (
          <motion.div
            role="status" key={toast.id}
            initial={{ opacity: 0, y: 16, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 10, scale: 0.96 }}
            transition={{ duration: 0.18 }}
            className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-2xl bg-slate-900/95 dark:bg-white/95 text-white dark:text-slate-900 text-xs font-medium shadow-xl border border-white/10 dark:border-slate-200"
          >
            {toast.message}
            {toast.undoId && toast.accountId === snapshot.accountId && snapshot.status === 'unlocked' && (
              <button className="ml-4 underline cursor-pointer" onClick={() => {
                const id = toast.undoId!;
                setToast(null);
                void handleRestore(snapshot.idChanges?.[id] ?? id).catch(e => showToast(localizeError(e)));
              }}>{L('撤销', 'Undo')}</button>
            )}
          </motion.div>
        )}
      </AnimatePresence>
      {/* Software Update Modal (Plan A: SHA-256 Verified Installer / Release Page) */}
      {showUpdateModal && updateState && (
        <div
          className="fixed inset-0 z-50 app-no-drag flex items-center justify-center bg-black/55 backdrop-blur-xs p-4"
          onClick={() => {
            if (updateState.status !== 'downloading' && updateState.status !== 'verifying') {
              setShowUpdateModal(false);
            }
          }}
        >
          <div
            className="w-full max-w-md rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] shadow-2xl p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-blue-600 dark:text-blue-400 mb-1">
                  <span className="w-2 h-2 rounded-full bg-rose-500" />
                  {L('发现新版本', 'Update Available')}
                </div>
                <h3 className="text-base font-bold text-slate-900 dark:text-white">
                  Aster Warden v{updateState.currentVersion} → v{updateState.latestVersion}
                </h3>
                {updateState.pubDate && (
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    {L('发布日期', 'Released')}: {updateState.pubDate.slice(0, 10)}
                  </p>
                )}
              </div>
              {updateState.status !== 'downloading' && updateState.status !== 'verifying' && (
                <button
                  onClick={() => setShowUpdateModal(false)}
                  className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>

            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#0d131f] border border-[var(--aw-border)] text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap max-h-48 overflow-y-auto leading-relaxed">
              {updateState.notesByLocale?.[locale] ||
                ((locale === 'zh-CN' || locale === 'zh-TW')
                  ? updateState.notesZh || updateState.notesEn
                  : updateState.notesEn || updateState.notesZh) ||
                L('包含稳定性修复与安全改进。', 'Includes stability fixes and security improvements.')}
            </div>

            {updateState.assetSha256 && (
              <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-emerald-500/8 border border-emerald-500/20 text-[11px] text-emerald-700 dark:text-emerald-300">
                <span className="inline-flex items-center gap-1.5 font-medium">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  {L('安装前强制校验 SHA-256', 'SHA-256 verified before install')}
                </span>
                <code className="font-mono text-[10px] opacity-80">
                  {updateState.assetSha256.slice(0, 8)}…{updateState.assetSha256.slice(-8)}
                </code>
              </div>
            )}

            {(updateState.status === 'downloading' || updateState.status === 'verifying') && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                  <span>
                    {updateState.status === 'verifying'
                      ? L('正在校验安装包 SHA-256 摘要…', 'Verifying installer SHA-256 digest…')
                      : L('正在下载安装包…', 'Downloading installer…')}
                  </span>
                  <span className="font-mono">{updateState.progress}%</span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-blue-600 transition-all duration-150"
                    style={{ width: `${Math.max(4, updateState.progress)}%` }}
                  />
                </div>
              </div>
            )}

            {updateState.status === 'ready' && (
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-700 dark:text-emerald-300">
                {L(
                  '安装包已通过 SHA-256 校验并启动，请按安装向导完成更新。',
                  'Installer passed SHA-256 verification and has been opened.',
                )}
              </div>
            )}

            {updateState.error && (
              <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/25 text-xs text-rose-600 dark:text-rose-300">
                {updateState.error}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                disabled={updateState.status === 'downloading' || updateState.status === 'verifying'}
                onClick={() => {
                  if (updateState.latestVersion) {
                    void window.asterwarden.skipUpdateVersion?.(updateState.latestVersion);
                  }
                  setShowUpdateModal(false);
                  showToast(L('已跳过此版本提示', 'Skipped this version'));
                }}
                className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-300 cursor-pointer disabled:opacity-40"
              >
                {L('跳过此版本', 'Skip Version')}
              </button>
              <div className="flex items-center gap-2">
                <button
                  disabled={updateState.status === 'downloading' || updateState.status === 'verifying'}
                  onClick={() => setShowUpdateModal(false)}
                  className="px-3.5 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer disabled:opacity-40"
                >
                  {L('稍后', 'Later')}
                </button>
                {updateState.assetUrl && updateState.assetSha256 ? (
                  <button
                    disabled={updateState.status === 'downloading' || updateState.status === 'verifying'}
                    onClick={() => {
                      void window.asterwarden.downloadAndInstallUpdate?.();
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                  >
                    <Download className="w-3.5 h-3.5" />
                    {updateState.status === 'downloading' || updateState.status === 'verifying'
                      ? L('正在处理…', 'Working…')
                      : L('下载校验并安装', 'Download & Install')}
                  </button>
                ) : (
                  <button
                    onClick={() => {
                      const target = updateState.releaseUrl || 'https://github.com/AsterWardenCom/asterwarden/releases';
                      void window.asterwarden.openExternal(target);
                      setShowUpdateModal(false);
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    {L('前往下载页', 'Open Download Page')}
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(discard)}
        title={L('放弃未保存的修改？', 'Discard unsaved changes?')}
        description={L('离开后将无法恢复本次修改，包括新生成的密码。', 'Leaving will discard your changes, including any newly generated password.')}
        confirmLabel={L('放弃修改', 'Discard')}
        onCancel={() => setDiscard(null)}
        onConfirm={() => { setDiscard(null); discard?.(); }}
      />
      <ConfirmDialog
        open={confirmAppAction !== null}
        title={
          confirmAppAction === 'empty_trash'
            ? L('清空回收站', 'Empty Trash')
            : L('退出当前账号', 'Sign Out')
        }
        description={
          confirmAppAction === 'empty_trash'
            ? `${L('确定永久清空回收站中的所有项目吗？此操作不可撤销。', 'Permanently delete all items in Trash? This cannot be undone.')} (${snapshot.trashedItems.length})`
            : snapshot.syncStatus.pendingCount
              ? `${snapshot.syncStatus.pendingCount} ${L('项修改尚未上传。退出会丢失这些修改并清除本机缓存和解锁设置，建议先同步。', 'pending changes will be lost. Signing out clears local cache and unlock settings. Sync first to keep your changes.')}`
              : L(
                  '退出后将清除本机加密缓存、生物识别与 PIN 绑定，下次需重新登录。',
                  'Local encrypted cache, biometric and PIN unlock will be cleared. You will need to sign in again.',
                )
        }
        confirmLabel={
          confirmAppAction === 'empty_trash' ? L('确认清空', 'Empty Trash') : L('确认退出', 'Sign Out')
        }
        onCancel={() => setConfirmAppAction(null)}
        onConfirm={() => {
          const act = confirmAppAction;
          setConfirmAppAction(null);
          if (act === 'empty_trash') void handleEmptyTrash();
          else if (act === 'logout') void handleLogout();
        }}
      />
      {inspectUnconfirmedModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4"
          onClick={() => resolvingUnconfirmedSeq === null && setInspectUnconfirmedModal(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={L('检查服务器状态（只读）', 'Check Server Status (Read-Only)')}
            className="w-full max-w-lg rounded-2xl bg-[var(--aw-card)] border border-[var(--aw-border)] shadow-2xl overflow-hidden flex flex-col max-h-[85vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-4 border-b border-[var(--aw-border)] flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
                  <Search className="w-4 h-4 text-amber-500 shrink-0" />
                  {L('检查服务器状态（只读）', 'Check Server Status (Read-Only)')}
                </h3>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-medium text-slate-700 dark:text-slate-200 truncate max-w-[260px]">
                    {inspectUnconfirmedModal.result?.localName ||
                      getUnconfirmedOpDisplayName(inspectUnconfirmedModal.op)}
                  </span>
                  <span className="font-mono text-[11px]">
                    {new Date(inspectUnconfirmedModal.op.createdAt * 1000).toLocaleString()}
                  </span>
                  {(inspectUnconfirmedModal.result?.dependentEditCount ??
                    inspectUnconfirmedModal.op.dependentEditCount) > 0 && (
                    <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-500/25">
                      {L('+{count} 项后续本地修改已排队', '+{count} local edits queued').replace(
                        '{count}',
                        String(
                          inspectUnconfirmedModal.result?.dependentEditCount ??
                            inspectUnconfirmedModal.op.dependentEditCount,
                        ),
                      )}
                    </span>
                  )}
                </div>
              </div>
              <button
                type="button"
                disabled={resolvingUnconfirmedSeq !== null}
                onClick={() => setInspectUnconfirmedModal(null)}
                aria-label={L('关闭', 'Close')}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4">
              {inspectUnconfirmedModal.loading ? (
                <div className="py-8 flex flex-col items-center justify-center gap-3 text-center">
                  <RefreshCw className="w-6 h-6 text-amber-500 animate-spin" />
                  <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm leading-relaxed">
                    {L(
                      '正在只读查询服务器，不会修改本地队列或触发重复上传…',
                      'Checking the server in read-only mode without modifying your local queue…',
                    )}
                  </p>
                </div>
              ) : inspectUnconfirmedModal.error ? (
                <div className="space-y-3">
                  <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/25 text-xs text-rose-700 dark:text-rose-300 space-y-1">
                    <div className="font-semibold flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      {L('服务器检查失败', 'Server check failed')}
                    </div>
                    <p className="leading-relaxed break-words">{inspectUnconfirmedModal.error}</p>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                    {L(
                      '本次检查未修改本地数据或同步队列。请检查网络后重试。',
                      'No local data or sync queue entries were modified. Check your connection and try again.',
                    )}
                  </p>
                </div>
              ) : inspectUnconfirmedModal.result &&
                inspectUnconfirmedModal.result.status !== 'not_found' &&
                inspectUnconfirmedModal.result.candidates.length > 0 ? (() => {
                const res = inspectUnconfirmedModal.result;
                const isVerifiedSingleMatch =
                  res.status === 'matched' &&
                  res.candidates.length === 1 &&
                  Boolean(res.candidates[0]?.exactMatch);
                const isSingleUnverifiedCandidate =
                  !isVerifiedSingleMatch && res.candidates.length === 1;
                return (
                <div className="space-y-3">
                  <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-900 dark:text-amber-100 font-medium flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                    <span>
                      {isVerifiedSingleMatch
                        ? L('已在服务器上找到匹配项目', 'Matching item found on server')
                        : isSingleUnverifiedCandidate
                          ? L(
                              '服务器上找到 1 个相似项目。关联前请仔细核对网站、用户名、文件夹和创建时间——如果是不同账号，请勿关联。',
                              'Found 1 similar item on the server. Verify website, username, folder, and creation time carefully before linking — do not link if this is a different account.',
                            )
                          : L(
                              '服务器上找到多个可能的匹配项。关联前请仔细核对网站、用户名、文件夹和创建时间，切勿关联到其他账号。',
                              'Multiple possible matches found on server. Verify website, username, folder, and creation time carefully before linking.',
                            )}
                    </span>
                  </div>
                  <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-800 dark:text-emerald-200 leading-relaxed">
                    {res.dependentEditCount > 0
                      ? L(
                          '关联到已有服务器项目将保留创建后排队的全部 {count} 项本地密码/通行密钥修改，并在关联后同步到服务器。',
                          'Linking to the server item preserves all {count} local password/passkey edits queued after creation and syncs them afterward.',
                        ).replace('{count}', String(res.dependentEditCount))
                      : L(
                          '关联到已有服务器项目可避免重复创建，并保留该项目的全部后续本地密码/通行密钥修改。',
                          'Linking to the server item avoids duplicates and preserves any local password/passkey edits queued after creation.',
                        )}
                  </div>
                  <div className="space-y-2">
                    {res.candidates.map((c) => {
                      const website = c.website?.trim() || '';
                      const subtitle = c.subtitle?.trim() || '';
                      const showSubtitle = Boolean(subtitle) && subtitle !== website;
                      const folderName = c.folderName?.trim() || '';
                      const createdLabel = c.creationDate
                        ? `${L('创建于', 'Created')} ${formatLocalTime(c.creationDate)}`
                        : null;
                      const updatedLabel =
                        c.revisionDate && c.revisionDate !== c.creationDate
                          ? `${L('更新于', 'Updated')} ${formatLocalTime(c.revisionDate)}`
                          : null;
                      const shortId = c.id.length > 12 ? `${c.id.slice(0, 8)}…` : c.id;
                      return (
                        <div
                          key={c.id}
                          className={`p-3 rounded-xl border flex flex-wrap items-center justify-between gap-3 ${
                            c.exactMatch
                              ? 'border-emerald-500/40 bg-emerald-500/5'
                              : 'border-amber-500/30 bg-amber-500/5'
                          }`}
                        >
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                                {c.name}
                              </span>
                              {c.exactMatch ? (
                                <span className="inline-flex items-center px-1.5 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">
                                  {L('精确匹配', 'Exact Match')}
                                </span>
                              ) : (
                                <span className="inline-flex items-center px-1.5 py-0.5 rounded-md text-[10px] font-semibold bg-amber-500/15 text-amber-800 dark:text-amber-200 border border-amber-500/30">
                                  {L('待核对候选', 'Unverified Candidate')}
                                </span>
                              )}
                            </div>
                            {website && (
                              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate" title={website}>
                                <span className="text-slate-400 dark:text-slate-500 mr-1.5">
                                  {L('网站', 'Website')}:
                                </span>
                                {website}
                              </div>
                            )}
                            {showSubtitle && (
                              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate" title={subtitle}>
                                {website ? (
                                  <>
                                    <span className="text-slate-400 dark:text-slate-500 mr-1.5">
                                      {L('用户名', 'Username')}:
                                    </span>
                                    {subtitle}
                                  </>
                                ) : (
                                  subtitle
                                )}
                              </div>
                            )}
                            {folderName && (
                              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate" title={folderName}>
                                <span className="text-slate-400 dark:text-slate-500 mr-1.5">
                                  {L('文件夹', 'Folder')}:
                                </span>
                                {folderName}
                              </div>
                            )}
                            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[10.5px] text-slate-400 font-mono">
                              {createdLabel && <span>{createdLabel}</span>}
                              {updatedLabel && <span>{updatedLabel}</span>}
                              <span title={c.id}>ID: {shortId}</span>
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={resolvingUnconfirmedSeq !== null}
                            onClick={() =>
                              void handleResolveUnconfirmedOp(res.seq, true, {
                                matchedRemoteId: c.id,
                                matchedRemoteRevision: c.revisionDate ?? undefined,
                                expectedAttempts: res.attempts,
                                expectedDecisionToken: res.decisionToken,
                              })
                            }
                            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50 shrink-0 ${
                              c.exactMatch
                                ? 'bg-emerald-600 hover:bg-emerald-500'
                                : 'bg-amber-600 hover:bg-amber-500'
                            }`}
                          >
                            <Link2 className="w-3.5 h-3.5" />
                            {L('关联并保留本地修改', 'Link & Keep Local Edits')}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
                );
              })() : (
                <div className="p-4 rounded-xl bg-blue-500/8 border border-blue-500/20 space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    {L('服务器上未找到匹配项目', 'No matching item found on server')}
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {L(
                      '未在服务器保险库中找到与此待确认新建项匹配的记录。您可以安全地重试上传；本地排队的后续修改将一并保留。',
                      'No matching record was found in your server vault for this unconfirmed creation. You can safely retry uploading; any queued local edits will be preserved.',
                    )}
                  </p>
                </div>
              )}
            </div>

            <div className="px-5 py-3.5 border-t border-[var(--aw-border)] flex flex-wrap items-center justify-between gap-2 bg-slate-50/60 dark:bg-slate-900/40">
              <div>
                {!inspectUnconfirmedModal.loading &&
                  inspectUnconfirmedModal.result &&
                  inspectUnconfirmedModal.result.status !== 'not_found' &&
                  inspectUnconfirmedModal.result.candidates.length > 0 && (
                    <button
                      type="button"
                      disabled={resolvingUnconfirmedSeq !== null}
                      onClick={() => {
                        const res = inspectUnconfirmedModal.result;
                        const targetOp = res
                          ? {
                              ...inspectUnconfirmedModal.op,
                              attempts: res.attempts,
                              stateVersion: res.stateVersion,
                              decisionToken: res.decisionToken,
                            }
                          : inspectUnconfirmedModal.op;
                        setInspectUnconfirmedModal(null);
                        setConfirmRetryUnconfirmedOp(targetOp);
                      }}
                      className="text-xs text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 underline cursor-pointer disabled:opacity-50"
                    >
                      {L('都不是 — 重试上传', 'None of these — Retry Upload')}
                    </button>
                  )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={resolvingUnconfirmedSeq !== null}
                  onClick={() => setInspectUnconfirmedModal(null)}
                  className="px-3.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer disabled:opacity-50"
                >
                  {L('关闭', 'Close')}
                </button>
                {inspectUnconfirmedModal.error && (
                  <button
                    type="button"
                    disabled={resolvingUnconfirmedSeq !== null}
                    onClick={() => void handleInspectUnconfirmedCreate(inspectUnconfirmedModal.op)}
                    className="px-3.5 py-1.5 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                  >
                    {L('重新检查', 'Check Again')}
                  </button>
                )}
                {!inspectUnconfirmedModal.loading &&
                  inspectUnconfirmedModal.result &&
                  (inspectUnconfirmedModal.result.status === 'not_found' ||
                    inspectUnconfirmedModal.result.candidates.length === 0) && (
                    <button
                      type="button"
                      disabled={resolvingUnconfirmedSeq !== null}
                      onClick={() => {
                        const res = inspectUnconfirmedModal.result!;
                        void handleResolveUnconfirmedOp(res.seq, false, {
                          expectedAttempts: res.attempts,
                          expectedDecisionToken: res.decisionToken,
                        });
                      }}
                      className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      {L('重试上传', 'Retry Upload')}
                    </button>
                  )}
              </div>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmRetryUnconfirmedOp !== null}
        tone="warning"
        title={L('确认重试上传？', 'Retry creating this item?')}
        description={
          confirmRetryUnconfirmedOp
            ? L(
                '将重新向服务器发送「{name}」的新建请求。如果服务器此前已成功保存，重试可能会导致出现重复项；如不确定，请先点击「检查服务器」。',
                'This will resend the create request for "{name}". If the server already saved it, retrying may create a duplicate item. If unsure, use "Check Server" first.',
              ).replace('{name}', getUnconfirmedOpDisplayName(confirmRetryUnconfirmedOp))
            : ''
        }
        confirmLabel={L('重试上传', 'Retry Upload')}
        busy={resolvingUnconfirmedSeq !== null}
        onCancel={() => setConfirmRetryUnconfirmedOp(null)}
        onConfirm={() => {
          const op = confirmRetryUnconfirmedOp;
          setConfirmRetryUnconfirmedOp(null);
          if (op) {
            void handleResolveUnconfirmedOp(op.seq, false, {
              expectedAttempts: op.attempts,
              expectedDecisionToken: op.decisionToken,
            });
          }
        }}
      />

      <ConfirmDialog
        open={confirmDiscardUnconfirmedOp !== null}
        title={L('永久丢弃本地新建项？', 'Permanently discard local item?')}
        description={
          confirmDiscardUnconfirmedOp
            ? confirmDiscardUnconfirmedOp.dependentEditCount > 0
              ? L(
                  '永久丢弃「{name}」将删除该项目的本地副本以及之后排队的全部 {count} 项本地修改，且无法恢复。如果该项目已在服务器上存在，请先使用「检查服务器」→「关联并保留本地修改」。',
                  'Permanently discarding "{name}" will delete the local copy and all {count} subsequent local edits queued after creation. This cannot be undone. If this item already exists on the server, use "Check Server" -> "Link & Keep Local Edits" instead.',
                )
                  .replace('{name}', getUnconfirmedOpDisplayName(confirmDiscardUnconfirmedOp))
                  .replace('{count}', String(confirmDiscardUnconfirmedOp.dependentEditCount))
              : L(
                  '永久丢弃「{name}」将删除该项目的本地副本，且无法恢复。如果该项目已在服务器上存在，请先使用「检查服务器」→「关联并保留本地修改」。',
                  'Permanently discarding "{name}" will delete the local copy and cannot be undone. If this item already exists on the server, use "Check Server" -> "Link & Keep Local Edits" instead.',
                ).replace('{name}', getUnconfirmedOpDisplayName(confirmDiscardUnconfirmedOp))
            : ''
        }
        confirmLabel={L('永久丢弃', 'Permanently Discard')}
        busy={resolvingUnconfirmedSeq !== null}
        onCancel={() => setConfirmDiscardUnconfirmedOp(null)}
        onConfirm={() => {
          const op = confirmDiscardUnconfirmedOp;
          setConfirmDiscardUnconfirmedOp(null);
          if (op) {
            void handleResolveUnconfirmedOp(op.seq, true, {
              expectedAttempts: op.attempts,
              expectedDecisionToken: op.decisionToken,
            });
          }
        }}
      />
    </div>
    </DesktopI18nProvider>
  );
};