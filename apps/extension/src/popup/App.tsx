import { frequentUsernames } from '@asterwarden/shared';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  AlertCircle,
  Dices,
  KeyRound,
  Send as SendIcon,
  Settings,
} from 'lucide-react';
import {
  createTranslator,
  getAllTemplates,
  resolveLocale,
} from '@asterwarden/shared';
import { normalizeServerKey } from '../core/api';
import {
  CipherType,
  DEFAULT_SETTINGS,
  PopupSyncStatus,
  VaultItem,
  VaultStateSnapshot,
} from '../core/types';
import { analyzeVaultSecurity } from '../core/watchtower';
import { getActiveTabInfo, vaultClient } from '../shared/chrome-client';
import { detectOsFromNavigator, getDesktopBiometricLabel } from '../shared/platform';
import { ExtensionI18nProvider } from './i18n';
import { ConfirmDialog } from './components/ConfirmDialog';
import { AuthView } from './components/AuthView';
import { VaultListView } from './components/VaultListView';

const DeviceRequestsView = React.lazy(() => import('./components/DeviceRequestsView').then(m => ({ default: m.DeviceRequestsView })));
const GeneratorView = React.lazy(() => import('./components/GeneratorView').then(m => ({ default: m.GeneratorView })));
const ItemEditorView = React.lazy(() => import('./components/ItemEditorView').then(m => ({ default: m.ItemEditorView })));
const SendView = React.lazy(() => import('./components/SendView').then(m => ({ default: m.SendView })));
const SettingsView = React.lazy(() => import('./components/SettingsView').then(m => ({ default: m.SettingsView })));
const WatchtowerView = React.lazy(() => import('./components/WatchtowerView').then(m => ({ default: m.WatchtowerView })));
const ItemDetailView = React.lazy(() => import('./components/ItemDetailView').then(m => ({ default: m.ItemDetailView })));

type BottomTab = 'vault' | 'generator' | 'send' | 'settings';

export function App() {
  const [state, setState] = useState<VaultStateSnapshot | null>(null);
  const [activeUrl, setActiveUrl] = useState('');
  const [activeTab, setActiveTab] = useState<BottomTab>('vault');
  const [addingAccount, setAddingAccount] = useState<{
    email?: string;
    server?: { preset: 'us' | 'eu' | 'custom'; baseUrl?: string };
  } | null>(null);
  const [showWatchtower, setShowWatchtower] = useState(false);
  const [showDeviceRequests, setShowDeviceRequests] = useState(false);
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [unlockedDetailItem, setUnlockedDetailItem] = useState<VaultItem | null>(null);
  const [editing, setEditing] = useState<{
    item?: VaultItem;
    type?: CipherType;
    templateId?: string;
    organizationId?: string | null;
    collectionIds?: string[];
  } | null>(null);
  const editorGuard = useRef({dirty: false, saving: false});
  const [discard, setDiscard] = useState<(() => void) | null>(null);
  const leaveEditor = useCallback((action: () => void) => {
    if (editorGuard.current.saving) return;
    if (editorGuard.current.dirty) { setDiscard(() => action); return; }
    action();
  }, []);
  const [syncing, setSyncing] = useState(false);
  const [refreshingSends, setRefreshingSends] = useState(false);
  const [toast, setToast] = useState<{ message: string; kind: 'ok' | 'err' } | null>(null);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const stateEpochRef = useRef(0);
  const lastSyncSigRef = useRef<string>('');

  const syncSigFromState = useCallback((snap: VaultStateSnapshot): string => {
    const d = snap.desktopAccount;
    const dKey = d ? `${normalizeServerKey(d.server)}::${d.email.trim().toLowerCase()}::${d.status}` : '';
    return [
      snap.stateVersion ?? 0,
      snap.activeAccountKey ?? '',
      snap.status,
      snap.accounts?.length ?? 0,
      snap.unconfirmedOps?.length ?? 0,
      dKey,
    ].join('|');
  }, []);

  const syncSigFromStatus = useCallback((st: PopupSyncStatus): string => {
    const d = st.desktopAccount;
    const dKey = d ? `${normalizeServerKey(d.server)}::${d.email.trim().toLowerCase()}::${d.status}` : '';
    return [
      st.stateVersion,
      st.activeAccountKey,
      st.status,
      st.accountCount,
      st.unconfirmedCount,
      dKey,
    ].join('|');
  }, []);

  const commitState = useCallback((next: VaultStateSnapshot) => {
    stateEpochRef.current += 1;
    lastSyncSigRef.current = syncSigFromState(next);
    setState(next);
  }, [syncSigFromState]);

  const languagePref = state?.settings.language ?? DEFAULT_SETTINGS.language ?? 'auto';
  const locale = useMemo(() => resolveLocale(languagePref), [languagePref]);
  const { L, t, localizeError } = useMemo(() => createTranslator(locale), [locale]);
  const allTemplates = useMemo(() => getAllTemplates(state?.items || []), [state?.items]);

  const showToast = useCallback(
    (message: string, kind: 'ok' | 'err' = 'ok') => {
      const display = kind === 'err' ? localizeError(message) : message;
      setToast({ message: display, kind });
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      toastTimerRef.current = window.setTimeout(() => setToast(null), kind === 'err' ? 3600 : 2400);
    },
    [localizeError],
  );

  // Keep popup visibility port decoupled from language/i18n dependencies so switching language
  // never disconnects the port and triggers immediate auto-lock when autoLockMinutes === -1.
  useEffect(() => {
    if (!vaultClient.isExtension) return;
    const visibilityPort = chrome.runtime.connect({ name: 'vault-popup' });
    return () => {
      visibilityPort.disconnect();
    };
  }, []);

  // Load initial state + active tab URL, and react live when background finishes WebAuthn unlock, sync, or auto-lock
  useEffect(() => {
    const refreshState = (checkStaleSync = false) => {
      const reqEpoch = ++stateEpochRef.current;
      vaultClient.getState().then((res) => {
        if (!res.ok || reqEpoch !== stateEpochRef.current) return;
        lastSyncSigRef.current = syncSigFromState(res.data);
        setState(res.data);
        if (
          checkStaleSync &&
          res.data.status === 'unlocked' &&
          !res.data.account?.isDemo
        ) {
          vaultClient.checkRevisionSync().then((syncRes) => {
            if (reqEpoch !== stateEpochRef.current) return;
            if (syncRes.ok && syncRes.data.changed) {
              lastSyncSigRef.current = syncSigFromState(syncRes.data.state);
              setState(syncRes.data.state);
            }
          }).catch(() => {});
        }
      });
    };

    refreshState(true);
    getActiveTabInfo().then((info) => setActiveUrl(info.url));

    if (vaultClient.isExtension) {
      const onRuntimeMsg = (msg: { type?: string; state?: VaultStateSnapshot; reason?: string; stateVersion?: number }) => {
        if (msg?.type === 'VAULT_STATE_UPDATED' && msg.state) {
          commitState(msg.state);
          if (msg.state.status === 'unlocked') {
            setAddingAccount(null);
          }
          if (msg.reason === 'webauthn') {
            showToast(L('Passkey 验证成功，密码库已解锁', 'Passkey verified, vault unlocked'));
          }
        } else if (msg?.type === 'VAULT_STATE_VERSION_CHANGED') {
          refreshState(false);
        } else if (msg?.type === 'CLEAR_CLIPBOARD_NOW') {
          navigator.clipboard.writeText('').catch(() => {});
        }
      };
      const onStorageChange = (
        changes: Record<string, chrome.storage.StorageChange>,
        areaName: string
      ) => {
        if ((areaName === 'session' && (changes.aw_session_user_key_b64 || changes.aw_session_v2_key_b64)) ||
            (areaName === 'local' && (changes.aw_encrypted_sync || Object.values(changes).some(change => change.newValue === undefined)))) {
          refreshState();
        }
      };

      chrome.runtime.onMessage.addListener(onRuntimeMsg);
      chrome.storage?.onChanged?.addListener(onStorageChange);
      return () => {
        chrome.runtime.onMessage.removeListener(onRuntimeMsg);
        chrome.storage?.onChanged?.removeListener(onStorageChange);
      };
    }
  }, [showToast, L, commitState, syncSigFromState]);

  // D09: Lightweight O(1) Desktop <-> Extension sync poll while popup remains open.
  // Only fetches full GET_STATE when stateVersion, account, lock status, or desktop status changes.
  useEffect(() => {
    if (!vaultClient.isExtension || addingAccount !== null) return;
    let cancelled = false;
    let inFlight = false;
    const poll = () => {
      if (cancelled || inFlight || document.visibilityState === 'hidden') return;
      inFlight = true;
      const startEpoch = stateEpochRef.current;
      vaultClient
        .getPopupSyncStatus()
        .then(async (res) => {
          if (cancelled || !res.ok || startEpoch !== stateEpochRef.current) return;
          const nextSig = syncSigFromStatus(res.data);
          if (nextSig === lastSyncSigRef.current) return;
          const fullRes = await vaultClient.getState();
          if (cancelled || !fullRes.ok || startEpoch !== stateEpochRef.current) return;
          lastSyncSigRef.current = syncSigFromState(fullRes.data);
          setState(fullRes.data);
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false;
        });
    };
    const timer = window.setInterval(poll, 1200);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [addingAccount, syncSigFromStatus, syncSigFromState]);

  // Apply Light / Dark / System theme to document root
  const theme = state?.settings.theme ?? DEFAULT_SETTINGS.theme;
  useEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const dark = theme === 'dark' || (theme === 'system' && media.matches);
      root.classList.toggle('dark', dark);
    };
    apply();
    media.addEventListener('change', apply);
    return () => media.removeEventListener('change', apply);
  }, [theme]);

  useEffect(() => {
    if (state?.status !== 'unlocked') {
      setEditing(null); setSelectedItemId(null); setUnlockedDetailItem(null); setDiscard(null);
    }
  }, [state?.status]);

  // Global keyboard shortcuts inside popup (Ctrl/Cmd+K for search, Escape to go back)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (discard) {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') e.preventDefault();
        if (e.key === 'Escape') setDiscard(null);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's' && editing) {
        e.preventDefault();
        document.querySelector<HTMLFormElement>('[data-vault-editor]')?.requestSubmit();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        leaveEditor(() => {
          setEditing(null);
          setSelectedItemId(null);
          setActiveTab('vault');
          setTimeout(() => searchInputRef.current?.focus(), 20);
        });
      } else if (e.key === 'Escape') {
        if (editing) leaveEditor(() => setEditing(null));
        else if (selectedItemId) setSelectedItemId(null);
        else if (showDeviceRequests) setShowDeviceRequests(false);
        else if (showWatchtower) setShowWatchtower(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [editing, selectedItemId, showDeviceRequests, showWatchtower, discard, leaveEditor]);

  const handleCopy = useCallback(
    async (value: string, label: string) => {
      try {
        await navigator.clipboard.writeText(value);
        const clearSec = state?.settings.clipboardClearSeconds ?? 30;
        showToast(
          clearSec > 0
            ? `${L('已复制', 'Copied')} ${label} · ${clearSec}s ${L('后自动清空', 'until auto-clear')}`
            : `${L('已复制', 'Copied')} ${label}`
        );
        if (clipboardTimerRef.current) window.clearTimeout(clipboardTimerRef.current);
        if (clearSec > 0) {
          if (vaultClient.isExtension) {
            void vaultClient.scheduleClipboardClear(clearSec);
          }
          clipboardTimerRef.current = window.setTimeout(() => {
            navigator.clipboard.writeText('').catch(() => {});
          }, clearSec * 1000);
        }
      } catch {
        showToast(L('剪贴板写入失败', 'Copy failed'), 'err');
      }
    },
    [showToast, L, state?.settings.clipboardClearSeconds]
  );

  const selectedItem = useMemo(
    () =>
      state?.items.find((i) => i.id === selectedItemId) ??
      state?.trashedItems?.find((i) => i.id === selectedItemId) ??
      null,
    [state?.items, state?.trashedItems, selectedItemId]
  );

  // D04: Fetch authorized full detail on demand for reprompt-protected items; clear on item/revision change
  useEffect(() => {
    if (!selectedItem || state?.status !== 'unlocked') {
      setUnlockedDetailItem(null);
      return;
    }
    if ((selectedItem.reprompt ?? 0) <= 0) {
      setUnlockedDetailItem(null);
      return;
    }
    let cancelled = false;
    vaultClient.getItemDetail(selectedItem.id).then((res) => {
      if (cancelled || !res.ok) return;
      if (!res.data.requiresReprompt) {
        setUnlockedDetailItem(res.data.item);
      } else {
        setUnlockedDetailItem(null);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [selectedItem?.id, selectedItem?.revisionDate, selectedItem?.reprompt, state?.status]);

  const effectiveSelectedItem = useMemo(() => {
    if (!selectedItem) return null;
    if (
      unlockedDetailItem &&
      unlockedDetailItem.id === selectedItem.id &&
      (unlockedDetailItem.revisionDate ?? null) === (selectedItem.revisionDate ?? null)
    ) {
      return unlockedDetailItem;
    }
    return selectedItem;
  }, [selectedItem, unlockedDetailItem]);

  const watchtowerSummary = useMemo(() => {
    if (activeTab !== 'settings' || state?.status !== 'unlocked') return { score: 100, issues: 0 };
    const r = analyzeVaultSecurity(state.items);
    return {
      score: r.score,
      issues: r.weakItems.length + r.reusedGroups.length + r.unsecuredHttpItems.length,
    };
  }, [activeTab, state?.status, state?.items]);

  const selectedReusedCount = useMemo(() => {
    if (!selectedItem?.login?.password || !state) return 0;
    return state.items.filter(
      (i) => i.type === CipherType.Login && i.login?.password === selectedItem.login!.password
    ).length;
  }, [selectedItem, state]);

  const handleRefreshSends = useCallback(async (silent = false) => {
    setRefreshingSends(true);
    const res = await vaultClient.refreshSends();
    setRefreshingSends(false);
    if (res.ok) {
      setState(res.data);
      if (!silent) showToast(L('已刷新 Send 状态', 'Refreshed Sends'));
    } else if (!silent) {
      showToast(res.error, 'err');
    }
  }, [showToast, L]);

  // Automatically fetch latest Send access counts whenever switching to Send tab
  useEffect(() => {
    if (activeTab === 'send' && state?.status === 'unlocked') {
      handleRefreshSends(true);
    }
  }, [activeTab, state?.status, handleRefreshSends]);

  const handleSync = async () => {
    setSyncing(true);
    const res = await vaultClient.sync().finally(() => setSyncing(false));
    if (!res.ok) { const latest = await vaultClient.getState(); if (latest.ok) setState(latest.data); }
    if (res.ok) {
      setState(res.data);
      showToast(L('已与 Bitwarden 完成加密同步', 'Sync complete'));
    } else {
      showToast(res.error, 'err');
    }
  };

  const handleAutofill = async (item: VaultItem) => {
    if ((item.reprompt ?? 0) > 0 && item.repromptRedacted) {
      setSelectedItemId(item.id);
      return;
    }
    const res = await vaultClient.autofillActiveTab(item.id);
    if (res.ok) {
      if (res.data.totp) {
        navigator.clipboard.writeText(res.data.totp).catch(() => {});
        const clearSec = state?.settings.clipboardClearSeconds ?? 30;
        if (clearSec > 0 && vaultClient.isExtension) {
          void vaultClient.scheduleClipboardClear(clearSec);
        }
        showToast(`${L('已自动填充并复制 2FA 验证码', 'Autofilled & copied 2FA code')}: ${item.name}`);
      } else {
        showToast(`${L('已自动填充', 'Autofilled')}: ${item.name}`);
      }
      if (vaultClient.isExtension) {
        setTimeout(() => window.close(), 450);
      }
    } else {
      showToast(res.error || L('当前页面未检测到可填充表单', 'No fillable form detected on this page'), 'err');
    }
  };

  // Frame styling: exact 384x588 popup inside Chrome; centered showcase card in web preview
  const shellClass = vaultClient.isExtension
    ? 'w-[384px] h-[588px] overflow-hidden relative flex flex-col bg-[#F5F6F9] dark:bg-[#12151C] text-slate-900 dark:text-slate-100'
    : 'w-[384px] h-[588px] overflow-hidden relative flex flex-col bg-[#F5F6F9] dark:bg-[#12151C] text-slate-900 dark:text-slate-100 rounded-2xl shadow-2xl border border-slate-200/80 dark:border-slate-800';

  const content = !state ? (
    <div className="flex-1 flex items-center justify-center">
      <div className="w-6 h-6 border-2 border-blue-500/30 border-t-blue-600 rounded-full animate-spin" />
    </div>
  ) : state.status !== 'unlocked' || addingAccount !== null ? (
    <AuthView
      mode={addingAccount !== null || state.status === 'unlocked' ? 'logged_out' : state.status}
      account={state.account}
      accounts={state.accounts || []}
      desktopAccount={state.desktopAccount || null}
      pinEnabled={Boolean(state.pinEnabled)}
      prefillAccount={addingAccount || undefined}
      onCancelAddAccount={addingAccount !== null ? () => setAddingAccount(null) : undefined}
      onStartAddAccount={(prefill) => setAddingAccount(prefill || {})}
      onSwitchAccount={async (accountId) => {
        const res = await vaultClient.switchAccount(accountId);
        if (res.ok) {
          commitState(res.data);
          setAddingAccount(null);
          setSelectedItemId(null);
          setEditing(null);
          showToast(L('已切换账号并同步桌面端', 'Switched account & notified desktop'));
        } else {
          showToast(res.error, 'err');
        }
      }}
      onLogin={async (params) => {
        const res = await vaultClient.login(params);
        if (res.ok) {
          commitState(res.data);
          setAddingAccount(null);
          return { ok: true };
        }
        return { ok: false, error: res.error, challenge: res.challenge };
      }}
      onStartWebAuthn2fa={async (params) => {
        const res = await vaultClient.startWebAuthn2fa(params);
        if (res.ok) return { ok: true };
        return { ok: false, error: res.error };
      }}
      onSendEmail2fa={async (params) => {
        const res = await vaultClient.sendEmail2fa(params);
        if (res.ok) return { ok: true };
        return { ok: false, error: res.error };
      }}
      onUnlock={async (masterPassword) => {
        const res = await vaultClient.unlock(masterPassword);
        if (res.ok) {
          commitState(res.data);
          return { ok: true };
        }
        return { ok: false, error: res.error };
      }}
      onUnlockPin={async (pin) => {
        const res = await vaultClient.unlockPin(pin);
        if (res.ok) {
          commitState(res.data);
          return { ok: true };
        }
        return { ok: false, error: res.error };
      }}
      onUnlockWithDesktop={async () => {
        const res = await vaultClient.unlockWithDesktop();
        if (res.ok) {
          commitState(res.data);
          const bioLabel = getDesktopBiometricLabel(detectOsFromNavigator());
          showToast(
            bioLabel
              ? L(`已通过桌面端 ${bioLabel} 解锁`, `Unlocked via desktop ${bioLabel}`)
              : L('已通过桌面端解锁', 'Unlocked via desktop'),
          );
          return { ok: true };
        }
        return { ok: false, error: res.error };
      }}
      onLogout={async () => {
        const res = await vaultClient.logout();
        if (res.ok) {
          commitState(res.data);
          setSelectedItemId(null);
          setEditing(null);
        }
      }}
    />
  ) : (
    <>
      {/* Keep the list mounted to preserve scroll position while other views load. */}
      <div className="flex-1 min-h-0 overflow-hidden relative">
        <div
          className={
            !editing && !selectedItem && activeTab === 'vault' ? 'h-full' : 'hidden'
          }
        >
          <VaultListView
            items={state.items}
            trashedItems={state.trashedItems || []}
            folders={state.folders}
            organizations={state.organizations || []}
            collections={state.collections || []}
            activeUrl={activeUrl}
            iconBaseUrl={state.iconBaseUrl}
            showFavicons={state.settings.showFavicons}
            syncing={syncing}
            searchInputRef={searchInputRef}
            onSync={handleSync}
            onLock={async () => {
              const res = await vaultClient.lock();
              if (res.ok) {
                setState(res.data);
                setSelectedItemId(null);
                setEditing(null);
              }
            }}
            onSelectItem={(item) => setSelectedItemId(item.id)}
            onCreateItem={(type, templateId, orgContext) =>
              setEditing({
                type,
                templateId,
                organizationId: orgContext?.organizationId ?? null,
                collectionIds: orgContext?.collectionIds ?? [],
              })
            }
            templates={allTemplates}
            partialDecryptCount={state.partialDecryptCount || 0}
            onAutofill={handleAutofill}
            onCopy={handleCopy}
          />
        </div>

        <React.Suspense fallback={
          <div className="m-auto p-4 text-center text-sm text-slate-500" role="status">{L('正在加载…', 'Loading…')}</div>
        }>
          {editing ? (
            <ItemEditorView
              initialItem={editing.item}
              activeAccountKey={state.activeAccountKey}
              initialType={editing.type}
              initialTemplateId={editing.templateId}
              defaultOrganizationId={editing.organizationId}
              defaultCollectionIds={editing.collectionIds}
              templates={allTemplates}
              activeUrl={activeUrl}
              folders={state.folders}
              organizations={state.organizations || []}
              collections={state.collections || []}
              guard={editorGuard}
              usernameOptions={frequentUsernames(state.items)}
              onCancel={() => leaveEditor(() => setEditing(null))}
              onSave={async (itemData, id, saveOpts) => {
                const res = await vaultClient.saveItem(itemData, id, saveOpts);
                if (res.ok) {
                  commitState(res.data);
                  setUnlockedDetailItem(null);
                  setEditing(null);
                  showToast(id ? L('已更新项目','Item updated') : L('已保存到密码库','Saved to vault'));
                  return { ok: true };
                } else {
                  showToast(res.error, 'err');
                  return { ok: false, error: res.error };
                }
              }}
            />
          ) : effectiveSelectedItem ? (
            <ItemDetailView
              item={effectiveSelectedItem}
              isV2={Boolean(state.isV2)}
              repromptLocked={Boolean(
                (effectiveSelectedItem.reprompt ?? 0) > 0 && effectiveSelectedItem.repromptRedacted
              )}
              onAuthorizeReprompt={async (masterPassword) => {
                const res = await vaultClient.authorizeItemReprompt(
                  effectiveSelectedItem.id,
                  masterPassword
                );
                if (res.ok) {
                  setUnlockedDetailItem(res.data);
                  return { ok: true };
                }
                return { ok: false, error: res.error };
              }}
              templates={allTemplates}
              folders={state.folders}
              organizations={state.organizations || []}
              collections={state.collections || []}
              iconBaseUrl={state.iconBaseUrl}
              showFavicons={state.settings.showFavicons}
              reusedCount={selectedReusedCount}
              onBack={() => {
                setSelectedItemId(null);
                setUnlockedDetailItem(null);
              }}
              onEdit={() => setEditing({ item: effectiveSelectedItem })}
              onUpdateFields={async (fields) => {
                const { id, edit: _e, viewPassword: _vp, ...rest } = effectiveSelectedItem;
                const res = await vaultClient.saveItem({ ...rest, fields }, id, {
                  expectedRevisionDate: effectiveSelectedItem.revisionDate ?? null,
                  expectedAccountKey: state.activeAccountKey ?? null,
                });
                if (res.ok) commitState(res.data);
                else showToast(res.error, 'err');
              }}
              onArchive={async () => {
                const res = await vaultClient.setArchived(effectiveSelectedItem.id, !effectiveSelectedItem.archivedDate);
                if (res.ok) { commitState(res.data); setSelectedItemId(null); setUnlockedDetailItem(null); }
                else showToast(res.error, 'err');
              }}
              onDelete={async () => {
                const res = await vaultClient.deleteItem(effectiveSelectedItem.id);
                if (res.ok) {
                  commitState(res.data);
                  setSelectedItemId(null);
                  setUnlockedDetailItem(null);
                  showToast(L('项目已移至回收站', 'Moved item to Trash'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onRestore={
                effectiveSelectedItem.deletedDate
                  ? async () => {
                      const res = await vaultClient.restoreItem(effectiveSelectedItem.id);
                      if (res.ok) {
                        commitState(res.data);
                        setSelectedItemId(null);
                        setUnlockedDetailItem(null);
                        showToast(L('项目已从回收站恢复', 'Restored item from Trash'));
                      } else {
                        showToast(res.error, 'err');
                      }
                    }
                  : undefined
              }
              onToggleFavorite={async () => {
                const res = await vaultClient.toggleFavorite(effectiveSelectedItem.id);
                if (res.ok) commitState(res.data);
                else showToast(res.error, 'err');
              }}
              onAutofill={() => handleAutofill(effectiveSelectedItem)}
              onCopy={handleCopy}
              onShareToOrg={async (orgId, colIds) => {
                const res = await vaultClient.shareItemToOrg(effectiveSelectedItem.id, orgId, colIds);
                if (res.ok) {
                  commitState(res.data);
                  showToast(L('已共享到组织', 'Shared to organization'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onUpdateCollections={async (colIds) => {
                const res = await vaultClient.updateItemCollections(effectiveSelectedItem.id, colIds);
                if (res.ok) {
                  commitState(res.data);
                  showToast(L('已更新组织集合', 'Updated collections'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              hasPremium={state.hasPremium ?? true}
              onUploadAttachment={async (file) => {
                if (file.size > 25 * 1024 * 1024) {
                  showToast(L('浏览器插件附件上限为 25 MB', 'Max 25 MB in browser extension'), 'err');
                  return;
                }
                const buf = new Uint8Array(await file.arrayBuffer());
                let bin = '';
                for (let i = 0; i < buf.length; i += 0x8000) {
                  bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
                }
                const res = await vaultClient.uploadAttachment(effectiveSelectedItem.id, file.name, btoa(bin));
                if (res.ok) {
                  commitState(res.data);
                  showToast(`${L('已加密上传附件', 'Encrypted attachment uploaded')}: ${file.name}`);
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onDownloadAttachment={async (att) => {
                const res = await vaultClient.downloadAttachment(effectiveSelectedItem.id, att.id);
                if (!res.ok) {
                  showToast(res.error, 'err');
                  return;
                }
                const bin = atob(res.data.dataBase64);
                const bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                const blob = new Blob([bytes], { type: 'application/octet-stream' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = res.data.fileName || att.fileName || 'attachment.bin';
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 5000);
                showToast(`${L('已解密下载', 'Decrypted & downloaded')}: ${a.download}`);
              }}
              onDeleteAttachment={async (attachmentId) => {
                const res = await vaultClient.deleteAttachment(effectiveSelectedItem.id, attachmentId);
                if (res.ok) {
                  commitState(res.data);
                  showToast(L('附件已删除', 'Attachment deleted'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
            />
          ) : activeTab === 'vault' ? null : activeTab === 'generator' ? (
            <GeneratorView defaultEmail={state.account?.email || ''} onCopy={handleCopy} />
          ) : activeTab === 'send' ? (
            <SendView
              sends={state.sends || []}
              refreshing={refreshingSends}
              onRefresh={() => handleRefreshSends(false)}
              onCreateTextSend={async (payload) => {
                const res = await vaultClient.createTextSend(payload);
                if (res.ok) {
                  setState(res.data);
                  const newest = res.data.sends[0];
                  if (newest?.shareUrl) {
                    handleCopy(newest.shareUrl, L('Send 分享链接', 'Send Link'));
                  } else {
                    showToast(L('已创建加密 Send', 'Encrypted Send created'));
                  }
                  return true;
                }
                showToast(res.error, 'err');
                return false;
              }}
              onCreateFileSend={async (payload) => {
                const res = await vaultClient.createFileSend(payload);
                if (res.ok) {
                  setState(res.data);
                  const newest = res.data.sends[0];
                  if (newest?.shareUrl) {
                    handleCopy(newest.shareUrl, L('文件 Send 分享链接', 'File Send Link'));
                  } else {
                    showToast(L('已加密上传文件 Send', 'Encrypted file Send uploaded'));
                  }
                  return true;
                }
                showToast(res.error, 'err');
                return false;
              }}
              onDeleteSend={async (id) => {
                const res = await vaultClient.deleteSend(id);
                if (res.ok) {
                  setState(res.data);
                  showToast(L('已删除 Send', 'Send deleted'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onCopy={handleCopy}
            />
          ) : showDeviceRequests ? (
            <DeviceRequestsView
              onBack={() => setShowDeviceRequests(false)}
              onToast={showToast}
            />
          ) : showWatchtower ? (
            <WatchtowerView
              items={state.items}
              iconBaseUrl={state.iconBaseUrl}
              showFavicons={state.settings.showFavicons}
              onBack={() => setShowWatchtower(false)}
              onSelectItem={(item) => {
                setShowWatchtower(false);
                setSelectedItemId(item.id);
                setActiveTab('vault');
              }}
            />
          ) : (
            <SettingsView
              account={state.account!}
              accounts={state.accounts || []}
              desktopAccount={state.desktopAccount || null}
              isV2={Boolean(state.isV2)}
              pinEnabled={Boolean(state.pinEnabled)}
              folders={state.folders}
              settings={state.settings}
              syncing={syncing}
              watchtowerScore={watchtowerSummary.score}
              watchtowerIssues={watchtowerSummary.issues}
              onOpenWatchtower={() => setShowWatchtower(true)}
              onOpenDeviceRequests={() => setShowDeviceRequests(true)}
              onSwitchAccount={async (accountId) => {
                const res = await vaultClient.switchAccount(accountId);
                if (res.ok) {
                  setState(res.data);
                  setSelectedItemId(null);
                  setEditing(null);
                  showToast(L('已切换账号并同步桌面端', 'Switched account & notified desktop'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onAddAccount={(prefill) => setAddingAccount(prefill || {})}
              onUpdateSettings={async (partial) => {
                const res = await vaultClient.updateSettings(partial);
                if (res.ok) setState(res.data);
              }}
              onEnablePin={async (pin) => {
                const res = await vaultClient.enablePin(pin);
                if (res.ok) {
                  commitState(res.data);
                  return { ok: true };
                }
                return { ok: false, error: res.error };
              }}
              onDisablePin={async () => {
                const res = await vaultClient.disablePin();
                if (res.ok) {
                  commitState(res.data);
                  return { ok: true };
                }
                return { ok: false, error: res.error };
              }}
              onSync={handleSync}
              onCreateFolder={async (name) => {
                const res = await vaultClient.createFolder(name);
                if (res.ok) {
                  setState(res.data);
                  showToast(`${L('已创建加密文件夹', 'Folder created')}: ${name}`);
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onRenameFolder={async (id, name) => {
                const res = await vaultClient.renameFolder(id, name);
                if (res.ok) {
                  setState(res.data);
                  showToast(`${L('已重命名文件夹', 'Folder renamed')}: ${name}`);
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onDeleteFolder={async (id) => {
                const res = await vaultClient.deleteFolder(id);
                if (res.ok) {
                  setState(res.data);
                  showToast(L('已删除文件夹', 'Folder deleted'));
                } else {
                  showToast(res.error, 'err');
                }
              }}
              onLock={async () => {
                const res = await vaultClient.lock();
                if (res.ok) {
                  setState(res.data);
                  setSelectedItemId(null);
                  setEditing(null);
                  setShowWatchtower(false);
                  setShowDeviceRequests(false);
                }
              }}
              onLogout={async () => {
                const res = await vaultClient.logout();
                if (res.ok) {
                  setState(res.data);
                  setSelectedItemId(null);
                  setEditing(null);
                  setShowWatchtower(false);
                  setShowDeviceRequests(false);
                }
              }}
              onToast={showToast}
            />
          )}
        </React.Suspense>
      </div>

      <ConfirmDialog
        open={Boolean(discard)}
        title={L('放弃未保存的修改？', 'Discard unsaved changes?')}
        description={L('离开后将无法恢复本次修改，包括新生成的密码。', 'Leaving will discard your changes, including any newly generated password.')}
        confirmLabel={L('放弃修改', 'Discard')}
        onCancel={() => setDiscard(null)}
        onConfirm={() => { setDiscard(null); discard?.(); }}
      />
      {/* Bottom Floating Tab Bar (hidden when editing) */}
      {!editing && (
        <nav
          className="shrink-0 grid grid-cols-4 px-2 py-1.5 bg-white/95 dark:bg-[#171B24]/95 backdrop-blur-md border-t border-slate-200/80 dark:border-slate-800/90"
        >
          {(
            [
              { id: 'vault', label: L('密码库', 'Vault'), icon: KeyRound },
              { id: 'generator', label: t('generator'), icon: Dices },
              { id: 'send', label: 'Send', icon: SendIcon },
              { id: 'settings', label: t('settings'), icon: Settings },
            ] as Array<{
              id: BottomTab;
              label: string;
              icon: React.ComponentType<{ className?: string }>;
            }>
          ).map((tab) => {
            const active = !selectedItem && activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setSelectedItemId(null);
                  setShowWatchtower(false);
                  setShowDeviceRequests(false);
                  setActiveTab(tab.id);
                }}
                className={`relative flex flex-col items-center justify-center py-1 rounded-xl transition cursor-pointer ${
                  active
                    ? 'text-[#0A66FF] dark:text-blue-400'
                    : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                <tab.icon className="w-[18px] h-[18px]" />
                <span className="mt-0.5 text-[10px] font-medium">{tab.label}</span>
              </button>
            );
          })}
        </nav>
      )}
    </>
  );

  const toastOverlay = toast && (
    <div role={toast.kind === 'err' ? 'alert' : 'status'} className="pointer-events-none absolute bottom-16 inset-x-3 flex justify-center z-50 animate-fade-up">
      <div
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium shadow-lg break-words ${
          toast.kind === 'err'
            ? 'bg-rose-600 text-white'
            : 'bg-slate-900 dark:bg-white text-white dark:text-slate-900'
        }`}
      >
        {toast.kind === 'err' ? <AlertCircle className="w-4 h-4 shrink-0" /> : <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400 dark:text-emerald-600" />}
        <span>{toast.message}</span>
      </div>
    </div>
  );

  if (vaultClient.isExtension) {
    return (
      <ExtensionI18nProvider languagePref={languagePref}>
        <div className={shellClass}>
          {content}
          {toastOverlay}
        </div>
      </ExtensionI18nProvider>
    );
  }

  return (
    <ExtensionI18nProvider languagePref={languagePref}>
      <div className="min-h-screen w-full flex items-center justify-center bg-gradient-to-br from-slate-200 via-slate-100 to-blue-100 dark:from-[#0B0E14] dark:via-[#101521] dark:to-[#0F172A] p-6">
        <div className={shellClass}>
          {content}
          {toastOverlay}
        </div>
      </div>
    </ExtensionI18nProvider>
  );
}
