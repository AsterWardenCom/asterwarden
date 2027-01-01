/**
 * AsterWarden Chrome MV3 Background Service Worker
 *
 * - Enforces TRUSTED_CONTEXTS isolation on chrome.storage.session
 * - Schedules auto-lock alarm via chrome.alarms
 * - Updates per-tab matching credential badge
 * - Handles keyboard shortcuts (lock_vault, autofill_current)
 * - Strictly verifies sender.tab.url before serving any credential to content scripts
 */

import { normalizeServerKey, resolveEndpoints } from '../core/api';
import { getBaseDomain } from '../core/psl';
import {
  DesktopAccountHint,
  PopupSyncStatus,
  ServerConfig,
  TwoFactorProviderType,
  VaultStateSnapshot,
} from '../core/types';
import { RuntimeRequest, RuntimeResponse } from '../shared/messages';
import {
  detectOsFromNavigator,
  formatNativeMessagingError,
  normalizeRuntimePlatformOs,
  type ExtensionOs,
} from '../shared/platform';
import { MatchSummaryResult, StorageAdapter, VaultEngine } from './vault-engine';

const AUTO_LOCK_ALARM = 'asterwarden_auto_lock';
const CLIPBOARD_CLEAR_ALARM = 'asterwarden_clipboard_clear';
const CLIPBOARD_CLEAR_DEADLINE_KEY = 'aw_clipboard_clear_deadline_at';
const LAST_USER_ACTIVITY_KEY = 'aw_last_user_activity_at';
const LAST_DESKTOP_SYNC_KEY = 'aw_last_desktop_sync_state';
const DESKTOP_NATIVE_HOST = 'com.asterwarden.desktop';
const IMMEDIATE_LOCK_FALLBACK_MINUTES = 1;
const TRACKED_SUBFRAME_TTL_MS = 10 * 60 * 1000;

interface TrackedAutofillFrame {
  frameId: number;
  url: string;
  updatedAt: number;
}

const lastActiveAutofillFrameByTab = new Map<number, TrackedAutofillFrame>();

interface ObservedDesktopState {
  identity: string;
  status: 'logged_out' | 'locked' | 'unlocked';
}

function accountIdentityKey(
  acc: { email: string; server: ServerConfig } | null | undefined
): string {
  if (!acc?.email) return '';
  return `${normalizeServerKey(acc.server)}::${acc.email.trim().toLowerCase()}`;
}

async function getLastDesktopSync(): Promise<ObservedDesktopState | null> {
  try {
    const res = await chrome.storage.session.get(LAST_DESKTOP_SYNC_KEY);
    return (res[LAST_DESKTOP_SYNC_KEY] as ObservedDesktopState) || null;
  } catch {
    return null;
  }
}

async function setLastDesktopSync(next: ObservedDesktopState | null): Promise<void> {
  try {
    if (!next) {
      await chrome.storage.session.remove([LAST_DESKTOP_SYNC_KEY]);
    } else {
      await chrome.storage.session.set({ [LAST_DESKTOP_SYNC_KEY]: next });
    }
  } catch {
    // ignore
  }
}

let clipboardTimeoutId: ReturnType<typeof setTimeout> | null = null;
let clipboardPendingClear = false;
let activePopupPorts = 0;

async function setClipboardClearDeadline(deadlineMs: number | null): Promise<void> {
  clipboardPendingClear = deadlineMs !== null;
  try {
    if (deadlineMs === null) {
      await chrome.storage.session.remove([CLIPBOARD_CLEAR_DEADLINE_KEY]);
    } else {
      await chrome.storage.session.set({ [CLIPBOARD_CLEAR_DEADLINE_KEY]: deadlineMs });
    }
  } catch {
    // ignore
  }
}

async function hasPendingClipboardClear(): Promise<boolean> {
  if (clipboardPendingClear) return true;
  try {
    const res = await chrome.storage.session.get(CLIPBOARD_CLEAR_DEADLINE_KEY);
    const deadline = res[CLIPBOARD_CLEAR_DEADLINE_KEY];
    return typeof deadline === 'number' && deadline > 0;
  } catch {
    return false;
  }
}

async function clearClipboardViaOffscreen(): Promise<void> {
  await setClipboardClearDeadline(null);
  if (clipboardTimeoutId !== null) {
    clearTimeout(clipboardTimeoutId);
    clipboardTimeoutId = null;
  }
  await chrome.alarms.clear(CLIPBOARD_CLEAR_ALARM).catch(() => {});
  try {
    if (chrome.offscreen?.createDocument) {
      const hasDoc = chrome.offscreen.hasDocument ? await chrome.offscreen.hasDocument() : false;
      if (!hasDoc) {
        await chrome.offscreen.createDocument({
          url: 'offscreen.html',
          reasons: [chrome.offscreen.Reason.CLIPBOARD],
          justification: 'Automatically clear copied secret from clipboard after user-configured timeout',
        });
      }
      await chrome.runtime.sendMessage({ type: 'OFFSCREEN_CLEAR_CLIPBOARD' }).catch(() => {});
      await chrome.offscreen.closeDocument?.().catch(() => {});
    }
  } catch {
    // Fallback: best-effort notify popup if still open
    chrome.runtime.sendMessage({ type: 'CLEAR_CLIPBOARD_NOW' }).catch(() => {});
  }
}

async function scheduleClipboardClear(seconds: number): Promise<void> {
  if (clipboardTimeoutId !== null) {
    clearTimeout(clipboardTimeoutId);
    clipboardTimeoutId = null;
  }
  await chrome.alarms.clear(CLIPBOARD_CLEAR_ALARM).catch(() => {});
  if (seconds <= 0) {
    await setClipboardClearDeadline(null);
    return;
  }
  const deadline = Date.now() + seconds * 1000;
  await setClipboardClearDeadline(deadline);
  // Durable MV3 alarm + session deadline survives service worker suspension
  chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, { when: deadline });
  // In-memory timer handles sub-30s timeouts accurately while worker stays awake
  if (seconds <= 60) {
    clipboardTimeoutId = setTimeout(() => {
      void clearClipboardViaOffscreen();
    }, seconds * 1000);
  }
}

async function restorePendingClipboardClear(): Promise<void> {
  try {
    const res = await chrome.storage.session.get(CLIPBOARD_CLEAR_DEADLINE_KEY);
    const deadline = res[CLIPBOARD_CLEAR_DEADLINE_KEY];
    if (typeof deadline !== 'number' || deadline <= 0) return;
    clipboardPendingClear = true;
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      await clearClipboardViaOffscreen();
      return;
    }
    chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, { when: deadline });
    if (remainingMs <= 60_000 && clipboardTimeoutId === null) {
      clipboardTimeoutId = setTimeout(() => {
        void clearClipboardViaOffscreen();
      }, remainingMs);
    }
  } catch {
    // ignore
  }
}

function triggerBackgroundSync(forceFull = false): void {
  void engine
    .getState(false)
    .then((state) => {
      if (state.status !== 'unlocked' || state.account?.isDemo) return;
      if (forceFull) {
        return engine.sync(true).then((fresh) => {
          chrome.runtime
            .sendMessage({ type: 'VAULT_STATE_UPDATED', state: fresh, reason: 'sync' })
            .catch(() => {});
        });
      }
      return engine.syncIfRevisionChanged(true).then(({ changed, state: fresh }) => {
        if (changed) {
          chrome.runtime
            .sendMessage({ type: 'VAULT_STATE_UPDATED', state: fresh, reason: 'sync' })
            .catch(() => {});
        }
      });
    })
    .catch(() => {});
}

function normalizeDesktopServer(raw: unknown): ServerConfig {
  if (raw && typeof raw === 'object') {
    const obj = raw as { preset?: string; baseUrl?: string; base_url?: string };
    const p = (obj.preset || 'us').toLowerCase();
    if (p === 'eu') return { preset: 'eu' };
    if (p === 'custom') return { preset: 'custom', baseUrl: obj.baseUrl || obj.base_url || '' };
  }
  return { preset: 'us' };
}

let cachedRuntimeOs: ExtensionOs | null = null;
function resolveRuntimeOs(): Promise<ExtensionOs> {
  if (cachedRuntimeOs) return Promise.resolve(cachedRuntimeOs);
  return new Promise((resolve) => {
    if (chrome.runtime?.getPlatformInfo) {
      chrome.runtime.getPlatformInfo((info) => {
        cachedRuntimeOs = info?.os
          ? normalizeRuntimePlatformOs(info.os)
          : detectOsFromNavigator();
        resolve(cachedRuntimeOs);
      });
      return;
    }
    cachedRuntimeOs = detectOsFromNavigator();
    resolve(cachedRuntimeOs);
  });
}

function sendDesktopNative(
  payload: Record<string, unknown>,
  timeoutMs = 1200
): Promise<{ ok?: boolean; data?: Record<string, unknown>; error?: string }> {
  return new Promise((resolve) => {
    if (!chrome.runtime?.sendNativeMessage) {
      resolve({ ok: false, error: '当前浏览器不支持 Native Messaging' });
      return;
    }
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve({ ok: false, error: '桌面端响应超时' });
      }
    }, timeoutMs);
    try {
      chrome.runtime.sendNativeMessage(
        DESKTOP_NATIVE_HOST,
        { id: Date.now(), ...payload },
        (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (chrome.runtime.lastError) {
            const rawErr = chrome.runtime.lastError.message || '桌面端未连接';
            void resolveRuntimeOs().then((os) => {
              resolve({ ok: false, error: formatNativeMessagingError(rawErr, os) });
            });
            return;
          }
          resolve(resp || { ok: false, error: '桌面端无响应' });
        }
      );
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ ok: false, error: err instanceof Error ? err.message : 'Native Messaging 调用失败' });
      }
    }
  });
}

let desktopMutationDepth = 0;

async function withDesktopMutation<T>(fn: () => Promise<T>): Promise<T> {
  desktopMutationDepth += 1;
  try {
    return await fn();
  } finally {
    desktopMutationDepth = Math.max(0, desktopMutationDepth - 1);
  }
}

async function tryClaimDesktopUnlockHandoff(
  desktopHint: DesktopAccountHint,
  autoLockMinutes: number
): Promise<VaultStateSnapshot | null> {
  const claimRes = await sendDesktopNative(
    {
      action: 'claim_unlock_handoff',
      email: desktopHint.email,
      server: {
        preset: desktopHint.server.preset,
        ...(desktopHint.server.preset === 'custom' && desktopHint.server.baseUrl
          ? { baseUrl: desktopHint.server.baseUrl }
          : {}),
      },
    },
    1500
  );
  if (!claimRes.ok || !claimRes.data) return null;
  const userKeyB64 = String(claimRes.data.userKeyB64 || '');
  const v2KeyB64 = String(claimRes.data.v2KeyB64 || '');
  if (!userKeyB64 && !v2KeyB64) return null;
  const claimEmail = String(claimRes.data.email || desktopHint.email);
  const claimServer = normalizeDesktopServer(claimRes.data.server ?? desktopHint.server);
  if (
    accountIdentityKey({ email: claimEmail, server: claimServer }) !==
    accountIdentityKey(desktopHint)
  ) {
    return null;
  }
  try {
    const unlocked = await engine.unlockWithDesktopKey(claimEmail, { userKeyB64, v2KeyB64 });
    await scheduleAutoLock(autoLockMinutes);
    triggerBackgroundSync(false);
    return unlocked;
  } catch {
    return null;
  }
}

async function reconcileDesktopSync(state: VaultStateSnapshot): Promise<VaultStateSnapshot> {
  const desktopRes = await sendDesktopNative({ action: 'status' }, 900);
  if (!desktopRes.ok || !desktopRes.data?.email) {
    return state.desktopAccount ? { ...state, desktopAccount: null } : state;
  }

  const desktopServer = normalizeDesktopServer(desktopRes.data.server);
  const desktopStatus: 'logged_out' | 'locked' | 'unlocked' =
    desktopRes.data.status === 'unlocked'
      ? 'unlocked'
      : desktopRes.data.status === 'locked'
        ? 'locked'
        : 'logged_out';
  const desktopHandoffAvailable = Boolean(desktopRes.data.unlockHandoffAvailable);
  const desktopHint: DesktopAccountHint = {
    email: String(desktopRes.data.email),
    name: typeof desktopRes.data.name === 'string' ? desktopRes.data.name : undefined,
    server: desktopServer,
    status: desktopStatus,
    isV2: Boolean(desktopRes.data.isV2),
  };
  const desktopId = accountIdentityKey(desktopHint);
  let extId = accountIdentityKey(state.account);
  const prevDesktop = await getLastDesktopSync();
  const syncEnabled = state.settings.syncWithDesktop !== false;

  let nextState = state;
  if (syncEnabled && desktopId && desktopMutationDepth === 0) {
    const desktopChangedAccount = prevDesktop !== null && prevDesktop.identity !== desktopId;
    const desktopJustLocked =
      prevDesktop !== null &&
      prevDesktop.identity === desktopId &&
      prevDesktop.status === 'unlocked' &&
      desktopStatus !== 'unlocked';

    // 1. Desktop locked the active shared account -> lock Extension too
    if (desktopJustLocked && extId === desktopId && nextState.status === 'unlocked') {
      await clearAutoLockState();
      nextState = await engine.lock();
    } else if (desktopChangedAccount && extId !== desktopId) {
      // 2. Desktop explicitly switched to another account that Extension ALSO has -> follow it
      const switched = await engine.switchAccount(desktopHint.email, desktopHint.server);
      if (switched.found) {
        nextState = switched.state;
        extId = accountIdentityKey(nextState.account);
      }
    }

    // 3. Desktop armed a single-use handoff after explicit desktop unlock -> unlock shared account once
    if (
      desktopStatus === 'unlocked' &&
      desktopHandoffAvailable &&
      extId === desktopId &&
      nextState.status === 'locked'
    ) {
      const unlocked = await tryClaimDesktopUnlockHandoff(
        desktopHint,
        nextState.settings.autoLockMinutes
      );
      if (unlocked) {
        nextState = unlocked;
      }
    }
  }

  await setLastDesktopSync({ identity: desktopId, status: desktopStatus });
  return { ...nextState, desktopAccount: desktopHint };
}

/**
 * D09: Lightweight O(1) desktop sync reconciliation for idle popup polling.
 * Never loads or serializes full vault items/folders/collections unless a state transition occurs.
 */
async function reconcileDesktopSyncStatus(
  baseStatus: PopupSyncStatus
): Promise<PopupSyncStatus> {
  if (desktopMutationDepth > 0) {
    return baseStatus;
  }
  const desktopRes = await sendDesktopNative({ action: 'status' }, 900);
  if (!desktopRes.ok || !desktopRes.data?.email) {
    return { ...baseStatus, desktopAccount: null };
  }

  const desktopServer = normalizeDesktopServer(desktopRes.data.server);
  const desktopStatus: 'logged_out' | 'locked' | 'unlocked' =
    desktopRes.data.status === 'unlocked'
      ? 'unlocked'
      : desktopRes.data.status === 'locked'
        ? 'locked'
        : 'logged_out';
  const desktopHandoffAvailable = Boolean(desktopRes.data.unlockHandoffAvailable);
  const desktopHint: DesktopAccountHint = {
    email: String(desktopRes.data.email),
    name: typeof desktopRes.data.name === 'string' ? desktopRes.data.name : undefined,
    server: desktopServer,
    status: desktopStatus,
    isV2: Boolean(desktopRes.data.isV2),
  };
  const desktopId = accountIdentityKey(desktopHint);
  const prevDesktop = await getLastDesktopSync();
  const settings = await engine.getSettings();
  const syncEnabled = settings.syncWithDesktop !== false;

  let currentStatus = baseStatus;
  if (syncEnabled && desktopId && desktopMutationDepth === 0) {
    const desktopChangedAccount = prevDesktop !== null && prevDesktop.identity !== desktopId;
    const desktopJustLocked =
      prevDesktop !== null &&
      prevDesktop.identity === desktopId &&
      prevDesktop.status === 'unlocked' &&
      desktopStatus !== 'unlocked';

    if (desktopJustLocked && currentStatus.activeAccountKey === desktopId && currentStatus.status === 'unlocked') {
      await clearAutoLockState();
      await engine.lock();
      currentStatus = await engine.getPopupSyncStatus();
    } else if (desktopChangedAccount && currentStatus.activeAccountKey !== desktopId) {
      const switched = await engine.switchAccount(desktopHint.email, desktopHint.server);
      if (switched.found) {
        currentStatus = await engine.getPopupSyncStatus();
      }
    }

    if (
      desktopStatus === 'unlocked' &&
      desktopHandoffAvailable &&
      currentStatus.activeAccountKey === desktopId &&
      currentStatus.status === 'locked'
    ) {
      const unlocked = await tryClaimDesktopUnlockHandoff(
        desktopHint,
        settings.autoLockMinutes
      );
      if (unlocked) {
        currentStatus = await engine.getPopupSyncStatus();
      }
    }
  }

  await setLastDesktopSync({ identity: desktopId, status: desktopStatus });
  return { ...currentStatus, desktopAccount: desktopHint };
}

async function syncDesktopAccountState(
  email: string,
  server: ServerConfig,
  includeSessionKeys: boolean
): Promise<void> {
  const settings = await engine.getSettings();
  if (settings.syncWithDesktop === false) return;
  const keys = includeSessionKeys ? engine.exportActiveSessionKeys() : {};
  const res = await sendDesktopNative(
    {
      action: 'switch_account',
      email,
      server: {
        preset: server.preset,
        ...(server.preset === 'custom' && server.baseUrl ? { baseUrl: server.baseUrl } : {}),
      },
      ...(keys.userKeyB64 ? { userKeyB64: keys.userKeyB64 } : {}),
      ...(keys.v2KeyB64 ? { v2KeyB64: keys.v2KeyB64 } : {}),
    },
    1000
  );
  if (res.ok && res.data?.found) {
    await setLastDesktopSync({
      identity: accountIdentityKey({ email, server }),
      status: res.data.unlocked ? 'unlocked' : 'locked',
    });
  }
}

async function syncDesktopLockIfMatching(
  account: { email: string; server: ServerConfig } | null
): Promise<void> {
  const settings = await engine.getSettings();
  if (settings.syncWithDesktop === false || !account) return;
  const statusRes = await sendDesktopNative({ action: 'status' }, 800);
  if (!statusRes.ok || !statusRes.data?.email) return;
  const desktopServer = normalizeDesktopServer(statusRes.data.server);
  const desktopId = accountIdentityKey({
    email: String(statusRes.data.email),
    server: desktopServer,
  });
  if (desktopId === accountIdentityKey(account)) {
    await sendDesktopNative({ action: 'lock' }, 1000);
    await setLastDesktopSync({ identity: desktopId, status: 'locked' });
  }
}

interface PendingWebAuthnSession {
  tabId: number;
  server: ServerConfig;
  email: string;
  masterPassword: string;
  remember: boolean;
  expectedOrigin: string;
  createdAt: number;
}

// RAM-only pending WebAuthn 2FA sessions (strictly bound to tabId + origin, auto-purged on close/finish/TTL)
const pendingWebAuthnSessions = new Map<string, PendingWebAuthnSession>();

function cleanupExpiredWebAuthnSessions(): void {
  const now = Date.now();
  for (const [id, sess] of pendingWebAuthnSessions.entries()) {
    if (now - sess.createdAt > 5 * 60_000) {
      pendingWebAuthnSessions.delete(id);
    }
  }
}

/**
 * MAIN-world WebAuthn invoker injected alongside the isolated bridge.
 * Executes `navigator.credentials.get()` in the page's genuine MAIN world on the Relying Party origin.
 * Never receives Master Password or any secret — only public WebAuthn challenge parameters.
 */
function installMainWorldWebAuthnInvoker(nonce: string, serverOrigin: string): void {
  const key = '__asterWardenWebAuthnInvoker_' + nonce;
  if ((window as unknown as Record<string, unknown>)[key]) return;
  (window as unknown as Record<string, unknown>)[key] = true;

  const b64UrlToBytes = (input: unknown): Uint8Array => {
    if (input instanceof Uint8Array) return input;
    if (Array.isArray(input)) return new Uint8Array(input as number[]);
    let b64 = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4;
    if (pad === 2) b64 += '==';
    else if (pad === 3) b64 += '=';
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  const bytesToB64Url = (input: ArrayBuffer | Uint8Array): string => {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };

  window.addEventListener('message', async (ev) => {
    if (ev.source !== window || ev.origin !== serverOrigin) return;
    const msg = ev.data;
    if (!msg || msg.type !== 'AW_MAIN_WEBAUTHN_GET' || msg.nonce !== nonce) return;

    try {
      const raw = msg.rawChallenge as Record<string, unknown>;
      const pureMode = Boolean(msg.pureMode);
      const payload: Record<string, unknown> =
        typeof raw.data === 'string'
          ? JSON.parse(raw.data)
          : raw.publicKey && typeof raw.publicKey === 'object'
            ? (raw.publicKey as Record<string, unknown>)
            : raw;

      const challenge = b64UrlToBytes(payload.challenge);
      const rawCreds = Array.isArray(payload.allowCredentials) ? payload.allowCredentials : [];
      const allowCredentials: PublicKeyCredentialDescriptor[] = rawCreds.map((item) => {
        const c = item as Record<string, unknown>;
        const desc: PublicKeyCredentialDescriptor = {
          type: (c.type as PublicKeyCredentialType) || 'public-key',
          id: b64UrlToBytes(c.id).buffer as ArrayBuffer,
        };
        if (!pureMode && Array.isArray(c.transports) && c.transports.length > 0) {
          desc.transports = (c.transports as unknown[]).filter(
            (t): t is AuthenticatorTransport => typeof t === 'string' && t.length > 0
          );
        }
        return desc;
      });

      const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: challenge.buffer as ArrayBuffer,
        allowCredentials,
        timeout: Math.max(typeof payload.timeout === 'number' ? payload.timeout : 0, 180000),
      };
      if (typeof payload.rpId === 'string' && payload.rpId.length > 0) {
        publicKey.rpId = payload.rpId;
      }

      // Vaultwarden defaults to `discouraged`, which triggers Windows 11 + Phone Passkey errors.
      // Upgrading to `preferred` in Pure Passkey Mode satisfies Windows/Phone while remaining accepted by Vaultwarden.
      if (pureMode) {
        publicKey.userVerification =
          payload.userVerification === 'required' ? 'required' : 'preferred';
      } else if (
        payload.userVerification === 'required' ||
        payload.userVerification === 'preferred' ||
        payload.userVerification === 'discouraged'
      ) {
        publicKey.userVerification = payload.userVerification;
      }

      if (!pureMode && payload.extensions && typeof payload.extensions === 'object') {
        const clean: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(payload.extensions as Record<string, unknown>)) {
          if (v !== null && v !== undefined && v !== '') clean[k] = v;
        }
        if (Object.keys(clean).length > 0) {
          publicKey.extensions = clean as AuthenticationExtensionsClientInputs;
        }
      }

      const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!cred) throw new Error('未收到 Passkey 凭据响应');

      const resp = cred.response as AuthenticatorAssertionResponse;
      const respObj: Record<string, unknown> = {
        authenticatorData: bytesToB64Url(resp.authenticatorData),
        clientDataJson: bytesToB64Url(resp.clientDataJSON),
        signature: bytesToB64Url(resp.signature),
      };
      if (resp.userHandle && resp.userHandle.byteLength > 0) {
        respObj.userHandle = bytesToB64Url(resp.userHandle);
      }

      const assertionJson = JSON.stringify({
        id: cred.id,
        rawId: bytesToB64Url(cred.rawId),
        type: cred.type || 'public-key',
        extensions: cred.getClientExtensionResults?.() ?? {},
        response: respObj,
      });

      window.postMessage(
        { type: 'AW_MAIN_WEBAUTHN_RESULT', nonce, ok: true, assertionJson },
        serverOrigin
      );
    } catch (err) {
      const name = err instanceof Error ? err.name : 'Error';
      const message = err instanceof Error ? err.message : String(err);
      window.postMessage(
        { type: 'AW_MAIN_WEBAUTHN_RESULT', nonce, ok: false, name, message },
        serverOrigin
      );
    }
  });
}

/**
 * Self-contained 1Password-style WebAuthn verification card injected into the temporary
 * server-origin tab (`/webauthn-connector.html` on the user's configured server).
 */
function mountAsterWardenWebAuthnBridge(
  sessionId: string,
  nonce: string,
  email: string,
  serverOrigin: string,
  rawChallenge: Record<string, unknown>
): void {
  const existing = document.getElementById('asterwarden-webauthn-root');
  if (existing) existing.remove();

  try {
    window.postMessage('stop', serverOrigin);
  } catch {
    // ignore
  }

  let submitted = false;

  const esc = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  const payloadObj =
    typeof rawChallenge.data === 'string'
      ? JSON.parse(rawChallenge.data)
      : rawChallenge.publicKey && typeof rawChallenge.publicKey === 'object'
        ? (rawChallenge.publicKey as Record<string, unknown>)
        : rawChallenge;
  const credCount = Array.isArray(payloadObj.allowCredentials)
    ? payloadObj.allowCredentials.length
    : 0;
  const rpIdDisplay = String(payloadObj.rpId || new URL(serverOrigin).hostname);

  const host = document.createElement('div');
  host.id = 'asterwarden-webauthn-root';
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;';
  const shadow = host.attachShadow({ mode: 'closed' });
  const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

  shadow.innerHTML = `
    <style>
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
      .wrap {
        width: 100vw; height: 100vh;
        display: flex; align-items: center; justify-content: center; padding: 20px;
        background: ${isDark ? '#12151C' : '#F4F6FA'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
      }
      .card {
        width: 100%; max-width: 400px; padding: 28px 24px; border-radius: 22px;
        background: ${isDark ? '#1A1F2B' : '#FFFFFF'};
        border: 1px solid ${isDark ? '#2B3242' : '#E2E8F0'};
        box-shadow: 0 20px 50px rgba(15, 23, 42, ${isDark ? '0.45' : '0.12'});
        text-align: center;
      }
      .logo {
        width: 54px; height: 54px; margin: 0 auto; border-radius: 16px;
        background: linear-gradient(135deg, #288BFF, #0A58E5);
        display: flex; align-items: center; justify-content: center;
        box-shadow: 0 8px 20px rgba(10, 102, 255, 0.28);
      }
      h1 { margin: 16px 0 4px; font-size: 18px; font-weight: 700; }
      .sub { font-size: 12px; color: ${isDark ? '#94A3B8' : '#64748B'}; word-break: break-all; }
      .pill {
        display: inline-block; margin-top: 10px; padding: 4px 10px; border-radius: 999px;
        font-size: 11px; font-weight: 600;
        background: ${isDark ? '#242B3A' : '#EFF6FF'};
        color: ${isDark ? '#93C5FD' : '#1D4ED8'};
      }
      .meta {
        margin-top: 8px; font-size: 11px; color: ${isDark ? '#64748B' : '#94A3B8'};
      }
      .btn {
        margin-top: 20px; width: 100%; padding: 12px 16px; border: none; border-radius: 12px;
        background: #0A66FF; color: #FFFFFF; font-size: 14px; font-weight: 600;
        cursor: pointer; transition: background 140ms ease, transform 100ms ease;
        box-shadow: 0 4px 14px rgba(10, 102, 255, 0.28);
      }
      .btn:hover { background: #0052D6; }
      .btn:active { transform: scale(0.99); }
      .btn:disabled { opacity: 0.6; cursor: wait; }
      .legacy-btn {
        margin-top: 10px; background: transparent; border: none;
        color: ${isDark ? '#94A3B8' : '#64748B'}; font-size: 11px; cursor: pointer;
        text-decoration: underline; text-underline-offset: 2px;
      }
      .legacy-btn:hover { color: #0A66FF; }
      .status {
        margin-top: 14px; padding: 10px 12px; border-radius: 11px;
        font-size: 12px; line-height: 1.5; display: none; text-align: left; word-break: break-word;
      }
      .status.info { display: block; background: ${isDark ? 'rgba(59,130,246,0.14)' : '#EFF6FF'}; color: ${isDark ? '#93C5FD' : '#1D4ED8'}; }
      .status.ok { display: block; background: ${isDark ? 'rgba(16,185,129,0.14)' : '#ECFDF5'}; color: ${isDark ? '#6EE7B7' : '#047857'}; }
      .status.err { display: block; background: ${isDark ? 'rgba(244,63,94,0.14)' : '#FFF1F2'}; color: ${isDark ? '#FDA4AF' : '#BE123C'}; }
      .foot { margin-top: 14px; font-size: 11px; color: ${isDark ? '#64748B' : '#94A3B8'}; }
    </style>
    <div class="wrap">
      <div class="card">
        <div class="logo">
          <svg width="30" height="30" viewBox="0 0 64 64" fill="none">
            <circle cx="32" cy="32" r="16.5" stroke="white" stroke-width="5"/>
            <path d="M32 20.5L35 29L43.5 32L35 35L32 43.5L29 35L20.5 32L29 29L32 20.5Z" fill="white"/>
          </svg>
        </div>
        <h1>Passkey / 安全密钥验证</h1>
        <div class="sub">${esc(email)}</div>
        <div class="pill">${esc(serverOrigin)}</div>
        <div class="meta">RP ID: ${esc(rpIdDisplay)} · 已绑定密钥数: ${credCount}</div>
        <button id="aw-pure-btn" class="btn" type="button">使用 Passkey / 安全密钥验证</button>
        <div>
          <button id="aw-legacy-btn" class="legacy-btn" type="button">使用旧版 U2F / 服务端原始参数模式</button>
        </div>
        <div id="aw-status" class="status"></div>
        <div class="foot">在页面主上下文执行 WebAuthn 签名 · 主密码永不暴露给网页</div>
      </div>
    </div>
  `;

  const mainBtn = shadow.getElementById('aw-pure-btn') as HTMLButtonElement;
  const statusEl = shadow.getElementById('aw-status') as HTMLDivElement;

  const setStatus = (kind: 'info' | 'ok' | 'err', msg: string) => {
    statusEl.className = `status ${kind}`;
    statusEl.textContent = msg;
  };

  const submitAssertion = (assertionJson: string) => {
    if (submitted) return;
    submitted = true;
    mainBtn.disabled = true;
    mainBtn.textContent = '正在解密并同步密码库...';
    setStatus('info', 'Passkey 签名已通过，正在向服务器交换令牌并本地解密密码库...');

    chrome.runtime.sendMessage(
      {
        type: 'WEBAUTHN_2FA_SUBMIT',
        payload: { sessionId, assertionJson },
      },
      (res: { ok?: boolean; error?: string }) => {
        if (res?.ok) {
          mainBtn.textContent = '验证成功 ✓';
          setStatus('ok', '✅ 验证成功！Aster Warden 密码库已解锁并同步，标签页即将自动关闭。');
        } else {
          submitted = false;
          mainBtn.disabled = false;
          mainBtn.textContent = '重新验证 Passkey';
          setStatus('err', res?.error || '服务器校验失败，请返回插件重新点击登录以刷新挑战。');
        }
      }
    );
  };

  window.addEventListener('message', (ev) => {
    if (ev.source !== window || ev.origin !== serverOrigin) return;
    const msg = ev.data;
    if (!msg || msg.type !== 'AW_MAIN_WEBAUTHN_RESULT' || msg.nonce !== nonce) return;

    if (msg.ok && typeof msg.assertionJson === 'string') {
      submitAssertion(msg.assertionJson);
    } else {
      mainBtn.disabled = false;
      mainBtn.textContent = '使用 Passkey / 安全密钥验证';
      setStatus(
        'err',
        `系统验证未通过 (${msg.name || 'Error'})：${msg.message || '未知错误'}。若使用手机扫码，请确认电脑与手机均已开启蓝牙并处于近距离，或尝试点击下方切换模式。`
      );
    }
  });

  const triggerMainWorld = (pureMode: boolean) => {
    mainBtn.disabled = true;
    mainBtn.textContent = '等待 Passkey / 安全密钥响应...';
    setStatus(
      'info',
      pureMode
        ? '已使用纯净 Passkey 模式 (uv=preferred, 无 appid)，请在弹出的系统对话框中完成确认...'
        : '已使用服务端原始参数模式，请在弹出的系统对话框中完成确认...'
    );
    window.postMessage(
      { type: 'AW_MAIN_WEBAUTHN_GET', nonce, rawChallenge, pureMode },
      serverOrigin
    );
  };

  mainBtn.addEventListener('click', () => triggerMainWorld(true));
  shadow.getElementById('aw-legacy-btn')?.addEventListener('click', () => triggerMainWorld(false));
  document.documentElement.appendChild(host);
}

// Restrict chrome.storage.session so content scripts can NEVER access the decrypted UserKey
if (typeof chrome !== 'undefined' && chrome.storage?.session?.setAccessLevel) {
  chrome.storage.session
    .setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    .catch(() => {});
}

async function scheduleAutoLock(minutes: number): Promise<void> {
  await chrome.alarms.clear(AUTO_LOCK_ALARM);
  if (minutes > 0) {
    chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: minutes });
  } else if (minutes === -1) {
    // Fallback alarm ensures unlocks from content scripts (no popup port) cannot remain unlocked forever
    chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: IMMEDIATE_LOCK_FALLBACK_MINUTES });
  }
}

async function recordUserActivity(minutes: number): Promise<void> {
  await chrome.storage.session.set({ [LAST_USER_ACTIVITY_KEY]: Date.now() }).catch(() => {});
  await scheduleAutoLock(minutes);
}

async function clearAutoLockState(): Promise<void> {
  await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
  await chrome.storage.session.remove(LAST_USER_ACTIVITY_KEY).catch(() => {});
}

async function handleAutoLockAlarm(): Promise<void> {
  try {
    const state = await engine.getState(false);
    if (state.status !== 'unlocked') {
      await clearAutoLockState();
      return;
    }
    const minutes = state.settings.autoLockMinutes;
    if (minutes === 0) {
      await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
      return;
    }
    if (minutes === -1) {
      if (activePopupPorts > 0) {
        await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
        chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: IMMEDIATE_LOCK_FALLBACK_MINUTES });
        return;
      }
    } else if (minutes < 0) {
      await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
      return;
    }
    const windowMs = (minutes === -1 ? IMMEDIATE_LOCK_FALLBACK_MINUTES : minutes) * 60_000;
    const res = await chrome.storage.session
      .get(LAST_USER_ACTIVITY_KEY)
      .catch(() => ({} as Record<string, unknown>));
    const lastActivity =
      typeof res[LAST_USER_ACTIVITY_KEY] === 'number' ? res[LAST_USER_ACTIVITY_KEY] : 0;
    const elapsed = lastActivity > 0 ? Date.now() - lastActivity : Infinity;

    // Double-check whether real user activity occurred within the auto-lock window;
    // allow a 1s tolerance for chrome.alarms firing slightly early, otherwise lock immediately.
    if (lastActivity > 0 && elapsed + 1000 < windowMs) {
      await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
      chrome.alarms.create(AUTO_LOCK_ALARM, { when: lastActivity + windowMs });
      return;
    }

    if (await hasPendingClipboardClear()) {
      void clearClipboardViaOffscreen();
    }
    await clearAutoLockState();
    await engine.lock();
  } catch {
    if (await hasPendingClipboardClear()) {
      void clearClipboardViaOffscreen();
    }
    await clearAutoLockState();
    await engine.lock().catch(() => {});
  }
}

const UNLOCKED_ACTION_ICONS = {
  16: 'icons/icon-16.png',
  32: 'icons/icon-32.png',
  48: 'icons/icon-48.png',
  128: 'icons/icon-128.png',
};

const LOCKED_ACTION_ICONS = {
  16: 'icons/icon-16-locked.png',
  32: 'icons/icon-32-locked.png',
  48: 'icons/icon-48-locked.png',
  128: 'icons/icon-128-locked.png',
};

async function applyBadgeForTab(tabId: number, summary: MatchSummaryResult): Promise<void> {
  try {
    const { status, matches, settings } = summary;
    const isLocked = status === 'locked';
    await chrome.action.setIcon({ tabId, path: isLocked ? LOCKED_ACTION_ICONS : UNLOCKED_ACTION_ICONS });
    if (status !== 'unlocked' || !settings.showBadgeCount) {
      await chrome.action.setBadgeText({ tabId, text: '' });
      return;
    }
    if (matches.length > 0) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#0A66FF' });
      await chrome.action.setBadgeTextColor?.({ tabId, color: '#FFFFFF' });
      await chrome.action.setBadgeText({ tabId, text: String(matches.length) });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab may have closed
  }
}

async function updateBadgeForTab(tabId: number, url?: string): Promise<void> {
  try {
    const summary = await engine.getMatchSummariesForUrl(url ?? '');
    await applyBadgeForTab(tabId, summary);
  } catch {
    // Tab may have closed
  }
}

async function refreshActiveTabBadge(): Promise<void> {
  try {
    const st = await engine.getState(false);
    await chrome.action.setIcon({ path: st.status === 'locked' ? LOCKED_ACTION_ICONS : UNLOCKED_ACTION_ICONS });
    if (st.status !== 'unlocked' || !st.settings.showBadgeCount) {
      await chrome.action.setBadgeText({ text: '' }).catch(() => {});
    }
    // Active-tab-first: only update visible active tabs; inactive tabs refresh on chrome.tabs.onActivated / onUpdated
    const tabs = await chrome.tabs.query({ active: true });
    const lookupsByUrl = new Map<string, Promise<MatchSummaryResult>>();
    await Promise.all(
      tabs.map(async (tab) => {
        if (!tab.id) return;
        const exactUrl = tab.url ?? '';
        let pending = lookupsByUrl.get(exactUrl);
        if (!pending) {
          pending = engine.getMatchSummariesForUrl(exactUrl);
          lookupsByUrl.set(exactUrl, pending);
        }
        const summary = await pending;
        await applyBadgeForTab(tab.id, summary);
      })
    );
  } catch {
    // Ignore when no active window
  }
}

const chromeStorageAdapter: StorageAdapter = {
  async localGet<T>(key: string): Promise<T | undefined> {
    const res = await chrome.storage.local.get(key);
    return res[key] as T | undefined;
  },
  async localSet(key: string, value: unknown): Promise<void> {
    await chrome.storage.local.set({ [key]: value });
  },
  async localRemove(keys: string[]): Promise<void> {
    await chrome.storage.local.remove(keys);
  },
  async sessionGet<T>(key: string): Promise<T | undefined> {
    const res = await chrome.storage.session.get(key);
    return res[key] as T | undefined;
  },
  async sessionSet(key: string, value: unknown): Promise<void> {
    await chrome.storage.session.set({ [key]: value });
  },
  async sessionRemove(keys: string[]): Promise<void> {
    await chrome.storage.session.remove(keys);
  },
  onLockStateChange() {
    refreshActiveTabBadge();
    chrome.runtime
      .sendMessage({
        type: 'VAULT_STATE_VERSION_CHANGED',
        stateVersion: engine.getStateVersion(),
      })
      .catch(() => {});
  },
  onActivity(autoLockMinutes: number) {
    void recordUserActivity(autoLockMinutes);
  },
};

const engine = new VaultEngine(chromeStorageAdapter);
const SYNC_ALARM = 'aw-session-sync';
if (typeof chrome !== 'undefined' && chrome.runtime?.id) {
  void chrome.alarms?.get(SYNC_ALARM).then(alarm => {
    if (!alarm) chrome.alarms.create(SYNC_ALARM, { periodInMinutes: 1 });
  });
  void restorePendingClipboardClear();

  chrome.runtime.onConnect?.addListener(port => {
    if (port.name !== 'vault-popup' || !port.sender?.url?.startsWith(chrome.runtime.getURL('popup.html'))) return;
    activePopupPorts += 1;
    port.onDisconnect.addListener(() => {
      activePopupPorts = Math.max(0, activePopupPorts - 1);
      if (activePopupPorts === 0) {
        void engine.getSettings().then(async settings => {
          if (settings.autoLockMinutes === -1) {
            if (await hasPendingClipboardClear()) void clearClipboardViaOffscreen();
            await clearAutoLockState();
            return engine.lock();
          }
        });
      }
    });
  });

  chrome.idle?.onStateChanged?.addListener((newState) => {
    if (newState === 'locked') {
      void engine.getSettings().then(async (settings) => {
        if (settings.autoLockMinutes !== 0) {
          if (await hasPendingClipboardClear()) void clearClipboardViaOffscreen();
          await clearAutoLockState();
          await engine.lock();
        }
      });
    }
  });

  // Auto-lock, periodic sync & clipboard auto-clear alarm triggers
  chrome.alarms?.onAlarm.addListener((alarm) => {
    if (alarm.name === SYNC_ALARM) {
      triggerBackgroundSync();
    }
    if (alarm.name === AUTO_LOCK_ALARM) {
      void handleAutoLockAlarm();
    }
    if (alarm.name === CLIPBOARD_CLEAR_ALARM) {
      void clearClipboardViaOffscreen();
    }
  });

  // Keep tab badge fresh
  chrome.tabs?.onActivated.addListener(async ({ tabId }) => {
    try {
      const tab = await chrome.tabs.get(tabId);
      await updateBadgeForTab(tabId, tab.url);
    } catch {
      // Ignore
    }
  });

  chrome.tabs?.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.url) {
      lastActiveAutofillFrameByTab.delete(tabId);
    }
    if (changeInfo.url || changeInfo.status === 'complete') {
      updateBadgeForTab(tabId, tab.url);
    }
  });

  chrome.tabs?.onRemoved.addListener((tabId) => {
    lastActiveAutofillFrameByTab.delete(tabId);
    for (const [id, sess] of pendingWebAuthnSessions.entries()) {
      if (sess.tabId === tabId) {
        pendingWebAuthnSessions.delete(id);
      }
    }
  });

  // Global keyboard commands
  chrome.commands?.onCommand.addListener(async (command) => {
    if (command === 'lock_vault') {
      await clearAutoLockState();
      await engine.lock();
      return;
    }
    if (command === 'autofill_current') {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || !tab.url) return;
      const target = await resolveActiveTabAutofillTarget(tab.id, tab.url);
      if (!target) return;
      const { status, matches } = await engine.getMatchSummariesForUrl(target.url);
      if (status === 'unlocked' && matches.length > 0) {
        const payload = await engine.getFillPayloadForUrl(matches[0].id, target.url, false);
        await sendAutofillMessageToTab(tab.id, tab.url, matches[0].id, {
          type: 'PERFORM_AUTOFILL',
          payload,
        });
      }
    }
  });
}

function isAllowedWebFrameUrl(url: string | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:') return true;
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function isSameSiteUrl(a: string | undefined, b: string | undefined): boolean {
  if (!a || !b) return false;
  try {
    const hostA = new URL(a).hostname.toLowerCase();
    const hostB = new URL(b).hostname.toLowerCase();
    if (hostA === hostB) return true;
    const baseA = getBaseDomain(hostA);
    const baseB = getBaseDomain(hostB);
    return Boolean(baseA && baseB && baseA === baseB);
  } catch {
    return false;
  }
}

function isHostBlocked(url: string, blockedDomains: string[]): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return blockedDomains.some(
      (d) => host === d.toLowerCase() || host.endsWith(`.${d.toLowerCase()}`)
    );
  } catch {
    return false;
  }
}

function isSameOriginUrl(url: string | undefined, expectedOrigin: string): boolean {
  if (!url) return false;
  try {
    return new URL(url).origin === expectedOrigin;
  } catch {
    return false;
  }
}

function isValidContentSender(sender: chrome.runtime.MessageSender): boolean {
  const pageUrl = sender.tab?.url;
  const frameUrl = sender.url;
  if (
    sender.id !== chrome.runtime.id ||
    !pageUrl ||
    !frameUrl ||
    sender.frameId !== 0 ||
    sender.origin === 'null'
  ) {
    return false;
  }
  if (!isAllowedWebFrameUrl(pageUrl) || !isAllowedWebFrameUrl(frameUrl)) {
    return false;
  }
  try {
    return new URL(frameUrl).origin === new URL(pageUrl).origin;
  } catch {
    return false;
  }
}

/**
 * Hardened sender validation for autofill content scripts running in `all_frames: true`.
 * - Top-frame senders MUST match `sender.url === sender.tab.url`
 * - Subframe senders MUST have a valid `https:` (or localhost) `sender.url` and non-opaque origin,
 *   and callers MUST always scope credentials strictly to `sender.url` (never `sender.tab.url`)!
 */
function isValidAutofillFrameSender(sender: chrome.runtime.MessageSender): boolean {
  const tabUrl = sender.tab?.url;
  const frameUrl = sender.url;
  if (sender.id !== chrome.runtime.id) return false;
  if (typeof sender.tab?.id !== 'number') return false;
  if (typeof sender.frameId !== 'number' || sender.frameId < 0) return false;
  if (!isAllowedWebFrameUrl(tabUrl) || !isAllowedWebFrameUrl(frameUrl)) return false;
  if (sender.origin === 'null') return false;
  if (sender.frameId === 0) {
    try {
      return new URL(frameUrl!).origin === new URL(tabUrl!).origin;
    } catch {
      return false;
    }
  }
  return true;
}

function getTrackedSubframe(tabId: number): TrackedAutofillFrame | null {
  const tracked = lastActiveAutofillFrameByTab.get(tabId);
  if (!tracked) return null;
  if (Date.now() - tracked.updatedAt > TRACKED_SUBFRAME_TTL_MS || !isAllowedWebFrameUrl(tracked.url)) {
    lastActiveAutofillFrameByTab.delete(tabId);
    return null;
  }
  return tracked;
}

async function resolveActiveTabAutofillTarget(
  tabId: number,
  tabUrl: string
): Promise<{ frameId: number; url: string } | null> {
  const tracked = getTrackedSubframe(tabId);
  if (tracked && tracked.frameId > 0) {
    const subMatches = await engine.getMatchSummariesForUrl(tracked.url);
    if (subMatches.status === 'unlocked' && subMatches.matches.length > 0) {
      return { frameId: tracked.frameId, url: tracked.url };
    }
  }
  return { frameId: 0, url: tabUrl };
}

async function sendAutofillMessageToTab(
  tabId: number,
  tabUrl: string,
  itemId: string | null,
  message: Record<string, unknown>
): Promise<boolean> {
  const tracked = getTrackedSubframe(tabId);
  // 1. If a subframe was actively focused and matches the target item or same-site tab, try it first
  if (tracked && tracked.frameId > 0) {
    let subframeAuthorized = isSameSiteUrl(tracked.url, tabUrl);
    if (!subframeAuthorized && itemId) {
      try {
        await engine.getFillPayloadForUrl(itemId, tracked.url, false);
        subframeAuthorized = true;
      } catch {
        subframeAuthorized = false;
      }
    }
    if (subframeAuthorized) {
      try {
        const subRes = (await chrome.tabs.sendMessage(tabId, message, {
          frameId: tracked.frameId,
        })) as { ok?: boolean } | undefined;
        if (subRes?.ok) return true;
      } catch {
        // fall through to top frame
      }
    }
  }

  // 2. Always try top frame (frameId: 0)
  try {
    const topRes = (await chrome.tabs.sendMessage(tabId, message, { frameId: 0 })) as
      | { ok?: boolean }
      | undefined;
    if (topRes?.ok) return true;
  } catch {
    // ignore if frame not ready
  }

  return false;
}

async function isAllowedDesktopWebAuthnOrigin(origin: string): Promise<boolean> {
  if (origin === 'https://vault.bitwarden.com' || origin === 'https://vault.bitwarden.eu') {
    return true;
  }
  cleanupExpiredWebAuthnSessions();
  for (const sess of pendingWebAuthnSessions.values()) {
    if (sess.expectedOrigin === origin) return true;
  }
  const st = await engine.getState(false);
  const servers: ServerConfig[] = [];
  if (st.account && !st.account.isDemo) {
    servers.push(st.account.server);
  }
  for (const acc of st.accounts || []) {
    servers.push(acc.server);
  }
  for (const srv of servers) {
    try {
      const ep = resolveEndpoints(srv);
      if (new URL(ep.webVault).origin === origin) {
        return true;
      }
    } catch {
      // ignore invalid custom server
    }
  }
  return false;
}

async function handleMessage(
  msg: RuntimeRequest,
  sender: chrome.runtime.MessageSender
): Promise<RuntimeResponse> {
  // Security boundary: privileged vault actions may ONLY originate from extension pages (popup), never content scripts!
  const isFromExtensionPage = !sender.tab && sender.id === chrome.runtime.id;

  try {
    switch (msg.type) {
      case 'CONTENT_GET_MATCHES': {
        if (!isValidAutofillFrameSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        // Always scope credentials to the frame's own verified URL (never leak top-tab credentials to a cross-site iframe!)
        const frameUrl = sender.url!;
        const tabUrl = sender.tab!.url!;
        if (typeof sender.tab?.id === 'number' && typeof sender.frameId === 'number') {
          if (sender.frameId > 0) {
            lastActiveAutofillFrameByTab.set(sender.tab.id, {
              frameId: sender.frameId,
              url: frameUrl,
              updatedAt: Date.now(),
            });
          } else {
            lastActiveAutofillFrameByTab.delete(sender.tab.id);
          }
        }
        const { status, matches, settings } = await engine.getMatchSummariesForUrl(frameUrl);
        const blocked = settings.blockedDomains || [];
        const isBlocked = isHostBlocked(frameUrl, blocked) || isHostBlocked(tabUrl, blocked);
        return {
          ok: true,
          data: {
            status,
            inlineAutofill: settings.inlineAutofill && !isBlocked,
            saveLoginPrompt: settings.saveLoginPrompt && !isBlocked,
            matches: isBlocked ? [] : matches,
          },
        };
      }

      case 'CONTENT_REQUEST_FILL': {
        if (!isValidAutofillFrameSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const frameUrl = sender.url!;
        const tabUrl = sender.tab!.url!;
        const settings = await engine.getSettings();
        const blocked = settings.blockedDomains || [];
        if (isHostBlocked(frameUrl, blocked) || isHostBlocked(tabUrl, blocked)) {
          return { ok: false, error: '当前域名已禁用自动填充' };
        }
        const payload = await engine.getFillPayloadForUrl(msg.payload.itemId, frameUrl, false);
        return { ok: true, data: payload };
      }

      case 'CONTENT_OPEN_POPUP': {
        if (!isValidAutofillFrameSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        if (chrome.action.openPopup) {
          await chrome.action.openPopup().catch(() => {});
        }
        return { ok: true, data: true };
      }

      case 'CONTENT_COPY_SECRET': {
        if (!isValidAutofillFrameSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const settings = await engine.getSettings();
        if (settings.clipboardClearSeconds > 0) {
          await scheduleClipboardClear(settings.clipboardClearSeconds);
        }
        return { ok: true, data: true };
      }

      case 'CONTENT_PASSKEY_QUERY': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const pageUrl = sender.tab!.url!;
        const res = await engine.queryPasskeysForSite({
          pageUrl,
          rpId: msg.payload.rpId,
          allowCredentialIds: msg.payload.allowCredentialIds,
        });
        return { ok: true, data: res };
      }

      case 'CONTENT_PASSKEY_SIGN': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const pageUrl = sender.tab!.url!;
        const signed = await engine.signPasskeyForSite({
          pageUrl,
          itemId: msg.payload.itemId,
          credentialId: msg.payload.credentialId,
          rpId: msg.payload.rpId,
          challengeB64Url: msg.payload.challengeB64Url,
          origin: msg.payload.origin,
          crossOrigin: msg.payload.crossOrigin,
        });
        return { ok: true, data: signed };
      }

      case 'CONTENT_PASSKEY_CREATE_QUERY': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const pageUrl = sender.tab!.url!;
        const res = await engine.queryPasskeyCreateCandidates({
          pageUrl,
          rpId: msg.payload.rpId,
          excludeCredentialIds: msg.payload.excludeCredentialIds,
        });
        return { ok: true, data: res };
      }

      case 'CONTENT_PASSKEY_CREATE_SAVE': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        const pageUrl = sender.tab!.url!;
        const attestation = await engine.createPasskeyForSite({
          pageUrl,
          targetItemId: msg.payload.targetItemId,
          itemName: msg.payload.itemName,
          rpId: msg.payload.rpId,
          rpName: msg.payload.rpName,
          userIdB64Url: msg.payload.userIdB64Url,
          userName: msg.payload.userName,
          userDisplayName: msg.payload.userDisplayName,
          challengeB64Url: msg.payload.challengeB64Url,
          origin: msg.payload.origin,
          crossOrigin: msg.payload.crossOrigin,
          discoverable: msg.payload.discoverable,
        });
        return { ok: true, data: attestation };
      }

      case 'CONTENT_PASSKEY_UNLOCK_DESKTOP': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：无效的内容脚本来源' };
        }
        return withDesktopMutation(async () => {
          const curState = await engine.getState(false);
          if (curState.settings.syncWithDesktop === false) {
            return { ok: false, error: '未开启桌面端同步联动，请打开 Aster Warden 插件解锁' };
          }
          const activeAcc = curState.account;
          if (!activeAcc) {
            return { ok: false, error: '插件尚未登录账号，请先打开插件登录' };
          }
          const nativeRes = await sendDesktopNative(
            {
              action: 'unlock_biometric',
              email: activeAcc.email,
              server: {
                preset: activeAcc.server.preset,
                ...(activeAcc.server.preset === 'custom' && activeAcc.server.baseUrl
                  ? { baseUrl: activeAcc.server.baseUrl }
                  : {}),
              },
              requireBiometric: true,
            },
            60_000
          );
          if (!nativeRes.ok) {
            return { ok: false, error: nativeRes.error || '桌面端生物识别解锁失败' };
          }
          const desktopEmail = String(nativeRes.data?.email || '');
          const userKeyB64 = String(nativeRes.data?.userKeyB64 || '');
          const v2KeyB64 = String(nativeRes.data?.v2KeyB64 || '');
          if (!userKeyB64 && !v2KeyB64) {
            return { ok: false, error: '桌面端未返回会话密钥' };
          }
          const desktopServer = normalizeDesktopServer(nativeRes.data?.server);
          if (
            accountIdentityKey({ email: desktopEmail, server: desktopServer }) !==
            accountIdentityKey(activeAcc)
          ) {
            return {
              ok: false,
              error: '桌面端当前账号与插件当前账号不一致，请先切换账号或打开插件解锁',
            };
          }
          await engine.unlockWithDesktopKey(activeAcc.email, { userKeyB64, v2KeyB64 });
          await setLastDesktopSync({
            identity: accountIdentityKey(activeAcc),
            status: 'unlocked',
          });
          await scheduleAutoLock(curState.settings.autoLockMinutes);
          return { ok: true, data: { unlocked: true } };
        });
      }

      case 'SAVE_CAPTURED_LOGIN': {
        // Allowed from content script ONLY when user explicitly clicked "Save" in Shadow DOM banner.
        // Strictly require valid top-frame content sender and sender.tab.url (never trust msg.payload.url).
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '安全拒绝：缺少有效的标签页来源' };
        }
        const pageUrl = sender.tab!.url!;
        await engine.saveCapturedLogin({
          url: pageUrl,
          title: msg.payload.title,
          username: msg.payload.username,
          password: msg.payload.password,
        });
        return { ok: true, data: { saved: true } };
      }

      case 'WEBAUTHN_2FA_SUBMIT': {
        cleanupExpiredWebAuthnSessions();
        const sess = pendingWebAuthnSessions.get(msg.payload.sessionId);
        if (!sess) {
          return { ok: false, error: '验证会话已过期或不存在，请重新从插件发起登录' };
        }
        // Strict origin & tab verification so no other page can hijack the session
        if (
          !isValidContentSender(sender) ||
          sender.tab?.id !== sess.tabId ||
          !isSameOriginUrl(sender.tab?.url, sess.expectedOrigin)
        ) {
          return { ok: false, error: '安全拦截：WebAuthn 响应来源不匹配' };
        }

        // Consume session atomically BEFORE async login call to prevent concurrent replay
        pendingWebAuthnSessions.delete(msg.payload.sessionId);

        const loginRes = await engine.login({
          server: sess.server,
          email: sess.email,
          masterPassword: sess.masterPassword,
          twoFactor: {
            provider: TwoFactorProviderType.WebAuthn,
            token: msg.payload.assertionJson,
            remember: sess.remember,
          },
        });

        if (!loginRes.ok) {
          return { ok: false, error: '服务器仍要求额外验证，请重试' };
        }

        if (loginRes.state.account) {
          await withDesktopMutation(() =>
            syncDesktopAccountState(
              loginRes.state.account!.email,
              loginRes.state.account!.server,
              true
            )
          );
        }

        // Notify any open AsterWarden popup immediately so it transitions straight into the unlocked vault
        chrome.runtime
          .sendMessage({ type: 'VAULT_STATE_UPDATED', state: loginRes.state, reason: 'webauthn' })
          .catch(() => {});

        setTimeout(() => {
          chrome.tabs.remove(sess.tabId).catch(() => {});
        }, 800);
        return { ok: true, data: { unlocked: true } };
      }

      case 'DESKTOP_WEBAUTHN_RELAY': {
        if (!isValidContentSender(sender)) {
          return { ok: false, error: '非法来源：仅允许扩展顶层页面回传' };
        }
        const senderUrl = sender.tab!.url!;
        let parsedSender: URL;
        try {
          parsedSender = new URL(senderUrl);
        } catch {
          return { ok: false, error: '非法来源：无效的页面地址' };
        }
        if (parsedSender.pathname !== '/webauthn-connector.html') {
          return { ok: false, error: '非法来源：仅允许在 webauthn-connector.html 页面回传' };
        }
        if (!(await isAllowedDesktopWebAuthnOrigin(parsedSender.origin))) {
          return { ok: false, error: '非法来源：未受信任的 WebAuthn 连接源' };
        }
        const { port, nonce, action, assertionJson, reason } = msg.payload;
        if (!Number.isInteger(port) || port < 1024 || port > 65535 || !/^[a-f0-9]{32,128}$/i.test(nonce)) {
          return { ok: false, error: '无效的本地回调参数' };
        }
        const endpoint = action === 'cancel' ? 'cancel' : 'complete';
        try {
          const res = await fetch(
            `http://127.0.0.1:${port}/${endpoint}?nonce=${encodeURIComponent(nonce)}`,
            {
              method: 'POST',
              redirect: 'error',
              headers: { 'Content-Type': 'application/json' },
              body: action === 'cancel' ? JSON.stringify({ reason: reason || 'cancelled' }) : assertionJson || '',
            }
          );
          if (!res.ok) {
            return { ok: false, error: '桌面端未接受回调（可能已取消或超时）' };
          }
          return { ok: true, data: true };
        } catch {
          return { ok: false, error: '桌面端回调连接失败' };
        }
      }

      default:
        break;
    }

    if (!isFromExtensionPage) {
      return { ok: false, error: '安全拒绝：页面脚本无权访问此接口' };
    }

    switch (msg.type) {
      case 'GET_STATE': {
        const baseState = await engine.getState(true);
        const synced = await reconcileDesktopSync(baseState);
        return { ok: true, data: synced };
      }

      case 'GET_POPUP_SYNC_STATUS': {
        // D09: O(1) lightweight non-activity-extending poll (never serializes items/folders/collections)
        const baseStatus = await engine.getPopupSyncStatus();
        const syncedStatus = await reconcileDesktopSyncStatus(baseStatus);
        return { ok: true, data: syncedStatus };
      }

      case 'POLL_DESKTOP_SYNC': {
        // Non-activity-extending poll so keeping the popup open never breaks auto-lock!
        const baseState = await engine.getState(false);
        if (desktopMutationDepth > 0) {
          return { ok: true, data: baseState };
        }
        const synced = await reconcileDesktopSync(baseState);
        return { ok: true, data: synced };
      }

      case 'GET_ITEM_DETAIL':
        return { ok: true, data: await engine.getItemDetail(msg.payload.itemId) };

      case 'AUTHORIZE_ITEM_REPROMPT':
        return {
          ok: true,
          data: await engine.authorizeItemReprompt(
            msg.payload.itemId,
            msg.payload.masterPassword
          ),
        };

      case 'DISMISS_UNCONFIRMED_OP':
        return { ok: true, data: await engine.dismissUnconfirmedOp(msg.payload.opId) };

      case 'SEND_EMAIL_2FA': {
        await engine.sendEmail2fa(msg.payload);
        return { ok: true, data: true };
      }

      case 'START_WEBAUTHN_2FA': {
        cleanupExpiredWebAuthnSessions();
        const endpoints = resolveEndpoints(msg.payload.server);
        const expectedOrigin = new URL(endpoints.webVault).origin;
        const sessionId = crypto.randomUUID();
        const nonce = crypto.randomUUID();

        // Open a normal active browser tab on the user's configured server origin
        // (avoids Windows Security HWND focus quirks on `type: 'popup'` windows)
        const helperUrl = `${endpoints.webVault}/webauthn-connector.html`;
        const createdTab = await chrome.tabs.create({
          url: helperUrl,
          active: true,
        });

        const tabId = createdTab.id;
        if (!tabId) {
          throw new Error('无法创建 Passkey 验证标签页');
        }

        pendingWebAuthnSessions.set(sessionId, {
          tabId,
          server: msg.payload.server,
          email: msg.payload.email,
          masterPassword: msg.payload.masterPassword,
          remember: msg.payload.remember !== false,
          expectedOrigin,
          createdAt: Date.now(),
        });

        let injected = false;
        const doInject = async () => {
          if (injected) return;
          injected = true;
          chrome.tabs.onUpdated.removeListener(injectWhenReady);
          try {
            // 1. Inject MAIN-world WebAuthn invoker (genuine page context for Windows Security / Passkeys)
            await chrome.scripting.executeScript({
              target: { tabId },
              world: 'MAIN',
              func: installMainWorldWebAuthnInvoker,
              args: [nonce, expectedOrigin],
            });
            // 2. Inject ISOLATED-world AsterWarden UI & runtime bridge
            await chrome.scripting.executeScript({
              target: { tabId },
              func: mountAsterWardenWebAuthnBridge,
              args: [sessionId, nonce, msg.payload.email, expectedOrigin, msg.payload.challengeOptions],
            });
          } catch {
            pendingWebAuthnSessions.delete(sessionId);
          }
        };

        const injectWhenReady = (
          updatedTabId: number,
          changeInfo: chrome.tabs.TabChangeInfo,
          tab: chrome.tabs.Tab
        ) => {
          if (updatedTabId !== tabId || changeInfo.status !== 'complete') return;
          if (!isSameOriginUrl(tab.url, expectedOrigin)) return;
          doInject();
        };

        chrome.tabs.onUpdated.addListener(injectWhenReady);

        const currentTab = await chrome.tabs.get(tabId).catch(() => null);
        if (currentTab?.status === 'complete' && isSameOriginUrl(currentTab.url, expectedOrigin)) {
          doInject();
        }
        return { ok: true, data: { started: true } };
      }

      case 'LOGIN': {
        return withDesktopMutation(async () => {
          const res = await engine.login(msg.payload);
          if (!res.ok) {
            return {
              ok: false,
              error:
                res.challenge.kind === 'two_factor'
                  ? '需要两步验证 (2FA)'
                  : res.challenge.message,
              challenge: res.challenge,
            };
          }
          if (res.state.account) {
            await syncDesktopAccountState(
              res.state.account.email,
              res.state.account.server,
              true
            );
          }
          return { ok: true, data: res.state };
        });
      }

      case 'UNLOCK': {
        return withDesktopMutation(async () => {
          const unlocked = await engine.unlock(msg.payload.masterPassword);
          if (unlocked.account) {
            await syncDesktopAccountState(unlocked.account.email, unlocked.account.server, true);
          }
          triggerBackgroundSync(true);
          return { ok: true, data: unlocked };
        });
      }

      case 'UNLOCK_PIN': {
        return withDesktopMutation(async () => {
          const unlocked = await engine.unlockWithPin(msg.payload.pin);
          if (unlocked.account) {
            await syncDesktopAccountState(unlocked.account.email, unlocked.account.server, true);
          }
          triggerBackgroundSync(true);
          return { ok: true, data: unlocked };
        });
      }

      case 'ENABLE_PIN': {
        return { ok: true, data: await engine.enablePin(msg.payload.pin) };
      }

      case 'DISABLE_PIN': {
        return { ok: true, data: await engine.disablePin() };
      }

      case 'UNLOCK_WITH_DESKTOP': {
        return withDesktopMutation(async () => {
          const curState = await engine.getState(false);
          const targetAcc = curState.account;
          const nativeRes = await sendDesktopNative(
            {
              action: 'unlock_biometric',
              ...(targetAcc
                ? {
                    email: targetAcc.email,
                    server: {
                      preset: targetAcc.server.preset,
                      ...(targetAcc.server.preset === 'custom' && targetAcc.server.baseUrl
                        ? { baseUrl: targetAcc.server.baseUrl }
                        : {}),
                    },
                  }
                : {}),
              requireBiometric: true,
            },
            60_000
          );
          if (!nativeRes.ok) {
            return { ok: false, error: nativeRes.error || '桌面端生物识别解锁失败' };
          }
          const desktopEmail = String(nativeRes.data?.email || '');
          const userKeyB64 = String(nativeRes.data?.userKeyB64 || '');
          const v2KeyB64 = String(nativeRes.data?.v2KeyB64 || '');
          if (!userKeyB64 && !v2KeyB64) {
            return { ok: false, error: '桌面端未返回会话密钥，请先更新并重启桌面端' };
          }
          const desktopServer = normalizeDesktopServer(nativeRes.data?.server);
          const switched = await engine.switchAccount(desktopEmail, desktopServer);
          if (!switched.found) {
            return { ok: false, error: '插件尚未添加该服务器上的对应账号，请先在插件中登录' };
          }
          const unlockedState = await engine.unlockWithDesktopKey(desktopEmail, {
            userKeyB64,
            v2KeyB64,
          });
          await setLastDesktopSync({
            identity: accountIdentityKey({ email: desktopEmail, server: desktopServer }),
            status: 'unlocked',
          });
          triggerBackgroundSync(true);
          return { ok: true, data: unlockedState };
        });
      }

      case 'AUTOFILL_CARD_OR_IDENTITY': {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id) throw new Error('无法获取当前标签页');
        const detail = await engine.getItemDetail(msg.payload.itemId);
        if (detail.requiresReprompt) {
          throw new Error('REPROMPT_REQUIRED: 该项目已启用主密码二次确认，请先验证主密码');
        }
        const item = detail.item;
        if (item.card) {
          await chrome.tabs.sendMessage(tab.id, {
            type: 'PERFORM_CARD_AUTOFILL',
            payload: { name: item.name, ...item.card },
          });
          return { ok: true, data: true };
        }
        if (item.identity) {
          await chrome.tabs.sendMessage(tab.id, {
            type: 'PERFORM_IDENTITY_AUTOFILL',
            payload: { name: item.name, ...item.identity },
          });
          return { ok: true, data: true };
        }
        throw new Error('该项目不包含银行卡或身份资料');
      }

      case 'LOCK': {
        return withDesktopMutation(async () => {
          const beforeLock = await engine.getState(false);
          await clearAutoLockState();
          if (await hasPendingClipboardClear()) void clearClipboardViaOffscreen();
          const lockedState = await engine.lock();
          await syncDesktopLockIfMatching(beforeLock.account);
          return { ok: true, data: lockedState };
        });
      }

      case 'LOGOUT':
        await clearAutoLockState();
        if (await hasPendingClipboardClear()) void clearClipboardViaOffscreen();
        return { ok: true, data: await engine.logout() };

      case 'SWITCH_ACCOUNT': {
        return withDesktopMutation(async () => {
          await clearAutoLockState();
          const switched = await engine.switchAccount(msg.payload.accountId, msg.payload.server);
          if (!switched.found) {
            return { ok: false, error: '未找到匹配的已保存账号' };
          }
          const finalState = switched.state;
          const targetAcc = finalState.account;
          if (targetAcc) {
            const settings = await engine.getSettings();
            if (settings.syncWithDesktop !== false) {
              await syncDesktopAccountState(targetAcc.email, targetAcc.server, false);
            }
          }
          return { ok: true, data: finalState };
        });
      }

      case 'SYNC':
        return { ok: true, data: await engine.sync() };

      case 'CHECK_REVISION_SYNC':
        return { ok: true, data: await engine.syncIfRevisionChanged(true) };

      case 'SAVE_ITEM':
        return {
          ok: true,
          data: await engine.saveItem(msg.payload.item, msg.payload.id, {
            expectedRevisionDate: msg.payload.expectedRevisionDate,
            expectedAccountKey: msg.payload.expectedAccountKey,
          }),
        };

      case 'SET_ARCHIVED':
        return { ok: true, data: await engine.setArchived(msg.payload.id, msg.payload.archived) };
      case 'DELETE_ITEM':
        return { ok: true, data: await engine.deleteItem(msg.payload.id) };
      case 'RESTORE_ITEM':
        return { ok: true, data: await engine.restoreItem(msg.payload.id) };

      case 'TOGGLE_FAVORITE':
        return { ok: true, data: await engine.toggleFavorite(msg.payload.id) };

      case 'UPLOAD_ATTACHMENT':
        return {
          ok: true,
          data: await engine.uploadAttachment(
            msg.payload.cipherId,
            msg.payload.fileName,
            msg.payload.fileBase64
          ),
        };

      case 'DOWNLOAD_ATTACHMENT':
        return {
          ok: true,
          data: await engine.downloadAttachment(msg.payload.cipherId, msg.payload.attachmentId),
        };

      case 'DELETE_ATTACHMENT':
        return {
          ok: true,
          data: await engine.deleteAttachment(msg.payload.cipherId, msg.payload.attachmentId),
        };

      case 'CREATE_FOLDER':
        return { ok: true, data: await engine.createFolder(msg.payload.name) };
      case 'RENAME_FOLDER':
        return { ok: true, data: await engine.renameFolder(msg.payload.id, msg.payload.name) };
      case 'DELETE_FOLDER':
        return { ok: true, data: await engine.deleteFolder(msg.payload.id) };

      case 'SHARE_ITEM_TO_ORG':
        return {
          ok: true,
          data: await engine.shareItemToOrg(
            msg.payload.itemId,
            msg.payload.organizationId,
            msg.payload.collectionIds
          ),
        };

      case 'UPDATE_ITEM_COLLECTIONS':
        return {
          ok: true,
          data: await engine.updateItemCollections(msg.payload.itemId, msg.payload.collectionIds),
        };

      case 'REFRESH_SENDS':
        return { ok: true, data: await engine.refreshSends() };

      case 'CREATE_TEXT_SEND':
        return { ok: true, data: await engine.createTextSend(msg.payload) };

      case 'CREATE_FILE_SEND':
        return { ok: true, data: await engine.createFileSend(msg.payload) };

      case 'DELETE_SEND':
        return { ok: true, data: await engine.deleteSend(msg.payload.id) };

      case 'LIST_PENDING_AUTH_REQUESTS':
        return { ok: true, data: await engine.listPendingAuthRequests() };

      case 'RESPOND_AUTH_REQUEST':
        return {
          ok: true,
          data: await engine.respondAuthRequest(
            msg.payload.requestId,
            msg.payload.publicKey,
            msg.payload.approved
          ),
        };

      case 'CLEAR_REMEMBERED_2FA':
        return { ok: true, data: await engine.clearRemembered2fa() };

      case 'UPDATE_SETTINGS':
        return { ok: true, data: await engine.updateSettings(msg.payload) };

      case 'SCHEDULE_CLIPBOARD_CLEAR': {
        await scheduleClipboardClear(msg.payload.seconds);
        const st = await engine.getState(false);
        if (st.status === 'unlocked') {
          await recordUserActivity(st.settings.autoLockMinutes);
        }
        return { ok: true, data: true };
      }

      case 'AUTOFILL_ACTIVE_TAB': {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id || !tab.url) {
          throw new Error('无法获取当前标签页');
        }
        const detail = await engine.getItemDetail(msg.payload.itemId);
        if (detail.requiresReprompt) {
          throw new Error('REPROMPT_REQUIRED: 该项目已启用主密码二次确认，请先验证主密码');
        }
        const targetItem = detail.item;
        if (targetItem?.card) {
          await sendAutofillMessageToTab(tab.id, tab.url, null, {
            type: 'PERFORM_CARD_AUTOFILL',
            payload: { name: targetItem.name, ...targetItem.card },
          });
          return { ok: true, data: { name: targetItem.name, username: '', password: '' } };
        }
        if (targetItem?.identity) {
          await sendAutofillMessageToTab(tab.id, tab.url, null, {
            type: 'PERFORM_IDENTITY_AUTOFILL',
            payload: { name: targetItem.name, ...targetItem.identity },
          });
          return { ok: true, data: { name: targetItem.name, username: '', password: '' } };
        }
        // User explicitly clicked Autofill from the trusted popup UI
        const payload = await engine.getFillPayloadForUrl(msg.payload.itemId, tab.url, true);
        await sendAutofillMessageToTab(tab.id, tab.url, msg.payload.itemId, {
          type: 'PERFORM_AUTOFILL',
          payload,
        });
        return { ok: true, data: payload };
      }

      default:
        return { ok: false, error: '未知请求类型' };
    }
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : '操作失败',
    };
  }
}

function setupContextMenus(): void {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'aw-root',
      title: 'Aster Warden 密码管理器',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: 'aw-fill-login',
      parentId: 'aw-root',
      title: '自动填充当前网站匹配账号',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: 'aw-block-domain',
      parentId: 'aw-root',
      title: '在此域名禁用自动填充提示',
      contexts: ['page', 'editable'],
    });
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.id) {
  chrome.runtime.onMessage?.addListener((message: RuntimeRequest, sender, sendResponse) => {
    handleMessage(message, sender).then(sendResponse);
    return true; // keep message channel open for async response
  });

  chrome.runtime.onInstalled?.addListener(() => setupContextMenus());
  chrome.runtime.onStartup?.addListener(() => setupContextMenus());

  chrome.contextMenus?.onClicked.addListener(async (info, tab) => {
    if (!tab?.id || !tab.url) return;
    if (info.menuItemId === 'aw-fill-login') {
      const target = await resolveActiveTabAutofillTarget(tab.id, tab.url);
      const targetUrl = target?.url || tab.url;
      const { status, matches } = await engine.getMatchSummariesForUrl(targetUrl);
      if (status === 'unlocked' && matches.length > 0) {
        const payload = await engine.getFillPayloadForUrl(matches[0].id, targetUrl, false);
        await sendAutofillMessageToTab(tab.id, tab.url, matches[0].id, {
          type: 'PERFORM_AUTOFILL',
          payload,
        });
      } else {
        chrome.tabs
          .sendMessage(
            tab.id,
            {
              type: 'AW_SHOW_TOAST',
              message: status === 'unlocked' ? '当前网站暂无匹配账号' : '请先解锁 Aster Warden',
            },
            { frameId: 0 }
          )
          .catch(() => {});
      }
    } else if (info.menuItemId === 'aw-block-domain') {
      try {
        const host = new URL(tab.url).hostname.toLowerCase();
        const st = await engine.getState();
        const prev = st.settings.blockedDomains || [];
        if (!prev.includes(host)) {
          await engine.updateSettings({ blockedDomains: [...prev, host] });
        }
        chrome.tabs
          .sendMessage(tab.id, {
            type: 'AW_SHOW_TOAST',
            message: `已将 ${host} 加入自动填充黑名单（可在插件设置中移除）`,
          })
          .catch(() => {});
      } catch {
        // ignore invalid URL
      }
    }
  });
}

export {
  AUTO_LOCK_ALARM,
  CLIPBOARD_CLEAR_DEADLINE_KEY,
  engine,
  handleAutoLockAlarm,
  handleMessage,
  hasPendingClipboardClear,
  isAllowedDesktopWebAuthnOrigin,
  isSameOriginUrl,
  isValidAutofillFrameSender,
  isValidContentSender,
  pendingWebAuthnSessions,
  reconcileDesktopSync,
  reconcileDesktopSyncStatus,
  scheduleAutoLock,
  scheduleClipboardClear,
};
