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
import {
  DesktopAccountHint,
  PopupSyncStatus,
  ServerConfig,
  TwoFactorProviderType,
  VaultStateSnapshot,
} from '../core/types';
import { RuntimeRequest, RuntimeResponse } from '../shared/messages';
import { MatchSummaryResult, StorageAdapter, VaultEngine } from './vault-engine';

const AUTO_LOCK_ALARM = 'asterwarden_auto_lock';
const CLIPBOARD_CLEAR_ALARM = 'asterwarden_clipboard_clear';
const LAST_USER_ACTIVITY_KEY = 'aw_last_user_activity_at';
const LAST_DESKTOP_SYNC_KEY = 'aw_last_desktop_sync_state';
const DESKTOP_NATIVE_HOST = 'com.asterwarden.desktop';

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
      await chrome.storage.session.remove(LAST_DESKTOP_SYNC_KEY);
    } else {
      await chrome.storage.session.set({ [LAST_DESKTOP_SYNC_KEY]: next });
    }
  } catch {
    // ignore
  }
}

let clipboardTimeoutId: ReturnType<typeof setTimeout> | null = null;
let clipboardPendingClear = false;

async function clearClipboardViaOffscreen(): Promise<void> {
  clipboardPendingClear = false;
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
    clipboardPendingClear = false;
    return;
  }
  clipboardPendingClear = true;
  // Durable MV3 alarm survives service worker suspension
  chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, { when: Date.now() + seconds * 1000 });
  // In-memory timer handles sub-30s timeouts accurately while worker stays awake
  if (seconds <= 60) {
    clipboardTimeoutId = setTimeout(() => {
      void clearClipboardViaOffscreen();
    }, seconds * 1000);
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
            resolve({ ok: false, error: chrome.runtime.lastError.message || '桌面端未连接' });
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
  const desktopHint: DesktopAccountHint = {
    email: String(desktopRes.data.email),
    name: typeof desktopRes.data.name === 'string' ? desktopRes.data.name : undefined,
    server: desktopServer,
    status: desktopStatus,
    isV2: Boolean(desktopRes.data.isV2),
  };
  const desktopId = accountIdentityKey(desktopHint);
  const extId = accountIdentityKey(state.account);
  const prevDesktop = await getLastDesktopSync();
  const syncEnabled = state.settings.syncWithDesktop !== false;
  const requireBio = Boolean(state.settings.requireBiometricForDesktopSync);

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
    } else {
      // 2. Desktop explicitly switched to another account that Extension ALSO has -> follow it
      if (desktopChangedAccount && extId !== desktopId) {
        const switched = await engine.switchAccount(desktopHint.email, desktopHint.server);
        if (switched.found) {
          nextState = switched.state;
        }
      }
      // 3. Same account, Desktop is unlocked, Extension is locked, and seamless sync is enabled -> auto-unlock (V1 or V2)
      if (
        accountIdentityKey(nextState.account) === desktopId &&
        nextState.status === 'locked' &&
        desktopStatus === 'unlocked' &&
        !requireBio
      ) {
        const keyRes = await sendDesktopNative(
          {
            action: 'unlock_biometric',
            email: desktopHint.email,
            server: {
              preset: desktopHint.server.preset,
              ...(desktopHint.server.preset === 'custom' && desktopHint.server.baseUrl
                ? { baseUrl: desktopHint.server.baseUrl }
                : {}),
            },
            requireBiometric: false,
          },
          1500
        );
        const uk = String(keyRes.data?.userKeyB64 || '');
        const v2k = String(keyRes.data?.v2KeyB64 || '');
        if (keyRes.ok && keyRes.data?.unlocked && (uk || v2k)) {
          try {
            nextState = await engine.unlockWithDesktopKey(desktopHint.email, {
              userKeyB64: uk,
              v2KeyB64: v2k,
            });
            triggerBackgroundSync(true);
          } catch {
            // Keep locked state if local cache key verification rejects
          }
        }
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
  const requireBio = Boolean(settings.requireBiometricForDesktopSync);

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
    } else {
      if (desktopChangedAccount && currentStatus.activeAccountKey !== desktopId) {
        const switched = await engine.switchAccount(desktopHint.email, desktopHint.server);
        if (switched.found) {
          currentStatus = await engine.getPopupSyncStatus();
        }
      }
      if (
        currentStatus.activeAccountKey === desktopId &&
        currentStatus.status === 'locked' &&
        desktopStatus === 'unlocked' &&
        !requireBio
      ) {
        const keyRes = await sendDesktopNative(
          {
            action: 'unlock_biometric',
            email: desktopHint.email,
            server: {
              preset: desktopHint.server.preset,
              ...(desktopHint.server.preset === 'custom' && desktopHint.server.baseUrl
                ? { baseUrl: desktopHint.server.baseUrl }
                : {}),
            },
            requireBiometric: false,
          },
          1500
        );
        const uk = String(keyRes.data?.userKeyB64 || '');
        const v2k = String(keyRes.data?.v2KeyB64 || '');
        if (keyRes.ok && keyRes.data?.unlocked && (uk || v2k)) {
          try {
            await engine.unlockWithDesktopKey(desktopHint.email, {
              userKeyB64: uk,
              v2KeyB64: v2k,
            });
            currentStatus = await engine.getPopupSyncStatus();
            triggerBackgroundSync(true);
          } catch {
            // Keep locked state if local cache key verification rejects
          }
        }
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
if (chrome.storage?.session?.setAccessLevel) {
  chrome.storage.session
    .setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    .catch(() => {});
}

async function scheduleAutoLock(minutes: number): Promise<void> {
  await chrome.alarms.clear(AUTO_LOCK_ALARM);
  if (minutes > 0) {
    chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: minutes });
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
    if (minutes <= 0) {
      await chrome.alarms.clear(AUTO_LOCK_ALARM).catch(() => {});
      return;
    }
    const windowMs = minutes * 60_000;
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

    if (clipboardPendingClear) {
      void clearClipboardViaOffscreen();
    }
    await clearAutoLockState();
    await engine.lock();
  } catch {
    if (clipboardPendingClear) {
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
void chrome.alarms.get(SYNC_ALARM).then(alarm => {
  if (!alarm) chrome.alarms.create(SYNC_ALARM, { periodInMinutes: 1 });
});

chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'vault-popup' || !port.sender?.url?.startsWith(chrome.runtime.getURL('popup.html'))) return;
  port.onDisconnect.addListener(() => {
    void engine.getSettings().then(async settings => {
      if (settings.autoLockMinutes === -1) {
        await clearAutoLockState();
        return engine.lock();
      }
    });
  });
});

// Auto-lock, periodic sync & clipboard auto-clear alarm triggers
chrome.alarms.onAlarm.addListener((alarm) => {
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
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await updateBadgeForTab(tabId, tab.url);
  } catch {
    // Ignore
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || changeInfo.status === 'complete') {
    updateBadgeForTab(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  for (const [id, sess] of pendingWebAuthnSessions.entries()) {
    if (sess.tabId === tabId) {
      pendingWebAuthnSessions.delete(id);
    }
  }
});

// Global keyboard commands
chrome.commands.onCommand.addListener(async (command) => {
  if (command === 'lock_vault') {
    await clearAutoLockState();
    await engine.lock();
    return;
  }
  if (command === 'autofill_current') {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url) return;
    const { status, matches } = await engine.getMatchSummariesForUrl(tab.url);
    if (status === 'unlocked' && matches.length > 0) {
      const payload = await engine.getFillPayloadForUrl(matches[0].id, tab.url, false);
      chrome.tabs.sendMessage(tab.id, { type: 'PERFORM_AUTOFILL', payload }).catch(() => {});
    }
  }
});

async function handleMessage(
  msg: RuntimeRequest,
  sender: chrome.runtime.MessageSender
): Promise<RuntimeResponse> {
  // Security boundary: privileged vault actions may ONLY originate from extension pages (popup), never content scripts!
  const isFromExtensionPage = !sender.tab && sender.id === chrome.runtime.id;

  try {
    switch (msg.type) {
  case 'CONTENT_GET_MATCHES': {
        const pageUrl = sender.tab?.url || '';
        const { status, matches, settings } = await engine.getMatchSummariesForUrl(pageUrl);
        let isBlocked = false;
        try {
          const host = new URL(pageUrl).hostname.toLowerCase();
          isBlocked = (settings.blockedDomains || []).some(
            (d) => host === d.toLowerCase() || host.endsWith(`.${d.toLowerCase()}`)
          );
        } catch {
          // ignore
        }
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
        const pageUrl = sender.tab?.url || '';
        const payload = await engine.getFillPayloadForUrl(msg.payload.itemId, pageUrl, false);
        return { ok: true, data: payload };
      }

      case 'CONTENT_OPEN_POPUP': {
        if (chrome.action.openPopup) {
          await chrome.action.openPopup().catch(() => {});
        }
        return { ok: true, data: true };
      }

      case 'CONTENT_PASSKEY_QUERY': {
        const pageUrl = sender.tab?.url || '';
        const res = await engine.queryPasskeysForSite({
          pageUrl,
          rpId: msg.payload.rpId,
          allowCredentialIds: msg.payload.allowCredentialIds,
        });
        return { ok: true, data: res };
      }

      case 'CONTENT_PASSKEY_SIGN': {
        const pageUrl = sender.tab?.url || '';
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
        const pageUrl = sender.tab?.url || '';
        const res = await engine.queryPasskeyCreateCandidates({
          pageUrl,
          rpId: msg.payload.rpId,
          excludeCredentialIds: msg.payload.excludeCredentialIds,
        });
        return { ok: true, data: res };
      }

      case 'CONTENT_PASSKEY_CREATE_SAVE': {
        const pageUrl = sender.tab?.url || '';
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
        const nativeRes = await new Promise<{ ok?: boolean; data?: Record<string, unknown>; error?: string }>(
          (resolve) => {
            if (!chrome.runtime.sendNativeMessage) {
              resolve({ ok: false, error: '当前浏览器不支持桌面端生物识别联动' });
              return;
            }
            chrome.runtime.sendNativeMessage(
              'com.asterwarden.desktop',
              { id: Date.now(), action: 'unlock_biometric' },
              (resp) => {
                if (chrome.runtime.lastError) {
                  resolve({
                    ok: false,
                    error: '未检测到配对的 Aster Warden 桌面端，请点击下方按钮打开插件输入主密码解锁',
                  });
                  return;
                }
                resolve(resp || { ok: false, error: '桌面端无响应' });
              }
            );
          }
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
        const switched = await engine.switchAccount(desktopEmail, desktopServer);
        if (!switched.found) {
          return { ok: false, error: '插件尚未添加该服务器上的对应账号，请先在插件中登录' };
        }
        await engine.unlockWithDesktopKey(desktopEmail, { userKeyB64, v2KeyB64 });
        return { ok: true, data: { unlocked: true } };
      }

      case 'SAVE_CAPTURED_LOGIN': {
        // Allowed from content script ONLY when user explicitly clicked "Save" in Shadow DOM banner
        const pageUrl = sender.tab?.url || msg.payload.url;
        const state = await engine.saveCapturedLogin({
          url: pageUrl,
          title: msg.payload.title,
          username: msg.payload.username,
          password: msg.payload.password,
        });
        return { ok: true, data: state };
      }

      case 'WEBAUTHN_2FA_SUBMIT': {
        cleanupExpiredWebAuthnSessions();
        const sess = pendingWebAuthnSessions.get(msg.payload.sessionId);
        if (!sess) {
          return { ok: false, error: '验证会话已过期或不存在，请重新从插件发起登录' };
        }
        // Strict origin & tab verification so no other page can hijack the session
        const senderUrl = sender.tab?.url || '';
        if (sender.tab?.id !== sess.tabId || !senderUrl.startsWith(sess.expectedOrigin)) {
          return { ok: false, error: '安全拦截：WebAuthn 响应来源不匹配' };
        }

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

        pendingWebAuthnSessions.delete(msg.payload.sessionId);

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
        return { ok: true, data: loginRes.state };
      }

      case 'DESKTOP_WEBAUTHN_RELAY': {
        const senderUrl = sender.tab?.url || '';
        if (!senderUrl.includes('/webauthn-connector')) {
          return { ok: false, error: '非法来源：仅允许在 webauthn-connector 页面回传' };
        }
        const { port, nonce, action, assertionJson, reason } = msg.payload;
        if (!Number.isInteger(port) || port < 1024 || port > 65535 || !/^[a-f0-9]{32,128}$/i.test(nonce)) {
          return { ok: false, error: '无效的本地回调参数' };
        }
        const endpoint = action === 'cancel' ? 'cancel' : 'complete';
        const res = await fetch(
          `http://127.0.0.1:${port}/${endpoint}?nonce=${encodeURIComponent(nonce)}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: action === 'cancel' ? JSON.stringify({ reason: reason || 'cancelled' }) : assertionJson || '',
          }
        );
        if (!res.ok) {
          return { ok: false, error: `桌面端未接受回调（可能已取消或超时，HTTP ${res.status}）` };
        }
        return { ok: true, data: true };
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
          if (!tab.url || !tab.url.startsWith(expectedOrigin)) return;
          doInject();
        };

        chrome.tabs.onUpdated.addListener(injectWhenReady);

        const currentTab = await chrome.tabs.get(tabId).catch(() => null);
        if (currentTab?.status === 'complete' && currentTab.url?.startsWith(expectedOrigin)) {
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
          if (clipboardPendingClear) void clearClipboardViaOffscreen();
          const lockedState = await engine.lock();
          await syncDesktopLockIfMatching(beforeLock.account);
          return { ok: true, data: lockedState };
        });
      }

      case 'LOGOUT':
        await clearAutoLockState();
        if (clipboardPendingClear) void clearClipboardViaOffscreen();
        return { ok: true, data: await engine.logout() };

      case 'SWITCH_ACCOUNT': {
        return withDesktopMutation(async () => {
          await clearAutoLockState();
          const switched = await engine.switchAccount(msg.payload.accountId, msg.payload.server);
          if (!switched.found) {
            return { ok: false, error: '未找到匹配的已保存账号' };
          }
          let finalState = switched.state;
          const targetAcc = finalState.account;
          if (targetAcc) {
            const settings = await engine.getSettings();
            if (settings.syncWithDesktop !== false) {
              // Check if Desktop is already unlocked on the target account so we can seamlessly unlock Extension!
              const desktopRes = await sendDesktopNative({ action: 'status' }, 900);
              const desktopServer = normalizeDesktopServer(desktopRes.data?.server);
              const desktopMatchesTarget =
                desktopRes.ok &&
                desktopRes.data?.email &&
                accountIdentityKey({
                  email: String(desktopRes.data.email),
                  server: desktopServer,
                }) === accountIdentityKey(targetAcc);
              if (
                desktopMatchesTarget &&
                desktopRes.data?.status === 'unlocked' &&
                !settings.requireBiometricForDesktopSync
              ) {
                const keyRes = await sendDesktopNative(
                  {
                    action: 'unlock_biometric',
                    email: targetAcc.email,
                    server: {
                      preset: targetAcc.server.preset,
                      ...(targetAcc.server.preset === 'custom' && targetAcc.server.baseUrl
                        ? { baseUrl: targetAcc.server.baseUrl }
                        : {}),
                    },
                    requireBiometric: false,
                  },
                  1500
                );
                const uk = String(keyRes.data?.userKeyB64 || '');
                const v2k = String(keyRes.data?.v2KeyB64 || '');
                if (keyRes.ok && keyRes.data?.unlocked && (uk || v2k)) {
                  try {
                    finalState = await engine.unlockWithDesktopKey(targetAcc.email, {
                      userKeyB64: uk,
                      v2KeyB64: v2k,
                    });
                    await setLastDesktopSync({
                      identity: accountIdentityKey(targetAcc),
                      status: 'unlocked',
                    });
                    triggerBackgroundSync(true);
                  } catch {
                    // Fallback to locked state
                  }
                }
              } else {
                await syncDesktopAccountState(targetAcc.email, targetAcc.server, false);
              }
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
          await chrome.tabs.sendMessage(tab.id, {
            type: 'PERFORM_CARD_AUTOFILL',
            payload: { name: targetItem.name, ...targetItem.card },
          });
          return { ok: true, data: { name: targetItem.name, username: '', password: '' } };
        }
        if (targetItem?.identity) {
          await chrome.tabs.sendMessage(tab.id, {
            type: 'PERFORM_IDENTITY_AUTOFILL',
            payload: { name: targetItem.name, ...targetItem.identity },
          });
          return { ok: true, data: { name: targetItem.name, username: '', password: '' } };
        }
        // User explicitly clicked Autofill from the trusted popup UI
        const payload = await engine.getFillPayloadForUrl(msg.payload.itemId, tab.url, true);
        await chrome.tabs.sendMessage(tab.id, { type: 'PERFORM_AUTOFILL', payload });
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

chrome.runtime.onMessage.addListener((message: RuntimeRequest, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse);
  return true; // keep message channel open for async response
});

// Register Chrome Context Menu (Right-click quick autofill & per-domain exclusion)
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

chrome.runtime.onInstalled.addListener(() => setupContextMenus());
chrome.runtime.onStartup.addListener(() => setupContextMenus());

chrome.contextMenus?.onClicked.addListener(async (info, tab) => {
  if (!tab?.id || !tab.url) return;
  if (info.menuItemId === 'aw-fill-login') {
    const { status, matches } = await engine.getMatchSummariesForUrl(tab.url);
    if (status === 'unlocked' && matches.length > 0) {
      const payload = await engine.getFillPayloadForUrl(matches[0].id, tab.url, false);
      chrome.tabs.sendMessage(tab.id, { type: 'PERFORM_AUTOFILL', payload }).catch(() => {});
    } else {
      chrome.tabs
        .sendMessage(tab.id, {
          type: 'AW_SHOW_TOAST',
          message: status === 'unlocked' ? '当前网站暂无匹配账号' : '请先解锁 Aster Warden',
        })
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
