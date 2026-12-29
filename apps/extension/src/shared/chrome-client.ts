/**
 * Unified Popup <-> Background Bridge
 *
 * - Inside Chrome Extension: communicates via chrome.runtime.sendMessage to the MV3 Service Worker
 * - In local browser preview (`npm run dev`): uses the exact same VaultEngine in-memory so UI/UE can be previewed cleanly
 */

import { VaultEngine } from '../background/vault-engine';
import {
  IncomingAuthRequest,
  ItemDetailResult,
  PopupSyncStatus,
  SaveItemOptions,
  ServerConfig,
  TwoFactorProviderType,
  UserSettings,
  VaultItem,
  VaultStateSnapshot,
} from '../core/types';
import {
  CreateFileSendPayload,
  CreateTextSendPayload,
  FillPayload,
  RuntimeRequest,
  RuntimeResponse,
} from './messages';

const isChromeExtension =
  typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id) && Boolean(chrome.runtime?.sendMessage);

// Fallback engine ONLY for standalone Vite browser preview
let previewEngine: VaultEngine | null = null;
function getPreviewEngine(): VaultEngine {
  if (!previewEngine) {
    const localMap = new Map<string, unknown>();
    const sessionMap = new Map<string, unknown>();
    previewEngine = new VaultEngine({
      async localGet<T>(key: string) {
        return localMap.get(key) as T | undefined;
      },
      async localSet(key: string, value: unknown) {
        localMap.set(key, value);
      },
      async localRemove(keys: string[]) {
        keys.forEach((k) => localMap.delete(k));
      },
      async sessionGet<T>(key: string) {
        return sessionMap.get(key) as T | undefined;
      },
      async sessionSet(key: string, value: unknown) {
        sessionMap.set(key, value);
      },
      async sessionRemove(keys: string[]) {
        keys.forEach((k) => sessionMap.delete(k));
      },
    });
  }
  return previewEngine;
}

async function sendRuntime<T>(msg: RuntimeRequest): Promise<RuntimeResponse<T>> {
  if (isChromeExtension) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(msg, (response: RuntimeResponse<T>) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message || '后台通信异常' });
          return;
        }
        resolve(response || { ok: false, error: '后台无响应' });
      });
    });
  }

  // Standalone browser preview path using exact same VaultEngine
  const engine = getPreviewEngine();
  try {
    switch (msg.type) {
      case 'GET_STATE':
      case 'POLL_DESKTOP_SYNC':
        return { ok: true, data: (await engine.getState(msg.type === 'GET_STATE')) as T };
      case 'GET_POPUP_SYNC_STATUS':
        return { ok: true, data: (await engine.getPopupSyncStatus()) as T };
      case 'GET_ITEM_DETAIL':
        return { ok: true, data: (await engine.getItemDetail(msg.payload.itemId)) as T };
      case 'AUTHORIZE_ITEM_REPROMPT':
        return {
          ok: true,
          data: (await engine.authorizeItemReprompt(
            msg.payload.itemId,
            msg.payload.masterPassword
          )) as T,
        };
      case 'DISMISS_UNCONFIRMED_OP':
        return {
          ok: true,
          data: (await engine.dismissUnconfirmedOp(msg.payload.opId)) as T,
        };
      case 'LOGIN': {
        const res = await engine.login(msg.payload);
        if (!res.ok) {
          return {
            ok: false,
            error: res.challenge.kind === 'two_factor' ? '需要两步验证' : res.challenge.message,
            challenge: res.challenge,
          };
        }
        return { ok: true, data: res.state as T };
      }
      case 'UNLOCK':
        return { ok: true, data: (await engine.unlock(msg.payload.masterPassword)) as T };
      case 'UNLOCK_PIN':
        return { ok: true, data: (await engine.unlockWithPin(msg.payload.pin)) as T };
      case 'ENABLE_PIN':
        return { ok: true, data: (await engine.enablePin(msg.payload.pin)) as T };
      case 'DISABLE_PIN':
        return { ok: true, data: (await engine.disablePin()) as T };
      case 'SEND_EMAIL_2FA':
        await engine.sendEmail2fa(msg.payload);
        return { ok: true, data: true as T };
      case 'START_WEBAUTHN_2FA':
        return {
          ok: false,
          error: 'WebAuthn Passkey 两步验证需要在 Chrome 扩展环境中运行（请加载 dist/ 到 Chrome 扩展后使用）',
        };
      case 'LOCK':
        return { ok: true, data: (await engine.lock()) as T };
      case 'LOGOUT':
        return { ok: true, data: (await engine.logout()) as T };
      case 'SWITCH_ACCOUNT': {
        const res = await engine.switchAccount(msg.payload.accountId, msg.payload.server);
        if (!res.found) {
          return { ok: false, error: '未找到匹配的已保存账号' };
        }
        return { ok: true, data: res.state as T };
      }
      case 'SYNC':
        return { ok: true, data: (await engine.sync()) as T };
      case 'SAVE_ITEM':
        return {
          ok: true,
          data: (await engine.saveItem(msg.payload.item, msg.payload.id, {
            expectedRevisionDate: msg.payload.expectedRevisionDate,
            expectedAccountKey: msg.payload.expectedAccountKey,
          })) as T,
        };
      case 'SET_ARCHIVED':
        return { ok: true, data: (await engine.setArchived(msg.payload.id, msg.payload.archived)) as T };
      case 'DELETE_ITEM':
        return { ok: true, data: (await engine.deleteItem(msg.payload.id)) as T };
      case 'RESTORE_ITEM':
        return { ok: true, data: (await engine.restoreItem(msg.payload.id)) as T };
      case 'TOGGLE_FAVORITE':
        return { ok: true, data: (await engine.toggleFavorite(msg.payload.id)) as T };
      case 'UPLOAD_ATTACHMENT':
        return {
          ok: true,
          data: (await engine.uploadAttachment(
            msg.payload.cipherId,
            msg.payload.fileName,
            msg.payload.fileBase64
          )) as T,
        };
      case 'DOWNLOAD_ATTACHMENT':
        return {
          ok: true,
          data: (await engine.downloadAttachment(
            msg.payload.cipherId,
            msg.payload.attachmentId
          )) as T,
        };
      case 'DELETE_ATTACHMENT':
        return {
          ok: true,
          data: (await engine.deleteAttachment(
            msg.payload.cipherId,
            msg.payload.attachmentId
          )) as T,
        };
      case 'CREATE_FOLDER':
        return { ok: true, data: (await engine.createFolder(msg.payload.name)) as T };
      case 'RENAME_FOLDER':
        return { ok: true, data: (await engine.renameFolder(msg.payload.id, msg.payload.name)) as T };
      case 'DELETE_FOLDER':
        return { ok: true, data: (await engine.deleteFolder(msg.payload.id)) as T };
      case 'REFRESH_SENDS':
        return { ok: true, data: (await engine.refreshSends()) as T };
      case 'CREATE_TEXT_SEND':
        return { ok: true, data: (await engine.createTextSend(msg.payload)) as T };
      case 'CREATE_FILE_SEND':
        return { ok: true, data: (await engine.createFileSend(msg.payload)) as T };
      case 'DELETE_SEND':
        return { ok: true, data: (await engine.deleteSend(msg.payload.id)) as T };
      case 'LIST_PENDING_AUTH_REQUESTS':
        return { ok: true, data: (await engine.listPendingAuthRequests()) as T };
      case 'RESPOND_AUTH_REQUEST':
        return {
          ok: true,
          data: (await engine.respondAuthRequest(
            msg.payload.requestId,
            msg.payload.publicKey,
            msg.payload.approved
          )) as T,
        };
      case 'CLEAR_REMEMBERED_2FA':
        return { ok: true, data: (await engine.clearRemembered2fa()) as T };
      case 'UPDATE_SETTINGS':
        return { ok: true, data: (await engine.updateSettings(msg.payload)) as T };
      case 'AUTOFILL_ACTIVE_TAB': {
        const payload = await engine.getFillPayloadForUrl(
          msg.payload.itemId,
          'https://github.com/login',
          true
        );
        return { ok: true, data: payload as T };
      }
      default:
        return { ok: false, error: '不支持的预览操作' };
    }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : '操作失败' };
  }
}

export async function requestCustomHostPermission(baseUrl: string): Promise<boolean> {
  if (!isChromeExtension) return true;
  try {
    const normalized = /^https?:\/\//i.test(baseUrl.trim())
      ? baseUrl.trim()
      : `https://${baseUrl.trim()}`;
    const origin = new URL(normalized).origin;
    const origins = [`${origin}/*`];
    if (chrome.permissions?.contains) {
      const already = await chrome.permissions.contains({ origins });
      if (already) return true;
    }
    if (!chrome.permissions?.request) return true;
    return await chrome.permissions.request({ origins });
  } catch {
    return false;
  }
}

export async function getActiveTabInfo(): Promise<{ url: string; title: string }> {
  if (isChromeExtension && chrome.tabs?.query) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      return { url: tab?.url || '', title: tab?.title || '' };
    } catch {
      return { url: '', title: '' };
    }
  }
  // Preview simulation so "Current Site Suggestions" can be experienced in web preview
  return { url: 'https://github.com/login', title: 'Sign in to GitHub · GitHub' };
}

export const vaultClient = {
  isExtension: isChromeExtension,
  getState: () => sendRuntime<VaultStateSnapshot>({ type: 'GET_STATE' }),
  getPopupSyncStatus: () => sendRuntime<PopupSyncStatus>({ type: 'GET_POPUP_SYNC_STATUS' }),
  pollDesktopSync: () => sendRuntime<VaultStateSnapshot>({ type: 'POLL_DESKTOP_SYNC' }),
  getItemDetail: (itemId: string) =>
    sendRuntime<ItemDetailResult>({ type: 'GET_ITEM_DETAIL', payload: { itemId } }),
  authorizeItemReprompt: (itemId: string, masterPassword: string) =>
    sendRuntime<VaultItem>({
      type: 'AUTHORIZE_ITEM_REPROMPT',
      payload: { itemId, masterPassword },
    }),
  dismissUnconfirmedOp: (opId: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'DISMISS_UNCONFIRMED_OP', payload: { opId } }),
  login: (payload: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
    twoFactor?: { provider: TwoFactorProviderType; token: string; remember?: boolean };
    newDeviceOtp?: string;
  }) => sendRuntime<VaultStateSnapshot>({ type: 'LOGIN', payload }),
  sendEmail2fa: (payload: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
  }) => sendRuntime<boolean>({ type: 'SEND_EMAIL_2FA', payload }),
  startWebAuthn2fa: (payload: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
    challengeOptions: Record<string, unknown>;
    remember?: boolean;
  }) => sendRuntime<{ started: boolean }>({ type: 'START_WEBAUTHN_2FA', payload }),
  unlock: (masterPassword: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'UNLOCK', payload: { masterPassword } }),
  unlockPin: (pin: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'UNLOCK_PIN', payload: { pin } }),
  enablePin: (pin: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'ENABLE_PIN', payload: { pin } }),
  disablePin: () => sendRuntime<VaultStateSnapshot>({ type: 'DISABLE_PIN' }),
  unlockWithDesktop: () => sendRuntime<VaultStateSnapshot>({ type: 'UNLOCK_WITH_DESKTOP' }),
  autofillCardOrIdentity: (itemId: string) =>
    sendRuntime<boolean>({ type: 'AUTOFILL_CARD_OR_IDENTITY', payload: { itemId } }),
  lock: () => sendRuntime<VaultStateSnapshot>({ type: 'LOCK' }),
  logout: () => sendRuntime<VaultStateSnapshot>({ type: 'LOGOUT' }),
  switchAccount: (accountId: string, server?: ServerConfig) =>
    sendRuntime<VaultStateSnapshot>({ type: 'SWITCH_ACCOUNT', payload: { accountId, server } }),
  sync: () => sendRuntime<VaultStateSnapshot>({ type: 'SYNC' }),
  checkRevisionSync: () =>
    sendRuntime<{ changed: boolean; state: VaultStateSnapshot }>({ type: 'CHECK_REVISION_SYNC' }),
  saveItem: (
    item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
    id?: string,
    options?: SaveItemOptions
  ) =>
    sendRuntime<VaultStateSnapshot>({
      type: 'SAVE_ITEM',
      payload: {
        item,
        id,
        expectedRevisionDate: options?.expectedRevisionDate,
        expectedAccountKey: options?.expectedAccountKey,
      },
    }),
  setArchived: (id: string, archived: boolean) =>
    sendRuntime<VaultStateSnapshot>({ type: 'SET_ARCHIVED', payload: { id, archived } }),
  deleteItem: (id: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'DELETE_ITEM', payload: { id } }),
  restoreItem: (id: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'RESTORE_ITEM', payload: { id } }),
  toggleFavorite: (id: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'TOGGLE_FAVORITE', payload: { id } }),
  uploadAttachment: (cipherId: string, fileName: string, fileBase64: string) =>
    sendRuntime<VaultStateSnapshot>({
      type: 'UPLOAD_ATTACHMENT',
      payload: { cipherId, fileName, fileBase64 },
    }),
  downloadAttachment: (cipherId: string, attachmentId: string) =>
    sendRuntime<{ fileName: string; dataBase64: string }>({
      type: 'DOWNLOAD_ATTACHMENT',
      payload: { cipherId, attachmentId },
    }),
  deleteAttachment: (cipherId: string, attachmentId: string) =>
    sendRuntime<VaultStateSnapshot>({
      type: 'DELETE_ATTACHMENT',
      payload: { cipherId, attachmentId },
    }),
  createFolder: (name: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'CREATE_FOLDER', payload: { name } }),
  renameFolder: (id: string, name: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'RENAME_FOLDER', payload: { id, name } }),
  deleteFolder: (id: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'DELETE_FOLDER', payload: { id } }),
  shareItemToOrg: (itemId: string, organizationId: string, collectionIds: string[]) =>
    sendRuntime<VaultStateSnapshot>({
      type: 'SHARE_ITEM_TO_ORG',
      payload: { itemId, organizationId, collectionIds },
    }),
  updateItemCollections: (itemId: string, collectionIds: string[]) =>
    sendRuntime<VaultStateSnapshot>({
      type: 'UPDATE_ITEM_COLLECTIONS',
      payload: { itemId, collectionIds },
    }),
  refreshSends: () => sendRuntime<VaultStateSnapshot>({ type: 'REFRESH_SENDS' }),
  createTextSend: (payload: CreateTextSendPayload) =>
    sendRuntime<VaultStateSnapshot>({ type: 'CREATE_TEXT_SEND', payload }),
  createFileSend: (payload: CreateFileSendPayload) =>
    sendRuntime<VaultStateSnapshot>({ type: 'CREATE_FILE_SEND', payload }),
  deleteSend: (id: string) =>
    sendRuntime<VaultStateSnapshot>({ type: 'DELETE_SEND', payload: { id } }),
  listPendingAuthRequests: () =>
    sendRuntime<IncomingAuthRequest[]>({ type: 'LIST_PENDING_AUTH_REQUESTS' }),
  respondAuthRequest: (requestId: string, publicKey: string, approved: boolean) =>
    sendRuntime<{ ok: boolean; approved: boolean }>({
      type: 'RESPOND_AUTH_REQUEST',
      payload: { requestId, publicKey, approved },
    }),
  clearRemembered2fa: () => sendRuntime<boolean>({ type: 'CLEAR_REMEMBERED_2FA' }),
  updateSettings: (payload: Partial<UserSettings>) =>
    sendRuntime<VaultStateSnapshot>({ type: 'UPDATE_SETTINGS', payload }),
  scheduleClipboardClear: (seconds: number) =>
    sendRuntime<boolean>({ type: 'SCHEDULE_CLIPBOARD_CLEAR', payload: { seconds } }),
  autofillActiveTab: (itemId: string) =>
    sendRuntime<FillPayload>({ type: 'AUTOFILL_ACTIVE_TAB', payload: { itemId } }),
};
