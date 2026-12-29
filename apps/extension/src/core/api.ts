/**
 * Official Bitwarden & Vaultwarden Compatible REST API Client
 *
 * Supports:
 * - Bitwarden Cloud US (bitwarden.com)
 * - Bitwarden Cloud EU (bitwarden.eu)
 * - Self-Hosted Bitwarden & Vaultwarden (custom HTTPS base URL)
 */

import { toUrlSafeBase64 } from './crypto';
import {
  NewDeviceVerificationError,
  PreloginResponse,
  RawCipher,
  RawFolder,
  RawSend,
  ResolvedEndpoints,
  ServerConfig,
  SyncResponse,
  TokenSuccessResponse,
  TwoFactorProviderType,
  TwoFactorRequiredError,
} from './types';

const CLIENT_NAME = 'browser';
const CLIENT_VERSION = '2026.10.2';
const DEVICE_TYPE_CHROME = '2';

export function normalizeServerKey(server: ServerConfig): string {
  if (server.preset === 'us') return 'us';
  if (server.preset === 'eu') return 'eu';
  const raw = (server.baseUrl || '').trim().replace(/\/+$/, '');
  if (!raw) return 'custom:';
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const parsed = new URL(withScheme);
    const origin = parsed.origin.toLowerCase();
    const path = parsed.pathname.replace(/\/+$/, '');
    if (!path && (origin === 'https://vault.bitwarden.com' || origin === 'https://bitwarden.com' || origin === 'https://api.bitwarden.com')) {
      return 'us';
    }
    if (!path && (origin === 'https://vault.bitwarden.eu' || origin === 'https://bitwarden.eu' || origin === 'https://api.bitwarden.eu')) {
      return 'eu';
    }
    return `${origin}${path}`;
  } catch {
    return raw.toLowerCase();
  }
}

export function resolveEndpoints(server: ServerConfig): ResolvedEndpoints {
  if (server.preset === 'us') {
    return {
      webVault: 'https://vault.bitwarden.com',
      api: 'https://api.bitwarden.com',
      identity: 'https://identity.bitwarden.com',
      icons: 'https://icons.bitwarden.net',
    };
  }
  if (server.preset === 'eu') {
    return {
      webVault: 'https://vault.bitwarden.eu',
      api: 'https://api.bitwarden.eu',
      identity: 'https://identity.bitwarden.eu',
      icons: 'https://icons.bitwarden.eu',
    };
  }

  const raw = (server.baseUrl || '').trim().replace(/\/+$/, '');
  if (!raw) {
    throw new Error('请输入有效的自托管 Bitwarden / Vaultwarden 服务器地址');
  }
  const normalized = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const parsed = new URL(normalized);
  const isLocal =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !isLocal) {
    throw new Error('出于安全考虑，自托管服务器必须使用 HTTPS 加密连接');
  }

  const base = parsed.origin + parsed.pathname.replace(/\/+$/, '');
  return {
    webVault: base,
    api: `${base}/api`,
    identity: `${base}/identity`,
    icons: `${base}/icons`,
  };
}

function defaultHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'Bitwarden-Client-Name': CLIENT_NAME,
    'Bitwarden-Client-Version': CLIENT_VERSION,
    'Device-Type': DEVICE_TYPE_CHROME,
    Accept: 'application/json',
    ...extra,
  };
}

export async function fetchServerVersion(server: ServerConfig): Promise<string | null> {
  try {
    const endpoints = resolveEndpoints(server);
    const res = await fetch(`${endpoints.api}/config`, {
      method: 'GET',
      headers: defaultHeaders(),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      version?: string;
      server?: { name?: string; version?: string } | null;
    };
    const apiVer = typeof data.version === 'string' ? data.version.trim() : '';
    const srvName = typeof data.server?.name === 'string' ? data.server.name.trim() : '';
    const srvVer = typeof data.server?.version === 'string' ? data.server.version.trim() : '';
    if (srvName && srvVer && srvVer !== apiVer) {
      return apiVer ? `${srvName} ${srvVer} (API ${apiVer})` : `${srvName} ${srvVer}`;
    }
    if (srvName && srvVer) return `${srvName} ${srvVer}`;
    if (srvName && apiVer) return `${srvName} (API ${apiVer})`;
    if (srvName) return srvName;
    if (apiVer) {
      return server.preset === 'us' || server.preset === 'eu' ? `Bitwarden ${apiVer}` : apiVer;
    }
    return null;
  } catch {
    return null;
  }
}

export async function prelogin(
  server: ServerConfig,
  email: string
): Promise<PreloginResponse> {
  const endpoints = resolveEndpoints(server);
  const normalizedEmail = email.trim().toLowerCase();

  const res = await fetch(`${endpoints.identity}/accounts/prelogin`, {
    method: 'POST',
    headers: defaultHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ email: normalizedEmail }),
  });

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`无法连接服务器 (${res.status}): ${text || res.statusText}`);
  }

  const data = await res.json();
  return {
    kdf: data.kdf ?? data.Kdf ?? 0,
    kdfIterations: data.kdfIterations ?? data.KdfIterations ?? 600000,
    kdfMemory: data.kdfMemory ?? data.KdfMemory ?? null,
    kdfParallelism: data.kdfParallelism ?? data.KdfParallelism ?? null,
  };
}

export interface LoginParams {
  server: ServerConfig;
  email: string;
  masterPasswordHash: string;
  deviceIdentifier: string;
  twoFactor?: {
    provider: TwoFactorProviderType;
    token: string;
    remember?: boolean;
  };
  newDeviceOtp?: string;
}

export type LoginResult =
  | { ok: true; data: TokenSuccessResponse }
  | { ok: false; challenge: TwoFactorRequiredError | NewDeviceVerificationError };

export async function loginWithPassword(params: LoginParams): Promise<LoginResult> {
  const endpoints = resolveEndpoints(params.server);
  const email = params.email.trim().toLowerCase();

  const form = new URLSearchParams({
    scope: 'api offline_access',
    client_id: CLIENT_NAME,
    deviceType: DEVICE_TYPE_CHROME,
    deviceIdentifier: params.deviceIdentifier,
    deviceName: 'chrome',
    grant_type: 'password',
    username: email,
    password: params.masterPasswordHash,
  });

  if (params.twoFactor) {
    form.set('twoFactorToken', params.twoFactor.token.trim());
    form.set('twoFactorProvider', String(params.twoFactor.provider));
    form.set('twoFactorRemember', params.twoFactor.remember ? '1' : '0');
  }

  if (params.newDeviceOtp) {
    form.set('newDeviceOtp', params.newDeviceOtp.trim());
  }

  const res = await fetch(`${endpoints.identity}/connect/token`, {
    method: 'POST',
    headers: defaultHeaders({
      'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
      'Auth-Email': toUrlSafeBase64(email),
    }),
    body: form.toString(),
  });

  const data = await res.json().catch(() => ({}));

  if (res.ok && data.access_token) {
    return { ok: true, data: data as TokenSuccessResponse };
  }

  if (data.error === 'invalid_client_version') throw new Error('invalid_client_version');
  // Handle 2FA challenge (supports both PascalCase & camelCase server responses)
  const rawProviders = data.TwoFactorProviders ?? data.twoFactorProviders;
  const rawProviders2 = data.TwoFactorProviders2 ?? data.twoFactorProviders2;
  if (rawProviders || rawProviders2) {
    const providersList = Array.isArray(rawProviders)
      ? rawProviders
      : Object.keys(rawProviders2 || {});
    const providers = providersList.map((p: string | number) =>
      Number(p)
    ) as TwoFactorProviderType[];
    return {
      ok: false,
      challenge: {
        kind: 'two_factor',
        providers,
        providers2: rawProviders2 || {},
        errorDescription: data.error_description,
      },
    };
  }

  // Handle New Device Verification (Bitwarden 2025+ / Vaultwarden)
  if (
    data.error === 'device_error' ||
    String(data.error_description || '').toLowerCase().includes('new device')
  ) {
    return {
      ok: false,
      challenge: {
        kind: 'new_device',
        message:
          data.ErrorModel?.Message ||
          data.error_description ||
          '服务器检测到新设备登录，已向您的邮箱发送一次性验证码。',
      },
    };
  }

  const message =
    data.ErrorModel?.Message ||
    data.error_description ||
    data.error ||
    `登录失败 (${res.status})`;
  throw new Error(message);
}

/**
 * Trigger Bitwarden / Vaultwarden to send an Email 2FA verification code (Provider 1).
 */
export async function sendEmail2faLogin(
  server: ServerConfig,
  email: string,
  masterPasswordHash: string
): Promise<void> {
  const endpoints = resolveEndpoints(server);
  const res = await fetch(`${endpoints.api}/two-factor/send-email-login`, {
    method: 'POST',
    headers: defaultHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      email: email.trim().toLowerCase(),
      masterPasswordHash,
    }),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.message || body.Message || `发送邮箱验证码失败 (${res.status})`);
  }
}

export async function refreshAccessToken(
  server: ServerConfig,
  refreshToken: string
): Promise<TokenSuccessResponse> {
  const endpoints = resolveEndpoints(server);
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: CLIENT_NAME,
    refresh_token: refreshToken,
  });

  const res = await fetch(`${endpoints.identity}/connect/token`, {
    method: 'POST',
    headers: defaultHeaders({
      'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
    }),
    body: form.toString(),
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const revoked = res.status === 401 || (res.status === 400 && body.error === 'invalid_grant');
    throw Object.assign(new Error(revoked ? '会话已过期，请重新登录' : `HTTP ${res.status}`), {status: revoked ? 401 : res.status});
  }
  return (await res.json()) as TokenSuccessResponse;
}

export const MAX_BINARY_DOWNLOAD_BYTES = 128 * 1024 * 1024;

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
}

function validateSameOriginUploadUrl(uploadUrl: string, apiBase: string): string {
  const trimmed = uploadUrl.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('\\\\')) {
    throw new Error('安全拦截：非法的上传地址');
  }
  const apiParsed = new URL(apiBase);
  if (trimmed.startsWith('/')) {
    const resolved = new URL(`${apiBase.replace(/\/+$/, '')}${trimmed}`);
    if (resolved.origin !== apiParsed.origin) {
      throw new Error('安全拦截：拒绝向非同源上传地址发送认证凭据');
    }
    return resolved.toString();
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('安全拦截：无效的上传地址');
  }
  if (parsed.origin !== apiParsed.origin) {
    throw new Error('安全拦截：拒绝向非同源上传地址发送认证凭据');
  }
  return parsed.toString();
}

function validateBinaryTransferUrl(rawUrl: string, apiBase?: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('无效的二进制传输地址');
  }
  if (parsed.protocol === 'https:') {
    return parsed.toString();
  }
  if (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname) && apiBase) {
    const apiParsed = new URL(apiBase);
    if (
      apiParsed.protocol === 'http:' &&
      isLoopbackHost(apiParsed.hostname) &&
      parsed.origin === apiParsed.origin
    ) {
      return parsed.toString();
    }
  }
  throw new Error('安全拦截：仅允许通过 HTTPS 或同源回环地址传输加密数据');
}

async function apiFetch<T>(
  server: ServerConfig,
  accessToken: string,
  path: string,
  init: RequestInit = {}
): Promise<T> {
  const endpoints = resolveEndpoints(server);
  const res = await fetch(`${endpoints.api}${path}`, {
    ...init,
    redirect: 'error',
    headers: defaultHeaders({
      Authorization: `Bearer ${accessToken}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers as Record<string, string> | undefined),
    }),
  });

  if (res.status === 401) {
    const err = new Error('UNAUTHORIZED');
    (err as Error & { status?: number }).status = 401;
    throw err;
  }

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const msg =
      body.message ||
      body.Message ||
      body.ErrorModel?.Message ||
      body.errorModel?.message ||
      `API 请求失败 (${res.status})`;
    const err = new Error(msg);
    (err as Error & { status?: number }).status = res.status;
    throw err;
  }

  if (res.status === 204) return undefined as T;
  const rawText = await res.text();
  if (!rawText.trim()) return undefined as T;
  return JSON.parse(rawText) as T;
}

function makeUnconfirmedError(message: string): Error & { unconfirmed: true } {
  return Object.assign(new Error(message), { unconfirmed: true as const });
}

export function validateFolderResponse(raw: unknown): RawFolder {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw makeUnconfirmedError('UNCONFIRMED_RESPONSE: 服务器返回的文件夹响应无效');
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === 'string' ? obj.id.trim() : '';
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  if (!id || !name) {
    throw makeUnconfirmedError('UNCONFIRMED_RESPONSE: 服务器返回的文件夹缺少必要字段');
  }
  return obj as unknown as RawFolder;
}

export function validateCipherResponse(raw: unknown): RawCipher {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw makeUnconfirmedError('UNCONFIRMED_RESPONSE: 服务器返回的项目响应无效');
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === 'string' ? obj.id.trim() : '';
  const hasType = typeof obj.type === 'number' && Number.isInteger(obj.type);
  const hasPayload = typeof obj.name === 'string' || typeof obj.data === 'string';
  if (!id || !hasType || !hasPayload) {
    throw makeUnconfirmedError('UNCONFIRMED_RESPONSE: 服务器返回的项目缺少必要字段');
  }
  return obj as unknown as RawCipher;
}

export async function syncVault(
  server: ServerConfig,
  accessToken: string
): Promise<SyncResponse> {
  return apiFetch<SyncResponse>(server, accessToken, '/sync?excludeDomains=true', {
    method: 'GET',
  });
}

export async function getAccountRevisionDate(
  server: ServerConfig,
  accessToken: string
): Promise<number | null> {
  const endpoints = resolveEndpoints(server);
  const res = await fetch(`${endpoints.api}/accounts/revision-date`, {
    method: 'GET',
    redirect: 'error',
    headers: {
      ...defaultHeaders(),
      Authorization: `Bearer ${accessToken}`,
    },
  });
  if (res.status === 401) {
    throw Object.assign(new Error('Unauthorized'), { status: 401 });
  }
  if (!res.ok) {
    throw Object.assign(new Error(`Revision HTTP ${res.status}`), { status: res.status });
  }
  const raw = (await res.text()).trim();
  if (!raw || raw === 'null') return null;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

export async function v2RequestApi<T = Record<string, unknown>>(
  server: ServerConfig,
  accessToken: string,
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown
): Promise<T | undefined> {
  const endpoints = resolveEndpoints(server);
  const res = await fetch(`${endpoints.api}${path}`, {
    method,
    redirect: 'error',
    headers: defaultHeaders({
      Authorization: `Bearer ${accessToken}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    }),
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });

  if (res.status === 401) {
    const err = new Error('UNAUTHORIZED');
    (err as Error & { status?: number }).status = 401;
    throw err;
  }

  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const err = new Error(data.message || data.Message || `API 请求失败 (${res.status})`);
    (err as Error & { status?: number }).status = res.status;
    throw err;
  }

  if (res.status === 204) return undefined;
  const rawText = await res.text();
  if (!rawText.trim()) return undefined;
  return JSON.parse(rawText) as T;
}

export async function getCipherApi(
  server: ServerConfig,
  accessToken: string,
  id: string
): Promise<RawCipher> {
  const res = await apiFetch<unknown>(server, accessToken, `/ciphers/${encodeURIComponent(id)}`, {
    method: 'GET',
  });
  return validateCipherResponse(res);
}

export async function createCipherApi(
  server: ServerConfig,
  accessToken: string,
  payload: Record<string, unknown>
): Promise<RawCipher> {
  const res = await apiFetch<unknown>(server, accessToken, '/ciphers', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return validateCipherResponse(res);
}

export async function updateCipherApi(
  server: ServerConfig,
  accessToken: string,
  id: string,
  payload: Record<string, unknown>
): Promise<RawCipher> {
  const res = await apiFetch<unknown>(server, accessToken, `/ciphers/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
  return validateCipherResponse(res);
}

export async function setArchiveApi(server: ServerConfig, token: string, id: string, archived: boolean) {
  await apiFetch<void>(server, token, `/ciphers/${encodeURIComponent(id)}/${archived ? 'archive' : 'unarchive'}`, {method:'PUT'});
}

export async function softDeleteCipherApi(
  server: ServerConfig,
  accessToken: string,
  id: string
): Promise<void> {
  await apiFetch<void>(server, accessToken, `/ciphers/${encodeURIComponent(id)}/delete`, {
    method: 'PUT',
  });
}

export async function restoreCipherApi(
  server: ServerConfig,
  accessToken: string,
  id: string
): Promise<void> {
  await apiFetch<void>(server, accessToken, `/ciphers/${encodeURIComponent(id)}/restore`, {
    method: 'PUT',
  });
}

export async function getAttachmentDownloadInfoApi(
  server: ServerConfig,
  accessToken: string,
  cipherId: string,
  attachmentId: string
): Promise<Record<string, unknown>> {
  return apiFetch<Record<string, unknown>>(
    server,
    accessToken,
    `/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`,
    { method: 'GET' }
  );
}

export async function downloadBinaryUrlApi(
  url: string,
  server?: ServerConfig,
  maxBytes = MAX_BINARY_DOWNLOAD_BYTES
): Promise<Uint8Array> {
  const apiBase = server ? resolveEndpoints(server).api : undefined;
  const safeUrl = validateBinaryTransferUrl(url, apiBase);
  const res = await fetch(safeUrl, { redirect: 'error' });
  if (!res.ok) {
    throw new Error(`附件下载失败 (HTTP ${res.status})`);
  }

  const contentLengthRaw = res.headers?.get?.('content-length');
  if (contentLengthRaw) {
    const declared = Number(contentLengthRaw);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error('附件大小超过 128 MiB 安全限制');
    }
  }

  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error('附件大小超过 128 MiB 安全限制');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error('附件大小超过 128 MiB 安全限制');
  }
  return buf;
}

export async function uploadAttachmentApi(
  server: ServerConfig,
  accessToken: string,
  cipherId: string,
  encryptedFileName: string,
  encryptedKey: string,
  encryptedBlob: Uint8Array
): Promise<RawCipher> {
  const ep = resolveEndpoints(server);
  const blob = new Blob([encryptedBlob as unknown as BlobPart], {
    type: 'application/octet-stream',
  });

  // Try official Bitwarden v2 attachment protocol first
  const initRes = await fetch(`${ep.api}/ciphers/${encodeURIComponent(cipherId)}/attachment/v2`, {
    method: 'POST',
    redirect: 'error',
    headers: defaultHeaders({
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    }),
    body: JSON.stringify({
      key: encryptedKey,
      fileName: encryptedFileName,
      fileSize: encryptedBlob.length,
    }),
  });

  if (initRes.ok) {
    const initVal = (await initRes.json()) as Record<string, unknown>;
    const attId = String(initVal.attachmentId || '');
    const uploadUrl = String(initVal.url || '');
    const fileUploadType = Number(initVal.fileUploadType ?? 0);
    if (uploadUrl) {
      if (fileUploadType === 1) {
        const safePutUrl = validateBinaryTransferUrl(uploadUrl, ep.api);
        const putRes = await fetch(safePutUrl, {
          method: 'PUT',
          redirect: 'error',
          headers: { 'x-ms-blob-type': 'BlockBlob' },
          body: blob,
        });
        if (!putRes.ok) throw new Error(`附件上传失败 (HTTP ${putRes.status})`);
      } else {
        const targetUrl = validateSameOriginUploadUrl(uploadUrl, ep.api);
        const form = new FormData();
        form.append('data', blob, encryptedFileName);
        const upRes = await fetch(targetUrl, {
          method: 'POST',
          redirect: 'error',
          headers: { Authorization: `Bearer ${accessToken}` },
          body: form,
        });
        if (!upRes.ok) throw new Error(`附件上传失败 (HTTP ${upRes.status})`);
      }
    } else if (attId) {
      const form = new FormData();
      form.append('data', blob, encryptedFileName);
      const upRes = await fetch(
        `${ep.api}/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attId)}`,
        {
          method: 'POST',
          redirect: 'error',
          headers: { Authorization: `Bearer ${accessToken}` },
          body: form,
        }
      );
      if (!upRes.ok) throw new Error(`附件上传失败 (HTTP ${upRes.status})`);
    }
    if (initVal.cipherResponse && typeof initVal.cipherResponse === 'object') {
      return initVal.cipherResponse as RawCipher;
    }
    return apiFetch<RawCipher>(server, accessToken, `/ciphers/${encodeURIComponent(cipherId)}`, {
      method: 'GET',
    });
  }

  if (initRes.status === 401) {
    const err = new Error('UNAUTHORIZED');
    (err as Error & { status?: number }).status = 401;
    throw err;
  }

  if (initRes.status === 400 || initRes.status === 403) {
    const rawErrText = await initRes.text().catch(() => '');
    let serverMsg = rawErrText.trim();
    try {
      const parsed = JSON.parse(rawErrText) as {
        message?: string;
        Message?: string;
        ErrorModel?: { Message?: string };
        errorModel?: { message?: string };
      };
      serverMsg =
        parsed.message ||
        parsed.Message ||
        parsed.ErrorModel?.Message ||
        parsed.errorModel?.message ||
        serverMsg;
    } catch {
      // non-JSON response body
    }
    if (/premium/i.test(serverMsg)) {
      const err = new Error(serverMsg || 'Premium status is required to use this feature.');
      (err as Error & { status?: number }).status = initRes.status;
      throw err;
    }
  }

  // Fallback to legacy v1 multipart POST (older Vaultwarden)
  const form = new FormData();
  form.append('key', encryptedKey);
  form.append('data', blob, encryptedFileName);
  const v1Res = await fetch(`${ep.api}/ciphers/${encodeURIComponent(cipherId)}/attachment`, {
    method: 'POST',
    redirect: 'error',
    headers: { Authorization: `Bearer ${accessToken}` },
    body: form,
  });
  if (v1Res.status === 401) {
    const err = new Error('UNAUTHORIZED');
    (err as Error & { status?: number }).status = 401;
    throw err;
  }
  if (!v1Res.ok) {
    const body = await v1Res.json().catch(() => ({}));
    const msg = body.message || body.Message || `附件上传失败 (HTTP ${v1Res.status})`;
    const err = new Error(msg);
    (err as Error & { status?: number }).status = v1Res.status;
    throw err;
  }
  return (await v1Res.json()) as RawCipher;
}

export async function deleteAttachmentApi(
  server: ServerConfig,
  accessToken: string,
  cipherId: string,
  attachmentId: string
): Promise<void> {
  await apiFetch<void>(
    server,
    accessToken,
    `/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`,
    { method: 'DELETE' }
  );
}

export async function createOrgCipherApi(
  server: ServerConfig,
  accessToken: string,
  cipher: Record<string, unknown>,
  collectionIds: string[]
): Promise<RawCipher> {
  const res = await apiFetch<unknown>(server, accessToken, '/ciphers/create', {
    method: 'POST',
    body: JSON.stringify({ cipher, collectionIds }),
  });
  return validateCipherResponse(res);
}

export async function shareCipherApi(
  server: ServerConfig,
  accessToken: string,
  id: string,
  cipher: Record<string, unknown>,
  collectionIds: string[]
): Promise<RawCipher> {
  return apiFetch<RawCipher>(server, accessToken, `/ciphers/${encodeURIComponent(id)}/share`, {
    method: 'PUT',
    body: JSON.stringify({ cipher, collectionIds }),
  });
}

export async function updateCipherCollectionsApi(
  server: ServerConfig,
  accessToken: string,
  id: string,
  collectionIds: string[]
): Promise<void> {
  await apiFetch<void>(server, accessToken, `/ciphers/${encodeURIComponent(id)}/collections`, {
    method: 'PUT',
    body: JSON.stringify({ collectionIds }),
  });
}

export async function createFolderApi(
  server: ServerConfig,
  accessToken: string,
  encryptedName: string
): Promise<RawFolder> {
  const res = await apiFetch<unknown>(server, accessToken, '/folders', {
    method: 'POST',
    body: JSON.stringify({ name: encryptedName }),
  });
  return validateFolderResponse(res);
}

export async function renameFolderApi(
  server: ServerConfig,
  accessToken: string,
  id: string,
  encryptedName: string
): Promise<RawFolder> {
  const res = await apiFetch<unknown>(server, accessToken, `/folders/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify({ name: encryptedName }),
  });
  return validateFolderResponse(res);
}

export async function deleteFolderApi(
  server: ServerConfig,
  accessToken: string,
  id: string
): Promise<void> {
  await apiFetch<void>(server, accessToken, `/folders/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function listSendsApi(
  server: ServerConfig,
  accessToken: string
): Promise<RawSend[]> {
  const res = await apiFetch<{ data?: RawSend[]; Data?: RawSend[] }>(
    server,
    accessToken,
    '/sends',
    { method: 'GET' }
  );
  return res?.data ?? res?.Data ?? [];
}

export async function createSendApi(
  server: ServerConfig,
  accessToken: string,
  payload: Record<string, unknown>
): Promise<RawSend> {
  return apiFetch<RawSend>(server, accessToken, '/sends', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function createFileSendApi(
  server: ServerConfig,
  accessToken: string,
  metadata: Record<string, unknown>,
  encryptedBlob: Uint8Array,
  encryptedFileName: string
): Promise<RawSend> {
  const ep = resolveEndpoints(server);
  const initVal = await apiFetch<Record<string, unknown>>(server, accessToken, '/sends/file/v2', {
    method: 'POST',
    body: JSON.stringify(metadata),
  });
  const sendObj = (initVal.sendResponse ?? initVal) as RawSend;
  const uploadUrl = typeof initVal.url === 'string' ? initVal.url : '';
  const fileUploadType = Number(initVal.fileUploadType ?? 0);

  if (uploadUrl) {
    const blob = new Blob([encryptedBlob as unknown as BlobPart], {
      type: 'application/octet-stream',
    });
    if (fileUploadType === 1) {
      // Azure Blob direct PUT
      const safePutUrl = validateBinaryTransferUrl(uploadUrl, ep.api);
      const putRes = await fetch(safePutUrl, {
        method: 'PUT',
        redirect: 'error',
        headers: { 'x-ms-blob-type': 'BlockBlob' },
        body: blob,
      });
      if (!putRes.ok) {
        throw new Error(`文件上传失败 (HTTP ${putRes.status})`);
      }
    } else {
      // Direct multipart POST (Vaultwarden / self-hosted)
      const targetUrl = validateSameOriginUploadUrl(uploadUrl, ep.api);
      const form = new FormData();
      form.append('data', blob, encryptedFileName);
      const upRes = await fetch(targetUrl, {
        method: 'POST',
        redirect: 'error',
        headers: { Authorization: `Bearer ${accessToken}` },
        body: form,
      });
      if (!upRes.ok) {
        throw new Error(`文件上传失败 (HTTP ${upRes.status})`);
      }
    }
  }

  return sendObj;
}

export async function deleteSendApi(
  server: ServerConfig,
  accessToken: string,
  id: string
): Promise<void> {
  await apiFetch<void>(server, accessToken, `/sends/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function listPendingAuthRequestsApi(
  server: ServerConfig,
  accessToken: string
): Promise<Array<Record<string, unknown>>> {
  let raw: unknown;
  try {
    raw = await apiFetch<unknown>(server, accessToken, '/auth-requests/pending', {
      method: 'GET',
    });
  } catch {
    raw = await apiFetch<unknown>(server, accessToken, '/auth-requests', {
      method: 'GET',
    });
  }
  if (Array.isArray(raw)) return raw as Array<Record<string, unknown>>;
  if (raw && typeof raw === 'object') {
    const obj = raw as { data?: unknown; Data?: unknown };
    if (Array.isArray(obj.data)) return obj.data as Array<Record<string, unknown>>;
    if (Array.isArray(obj.Data)) return obj.Data as Array<Record<string, unknown>>;
  }
  return [];
}

export async function respondAuthRequestApi(
  server: ServerConfig,
  accessToken: string,
  deviceId: string,
  requestId: string,
  encryptedKey: string,
  approved: boolean
): Promise<void> {
  await apiFetch<unknown>(server, accessToken, `/auth-requests/${encodeURIComponent(requestId)}`, {
    method: 'PUT',
    headers: { 'Device-Identifier': deviceId },
    body: JSON.stringify({
      key: encryptedKey,
      masterPasswordHash: null,
      deviceIdentifier: deviceId,
      requestApproved: approved,
    }),
  });
}
