/**
 * Bitwarden Send Zero-Knowledge Cryptography & Mapper
 *
 * Strictly implements Bitwarden's official Send specification:
 * - 16-byte random seed (stored in URL fragment `#/send/<accessId>/<urlSafeB64(seed)>`)
 * - Send Symmetric Key (64 bytes): HKDF-SHA256(salt = "bitwarden-send", ikm = seed, info = "send")
 * - Encrypted Send Key stored on server: Type 2 AES-256-CBC+HMAC-SHA256(seed, userKey)
 * - Optional Send Password Proof: PBKDF2-SHA256(password, salt = seed, iterations = 100000, 32B) -> Base64
 */

import {
  SymmetricCryptoKey,
  decryptToBytesAuthenticated,
  decryptToString,
  encryptBytes,
  encryptString,
  makeSymmetricKeyFromBytes,
  randomBytes,
  toBase64,
  toBuffer,
} from './crypto';
import { RawSend, SendType, VaultSend } from './types';
import { uint8ArrayToBase64Url } from './webauthn-helper';

const textEncoder = new TextEncoder();
const SEND_KEY_SALT = 'bitwarden-send';
const SEND_KEY_INFO = 'send';
const SEND_PASSWORD_KDF_ITERATIONS = 100000;

// Matches official Bitwarden `AuthType` & Vaultwarden `SendAuthType`
export const SEND_AUTH_TYPE = {
  Email: 0,
  Password: 1,
  None: 2,
} as const;

/**
 * Derive 64-byte Send SymmetricCryptoKey from 16-byte seed via RFC 5869 HKDF-SHA256.
 */
export async function deriveSendSymmetricKey(seed: Uint8Array): Promise<SymmetricCryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', toBuffer(seed), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBuffer(textEncoder.encode(SEND_KEY_SALT)),
      info: toBuffer(textEncoder.encode(SEND_KEY_INFO)),
    },
    ikm,
    64 * 8
  );
  return makeSymmetricKeyFromBytes(new Uint8Array(bits));
}

export async function hashSendPassword(password: string, seed: Uint8Array): Promise<string> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(textEncoder.encode(password)),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: toBuffer(seed),
      iterations: SEND_PASSWORD_KDF_ITERATIONS,
    },
    baseKey,
    32 * 8
  );
  return toBase64(new Uint8Array(bits));
}

export function buildSendShareUrl(webVaultBase: string, accessId: string, seedB64Url: string): string {
  const cleanBase = webVaultBase.replace(/\/+$/, '');
  return `${cleanBase}/#/send/${encodeURIComponent(accessId)}/${encodeURIComponent(seedB64Url)}`;
}

export async function decryptSendWithSeed(
  raw: RawSend,
  seed: Uint8Array,
  webVaultBase: string
): Promise<VaultSend> {
  const sendKey = await deriveSendSymmetricKey(seed);
  const seedB64Url = uint8ArrayToBase64Url(seed);

  const name = await decryptToString(raw.name, sendKey);
  const notes = await decryptToString(raw.notes, sendKey);
  const text = raw.text?.text ? await decryptToString(raw.text.text, sendKey) : '';
  const fileName = raw.file?.fileName ? await decryptToString(raw.file.fileName, sendKey) : '';

  return {
    id: raw.id,
    accessId: raw.accessId,
    type: raw.type,
    name,
    notes,
    text,
    hidden: Boolean(raw.text?.hidden),
    fileName,
    fileSizeName: raw.file?.sizeName || '',
    accessCount: raw.accessCount || 0,
    maxAccessCount: raw.maxAccessCount ?? null,
    deletionDate: raw.deletionDate,
    expirationDate: raw.expirationDate ?? null,
    hasPassword: Boolean(raw.password),
    disabled: Boolean(raw.disabled),
    hideEmail: Boolean(raw.hideEmail),
    shareUrl: buildSendShareUrl(webVaultBase, raw.accessId, seedB64Url),
  };
}

export async function decryptSend(
  raw: RawSend,
  userKey: SymmetricCryptoKey,
  webVaultBase: string
): Promise<VaultSend> {
  const seed = await decryptToBytesAuthenticated(raw.key, userKey);
  return decryptSendWithSeed(raw, seed, webVaultBase);
}

export async function encryptNewTextSend(params: {
  name: string;
  text: string;
  notes?: string;
  hidden?: boolean;
  deletionHours: number;
  maxAccessCount?: number | null;
  password?: string;
  hideEmail?: boolean;
  userKey?: SymmetricCryptoKey;
  wrapSeed?: (seed: Uint8Array) => Promise<string>;
}): Promise<{ payload: Record<string, unknown>; seed: Uint8Array }> {
  const seed = randomBytes(16);
  const sendKey = await deriveSendSymmetricKey(seed);
  const encKey = params.wrapSeed
    ? await params.wrapSeed(seed)
    : await encryptBytes(seed, params.userKey!);
  const deletionDate = new Date(Date.now() + params.deletionHours * 3600_000).toISOString();

  const passwordHash =
    params.password && params.password.length > 0
      ? await hashSendPassword(params.password, seed)
      : null;

  const payload: Record<string, unknown> = {
    type: SendType.Text,
    authType: passwordHash ? SEND_AUTH_TYPE.Password : SEND_AUTH_TYPE.None,
    name: await encryptString(params.name.trim() || '加密文本分享', sendKey),
    notes: params.notes?.trim() ? await encryptString(params.notes.trim(), sendKey) : null,
    key: encKey,
    text: {
      text: await encryptString(params.text, sendKey),
      hidden: Boolean(params.hidden),
    },
    deletionDate,
    expirationDate: null,
    maxAccessCount:
      params.maxAccessCount && params.maxAccessCount > 0 ? params.maxAccessCount : null,
    password: passwordHash,
    emails: null,
    disabled: false,
    hideEmail: params.hideEmail !== false,
  };

  return { payload, seed };
}

/**
 * Bitwarden binary buffer encryption for File Sends:
 * `[type=2 (1B)] [iv (16B)] [mac (32B)] [ciphertext (...)]`
 */
export async function encryptBinaryBuffer(
  plain: Uint8Array,
  key: SymmetricCryptoKey
): Promise<Uint8Array> {
  const iv = randomBytes(16);
  const encCryptoKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(key.encKey),
    { name: 'AES-CBC' },
    false,
    ['encrypt']
  );
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv: toBuffer(iv) },
    encCryptoKey,
    toBuffer(plain)
  );
  const ct = new Uint8Array(ctBuf);

  const macCryptoKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(key.macKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const macInput = new Uint8Array(iv.length + ct.length);
  macInput.set(iv, 0);
  macInput.set(ct, iv.length);
  const macBuf = await crypto.subtle.sign('HMAC', macCryptoKey, toBuffer(macInput));
  const mac = new Uint8Array(macBuf);

  const out = new Uint8Array(1 + 16 + 32 + ct.length);
  out[0] = 2;
  out.set(iv, 1);
  out.set(mac, 17);
  out.set(ct, 49);
  return out;
}

/**
 * Bitwarden binary buffer decryption for Cipher Attachments:
 * Supports type 2 `[type=2 (1B)] [iv (16B)] [mac (32B)] [ciphertext (...)]`
 * and legacy type 0 `[type=0 (1B)] [iv (16B)] [ciphertext (...)]`.
 */
export async function decryptBinaryBuffer(
  blob: Uint8Array,
  key: SymmetricCryptoKey
): Promise<Uint8Array> {
  if (blob.length < 18) {
    throw new Error('加密附件数据不完整');
  }
  const encType = blob[0];
  if (encType === 2) {
    if (blob.length < 1 + 16 + 32 + 16) {
      throw new Error('加密附件数据损坏');
    }
    const iv = blob.slice(1, 17);
    const mac = blob.slice(17, 49);
    const ct = blob.slice(49);

    const macCryptoKey = await crypto.subtle.importKey(
      'raw',
      toBuffer(key.macKey),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const macInput = new Uint8Array(iv.length + ct.length);
    macInput.set(iv, 0);
    macInput.set(ct, iv.length);
    const ok = await crypto.subtle.verify('HMAC', macCryptoKey, toBuffer(mac), toBuffer(macInput));
    if (!ok) {
      throw new Error('附件 MAC 校验失败，密钥不匹配或文件被篡改');
    }

    const encCryptoKey = await crypto.subtle.importKey(
      'raw',
      toBuffer(key.encKey),
      { name: 'AES-CBC' },
      false,
      ['decrypt']
    );
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-CBC', iv: toBuffer(iv) },
      encCryptoKey,
      toBuffer(ct)
    );
    return new Uint8Array(plain);
  }
  if (encType === 0) {
    const iv = blob.slice(1, 17);
    const ct = blob.slice(17);
    const encCryptoKey = await crypto.subtle.importKey(
      'raw',
      toBuffer(key.encKey),
      { name: 'AES-CBC' },
      false,
      ['decrypt']
    );
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-CBC', iv: toBuffer(iv) },
      encCryptoKey,
      toBuffer(ct)
    );
    return new Uint8Array(plain);
  }
  throw new Error(`不支持的附件加密格式 (${encType})`);
}

export async function encryptNewFileSend(params: {
  name: string;
  fileName: string;
  fileBytes: Uint8Array;
  notes?: string;
  deletionHours: number;
  maxAccessCount?: number | null;
  password?: string;
  hideEmail?: boolean;
  userKey?: SymmetricCryptoKey;
  wrapSeed?: (seed: Uint8Array) => Promise<string>;
}): Promise<{
  metadata: Record<string, unknown>;
  encryptedBlob: Uint8Array;
  encryptedFileName: string;
  seed: Uint8Array;
}> {
  const seed = randomBytes(16);
  const sendKey = await deriveSendSymmetricKey(seed);
  const encKey = params.wrapSeed
    ? await params.wrapSeed(seed)
    : await encryptBytes(seed, params.userKey!);
  const deletionDate = new Date(Date.now() + params.deletionHours * 3600_000).toISOString();

  const passwordHash =
    params.password && params.password.length > 0
      ? await hashSendPassword(params.password, seed)
      : null;

  const encryptedFileName = await encryptString(params.fileName, sendKey);
  const encryptedBlob = await encryptBinaryBuffer(params.fileBytes, sendKey);

  const metadata: Record<string, unknown> = {
    type: SendType.File,
    authType: passwordHash ? SEND_AUTH_TYPE.Password : SEND_AUTH_TYPE.None,
    name: await encryptString(params.name.trim() || params.fileName, sendKey),
    notes: params.notes?.trim() ? await encryptString(params.notes.trim(), sendKey) : null,
    key: encKey,
    file: {
      fileName: encryptedFileName,
    },
    fileLength: encryptedBlob.length,
    deletionDate,
    expirationDate: null,
    maxAccessCount:
      params.maxAccessCount && params.maxAccessCount > 0 ? params.maxAccessCount : null,
    password: passwordHash,
    emails: null,
    disabled: false,
    hideEmail: params.hideEmail !== false,
  };

  return { metadata, encryptedBlob, encryptedFileName, seed };
}
