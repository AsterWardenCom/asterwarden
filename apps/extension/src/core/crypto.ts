/**
 * Bitwarden Zero-Knowledge Cryptography Engine
 *
 * Strictly implements Bitwarden's official client specification:
 * - KDF: PBKDF2-HMAC-SHA256 (Type 0) & Argon2id (Type 1 via audited pure-JS @noble/hashes)
 * - Key Stretching: HKDF-Expand (SHA-256) with info "enc" and "mac" (skipping Extract)
 * - Master Password Hash: PBKDF2-HMAC-SHA256(masterKey, password, 1 iter, 32 bytes)
 * - Symmetric Encryption: Type 2 AesCbc256_HmacSha256_B64 (`2.<iv>|<ct>|<mac>`)
 *   with Encrypt-then-MAC and constant-time MAC verification before decryption
 * - Legacy Symmetric Decryption: Type 0 AesCbc256_B64
 * - Asymmetric Decryption: Type 3 (RSA-OAEP-SHA256) & Type 4 (RSA-OAEP-SHA1) for org keys
 */

import { argon2id } from '@noble/hashes/argon2';
import effWordlistRaw from './eff-wordlist.txt?raw';
import { EncryptionType, KdfConfig, KdfType } from './types';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface SymmetricCryptoKey {
  encKey: Uint8Array; // 32 bytes
  macKey: Uint8Array; // 32 bytes
  raw: Uint8Array; // 64 bytes (encKey || macKey)
}

export interface ParsedEncString {
  encryptionType: EncryptionType;
  iv?: Uint8Array;
  data: Uint8Array;
  mac?: Uint8Array;
}

// --- Base64 & Byte Utilities ---

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const sub = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...sub);
  }
  return btoa(binary);
}

export function toUrlSafeBase64(str: string): string {
  return toBase64(textEncoder.encode(str))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function toBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/** Constant-time equality comparison to prevent MAC timing side-channels */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Best-effort zeroization of sensitive key buffers */
export function zeroize(bytes: Uint8Array | null | undefined): void {
  if (!bytes) return;
  bytes.fill(0);
}

export function makeSymmetricKeyFromBytes(raw: Uint8Array): SymmetricCryptoKey {
  if (raw.length === 64) {
    return {
      encKey: raw.slice(0, 32),
      macKey: raw.slice(32, 64),
      raw: raw.slice(0, 64),
    };
  }
  if (raw.length === 32) {
    return {
      encKey: raw.slice(0, 32),
      macKey: new Uint8Array(0),
      raw: raw.slice(0, 32),
    };
  }
  throw new Error(`Invalid symmetric key length: ${raw.length} bytes`);
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

// --- Core WebCrypto Primitives ---

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', toBuffer(data));
  return new Uint8Array(digest);
}

async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    toBuffer(keyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, toBuffer(data));
  return new Uint8Array(sig);
}

async function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  lengthBytes = 32
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: toBuffer(salt),
      iterations,
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

/**
 * Bitwarden HKDF-Expand (RFC 5869 Expand only, treating PRK = 32-byte key directly)
 * For 32-byte output with SHA-256, this is a single block: HMAC-SHA256(prk, info || 0x01)
 */
async function hkdfExpandSha256(
  prk: Uint8Array,
  info: string,
  outputLength = 32
): Promise<Uint8Array> {
  const hashLen = 32;
  const n = Math.ceil(outputLength / hashLen);
  const infoBytes = textEncoder.encode(info);
  const okm = new Uint8Array(n * hashLen);
  let prev: Uint8Array = new Uint8Array(0);

  for (let i = 1; i <= n; i++) {
    const input = concatBytes(prev, infoBytes, new Uint8Array([i]));
    prev = await hmacSha256(prk, input);
    okm.set(prev, (i - 1) * hashLen);
  }
  return okm.slice(0, outputLength);
}

// --- Bitwarden Key Derivation & Stretching ---

/**
 * Derive 32-byte Master Key from Master Password + Email using server's KDF settings.
 */
export async function makeMasterKey(
  password: string,
  email: string,
  kdfConfig: KdfConfig
): Promise<Uint8Array> {
  const normalizedEmail = email.trim().toLowerCase();
  const passwordBytes = textEncoder.encode(password);
  const emailBytes = textEncoder.encode(normalizedEmail);

  if (kdfConfig.kdf === KdfType.PBKDF2_SHA256) {
    const iterations = kdfConfig.kdfIterations;
    if (
      typeof iterations !== 'number' ||
      !Number.isInteger(iterations) ||
      iterations < 5_000 ||
      iterations > 2_000_000
    ) {
      throw new Error(`Invalid PBKDF2 iterations: ${String(iterations)} (allowed 5000..2000000)`);
    }
    return pbkdf2Sha256(passwordBytes, emailBytes, iterations, 32);
  }

  if (kdfConfig.kdf === KdfType.Argon2id) {
    // Bitwarden Argon2id spec: salt = SHA-256(lowercase email), m in KiB = kdfMemory * 1024
    const memoryMiB = kdfConfig.kdfMemory ?? 64;
    const t = kdfConfig.kdfIterations ?? 3;
    const p = kdfConfig.kdfParallelism ?? 4;
    if (
      typeof memoryMiB !== 'number' ||
      !Number.isInteger(memoryMiB) ||
      memoryMiB < 15 ||
      memoryMiB > 1024
    ) {
      throw new Error(`Invalid Argon2id memory: ${String(memoryMiB)} MiB (allowed 15..1024)`);
    }
    if (typeof t !== 'number' || !Number.isInteger(t) || t < 2 || t > 10) {
      throw new Error(`Invalid Argon2id iterations: ${String(t)} (allowed 2..10)`);
    }
    if (typeof p !== 'number' || !Number.isInteger(p) || p < 1 || p > 16) {
      throw new Error(`Invalid Argon2id parallelism: ${String(p)} (allowed 1..16)`);
    }
    const salt = await sha256(emailBytes);
    const m = memoryMiB * 1024;
    return argon2id(passwordBytes, salt, { m, t, p, dkLen: 32 });
  }

  throw new Error(`Unsupported KDF type: ${kdfConfig.kdf}`);
}

/**
 * Stretch 32-byte Master Key into 64-byte SymmetricCryptoKey (32B encKey + 32B macKey)
 */
export async function stretchMasterKey(masterKey: Uint8Array): Promise<SymmetricCryptoKey> {
  if (masterKey.length !== 32) {
    throw new Error('Master key must be 32 bytes');
  }
  const encKey = await hkdfExpandSha256(masterKey, 'enc', 32);
  const macKey = await hkdfExpandSha256(masterKey, 'mac', 32);
  return {
    encKey,
    macKey,
    raw: concatBytes(encKey, macKey),
  };
}

/**
 * Compute Bitwarden server authentication hash:
 * PBKDF2-SHA256(password = masterKey, salt = masterPassword, iterations = 1, 32 bytes) -> Base64
 */
export async function hashMasterPassword(
  password: string,
  masterKey: Uint8Array,
  iterations = 1
): Promise<string> {
  const hash = await pbkdf2Sha256(masterKey, textEncoder.encode(password), iterations, 32);
  return toBase64(hash);
}

// --- EncString Parsing & Serialization ---

export function parseEncString(encString: string): ParsedEncString {
  const dotIdx = encString.indexOf('.');
  if (dotIdx === -1) {
    throw new Error('Invalid EncString: missing encryption type prefix');
  }

  const encryptionType = Number(encString.slice(0, dotIdx)) as EncryptionType;
  const body = encString.slice(dotIdx + 1);
  const parts = body.split('|');

  switch (encryptionType) {
    case EncryptionType.AesCbc256_B64: {
      if (parts.length !== 2) throw new Error('Invalid Type 0 EncString');
      return {
        encryptionType,
        iv: fromBase64(parts[0]),
        data: fromBase64(parts[1]),
      };
    }
    case EncryptionType.AesCbc256_HmacSha256_B64:
    case EncryptionType.AesCbc128_HmacSha256_B64: {
      if (parts.length !== 3) throw new Error('Invalid Type 2 EncString');
      return {
        encryptionType,
        iv: fromBase64(parts[0]),
        data: fromBase64(parts[1]),
        mac: fromBase64(parts[2]),
      };
    }
    case EncryptionType.Rsa2048_OaepSha256_B64:
    case EncryptionType.Rsa2048_OaepSha1_B64: {
      if (parts.length !== 1) throw new Error('Invalid RSA EncString');
      return {
        encryptionType,
        data: fromBase64(parts[0]),
      };
    }
    case EncryptionType.Rsa2048_OaepSha256_HmacSha256_B64:
    case EncryptionType.Rsa2048_OaepSha1_HmacSha256_B64: {
      if (parts.length !== 2) throw new Error('Invalid RSA+HMAC EncString');
      return {
        encryptionType,
        data: fromBase64(parts[0]),
        mac: fromBase64(parts[1]),
      };
    }
    default:
      throw new Error(`Unsupported encryption type: ${encryptionType}`);
  }
}

// --- Symmetric Encrypt / Decrypt ---

export async function encryptBytes(
  plaintext: Uint8Array,
  key: SymmetricCryptoKey
): Promise<string> {
  if (key.encKey.length !== 32 || key.macKey.length !== 32) {
    throw new Error('Type 2 encryption requires a 64-byte SymmetricCryptoKey');
  }

  const iv = randomBytes(16);
  const aesKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(key.encKey),
    { name: 'AES-CBC' },
    false,
    ['encrypt']
  );

  const ciphertextBuf = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv: toBuffer(iv) },
    aesKey,
    toBuffer(plaintext)
  );
  const ciphertext = new Uint8Array(ciphertextBuf);

  // Encrypt-then-MAC: HMAC-SHA256(macKey, iv || ciphertext)
  const macInput = concatBytes(iv, ciphertext);
  const mac = await hmacSha256(key.macKey, macInput);

  return `${EncryptionType.AesCbc256_HmacSha256_B64}.${toBase64(iv)}|${toBase64(ciphertext)}|${toBase64(mac)}`;
}

export async function encryptString(
  plaintext: string,
  key: SymmetricCryptoKey
): Promise<string> {
  return encryptBytes(textEncoder.encode(plaintext), key);
}

const PIN_ARGON2_MEMORY_KIB = 19_456; // 19 MiB (OWASP Argon2id standard)
const PIN_ARGON2_ITERATIONS = 2;
const PIN_ARGON2_PARALLELISM = 1;

/**
 * Wrap raw V1 (64B) or V2 COSE session key bytes with a user-chosen local PIN
 * using Argon2id + HKDF-Expand + Type 2 AES-256-CBC/HMAC-SHA256.
 */
export async function wrapBytesWithPin(
  rawKey: Uint8Array,
  pin: string
): Promise<{ wrappedKey: string; salt: string }> {
  const normalizedPin = pin.trim();
  if (normalizedPin.length < 4) {
    throw new Error('PIN 码至少需要 4 位');
  }
  const saltBytes = randomBytes(16);
  const pinBytes = textEncoder.encode(normalizedPin);
  let derived: Uint8Array | null = null;
  let stretched: SymmetricCryptoKey | null = null;
  try {
    derived = argon2id(pinBytes, saltBytes, {
      m: PIN_ARGON2_MEMORY_KIB,
      t: PIN_ARGON2_ITERATIONS,
      p: PIN_ARGON2_PARALLELISM,
      dkLen: 32,
    });
    stretched = await stretchMasterKey(derived);
    const wrappedKey = await encryptBytes(rawKey, stretched);
    return { wrappedKey, salt: toBase64(saltBytes) };
  } finally {
    zeroize(pinBytes);
    zeroize(derived);
    if (stretched) {
      zeroize(stretched.encKey);
      zeroize(stretched.macKey);
      zeroize(stretched.raw);
    }
  }
}

/**
 * Unwrap raw session key bytes protected by `wrapBytesWithPin`.
 */
export async function unwrapBytesWithPin(
  wrappedKey: string,
  saltB64: string,
  pin: string
): Promise<Uint8Array> {
  const normalizedPin = pin.trim();
  if (!normalizedPin || !wrappedKey.startsWith('2.')) {
    throw new Error('PIN 码无效');
  }
  const saltBytes = fromBase64(saltB64);
  const pinBytes = textEncoder.encode(normalizedPin);
  let derived: Uint8Array | null = null;
  let stretched: SymmetricCryptoKey | null = null;
  try {
    derived = argon2id(pinBytes, saltBytes, {
      m: PIN_ARGON2_MEMORY_KIB,
      t: PIN_ARGON2_ITERATIONS,
      p: PIN_ARGON2_PARALLELISM,
      dkLen: 32,
    });
    stretched = await stretchMasterKey(derived);
    return await decryptToBytesAuthenticated(wrappedKey, stretched);
  } finally {
    zeroize(pinBytes);
    zeroize(derived);
    if (stretched) {
      zeroize(stretched.encKey);
      zeroize(stretched.macKey);
      zeroize(stretched.raw);
    }
  }
}

export async function decryptToBytes(
  encString: string,
  key: SymmetricCryptoKey
): Promise<Uint8Array> {
  const parsed = parseEncString(encString);

  if (parsed.encryptionType === EncryptionType.AesCbc256_HmacSha256_B64) {
    if (!parsed.iv || !parsed.mac) {
      throw new Error('Missing IV or MAC in Type 2 ciphertext');
    }
    if (key.macKey.length !== 32) {
      throw new Error('MAC key required for Type 2 decryption');
    }

    // Verify MAC in constant time BEFORE decrypting (prevents padding oracle attacks)
    const computedMac = await hmacSha256(key.macKey, concatBytes(parsed.iv, parsed.data));
    if (!constantTimeEqual(computedMac, parsed.mac)) {
      throw new Error('MAC verification failed: ciphertext may have been tampered with or wrong key');
    }

    const aesKey = await crypto.subtle.importKey(
      'raw',
      toBuffer(key.encKey),
      { name: 'AES-CBC' },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-CBC', iv: toBuffer(parsed.iv) },
      aesKey,
      toBuffer(parsed.data)
    );
    return new Uint8Array(plainBuf);
  }

  if (parsed.encryptionType === EncryptionType.AesCbc256_B64) {
    if (!parsed.iv) throw new Error('Missing IV in Type 0 ciphertext');
    const aesKey = await crypto.subtle.importKey(
      'raw',
      toBuffer(key.encKey),
      { name: 'AES-CBC' },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-CBC', iv: toBuffer(parsed.iv) },
      aesKey,
      toBuffer(parsed.data)
    );
    return new Uint8Array(plainBuf);
  }

  throw new Error(`Unsupported symmetric encryption type: ${parsed.encryptionType}`);
}

export async function decryptToBytesAuthenticated(
  encString: string,
  key: SymmetricCryptoKey
): Promise<Uint8Array> {
  const parsed = parseEncString(encString);
  if (parsed.encryptionType !== EncryptionType.AesCbc256_HmacSha256_B64) {
    throw new Error(
      `Unauthenticated or unsupported key-wrapping encryption type: ${parsed.encryptionType}`
    );
  }
  return decryptToBytes(encString, key);
}

export async function decryptToString(
  encString: string | null | undefined,
  key: SymmetricCryptoKey
): Promise<string> {
  if (!encString) return '';
  const bytes = await decryptToBytes(encString, key);
  return textDecoder.decode(bytes);
}

// --- Asymmetric RSA-OAEP Decryption (for Organization Keys) ---

export async function rsaDecrypt(
  encString: string,
  privateKeyPkcs8: Uint8Array
): Promise<Uint8Array> {
  const parsed = parseEncString(encString);
  let hashName: 'SHA-256' | 'SHA-1';

  switch (parsed.encryptionType) {
    case EncryptionType.Rsa2048_OaepSha256_B64:
      hashName = 'SHA-256';
      break;
    case EncryptionType.Rsa2048_OaepSha1_B64:
      hashName = 'SHA-1';
      break;
    default:
      throw new Error(`Unsupported RSA encryption type: ${parsed.encryptionType}`);
  }
  if (parsed.mac !== undefined) {
    throw new Error('Unexpected MAC segment on RSA EncString');
  }

  const rsaKey = await crypto.subtle.importKey(
    'pkcs8',
    toBuffer(privateKeyPkcs8),
    { name: 'RSA-OAEP', hash: hashName },
    false,
    ['decrypt']
  );

  const plainBuf = await crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    rsaKey,
    toBuffer(parsed.data)
  );
  return new Uint8Array(plainBuf);
}

/**
 * Unwrap the user's encrypted Symmetric Key (`profile.key` or token `Key`) using stretched Master Key.
 */
export async function decryptUserKey(
  protectedUserKey: string,
  stretchedMasterKey: SymmetricCryptoKey
): Promise<SymmetricCryptoKey> {
  const rawUserKey = await decryptToBytesAuthenticated(protectedUserKey, stretchedMasterKey);
  return makeSymmetricKeyFromBytes(rawUserKey);
}

/**
 * Encrypt bytes with an RSA SPKI public key using Bitwarden Type 4 (RSA-2048 OAEP-SHA1).
 * Used when approving Login-with-Device requests to securely wrap the 64-byte UserKey.
 */
export async function rsaOaepSha1Encrypt(
  publicKeySpkiB64: string,
  plaintext: Uint8Array
): Promise<string> {
  const spkiDer = fromBase64(publicKeySpkiB64);
  const pubKey = await crypto.subtle.importKey(
    'spki',
    toBuffer(spkiDer),
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    false,
    ['encrypt']
  );
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    pubKey,
    toBuffer(plaintext)
  );
  return `${EncryptionType.Rsa2048_OaepSha1_B64}.${toBase64(new Uint8Array(cipherBuf))}`;
}

let cachedEffWords: string[] | null = null;
function getEffWordList(): string[] {
  if (!cachedEffWords) {
    cachedEffWords = effWordlistRaw
      .split(/\r?\n/)
      .map((w) => w.trim())
      .filter(Boolean);
  }
  return cachedEffWords;
}

/**
 * Official Bitwarden Fingerprint Phrase (EFF Long Wordlist — 7,776 words):
 * 1. keyHash = SHA-256(publicKeySpkiDer)
 * 2. fpHash  = HKDF-Expand-SHA256(PRK = keyHash, info = fingerprintMaterial, len = 32)
 * 3. Big-endian 256-bit integer -> 5 words via mod 7776 / div 7776.
 */
export async function computeAuthFingerprintPhrase(
  fingerprintMaterial: string,
  publicKeySpkiB64: string
): Promise<string> {
  const words = getEffWordList();
  const base = BigInt(words.length);
  if (base === 0n) return '';

  let pubBytes: Uint8Array;
  try {
    pubBytes = fromBase64(publicKeySpkiB64);
  } catch {
    pubBytes = textEncoder.encode(publicKeySpkiB64);
  }
  const keyHash = await sha256(pubBytes);
  const fpHash = await hkdfExpandSha256(keyHash, fingerprintMaterial, 32);

  let num = 0n;
  for (const byte of fpHash) {
    num = (num << 8n) | BigInt(byte);
  }
  const phrase: string[] = [];
  for (let i = 0; i < 5; i++) {
    const idx = Number(num % base);
    num = num / base;
    phrase.push(words[idx]);
  }
  return phrase.join('-');
}

/**
 * Generate a fresh 64-byte random SymmetricCryptoKey (used for new cipher keys or demo vault).
 */
export function generateSymmetricKey(): SymmetricCryptoKey {
  return makeSymmetricKeyFromBytes(randomBytes(64));
}
