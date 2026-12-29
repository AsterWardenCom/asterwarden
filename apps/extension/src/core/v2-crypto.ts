/**
 * Bitwarden / Vaultwarden Account Encryption V2 Pure-TypeScript MIT Adapter
 *
 * Implements:
 * - XAES-256-GCM (C2SP spec) over native WebCrypto AES-CBC + AES-GCM
 * - AES-256-GCM COSE_Encrypt0 (RFC 9052)
 * - COSE_Sign1 (RFC 9052) verification with ML-DSA-44 (@noble/post-quantum, FIPS 204) & Ed25519 (@noble/curves)
 * - Bitwarden V2 AccountKeys verification (XAES-256-GCM UserKey, SignedPublicKey, SignedSecurityState v2)
 * - Bitwarden V2 DataEnvelope (VaultItem namespace 1, format_version 1, padded CBOR) seal & unseal
 * - Lossless personal item merge (preserves passkeys, password history, empty URI rows, unknown fields)
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { cborDecode, cborEncode, CborTag, cborToPlain, type CborKey, type CborValue } from './cbor';
import {
  decryptToBytes,
  decryptToBytesAuthenticated,
  decryptToString,
  encryptBytes,
  encryptString,
  fromBase64,
  generateSymmetricKey,
  makeSymmetricKeyFromBytes,
  rsaDecrypt,
  rsaOaepSha1Encrypt,
  stretchMasterKey,
  toBase64,
  zeroize,
  type SymmetricCryptoKey,
} from './crypto';
import { decryptBinaryBuffer, encryptBinaryBuffer } from './send-crypto';
import { decryptCipher, type KeyRing } from './cipher-mapper';
import {
  CipherType,
  type DecryptedAttachment,
  type DecryptedCard,
  type DecryptedField,
  type DecryptedIdentity,
  type DecryptedLogin,
  type DecryptedLoginUri,
  type DecryptedSshKey,
  type FieldType,
  type KdfConfig,
  type RawAttachment,
  type RawCipher,
  type RawFolder,
  type RawOrganization,
  type SyncResponse,
  type TokenSuccessResponse,
  type UriMatchType,
  type V2AccountKeys,
  type V2Cipher,
  type VaultCollection,
  type VaultFolder,
  type VaultItem,
  type VaultOrganization,
} from './types';

// IANA COSE & Bitwarden private-use constants
const ALG_A256GCM = 3;
const ALG_EDDSA = -8;
const ALG_ML_DSA_44 = -48;
const ALG_XAES_256_GCM = -70010;

const KTY_OKP = 1;
const KTY_SYMMETRIC = 4;
const KTY_AKP = 7;

const CRV_ED25519 = 6;

const HDR_ALG = 1;
const HDR_CONTENT_TYPE = 3;
const HDR_KID = 4;
const HDR_IV = 5;
const HDR_SIGNING_NAMESPACE = -80000;
const HDR_SAFE_CONTENT_NAMESPACE = -80001;
const HDR_SAFE_OBJECT_NAMESPACE = -80002;

const KEY_KTY = 1;
const KEY_KID = 2;
const KEY_ALG = 3;
const KEY_OPS = 4;

const KEY_OP_SIGN = 1;
const KEY_OP_VERIFY = 2;
const KEY_OP_ENCRYPT = 3;
const KEY_OP_DECRYPT = 4;
const KEY_OP_WRAP_KEY = 5;
const KEY_OP_UNWRAP_KEY = 6;

const COAP_OCTET_STREAM = 42;
const COAP_CBOR = 60;
const COAP_COSE_KEY = 101;
const COAP_PKCS8 = 284;

const CONTENT_TYPE_PADDED_UTF8 = 'application/x.bitwarden.utf8-padded';
const CONTENT_TYPE_PADDED_CBOR = 'application/x.bitwarden.cbor-padded';

const SIGNING_NS_PUBLIC_KEY = 1;
const SIGNING_NS_SECURITY_STATE = 2;
const SAFE_OBJ_DATA_ENVELOPE = 2;
const SAFE_CONTENT_VAULT_ITEM = 1;

const TEXT_PAD_BLOCK_SIZE = 32;
const DATA_ENVELOPE_PADDING_SIZE = 64;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true });

export interface V2SymmetricKey {
  alg: typeof ALG_XAES_256_GCM | typeof ALG_A256GCM;
  keyId: Uint8Array; // 16-byte UUID
  keyBytes: Uint8Array; // 32 bytes
  keyOps: number[];
}

interface ParsedCoseEncrypt0 {
  protectedBytes: Uint8Array;
  protectedHeader: Map<CborKey, CborValue>;
  unprotectedHeader: Map<CborKey, CborValue>;
  ciphertext: Uint8Array;
}

interface ParsedCoseSign1 {
  protectedBytes: Uint8Array;
  protectedHeader: Map<CborKey, CborValue>;
  payload: Uint8Array;
  signature: Uint8Array;
}

export interface V2ContentBlob {
  name: string;
  notes: string | null;
  typeData: Record<string, unknown>;
  fields: Array<Record<string, unknown>>;
  extra: Record<string, unknown>;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function bytesToKeyIdHex(bytes: Uint8Array): string {
  if (bytes.length !== 16) throw new Error('Invalid key ID length');
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, '');
  if (hex.length !== 32 || !/^[0-9a-f]+$/i.test(hex)) throw new Error('Invalid UUID');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function padBytes(data: Uint8Array, minLength: number): Uint8Array {
  const padLen = Math.max(1, minLength - data.length);
  if (padLen > 255) throw new Error('Invalid padding length');
  const out = new Uint8Array(data.length + padLen);
  out.set(data, 0);
  out.fill(padLen, data.length);
  return out;
}

export function unpadBytes(padded: Uint8Array): Uint8Array {
  if (padded.length === 0) throw new Error('Empty padded buffer');
  const padLen = padded[padded.length - 1];
  if (padLen === 0 || padLen > padded.length) throw new Error('Invalid padding');
  let diff = 0;
  for (let i = padded.length - padLen; i < padded.length; i++) {
    diff |= padded[i] ^ padLen;
  }
  if (diff !== 0) throw new Error('Invalid padding');
  return padded.subarray(0, padded.length - padLen);
}

// ============================================================================
// XAES-256-GCM (C2SP spec) over native WebCrypto AES-CBC + AES-GCM
// ============================================================================

async function aes256EcbBlock(cbcKey: CryptoKey, block16: Uint8Array): Promise<Uint8Array> {
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv: new Uint8Array(16) },
    cbcKey,
    block16 as BufferSource,
  );
  return new Uint8Array(ct, 0, 16);
}

function cmacDouble(L: Uint8Array): Uint8Array {
  const K1 = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const b = L[i];
    K1[i] = ((b << 1) | carry) & 0xff;
    carry = (b >>> 7) & 1;
  }
  if (carry) K1[15] ^= 0x87;
  return K1;
}

async function xaesDeriveSubkey(key32: Uint8Array, nonce24: Uint8Array): Promise<Uint8Array> {
  if (key32.length !== 32) throw new Error('XAES-256-GCM requires 32-byte key');
  if (nonce24.length !== 24) throw new Error('XAES-256-GCM requires 24-byte nonce');
  const cbcKey = await crypto.subtle.importKey(
    'raw',
    key32 as BufferSource,
    { name: 'AES-CBC' },
    false,
    ['encrypt'],
  );
  const L = await aes256EcbBlock(cbcKey, new Uint8Array(16));
  const K1 = cmacDouble(L);

  const m1 = new Uint8Array(16);
  m1[0] = 0x00;
  m1[1] = 0x01;
  m1[2] = 0x58; // 'X'
  m1[3] = 0x00;
  m1.set(nonce24.subarray(0, 12), 4);
  for (let i = 0; i < 16; i++) m1[i] ^= K1[i];

  const m2 = new Uint8Array(16);
  m2[0] = 0x00;
  m2[1] = 0x02;
  m2[2] = 0x58; // 'X'
  m2[3] = 0x00;
  m2.set(nonce24.subarray(0, 12), 4);
  for (let i = 0; i < 16; i++) m2[i] ^= K1[i];

  const [part1, part2] = await Promise.all([
    aes256EcbBlock(cbcKey, m1),
    aes256EcbBlock(cbcKey, m2),
  ]);
  const subkey = new Uint8Array(32);
  subkey.set(part1, 0);
  subkey.set(part2, 16);
  return subkey;
}

export async function xaes256GcmEncrypt(
  key32: Uint8Array,
  nonce24: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subkey = await xaesDeriveSubkey(key32, nonce24);
  try {
    const gcmKey = await crypto.subtle.importKey(
      'raw',
      subkey as BufferSource,
      { name: 'AES-GCM' },
      false,
      ['encrypt'],
    );
    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce24.subarray(12, 24) as BufferSource,
        additionalData: aad as BufferSource,
      },
      gcmKey,
      plaintext as BufferSource,
    );
    return new Uint8Array(ct);
  } finally {
    zeroize(subkey);
  }
}

export async function xaes256GcmDecrypt(
  key32: Uint8Array,
  nonce24: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subkey = await xaesDeriveSubkey(key32, nonce24);
  try {
    const gcmKey = await crypto.subtle.importKey(
      'raw',
      subkey as BufferSource,
      { name: 'AES-GCM' },
      false,
      ['decrypt'],
    );
    const pt = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce24.subarray(12, 24) as BufferSource,
        additionalData: aad as BufferSource,
      },
      gcmKey,
      ciphertext as BufferSource,
    );
    return new Uint8Array(pt);
  } finally {
    zeroize(subkey);
  }
}

async function aes256GcmEncrypt(
  key32: Uint8Array,
  nonce12: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const gcmKey = await crypto.subtle.importKey(
    'raw',
    key32 as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce12 as BufferSource, additionalData: aad as BufferSource },
    gcmKey,
    plaintext as BufferSource,
  );
  return new Uint8Array(ct);
}

async function aes256GcmDecrypt(
  key32: Uint8Array,
  nonce12: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const gcmKey = await crypto.subtle.importKey(
    'raw',
    key32 as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  );
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce12 as BufferSource, additionalData: aad as BufferSource },
    gcmKey,
    ciphertext as BufferSource,
  );
  return new Uint8Array(pt);
}

// ============================================================================
// COSE_Key, COSE_Encrypt0, COSE_Sign1
// ============================================================================

export function parseSymmetricCoseKey(coseKeyBytes: Uint8Array): V2SymmetricKey {
  const raw = cborDecode(coseKeyBytes);
  const map = raw instanceof CborTag ? raw.value : raw;
  if (!(map instanceof Map)) throw new Error('Invalid COSE_Key');
  const kty = map.get(KEY_KTY);
  const kid = map.get(KEY_KID);
  const alg = map.get(KEY_ALG);
  const ops = map.get(KEY_OPS);
  const k = map.get(-1);
  if (
    kty !== KTY_SYMMETRIC ||
    !(kid instanceof Uint8Array) ||
    kid.length !== 16 ||
    !(k instanceof Uint8Array) ||
    k.length !== 32
  ) {
    throw new Error('Invalid symmetric COSE_Key fields');
  }
  if (alg !== ALG_XAES_256_GCM && alg !== ALG_A256GCM) {
    throw new Error(`Unsupported symmetric COSE_Key algorithm: ${String(alg)}`);
  }
  const keyOps = Array.isArray(ops) ? ops.filter((x): x is number => typeof x === 'number') : [];
  return { alg, keyId: kid, keyBytes: k, keyOps };
}

export function encodeSymmetricCoseKey(key: V2SymmetricKey): Uint8Array {
  const map = new Map<CborKey, CborValue>([
    [KEY_KTY, KTY_SYMMETRIC],
    [KEY_KID, key.keyId],
    [KEY_ALG, key.alg],
    [KEY_OPS, key.keyOps],
    [-1, key.keyBytes],
  ]);
  return cborEncode(map);
}

function makeSymmetricKey(alg: typeof ALG_XAES_256_GCM | typeof ALG_A256GCM): V2SymmetricKey {
  const keyBytes = new Uint8Array(32);
  const keyId = new Uint8Array(16);
  crypto.getRandomValues(keyBytes);
  crypto.getRandomValues(keyId);
  // Set RFC 4122 UUID v4 version/variant bits
  keyId[6] = (keyId[6] & 0x0f) | 0x40;
  keyId[8] = (keyId[8] & 0x3f) | 0x80;
  const keyOps =
    alg === ALG_XAES_256_GCM
      ? [KEY_OP_ENCRYPT, KEY_OP_DECRYPT, KEY_OP_WRAP_KEY, KEY_OP_UNWRAP_KEY]
      : [KEY_OP_ENCRYPT, KEY_OP_DECRYPT];
  return { alg, keyId, keyBytes, keyOps };
}

function parseCoseEncrypt0(bytes: Uint8Array): ParsedCoseEncrypt0 {
  let decoded = cborDecode(bytes);
  if (decoded instanceof CborTag) {
    if (decoded.tag !== 16) throw new Error('Unexpected CBOR tag for COSE_Encrypt0');
    decoded = decoded.value;
  }
  if (!Array.isArray(decoded) || decoded.length !== 3) {
    throw new Error('Invalid COSE_Encrypt0 structure');
  }
  const [prot, unprot, ct] = decoded;
  if (!(prot instanceof Uint8Array) || !(unprot instanceof Map) || !(ct instanceof Uint8Array)) {
    throw new Error('Invalid COSE_Encrypt0 elements');
  }
  const protMap = prot.length === 0 ? new Map<CborKey, CborValue>() : cborDecode(prot);
  if (!(protMap instanceof Map)) throw new Error('Invalid COSE_Encrypt0 protected header');
  return {
    protectedBytes: prot,
    protectedHeader: protMap,
    unprotectedHeader: unprot,
    ciphertext: ct,
  };
}

function buildEncrypt0Aad(protectedBytes: Uint8Array): Uint8Array {
  return cborEncode(['Encrypt0', protectedBytes, new Uint8Array(0)]);
}

async function decryptCoseEncrypt0(
  bytes: Uint8Array,
  key: V2SymmetricKey,
): Promise<{ plaintext: Uint8Array; header: Map<CborKey, CborValue> }> {
  const msg = parseCoseEncrypt0(bytes);
  const alg = msg.protectedHeader.get(HDR_ALG);
  if (alg !== key.alg) throw new Error('COSE_Encrypt0 algorithm mismatch');
  const kid = msg.protectedHeader.get(HDR_KID);
  if (kid instanceof Uint8Array && !bytesEqual(kid, key.keyId)) {
    throw new Error('COSE_Encrypt0 key ID mismatch');
  }
  const iv = msg.unprotectedHeader.get(HDR_IV);
  if (!(iv instanceof Uint8Array)) throw new Error('Missing COSE_Encrypt0 IV');
  const aad = buildEncrypt0Aad(msg.protectedBytes);
  let pt: Uint8Array;
  if (key.alg === ALG_XAES_256_GCM) {
    pt = await xaes256GcmDecrypt(key.keyBytes, iv, msg.ciphertext, aad);
  } else {
    pt = await aes256GcmDecrypt(key.keyBytes, iv, msg.ciphertext, aad);
  }
  if (msg.protectedHeader.get(HDR_CONTENT_TYPE) === CONTENT_TYPE_PADDED_UTF8) {
    pt = unpadBytes(pt);
  }
  return { plaintext: pt, header: msg.protectedHeader };
}

async function encryptCoseEncrypt0(
  protectedHeader: Map<CborKey, CborValue>,
  plaintext: Uint8Array,
  key: V2SymmetricKey,
): Promise<Uint8Array> {
  const hdr = new Map<CborKey, CborValue>(protectedHeader);
  hdr.set(HDR_ALG, key.alg);
  if (!hdr.has(HDR_KID)) hdr.set(HDR_KID, key.keyId);

  let pt = plaintext;
  if (hdr.get(HDR_CONTENT_TYPE) === CONTENT_TYPE_PADDED_UTF8) {
    const minLen = TEXT_PAD_BLOCK_SIZE * (1 + Math.floor(pt.length / TEXT_PAD_BLOCK_SIZE));
    pt = padBytes(pt, minLen);
  }
  const protectedBytes = cborEncode(hdr);
  const aad = buildEncrypt0Aad(protectedBytes);
  const nonce = new Uint8Array(key.alg === ALG_XAES_256_GCM ? 24 : 12);
  crypto.getRandomValues(nonce);
  const ct =
    key.alg === ALG_XAES_256_GCM
      ? await xaes256GcmEncrypt(key.keyBytes, nonce, pt, aad)
      : await aes256GcmEncrypt(key.keyBytes, nonce, pt, aad);
  const unprotected = new Map<CborKey, CborValue>([[HDR_IV, nonce]]);
  // coset CoseEncrypt0::to_vec encodes untagged 3-element array
  return cborEncode([protectedBytes, unprotected, ct]);
}

function parseCoseSign1(bytes: Uint8Array): ParsedCoseSign1 {
  let decoded = cborDecode(bytes);
  if (decoded instanceof CborTag) {
    if (decoded.tag !== 18) throw new Error('Unexpected CBOR tag for COSE_Sign1');
    decoded = decoded.value;
  }
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new Error('Invalid COSE_Sign1 structure');
  }
  const [prot, , payload, sig] = decoded;
  if (!(prot instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(sig instanceof Uint8Array)) {
    throw new Error('Invalid COSE_Sign1 elements');
  }
  const protMap = cborDecode(prot);
  if (!(protMap instanceof Map)) throw new Error('Invalid COSE_Sign1 protected header');
  return {
    protectedBytes: prot,
    protectedHeader: protMap,
    payload,
    signature: sig,
  };
}

interface ParsedVerifyingKey {
  alg: typeof ALG_ML_DSA_44 | typeof ALG_EDDSA;
  keyId: Uint8Array;
  pubBytes: Uint8Array;
}

function parseVerifyingCoseKey(coseBytes: Uint8Array): ParsedVerifyingKey {
  const raw = cborDecode(coseBytes);
  const map = raw instanceof CborTag ? raw.value : raw;
  if (!(map instanceof Map)) throw new Error('Invalid verifying COSE_Key');
  const kty = map.get(KEY_KTY);
  const kid = map.get(KEY_KID);
  const alg = map.get(KEY_ALG);
  if (!(kid instanceof Uint8Array) || kid.length !== 16) throw new Error('Invalid verifying key ID');
  if (kty === KTY_AKP && alg === ALG_ML_DSA_44) {
    const pub = map.get(-1);
    if (!(pub instanceof Uint8Array) || pub.length !== 1312) {
      throw new Error('Invalid ML-DSA-44 public key');
    }
    return { alg: ALG_ML_DSA_44, keyId: kid, pubBytes: pub };
  }
  if (kty === KTY_OKP && alg === ALG_EDDSA) {
    const crv = map.get(-1);
    const x = map.get(-2);
    if (crv !== CRV_ED25519 || !(x instanceof Uint8Array) || x.length !== 32) {
      throw new Error('Invalid Ed25519 public key');
    }
    return { alg: ALG_EDDSA, keyId: kid, pubBytes: x };
  }
  throw new Error('Unsupported verifying key algorithm');
}

function deriveVerifyingKeyFromSigningCoseKey(coseBytes: Uint8Array): ParsedVerifyingKey {
  const raw = cborDecode(coseBytes);
  const map = raw instanceof CborTag ? raw.value : raw;
  if (!(map instanceof Map)) throw new Error('Invalid signing COSE_Key');
  const kty = map.get(KEY_KTY);
  const kid = map.get(KEY_KID);
  const alg = map.get(KEY_ALG);
  if (!(kid instanceof Uint8Array) || kid.length !== 16) throw new Error('Invalid signing key ID');
  if (kty === KTY_AKP && alg === ALG_ML_DSA_44) {
    const seed = map.get(-2);
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
      throw new Error('Invalid ML-DSA-44 seed');
    }
    const { publicKey } = ml_dsa44.keygen(seed);
    return { alg: ALG_ML_DSA_44, keyId: kid, pubBytes: publicKey };
  }
  if (kty === KTY_OKP && alg === ALG_EDDSA) {
    const crv = map.get(-1);
    const d = map.get(-4);
    if (crv !== CRV_ED25519 || !(d instanceof Uint8Array) || d.length !== 32) {
      throw new Error('Invalid Ed25519 private key');
    }
    const publicKey = ed25519.getPublicKey(d);
    return { alg: ALG_EDDSA, keyId: kid, pubBytes: publicKey };
  }
  throw new Error('Unsupported signing key algorithm');
}

export function verifyCoseSign1(
  coseSign1B64: string,
  vk: ParsedVerifyingKey,
  expectedNamespace: number,
): Record<string, unknown> {
  const msg = parseCoseSign1(fromBase64(coseSign1B64));
  const alg = msg.protectedHeader.get(HDR_ALG);
  if (alg !== vk.alg) throw new Error('Signature algorithm mismatch');
  const ns = msg.protectedHeader.get(HDR_SIGNING_NAMESPACE);
  if (ns !== expectedNamespace) throw new Error('Invalid signing namespace');
  const ct = msg.protectedHeader.get(HDR_CONTENT_TYPE);
  if (ct !== COAP_CBOR) throw new Error('Unsupported signed content format');

  const sigStructure = cborEncode([
    'Signature1',
    msg.protectedBytes,
    new Uint8Array(0),
    msg.payload,
  ]);

  let valid = false;
  if (vk.alg === ALG_ML_DSA_44) {
    valid = ml_dsa44.verify(msg.signature, sigStructure, vk.pubBytes);
  } else {
    valid = ed25519.verify(msg.signature, sigStructure, vk.pubBytes);
  }
  if (!valid) throw new Error('COSE_Sign1 verification failed');

  const decoded = cborToPlain(cborDecode(msg.payload));
  if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
    throw new Error('Invalid signed payload');
  }
  return decoded as Record<string, unknown>;
}

async function deriveRsaSpkiFromPkcs8(pkcs8Der: Uint8Array): Promise<Uint8Array> {
  const privKey = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8Der as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    true,
    ['decrypt'],
  );
  const jwk = await crypto.subtle.exportKey('jwk', privKey);
  const pubKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RSA-OAEP', ext: true },
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    true,
    ['encrypt'],
  );
  return new Uint8Array(await crypto.subtle.exportKey('spki', pubKey));
}

// ============================================================================
// EncString type 7 & MasterKey -> V2 UserKey
// ============================================================================

function parseType7Bytes(enc: string): Uint8Array {
  if (!enc.startsWith('7.')) throw new Error('Expected type 7 EncString');
  return fromBase64(enc.slice(2));
}

export async function decryptV2UserKey(
  protectedKey: string,
  masterKey: Uint8Array,
): Promise<V2SymmetricKey> {
  if (!protectedKey.startsWith('2.')) throw new Error('Expected type 2 protected user key');
  const stretched = await stretchMasterKey(masterKey);
  let raw: Uint8Array | null = null;
  try {
    raw = await decryptToBytesAuthenticated(protectedKey, stretched);
    if (raw.length <= 64) throw new Error('Not a V2 COSE user key');
    const unpadded = unpadBytes(raw);
    const key = parseSymmetricCoseKey(unpadded);
    if (key.alg !== ALG_XAES_256_GCM) {
      throw new Error('V2 user key must be XAES-256-GCM');
    }
    return key;
  } finally {
    zeroize(stretched.encKey);
    zeroize(stretched.macKey);
    zeroize(stretched.raw);
    if (raw) zeroize(raw);
  }
}

export function isV2SyncResponse(sync: SyncResponse): boolean {
  const keys = sync.profile?.accountKeys;
  return Boolean(
    keys &&
      keys.securityState?.securityVersion === 2 &&
      keys.publicKeyEncryptionKeyPair?.wrappedPrivateKey?.startsWith('7.') &&
      keys.signatureKeyPair?.wrappedSigningKey?.startsWith('7.'),
  );
}

export function bindV2Login(
  sync: SyncResponse,
  token: TokenSuccessResponse,
  email: string,
  kdf: KdfConfig,
): string | null {
  const opts = token.UserDecryptionOptions as Record<string, unknown> | undefined;
  const unlock = opts?.masterPasswordUnlock as Record<string, unknown> | undefined;
  const params = unlock?.kdf as Record<string, unknown> | undefined;
  if (!opts || !unlock || !params) throw new Error('Missing V2 decryption options');

  const normEmail = email.trim().toLowerCase();
  const salt = typeof unlock.salt === 'string' ? unlock.salt.trim().toLowerCase() : '';
  if (
    sync.profile.email.trim().toLowerCase() !== normEmail ||
    !sync.profile.id ||
    salt !== normEmail ||
    params.kdfType !== kdf.kdf ||
    params.iterations !== kdf.kdfIterations ||
    (kdf.kdf === 1 &&
      (params.memory !== (kdf.kdfMemory ?? 64) ||
        params.parallelism !== (kdf.kdfParallelism ?? 4))) ||
    kdf.kdf > 1 ||
    (token.Key && token.Key !== sync.profile.key) ||
    unlock.masterKeyWrappedUserKey !== sync.profile.key
  ) {
    throw new Error('V2 login parameter binding failed');
  }

  let userKeyId: string | null = null;
  for (const cand of [opts.userKeyId, unlock.containedKeyId]) {
    if (cand !== null && cand !== undefined) {
      if (typeof cand !== 'string' || !cand) throw new Error('Invalid V2 userKeyId');
      if (userKeyId && userKeyId !== cand) throw new Error('Conflicting V2 userKeyId');
      userKeyId = cand;
    }
  }
  return userKeyId;
}

// ============================================================================
// V2 Session: Account Verification, Vault Read, Lossless Seal & Personal Write
// ============================================================================

export class V2Session {
  readonly userKeyIdHex: string;

  constructor(readonly userKey: V2SymmetricKey) {
    this.userKeyIdHex = bytesToKeyIdHex(userKey.keyId);
  }

  static async open(sync: SyncResponse, masterKey: Uint8Array): Promise<V2Session> {
    const userKey = await decryptV2UserKey(sync.profile.key, masterKey);
    const session = new V2Session(userKey);
    await session.verifyAccount(sync);
    return session;
  }

  static fromSerializedKey(coseKeyBytes: Uint8Array): V2Session {
    let key: V2SymmetricKey;
    try {
      key = parseSymmetricCoseKey(coseKeyBytes);
    } catch {
      // Tolerate bitwarden-crypto PKCS7-like padded COSE keys (>= 65 bytes with trailing pad byte(s))
      key = parseSymmetricCoseKey(unpadBytes(coseKeyBytes));
    }
    if (key.alg !== ALG_XAES_256_GCM) throw new Error('Invalid cached V2 user key');
    return new V2Session(key);
  }

  exportUserKeyCoseBytes(): Uint8Array {
    return encodeSymmetricCoseKey(this.userKey);
  }

  serializeKey(): Uint8Array {
    return this.exportUserKeyCoseBytes();
  }

  async verifyAccount(sync: SyncResponse, expectedUserKeyId?: string | null): Promise<void> {
    const keys: V2AccountKeys | null | undefined = sync.profile.accountKeys;
    if (!keys) throw new Error('Missing V2 accountKeys');
    if (expectedUserKeyId && expectedUserKeyId !== this.userKeyIdHex) {
      throw new Error('V2 userKeyId mismatch');
    }
    if (
      sync.profile.privateKey &&
      sync.profile.privateKey !== keys.publicKeyEncryptionKeyPair.wrappedPrivateKey
    ) {
      throw new Error('Profile privateKey mismatch');
    }
    if (keys.securityState.securityVersion !== 2) {
      throw new Error('Unsupported V2 securityVersion');
    }

    // 1. Unwrap signing key & verify verifyingKey matches derived public key
    const { plaintext: signingKeyBytes } = await decryptCoseEncrypt0(
      parseType7Bytes(keys.signatureKeyPair.wrappedSigningKey),
      this.userKey,
    );
    let derivedVk: ParsedVerifyingKey;
    try {
      derivedVk = deriveVerifyingKeyFromSigningCoseKey(signingKeyBytes);
    } finally {
      zeroize(signingKeyBytes);
    }
    const publishedVk = parseVerifyingCoseKey(fromBase64(keys.signatureKeyPair.verifyingKey));
    if (
      derivedVk.alg !== publishedVk.alg ||
      !bytesEqual(derivedVk.keyId, publishedVk.keyId) ||
      !bytesEqual(derivedVk.pubBytes, publishedVk.pubBytes)
    ) {
      throw new Error('V2 verifyingKey mismatch');
    }

    // 2. Verify SignedSecurityState (version === 2)
    const secState = verifyCoseSign1(
      keys.securityState.securityState,
      derivedVk,
      SIGNING_NS_SECURITY_STATE,
    );
    if (secState.version !== 2) {
      throw new Error('Invalid signed security state version');
    }

    // 3. Unwrap RSA private key, derive SPKI public key, and verify SignedPublicKey
    const { plaintext: privPkcs8 } = await decryptCoseEncrypt0(
      parseType7Bytes(keys.publicKeyEncryptionKeyPair.wrappedPrivateKey),
      this.userKey,
    );
    let derivedSpki: Uint8Array;
    try {
      derivedSpki = await deriveRsaSpkiFromPkcs8(privPkcs8);
    } finally {
      zeroize(privPkcs8);
    }
    if (toBase64(derivedSpki) !== keys.publicKeyEncryptionKeyPair.publicKey) {
      throw new Error('V2 RSA publicKey mismatch');
    }

    const signedPub = verifyCoseSign1(
      keys.publicKeyEncryptionKeyPair.signedPublicKey,
      derivedVk,
      SIGNING_NS_PUBLIC_KEY,
    );
    if (
      signedPub.algorithm !== 0 ||
      signedPub.contentFormat !== 0 ||
      !(signedPub.publicKey instanceof Uint8Array) ||
      !bytesEqual(signedPub.publicKey, derivedSpki)
    ) {
      throw new Error('V2 SignedPublicKey verification failed');
    }
  }

  async decryptFolderName(encName: string): Promise<string> {
    const { plaintext } = await decryptCoseEncrypt0(parseType7Bytes(encName), this.userKey);
    return utf8Dec.decode(plaintext);
  }

  async encryptFolderName(name: string): Promise<string> {
    const hdr = new Map<CborKey, CborValue>([
      [HDR_KID, this.userKey.keyId],
      [HDR_CONTENT_TYPE, CONTENT_TYPE_PADDED_UTF8],
    ]);
    const bytes = await encryptCoseEncrypt0(hdr, utf8Enc.encode(name), this.userKey);
    return `7.${toBase64(bytes)}`;
  }

  async encryptBytes(raw: Uint8Array): Promise<string> {
    const hdr = new Map<CborKey, CborValue>([
      [HDR_KID, this.userKey.keyId],
      [HDR_CONTENT_TYPE, COAP_OCTET_STREAM],
    ]);
    const bytes = await encryptCoseEncrypt0(hdr, raw, this.userKey);
    return `7.${toBase64(bytes)}`;
  }

  async decryptBytes(enc: string): Promise<Uint8Array> {
    const { plaintext } = await decryptCoseEncrypt0(parseType7Bytes(enc), this.userKey);
    return plaintext;
  }

  async unwrapItemKey(wrappedKey: string): Promise<V2SymmetricKey | SymmetricCryptoKey> {
    const { plaintext, header } = await decryptCoseEncrypt0(
      parseType7Bytes(wrappedKey),
      this.userKey,
    );
    const ct = header.get(HDR_CONTENT_TYPE);
    if (ct === COAP_COSE_KEY) {
      return parseSymmetricCoseKey(plaintext);
    }
    // BitwardenLegacyKey or OctetStream
    if (plaintext.length === 64) {
      return makeSymmetricKeyFromBytes(plaintext);
    }
    if (plaintext.length > 64) {
      return parseSymmetricCoseKey(unpadBytes(plaintext));
    }
    throw new Error('Unsupported item key format');
  }

  private async unwrapCek(
    wrappedCek: string,
    itemKey: V2SymmetricKey | SymmetricCryptoKey,
  ): Promise<V2SymmetricKey> {
    if (wrappedCek.startsWith('7.')) {
      if (!('alg' in itemKey)) throw new Error('Type 7 wrapped_cek requires COSE item key');
      const { plaintext, header } = await decryptCoseEncrypt0(
        parseType7Bytes(wrappedCek),
        itemKey,
      );
      if (header.get(HDR_CONTENT_TYPE) === COAP_COSE_KEY) {
        return parseSymmetricCoseKey(plaintext);
      }
      return parseSymmetricCoseKey(unpadBytes(plaintext));
    }
    if (wrappedCek.startsWith('2.')) {
      if ('alg' in itemKey) throw new Error('Type 2 wrapped_cek requires legacy CBC-HMAC item key');
      const raw = await decryptToBytesAuthenticated(wrappedCek, itemKey);
      try {
        if (raw.length <= 64) throw new Error('Expected padded COSE CEK');
        return parseSymmetricCoseKey(unpadBytes(raw));
      } finally {
        zeroize(raw);
      }
    }
    throw new Error('Unsupported wrapped_cek format');
  }

  async openCipherContent(raw: V2Cipher): Promise<V2ContentBlob> {
    if (!raw.key || !raw.data) throw new Error('Missing V2 cipher key or data');
    const itemKey = await this.unwrapItemKey(raw.key);
    try {
      return await this.openCipherContentWithKey(raw, itemKey);
    } finally {
      zeroizeKey(itemKey);
    }
  }

  private async openCipherContentWithKey(
    raw: V2Cipher,
    itemKey: V2SymmetricKey | SymmetricCryptoKey,
  ): Promise<V2ContentBlob> {
    if (!raw.data) throw new Error('Missing V2 cipher key or data');
    const sealed = JSON.parse(raw.data) as {
      format_version: number;
      wrapped_cek: string;
      envelope: string;
    };
    if (sealed.format_version !== 1 || !sealed.wrapped_cek || !sealed.envelope) {
      throw new Error('Invalid V2 cipher data envelope');
    }
    const cek = await this.unwrapCek(sealed.wrapped_cek, itemKey);
    try {
      const { plaintext, header } = await decryptCoseEncrypt0(fromBase64(sealed.envelope), cek);

      const objNs = header.get(HDR_SAFE_OBJECT_NAMESPACE);
      if (objNs !== SAFE_OBJ_DATA_ENVELOPE) {
        throw new Error('Invalid DataEnvelope object namespace');
      }
      const contentNs = header.get(HDR_SAFE_CONTENT_NAMESPACE);
      if (contentNs !== SAFE_CONTENT_VAULT_ITEM) {
        throw new Error('Invalid DataEnvelope content namespace');
      }
      if (header.get(HDR_CONTENT_TYPE) !== CONTENT_TYPE_PADDED_CBOR) {
        throw new Error('Unsupported DataEnvelope content type');
      }

      const unpadded = unpadBytes(plaintext);
      const decoded = cborToPlain(cborDecode(unpadded)) as Record<string, unknown>;
      if (decoded.version !== '1' || !decoded.content || typeof decoded.content !== 'object') {
        throw new Error('Unsupported V2 VaultItem blob version');
      }
      const c = decoded.content as Record<string, unknown>;
      const { name, notes, typeData, fields, ...extra } = c;
      return {
        name: typeof name === 'string' ? name : '',
        notes: typeof notes === 'string' ? notes : null,
        typeData:
          typeData && typeof typeData === 'object' && !Array.isArray(typeData)
            ? (typeData as Record<string, unknown>)
            : {},
        fields: Array.isArray(fields) ? (fields as Array<Record<string, unknown>>) : [],
        extra,
      };
    } finally {
      zeroizeKey(cek);
    }
  }

  async sealCipherContent(
    content: V2ContentBlob,
    existingWrappedKey?: string,
  ): Promise<{ key: string; data: string }> {
    let itemKey: V2SymmetricKey;
    let wrappedKeyStr: string;
    if (existingWrappedKey) {
      const unwrapped = await this.unwrapItemKey(existingWrappedKey);
      if ('alg' in unwrapped) {
        itemKey = unwrapped;
        wrappedKeyStr = existingWrappedKey;
      } else {
        // Re-wrap under a fresh XAES-256-GCM item key when upgrading a web-created legacy item key
        itemKey = makeSymmetricKey(ALG_XAES_256_GCM);
        const keyHdr = new Map<CborKey, CborValue>([
          [HDR_KID, this.userKey.keyId],
          [HDR_CONTENT_TYPE, COAP_COSE_KEY],
        ]);
        const wrapped = await encryptCoseEncrypt0(
          keyHdr,
          encodeSymmetricCoseKey(itemKey),
          this.userKey,
        );
        wrappedKeyStr = `7.${toBase64(wrapped)}`;
      }
    } else {
      itemKey = makeSymmetricKey(ALG_XAES_256_GCM);
      const keyHdr = new Map<CborKey, CborValue>([
        [HDR_KID, this.userKey.keyId],
        [HDR_CONTENT_TYPE, COAP_COSE_KEY],
      ]);
      const wrapped = await encryptCoseEncrypt0(
        keyHdr,
        encodeSymmetricCoseKey(itemKey),
        this.userKey,
      );
      wrappedKeyStr = `7.${toBase64(wrapped)}`;
    }

    // Fresh single-use AES-256-GCM CEK
    const cek = makeSymmetricKey(ALG_A256GCM);
    try {
      const blobPlain: CborValue = {
        version: '1',
        content: {
          ...content.extra,
          name: content.name,
          notes: content.notes,
          typeData: content.typeData as CborValue,
          fields: content.fields as CborValue,
        },
      };
      const cborBytes = cborEncode(blobPlain);
      const padded = padBytes(cborBytes, DATA_ENVELOPE_PADDING_SIZE);

      const envHdr = new Map<CborKey, CborValue>([
        [HDR_KID, cek.keyId],
        [HDR_CONTENT_TYPE, CONTENT_TYPE_PADDED_CBOR],
        [HDR_SAFE_OBJECT_NAMESPACE, SAFE_OBJ_DATA_ENVELOPE],
        [HDR_SAFE_CONTENT_NAMESPACE, SAFE_CONTENT_VAULT_ITEM],
      ]);
      const envelopeBytes = await encryptCoseEncrypt0(envHdr, padded, cek);

      // Restrict CEK ops to Decrypt before wrapping (matching bitwarden-crypto DataEnvelope::seal)
      const decryptOnlyCek: V2SymmetricKey = { ...cek, keyOps: [KEY_OP_DECRYPT] };
      const cekHdr = new Map<CborKey, CborValue>([
        [HDR_KID, itemKey.keyId],
        [HDR_CONTENT_TYPE, COAP_COSE_KEY],
      ]);
      const wrappedCekBytes = await encryptCoseEncrypt0(
        cekHdr,
        encodeSymmetricCoseKey(decryptOnlyCek),
        itemKey,
      );

      const data = JSON.stringify({
        format_version: 1,
        wrapped_cek: `7.${toBase64(wrappedCekBytes)}`,
        envelope: toBase64(envelopeBytes),
      });
      if (data.length > 500_000) throw new Error('V2 cipher payload exceeds size limit');
      return { key: wrappedKeyStr, data };
    } finally {
      zeroize(cek.keyBytes);
      zeroize(itemKey.keyBytes);
    }
  }

  async unwrapOrgKeys(sync: SyncResponse): Promise<Map<string, SymmetricCryptoKey>> {
    const orgKeys = new Map<string, SymmetricCryptoKey>();
    const keys = sync.profile?.accountKeys;
    const orgs = (sync.profile?.organizations || []) as RawOrganization[];
    if (!keys || orgs.length === 0) return orgKeys;
    let privPkcs8: Uint8Array | null = null;
    try {
      const res = await decryptCoseEncrypt0(
        parseType7Bytes(keys.publicKeyEncryptionKeyPair.wrappedPrivateKey),
        this.userKey,
      );
      privPkcs8 = res.plaintext;
      for (const org of orgs) {
        if (!org.enabled || !org.key) continue;
        let rawOrgKey: Uint8Array | null = null;
        try {
          rawOrgKey = await rsaDecrypt(org.key, privPkcs8);
          orgKeys.set(org.id, makeSymmetricKeyFromBytes(rawOrgKey));
        } catch {
          // skip inaccessible org
        } finally {
          if (rawOrgKey) zeroize(rawOrgKey);
        }
      }
    } catch {
      // ignore if private key unavailable
    } finally {
      if (privPkcs8) zeroize(privPkcs8);
    }
    return orgKeys;
  }

  async decryptVault(sync: SyncResponse): Promise<{
    items: VaultItem[];
    trashedItems: VaultItem[];
    folders: VaultFolder[];
    organizations: VaultOrganization[];
    collections: VaultCollection[];
    orgKeys: Map<string, SymmetricCryptoKey>;
    skippedItemsCount: number;
    decryptWarnings: string[];
  }> {
    let skippedItemsCount = 0;
    const decryptWarnings: string[] = [];

    const folders: VaultFolder[] = [];
    for (const f of sync.folders || []) {
      try {
        folders.push({
          id: f.id,
          name: f.name ? await this.decryptFolderName(f.name) : '',
        });
      } catch {
        skippedItemsCount++;
        decryptWarnings.push('v2_folder_decrypt_failed');
      }
    }

    const orgKeys = await this.unwrapOrgKeys(sync);
    const organizations: VaultOrganization[] = [];
    for (const org of (sync.profile?.organizations || []) as RawOrganization[]) {
      if (org.enabled && orgKeys.has(org.id)) {
        organizations.push({ id: org.id, name: org.name });
      }
    }
    organizations.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

    const collections: VaultCollection[] = [];
    for (const col of sync.collections || []) {
      const orgKey = orgKeys.get(col.organizationId);
      if (!orgKey) {
        skippedItemsCount++;
        decryptWarnings.push('v2_collection_org_key_missing');
        continue;
      }
      try {
        const name = (await decryptToString(col.name, orgKey)) || col.name;
        collections.push({ id: col.id, organizationId: col.organizationId, name });
      } catch {
        skippedItemsCount++;
        decryptWarnings.push('v2_collection_decrypt_failed');
        collections.push({ id: col.id, organizationId: col.organizationId, name: col.name });
      }
    }
    collections.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

    const items: VaultItem[] = [];
    const trashedItems: VaultItem[] = [];
    const dummyRing: KeyRing | null = orgKeys.size > 0
      ? { userKey: null, orgKeys }
      : null;

    for (const raw of sync.ciphers || []) {
      if (raw.viewPassword === false) continue;
      if (raw.organizationId) {
        if (!dummyRing) {
          skippedItemsCount++;
          decryptWarnings.push('v2_org_cipher_org_key_missing');
          continue;
        }
        try {
          const dec = await decryptCipher(raw, dummyRing);
          if (!dec) {
            skippedItemsCount++;
            decryptWarnings.push('v2_org_cipher_unmapped');
            continue;
          }
          if (raw.deletedDate) trashedItems.push(dec);
          else items.push(dec);
        } catch {
          skippedItemsCount++;
          decryptWarnings.push('v2_org_cipher_decrypt_failed');
        }
        continue;
      }
      if (!raw.data || !raw.key) {
        skippedItemsCount++;
        decryptWarnings.push('v2_cipher_missing_payload');
        continue;
      }
      try {
        const rawV2 = raw as unknown as V2Cipher;
        const itemKey = await this.unwrapItemKey(rawV2.key);
        const content = await this.openCipherContentWithKey(rawV2, itemKey);
        const item = contentToVaultItem(content, rawV2);
        if (!item) {
          skippedItemsCount++;
          decryptWarnings.push('v2_cipher_unsupported_type');
          zeroizeKey(itemKey);
          continue;
        }
        item.attachments = await decryptV2CipherAttachments(raw.attachments, itemKey);
        if ((raw.attachments?.length ?? 0) > 0 && !('alg' in itemKey)) {
          item.v2WebEditRequired = true;
        }
        zeroizeKey(itemKey);
        if (item.deletedDate) trashedItems.push(item);
        else items.push(item);
      } catch {
        skippedItemsCount++;
        decryptWarnings.push('v2_cipher_decrypt_failed');
      }
    }

    items.sort((a, b) => a.name.localeCompare(b.name));
    trashedItems.sort((a, b) => a.name.localeCompare(b.name));
    folders.sort((a, b) => a.name.localeCompare(b.name));
    return {
      items,
      trashedItems,
      folders,
      organizations,
      collections,
      orgKeys,
      skippedItemsCount,
      decryptWarnings,
    };
  }
}

function asStr(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function contentToVaultItem(content: V2ContentBlob, raw: V2Cipher): VaultItem | null {
  const td = content.typeData;
  const ty = asStr(td.type);
  let cipherType: CipherType;
  if (ty === 'login' && raw.type === 1) cipherType = CipherType.Login;
  else if (ty === 'secureNote' && raw.type === 2) cipherType = CipherType.SecureNote;
  else if (ty === 'card' && raw.type === 3) cipherType = CipherType.Card;
  else if (ty === 'identity' && raw.type === 4) cipherType = CipherType.Identity;
  else if (ty === 'sshKey' && raw.type === 5) cipherType = CipherType.SshKey;
  else if (raw.type >= 1 && raw.type <= 5) throw new Error('V2 cipher type mismatch');
  else return null;

  const fields: DecryptedField[] = content.fields.map((f) => ({
    name: asStr(f.name),
    value: asStr(f.value),
    type: (typeof f.type === 'number' ? f.type : 0) as FieldType,
    linkedId: typeof f.linkedId === 'number' ? f.linkedId : null,
  }));

  const item: VaultItem = {
    id: raw.id,
    organizationId: null,
    folderId: raw.folderId ?? null,
    type: cipherType,
    name: content.name,
    notes: content.notes ?? '',
    favorite: Boolean(raw.favorite),
    reprompt: raw.reprompt ?? 0,
    edit: raw.edit !== false,
    viewPassword: true,
    creationDate: raw.creationDate ?? undefined,
    revisionDate: raw.revisionDate ?? undefined,
    deletedDate: raw.deletedDate ?? null,
    archivedDate: raw.archivedDate ?? null,
    fields,
    hasCipherKey: true,
  };

  if (cipherType === CipherType.Login) {
    const rawUris = Array.isArray(td.uris) ? (td.uris as Array<Record<string, unknown>>) : [];
    const uris: DecryptedLoginUri[] = [];
    for (const u of rawUris) {
      if (typeof u.uri === 'string' && u.uri.length > 0) {
        uris.push({
          uri: u.uri,
          match: typeof u.match === 'number' ? (u.match as UriMatchType) : null,
        });
      }
    }
    const rawFido2 = Array.isArray(td.fido2Credentials)
      ? (td.fido2Credentials as Array<Record<string, unknown>>)
      : [];
    const login: DecryptedLogin = {
      username: asStr(td.username),
      password: asStr(td.password),
      totp: asStr(td.totp),
      uris,
      passwordRevisionDate: typeof td.passwordRevisionDate === 'string' ? td.passwordRevisionDate : null,
      hasPasskey: rawFido2.length > 0,
      fido2Credentials: rawFido2.map((c) => ({
        credentialId: asStr(c.credentialId),
        keyType: asStr(c.keyType),
        keyAlgorithm: asStr(c.keyAlgorithm),
        keyCurve: asStr(c.keyCurve),
        keyValue: asStr(c.keyValue),
        rpId: asStr(c.rpId),
        userHandle: asStr(c.userHandle),
        userName: asStr(c.userName),
        counter: asStr(c.counter),
        rpName: asStr(c.rpName),
        userDisplayName: asStr(c.userDisplayName),
        discoverable: asStr(c.discoverable),
        creationDate: asStr(c.creationDate),
      })),
    };
    item.login = login;
  } else if (cipherType === CipherType.Card) {
    const card: DecryptedCard = {
      cardholderName: asStr(td.cardholderName),
      brand: asStr(td.brand),
      number: asStr(td.number),
      expMonth: asStr(td.expMonth),
      expYear: asStr(td.expYear),
      code: asStr(td.code),
    };
    item.card = card;
  } else if (cipherType === CipherType.Identity) {
    const identity: DecryptedIdentity = {
      title: asStr(td.title),
      firstName: asStr(td.firstName),
      middleName: asStr(td.middleName),
      lastName: asStr(td.lastName),
      company: asStr(td.company),
      email: asStr(td.email),
      phone: asStr(td.phone),
      address1: asStr(td.address1),
      address2: asStr(td.address2),
      address3: asStr(td.address3),
      city: asStr(td.city),
      state: asStr(td.state),
      postalCode: asStr(td.postalCode),
      country: asStr(td.country),
      ssn: asStr(td.ssn),
      username: asStr(td.username),
      passportNumber: asStr(td.passportNumber),
      licenseNumber: asStr(td.licenseNumber),
    };
    item.identity = identity;
  } else if (cipherType === CipherType.SshKey) {
    const sshKey: DecryptedSshKey = {
      privateKey: asStr(td.privateKey),
      publicKey: asStr(td.publicKey),
      keyFingerprint: asStr(td.fingerprint),
    };
    item.sshKey = sshKey;
  }

  if (Array.isArray(content.extra.passwordHistory)) {
    item.passwordHistory = (content.extra.passwordHistory as Array<Record<string, unknown>>).map(
      (h) => ({
        password: asStr(h.password),
        lastUsedDate: asStr(h.lastUsedDate),
      }),
    );
  }

  return item;
}

export function mergeItemIntoV2Content(
  base: V2ContentBlob,
  item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
  isExisting: boolean,
): V2ContentBlob {
  const next: V2ContentBlob = {
    name: item.name,
    notes: (base.notes ?? '') !== (item.notes ?? '') ? item.notes : base.notes,
    typeData: { ...base.typeData },
    fields: [...base.fields],
    extra: { ...base.extra },
  };

  let patch: Record<string, unknown>;
  if (item.type === CipherType.Login && item.login) {
    const oldPwd = asStr(next.typeData.password);
    if (isExisting && oldPwd !== item.login.password) {
      const now = new Date().toISOString();
      if (oldPwd) {
        const hist = Array.isArray(next.extra.passwordHistory)
          ? [...(next.extra.passwordHistory as Array<Record<string, unknown>>)]
          : [];
        const deduped = [
          { password: oldPwd, lastUsedDate: now },
          ...hist.filter((h) => asStr(h?.password) !== oldPwd),
        ].slice(0, 5);
        next.extra.passwordHistory = deduped;
      }
      next.typeData.passwordRevisionDate = now;
    }
    const newUris = (item.login.uris || []).map((u) => ({
      uri: u.uri,
      match: u.match ?? null,
    }));
    const existingUris = Array.isArray(next.typeData.uris)
      ? (next.typeData.uris as Array<Record<string, unknown>>)
      : [];
    const projected = existingUris
      .filter((u) => typeof u.uri === 'string' && u.uri.trim().length > 0)
      .map((u) => ({ uri: u.uri, match: u.match ?? null }));

    let finalUris: unknown[];
    if (JSON.stringify(projected) === JSON.stringify(newUris)) {
      finalUris = existingUris;
    } else {
      const hasUnknownUriMeta = existingUris.some((u) =>
        Object.keys(u).some((k) => k !== 'uri' && k !== 'match'),
      );
      if (hasUnknownUriMeta) throw new Error('V2_WEB_EDIT');
      finalUris = newUris;
    }
    patch = {
      type: 'login',
      username: item.login.username,
      password: item.login.password,
      totp: item.login.totp,
      uris: finalUris,
    };
  } else if (item.type === CipherType.SecureNote) {
    patch = { type: 'secureNote', secureNoteType: 0 };
  } else if (item.type === CipherType.Card && item.card) {
    patch = { type: 'card', ...item.card };
  } else if (item.type === CipherType.Identity && item.identity) {
    patch = { type: 'identity', ...item.identity };
  } else if (item.type === CipherType.SshKey && item.sshKey) {
    patch = {
      type: 'sshKey',
      privateKey: item.sshKey.privateKey,
      publicKey: item.sshKey.publicKey,
      fingerprint: item.sshKey.keyFingerprint,
    };
  } else {
    throw new Error('Invalid item type payload');
  }

  if (next.typeData.type && next.typeData.type !== patch.type) {
    throw new Error('V2_CONFLICT');
  }
  for (const [k, v] of Object.entries(patch)) {
    if (v === '' && (next.typeData[k] === null || next.typeData[k] === undefined) && item.type !== CipherType.SshKey) {
      continue;
    }
    next.typeData[k] = v;
  }

  const hasUnknownFieldMeta = next.fields.some((f) =>
    Object.keys(f).some((k) => k !== 'name' && k !== 'value' && k !== 'type' && k !== 'linkedId'),
  );
  if (hasUnknownFieldMeta) throw new Error('V2_WEB_EDIT');

  next.fields = (item.fields || []).map((f) => ({
    type: f.type,
    name: f.name,
    value: f.value,
    linkedId: f.linkedId ?? null,
  }));
  return next;
}

// ============================================================================
// V2 Encrypted Attachments (COSE_Encrypt0 type 7 + legacy type 2 fallback)
// ============================================================================

async function decryptStringWithKey(
  enc: string | null | undefined,
  key: V2SymmetricKey | SymmetricCryptoKey,
): Promise<string> {
  if (!enc) return '';
  if (enc.startsWith('7.')) {
    if (!('alg' in key)) throw new Error('Type 7 string requires COSE key');
    const { plaintext } = await decryptCoseEncrypt0(parseType7Bytes(enc), key);
    return utf8Dec.decode(plaintext);
  }
  if ('alg' in key) throw new Error('Legacy EncString requires CBC-HMAC key');
  return decryptToString(enc, key);
}

async function decryptV2CipherAttachments(
  rawAttachments: RawAttachment[] | null | undefined,
  itemKey: V2SymmetricKey | SymmetricCryptoKey,
): Promise<DecryptedAttachment[]> {
  const attachments: DecryptedAttachment[] = [];
  if (!rawAttachments?.length) return attachments;
  for (const att of rawAttachments) {
    let fileName = 'attachment.bin';
    try {
      const dec = await decryptStringWithKey(att.fileName, itemKey);
      if (dec) fileName = dec;
    } catch {
      // fallback to attachment.bin
    }
    attachments.push({
      id: att.id,
      fileName,
      sizeName: att.sizeName || (att.size ? `${att.size} B` : ''),
      sizeBytes: typeof att.size === 'number' ? att.size : Number(att.size) || null,
      hasKey: Boolean(att.key),
    });
  }
  return attachments;
}

function zeroizeKey(key: V2SymmetricKey | SymmetricCryptoKey): void {
  if ('alg' in key) {
    zeroize(key.keyBytes);
  } else {
    zeroize(key.raw);
    zeroize(key.encKey);
    zeroize(key.macKey);
  }
}

export async function encryptV2Attachment(
  session: V2Session,
  rawCipher: Pick<RawCipher, 'key'>,
  fileName: string,
  fileBytes: Uint8Array,
): Promise<{
  encryptedFileName: string;
  encryptedKey: string;
  encryptedBlob: Uint8Array;
}> {
  if (!rawCipher.key) {
    throw new Error('Missing V2 cipher key');
  }
  const cipherKey = await session.unwrapItemKey(rawCipher.key);
  const effectiveName = fileName || 'attachment.bin';

  try {
    if ('alg' in cipherKey) {
      const attKey = makeSymmetricKey(ALG_XAES_256_GCM);
      try {
        const wrapHdr = new Map<CborKey, CborValue>([
          [HDR_KID, cipherKey.keyId],
          [HDR_CONTENT_TYPE, COAP_COSE_KEY],
        ]);
        const wrappedAttKey = await encryptCoseEncrypt0(
          wrapHdr,
          encodeSymmetricCoseKey(attKey),
          cipherKey,
        );
        const encryptedKey = `7.${toBase64(wrappedAttKey)}`;

        const nameHdr = new Map<CborKey, CborValue>([
          [HDR_KID, cipherKey.keyId],
          [HDR_CONTENT_TYPE, CONTENT_TYPE_PADDED_UTF8],
        ]);
        const encNameBytes = await encryptCoseEncrypt0(
          nameHdr,
          utf8Enc.encode(effectiveName),
          cipherKey,
        );
        const encryptedFileName = `7.${toBase64(encNameBytes)}`;

        const dataHdr = new Map<CborKey, CborValue>([
          [HDR_KID, attKey.keyId],
          [HDR_CONTENT_TYPE, COAP_OCTET_STREAM],
        ]);
        const coseBytes = await encryptCoseEncrypt0(dataHdr, fileBytes, attKey);
        const encryptedBlob = new Uint8Array(1 + coseBytes.length);
        encryptedBlob[0] = 7;
        encryptedBlob.set(coseBytes, 1);

        return { encryptedFileName, encryptedKey, encryptedBlob };
      } finally {
        zeroize(attKey.keyBytes);
      }
    }

    // Legacy 64-byte CBC-HMAC cipher key wrapped inside a V2 cipher
    const attKey = generateSymmetricKey();
    try {
      const encryptedKey = await encryptBytes(attKey.raw, cipherKey);
      const encryptedFileName = await encryptString(effectiveName, cipherKey);
      const encryptedBlob = await encryptBinaryBuffer(fileBytes, attKey);
      return { encryptedFileName, encryptedKey, encryptedBlob };
    } finally {
      zeroizeKey(attKey);
    }
  } finally {
    zeroizeKey(cipherKey);
  }
}

export async function decryptV2Attachment(
  session: V2Session,
  rawCipher: Pick<RawCipher, 'key'>,
  encFileName: string | null | undefined,
  encAttKey: string | null | undefined,
  encBlob: Uint8Array,
): Promise<{ fileName: string; bytes: Uint8Array }> {
  if (!rawCipher.key) {
    throw new Error('Missing V2 cipher key');
  }
  const cipherKey = await session.unwrapItemKey(rawCipher.key);
  let attKey: V2SymmetricKey | SymmetricCryptoKey = cipherKey;

  try {
    let fileName = 'attachment.bin';
    try {
      const dec = await decryptStringWithKey(encFileName, cipherKey);
      if (dec) fileName = dec;
    } catch {
      // fallback to attachment.bin
    }

    if (encAttKey) {
      if (encAttKey.startsWith('7.')) {
        if (!('alg' in cipherKey)) {
          throw new Error('Type 7 attachment key requires COSE cipher key');
        }
        const { plaintext, header } = await decryptCoseEncrypt0(
          parseType7Bytes(encAttKey),
          cipherKey,
        );
        if (header.get(HDR_CONTENT_TYPE) === COAP_COSE_KEY) {
          attKey = parseSymmetricCoseKey(plaintext);
        } else if (plaintext.length === 64) {
          attKey = makeSymmetricKeyFromBytes(plaintext);
        } else if (plaintext.length > 64) {
          attKey = parseSymmetricCoseKey(unpadBytes(plaintext));
        } else {
          throw new Error('Unsupported V2 attachment key format');
        }
      } else if (
        encAttKey.startsWith('2.') ||
        encAttKey.startsWith('0.') ||
        encAttKey.startsWith('1.')
      ) {
        if ('alg' in cipherKey) {
          throw new Error('Legacy attachment key requires CBC-HMAC cipher key');
        }
        const raw = await decryptToBytes(encAttKey, cipherKey);
        if (raw.length === 64) {
          attKey = makeSymmetricKeyFromBytes(raw);
        } else if (raw.length > 64) {
          attKey = parseSymmetricCoseKey(unpadBytes(raw));
        } else {
          throw new Error('Unsupported legacy attachment key format');
        }
      } else {
        throw new Error('Unsupported attachment key format');
      }
    }

    if (encBlob.length < 2) {
      throw new Error('加密附件数据不完整');
    }
    if (encBlob[0] === 7) {
      if (!('alg' in attKey)) {
        throw new Error('Type 7 attachment payload requires COSE attachment key');
      }
      const { plaintext } = await decryptCoseEncrypt0(encBlob.subarray(1), attKey);
      return { fileName, bytes: plaintext };
    }
    if (encBlob[0] === 2 || encBlob[0] === 0) {
      if ('alg' in attKey) {
        throw new Error('Legacy attachment payload requires CBC-HMAC attachment key');
      }
      const plaintext = await decryptBinaryBuffer(encBlob, attKey);
      return { fileName, bytes: plaintext };
    }
    throw new Error(`不支持的附件加密格式 (${encBlob[0]})`);
  } finally {
    if (attKey !== cipherKey) {
      zeroizeKey(attKey);
    }
    zeroizeKey(cipherKey);
  }
}

/**
 * Encapsulate a V2 session's serialized COSE_Key bytes for a Login-with-Device
 * auth request approval using RSA-OAEP-SHA1 (`4.<base64>`), matching official
 * Bitwarden `UnsignedSharedKey::encapsulate_key_unsigned` for V2 sessions.
 */
export async function encapsulateUserKeyForAuthRequest(
  session: V2Session,
  publicKeySpkiB64: string,
): Promise<string> {
  const coseKeyBytes = session.exportUserKeyCoseBytes();
  try {
    return await rsaOaepSha1Encrypt(publicKeySpkiB64.trim(), coseKeyBytes);
  } finally {
    zeroize(coseKeyBytes);
  }
}

// Re-export helpers for tests & folder comparison
export type { RawFolder };
