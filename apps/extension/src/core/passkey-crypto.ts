/**
 * Bitwarden Vault-Stored Passkey (FIDO2 / WebAuthn) Cryptography Engine
 *
 * Strictly implements Bitwarden's FIDO2 specification:
 * - Parses `credentialId` (both `b64.<base64url>` and UUID `guidToRawFormat`)
 * - Builds WebAuthn `authenticatorData` (SHA-256(rpId) || flags(UP|UV|BE|BS) || counter)
 * - Signs `authenticatorData || SHA-256(clientDataJSON)` with PKCS#8 ECDSA (P-256 / P-384 / P-521)
 * - Converts Web Crypto IEEE P1363 `(r || s)` signatures to ASN.1 DER required by WebAuthn
 */

import { getBaseDomain, isIpLiteral, normalizeDnsHostname } from './psl';
import { base64UrlToUint8Array, uint8ArrayToBase64Url } from './webauthn-helper';

const textEncoder = new TextEncoder();

export interface DecryptedFido2Credential {
  credentialId: string;
  keyType: string;
  keyAlgorithm: string;
  keyCurve: string;
  keyValue: string;
  rpId: string;
  userHandle: string;
  userName: string;
  counter: string;
  rpName: string;
  userDisplayName: string;
  discoverable: string;
  creationDate: string;
}

/**
 * Convert a standard UUID string (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx) to 16 raw bytes.
 */
export function guidToRawBytes(guid: string): Uint8Array {
  const hex = guid.replace(/-/g, '').trim();
  if (hex.length !== 32 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Invalid GUID format');
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Parse Bitwarden's `fido2Credential.credentialId` into raw credential ID bytes.
 * Supports `b64.<base64url>`, standard GUID, or raw base64url fallback.
 */
export function parseBitwardenCredentialId(encoded: string): Uint8Array {
  const trimmed = encoded.trim();
  if (trimmed.startsWith('b64.')) {
    return base64UrlToUint8Array(trimmed.slice(4));
  }
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(trimmed)) {
    return guidToRawBytes(trimmed);
  }
  return base64UrlToUint8Array(trimmed);
}

/**
 * Check if `rpId` is a valid Relying Party ID for the given page hostname
 * per W3C WebAuthn §5.1.3:
 * - Rejects IPv4/IPv6/numeric literals (including shortened forms like `0.1` vs `127.0.0.1`)
 * - Rejects any public suffix (`com`, `co.uk`, `github.io`, wildcard/exception PSL suffixes)
 * - Requires `rpId` to equal `pageHost` or be a registrable domain suffix within the same eTLD+1
 */
export function isValidRpIdForHost(rpId: string, pageHost: string): boolean {
  const rawRp = rpId.trim().toLowerCase().replace(/\.$/, '');
  const rawHost = pageHost.trim().toLowerCase().replace(/\.$/, '');
  if (!rawRp || !rawHost) return false;
  if (isIpLiteral(rawRp) || isIpLiteral(rawHost)) return false;

  if (rawRp === 'localhost' || rawHost === 'localhost') {
    return rawRp === 'localhost' && rawHost === 'localhost';
  }

  const rp = normalizeDnsHostname(rawRp);
  const host = normalizeDnsHostname(rawHost);
  if (!rp || !host) return false;

  const rpBase = getBaseDomain(rp);
  const hostBase = getBaseDomain(host);
  if (!rpBase || !hostBase || rpBase !== hostBase) {
    return false;
  }

  return rp === host || host.endsWith(`.${rp}`);
}

/**
 * Convert Web Crypto ECDSA raw IEEE P1363 `(r || s)` signature into ASN.1 DER format.
 */
export function ieeeP1363ToDer(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  if (!Number.isInteger(half) || half === 0) {
    throw new Error(`Invalid ECDSA P1363 signature length: ${sig.length}`);
  }

  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const trimmed = bytes.slice(start);
    const needsPad = (trimmed[0] & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };

  const r = encodeInt(sig.subarray(0, half));
  const s = encodeInt(sig.subarray(half));
  const totalLen = r.length + s.length;

  // DER length encoding (supports lengths >= 128 for P-521)
  const header =
    totalLen < 128
      ? new Uint8Array([0x30, totalLen])
      : new Uint8Array([0x30, 0x81, totalLen]);

  const der = new Uint8Array(header.length + totalLen);
  der.set(header, 0);
  der.set(r, header.length);
  der.set(s, header.length + r.length);
  return der;
}

function resolveCurveAndHash(keyCurve: string): { namedCurve: 'P-256' | 'P-384' | 'P-521'; hash: 'SHA-256' | 'SHA-384' | 'SHA-512' } {
  const normalized = (keyCurve || 'P-256').toUpperCase();
  if (normalized === 'P-384') return { namedCurve: 'P-384', hash: 'SHA-384' };
  if (normalized === 'P-521') return { namedCurve: 'P-521', hash: 'SHA-512' };
  return { namedCurve: 'P-256', hash: 'SHA-256' };
}

export async function generateAuthenticatorData(params: {
  rpId: string;
  userPresence: boolean;
  userVerification: boolean;
  counter: number;
}): Promise<Uint8Array> {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', textEncoder.encode(params.rpId))
  );

  // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) — Bitwarden synced passkeys set BE=1, BS=1
  let flags = 0x08 | 0x10;
  if (params.userPresence) flags |= 0x01;
  if (params.userVerification) flags |= 0x04;

  const counter = Math.max(0, params.counter >>> 0);
  const out = new Uint8Array(32 + 1 + 4);
  out.set(rpIdHash, 0);
  out[32] = flags;
  out[33] = (counter >>> 24) & 0xff;
  out[34] = (counter >>> 16) & 0xff;
  out[35] = (counter >>> 8) & 0xff;
  out[36] = counter & 0xff;
  return out;
}

export interface SignedPasskeyAssertion {
  id: string;
  rawIdB64Url: string;
  authenticatorDataB64Url: string;
  clientDataJSONB64Url: string;
  signatureB64Url: string;
  userHandleB64Url: string;
}

/**
 * Produce a complete WebAuthn assertion signed with a Bitwarden vault-stored Passkey.
 * Runs exclusively in the trusted MV3 Background Service Worker.
 */
export async function signVaultPasskeyAssertion(params: {
  credential: DecryptedFido2Credential;
  rpId?: string;
  challengeB64Url: string;
  origin: string;
  crossOrigin?: boolean;
  counterOverride?: number;
}): Promise<SignedPasskeyAssertion> {
  const { credential, challengeB64Url, origin, crossOrigin = false, counterOverride } = params;
  const rawId = parseBitwardenCredentialId(credential.credentialId);
  const effectiveRpId = (params.rpId || credential.rpId).trim().toLowerCase();
  const parsedCounter = Number(credential.counter) || 0;
  const counterNum =
    typeof counterOverride === 'number'
      ? counterOverride
      : parsedCounter > 0
        ? parsedCounter + 1
        : 0;

  const clientDataObj = {
    type: 'webauthn.get',
    challenge: challengeB64Url,
    origin,
    crossOrigin,
  };
  const clientDataBytes = textEncoder.encode(JSON.stringify(clientDataObj));
  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', clientDataBytes)
  );

  const authData = await generateAuthenticatorData({
    rpId: effectiveRpId,
    userPresence: true,
    userVerification: true,
    counter: counterNum,
  });

  const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.length);

  const pkcs8Bytes = base64UrlToUint8Array(credential.keyValue);
  const pkcs8Buf = pkcs8Bytes.buffer.slice(
    pkcs8Bytes.byteOffset,
    pkcs8Bytes.byteOffset + pkcs8Bytes.byteLength
  ) as ArrayBuffer;

  const algNorm = (credential.keyAlgorithm || 'ECDSA').toUpperCase();
  let signatureBytes: Uint8Array;

  if (algNorm.includes('RSA')) {
    const hash = algNorm.includes('512')
      ? 'SHA-512'
      : algNorm.includes('384')
        ? 'SHA-384'
        : 'SHA-256';
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      pkcs8Buf,
      { name: 'RSASSA-PKCS1-v1_5', hash },
      false,
      ['sign']
    );
    signatureBytes = new Uint8Array(
      await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, signedPayload)
    );
  } else if (algNorm.includes('ED25519') || algNorm.includes('EDDSA')) {
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      pkcs8Buf,
      { name: 'Ed25519' },
      false,
      ['sign']
    );
    signatureBytes = new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, signedPayload)
    );
  } else {
    const { namedCurve, hash } = resolveCurveAndHash(credential.keyCurve);
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      pkcs8Buf,
      { name: 'ECDSA', namedCurve },
      false,
      ['sign']
    );
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: { name: hash } }, privateKey, signedPayload)
    );
    signatureBytes = ieeeP1363ToDer(rawSig);
  }

  const rawIdB64Url = uint8ArrayToBase64Url(rawId);
  let userHandleB64Url = '';
  if (credential.userHandle && credential.userHandle.trim().length > 0) {
    try {
      const userHandleBytes = base64UrlToUint8Array(credential.userHandle);
      if (userHandleBytes.length > 0) {
        userHandleB64Url = uint8ArrayToBase64Url(userHandleBytes);
      }
    } catch {
      userHandleB64Url = '';
    }
  }

  return {
    id: rawIdB64Url,
    rawIdB64Url,
    authenticatorDataB64Url: uint8ArrayToBase64Url(authData),
    clientDataJSONB64Url: uint8ArrayToBase64Url(clientDataBytes),
    signatureB64Url: uint8ArrayToBase64Url(signatureBytes),
    userHandleB64Url,
  };
}

// Bitwarden Password Manager registered FIDO2 AAGUID (recognized by GitHub / FIDO MDS)
const BITWARDEN_AAGUID_HEX = 'd548826e79b4db40a3d811116f7e8349';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function cborByteString(bytes: Uint8Array): Uint8Array {
  const len = bytes.length;
  if (len < 24) {
    return concatBytes(new Uint8Array([0x40 | len]), bytes);
  }
  if (len < 256) {
    return concatBytes(new Uint8Array([0x58, len]), bytes);
  }
  return concatBytes(new Uint8Array([0x59, (len >>> 8) & 0xff, len & 0xff]), bytes);
}

function cborTextString(text: string): Uint8Array {
  const bytes = textEncoder.encode(text);
  const len = bytes.length;
  if (len < 24) {
    return concatBytes(new Uint8Array([0x60 | len]), bytes);
  }
  if (len < 256) {
    return concatBytes(new Uint8Array([0x78, len]), bytes);
  }
  return concatBytes(new Uint8Array([0x79, (len >>> 8) & 0xff, len & 0xff]), bytes);
}

/**
 * Encode an EC2 P-256 public key (x, y: 32 bytes each) into canonical COSE_Key CBOR
 * for ES256 (alg = -7, kty = 2, crv = 1).
 */
export function encodeCoseEs256PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  if (x.length !== 32 || y.length !== 32) {
    throw new Error(`Invalid P-256 coordinate lengths: x=${x.length}, y=${y.length}`);
  }
  return concatBytes(
    new Uint8Array([
      0xa5, // map(5)
      0x01, 0x02, // 1 (kty): 2 (EC2)
      0x03, 0x26, // 3 (alg): -7 (ES256)
      0x20, 0x01, // -1 (crv): 1 (P-256)
      0x21, // -2 (x)
    ]),
    cborByteString(x),
    new Uint8Array([0x22]), // -3 (y)
    cborByteString(y)
  );
}

/**
 * Encode a WebAuthn `attestationObject` with `fmt: "none"` in canonical CBOR.
 */
export function encodeNoneAttestationObject(authData: Uint8Array): Uint8Array {
  return concatBytes(
    new Uint8Array([0xa3]), // map(3)
    cborTextString('fmt'),
    cborTextString('none'),
    cborTextString('attStmt'),
    new Uint8Array([0xa0]), // {}
    cborTextString('authData'),
    cborByteString(authData)
  );
}

export interface CreatedPasskeyAttestation {
  id: string;
  rawIdB64Url: string;
  clientDataJSONB64Url: string;
  attestationObjectB64Url: string;
  authenticatorDataB64Url: string;
  publicKeySpkiB64Url: string;
  publicKeyAlgorithm: number;
  transports: string[];
}

export interface CreatedVaultPasskeyResult {
  attestation: CreatedPasskeyAttestation;
  credential: DecryptedFido2Credential;
}

/**
 * Generate a new Bitwarden-compatible ES256 (P-256) Passkey and build a W3C WebAuthn
 * `AuthenticatorAttestationResponse` (`fmt: "none"`).
 * Runs exclusively in the trusted MV3 Background Service Worker.
 */
export async function createVaultPasskeyCredential(params: {
  rpId: string;
  rpName: string;
  userIdB64Url: string;
  userName: string;
  userDisplayName: string;
  challengeB64Url: string;
  origin: string;
  crossOrigin?: boolean;
  discoverable?: boolean;
}): Promise<CreatedVaultPasskeyResult> {
  const effectiveRpId = params.rpId.trim().toLowerCase();
  if (!effectiveRpId) {
    throw new Error('Missing rpId for Passkey creation');
  }

  // Generate ES256 (ECDSA P-256) keypair
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const [pkcs8Buf, spkiBuf, jwk] = await Promise.all([
    crypto.subtle.exportKey('pkcs8', keyPair.privateKey),
    crypto.subtle.exportKey('spki', keyPair.publicKey),
    crypto.subtle.exportKey('jwk', keyPair.publicKey),
  ]);

  if (!jwk.x || !jwk.y) {
    throw new Error('Failed to export P-256 JWK coordinates');
  }
  const xBytes = base64UrlToUint8Array(jwk.x);
  const yBytes = base64UrlToUint8Array(jwk.y);
  const cosePublicKey = encodeCoseEs256PublicKey(xBytes, yBytes);

  // Bitwarden stores credentialId as standard UUID string; rawId is its 16-byte representation
  const credentialUuid = crypto.randomUUID();
  const rawId = guidToRawBytes(credentialUuid);
  const rawIdB64Url = uint8ArrayToBase64Url(rawId);

  // AuthenticatorData = rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2) || credId(16) || coseKey
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', textEncoder.encode(effectiveRpId))
  );
  // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5d
  const flags = new Uint8Array([0x01 | 0x04 | 0x08 | 0x10 | 0x40]);
  const signCount = new Uint8Array([0, 0, 0, 0]);
  const aaguid = hexToBytes(BITWARDEN_AAGUID_HEX);
  const credIdLen = new Uint8Array([(rawId.length >>> 8) & 0xff, rawId.length & 0xff]);
  const authData = concatBytes(rpIdHash, flags, signCount, aaguid, credIdLen, rawId, cosePublicKey);

  const attestationObject = encodeNoneAttestationObject(authData);

  const clientDataObj = {
    type: 'webauthn.create',
    challenge: params.challengeB64Url,
    origin: params.origin,
    crossOrigin: Boolean(params.crossOrigin),
  };
  const clientDataBytes = textEncoder.encode(JSON.stringify(clientDataObj));

  const credential: DecryptedFido2Credential = {
    credentialId: credentialUuid,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: uint8ArrayToBase64Url(new Uint8Array(pkcs8Buf)),
    rpId: effectiveRpId,
    userHandle: params.userIdB64Url,
    userName: params.userName || params.userDisplayName || '',
    counter: '0',
    rpName: params.rpName || effectiveRpId,
    userDisplayName: params.userDisplayName || params.userName || '',
    discoverable: params.discoverable === false ? 'false' : 'true',
    creationDate: new Date().toISOString(),
  };

  return {
    attestation: {
      id: rawIdB64Url,
      rawIdB64Url,
      clientDataJSONB64Url: uint8ArrayToBase64Url(clientDataBytes),
      attestationObjectB64Url: uint8ArrayToBase64Url(attestationObject),
      authenticatorDataB64Url: uint8ArrayToBase64Url(authData),
      publicKeySpkiB64Url: uint8ArrayToBase64Url(new Uint8Array(spkiBuf)),
      publicKeyAlgorithm: -7,
      transports: ['internal', 'hybrid'],
    },
    credential,
  };
}
