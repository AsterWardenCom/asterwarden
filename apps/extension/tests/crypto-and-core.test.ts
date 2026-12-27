import { describe, expect, it } from 'vitest';
import {
  computeAuthFingerprintPhrase,
  decryptToString,
  decryptUserKey,
  encryptBytes,
  encryptString,
  generateSymmetricKey,
  hashMasterPassword,
  makeMasterKey,
  parseEncString,
  rsaDecrypt,
  stretchMasterKey,
  toBase64,
} from '../src/core/crypto';
import { decryptSyncVault, encryptCipherRequest } from '../src/core/cipher-mapper';
import { createEncryptedDemoVault } from '../src/core/demo-vault';
import { DEFAULT_GENERATOR_OPTIONS, evaluatePasswordStrength, generateSecret } from '../src/core/generator';
import { generateTotp } from '../src/core/totp';
import { CipherType, EncryptionType, KdfType, UriMatchType } from '../src/core/types';
import { isUriMatch, matchItemsForUrl } from '../src/core/uri-match';
import { analyzeVaultSecurity } from '../src/core/watchtower';
import {
  base64UrlToUint8Array,
  parseBitwardenWebAuthnOptions,
  serializeBitwardenWebAuthnAssertion,
  uint8ArrayToBase64Url,
} from '../src/core/webauthn-helper';
import {
  ieeeP1363ToDer,
  isValidRpIdForHost,
  parseBitwardenCredentialId,
  signVaultPasskeyAssertion,
} from '../src/core/passkey-crypto';
import { decryptSend, encryptNewTextSend } from '../src/core/send-crypto';
import { SendType } from '../src/core/types';

describe('Bitwarden Zero-Knowledge Cryptography', () => {
  it('derives deterministic PBKDF2 MasterKey, stretched key, and MasterPasswordHash', async () => {
    const kdf = { kdf: KdfType.PBKDF2_SHA256, kdfIterations: 5000 };
    const mk1 = await makeMasterKey('MySecretPass!', 'Alice@Example.com ', kdf);
    const mk2 = await makeMasterKey('MySecretPass!', 'alice@example.com', kdf);
    expect(mk1.length).toBe(32);
    expect(toBase64(mk1)).toBe(toBase64(mk2));

    const stretched = await stretchMasterKey(mk1);
    expect(stretched.encKey.length).toBe(32);
    expect(stretched.macKey.length).toBe(32);
    expect(stretched.raw.length).toBe(64);
    expect(toBase64(stretched.encKey)).not.toBe(toBase64(stretched.macKey));

    const authHash = await hashMasterPassword('MySecretPass!', mk1, 1);
    expect(authHash.length).toBeGreaterThan(30);
    // Auth hash must never equal raw master key
    expect(authHash).not.toBe(toBase64(mk1));
  });

  it('derives deterministic Argon2id MasterKey with SHA-256(email) salt', async () => {
    const kdf = {
      kdf: KdfType.Argon2id,
      kdfIterations: 2,
      kdfMemory: 16,
      kdfParallelism: 2,
    };
    const mk1 = await makeMasterKey('Argon2Pass!', 'user@example.com', kdf);
    const mk2 = await makeMasterKey('Argon2Pass!', 'USER@example.com', kdf);
    expect(mk1.length).toBe(32);
    expect(toBase64(mk1)).toBe(toBase64(mk2));
  });

  it('encrypts & decrypts Type 2 AesCbc256_HmacSha256_B64 and rejects tampered MAC/ciphertext', async () => {
    const key = generateSymmetricKey();
    const plaintext = 'AsterWarden 零知识端到端加密 🔐 #2026!';
    const enc = await encryptString(plaintext, key);

    expect(enc.startsWith('2.')).toBe(true);
    const parsed = parseEncString(enc);
    expect(parsed.encryptionType).toBe(EncryptionType.AesCbc256_HmacSha256_B64);
    expect(parsed.iv?.length).toBe(16);
    expect(parsed.mac?.length).toBe(32);

    const decrypted = await decryptToString(enc, key);
    expect(decrypted).toBe(plaintext);

    // Tamper 1 bit in ciphertext -> MAC verification MUST fail
    const parts = enc.slice(2).split('|');
    const tamperedCt = parts[1].slice(0, -2) + (parts[1].endsWith('AA') ? 'BB' : 'AA');
    const tamperedEnc = `2.${parts[0]}|${tamperedCt}|${parts[2]}`;
    await expect(decryptToString(tamperedEnc, key)).rejects.toThrow(/MAC verification failed/);

    // Wrong key MUST fail MAC verification
    const wrongKey = generateSymmetricKey();
    await expect(decryptToString(enc, wrongKey)).rejects.toThrow(/MAC verification failed/);
  });

  it('wraps and unwraps UserKey with stretched MasterKey', async () => {
    const mk = await makeMasterKey('SuperSecret123!', 'user@test.dev', {
      kdf: KdfType.PBKDF2_SHA256,
      kdfIterations: 5000,
    });
    const stretched = await stretchMasterKey(mk);
    const userKey = generateSymmetricKey();
    const protectedUserKey = await encryptBytes(userKey.raw, stretched);

    const unwrapped = await decryptUserKey(protectedUserKey, stretched);
    expect(toBase64(unwrapped.raw)).toBe(toBase64(userKey.raw));
  });

  it('matches official Bitwarden EFF fingerprint phrase test vector', async () => {
    const userId = 'a09726a0-9590-49d1-a5f5-afe300b6a515';
    const keyBytes = new Uint8Array([
      48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15,
      0, 48, 130, 1, 10, 2, 130, 1, 1, 0, 187, 38, 44, 241, 110, 205, 89, 253, 25, 191, 126,
      84, 121, 202, 61, 223, 189, 244, 118, 212, 74, 139, 130, 97, 115, 164, 167, 106, 191,
      188, 233, 218, 196, 250, 187, 146, 125, 160, 150, 49, 198, 224, 176, 10, 0, 143, 99,
      230, 232, 160, 51, 104, 154, 211, 33, 80, 170, 4, 68, 80, 219, 115, 167, 114, 156, 227,
      125, 193, 128, 123, 39, 254, 191, 124, 63, 129, 44, 63, 18, 56, 161, 48, 158, 0, 27,
      146, 2, 99, 136, 75, 21, 135, 6, 118, 12, 26, 251, 184, 172, 249, 53, 78, 210, 46, 143,
      17, 104, 202, 65, 173, 229, 219, 233, 144, 163, 101, 216, 238, 152, 54, 158, 1, 195,
      50, 203, 21, 226, 12, 82, 170, 175, 170, 160, 21, 247, 248, 80, 97, 123, 0, 152, 116,
      229, 126, 221, 199, 155, 194, 192, 51, 207, 177, 240, 160, 84, 241, 41, 88, 176, 53,
      111, 28, 173, 177, 232, 158, 22, 79, 133, 152, 31, 32, 12, 196, 147, 58, 57, 50, 252,
      208, 131, 150, 179, 132, 178, 150, 234, 251, 143, 125, 163, 144, 20, 46, 71, 168, 252,
      164, 86, 120, 124, 56, 252, 206, 210, 236, 212, 139, 127, 189, 236, 40, 46, 2, 238, 13,
      216, 40, 48, 85, 133, 229, 181, 155, 176, 217, 241, 154, 153, 213, 112, 222, 72, 219,
      197, 3, 219, 56, 77, 109, 47, 72, 251, 131, 36, 240, 96, 169, 31, 82, 93, 166, 242, 3,
      33, 213, 2, 3, 1, 0, 1,
    ]);
    const phrase = await computeAuthFingerprintPhrase(userId, toBase64(keyBytes));
    expect(phrase).toBe('turban-deftly-anime-chatroom-unselfish');
  });

  it('decrypts RSA-OAEP Organization Keys (Type 3 SHA-256 & Type 4 SHA-1)', async () => {
    const orgKey = generateSymmetricKey();
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-1',
      },
      true,
      ['encrypt', 'decrypt']
    );

    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey));
    const ctBuf = await crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      keyPair.publicKey,
      orgKey.raw.buffer.slice(
        orgKey.raw.byteOffset,
        orgKey.raw.byteOffset + orgKey.raw.byteLength
      ) as ArrayBuffer
    );
    const encOrgKey = `${EncryptionType.Rsa2048_OaepSha1_B64}.${toBase64(new Uint8Array(ctBuf))}`;

    const decryptedOrgKey = await rsaDecrypt(encOrgKey, pkcs8);
    expect(toBase64(decryptedOrgKey)).toBe(toBase64(orgKey.raw));
  });
});

describe('Vault Cipher Mapping & Encrypted Demo Vault', () => {
  it('stores zero plaintext in SyncResponse and roundtrips cleanly', async () => {
    const { sync, userKey } = await createEncryptedDemoVault();
    const rawJson = JSON.stringify(sync.ciphers);
    expect(rawJson).not.toContain('GitHub');
    expect(rawJson).not.toContain('Kr8#vQ2!mZp9$wLx4@nT');
    expect(rawJson).not.toContain('4242 4242 4242 8899');

    const { items, folders, keyRing } = await decryptSyncVault(sync, userKey);
    expect(folders.length).toBe(3);
    expect(items.length).toBeGreaterThanOrEqual(7);

    const github = items.find((i) => i.name === 'GitHub');
    expect(github?.login?.username).toBe('alex@example.com');
    expect(github?.login?.password).toBe('Kr8#vQ2!mZp9$wLx4@nT');

    // Re-encrypt a cipher request and verify every field is Type 2 encrypted
    const req = await encryptCipherRequest(github!, keyRing);
    expect(String(req.name).startsWith('2.')).toBe(true);
    expect(String((req.login as Record<string, string>).password).startsWith('2.')).toBe(true);
  });
});

describe('RFC 6238 TOTP Generator', () => {
  it('matches official RFC 6238 SHA-1 test vector at T = 59s', async () => {
    // Secret "12345678901234567890" in Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    // RFC 6238 8-digit at t=59 is 94287082 -> 6-digit is 287082
    const res = await generateTotp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59 * 1000);
    expect(res).not.toBeNull();
    expect(res?.code).toBe('287082');
    expect(res?.formatted).toBe('287 082');
  });

  it('parses otpauth:// URI with custom digits', async () => {
    const uri = 'otpauth://totp/Test:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30';
    const res = await generateTotp(uri, 59 * 1000);
    expect(res?.code).toBe('94287082');
  });
});

describe('Anti-Phishing URI Matching', () => {
  it('matches subdomains on Domain mode while rejecting lookalike phishing domains', () => {
    expect(isUriMatch('https://gist.github.com/login', 'https://github.com', UriMatchType.Domain)).toBe(true);
    expect(isUriMatch('https://evil-github.com/login', 'https://github.com', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://github.com.evil.co.uk', 'https://github.com', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://a.co.uk', 'https://b.co.uk', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://sub.a.co.uk', 'https://a.co.uk', UriMatchType.Domain)).toBe(true);
  });

  it('enforces Host, Exact, StartsWith, and Never match modes', () => {
    expect(isUriMatch('https://app.example.com', 'https://example.com', UriMatchType.Host)).toBe(false);
    expect(isUriMatch('https://app.example.com/a', 'https://app.example.com/b', UriMatchType.Host)).toBe(true);
    expect(isUriMatch('https://example.com/login', 'https://example.com/login', UriMatchType.Exact)).toBe(true);
    expect(isUriMatch('https://example.com/login?a=1', 'https://example.com/login', UriMatchType.Exact)).toBe(false);
    expect(isUriMatch('https://example.com/login', 'https://example.com/login', UriMatchType.Never)).toBe(false);
  });

  it('ranks exact host matches higher than base domain matches', async () => {
    const { sync, userKey } = await createEncryptedDemoVault();
    const { items } = await decryptSyncVault(sync, userKey);
    const matches = matchItemsForUrl(items, 'https://github.com/login');
    expect(matches.length).toBe(1);
    expect(matches[0].name).toBe('GitHub');
  });
});

describe('Password Generator & Watchtower Auditor', () => {
  it('generates strong passwords, passphrases, and PINs', () => {
    const pwd = generateSecret({ ...DEFAULT_GENERATOR_OPTIONS, length: 24 });
    expect(pwd.length).toBe(24);
    expect(evaluatePasswordStrength(pwd).score).toBeGreaterThanOrEqual(3);

    const phrase = generateSecret({
      ...DEFAULT_GENERATOR_OPTIONS,
      mode: 'passphrase',
      wordCount: 4,
      separator: '-',
    });
    expect(phrase.split('-').length).toBe(4);

    const pin = generateSecret({ ...DEFAULT_GENERATOR_OPTIONS, mode: 'pin', pinLength: 6 });
    expect(/^\d{6}$/.test(pin)).toBe(true);
  });

  it('detects weak, reused, HTTP, and missing-2FA items locally', async () => {
    const { sync, userKey } = await createEncryptedDemoVault();
    const { items } = await decryptSyncVault(sync, userKey);
    const report = analyzeVaultSecurity(items);
    expect(report.totalLogins).toBe(5);
    expect(report.reusedGroups.length).toBe(1);
    expect(report.reusedGroups[0].count).toBe(2);
    expect(report.unsecuredHttpItems.length).toBe(1);
    expect(report.missing2faItems.length).toBeGreaterThanOrEqual(1);
    expect(report.score).toBeLessThan(100);
  });
});

describe('Bitwarden / Vaultwarden WebAuthn 2FA Helpers', () => {
  it('parses base64url challenge & allowCredentials and strips null Vaultwarden extensions', () => {
    const options = parseBitwardenWebAuthnOptions({
      challenge: 'AQIDBAUGBwg',
      timeout: 60000,
      rpId: 'vault.example.com',
      userVerification: 'discouraged',
      allowCredentials: [
        { type: 'public-key', id: 'f-_8_w', transports: ['internal', 'hybrid'] },
      ],
      extensions: {
        appid: 'https://vault.example.com/app-id.json',
        uvm: null,
        hmacGetSecret: null,
      },
    });

    expect(options.rpId).toBe('vault.example.com');
    expect(new Uint8Array(options.challenge as ArrayBuffer)).toEqual(
      new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])
    );
    expect(options.allowCredentials?.length).toBe(1);
    expect(new Uint8Array(options.allowCredentials![0].id as ArrayBuffer)).toEqual(
      new Uint8Array([0x7f, 0xef, 0xfc, 0xff])
    );
    // Null extension fields MUST be stripped so Chrome navigator.credentials.get never throws
    expect(options.extensions).toEqual({
      appid: 'https://vault.example.com/app-id.json',
    });
  });

  it('serializes PublicKeyCredential assertion matching Bitwarden & Vaultwarden format', () => {
    const json = serializeBitwardenWebAuthnAssertion({
      id: 'cred-123',
      rawId: new Uint8Array([1, 2, 3]),
      type: 'public-key',
      getClientExtensionResults: () => ({ appid: true }),
      response: {
        authenticatorData: new Uint8Array([10, 20, 30]),
        clientDataJSON: new Uint8Array([40, 50, 60]),
        signature: new Uint8Array([70, 80, 90]),
      },
    });

    const parsed = JSON.parse(json);
    expect(parsed.id).toBe('cred-123');
    expect(parsed.rawId).toBe('AQID');
    expect(parsed.type).toBe('public-key');
    expect(parsed.extensions).toEqual({ appid: true });
    // Uses Bitwarden/Vaultwarden canonical `clientDataJson` key
    expect(parsed.response.clientDataJson).toBe('KDI8');
    expect(parsed.response.authenticatorData).toBe('ChQe');
    expect(parsed.response.signature).toBe('RlBa');
    expect(parsed.response.userHandle).toBeUndefined();
  });
});

describe('Bitwarden Vault Passkey Signing (FIDO2 ECDSA)', () => {
  it('parses UUID and b64. credential IDs and enforces strict rpId matching', () => {
    const uuidBytes = parseBitwardenCredentialId('550e8400-e29b-41d4-a716-446655440000');
    expect(uuidBytes.length).toBe(16);
    expect(uuidBytes[0]).toBe(0x55);

    const b64Bytes = parseBitwardenCredentialId('b64.AQIDBA');
    expect(b64Bytes).toEqual(new Uint8Array([1, 2, 3, 4]));

    expect(isValidRpIdForHost('cloudflare.com', 'dash.cloudflare.com')).toBe(true);
    expect(isValidRpIdForHost('dash.cloudflare.com', 'dash.cloudflare.com')).toBe(true);
    expect(isValidRpIdForHost('cloudflare.com', 'evil-cloudflare.com')).toBe(false);
    expect(isValidRpIdForHost('com', 'dash.cloudflare.com')).toBe(false);
  });

  it('signs WebAuthn assertions with ECDSA P-256 PKCS#8 key and produces valid ASN.1 DER signature', async () => {
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));

    const signed = await signVaultPasskeyAssertion({
      credential: {
        credentialId: '550e8400-e29b-41d4-a716-446655440000',
        keyType: 'public-key',
        keyAlgorithm: 'ECDSA',
        keyCurve: 'P-256',
        keyValue: uint8ArrayToBase64Url(pkcs8),
        rpId: 'cloudflare.com',
        userHandle: 'dXNlci0x',
        userName: 'ops@example.com',
        counter: '0',
        rpName: 'Cloudflare',
        userDisplayName: 'Ops',
        discoverable: 'true',
        creationDate: new Date().toISOString(),
      },
      challengeB64Url: 'AQIDBAUGBwg',
      origin: 'https://dash.cloudflare.com',
    });

    expect(signed.id.length).toBeGreaterThan(10);
    expect(signed.authenticatorDataB64Url.length).toBeGreaterThan(40);
    expect(signed.signatureB64Url.length).toBeGreaterThan(60);
    expect(signed.userHandleB64Url).toBe('dXNlci0x');

    // Verify ASN.1 DER framing on synthetic 64-byte P1363 vector
    const sample = new Uint8Array(64).fill(0x81);
    const der = ieeeP1363ToDer(sample);
    expect(der[0]).toBe(0x30);
    expect(der[2]).toBe(0x02);
    expect(der[3]).toBe(33); // 0x00 prefix padded for high bit 0x81
  });

  it('produces cryptographically verifiable WebAuthn DER signature and increments non-zero counter', async () => {
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const keyValue = uint8ArrayToBase64Url(pkcs8);

    const signed = await signVaultPasskeyAssertion({
      credential: {
        credentialId: 'b64.AQIDBAUGBwgJCgsMDQ4PEA',
        keyType: 'public-key',
        keyAlgorithm: 'ECDSA',
        keyCurve: 'P-256',
        keyValue,
        rpId: 'github.com',
        userHandle: 'Z2l0aHViLXVzZXI',
        userName: 'octocat',
        counter: '5',
        rpName: 'GitHub',
        userDisplayName: 'octocat',
        discoverable: 'true',
        creationDate: '2026-01-01T00:00:00Z',
      },
      challengeB64Url: 'dGVzdC1jaGFsbGVuZ2UtMTIz',
      origin: 'https://github.com',
    });

    const authData = base64UrlToUint8Array(signed.authenticatorDataB64Url);
    const clientDataBytes = base64UrlToUint8Array(signed.clientDataJSONB64Url);
    const derSig = base64UrlToUint8Array(signed.signatureB64Url);

    // 1. Non-zero counter 5 MUST be incremented to 6 in authData[33..37]
    const signCount =
      ((authData[33] << 24) | (authData[34] << 16) | (authData[35] << 8) | authData[36]) >>> 0;
    expect(signCount).toBe(6);
    expect(authData[32]).toBe(0x1d); // UP | UV | BE | BS

    // 2. Parse DER (r, s) back into 64-byte P1363 and verify against WebCrypto public key!
    expect(derSig[0]).toBe(0x30);
    let pos = derSig[1] & 0x80 ? 3 : 2;
    expect(derSig[pos]).toBe(0x02);
    const rLen = derSig[pos + 1];
    const rBytes = derSig.slice(pos + 2, pos + 2 + rLen);
    pos += 2 + rLen;
    expect(derSig[pos]).toBe(0x02);
    const sLen = derSig[pos + 1];
    const sBytes = derSig.slice(pos + 2, pos + 2 + sLen);

    const p1363 = new Uint8Array(64);
    const rTrim = rBytes[0] === 0 && rBytes.length === 33 ? rBytes.slice(1) : rBytes;
    const sTrim = sBytes[0] === 0 && sBytes.length === 33 ? sBytes.slice(1) : sBytes;
    p1363.set(rTrim, 32 - rTrim.length);
    p1363.set(sTrim, 64 - sTrim.length);

    const clientDataHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', clientDataBytes as BufferSource)
    );
    const verifiedPayload = new Uint8Array(authData.length + clientDataHash.length);
    verifiedPayload.set(authData, 0);
    verifiedPayload.set(clientDataHash, authData.length);

    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.publicKey,
      p1363,
      verifiedPayload
    );
    expect(ok).toBe(true);
  });
});

describe('Bitwarden Send Zero-Knowledge HKDF Encryption', () => {
  it('encrypts and decrypts Text Sends and builds official #/send/ share links', async () => {
    const userKey = generateSymmetricKey();
    const { payload } = await encryptNewTextSend({
      name: '临时服务器密钥',
      text: 'ssh-ed25519 AAAA...demo',
      notes: '用完即删',
      hidden: true,
      deletionHours: 24,
      maxAccessCount: 3,
      password: 'send-secret-password',
      hideEmail: true,
      userKey,
    });

    expect(String(payload.name).startsWith('2.')).toBe(true);
    expect(String(payload.key).startsWith('2.')).toBe(true);
    expect(payload.password).toBeTruthy();
    expect(payload.authType).toBe(1); // Password = 1

    const noPwd = await encryptNewTextSend({
      name: '公开测试',
      text: 'hello',
      deletionHours: 1,
      userKey,
    });
    expect(noPwd.payload.authType).toBe(2); // None = 2

    const decrypted = await decryptSend(
      {
        id: 'send-1',
        accessId: 'abc123access',
        type: SendType.Text,
        name: String(payload.name),
        notes: payload.notes as string,
        key: String(payload.key),
        text: payload.text as { text: string; hidden: boolean },
        accessCount: 1,
        maxAccessCount: 3,
        deletionDate: String(payload.deletionDate),
        password: String(payload.password),
        disabled: false,
        hideEmail: true,
      },
      userKey,
      'https://warden.example.com'
    );

    expect(decrypted.name).toBe('临时服务器密钥');
    expect(decrypted.text).toBe('ssh-ed25519 AAAA...demo');
    expect(decrypted.hasPassword).toBe(true);
    expect(decrypted.shareUrl.startsWith('https://warden.example.com/#/send/abc123access/')).toBe(
      true
    );
  });
});


