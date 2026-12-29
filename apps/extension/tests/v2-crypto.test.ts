import { describe, expect, it } from 'vitest';
import { cborDecode, cborEncode, CborTag } from '../src/core/cbor';
import { fromBase64, toBase64 } from '../src/core/crypto';
import { CipherType, type SyncResponse } from '../src/core/types';
import {
  V2Session,
  decryptV2Attachment,
  encapsulateUserKeyForAuthRequest,
  encryptV2Attachment,
  xaes256GcmDecrypt,
  xaes256GcmEncrypt,
  bytesToKeyIdHex,
  uuidToBytes,
} from '../src/core/v2-crypto';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

describe('CBOR & XAES-256-GCM (Bitwarden V2 Crypto)', () => {
  it('matches official C2SP XAES-256-GCM test vectors (both CMAC subkey branches)', async () => {
    const nonce = new TextEncoder().encode('ABCDEFGHIJKLMNOPQRSTUVWX');
    const pt = new TextEncoder().encode('XAES-256-GCM');

    // Vector 1
    const key1 = new Uint8Array(32).fill(1);
    const ct1 = await xaes256GcmEncrypt(key1, nonce, pt, new Uint8Array(0));
    expect(bytesToHex(ct1)).toBe('ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271');
    const dec1 = await xaes256GcmDecrypt(key1, nonce, ct1, new Uint8Array(0));
    expect(new TextDecoder().decode(dec1)).toBe('XAES-256-GCM');

    // Vector 2
    const key2 = new Uint8Array(32).fill(3);
    const aad2 = new TextEncoder().encode('c2sp.org/XAES-256-GCM');
    const ct2 = await xaes256GcmEncrypt(key2, nonce, pt, aad2);
    expect(bytesToHex(ct2)).toBe('986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d');
    const dec2 = await xaes256GcmDecrypt(key2, nonce, ct2, aad2);
    expect(new TextDecoder().decode(dec2)).toBe('XAES-256-GCM');
  });

  it('roundtrips CBOR maps with negative integer keys, byte strings, and tags', () => {
    const sample = new CborTag(
      16,
      new Map<number | string, any>([
        [1, -70010],
        [-80002, 2],
        [-80001, 1],
        [4, hexToBytes('0102030405060708090a0b0c0d0e0f10')],
        ['text', 'Aster Warden 密码库'],
      ]),
    );
    const enc = cborEncode(sample);
    const dec = cborDecode(enc) as CborTag;
    expect(dec.tag).toBe(16);
    const m = dec.value as Map<number | string, any>;
    expect(m.get(1)).toBe(-70010);
    expect(m.get(-80002)).toBe(2);
    expect(m.get('text')).toBe('Aster Warden 密码库');
    expect(bytesToKeyIdHex(m.get(4))).toBe('0102030405060708090a0b0c0d0e0f10');
    expect(uuidToBytes('01020304-0506-0708-090a-0b0c0d0e0f10')).toEqual(m.get(4));
  });

  it('tracks skippedItemsCount and non-secret decryptWarnings for corrupted or incomplete V2 sync entries', async () => {
    const session = new V2Session({
      alg: -70010,
      keyId: hexToBytes('0102030405060708090a0b0c0d0e0f10'),
      keyBytes: new Uint8Array(32).fill(0x42),
      keyOps: [3, 4, 5, 6],
    });

    const sealed = await session.sealCipherContent({
      name: 'Valid Entry',
      notes: null,
      typeData: {
        type: 'login',
        username: 'alice@example.com',
        password: 'SuperSecretPassword!123',
        totp: '',
        uris: [{ uri: 'https://example.com', match: null }],
      },
      fields: [],
      extra: {},
    });

    const sync: SyncResponse = {
      profile: {
        id: 'user-1',
        email: 'alice@example.com',
        key: '7.placeholder',
      },
      folders: [],
      collections: [
        {
          id: 'col-missing-org-key',
          organizationId: 'org-missing',
          name: '2.iv|ct|mac',
        },
      ],
      ciphers: [
        {
          id: 'cipher-valid',
          type: CipherType.Login,
          name: '',
          favorite: false,
          key: sealed.key,
          data: sealed.data,
        },
        {
          id: 'cipher-missing-payload',
          type: CipherType.Login,
          name: 'SecretMissingPayloadName',
          favorite: false,
          key: null,
          data: null,
        },
        {
          id: 'cipher-corrupted',
          type: CipherType.Login,
          name: 'SecretCorruptedName',
          favorite: false,
          key: '7.AAAA',
          data: '{"format_version":1,"wrapped_cek":"7.AAAA","envelope":"AAAA"}',
        },
        {
          id: 'cipher-org-no-key',
          organizationId: 'org-missing',
          type: CipherType.Login,
          name: 'SecretOrgCipherName',
          favorite: false,
        },
      ],
    };

    const result = await session.decryptVault(sync);
    expect(result.items).toHaveLength(1);
    expect(result.items[0].id).toBe('cipher-valid');
    expect(result.items[0].name).toBe('Valid Entry');
    expect(result.skippedItemsCount).toBe(4);
    expect(result.decryptWarnings).toHaveLength(4);
    expect(result.decryptWarnings).toEqual(
      expect.arrayContaining([
        'v2_collection_org_key_missing',
        'v2_cipher_missing_payload',
        'v2_cipher_decrypt_failed',
        'v2_org_cipher_org_key_missing',
      ]),
    );
    const joinedWarnings = result.decryptWarnings.join(' ');
    expect(joinedWarnings).not.toContain('SecretMissingPayloadName');
    expect(joinedWarnings).not.toContain('SecretCorruptedName');
    expect(joinedWarnings).not.toContain('SecretOrgCipherName');
    expect(joinedWarnings).not.toContain('SuperSecretPassword!123');
    expect(joinedWarnings).not.toContain('cipher-corrupted');
  });

  it('round-trips V2 encrypted attachments with COSE_Encrypt0 type-7 buffer and decrypts attachment list in decryptVault', async () => {
    const session = new V2Session({
      alg: -70010,
      keyId: hexToBytes('0102030405060708090a0b0c0d0e0f10'),
      keyBytes: new Uint8Array(32).fill(0x55),
      keyOps: [3, 4, 5, 6],
    });

    const sealed = await session.sealCipherContent({
      name: 'V2 Attachment Item',
      notes: null,
      typeData: {
        type: 'login',
        username: 'bob@example.com',
        password: 'SecretPassword!456',
        totp: '',
        uris: [],
      },
      fields: [],
      extra: {},
    });

    const rawCipher = {
      id: 'cipher-att-1',
      type: CipherType.Login,
      name: '',
      favorite: false,
      key: sealed.key,
      data: sealed.data,
    };

    const fileName = '恢复密钥-recovery.bin';
    const fileBytes = new Uint8Array([0, 1, 2, 3, 255, 128, 64, 42, 13, 37, 99, 200]);

    const enc = await encryptV2Attachment(session, rawCipher, fileName, fileBytes);

    // Format assertions matching official bitwarden-crypto EncString::to_buffer & COSE_Encrypt0
    expect(enc.encryptedKey.startsWith('7.')).toBe(true);
    expect(enc.encryptedFileName.startsWith('7.')).toBe(true);
    expect(enc.encryptedBlob[0]).toBe(7);

    // Verify COSE_Encrypt0 structure inside buffer[1..] (untagged 3-element CBOR array)
    const coseDecoded = cborDecode(enc.encryptedBlob.subarray(1));
    expect(Array.isArray(coseDecoded)).toBe(true);
    expect((coseDecoded as unknown[]).length).toBe(3);

    // Round-trip decrypt with explicit attachment key
    const dec = await decryptV2Attachment(
      session,
      rawCipher,
      enc.encryptedFileName,
      enc.encryptedKey,
      enc.encryptedBlob,
    );
    expect(dec.fileName).toBe(fileName);
    expect(dec.bytes).toEqual(fileBytes);

    // Verify decryptVault populates item.attachments with decrypted filename
    const sync: SyncResponse = {
      profile: {
        id: 'user-2',
        email: 'bob@example.com',
        key: '7.placeholder',
      },
      folders: [],
      ciphers: [
        {
          ...rawCipher,
          attachments: [
            {
              id: 'att-1',
              fileName: enc.encryptedFileName,
              key: enc.encryptedKey,
              size: enc.encryptedBlob.length,
              sizeName: `${enc.encryptedBlob.length} B`,
            },
          ],
        },
      ],
    };

    const vault = await session.decryptVault(sync);
    expect(vault.items).toHaveLength(1);
    expect(vault.items[0].attachments).toHaveLength(1);
    expect(vault.items[0].attachments![0]).toEqual({
      id: 'att-1',
      fileName,
      sizeName: `${enc.encryptedBlob.length} B`,
      sizeBytes: enc.encryptedBlob.length,
      hasKey: true,
    });

    // Verify tampered ciphertext fails AEAD authentication
    const tampered = new Uint8Array(enc.encryptedBlob);
    tampered[tampered.length - 1] ^= 0xff;
    await expect(
      decryptV2Attachment(session, rawCipher, enc.encryptedFileName, enc.encryptedKey, tampered),
    ).rejects.toThrow();
  });

  it('encapsulates V2 COSE_Key user key for Login-with-Device auth request via RSA-OAEP-SHA1 round-trip', async () => {
    const session = new V2Session({
      alg: -70010,
      keyId: hexToBytes('a1b2c3d4e5f647898011223344556677'),
      keyBytes: new Uint8Array(32).map((_, i) => (i * 7 + 13) & 0xff),
      keyOps: [3, 4, 5, 6],
    });
    const expectedCoseBytes = session.exportUserKeyCoseBytes();

    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-1',
      },
      true,
      ['encrypt', 'decrypt'],
    );
    const spkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
    const publicKeySpkiB64 = toBase64(spkiDer);

    const encKey = await encapsulateUserKeyForAuthRequest(session, publicKeySpkiB64);
    expect(encKey.startsWith('4.')).toBe(true);

    const ctBytes = fromBase64(encKey.slice(2));
    const decryptedBuf = await crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      keyPair.privateKey,
      new Uint8Array(ctBytes),
    );
    const decryptedCoseBytes = new Uint8Array(decryptedBuf);
    expect(decryptedCoseBytes).toEqual(expectedCoseBytes);

    // Reconstructed V2Session from decrypted COSE_Key bytes must match keyId and decrypt sealed content
    const restored = V2Session.fromSerializedKey(decryptedCoseBytes);
    expect(restored.userKeyIdHex).toBe(session.userKeyIdHex);
    const sealed = await session.sealCipherContent({
      name: 'Device Login Parity',
      notes: 'Verified round-trip',
      typeData: {
        type: 'login',
        username: 'carol@example.com',
        password: 'RoundTripPassword!789',
        totp: '',
        uris: [],
      },
      fields: [],
      extra: {},
    });
    const opened = await restored.openCipherContent({
      id: 'cipher-auth-req',
      type: CipherType.Login,
      favorite: false,
      key: sealed.key,
      data: sealed.data,
    });
    expect(opened.name).toBe('Device Login Parity');
    expect(opened.typeData.type === 'login' && opened.typeData.password).toBe('RoundTripPassword!789');
  });

  it('fromSerializedKey accepts both raw unpadded COSE bytes and bitwarden-crypto padded COSE bytes', () => {
    const session = new V2Session({
      alg: -70010,
      keyId: hexToBytes('000102030405060708090a0b0c0d0e0f'),
      keyBytes: new Uint8Array(32).map((_, i) => i),
      keyOps: [3, 4, 5, 6],
    });
    const raw = session.exportUserKeyCoseBytes();

    // 1. Canonical raw unpadded COSE bytes
    const fromRaw = V2Session.fromSerializedKey(raw);
    expect(fromRaw.userKeyIdHex).toBe(session.userKeyIdHex);

    // 2. bitwarden-crypto to_base64() padded COSE bytes (1 trailing 0x01 byte, e.g. 66 -> 67 bytes)
    const padded = new Uint8Array(raw.length + 1);
    padded.set(raw, 0);
    padded[raw.length] = 1;
    const fromPadded = V2Session.fromSerializedKey(padded);
    expect(fromPadded.userKeyIdHex).toBe(session.userKeyIdHex);
    expect(fromPadded.exportUserKeyCoseBytes()).toEqual(raw);
  });
});
