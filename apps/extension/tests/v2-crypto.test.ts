import { describe, expect, it } from 'vitest';
import { cborDecode, cborEncode, CborTag } from '../src/core/cbor';
import { CipherType, type SyncResponse } from '../src/core/types';
import {
  V2Session,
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
});
