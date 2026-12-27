import { describe, expect, it } from 'vitest';
import {
  createVaultPasskeyCredential,
  encodeCoseEs256PublicKey,
  guidToRawBytes,
  signVaultPasskeyAssertion,
} from '../src/core/passkey-crypto';
import { cborDecode } from '../src/core/cbor';
import { base64UrlToUint8Array, uint8ArrayToBase64Url } from '../src/core/webauthn-helper';
import { decryptCipher, encryptCipherRequest, encryptFido2Credential } from '../src/core/cipher-mapper';
import { generateSymmetricKey } from '../src/core/crypto';
import { CipherType, RawCipher } from '../src/core/types';

function derToIeeeP1363(der: Uint8Array, coordLen = 32): Uint8Array {
  if (der[0] !== 0x30) throw new Error('Expected DER SEQUENCE');
  let offset = der[1] & 0x80 ? 2 + (der[1] & 0x7f) : 2;
  const readInt = (): Uint8Array => {
    if (der[offset] !== 0x02) throw new Error('Expected DER INTEGER');
    const len = der[offset + 1];
    let bytes = der.subarray(offset + 2, offset + 2 + len);
    offset += 2 + len;
    if (bytes.length > coordLen && bytes[0] === 0x00) {
      bytes = bytes.subarray(bytes.length - coordLen);
    }
    const out = new Uint8Array(coordLen);
    out.set(bytes, coordLen - bytes.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  const sig = new Uint8Array(coordLen * 2);
  sig.set(r, 0);
  sig.set(s, coordLen);
  return sig;
}

describe('Passkey (WebAuthn credentials.create) cryptography & Bitwarden persistence', () => {
  it('generates spec-compliant WebAuthn attestationObject, COSE_Key, and signs verifiable assertions', async () => {
    const challenge = uint8ArrayToBase64Url(new Uint8Array(32).fill(0xab));
    const userId = uint8ArrayToBase64Url(new TextEncoder().encode('github-user-12345'));

    const { attestation, credential } = await createVaultPasskeyCredential({
      rpId: 'github.com',
      rpName: 'GitHub',
      userIdB64Url: userId,
      userName: 'octocat',
      userDisplayName: 'The Octocat',
      challengeB64Url: challenge,
      origin: 'https://github.com',
      crossOrigin: false,
      discoverable: true,
    });

    // 1. Verify Bitwarden credential metadata
    expect(credential.rpId).toBe('github.com');
    expect(credential.keyType).toBe('public-key');
    expect(credential.keyAlgorithm).toBe('ECDSA');
    expect(credential.keyCurve).toBe('P-256');
    expect(credential.counter).toBe('0');
    expect(credential.discoverable).toBe('true');
    expect(credential.userHandle).toBe(userId);
    expect(credential.userName).toBe('octocat');
    expect(credential.userDisplayName).toBe('The Octocat');

    const rawId = base64UrlToUint8Array(attestation.rawIdB64Url);
    expect(rawId.length).toBe(16);
    expect(rawId).toEqual(guidToRawBytes(credential.credentialId));
    expect(attestation.id).toBe(attestation.rawIdB64Url);
    expect(attestation.publicKeyAlgorithm).toBe(-7);
    expect(attestation.transports).toContain('internal');

    // 2. Verify clientDataJSON
    const clientData = JSON.parse(
      new TextDecoder().decode(base64UrlToUint8Array(attestation.clientDataJSONB64Url))
    );
    expect(clientData).toEqual({
      type: 'webauthn.create',
      challenge,
      origin: 'https://github.com',
      crossOrigin: false,
    });

    // 3. Decode CBOR attestationObject & authenticatorData
    const attObj = cborDecode(base64UrlToUint8Array(attestation.attestationObjectB64Url)) as Map<
      string,
      unknown
    >;
    expect(attObj).toBeInstanceOf(Map);
    expect(attObj.get('fmt')).toBe('none');
    expect((attObj.get('attStmt') as Map<unknown, unknown>).size).toBe(0);

    const authData = attObj.get('authData') as Uint8Array;
    expect(authData).toBeInstanceOf(Uint8Array);
    expect(authData).toEqual(base64UrlToUint8Array(attestation.authenticatorDataB64Url));

    // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5d
    expect(authData[32]).toBe(0x5d);
    // Counter = 0
    expect(Array.from(authData.subarray(33, 37))).toEqual([0, 0, 0, 0]);
    // CredId length = 16
    expect((authData[53] << 8) | authData[54]).toBe(16);
    expect(authData.subarray(55, 71)).toEqual(rawId);

    // 4. Decode embedded COSE_Key (ES256 / P-256)
    const coseBytes = authData.subarray(71);
    const coseMap = cborDecode(coseBytes) as Map<number, unknown>;
    expect(coseMap.get(1)).toBe(2); // kty: EC2
    expect(coseMap.get(3)).toBe(-7); // alg: ES256
    expect(coseMap.get(-1)).toBe(1); // crv: P-256
    const x = coseMap.get(-2) as Uint8Array;
    const y = coseMap.get(-3) as Uint8Array;
    expect(x.length).toBe(32);
    expect(y.length).toBe(32);
    expect(encodeCoseEs256PublicKey(x, y)).toEqual(coseBytes);

    // 5. Full Create -> Sign -> WebCrypto Verify roundtrip
    const loginChallenge = uint8ArrayToBase64Url(new Uint8Array(32).fill(0xcd));
    const assertion = await signVaultPasskeyAssertion({
      credential,
      rpId: 'github.com',
      challengeB64Url: loginChallenge,
      origin: 'https://github.com',
      crossOrigin: false,
    });

    const spkiBytes = base64UrlToUint8Array(attestation.publicKeySpkiB64Url);
    const pubKey = await crypto.subtle.importKey(
      'spki',
      spkiBytes as BufferSource,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );

    const assertAuthData = base64UrlToUint8Array(assertion.authenticatorDataB64Url);
    const assertClientData = base64UrlToUint8Array(assertion.clientDataJSONB64Url);
    const clientDataHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', assertClientData as BufferSource)
    );
    const signedData = new Uint8Array(assertAuthData.length + clientDataHash.length);
    signedData.set(assertAuthData, 0);
    signedData.set(clientDataHash, assertAuthData.length);

    const rawSig = derToIeeeP1363(base64UrlToUint8Array(assertion.signatureB64Url));
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      rawSig as BufferSource,
      signedData as BufferSource
    );
    expect(valid).toBe(true);
  });

  it('encrypts and decrypts newly created V1 fido2Credentials without data loss', async () => {
    const userKey = generateSymmetricKey();
    const keyRing = { userKey, orgKeys: new Map() };

    const { credential } = await createVaultPasskeyCredential({
      rpId: 'github.com',
      rpName: 'GitHub',
      userIdB64Url: uint8ArrayToBase64Url(new Uint8Array([1, 2, 3, 4])),
      userName: 'octocat',
      userDisplayName: 'Octocat',
      challengeB64Url: uint8ArrayToBase64Url(new Uint8Array(32).fill(7)),
      origin: 'https://github.com',
    });

    const encDirect = await encryptFido2Credential(credential, userKey);
    expect(encDirect.credentialId?.startsWith('2.')).toBe(true);
    expect(encDirect.keyValue?.startsWith('2.')).toBe(true);

    const cipherReq = await encryptCipherRequest(
      {
        organizationId: null,
        folderId: null,
        type: CipherType.Login,
        name: 'GitHub',
        notes: '',
        favorite: false,
        reprompt: 0,
        fields: [],
        hasCipherKey: true,
        login: {
          username: 'octocat',
          password: '',
          totp: '',
          uris: [{ uri: 'https://github.com', match: null }],
          hasPasskey: true,
          fido2Credentials: [credential],
        },
      },
      keyRing
    );

    const decrypted = await decryptCipher(
      { ...(cipherReq as unknown as RawCipher), id: 'cipher-1' },
      keyRing
    );
    expect(decrypted?.login?.hasPasskey).toBe(true);
    expect(decrypted?.login?.fido2Credentials).toHaveLength(1);
    expect(decrypted?.login?.fido2Credentials?.[0]).toEqual(credential);
  });
});
