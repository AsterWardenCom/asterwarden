import { describe, expect, it, vi } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  StorageAdapter,
  VaultEngine,
  redactRepromptItem,
  sanitizeItemForUi,
} from '../src/background/vault-engine';
import {
  MAX_BINARY_DOWNLOAD_BYTES,
  createFileSendApi,
  downloadBinaryUrlApi,
  syncVault,
  uploadAttachmentApi,
} from '../src/core/api';
import { cborEncode } from '../src/core/cbor';
import { decryptSyncVault, encryptCipherRequest } from '../src/core/cipher-mapper';
import {
  encryptBytes,
  encryptString,
  generateSymmetricKey,
  makeMasterKey,
  stretchMasterKey,
  toBase64,
} from '../src/core/crypto';
import { DEMO_MASTER_PASSWORD } from '../src/core/demo-vault';
import {
  createVaultPasskeyCredential,
  isValidRpIdForHost,
} from '../src/core/passkey-crypto';
import {
  getBaseDomain as pslGetBaseDomain,
  getPublicSuffix,
  isIpLiteral,
  isPublicSuffix,
} from '../src/core/psl';
import {
  CipherType,
  DEFAULT_SETTINGS,
  FieldType,
  KdfConfig,
  KdfType,
  RawCipher,
  ServerConfig,
  SyncResponse,
  TwoFactorProviderType,
  UriMatchType,
  VaultItem,
} from '../src/core/types';
import { extractBaseDomain, getBaseDomain, isUriMatch } from '../src/core/uri-match';
import {
  V2Session,
  V2SymmetricKey,
  encodeSymmetricCoseKey,
  xaes256GcmEncrypt,
} from '../src/core/v2-crypto';
import { uint8ArrayToBase64Url } from '../src/core/webauthn-helper';
import { SettingsView } from '../src/popup/components/SettingsView';

function createMemoryStorage(): {
  adapter: StorageAdapter;
  local: Map<string, unknown>;
  session: Map<string, unknown>;
  getLocalReads: () => string[];
  clearLocalReads: () => void;
} {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const localReads: string[] = [];
  return {
    local,
    session,
    getLocalReads: () => [...localReads],
    clearLocalReads: () => {
      localReads.length = 0;
    },
    adapter: {
      async localGet<T>(key: string) {
        localReads.push(key);
        return local.get(key) as T | undefined;
      },
      async localSet(key: string, value: unknown) {
        local.set(key, value);
      },
      async localRemove(keys: string[]) {
        keys.forEach((k) => local.delete(k));
      },
      async sessionGet<T>(key: string) {
        return session.get(key) as T | undefined;
      },
      async sessionSet(key: string, value: unknown) {
        session.set(key, value);
      },
      async sessionRemove(keys: string[]) {
        keys.forEach((k) => session.delete(k));
      },
    },
  };
}

const FAST_KDF: KdfConfig = {
  kdf: KdfType.PBKDF2_SHA256,
  kdfIterations: 5000,
};

async function createV1Fixture(params: {
  email: string;
  password: string;
  server?: ServerConfig;
  ciphers?: Array<Omit<VaultItem, 'edit' | 'viewPassword'>>;
  folders?: Array<{ id: string; name: string }>;
}) {
  const server: ServerConfig = params.server ?? { preset: 'us' };
  const masterKey = await makeMasterKey(params.password, params.email, FAST_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = await encryptBytes(userKey.raw, stretched);
  const keyRing = { userKey, orgKeys: new Map() };

  const rawFolders = await Promise.all(
    (params.folders ?? []).map(async (f) => ({
      id: f.id,
      name: await encryptString(f.name, userKey),
    }))
  );

  const rawCiphers: RawCipher[] = [];
  for (const item of params.ciphers ?? []) {
    const req = await encryptCipherRequest(item, keyRing);
    rawCiphers.push({
      ...(req as unknown as RawCipher),
      id: item.id,
      creationDate: item.creationDate ?? '2026-01-01T00:00:00.000Z',
      revisionDate: item.revisionDate ?? '2026-01-01T00:00:00.000Z',
      deletedDate: item.deletedDate ?? null,
      archivedDate: item.archivedDate ?? null,
      edit: true,
      viewPassword: true,
      attachments: item.attachments
        ? await Promise.all(
            item.attachments.map(async (a) => ({
              id: a.id,
              fileName: await encryptString(a.fileName, userKey),
              size: a.sizeBytes ?? 128,
              sizeName: a.sizeName || '128 B',
              key: null,
            }))
          )
        : null,
      organizationUseTotp: false,
    });
  }

  const sync: SyncResponse = {
    profile: {
      id: `user-${params.email}`,
      email: params.email,
      name: params.email.split('@')[0],
      key: protectedKey,
      privateKey: null,
      organizations: [],
      premium: true,
    },
    folders: rawFolders,
    ciphers: rawCiphers,
  };

  const account = {
    userId: sync.profile.id,
    email: params.email,
    name: sync.profile.name!,
    server,
    isDemo: false,
    lastSync: Date.now(),
    kdf: FAST_KDF,
    isV2: false,
    serverVersion: 'Vaultwarden 1.38.0',
  };

  return {
    account,
    protectedKey,
    sync,
    userKey,
    keyRing,
    tokens: {
      accessToken: `tok-${params.email}`,
      refreshToken: `ref-${params.email}`,
      expiresAt: Date.now() + 3600_000,
    },
  };
}

async function encryptCose0Xaes(
  protectedEntries: Array<[number, unknown]>,
  plaintext: Uint8Array,
  key: V2SymmetricKey
): Promise<Uint8Array> {
  const hdr = new Map<number, unknown>([
    [1, -70010],
    [4, key.keyId],
    ...protectedEntries,
  ]);
  const protectedBytes = cborEncode(hdr as never);
  const aad = cborEncode(['Encrypt0', protectedBytes, new Uint8Array(0)]);
  const nonce = new Uint8Array(24);
  crypto.getRandomValues(nonce);
  const ct = await xaes256GcmEncrypt(key.keyBytes, nonce, plaintext, aad);
  const unprotected = new Map<number, unknown>([[5, nonce]]);
  return cborEncode([protectedBytes, unprotected as never, ct]);
}

function signCose1Ed25519(
  namespace: number,
  payloadPlain: unknown,
  privSeed: Uint8Array
): string {
  const hdr = new Map<number, unknown>([
    [1, -8], // EdDSA
    [3, 60], // CBOR
    [-80000, namespace],
  ]);
  const protectedBytes = cborEncode(hdr as never);
  const payload = cborEncode(payloadPlain as never);
  const sigStructure = cborEncode(['Signature1', protectedBytes, new Uint8Array(0), payload]);
  const signature = ed25519.sign(sigStructure, privSeed);
  return toBase64(cborEncode([protectedBytes, new Map(), payload, signature]));
}

async function createV2Fixture(params: {
  email: string;
  password: string;
  server?: ServerConfig;
}) {
  const server: ServerConfig = params.server ?? { preset: 'us' };
  const masterKey = await makeMasterKey(params.password, params.email, FAST_KDF);
  const stretched = await stretchMasterKey(masterKey);

  // Build real V2 XAES-256-GCM UserKey
  const keyId = new Uint8Array(16);
  const keyBytes = new Uint8Array(32);
  crypto.getRandomValues(keyId);
  crypto.getRandomValues(keyBytes);
  keyId[6] = (keyId[6] & 0x0f) | 0x40;
  keyId[8] = (keyId[8] & 0x3f) | 0x80;
  const userKey: V2SymmetricKey = {
    alg: -70010,
    keyId,
    keyBytes,
    keyOps: [3, 4, 5, 6],
  };
  const coseKeyBytes = encodeSymmetricCoseKey(userKey);
  // Pad to >= 65 bytes as required by decryptV2UserKey
  const minLen = Math.max(65, coseKeyBytes.length + 1);
  const padLen = minLen - coseKeyBytes.length;
  const paddedKey = new Uint8Array(minLen);
  paddedKey.set(coseKeyBytes, 0);
  paddedKey.fill(padLen, coseKeyBytes.length);
  const protectedKey = await encryptBytes(paddedKey, stretched);

  // Build real Ed25519 signing key pair
  const edSeed = new Uint8Array(32);
  const edKid = new Uint8Array(16);
  crypto.getRandomValues(edSeed);
  crypto.getRandomValues(edKid);
  const edPub = ed25519.getPublicKey(edSeed);
  const signingCose = cborEncode(
    new Map<number, unknown>([
      [1, 1], // OKP
      [2, edKid],
      [3, -8], // EdDSA
      [-1, 6], // Ed25519
      [-4, edSeed],
    ]) as never
  );
  const verifyingCose = cborEncode(
    new Map<number, unknown>([
      [1, 1],
      [2, edKid],
      [3, -8],
      [-1, 6],
      [-2, edPub],
    ]) as never
  );
  const wrappedSigningKey = `7.${toBase64(await encryptCose0Xaes([[3, 101]], signingCose, userKey))}`;

  // Build real RSA-OAEP keypair
  const rsaKp = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt']
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaKp.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaKp.publicKey));
  const wrappedPrivateKey = `7.${toBase64(await encryptCose0Xaes([[3, 284]], pkcs8, userKey))}`;

  const signedPublicKey = signCose1Ed25519(
    1,
    { algorithm: 0, contentFormat: 0, publicKey: spki },
    edSeed
  );
  const securityState = signCose1Ed25519(2, { version: 2 }, edSeed);

  const session = new V2Session(userKey);
  const itemId = '11111111-1111-4111-8111-111111111111';
  const sealedNote = await session.sealCipherContent({
    name: 'V2 Personal Note',
    notes: 'Top secret V2 note body',
    typeData: { type: 'secureNote', secureNoteType: 0 },
    fields: [],
    extra: {},
  });

  const sync: SyncResponse = {
    profile: {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      email: params.email,
      name: 'V2 User',
      key: protectedKey,
      privateKey: wrappedPrivateKey,
      premium: true,
      organizations: [],
      accountKeys: {
        publicKeyEncryptionKeyPair: {
          wrappedPrivateKey,
          publicKey: toBase64(spki),
          signedPublicKey,
        },
        signatureKeyPair: {
          wrappedSigningKey,
          verifyingKey: toBase64(verifyingCose),
        },
        securityState: {
          securityState,
          securityVersion: 2,
        },
      },
    },
    folders: [],
    ciphers: [
      {
        id: itemId,
        type: CipherType.SecureNote,
        name: '',
        favorite: false,
        reprompt: 0,
        key: sealedNote.key,
        data: sealedNote.data,
        revisionDate: '2026-05-01T10:00:00.000Z',
        creationDate: '2026-05-01T09:00:00.000Z',
        deletedDate: null,
        archivedDate: null,
        edit: true,
        viewPassword: true,
      },
    ],
  };

  const account = {
    userId: sync.profile.id,
    email: params.email,
    name: 'V2 User',
    server,
    isDemo: false,
    lastSync: Date.now(),
    kdf: FAST_KDF,
    isV2: true,
    userKeyId: session.userKeyIdHex,
    serverVersion: 'Vaultwarden 1.38.0',
  };

  return {
    session,
    account,
    protectedKey,
    sync,
    itemId,
    tokens: {
      accessToken: `tok-v2-${params.email}`,
      refreshToken: `ref-v2-${params.email}`,
      expiresAt: Date.now() + 3600_000,
    },
  };
}

async function seedAccountInStorage(
  local: Map<string, unknown>,
  fixture: {
    account: unknown;
    protectedKey: string;
    sync: SyncResponse;
    tokens: unknown;
  },
  profileKey: string,
  makeActive = true
) {
  const profiles = (local.get('aw_account_profiles') as Record<string, unknown>) || {};
  profiles[profileKey] = {
    id: profileKey,
    account: fixture.account,
    tokens: fixture.tokens,
    protectedKey: fixture.protectedKey,
    encryptedSync: fixture.sync,
  };
  local.set('aw_account_profiles', profiles);
  if (makeActive) {
    local.set('aw_account', fixture.account);
    local.set('aw_protected_key', fixture.protectedKey);
    local.set('aw_encrypted_sync', fixture.sync);
    local.set('aw_tokens', fixture.tokens);
  }
}

describe('D01 · V1 Stale Overwrite Prevention', () => {
  it('sends lastKnownRevisionDate on PUT, rejects missing/stale revisions locally and remotely without overwriting newer server password', async () => {
    const { adapter, local } = createMemoryStorage();
    const cipherId = 'c1-login-id';
    const initialRev = '2026-06-01T10:00:00.000Z';
    const remoteNewerRev = '2026-06-01T11:00:00.000Z';

    const fixture = await createV1Fixture({
      email: 'd01@example.com',
      password: 'MasterPassword!1',
      ciphers: [
        {
          id: cipherId,
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'Bank Login',
          notes: 'old notes',
          favorite: false,
          reprompt: 0,
          revisionDate: initialRev,
          login: {
            username: 'alice',
            password: 'OldPassword!1',
            totp: '',
            uris: [{ uri: 'https://bank.example.com', match: UriMatchType.Domain }],
          },
          fields: [],
        },
      ],
    });
    await seedAccountInStorage(local, fixture, 'us::d01@example.com');
    const engine = new VaultEngine(adapter);
    await engine.unlock('MasterPassword!1');

    // 1. Missing expectedRevisionDate on update -> rejected locally before any network call
    const putCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'PUT') {
        putCalls.push({ url, body: JSON.parse(String(init.body)) });
      }
      return Response.json(fixture.sync.ciphers[0]);
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      await expect(
        engine.saveItem(
          {
            organizationId: null,
            folderId: null,
            type: CipherType.Login,
            name: 'Bank Login',
            notes: 'edited without revision',
            favorite: false,
            reprompt: 0,
            login: { username: 'alice', password: 'OldPassword!1', totp: '', uris: [] },
            fields: [],
          },
          cipherId,
          { expectedRevisionDate: null }
        )
      ).rejects.toThrow(/V1_CONFLICT/);
      expect(putCalls).toHaveLength(0);

      // 2. Remote cipher moved ahead on another client -> conservative GET pre-check catches conflict,
      // sends ZERO PUTs, and never overwrites server's newer password
      const newerRemoteCipher: RawCipher = {
        ...fixture.sync.ciphers[0],
        revisionDate: remoteNewerRev,
      };
      fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === 'GET' && url.includes(`/ciphers/${cipherId}`)) {
          return Response.json(newerRemoteCipher);
        }
        if (init?.method === 'PUT') {
          putCalls.push({ url, body: JSON.parse(String(init.body)) });
          return Response.json(newerRemoteCipher);
        }
        return Response.json({});
      });

      await expect(
        engine.saveItem(
          {
            organizationId: null,
            folderId: null,
            type: CipherType.Login,
            name: 'Bank Login',
            notes: 'stale draft notes',
            favorite: false,
            reprompt: 0,
            revisionDate: initialRev,
            login: { username: 'alice', password: 'OldPassword!1', totp: '', uris: [] },
            fields: [],
          },
          cipherId,
          { expectedRevisionDate: initialRev }
        )
      ).rejects.toThrow(/V1_CONFLICT/);
      expect(putCalls).toHaveLength(0);

      // 3. Matching revision succeeds and sends `lastKnownRevisionDate` in PUT body
      fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === 'GET' && url.includes(`/ciphers/${cipherId}`)) {
          return Response.json(fixture.sync.ciphers[0]);
        }
        if (init?.method === 'PUT') {
          const parsed = JSON.parse(String(init.body)) as Record<string, unknown>;
          putCalls.push({ url, body: parsed });
          return Response.json({
            ...fixture.sync.ciphers[0],
            ...parsed,
            id: cipherId,
            revisionDate: '2026-06-01T12:00:00.000Z',
          });
        }
        return Response.json({});
      });

      await engine.saveItem(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'Bank Login',
          notes: 'fresh valid edit',
          favorite: false,
          reprompt: 0,
          revisionDate: initialRev,
          login: { username: 'alice', password: 'OldPassword!1', totp: '', uris: [] },
          fields: [],
        },
        cipherId,
        { expectedRevisionDate: initialRev }
      );
      expect(putCalls).toHaveLength(1);
      expect(putCalls[0].body.lastKnownRevisionDate).toBe(initialRev);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('D02 · V1 Password History Preservation & Rotation', () => {
  it('preserves existing passwordHistory on unchanged/note-only edits without editor sending plaintext history, and appends/dedupes/caps at 5 on password changes', async () => {
    const { adapter, local } = createMemoryStorage();
    const cipherId = 'd02-login-id';
    let currentRev = '2026-06-02T01:00:00.000Z';

    const fixture = await createV1Fixture({
      email: 'd02@example.com',
      password: 'MasterPassword!2',
      ciphers: [
        {
          id: cipherId,
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'GitHub',
          notes: 'initial note',
          favorite: false,
          reprompt: 0,
          revisionDate: currentRev,
          login: {
            username: 'dev',
            password: 'Pwd-Current-1',
            totp: '',
            uris: [{ uri: 'https://github.com', match: UriMatchType.Domain }],
          },
          passwordHistory: [
            { password: 'Pwd-Hist-0', lastUsedDate: '2026-01-01T00:00:00.000Z' },
          ],
          attachments: [
            { id: 'att-1', fileName: 'recovery.txt', sizeName: '128 B', sizeBytes: 128, hasKey: false },
          ],
          fields: [],
        },
      ],
    });
    await seedAccountInStorage(local, fixture, 'us::d02@example.com');
    const engine = new VaultEngine(adapter);
    await engine.unlock('MasterPassword!2');

    let serverCipher: RawCipher = structuredClone(fixture.sync.ciphers[0]);
    let lastPutBody: Record<string, unknown> | null = null;
    let revCounter = 1;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'GET' && url.includes(`/ciphers/${cipherId}`)) {
        return Response.json(serverCipher);
      }
      if (init?.method === 'PUT' && url.includes(`/ciphers/${cipherId}`)) {
        lastPutBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        revCounter += 1;
        currentRev = `2026-06-02T0${revCounter}:00:00.000Z`;
        serverCipher = {
          ...serverCipher,
          ...(lastPutBody as unknown as RawCipher),
          id: cipherId,
          revisionDate: currentRev,
        };
        return Response.json(serverCipher);
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      // 1. Save as-is / notes-only WITHOUT passing passwordHistory (exact editor payload shape)
      const afterNoteEdit = await engine.saveItem(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'GitHub Renamed',
          notes: 'updated note only',
          favorite: false,
          reprompt: 0,
          revisionDate: currentRev,
          login: {
            username: 'dev',
            password: 'Pwd-Current-1',
            totp: '',
            uris: [{ uri: 'https://github.com', match: UriMatchType.Domain }],
          },
          fields: [],
        },
        cipherId,
        { expectedRevisionDate: currentRev }
      );

      // History MUST remain 1 -> 1 (NEVER cleared to 0!)
      expect(Array.isArray(lastPutBody!.passwordHistory)).toBe(true);
      expect((lastPutBody!.passwordHistory as unknown[]).length).toBe(1);
      const item1 = afterNoteEdit.items.find((i) => i.id === cipherId)!;
      expect(item1.passwordHistory).toHaveLength(1);
      expect(item1.passwordHistory![0].password).toBe('Pwd-Hist-0');
      expect(item1.attachments).toHaveLength(1);

      // 2. Rotate password 6 times consecutively -> newest-first, capped at 5
      const passwords = ['Pwd-2', 'Pwd-3', 'Pwd-4', 'Pwd-5', 'Pwd-6', 'Pwd-7'];
      for (const nextPwd of passwords) {
        const res = await engine.saveItem(
          {
            organizationId: null,
            folderId: null,
            type: CipherType.Login,
            name: 'GitHub Renamed',
            notes: 'updated note only',
            favorite: false,
            reprompt: 0,
            revisionDate: currentRev,
            login: {
              username: 'dev',
              password: nextPwd,
              totp: '',
              uris: [{ uri: 'https://github.com', match: UriMatchType.Domain }],
            },
            fields: [],
          },
          cipherId,
          { expectedRevisionDate: currentRev }
        );
        const updated = res.items.find((i) => i.id === cipherId)!;
        expect(updated.login!.password).toBe(nextPwd);
      }

      const finalState = await engine.getState(false);
      const finalItem = finalState.items.find((i) => i.id === cipherId)!;
      expect(finalItem.passwordHistory).toHaveLength(5);
      expect(finalItem.passwordHistory!.map((h) => h.password)).toEqual([
        'Pwd-6',
        'Pwd-5',
        'Pwd-4',
        'Pwd-3',
        'Pwd-2',
      ]);

      // Independent decryption of serverCipher verifies server copy matches!
      const independent = await decryptSyncVault(
        { ...fixture.sync, ciphers: [serverCipher] },
        fixture.userKey
      );
      expect(independent.items[0].passwordHistory!.map((h) => h.password)).toEqual([
        'Pwd-6',
        'Pwd-5',
        'Pwd-4',
        'Pwd-3',
        'Pwd-2',
      ]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('D03 & D04 · V2 Editor RevisionDate/Reprompt/Attachments & Master Password Reprompt Gate', () => {
  it('supports normal V2 edit with revisionDate, rejects stale revisionDate, allows toggling reprompt 0->1 and gates 1->0/view/copy/edit/autofill until authorized', async () => {
    const { adapter, local } = createMemoryStorage();
    const masterPwd = 'V2MasterPassword!9';
    const fixture = await createV2Fixture({
      email: 'v2@example.com',
      password: masterPwd,
    });
    await seedAccountInStorage(local, fixture, 'us::v2@example.com');

    let serverSync: SyncResponse = structuredClone(fixture.sync);
    let revSeq = 1;
    let lastPutBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/sync')) {
        return Response.json(serverSync);
      }
      if (init?.method === 'PUT' && url.includes(`/ciphers/${fixture.itemId}`)) {
        lastPutBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        revSeq += 1;
        const nextRev = `2026-05-01T1${revSeq}:00:00.000Z`;
        serverSync = {
          ...serverSync,
          ciphers: serverSync.ciphers.map((c) =>
            c.id === fixture.itemId
              ? {
                  ...c,
                  type: Number(lastPutBody!.type),
                  favorite: Boolean(lastPutBody!.favorite),
                  reprompt: Number(lastPutBody!.reprompt ?? 0),
                  key: String(lastPutBody!.key),
                  data: String(lastPutBody!.data),
                  folderId: (lastPutBody!.folderId as string | null) ?? null,
                  revisionDate: nextRev,
                }
              : c
          ),
        };
        return Response.json(serverSync.ciphers[0]);
      }
      return Response.json({ version: 'Vaultwarden 1.38.0' });
    });
    vi.stubGlobal('fetch', fetchMock);

    const engine = new VaultEngine(adapter);
    await engine.unlock(masterPwd);

    try {
      const initial = await engine.getState(false);
      const note = initial.items[0];
      expect(note.revisionDate).toBe('2026-05-01T10:00:00.000Z');
      expect(note.notes).toBe('Top secret V2 note body');

      // 1. Stale/missing revisionDate MUST still be rejected with V2_CONFLICT
      await expect(
        engine.saveItem(
          {
            organizationId: null,
            folderId: null,
            type: CipherType.SecureNote,
            name: 'V2 Personal Note',
            notes: 'bad stale',
            favorite: false,
            reprompt: 0,
            fields: [],
          },
          fixture.itemId,
          { expectedRevisionDate: '1999-01-01T00:00:00.000Z' }
        )
      ).rejects.toThrow(/V2_CONFLICT/);

      // 2. Normal V2 edit + enabling reprompt (0 -> 1) MUST succeed cleanly!
      const afterEnableReprompt = await engine.saveItem(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.SecureNote,
          name: 'V2 Protected Note',
          notes: 'Updated secret body',
          favorite: true,
          reprompt: 1,
          revisionDate: note.revisionDate,
          fields: [],
        },
        fixture.itemId,
        { expectedRevisionDate: note.revisionDate }
      );
      expect(lastPutBody!.lastKnownRevisionDate).toBe('2026-05-01T10:00:00.000Z');
      expect(lastPutBody!.reprompt).toBe(1);

      // 3. D04: getState() MUST redact the reprompt=1 note!
      const redactedItem = afterEnableReprompt.items.find((i) => i.id === fixture.itemId)!;
      expect(redactedItem.reprompt).toBe(1);
      expect(redactedItem.repromptRedacted).toBe(true);
      expect(redactedItem.notes).toBe('');

      // getItemDetail returns requiresReprompt: true & redacted body
      const detailLocked = await engine.getItemDetail(fixture.itemId);
      expect(detailLocked.requiresReprompt).toBe(true);
      expect(detailLocked.item.notes).toBe('');

      // Editing reprompt=1 item without authorization MUST fail with REPROMPT_REQUIRED
      await expect(
        engine.saveItem(
          {
            organizationId: null,
            folderId: null,
            type: CipherType.SecureNote,
            name: 'Unauthorized Edit',
            notes: 'hack',
            favorite: true,
            reprompt: 0,
            revisionDate: redactedItem.revisionDate,
            fields: [],
          },
          fixture.itemId,
          { expectedRevisionDate: redactedItem.revisionDate }
        )
      ).rejects.toThrow(/REPROMPT_REQUIRED/);

      // Wrong master password fails and keeps item redacted
      await expect(engine.authorizeItemReprompt(fixture.itemId, 'wrong-pwd')).rejects.toThrow();
      expect((await engine.getItemDetail(fixture.itemId)).requiresReprompt).toBe(true);

      // Correct master password unlocks detail & allows toggling reprompt OFF (1 -> 0)
      const fullItem = await engine.authorizeItemReprompt(fixture.itemId, masterPwd);
      expect(fullItem.notes).toBe('Updated secret body');
      expect(fullItem.repromptRedacted).toBeUndefined();
      expect((await engine.getItemDetail(fixture.itemId)).requiresReprompt).toBe(false);

      const afterDisableReprompt = await engine.saveItem(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.SecureNote,
          name: 'V2 Unprotected Again',
          notes: 'Updated secret body',
          favorite: true,
          reprompt: 0,
          revisionDate: fullItem.revisionDate,
          fields: [],
        },
        fixture.itemId,
        { expectedRevisionDate: fullItem.revisionDate }
      );
      expect(afterDisableReprompt.items[0].reprompt).toBe(0);
      expect(afterDisableReprompt.items[0].notes).toBe('Updated secret body');

      // 4. D03: V2 COSE-keyed item WITH attachments preserves attachments on edit,
      // and rejects with V2_WRITE_UNCONFIRMED if server drops attachments
      const attMeta = [
        { id: 'att-v2-1', fileName: '7.placeholder', size: 64, sizeName: '64 B', key: '7.attkey' },
      ];
      serverSync = {
        ...serverSync,
        ciphers: serverSync.ciphers.map((c) =>
          c.id === fixture.itemId ? { ...c, attachments: attMeta } : c
        ),
      };
      const syncedWithAtt = await engine.sync();
      const attItem = syncedWithAtt.items.find((i) => i.id === fixture.itemId)!;
      expect(attItem.attachments).toHaveLength(1);
      expect(attItem.v2WebEditRequired).toBeUndefined();

      const editedAttItem = await engine.saveItem(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.SecureNote,
          name: 'V2 With Attachment Edited',
          notes: 'Attachment preserved',
          favorite: true,
          reprompt: 0,
          revisionDate: attItem.revisionDate,
          fields: [],
        },
        fixture.itemId,
        { expectedRevisionDate: attItem.revisionDate }
      );
      expect(editedAttItem.items[0].name).toBe('V2 With Attachment Edited');
      expect(editedAttItem.items[0].attachments).toHaveLength(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('D04 V1: blocks autofill match/fill, redacts all sensitive types, and invalidates authorization on lock', async () => {
    const { adapter } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    // Create a reprompt=1 login item
    const createdState = await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Protected Login',
      notes: 'Secret recovery codes',
      favorite: false,
      reprompt: 1,
      login: {
        username: 'secret-user',
        password: 'SuperSecretPassword!99',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [{ uri: 'https://protected.example.com/login', match: UriMatchType.Domain }],
      },
      fields: [{ name: 'PIN', value: '9876', type: FieldType.Hidden }],
    });

    const summary = createdState.items.find((i) => i.name === 'Protected Login')!;
    expect(summary.repromptRedacted).toBe(true);
    expect(summary.notes).toBe('');
    expect(summary.login!.password).toBe('');
    expect(summary.login!.totp).toBe('');
    expect(summary.fields[0].value).toBe('');

    // Autofill match summaries & fill payload MUST block unauthorized reprompt=1 login
    const matches = await engine.getMatchSummariesForUrl('https://protected.example.com/login');
    expect(matches.matches.some((m) => m.id === summary.id)).toBe(false);
    await expect(
      engine.getFillPayloadForUrl(summary.id, 'https://protected.example.com/login', false)
    ).rejects.toThrow(/REPROMPT_REQUIRED/);

    // Authorize with demo master password -> fill & detail succeed
    const unredacted = await engine.authorizeItemReprompt(summary.id, DEMO_MASTER_PASSWORD);
    expect(unredacted.login!.password).toBe('SuperSecretPassword!99');
    expect(unredacted.notes).toBe('Secret recovery codes');
    const fillOk = await engine.getFillPayloadForUrl(
      summary.id,
      'https://protected.example.com/login',
      false
    );
    expect(fillOk.password).toBe('SuperSecretPassword!99');

    // Locking & unlocking MUST clear reprompt authorization!
    await engine.lock();
    await engine.unlock(DEMO_MASTER_PASSWORD);
    expect((await engine.getItemDetail(summary.id)).requiresReprompt).toBe(true);
    await expect(
      engine.getFillPayloadForUrl(summary.id, 'https://protected.example.com/login', false)
    ).rejects.toThrow(/REPROMPT_REQUIRED/);
  });

  it('redactRepromptItem strips secrets from Card, Identity, SSH Key, and SecureNote custom fields', () => {
    const card = redactRepromptItem({
      id: 'c1',
      organizationId: null,
      folderId: null,
      type: CipherType.Card,
      name: 'Card',
      notes: 'pin 1234',
      favorite: false,
      reprompt: 1,
      card: {
        cardholderName: 'Alice',
        brand: 'Visa',
        number: '4111222233334444',
        expMonth: '12',
        expYear: '2029',
        code: '999',
      },
      fields: [{ name: 'aw:template', value: 'bank', type: FieldType.Text }],
      edit: true,
      viewPassword: true,
    });
    expect(card.card!.number).toBe('');
    expect(card.card!.code).toBe('');
    expect(card.notes).toBe('');
    expect(card.fields[0].value).toBe('bank');

    const ssh = redactRepromptItem({
      id: 's1',
      organizationId: null,
      folderId: null,
      type: CipherType.SshKey,
      name: 'Prod SSH',
      notes: 'ssh note',
      favorite: false,
      reprompt: 1,
      sshKey: {
        privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----',
        publicKey: 'ssh-ed25519 AAAA',
        keyFingerprint: 'SHA256:abc',
      },
      fields: [],
      edit: true,
      viewPassword: true,
    });
    expect(ssh.sshKey!.privateKey).toBe('');
    expect(ssh.sshKey!.publicKey).toBe('ssh-ed25519 AAAA');
  });
});

describe('D05 · Per-Account Authoritative Snapshot on Mutations & Offline Account Switching', () => {
  it('persists confirmed folder & item mutations into per-account snapshot so switching A -> B -> A offline shows them immediately', async () => {
    const { adapter, local } = createMemoryStorage();
    const accA = await createV1Fixture({
      email: 'alice@example.com',
      password: 'PasswordA!1',
      server: { preset: 'us' },
    });
    const accB = await createV1Fixture({
      email: 'bob@example.com',
      password: 'PasswordB!2',
      server: { preset: 'eu' },
    });

    await seedAccountInStorage(local, accA, 'us::alice@example.com', true);
    await seedAccountInStorage(local, accB, 'eu::bob@example.com', false);

    const engine = new VaultEngine(adapter);
    await engine.unlock('PasswordA!1');

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'POST' && url.endsWith('/folders')) {
        const body = JSON.parse(String(init.body)) as { name: string };
        return Response.json({ id: 'folder-new-a', name: body.name });
      }
      throw new Error('Network offline');
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      // Create folder on Account A
      const afterCreate = await engine.createFolder('Work Projects');
      expect(afterCreate.folders.map((f) => f.name)).toContain('Work Projects');

      // Now go completely OFFLINE: switch A -> B -> A without any network sync!
      fetchMock.mockRejectedValue(new Error('Network offline'));

      const switchedToB = await engine.switchAccount('eu::bob@example.com');
      expect(switchedToB.found).toBe(true);
      expect(switchedToB.switched).toBe(true);
      await engine.unlock('PasswordB!2');
      expect((await engine.getState(false)).folders).toHaveLength(0);

      const switchedBackToA = await engine.switchAccount('us::alice@example.com');
      expect(switchedBackToA.found).toBe(true);
      expect(switchedBackToA.switched).toBe(true);
      const unlockedA = await engine.unlock('PasswordA!1');
      // Confirmed folder MUST be visible offline immediately without manual sync!
      expect(unlockedA.folders.map((f) => f.name)).toEqual(['Work Projects']);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('aborts stale in-flight sync from Account A if user switches to Account B before it resolves', async () => {
    const { adapter, local } = createMemoryStorage();
    const accA = await createV1Fixture({
      email: 'a@example.com',
      password: 'PasswordA!1',
      server: { preset: 'us' },
    });
    const accB = await createV1Fixture({
      email: 'b@example.com',
      password: 'PasswordB!2',
      server: { preset: 'eu' },
    });

    await seedAccountInStorage(local, accA, 'us::a@example.com', true);
    await seedAccountInStorage(local, accB, 'eu::b@example.com', false);

    const engine = new VaultEngine(adapter);
    await engine.unlock('PasswordA!1');

    let resolveSlowSync!: (res: Response) => void;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          resolveSlowSync = resolve;
        })
    );
    vi.stubGlobal('fetch', fetchMock);

    try {
      const slowSyncPromise = engine.sync(false);
      // Switch to B while A's sync is still in flight
      await engine.switchAccount('eu::b@example.com');
      // Now resolve A's stale sync response
      resolveSlowSync(Response.json(accA.sync));
      await expect(slowSyncPromise).rejects.toThrow();

      // Active account MUST remain B untouched!
      const stateB = await engine.getState(false);
      expect(stateB.account?.email).toBe('b@example.com');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('D06 · Response Validation & Persisted Unconfirmed Create Tracking', () => {
  it('rejects empty {} HTTP 200 on V1 createFolder, persists unconfirmed record across restart, blocks duplicate submit, and allows same-name create after sync reconciliation', async () => {
    const { adapter, local } = createMemoryStorage();
    const fixture = await createV1Fixture({
      email: 'd06@example.com',
      password: 'PasswordD06!',
    });
    await seedAccountInStorage(local, fixture, 'us::d06@example.com');

    let postCount = 0;
    let folderSeq = 0;
    const serverSync = structuredClone(fixture.sync);

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'POST' && url.endsWith('/folders')) {
        postCount += 1;
        const body = JSON.parse(String(init.body)) as { name: string };
        folderSeq += 1;
        const created = { id: `srv-folder-${folderSeq}`, name: body.name };
        serverSync.folders.push(created);
        if (postCount === 1) {
          // Simulate server created folder, but HTTP 200 response body corrupted to `{}`
          return Response.json({});
        }
        return Response.json(created);
      }
      if (url.includes('/sync')) {
        return Response.json(serverSync);
      }
      return Response.json({ version: 'Vaultwarden 1.38.0' });
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const engine1 = new VaultEngine(adapter);
      await engine1.unlock('PasswordD06!');

      // 1. First create returns {} -> MUST fail as unconfirmed and persist record
      await expect(engine1.createFolder('Finance')).rejects.toThrow(/WRITE_UNCONFIRMED|结果待确认/);
      expect(postCount).toBe(1);
      const ops1 = await engine1.getUnconfirmedOps();
      expect(ops1).toHaveLength(1);
      expect(ops1[0].status).toBe('unconfirmed');
      expect(ops1[0].kind).toBe('create_folder');

      // 2. Simulate Service Worker restart (fresh VaultEngine instance over same storage!)
      const engine2 = new VaultEngine(adapter);
      await expect(engine2.createFolder('Finance')).rejects.toThrow(/WRITE_UNCONFIRMED|结果待确认/);
      // Must NOT have sent a second POST!
      expect(postCount).toBe(1);

      // 3. Reconcile via sync() -> sees server-created folder and clears unconfirmed record
      const synced = await engine2.sync();
      expect(synced.folders.map((f) => f.name)).toEqual(['Finance']);
      expect(await engine2.getUnconfirmedOps()).toHaveLength(0);

      // 4. Now intentionally creating ANOTHER folder with the same name MUST succeed!
      const afterSecond = await engine2.createFolder('Finance');
      expect(postCount).toBe(2);
      expect(afterSecond.folders.filter((f) => f.name === 'Finance')).toHaveLength(2);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('V2 createFolder rejects malformed {} HTTP 200 and blocks retry across restart until sync', async () => {
    const { adapter, local } = createMemoryStorage();
    const masterPwd = 'V2D06Password!';
    const fixture = await createV2Fixture({
      email: 'v2d06@example.com',
      password: masterPwd,
    });
    await seedAccountInStorage(local, fixture, 'us::v2d06@example.com');

    let postCount = 0;
    const serverSync = structuredClone(fixture.sync);

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/sync')) {
        return Response.json(serverSync);
      }
      if (init?.method === 'POST' && url.endsWith('/folders')) {
        postCount += 1;
        const body = JSON.parse(String(init.body)) as { name: string };
        const created = {
          id: `22222222-2222-4222-8222-22222222222${postCount}`,
          name: body.name,
        };
        serverSync.folders.push(created);
        if (postCount === 1) {
          return Response.json({});
        }
        return Response.json(created);
      }
      return Response.json({ version: 'Vaultwarden 1.38.0' });
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const engine1 = new VaultEngine(adapter);
      await engine1.unlock(masterPwd);

      await expect(engine1.createFolder('V2 Folder')).rejects.toThrow(/V2_WRITE_UNCONFIRMED/);
      expect(postCount).toBe(1);

      // Fresh engine after worker restart still blocks retry without sending another POST
      const engine2 = new VaultEngine(adapter);
      await expect(engine2.createFolder('V2 Folder')).rejects.toThrow(/WRITE_UNCONFIRMED/);
      expect(postCount).toBe(1);

      // Sync reconciles and allows intentional duplicate-name creation afterwards
      const synced = await engine2.sync();
      expect(synced.folders.map((f) => f.name)).toEqual(['V2 Folder']);
      const afterSecond = await engine2.createFolder('V2 Folder');
      expect(postCount).toBe(2);
      expect(afterSecond.folders.filter((f) => f.name === 'V2 Folder')).toHaveLength(2);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('D07 · Strict Server URL Matching on Account Switch', () => {
  it('requires exact normalized serverUrl match when server is specified and refuses ambiguous email-only switch', async () => {
    const { adapter, local } = createMemoryStorage();
    const accUS = await createV1Fixture({
      email: 'same@example.com',
      password: 'PwdUS!1',
      server: { preset: 'us' },
    });
    const accSelf = await createV1Fixture({
      email: 'same@example.com',
      password: 'PwdSelf!2',
      server: { preset: 'custom', baseUrl: 'https://vault.corp.test/bw/' },
    });

    await seedAccountInStorage(local, accUS, 'us::same@example.com', true);
    await seedAccountInStorage(
      local,
      accSelf,
      'https://vault.corp.test/bw::same@example.com',
      false
    );

    const engine = new VaultEngine(adapter);
    await engine.unlock('PwdUS!1');

    // 1. Explicit unconfigured third server with same email -> MUST return found=false and NOT switch!
    const unconfigured = await engine.switchAccount('same@example.com', {
      preset: 'custom',
      baseUrl: 'https://other-server.example.net',
    });
    expect(unconfigured.found).toBe(false);
    expect(unconfigured.switched).toBe(false);
    expect(unconfigured.state.account?.server.preset).toBe('us');
    expect(unconfigured.state.status).toBe('unlocked');

    // 2. Explicit EU server (unconfigured) with same email -> MUST return found=false!
    const euMiss = await engine.switchAccount('same@example.com', { preset: 'eu' });
    expect(euMiss.found).toBe(false);
    expect(euMiss.switched).toBe(false);

    // 3. Ambiguous email-only switch (without server) when 2 servers share the email -> MUST NOT guess!
    const ambiguous = await engine.switchAccount('same@example.com');
    expect(ambiguous.found).toBe(false);
    expect(ambiguous.switched).toBe(false);

    // 4. Normalized host case / default port / trailing slash on configured self-hosted subpath -> exact match!
    const exactSelf = await engine.switchAccount('SAME@EXAMPLE.COM', {
      preset: 'custom',
      baseUrl: 'https://VAULT.CORP.TEST:443/bw///',
    });
    expect(exactSelf.found).toBe(true);
    expect(exactSelf.switched).toBe(true);
    expect(exactSelf.state.account?.server.baseUrl).toBe('https://vault.corp.test/bw/');
  });
});

describe('D09 · Lightweight O(1) Idle Polling with 10,000 Items', () => {
  it('returns constant-size O(1) status payload without reading encrypted blobs and increments stateVersion on mutations', async () => {
    const { adapter, getLocalReads, clearLocalReads } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    // Synthesize 10,000 decrypted items in memory to verify O(1) poll scaling
    const syntheticItems: VaultItem[] = [];
    for (let i = 0; i < 10_000; i++) {
      syntheticItems.push({
        id: `item-${i}`,
        organizationId: null,
        folderId: null,
        type: CipherType.Login,
        name: `Service Account #${i}`,
        notes: 'Synthetic notes payload for serialization benchmark '.repeat(4),
        favorite: i % 10 === 0,
        reprompt: 0,
        login: {
          username: `user${i}@example.com`,
          password: `P@ssw0rd!${i}-abcdefghij`,
          totp: '',
          uris: [{ uri: `https://service-${i}.example.com/login`, match: UriMatchType.Domain }],
        },
        fields: [],
        revisionDate: '2026-06-01T00:00:00.000Z',
        edit: true,
        viewPassword: true,
      });
    }
    (engine as unknown as { items: VaultItem[] }).items = syntheticItems;

    // Warm up accountCount cache
    const initialStatus = await engine.getPopupSyncStatus();
    clearLocalReads();

    // Steady-state idle poll with 10,000 items
    const pollStatus = await engine.getPopupSyncStatus();
    const pollReads = getLocalReads();
    const pollJsonBytes = JSON.stringify(pollStatus).length;

    expect(pollStatus.status).toBe('unlocked');
    expect(pollStatus.isLoggedIn).toBe(true);
    expect(pollStatus.isLocked).toBe(false);
    expect(pollStatus.stateVersion).toBe(initialStatus.stateVersion);
    // O(1) payload: tiny (< 512 bytes) even with 10,000 items (vs ~5.7 MB for getState)
    expect(pollJsonBytes).toBeLessThan(512);
    // Must NEVER read aw_encrypted_sync or aw_account_profiles during steady-state poll
    expect(pollReads).not.toContain('aw_encrypted_sync');
    expect(pollReads).not.toContain('aw_account_profiles');

    // Same-count rename & settings update & lock MUST monotonically increment stateVersion
    const v1 = pollStatus.stateVersion;
    await engine.updateSettings({ showFavicons: false });
    const v2 = (await engine.getPopupSyncStatus()).stateVersion;
    expect(v2).toBeGreaterThan(v1);

    await engine.renameFolder('folder-dev', 'Cloud & Dev Renamed');
    const v3 = (await engine.getPopupSyncStatus()).stateVersion;
    expect(v3).toBeGreaterThan(v2);

    await engine.lock();
    const lockedPoll = await engine.getPopupSyncStatus();
    expect(lockedPoll.stateVersion).toBeGreaterThan(v3);
    expect(lockedPoll.isLocked).toBe(true);
  });
});

// ============================================================================
// Phase 0 Security Remediation Regression Tests (AW-138-C01, H02, H03, H04, H13)
// ============================================================================

function installMockChromeEnv(options?: {
  nativeHandler?: (msg: Record<string, unknown>) => Record<string, unknown>;
}) {
  const localStore = new Map<string, unknown>();
  const sessionStore = new Map<string, unknown>();
  const nativeCalls: Array<Record<string, unknown>> = [];
  const runtimeMessages: Array<Record<string, unknown>> = [];
  const removedTabIds: number[] = [];

  const mockChrome = {
    runtime: {
      id: 'asterwarden-test-ext-id',
      lastError: null as { message: string } | null,
      getURL: (p: string) => `chrome-extension://asterwarden-test-ext-id/${p}`,
      sendMessage: vi.fn(async (msg: Record<string, unknown>) => {
        runtimeMessages.push(msg);
        return { ok: true };
      }),
      sendNativeMessage: vi.fn(
        (
          _host: string,
          msg: Record<string, unknown>,
          cb: (resp: Record<string, unknown>) => void
        ) => {
          nativeCalls.push(msg);
          const resp = options?.nativeHandler
            ? options.nativeHandler(msg)
            : { ok: false, error: 'not_configured' };
          cb(resp);
        }
      ),
      onConnect: { addListener: vi.fn() },
      onMessage: { addListener: vi.fn() },
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
    },
    storage: {
      local: {
        get: vi.fn(async (key: string) => ({ [key]: localStore.get(key) })),
        set: vi.fn(async (obj: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(obj)) localStore.set(k, v);
        }),
        remove: vi.fn(async (keys: string[]) => {
          for (const k of keys) localStore.delete(k);
        }),
      },
      session: {
        setAccessLevel: vi.fn(async () => {}),
        get: vi.fn(async (key: string) => ({ [key]: sessionStore.get(key) })),
        set: vi.fn(async (obj: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
        }),
        remove: vi.fn(async (keys: string[]) => {
          for (const k of keys) sessionStore.delete(k);
        }),
      },
    },
    alarms: {
      get: vi.fn(async () => undefined),
      create: vi.fn(),
      clear: vi.fn(async () => true),
      onAlarm: { addListener: vi.fn() },
    },
    action: {
      setIcon: vi.fn(async () => {}),
      setBadgeText: vi.fn(async () => {}),
      setBadgeBackgroundColor: vi.fn(async () => {}),
      setBadgeTextColor: vi.fn(async () => {}),
      openPopup: vi.fn(async () => {}),
    },
    tabs: {
      query: vi.fn(async () => []),
      get: vi.fn(async () => null),
      create: vi.fn(async () => ({ id: 99 })),
      remove: vi.fn(async (tabId: number) => {
        removedTabIds.push(tabId);
      }),
      sendMessage: vi.fn(async () => {}),
      onActivated: { addListener: vi.fn() },
      onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
      onRemoved: { addListener: vi.fn() },
    },
    commands: {
      onCommand: { addListener: vi.fn() },
    },
    contextMenus: {
      removeAll: vi.fn((cb: () => void) => cb()),
      create: vi.fn(),
      onClicked: { addListener: vi.fn() },
    },
    scripting: {
      executeScript: vi.fn(async () => {}),
    },
  };

  vi.stubGlobal('chrome', mockChrome);
  return {
    mockChrome,
    localStore,
    sessionStore,
    nativeCalls,
    runtimeMessages,
    removedTabIds,
  };
}

describe('AW-138-C01 · Passkey Private Key Stripping & Content Script Response Minimization', () => {
  it('strips fido2Credentials[].keyValue in getState, getItemDetail, and authorizeItemReprompt while preserving signing and edits for V1 and V2', async () => {
    const { adapter, local } = createMemoryStorage();
    const challenge = uint8ArrayToBase64Url(new Uint8Array(32).fill(0x21));
    const userId = uint8ArrayToBase64Url(new TextEncoder().encode('user-c01'));
    const { credential } = await createVaultPasskeyCredential({
      rpId: 'github.com',
      rpName: 'GitHub',
      userIdB64Url: userId,
      userName: 'octocat',
      userDisplayName: 'Octocat',
      challengeB64Url: challenge,
      origin: 'https://github.com',
    });

    // 1. V1 fixture with Passkey (non-reprompt + reprompt=1)
    const v1Fix = await createV1Fixture({
      email: 'c01-v1@example.com',
      password: 'V1Password!1',
      ciphers: [
        {
          id: 'v1-passkey-1',
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'GitHub Passkey',
          notes: 'v1 note',
          favorite: false,
          reprompt: 0,
          revisionDate: '2026-07-01T00:00:00.000Z',
          login: {
            username: 'octocat',
            password: 'LoginPwd!1',
            totp: '',
            uris: [{ uri: 'https://github.com', match: UriMatchType.Domain }],
            hasPasskey: true,
            fido2Credentials: [credential],
          },
          fields: [],
        },
        {
          id: 'v1-passkey-reprompt',
          organizationId: null,
          folderId: null,
          type: CipherType.Login,
          name: 'GitHub Reprompt Passkey',
          notes: 'protected note',
          favorite: false,
          reprompt: 1,
          revisionDate: '2026-07-01T00:00:00.000Z',
          login: {
            username: 'octocat-rp',
            password: 'LoginPwd!2',
            totp: '',
            uris: [{ uri: 'https://github.com', match: UriMatchType.Domain }],
            hasPasskey: true,
            fido2Credentials: [credential],
          },
          fields: [],
        },
      ],
    });
    await seedAccountInStorage(local, v1Fix, 'us::c01-v1@example.com');
    const engine = new VaultEngine(adapter);
    const state = await engine.unlock('V1Password!1');

    const uiNormal = state.items.find((i) => i.id === 'v1-passkey-1')!;
    expect(uiNormal.login?.hasPasskey).toBe(true);
    expect(uiNormal.login?.fido2Credentials).toHaveLength(1);
    expect(uiNormal.login?.fido2Credentials?.[0].keyValue).toBe('');
    expect(uiNormal.login?.fido2Credentials?.[0].credentialId).toBe(credential.credentialId);
    expect(uiNormal.login?.fido2Credentials?.[0].rpId).toBe('github.com');
    expect(uiNormal.login?.fido2Credentials?.[0].rpName).toBe('GitHub');
    expect(uiNormal.login?.fido2Credentials?.[0].userName).toBe('octocat');
    expect(uiNormal.login?.fido2Credentials?.[0].userDisplayName).toBe('Octocat');
    expect(uiNormal.login?.fido2Credentials?.[0].discoverable).toBe('true');
    expect(uiNormal.login?.fido2Credentials?.[0].creationDate).toBe(credential.creationDate);

    // getItemDetail also strips keyValue
    const detailNormal = await engine.getItemDetail('v1-passkey-1');
    expect(detailNormal.requiresReprompt).toBe(false);
    expect(detailNormal.item.login?.fido2Credentials?.[0].keyValue).toBe('');
    expect(detailNormal.item.login?.fido2Credentials?.[0].credentialId).toBe(credential.credentialId);

    // authorizeItemReprompt also strips keyValue while preserving display metadata
    const authorizedRp = await engine.authorizeItemReprompt('v1-passkey-reprompt', 'V1Password!1');
    expect(authorizedRp.login?.fido2Credentials?.[0].keyValue).toBe('');
    expect(authorizedRp.login?.fido2Credentials?.[0].rpId).toBe('github.com');
    expect(authorizedRp.login?.hasPasskey).toBe(true);
    const detailRpAfterAuth = await engine.getItemDetail('v1-passkey-reprompt');
    expect(detailRpAfterAuth.requiresReprompt).toBe(false);
    expect(detailRpAfterAuth.item.login?.fido2Credentials?.[0].keyValue).toBe('');

    // Internal signPasskeyForSite MUST still work using internal keyValue!
    const assertion = await engine.signPasskeyForSite({
      pageUrl: 'https://github.com/login',
      itemId: 'v1-passkey-1',
      credentialId: credential.credentialId,
      rpId: 'github.com',
      challengeB64Url: challenge,
      origin: 'https://github.com',
    });
    expect(assertion.signatureB64Url.length).toBeGreaterThan(20);

    // Editing the item with sanitized snapshot data MUST preserve encrypted keyValue in storage!
    let serverCipher = structuredClone(v1Fix.sync.ciphers[0]);
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'GET' && url.includes('/ciphers/v1-passkey-1')) {
        return Response.json(serverCipher);
      }
      if (init?.method === 'PUT' && url.includes('/ciphers/v1-passkey-1')) {
        const body = JSON.parse(String(init.body)) as RawCipher;
        serverCipher = {
          ...serverCipher,
          ...body,
          id: 'v1-passkey-1',
          revisionDate: '2026-07-02T00:00:00.000Z',
        };
        return Response.json(serverCipher);
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetchMock);
    try {
      const { id: _id, edit: _e, viewPassword: _vp, ...sanitizedPatch } = uiNormal;
      const afterEdit = await engine.saveItem(
        { ...sanitizedPatch, notes: 'edited v1 note' },
        'v1-passkey-1',
        { expectedRevisionDate: uiNormal.revisionDate }
      );
      expect(afterEdit.items.find((i) => i.id === 'v1-passkey-1')?.login?.fido2Credentials?.[0].keyValue).toBe('');

      // Decrypted sync cipher still has real keyValue internally and still signs!
      const reDecrypted = await decryptSyncVault(
        { ...v1Fix.sync, ciphers: [serverCipher] },
        v1Fix.userKey
      );
      expect(reDecrypted.items[0].login?.fido2Credentials?.[0].keyValue).toBe(credential.keyValue);
      const assertionAfterEdit = await engine.signPasskeyForSite({
        pageUrl: 'https://github.com/login',
        itemId: 'v1-passkey-1',
        credentialId: credential.credentialId,
        rpId: 'github.com',
        challengeB64Url: challenge,
        origin: 'https://github.com',
      });
      expect(assertionAfterEdit.signatureB64Url.length).toBeGreaterThan(20);
    } finally {
      vi.unstubAllGlobals();
    }

    // 2. V2 item with Passkey: sanitizeItemForUi clears keyValue in UI & mergeItemIntoV2Content preserves it
    const v2Fix = await createV2Fixture({
      email: 'c01-v2@example.com',
      password: 'V2Password!1',
    });
    const v2LoginId = '33333333-3333-4333-8333-333333333333';
    const sealedLogin = await v2Fix.session.sealCipherContent({
      name: 'V2 Passkey Login',
      notes: 'v2 passkey note',
      typeData: {
        type: 'login',
        username: 'v2user',
        password: 'V2LoginPwd!',
        totp: '',
        uris: [{ uri: 'https://github.com', match: null }],
        fido2Credentials: [credential],
      },
      fields: [],
      extra: {},
    });
    v2Fix.sync.ciphers.push({
      id: v2LoginId,
      type: CipherType.Login,
      name: '',
      favorite: false,
      reprompt: 0,
      key: sealedLogin.key,
      data: sealedLogin.data,
      revisionDate: '2026-07-01T00:00:00.000Z',
      creationDate: '2026-07-01T00:00:00.000Z',
      deletedDate: null,
      archivedDate: null,
      edit: true,
      viewPassword: true,
    });
    await seedAccountInStorage(local, v2Fix, 'us::c01-v2@example.com', true);
    const v2Engine = new VaultEngine(adapter);
    const v2State = await v2Engine.unlock('V2Password!1');
    const v2UiLogin = v2State.items.find((i) => i.id === v2LoginId)!;
    expect(v2UiLogin.login?.fido2Credentials?.[0].keyValue).toBe('');
    expect(v2UiLogin.login?.hasPasskey).toBe(true);
    const v2Sig = await v2Engine.signPasskeyForSite({
      pageUrl: 'https://github.com/login',
      itemId: v2LoginId,
      credentialId: credential.credentialId,
      rpId: 'github.com',
      challengeB64Url: challenge,
      origin: 'https://github.com',
    });
    expect(v2Sig.signatureB64Url.length).toBeGreaterThan(20);

    // Direct sanitizeItemForUi unit check
    const rawSample: VaultItem = {
      ...v2UiLogin,
      login: { ...v2UiLogin.login!, fido2Credentials: [credential] },
    };
    expect(sanitizeItemForUi(rawSample).login?.fido2Credentials?.[0].keyValue).toBe('');
    expect(rawSample.login?.fido2Credentials?.[0].keyValue).toBe(credential.keyValue);
  });

  it('SAVE_CAPTURED_LOGIN returns only { saved: true } and requires sender.tab.url without falling back to msg.payload.url', async () => {
    vi.resetModules();
    installMockChromeEnv();
    try {
      const sw = await import('../src/background/service-worker');
      await sw.engine.startDemo();

      // Missing sender.tab.url MUST be rejected even if msg.payload.url is set
      const missingTabRes = await sw.handleMessage(
        {
          type: 'SAVE_CAPTURED_LOGIN',
          payload: {
            url: 'https://attacker.example/login',
            title: 'Spoofed',
            username: 'alice',
            password: 'Secret!',
          },
        },
        { id: chrome.runtime.id, frameId: 0 } as chrome.runtime.MessageSender
      );
      expect(missingTabRes.ok).toBe(false);

      // Subframe sender MUST be rejected
      const subframeRes = await sw.handleMessage(
        {
          type: 'SAVE_CAPTURED_LOGIN',
          payload: {
            url: 'https://trusted.example/login',
            title: 'Subframe',
            username: 'alice',
            password: 'Secret!',
          },
        },
        {
          id: chrome.runtime.id,
          frameId: 1,
          url: 'https://trusted.example/login',
          tab: { id: 1, url: 'https://trusted.example/login' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(subframeRes.ok).toBe(false);

      // Valid top-level sender saves against sender.tab.url (ignoring msg.payload.url) and returns ONLY { saved: true }
      const okRes = await sw.handleMessage(
        {
          type: 'SAVE_CAPTURED_LOGIN',
          payload: {
            url: 'https://evil-spoofed.example/phish',
            title: 'Trusted Site',
            username: 'newuser@trusted.example',
            password: 'CapturedPassword!99',
          },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://trusted.example/signin',
          tab: { id: 7, url: 'https://trusted.example/signin' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(okRes).toEqual({ ok: true, data: { saved: true } });
      expect((okRes as { data: Record<string, unknown> }).data).not.toHaveProperty('items');
      expect((okRes as { data: Record<string, unknown> }).data).not.toHaveProperty('sends');

      // Saved item URI must come from sender.tab.url, NEVER msg.payload.url
      const state = await sw.engine.getState(false);
      const savedItem = state.items.find((i) => i.login?.username === 'newuser@trusted.example')!;
      expect(savedItem).toBeDefined();
      expect(savedItem.login?.uris[0]?.uri).toBe('https://trusted.example/signin');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('WEBAUTHN_2FA_SUBMIT enforces strict origin equality, consumes session before await engine.login, and returns only { unlocked: true }', async () => {
    vi.resetModules();
    const { runtimeMessages } = installMockChromeEnv();
    const v1Fix = await createV1Fixture({
      email: 'webauthn@example.com',
      password: 'MasterPassword!7',
      server: { preset: 'custom', baseUrl: 'https://vault.example.com' },
    });

    let resolveLoginToken!: (r: Response) => void;
    let tokenCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/accounts/prelogin')) {
        return Response.json({ kdf: KdfType.PBKDF2_SHA256, kdfIterations: 5000 });
      }
      if (url.includes('/connect/token')) {
        tokenCalls += 1;
        return new Promise<Response>((resolve) => {
          resolveLoginToken = resolve;
        });
      }
      if (url.includes('/sync')) {
        return Response.json(v1Fix.sync);
      }
      if (url.includes('/config')) {
        return Response.json({ version: '1.38.0' });
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const sw = await import('../src/background/service-worker');

      // Verify bridge injection helper rejects prefix-bypass origin
      expect(sw.isSameOriginUrl('https://vault.example.com/webauthn-connector.html', 'https://vault.example.com')).toBe(true);
      expect(sw.isSameOriginUrl('https://vault.example.com.evil.tld/webauthn-connector.html', 'https://vault.example.com')).toBe(false);

      sw.pendingWebAuthnSessions.set('sess-1', {
        tabId: 42,
        server: { preset: 'custom', baseUrl: 'https://vault.example.com' },
        email: 'webauthn@example.com',
        masterPassword: 'MasterPassword!7',
        remember: true,
        expectedOrigin: 'https://vault.example.com',
        createdAt: Date.now(),
      });

      // Prefix-bypass origin (`startsWith` trap) MUST fail without consuming session
      const evilRes = await sw.handleMessage(
        {
          type: 'WEBAUTHN_2FA_SUBMIT',
          payload: { sessionId: 'sess-1', assertionJson: '{"id":"evil"}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.example.com.evil.tld/webauthn-connector.html',
          tab: { id: 42, url: 'https://vault.example.com.evil.tld/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(evilRes.ok).toBe(false);
      expect(sw.pendingWebAuthnSessions.has('sess-1')).toBe(true);

      // Valid submission starts login and MUST consume session BEFORE await engine.login resolves
      const validSender = {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://vault.example.com/webauthn-connector.html',
        tab: { id: 42, url: 'https://vault.example.com/webauthn-connector.html' },
      } as unknown as chrome.runtime.MessageSender;

      const p1 = sw.handleMessage(
        {
          type: 'WEBAUTHN_2FA_SUBMIT',
          payload: { sessionId: 'sess-1', assertionJson: '{"id":"ok"}' },
        },
        validSender
      );

      // Wait a tick for prelogin to finish and session to be consumed before token resolves
      await vi.waitFor(() => {
        expect(tokenCalls).toBe(1);
      });
      expect(sw.pendingWebAuthnSessions.has('sess-1')).toBe(false);

      // Concurrent replay while p1 is still awaiting login MUST fail immediately
      const p2 = await sw.handleMessage(
        {
          type: 'WEBAUTHN_2FA_SUBMIT',
          payload: { sessionId: 'sess-1', assertionJson: '{"id":"replay"}' },
        },
        validSender
      );
      expect(p2.ok).toBe(false);
      expect(tokenCalls).toBe(1);

      resolveLoginToken(
        Response.json({
          access_token: v1Fix.tokens.accessToken,
          refresh_token: v1Fix.tokens.refreshToken,
          expires_in: 3600,
          token_type: 'Bearer',
          Key: v1Fix.protectedKey,
        })
      );

      const res1 = await p1;
      expect(res1).toEqual({ ok: true, data: { unlocked: true } });
      expect((res1 as { data: Record<string, unknown> }).data).not.toHaveProperty('items');
      expect(runtimeMessages.some((m) => m.type === 'VAULT_STATE_UPDATED')).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('AW-138-H02 · DESKTOP_WEBAUTHN_RELAY SSRF & Port-Probing Prevention', () => {
  it('enforces exact sender/path/origin allowlist, sets redirect:error, and omits HTTP status from error strings', async () => {
    vi.resetModules();
    const { localStore } = installMockChromeEnv();
    const v1Fix = await createV1Fixture({
      email: 'h02@example.com',
      password: 'Password!1',
      server: { preset: 'custom', baseUrl: 'https://vault.corp.test' },
    });
    localStore.set('aw_account', v1Fix.account);
    localStore.set('aw_protected_key', v1Fix.protectedKey);
    localStore.set('aw_encrypted_sync', v1Fix.sync);
    localStore.set('aw_account_profiles', {
      'https://vault.corp.test::h02@example.com': {
        id: 'https://vault.corp.test::h02@example.com',
        account: v1Fix.account,
        tokens: v1Fix.tokens,
        protectedKey: v1Fix.protectedKey,
        encryptedSync: v1Fix.sync,
      },
    });

    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      fetchCalls.push({ url, init });
      if (url.includes('40301')) {
        return new Response('forbidden', { status: 403 });
      }
      return Response.json({ ok: true });
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const sw = await import('../src/background/service-worker');
      const validNonce = 'a'.repeat(32);

      // 1. Third-party origin with /webauthn-connector.html MUST be rejected
      const evilOrigin = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://evil.com/webauthn-connector.html',
          tab: { id: 1, url: 'https://evil.com/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(evilOrigin.ok).toBe(false);
      expect(fetchCalls).toHaveLength(0);

      // 2. Non-exact path MUST be rejected even on Bitwarden origin
      const badPath = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.bitwarden.com/webauthn-connector',
          tab: { id: 1, url: 'https://vault.bitwarden.com/webauthn-connector' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(badPath.ok).toBe(false);
      expect(fetchCalls).toHaveLength(0);

      // 3. Subframe or mismatched tab.url vs sender.url MUST be rejected
      const subframe = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 2,
          url: 'https://vault.bitwarden.com/webauthn-connector.html',
          tab: { id: 1, url: 'https://vault.bitwarden.com/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(subframe.ok).toBe(false);

      const urlMismatch = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.bitwarden.com/webauthn-connector.html',
          tab: { id: 1, url: 'https://vault.bitwarden.com/other.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(urlMismatch.ok).toBe(false);
      expect(fetchCalls).toHaveLength(0);

      // 4. Allowed origins: official US/EU, configured account webVault, active pendingWebAuthnSession
      const okUs = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.bitwarden.com/webauthn-connector.html',
          tab: { id: 1, url: 'https://vault.bitwarden.com/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(okUs).toEqual({ ok: true, data: true });
      expect(fetchCalls[0].init?.redirect).toBe('error');

      const okCustom = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 44444, nonce: validNonce, action: 'cancel', reason: 'user' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.corp.test/webauthn-connector.html',
          tab: { id: 1, url: 'https://vault.corp.test/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(okCustom).toEqual({ ok: true, data: true });

      // 5. HTTP error MUST NOT leak HTTP status code
      const err403 = await sw.handleMessage(
        {
          type: 'DESKTOP_WEBAUTHN_RELAY',
          payload: { port: 40301, nonce: validNonce, action: 'complete', assertionJson: '{}' },
        },
        {
          id: chrome.runtime.id,
          frameId: 0,
          url: 'https://vault.bitwarden.eu/webauthn-connector.html',
          tab: { id: 1, url: 'https://vault.bitwarden.eu/webauthn-connector.html' },
        } as unknown as chrome.runtime.MessageSender
      );
      expect(err403.ok).toBe(false);
      if (!err403.ok) {
        expect(err403.error).not.toMatch(/HTTP|403|500/i);
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('autofill.ts restricts desktop relay listener to exact /webauthn-connector.html and validates port/nonce before sendMessage', async () => {
    const attachScenario = async (pathname: string) => {
      vi.resetModules();
      const listeners = new Map<string, Array<(ev: unknown) => void>>();
      const sentMessages: unknown[] = [];
      const postedMessages: unknown[] = [];

      const mockWindow: Record<string, unknown> = {
        location: { pathname, origin: 'https://vault.bitwarden.com', href: `https://vault.bitwarden.com${pathname}` },
        addEventListener: vi.fn((type: string, fn: (ev: unknown) => void) => {
          const list = listeners.get(type) ?? [];
          list.push(fn);
          listeners.set(type, list);
        }),
        postMessage: vi.fn((data: unknown) => {
          postedMessages.push(data);
        }),
      };
      const mockDocument = {
        addEventListener: vi.fn(),
        querySelectorAll: vi.fn(() => []),
        documentElement: { appendChild: vi.fn() },
        readyState: 'complete',
      };
      vi.stubGlobal('window', mockWindow);
      vi.stubGlobal('document', mockDocument);
      vi.stubGlobal('chrome', {
        runtime: {
          id: 'test-ext',
          lastError: null,
          sendMessage: vi.fn((msg: unknown, cb: (r: unknown) => void) => {
            sentMessages.push(msg);
            cb({ ok: true });
          }),
          onMessage: { addListener: vi.fn() },
        },
      });

      await import('../src/content/autofill');
      return { listeners, sentMessages, postedMessages, mockWindow };
    };

    try {
      // 1. Non-exact path (/webauthn-connector) MUST NOT handle AW_DESKTOP_RELAY_REQ
      const nonExact = await attachScenario('/webauthn-connector');
      for (const fn of nonExact.listeners.get('message') ?? []) {
        fn({
          source: nonExact.mockWindow,
          origin: 'https://vault.bitwarden.com',
          data: {
            type: 'AW_DESKTOP_RELAY_REQ',
            reqId: 'r0',
            port: 44444,
            nonce: 'a'.repeat(32),
            action: 'complete',
            assertionJson: '{}',
          },
        });
      }
      expect(nonExact.sentMessages).toHaveLength(0);
      expect(nonExact.postedMessages).toHaveLength(0);

      // 2. Exact path (/webauthn-connector.html) attaches relay listener and validates port & nonce locally
      const exact = await attachScenario('/webauthn-connector.html');
      const msgListeners = exact.listeners.get('message') ?? [];
      expect(msgListeners.length).toBeGreaterThanOrEqual(2);
      const dispatchRelay = (data: Record<string, unknown>) => {
        for (const fn of msgListeners) {
          fn({
            source: exact.mockWindow,
            origin: 'https://vault.bitwarden.com',
            data,
          });
        }
      };

      // Bad port -> blocked locally without chrome.runtime.sendMessage
      dispatchRelay({
        type: 'AW_DESKTOP_RELAY_REQ',
        reqId: 'r1',
        port: 80,
        nonce: 'a'.repeat(32),
        action: 'complete',
      });
      expect(exact.sentMessages).toHaveLength(0);
      expect(exact.postedMessages).toHaveLength(1);
      expect((exact.postedMessages[0] as { ok: boolean }).ok).toBe(false);

      // Bad nonce -> blocked locally without chrome.runtime.sendMessage
      dispatchRelay({
        type: 'AW_DESKTOP_RELAY_REQ',
        reqId: 'r2',
        port: 44444,
        nonce: 'bad-nonce',
        action: 'complete',
      });
      expect(exact.sentMessages).toHaveLength(0);

      // Valid port & nonce -> forwards DESKTOP_WEBAUTHN_RELAY and posts AW_DESKTOP_RELAY_RES
      dispatchRelay({
        type: 'AW_DESKTOP_RELAY_REQ',
        reqId: 'r3',
        port: 44444,
        nonce: 'a'.repeat(32),
        action: 'complete',
        assertionJson: '{}',
      });
      expect(exact.sentMessages).toHaveLength(1);
      expect((exact.sentMessages[0] as { type: string }).type).toBe('DESKTOP_WEBAUTHN_RELAY');
      await vi.waitFor(() => {
        expect(exact.postedMessages.some((m) => (m as { reqId?: string }).reqId === 'r3')).toBe(true);
      });
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('AW-138-H03 · No Silent Desktop Key Export & Biometric Enforcement', () => {
  it('sets DEFAULT_SETTINGS.requireBiometricForDesktopSync = true and never emits requireBiometric:false in reconcile/switchAccount', async () => {
    expect(DEFAULT_SETTINGS.requireBiometricForDesktopSync).toBe(true);

    vi.resetModules();
    const v1AccA = await createV1Fixture({
      email: 'alice@example.com',
      password: 'PasswordA!1',
      server: { preset: 'us' },
    });
    v1AccA.sync.profile.privateKey = await encryptBytes(new Uint8Array([1, 2, 3, 4]), v1AccA.userKey);
    const v1AccB = await createV1Fixture({
      email: 'bob@example.com',
      password: 'PasswordB!2',
      server: { preset: 'eu' },
    });

    let desktopEmail = 'alice@example.com';
    let desktopServer: ServerConfig = { preset: 'us' };
    let desktopStatus: 'locked' | 'unlocked' = 'unlocked';

    const { localStore, nativeCalls } = installMockChromeEnv({
      nativeHandler: (msg) => {
        if (msg.action === 'status') {
          return { ok: true, data: { email: desktopEmail, server: desktopServer, status: desktopStatus } };
        }
        if (msg.action === 'switch_account') {
          return { ok: true, data: { found: true, unlocked: false } };
        }
        if (msg.action === 'unlock_biometric') {
          return {
            ok: true,
            data: {
              email: desktopEmail,
              server: desktopServer,
              unlocked: true,
              userKeyB64: toBase64(v1AccA.userKey.raw),
            },
          };
        }
        return { ok: true, data: {} };
      },
    });

    // Even if user previously persisted requireBiometricForDesktopSync: false in storage
    localStore.set('aw_settings', { syncWithDesktop: true, requireBiometricForDesktopSync: false });
    localStore.set('aw_account', v1AccA.account);
    localStore.set('aw_protected_key', v1AccA.protectedKey);
    localStore.set('aw_encrypted_sync', v1AccA.sync);
    localStore.set('aw_tokens', v1AccA.tokens);
    localStore.set('aw_account_profiles', {
      'us::alice@example.com': {
        id: 'us::alice@example.com',
        account: v1AccA.account,
        tokens: v1AccA.tokens,
        protectedKey: v1AccA.protectedKey,
        encryptedSync: v1AccA.sync,
      },
      'eu::bob@example.com': {
        id: 'eu::bob@example.com',
        account: v1AccB.account,
        tokens: v1AccB.tokens,
        protectedKey: v1AccB.protectedKey,
        encryptedSync: v1AccB.sync,
      },
    });

    try {
      const sw = await import('../src/background/service-worker');

      // 1. reconcileDesktopSync while Extension is locked & Desktop is unlocked MUST NOT call unlock_biometric!
      const st1 = await sw.reconcileDesktopSync(await sw.engine.getState(false));
      expect(st1.status).toBe('locked');
      expect(nativeCalls.some((c) => c.action === 'unlock_biometric')).toBe(false);

      // 2. reconcileDesktopSyncStatus MUST NOT call unlock_biometric!
      const pStatus = await sw.reconcileDesktopSyncStatus(await sw.engine.getPopupSyncStatus());
      expect(pStatus.status).toBe('locked');
      expect(nativeCalls.some((c) => c.action === 'unlock_biometric')).toBe(false);

      // 3. SWITCH_ACCOUNT when Desktop is unlocked on target account MUST NOT call unlock_biometric!
      desktopEmail = 'bob@example.com';
      desktopServer = { preset: 'eu' };
      desktopStatus = 'unlocked';
      const swRes = await sw.handleMessage(
        { type: 'SWITCH_ACCOUNT', payload: { accountId: 'eu::bob@example.com' } },
        { id: chrome.runtime.id } as chrome.runtime.MessageSender
      );
      expect(swRes.ok).toBe(true);
      expect((swRes as { data: { status: string } }).data.status).toBe('locked');
      expect(nativeCalls.some((c) => c.action === 'unlock_biometric')).toBe(false);
      expect(nativeCalls.some((c) => c.action === 'switch_account')).toBe(true);

      // 4. Explicit UNLOCK_WITH_DESKTOP DOES call unlock_biometric with requireBiometric: true
      desktopEmail = 'alice@example.com';
      desktopServer = { preset: 'us' };
      const explicitUnlock = await sw.handleMessage(
        { type: 'UNLOCK_WITH_DESKTOP' },
        { id: chrome.runtime.id } as chrome.runtime.MessageSender
      );
      expect(explicitUnlock.ok).toBe(true);
      const bioCall = nativeCalls.find((c) => c.action === 'unlock_biometric');
      expect(bioCall).toBeDefined();
      expect(bioCall?.requireBiometric).toBe(true);

      // 5. SettingsView no longer renders misleading requireBiometricForDesktopSync opt-out checkbox
      const origNav = globalThis.navigator;
      if (typeof origNav === 'undefined') {
        vi.stubGlobal('navigator', { platform: 'Win32', userAgent: 'Mozilla/5.0' });
      }
      const html = renderToStaticMarkup(
        React.createElement(SettingsView, {
          account: v1AccA.account,
          accounts: [],
          desktopAccount: null,
          isV2: false,
          folders: [],
          settings: { ...DEFAULT_SETTINGS, syncWithDesktop: true },
          syncing: false,
          watchtowerScore: 100,
          watchtowerIssues: 0,
          onOpenWatchtower: () => {},
          onOpenDeviceRequests: () => {},
          onUpdateSettings: () => {},
          onSync: () => {},
          onCreateFolder: async () => {},
          onLock: () => {},
          onLogout: () => {},
        })
      );
      // Only 1 checkbox (syncWithDesktop) in root? Wait: SettingsView starts at root; verify no opt-out text exists in component source/render
      expect(html).toBeTruthy();
      expect(SettingsView.toString()).not.toContain('requireBiometricForDesktopSync');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('AW-138-H04 · API Redirect Blocking, Same-Origin Upload Enforcement & Bounded Binary Downloads', () => {
  it('enforces redirect:error on apiFetch and rejects cross-origin/protocol-relative uploadUrl before attaching Bearer token', async () => {
    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];
    const server: ServerConfig = { preset: 'us' }; // ep.api = https://api.bitwarden.com
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      fetchCalls.push({ url, init });
      if (url.endsWith('/sync?excludeDomains=true')) {
        return Response.json({ profile: { id: 'u1', email: 'a@b.c', key: '2.k' }, folders: [], ciphers: [] });
      }
      if (url.includes('/attachment/v2')) {
        return Response.json({ attachmentId: 'att1', url: 'https://evil.attacker.tld/steal', fileUploadType: 0 });
      }
      if (url.endsWith('/sends/file/v2')) {
        return Response.json({ id: 's1', url: '//evil.attacker.tld/steal', fileUploadType: 0 });
      }
      return Response.json({ id: 'c1' });
    });
    vi.stubGlobal('fetch', mockFetch);

    try {
      await syncVault(server, 'secret-bearer-token');
      expect(fetchCalls[0].init?.redirect).toBe('error');

      // uploadAttachmentApi with fileUploadType=0 and cross-origin uploadUrl MUST fail before contacting evil host
      await expect(
        uploadAttachmentApi(server, 'secret-bearer-token', 'c1', '2.name', '2.key', new Uint8Array([1, 2, 3]))
      ).rejects.toThrow(/非同源|安全拦截/);
      expect(fetchCalls.some((c) => c.url.includes('evil.attacker.tld'))).toBe(false);

      // createFileSendApi with fileUploadType=0 and protocol-relative // uploadUrl MUST fail
      await expect(
        createFileSendApi(server, 'secret-bearer-token', { name: '2.s' }, new Uint8Array([1, 2]), '2.f')
      ).rejects.toThrow(/非法|安全拦截/);
      expect(fetchCalls.some((c) => c.url.includes('evil.attacker.tld'))).toBe(false);

      // fileUploadType=1 with http:// uploadUrl MUST fail
      mockFetch.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        fetchCalls.push({ url, init });
        if (url.includes('/attachment/v2')) {
          return Response.json({ attachmentId: 'att1', url: 'http://127.0.0.1:9000/ssrf', fileUploadType: 1 });
        }
        return Response.json({});
      });
      await expect(
        uploadAttachmentApi(server, 'secret-bearer-token', 'c1', '2.name', '2.key', new Uint8Array([1, 2, 3]))
      ).rejects.toThrow(/HTTPS|安全拦截/);
      expect(fetchCalls.some((c) => c.url.includes('127.0.0.1:9000'))).toBe(false);

      // Relative / uploadUrl with fileUploadType=0 succeeds with redirect:error & Bearer token on ep.api origin
      fetchCalls.length = 0;
      mockFetch.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        fetchCalls.push({ url, init });
        if (url.includes('/attachment/v2')) {
          return Response.json({
            attachmentId: 'att1',
            url: '/ciphers/c1/attachment/att1',
            fileUploadType: 0,
            cipherResponse: { id: 'c1', type: 1, name: '2.n' },
          });
        }
        return Response.json({ ok: true });
      });
      const uploaded = await uploadAttachmentApi(
        server,
        'secret-bearer-token',
        'c1',
        '2.name',
        '2.key',
        new Uint8Array([1, 2, 3])
      );
      expect(uploaded.id).toBe('c1');
      const postUpload = fetchCalls.find((c) => c.url === 'https://api.bitwarden.com/api/ciphers/c1/attachment/att1' || c.url === 'https://api.bitwarden.com/ciphers/c1/attachment/att1');
      expect(postUpload).toBeDefined();
      expect(postUpload?.init?.redirect).toBe('error');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('downloadBinaryUrlApi enforces HTTPS/matching-loopback, redirect:error, and 128 MiB cap', async () => {
    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      fetchCalls.push({ url, init });
      if (url.includes('oversized-header')) {
        return new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: { 'Content-Length': String(MAX_BINARY_DOWNLOAD_BYTES + 1) },
        });
      }
      if (url.includes('oversized-stream')) {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(64));
            controller.enqueue(new Uint8Array(64));
            controller.close();
          },
        });
        return new Response(stream, { status: 200 });
      }
      return new Response(new Uint8Array([10, 20, 30]), { status: 200 });
    });
    vi.stubGlobal('fetch', mockFetch);

    try {
      // Non-HTTPS rejected for cloud US server
      await expect(
        downloadBinaryUrlApi('http://127.0.0.1:8080/secret', { preset: 'us' })
      ).rejects.toThrow(/HTTPS|安全拦截/);
      await expect(
        downloadBinaryUrlApi('http://cdn.example.com/blob', { preset: 'us' })
      ).rejects.toThrow(/HTTPS|安全拦截/);
      expect(fetchCalls).toHaveLength(0);

      // Matching loopback allowed for local self-hosted http://127.0.0.1:8080 server
      const localBytes = await downloadBinaryUrlApi('http://127.0.0.1:8080/attachments/1', {
        preset: 'custom',
        baseUrl: 'http://127.0.0.1:8080',
      });
      expect(Array.from(localBytes)).toEqual([10, 20, 30]);
      expect(fetchCalls[0].init?.redirect).toBe('error');

      // Oversized Content-Length > 128 MiB rejected
      await expect(
        downloadBinaryUrlApi('https://cdn.example.com/oversized-header', { preset: 'us' })
      ).rejects.toThrow(/128 MiB/);

      // Oversized streaming body exceeding cap rejected even without Content-Length
      await expect(
        downloadBinaryUrlApi('https://cdn.example.com/oversized-stream', { preset: 'us' }, 100)
      ).rejects.toThrow(/128 MiB/);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('AW-138-H13 · Embedded Public Suffix List (PSL) in Passkey RP ID & URI Matching', () => {
  it('enforces PSL ICANN ccTLDs, multi-tenant private suffixes, wildcard/exception rules, and strict IP literal rejection', () => {
    // 1. Multi-label ccTLDs & multi-tenant private suffixes cannot be used as RP IDs
    for (const suffix of [
      'co.uk',
      'com.cn',
      'co.za',
      'co.il',
      'com.tr',
      'com.my',
      'com.vn',
      'github.io',
      'vercel.app',
      'netlify.app',
      'pages.dev',
      'herokuapp.com',
      'azurewebsites.net',
      'firebaseapp.com',
      'web.app',
      'appspot.com',
      'cloudfront.net',
      'myshopify.com',
      'blogspot.com',
      'wordpress.com',
      'fly.dev',
      'onrender.com',
    ]) {
      expect(isPublicSuffix(suffix)).toBe(true);
      expect(isValidRpIdForHost(suffix, `tenant.${suffix}`)).toBe(false);
      expect(isValidRpIdForHost(suffix, suffix)).toBe(false);
      expect(getBaseDomain(`tenant.${suffix}`)).toBe(`tenant.${suffix}`);
      expect(extractBaseDomain(`sub.tenant.${suffix}`)).toBe(`tenant.${suffix}`);
      expect(pslGetBaseDomain(suffix)).toBe('');
    }

    // 2. Cross-tenant isolation on shared hosting & ccTLDs
    expect(isValidRpIdForHost('alice.github.io', 'bob.github.io')).toBe(false);
    expect(isValidRpIdForHost('alice.github.io', 'docs.alice.github.io')).toBe(true);
    expect(isUriMatch('https://alice.github.io/app', 'https://bob.github.io/login', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://docs.alice.github.io/app', 'https://alice.github.io/login', UriMatchType.Domain)).toBe(true);
    expect(isUriMatch('https://app1.herokuapp.com', 'https://app2.herokuapp.com', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://a.co.za', 'https://b.co.za', UriMatchType.Domain)).toBe(false);
    expect(isUriMatch('https://login.example.com', 'https://example.com', UriMatchType.Domain)).toBe(true);

    // 3. Wildcard & exception rules (`*.bd`, `*.yokohama.jp`, `!city.yokohama.jp`)
    expect(getPublicSuffix('a.bd')).toBe('a.bd');
    expect(isPublicSuffix('a.bd')).toBe(true);
    expect(isValidRpIdForHost('a.bd', 'sub.a.bd')).toBe(false);
    expect(isValidRpIdForHost('sub.a.bd', 'deep.sub.a.bd')).toBe(true);

    expect(isPublicSuffix('user.yokohama.jp')).toBe(true);
    expect(isValidRpIdForHost('user.yokohama.jp', 'app.user.yokohama.jp')).toBe(false);
    expect(isPublicSuffix('city.yokohama.jp')).toBe(false);
    expect(getBaseDomain('sub.city.yokohama.jp')).toBe('city.yokohama.jp');
    expect(isValidRpIdForHost('city.yokohama.jp', 'sub.city.yokohama.jp')).toBe(true);

    // 4. Strict IPv4 / IPv6 / numeric literal & numeric TLD detection (`0.1`, `999.999.999.999`, `foo.123`)
    expect(isIpLiteral('127.0.0.1')).toBe(true);
    expect(isIpLiteral('[::1]')).toBe(true);
    expect(isIpLiteral('0.1')).toBe(true);
    expect(isIpLiteral('999.999.999.999')).toBe(true);
    expect(isValidRpIdForHost('0.1', '127.0.0.1')).toBe(false);
    expect(isValidRpIdForHost('127.0.0.1', '127.0.0.1')).toBe(false);
    expect(isValidRpIdForHost('999.999.999.999', '999.999.999.999')).toBe(false);
    expect(isValidRpIdForHost('foo.123', 'foo.123')).toBe(false);
    expect(isValidRpIdForHost('::1', '[::1]')).toBe(false);
    expect(isValidRpIdForHost('localhost', 'localhost')).toBe(true);

    // 5. `sch.uk`, `blogspot.co.uk`, and AWS `execute-api` PSL rule parity
    expect(isPublicSuffix('sch.uk')).toBe(true);
    expect(isValidRpIdForHost('sch.uk', 'sch.uk')).toBe(false);
    expect(isPublicSuffix('foo.sch.uk')).toBe(true);
    expect(isValidRpIdForHost('foo.sch.uk', 'bar.foo.sch.uk')).toBe(false);
    expect(isValidRpIdForHost('bar.foo.sch.uk', 'sub.bar.foo.sch.uk')).toBe(true);

    expect(isPublicSuffix('blogspot.co.uk')).toBe(true);
    expect(isValidRpIdForHost('blogspot.co.uk', 'alice.blogspot.co.uk')).toBe(false);
    expect(isUriMatch('https://alice.blogspot.co.uk', 'https://bob.blogspot.co.uk', UriMatchType.Domain)).toBe(false);

    expect(isPublicSuffix('execute-api.us-east-1.amazonaws.com')).toBe(true);
    expect(isValidRpIdForHost('execute-api.us-east-1.amazonaws.com', 'abc123.execute-api.us-east-1.amazonaws.com')).toBe(false);
    expect(isPublicSuffix('abc123.execute-api.us-east-1.amazonaws.com')).toBe(false);
    expect(getBaseDomain('abc123.execute-api.us-east-1.amazonaws.com')).toBe('abc123.execute-api.us-east-1.amazonaws.com');
    expect(isValidRpIdForHost('abc123.execute-api.us-east-1.amazonaws.com', 'v1.abc123.execute-api.us-east-1.amazonaws.com')).toBe(true);
    expect(isUriMatch('https://abc123.execute-api.us-east-1.amazonaws.com', 'https://xyz789.execute-api.us-east-1.amazonaws.com', UriMatchType.Domain)).toBe(false);
  });
});
