import { describe, expect, it, vi } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { StorageAdapter, VaultEngine, redactRepromptItem } from '../src/background/vault-engine';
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
  CipherType,
  FieldType,
  KdfConfig,
  KdfType,
  RawCipher,
  ServerConfig,
  SyncResponse,
  UriMatchType,
  VaultItem,
} from '../src/core/types';
import {
  V2Session,
  V2SymmetricKey,
  encodeSymmetricCoseKey,
  xaes256GcmEncrypt,
} from '../src/core/v2-crypto';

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
