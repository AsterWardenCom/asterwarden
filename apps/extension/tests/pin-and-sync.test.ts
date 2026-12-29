import { describe, expect, it, vi } from 'vitest';
import { StorageAdapter, VaultEngine } from '../src/background/vault-engine';
import {
  encryptBytes,
  encryptString,
  generateSymmetricKey,
  makeMasterKey,
  stretchMasterKey,
  toBase64,
} from '../src/core/crypto';
import { AccountInfo, KdfConfig, KdfType, ServerConfig, SyncResponse } from '../src/core/types';

function createMemoryStorage(): {
  adapter: StorageAdapter;
  local: Map<string, unknown>;
  session: Map<string, unknown>;
} {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  return {
    local,
    session,
    adapter: {
      async localGet<T>(key: string) {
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

async function createV1Fixture(opts: {
  email: string;
  password: string;
  server?: ServerConfig;
}) {
  const kdf: KdfConfig = { kdf: KdfType.PBKDF2_SHA256, kdfIterations: 5_000 };
  const server: ServerConfig = opts.server ?? { preset: 'us' };
  const masterKey = await makeMasterKey(opts.password, opts.email, kdf);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = await encryptBytes(userKey.raw, stretched);
  const privateKey = await encryptString('rsa-private-key-check', userKey);
  const account: AccountInfo = {
    userId: 'user-1',
    email: opts.email,
    name: 'Tester',
    server,
    kdf,
    isDemo: false,
    isV2: false,
    lastSync: null,
  };
  const sync: SyncResponse = {
    profile: {
      id: 'user-1',
      email: opts.email,
      name: 'Tester',
      key: protectedKey,
      privateKey,
      organizations: [],
    },
    folders: [],
    collections: [],
    ciphers: [],
    sends: [],
  };
  return { account, protectedKey, sync, userKeyB64: toBase64(userKey.raw) };
}

describe('Extension Local PIN Unlock (Argon2id + 5-attempt auto-wipe)', () => {
  it('enables PIN while unlocked, unlocks after lock, enforces 5-attempt wipe, and blocks disablePin while locked', async () => {
    const store = createMemoryStorage();
    const fix = await createV1Fixture({
      email: 'linux-user@example.com',
      password: 'MasterPassword!2026',
    });
    store.local.set('aw_account', fix.account);
    store.local.set('aw_protected_key', fix.protectedKey);
    store.local.set('aw_encrypted_sync', fix.sync);

    const engine = new VaultEngine(store.adapter);

    // Cannot enable PIN while locked
    await expect(engine.enablePin('135790')).rejects.toThrow(/解锁/);

    // Unlock with Master Password, reject short PIN, enable valid PIN
    const unlocked = await engine.unlock('MasterPassword!2026');
    expect(unlocked.status).toBe('unlocked');
    expect(unlocked.pinEnabled).toBe(false);

    await expect(engine.enablePin('123')).rejects.toThrow(/4/);
    const withPin = await engine.enablePin('246810');
    expect(withPin.pinEnabled).toBe(true);

    // Lock vault -> pinEnabled remains true; disablePin MUST fail while locked
    const locked = await engine.lock();
    expect(locked.status).toBe('locked');
    expect(locked.pinEnabled).toBe(true);
    await expect(engine.disablePin()).rejects.toThrow(/锁定/);

    // Unlock with valid PIN succeeds and resets attempts
    const pinUnlocked = await engine.unlockWithPin('246810');
    expect(pinUnlocked.status).toBe('unlocked');
    expect(pinUnlocked.pinEnabled).toBe(true);

    // Lock again -> 4 wrong PINs decrement remaining attempts, 5th wrong PIN wipes PIN permanently
    await engine.lock();
    for (let i = 1; i <= 4; i++) {
      await expect(engine.unlockWithPin('000000')).rejects.toThrow(
        new RegExp(`剩余 ${5 - i} 次`)
      );
    }
    await expect(engine.unlockWithPin('000000')).rejects.toThrow(/PIN_WIPED:/);

    // Even the previously valid PIN now fails because local PIN was wiped
    await expect(engine.unlockWithPin('246810')).rejects.toThrow(/尚未设置/);
    const afterWipe = await engine.getState(false);
    expect(afterWipe.pinEnabled).toBe(false);

    // Re-unlock with master password, re-enable PIN, then disablePin cleanly
    await engine.unlock('MasterPassword!2026');
    await engine.enablePin('987654');
    const disabled = await engine.disablePin();
    expect(disabled.pinEnabled).toBe(false);
  }, 25_000);
});

describe('Bidirectional Desktop <-> Extension Unlock Sync (Single-Use Handoff + PIN)', () => {
  it('auto-unlocks extension on desktop unlock handoff, refuses silent unlock without handoff, and syncs UNLOCK_PIN to desktop', async () => {
    vi.resetModules();
    const fix = await createV1Fixture({
      email: 'alice@example.com',
      password: 'AliceMasterPassword!1',
    });

    const localStore = new Map<string, unknown>();
    const sessionStore = new Map<string, unknown>();
    const nativeCalls: Array<Record<string, unknown>> = [];
    let handoffAvailable = false;

    const chromeMock = {
      runtime: {
        id: 'a'.repeat(32),
        lastError: null,
        onInstalled: { addListener: vi.fn() },
        onStartup: { addListener: vi.fn() },
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn(() => Promise.resolve()),
        sendNativeMessage: vi.fn(
          (_host: string, payload: Record<string, unknown>, cb: (res: unknown) => void) => {
            nativeCalls.push(payload);
            if (payload.action === 'status') {
              cb({
                ok: true,
                data: {
                  status: 'unlocked',
                  email: 'alice@example.com',
                  server: { preset: 'us' },
                  isV2: false,
                  unlockHandoffAvailable: handoffAvailable,
                },
              });
              return;
            }
            if (payload.action === 'claim_unlock_handoff') {
              if (!handoffAvailable) {
                cb({ ok: false, error: '桌面端暂无待同步的一次性解锁凭据' });
                return;
              }
              handoffAvailable = false;
              cb({
                ok: true,
                data: {
                  unlocked: true,
                  email: 'alice@example.com',
                  server: { preset: 'us' },
                  isV2: false,
                  userKeyB64: fix.userKeyB64,
                },
              });
              return;
            }
            if (payload.action === 'switch_account') {
              cb({ ok: true, data: { found: true, unlocked: true } });
              return;
            }
            cb({ ok: true, data: {} });
          }
        ),
      },
      storage: {
        local: {
          get: vi.fn(async (key: string) => ({ [key]: localStore.get(key) })),
          set: vi.fn(async (obj: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(obj)) localStore.set(k, v);
          }),
          remove: vi.fn(async (keys: string[]) => {
            keys.forEach((k) => localStore.delete(k));
          }),
        },
        session: {
          setAccessLevel: vi.fn(async () => {}),
          get: vi.fn(async (key: string) => ({ [key]: sessionStore.get(key) })),
          set: vi.fn(async (obj: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
          }),
          remove: vi.fn(async (keys: string[]) => {
            keys.forEach((k) => sessionStore.delete(k));
          }),
        },
      },
      alarms: {
        get: vi.fn(async () => undefined),
        create: vi.fn(async () => {}),
        clear: vi.fn(async () => true),
        onAlarm: { addListener: vi.fn() },
      },
      action: {
        setBadgeText: vi.fn(async () => {}),
        setBadgeBackgroundColor: vi.fn(async () => {}),
        setIcon: vi.fn(async () => {}),
        setTitle: vi.fn(async () => {}),
      },
      tabs: {
        query: vi.fn(async () => []),
        onActivated: { addListener: vi.fn() },
        onUpdated: { addListener: vi.fn() },
        onRemoved: { addListener: vi.fn() },
      },
      contextMenus: {
        removeAll: vi.fn((cb?: () => void) => cb?.()),
        create: vi.fn(),
        onClicked: { addListener: vi.fn() },
      },
      commands: {
        onCommand: { addListener: vi.fn() },
      },
    };

    localStore.set('aw_settings', { syncWithDesktop: true });
    localStore.set('aw_account', fix.account);
    localStore.set('aw_protected_key', fix.protectedKey);
    localStore.set('aw_encrypted_sync', fix.sync);

    vi.stubGlobal('chrome', chromeMock);
    try {
      const sw = await import('../src/background/service-worker');
      const extSender = { id: 'a'.repeat(32) } as chrome.runtime.MessageSender;

      // 1. Without handoffAvailable, reconcileDesktopSync stays locked (AW-138-H03 preserved!)
      const stLocked = await sw.reconcileDesktopSync(await sw.engine.getState(false));
      expect(stLocked.status).toBe('locked');
      expect(nativeCalls.some((c) => c.action === 'claim_unlock_handoff')).toBe(false);

      // 2. Desktop explicitly unlocks -> arms handoff -> reconcileDesktopSyncStatus claims once and unlocks!
      handoffAvailable = true;
      const pStatus = await sw.reconcileDesktopSyncStatus(await sw.engine.getPopupSyncStatus());
      expect(pStatus.status).toBe('unlocked');
      expect(nativeCalls.some((c) => c.action === 'claim_unlock_handoff')).toBe(true);
      expect(handoffAvailable).toBe(false);

      // 3. Enable PIN via message, lock, then UNLOCK_PIN -> unlocks extension AND syncs keys to Desktop!
      const enableRes = await sw.handleMessage(
        { type: 'ENABLE_PIN', payload: { pin: '432199' } },
        extSender
      );
      expect(enableRes.ok).toBe(true);

      await sw.engine.lock();
      nativeCalls.length = 0;

      const pinUnlockRes = await sw.handleMessage(
        { type: 'UNLOCK_PIN', payload: { pin: '432199' } },
        extSender
      );
      expect(pinUnlockRes.ok).toBe(true);
      const syncCall = nativeCalls.find((c) => c.action === 'switch_account');
      expect(syncCall).toBeDefined();
      expect(syncCall?.userKeyB64).toBe(fix.userKeyB64);
    } finally {
      vi.unstubAllGlobals();
    }
  }, 20_000);
});
