import { describe, expect, it, vi } from 'vitest';
import { StorageAdapter, VaultEngine } from '../src/background/vault-engine';
import { DEMO_MASTER_PASSWORD } from '../src/core/demo-vault';
import { CipherType, UriMatchType } from '../src/core/types';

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

describe('VaultEngine Security & Lifecycle', () => {
  it('never writes plaintext vault items to local storage, locks cleanly, and unlocks with master password', async () => {
    const { adapter, local, session } = createMemoryStorage();
    const engine = new VaultEngine(adapter);

    const demoState = await engine.startDemo();
    expect(demoState.status).toBe('unlocked');
    expect(demoState.items.length).toBeGreaterThanOrEqual(7);

    // Local storage MUST NOT contain any plaintext password or item name
    const localDump = JSON.stringify(Object.fromEntries(local.entries()));
    expect(localDump).not.toContain('Kr8#vQ2!mZp9$wLx4@nT');
    expect(localDump).not.toContain(DEMO_MASTER_PASSWORD);
    expect(session.has('aw_session_user_key_b64')).toBe(true);

    // Lock wipes session key and clears decrypted items
    const lockedState = await engine.lock();
    expect(lockedState.status).toBe('locked');
    expect(lockedState.items.length).toBe(0);
    expect(session.has('aw_session_user_key_b64')).toBe(false);

    // Wrong master password MUST fail unlock
    await expect(engine.unlock('wrong-master-password')).rejects.toThrow();

    // Correct master password restores vault cleanly
    const unlockedState = await engine.unlock(DEMO_MASTER_PASSWORD);
    expect(unlockedState.status).toBe('unlocked');
    expect(unlockedState.items.length).toBe(demoState.items.length);
  });

  it('blocks anti-phishing cross-domain fill requests from content scripts', async () => {
    const { adapter } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    const { matches } = await engine.getMatchSummariesForUrl('https://github.com/login');
    expect(matches.length).toBe(1);
    const githubId = matches[0].id;

    // Matching origin succeeds
    const fillOk = await engine.getFillPayloadForUrl(githubId, 'https://github.com/login', false);
    expect(fillOk.username).toBe('alex@example.com');
    expect(fillOk.totp).toMatch(/^\d{6}$/);

    // Phishing origin MUST be rejected
    await expect(
      engine.getFillPayloadForUrl(githubId, 'https://evil-github.com/login', false)
    ).rejects.toThrow(/域名不匹配/);
  });

  it('creates, updates, favorites, and deletes encrypted items cleanly', async () => {
    const { adapter } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    const afterAdd = await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Linear',
      notes: 'Issue tracker',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'dev@linear.app',
        password: 'L9#xK2!mQ8$vP4@nR7',
        totp: '',
        uris: [{ uri: 'https://linear.app/login', match: UriMatchType.Domain }],
      },
      fields: [],
    });

    const created = afterAdd.items.find((i) => i.name === 'Linear');
    expect(created).toBeDefined();

    const afterFav = await engine.toggleFavorite(created!.id);
    expect(afterFav.items.find((i) => i.id === created!.id)?.favorite).toBe(true);

    const afterDel = await engine.deleteItem(created!.id);
    expect(afterDel.items.find((i) => i.id === created!.id)).toBeUndefined();
  });

  it('creates and deletes encrypted Text Sends and respects showBadgeCount setting', async () => {
    const { adapter } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    const afterSend = await engine.createTextSend({
      name: 'API Token',
      text: 'sk-test-123456',
      deletionHours: 24,
      hidden: true,
      hideEmail: true,
    });
    expect(afterSend.sends.length).toBe(1);
    expect(afterSend.sends[0].name).toBe('API Token');
    expect(afterSend.sends[0].text).toBe('sk-test-123456');
    expect(afterSend.sends[0].shareUrl).toContain('#/send/');

    const afterDelSend = await engine.deleteSend(afterSend.sends[0].id);
    expect(afterDelSend.sends.length).toBe(0);

    const updatedSettings = await engine.updateSettings({ showBadgeCount: false });
    expect(updatedSettings.settings.showBadgeCount).toBe(false);
  });
});

it('archives, restores and syncs without extending idle on a background read', async () => {
  const {adapter} = createMemoryStorage();
  let touches = 0;
  adapter.onActivity = () => { touches++; };
  const engine = new VaultEngine(adapter);
  const {items} = await engine.startDemo();
  const id = items[0].id;
  const archived = await engine.setArchived(id, true);
  expect(archived.items.find(i => i.id === id)?.archivedDate).toBeTruthy();
  const restored = await engine.setArchived(id, false);
  expect(restored.items.find(i => i.id === id)?.archivedDate).toBeNull();
  const before = touches;
  await engine.getState(false);
  await engine.sync(true);
  expect(touches).toBe(before);
});

it('does not invoke onActivity or extend auto-lock timer during background sync and badge refresh', async () => {
  const { adapter, local } = createMemoryStorage();
  let activityCalls = 0;
  let lastAutoLockScheduledAt: number | null = null;
  let badgeRefreshCalls = 0;
  const pendingBadgeRefreshes: Promise<unknown>[] = [];

  adapter.onActivity = (minutes: number) => {
    activityCalls++;
    if (minutes > 0) {
      lastAutoLockScheduledAt = Date.now() + minutes * 60_000;
    }
  };

  const engine = new VaultEngine(adapter);
  // Mirror service-worker.ts refreshActiveTabBadge() -> engine.getState(false)
  adapter.onLockStateChange = () => {
    badgeRefreshCalls++;
    pendingBadgeRefreshes.push(engine.getState(false));
  };

  const demo = await engine.startDemo();
  const encryptedSync = local.get('aw_encrypted_sync');
  local.set('aw_account', {
    ...demo.account,
    isDemo: false,
    serverVersion: '2025.1.0',
  });
  local.set('aw_tokens', {
    accessToken: 'fixture-token',
    refreshToken: 'fixture-refresh',
    expiresAt: Date.now() + 3600_000,
  });

  await Promise.all(pendingBadgeRefreshes.splice(0));

  const activityBefore = activityCalls;
  const deadlineBefore = lastAutoLockScheduledAt;
  const badgeBefore = badgeRefreshCalls;

  let revision = Date.now() + 10_000;
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/accounts/revision-date')) {
      return Response.json(revision);
    }
    if (url.includes('/sync')) {
      return Response.json(encryptedSync);
    }
    return Response.json({ version: '2025.1.0' });
  });
  vi.stubGlobal('fetch', fetchMock);

  try {
    // 1. Direct background sync triggers onLockStateChange -> getState(false)
    await engine.sync(true);
    await Promise.all(pendingBadgeRefreshes.splice(0));
    expect(badgeRefreshCalls).toBeGreaterThan(badgeBefore);
    expect(activityCalls).toBe(activityBefore);
    expect(lastAutoLockScheduledAt).toBe(deadlineBefore);

    // 2. Background revision check when revision changed triggers full sync + badge refresh
    revision += 5_000;
    const revChanged = await engine.syncIfRevisionChanged(true);
    await Promise.all(pendingBadgeRefreshes.splice(0));
    expect(revChanged.changed).toBe(true);
    expect(activityCalls).toBe(activityBefore);
    expect(lastAutoLockScheduledAt).toBe(deadlineBefore);

    // 3. Background revision check when revision unchanged + passive badge/match reads
    const revUnchanged = await engine.syncIfRevisionChanged(true);
    await engine.getState(false);
    await engine.getMatchSummariesForUrl('https://github.com/login');
    await Promise.all(pendingBadgeRefreshes.splice(0));
    expect(revUnchanged.changed).toBe(false);
    expect(activityCalls).toBe(activityBefore);
    expect(lastAutoLockScheduledAt).toBe(deadlineBefore);

    // 4. Genuine user activity (popup read / autofill) DOES invoke onActivity
    const { matches } = await engine.getMatchSummariesForUrl('https://github.com/login');
    expect(matches.length).toBeGreaterThan(0);
    await engine.getFillPayloadForUrl(matches[0].id, 'https://github.com/login', false);
    expect(activityCalls).toBe(activityBefore + 1);
  } finally {
    vi.unstubAllGlobals();
  }
});

it('keeps the cache on a transient outage and revokes it on invalid_grant', async () => {
  const {adapter, local, session} = createMemoryStorage();
  const engine = new VaultEngine(adapter);
  const demo = await engine.startDemo();
  local.set('aw_account', {...demo.account, isDemo: false});
  local.set('aw_tokens', {accessToken:'fixture', refreshToken:'fixture', expiresAt: Date.now()+360000});
  const mock = vi.fn()
    .mockResolvedValueOnce(new Response('busy', {status:503}))
    .mockResolvedValueOnce(new Response('', {status:401}))
    .mockResolvedValueOnce(Response.json({error:'invalid_grant'}, {status:400}));
  vi.stubGlobal('fetch', mock);
  try {
    await expect(engine.sync()).rejects.toThrow();
    expect((await engine.getState()).status).toBe('unlocked');
    await expect(engine.sync()).rejects.toThrow(/重新登录/);
    expect((await engine.getState()).status).toBe('logged_out');
    expect(mock).toHaveBeenCalledTimes(3);
    expect(session.has('aw_session_user_key_b64')).toBe(false);
    expect(local.has('aw_tokens')).toBe(false);
  } finally { vi.unstubAllGlobals(); }
});
