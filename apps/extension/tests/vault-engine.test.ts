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

describe('VaultEngine Match Summary Cache & Path-Sensitive URI Matching', () => {
  it('caches exact-URL match summaries, deduplicates concurrent lookups, and preserves path-sensitive StartsWith/Exact/RegEx matching', async () => {
    const { adapter, local } = createMemoryStorage();
    let localGetCalls = 0;
    const trackedAdapter: StorageAdapter = {
      ...adapter,
      async localGet<T>(key: string) {
        localGetCalls++;
        return local.get(key) as T | undefined;
      },
    };
    const engine = new VaultEngine(trackedAdapter);
    await engine.startDemo();

    await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Corp Admin',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'admin@corp.example.com',
        password: 'P1!',
        totp: '',
        uris: [{ uri: 'https://corp.example.com/admin/', match: UriMatchType.StartsWith }],
      },
      fields: [],
    });

    await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Corp Exact',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'exact@corp.example.com',
        password: 'P2!',
        totp: '',
        uris: [{ uri: 'https://corp.example.com/exact-only', match: UriMatchType.Exact }],
      },
      fields: [],
    });

    await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Corp Regex',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'regex@corp.example.com',
        password: 'P3!',
        totp: '',
        uris: [{ uri: '^https://corp\\.example\\.com/regex/\\d+$', match: UriMatchType.RegularExpression }],
      },
      fields: [],
    });

    // Different paths on the same origin MUST remain distinct and exact
    const adminRes = await engine.getMatchSummariesForUrl('https://corp.example.com/admin/dashboard');
    expect(adminRes.status).toBe('unlocked');
    expect(adminRes.matches.map((m) => m.name)).toEqual(['Corp Admin']);

    const exactRes = await engine.getMatchSummariesForUrl('https://corp.example.com/exact-only');
    expect(exactRes.matches.map((m) => m.name)).toEqual(['Corp Exact']);

    const exactQueryRes = await engine.getMatchSummariesForUrl('https://corp.example.com/exact-only?tab=2');
    expect(exactQueryRes.matches).toEqual([]);

    const regexHit = await engine.getMatchSummariesForUrl('https://corp.example.com/regex/42');
    expect(regexHit.matches.map((m) => m.name)).toEqual(['Corp Regex']);

    const regexMiss = await engine.getMatchSummariesForUrl('https://corp.example.com/regex/abc');
    expect(regexMiss.matches).toEqual([]);

    // Repeated lookup for an already-cached exact URL MUST hit cache without storage reads
    const readsBeforeCacheHit = localGetCalls;
    const cachedAgain = await engine.getMatchSummariesForUrl('https://corp.example.com/admin/dashboard');
    expect(localGetCalls).toBe(readsBeforeCacheHit);
    expect(cachedAgain.matches.map((m) => m.name)).toEqual(['Corp Admin']);

    // Mutating returned arrays/settings MUST NOT poison the cache
    cachedAgain.matches.push({
      id: 'fake',
      name: 'Poison',
      username: 'x',
      domain: 'x',
      hasTotp: false,
      favorite: false,
    });
    const afterMutation = await engine.getMatchSummariesForUrl('https://corp.example.com/admin/dashboard');
    expect(afterMutation.matches.map((m) => m.name)).toEqual(['Corp Admin']);

    // Concurrent lookups for the same uncached URL MUST deduplicate to a single scan
    const readsBeforeConcurrent = localGetCalls;
    const [c1, c2, c3] = await Promise.all([
      engine.getMatchSummariesForUrl('https://corp.example.com/admin/users'),
      engine.getMatchSummariesForUrl('https://corp.example.com/admin/users'),
      engine.getMatchSummariesForUrl('https://corp.example.com/admin/users'),
    ]);
    expect(c1.matches.map((m) => m.name)).toEqual(['Corp Admin']);
    expect(c2.matches.map((m) => m.name)).toEqual(['Corp Admin']);
    expect(c3.matches.map((m) => m.name)).toEqual(['Corp Admin']);
    // 1 account read + 1 settings read for a single deduplicated lookup
    expect(localGetCalls - readsBeforeConcurrent).toBe(2);
  });

  it('invalidates the match-summary cache immediately on lock, unlock, item save/favorite/archive/delete/restore, settings change, and logout', async () => {
    const { adapter } = createMemoryStorage();
    const engine = new VaultEngine(adapter);
    await engine.startDemo();

    const targetUrl = 'https://cache-test.asterwarden.test/login';
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches).toEqual([]);

    // 1. saveItem invalidates cache
    const afterSave = await engine.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'Cache Test Login',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'user@cache-test.asterwarden.test',
        password: 'Secret123!',
        totp: '',
        uris: [{ uri: targetUrl, match: UriMatchType.Exact }],
      },
      fields: [],
    });
    const saved = afterSave.items.find((i) => i.name === 'Cache Test Login')!;
    const afterSaveMatch = await engine.getMatchSummariesForUrl(targetUrl);
    expect(afterSaveMatch.matches.length).toBe(1);
    expect(afterSaveMatch.matches[0].favorite).toBe(false);

    // 2. toggleFavorite invalidates cache
    await engine.toggleFavorite(saved.id);
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches[0].favorite).toBe(true);

    // 3. setArchived invalidates cache
    await engine.setArchived(saved.id, true);
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches).toEqual([]);
    await engine.setArchived(saved.id, false);
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches.length).toBe(1);

    // 4. deleteItem & restoreItem invalidate cache
    await engine.deleteItem(saved.id);
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches).toEqual([]);
    await engine.restoreItem(saved.id);
    expect((await engine.getMatchSummariesForUrl(targetUrl)).matches.length).toBe(1);

    // 5. updateSettings invalidates cache
    await engine.updateSettings({ showBadgeCount: false });
    const afterSettings = await engine.getMatchSummariesForUrl(targetUrl);
    expect(afterSettings.settings.showBadgeCount).toBe(false);

    // 6. lock() invalidates cache and clears plaintext summaries; unlock restores them
    await engine.lock();
    const whileLocked = await engine.getMatchSummariesForUrl(targetUrl);
    expect(whileLocked.status).toBe('locked');
    expect(whileLocked.matches).toEqual([]);

    await engine.unlock(DEMO_MASTER_PASSWORD);
    const afterUnlock = await engine.getMatchSummariesForUrl(targetUrl);
    expect(afterUnlock.status).toBe('unlocked');
    expect(afterUnlock.matches.length).toBe(1);

    // 7. logout() invalidates cache
    await engine.logout();
    const afterLogout = await engine.getMatchSummariesForUrl(targetUrl);
    expect(afterLogout.status).toBe('logged_out');
    expect(afterLogout.matches).toEqual([]);
  });

  it('never exposes a transient locked state to concurrent getState() calls during unlock storage writes', async () => {
    const { adapter } = createMemoryStorage();
    const observedStatuses: string[] = [];
    let watching = false;
    let engineRef!: VaultEngine;
    const wrappedAdapter: StorageAdapter = {
      ...adapter,
      async sessionSet(key, value) {
        await adapter.sessionSet(key, value);
        if (watching) {
          observedStatuses.push((await engineRef.getState(false)).status);
        }
      },
      async sessionRemove(keys) {
        await adapter.sessionRemove(keys);
        if (watching) {
          observedStatuses.push((await engineRef.getState(false)).status);
        }
      },
    };

    engineRef = new VaultEngine(wrappedAdapter);
    await engineRef.startDemo();
    await engineRef.lock();

    watching = true;
    const unlocked = await engineRef.unlock(DEMO_MASTER_PASSWORD);
    watching = false;

    expect(unlocked.status).toBe('unlocked');
    expect(observedStatuses.length).toBeGreaterThan(0);
    expect(observedStatuses.every((s) => s === 'unlocked')).toBe(true);
  });
});
