import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import { afterEach, describe, expect, it, vi } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { cborDecode, cborEncode, cborToPlain } from '../src/core/cbor';
import { decryptCipher, encryptCipherRequest } from '../src/core/cipher-mapper';
import {
  decryptToBytes,
  decryptToBytesAuthenticated,
  decryptUserKey,
  encryptBytes,
  generateSymmetricKey,
  makeMasterKey,
  rsaDecrypt,
  stretchMasterKey,
  toBase64,
} from '../src/core/crypto';
import { DEMO_MASTER_PASSWORD } from '../src/core/demo-vault';
import {
  CipherType,
  EncryptionType,
  FieldType,
  KdfConfig,
  KdfType,
  RawCipher,
  ServerConfig,
  SyncResponse,
  UriMatchType,
  VaultItem,
} from '../src/core/types';
import { isSafeRegexPattern, isUriMatch } from '../src/core/uri-match';
import {
  V2Session,
  V2SymmetricKey,
  encodeSymmetricCoseKey,
  unpadBytes,
  xaes256GcmEncrypt,
} from '../src/core/v2-crypto';
import { StorageAdapter, VaultEngine } from '../src/background/vault-engine';
import { isElementVisible } from '../src/content/visibility';
import {
  ItemAvatar,
  extractSafeFaviconHost,
  sanitizeAccentColor,
} from '../src/popup/components/BrandIcon';
import {
  ExtTemplateDetailSection,
  sanitizeSafeHttpUrl,
} from '../src/popup/components/TemplatePanels';
import { ExtensionI18nProvider } from '../src/popup/i18n';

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

function installMockChromeEnv(options?: {
  nativeHandler?: (msg: Record<string, unknown>) => Record<string, unknown>;
}) {
  const localStore = new Map<string, unknown>();
  const sessionStore = new Map<string, unknown>();
  const nativeCalls: Array<Record<string, unknown>> = [];
  const runtimeMessages: Array<Record<string, unknown>> = [];
  const alarmsCreated: Array<{ name: string; info: Record<string, unknown> }> = [];
  const alarmsCleared: string[] = [];
  const offscreenDocs: string[] = [];
  const tabUpdatedListeners: Array<
    (tabId: number, changeInfo: { status?: string; url?: string }, tab: { id?: number; url?: string; status?: string }) => void
  > = [];
  const executeScriptCalls: Array<Record<string, unknown>> = [];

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
        remove: vi.fn(async (keys: string | string[]) => {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) sessionStore.delete(k);
        }),
      },
    },
    alarms: {
      get: vi.fn(async () => undefined),
      create: vi.fn((name: string, info: Record<string, unknown>) => {
        alarmsCreated.push({ name, info });
      }),
      clear: vi.fn(async (name: string) => {
        alarmsCleared.push(name);
        return true;
      }),
      onAlarm: { addListener: vi.fn() },
    },
    offscreen: {
      Reason: { CLIPBOARD: 'CLIPBOARD' },
      hasDocument: vi.fn(async () => offscreenDocs.length > 0),
      createDocument: vi.fn(async (opts: { url: string }) => {
        offscreenDocs.push(opts.url);
      }),
      closeDocument: vi.fn(async () => {
        offscreenDocs.length = 0;
      }),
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
      create: vi.fn(async () => ({ id: 99, status: 'loading' })),
      remove: vi.fn(async () => {}),
      sendMessage: vi.fn(async () => {}),
      onActivated: { addListener: vi.fn() },
      onUpdated: {
        addListener: vi.fn((fn) => {
          tabUpdatedListeners.push(fn);
        }),
        removeListener: vi.fn(),
      },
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
      executeScript: vi.fn(async (opts: Record<string, unknown>) => {
        executeScriptCalls.push(opts);
      }),
    },
    idle: {
      onStateChanged: { addListener: vi.fn() },
    },
  };

  vi.stubGlobal('chrome', mockChrome);
  return {
    mockChrome,
    localStore,
    sessionStore,
    nativeCalls,
    runtimeMessages,
    alarmsCreated,
    alarmsCleared,
    tabUpdatedListeners,
    executeScriptCalls,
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
}) {
  const server: ServerConfig = params.server ?? { preset: 'us' };
  const masterKey = await makeMasterKey(params.password, params.email, FAST_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = await encryptBytes(userKey.raw, stretched);
  const keyRing = { userKey, orgKeys: new Map() };

  const rawCiphers: RawCipher[] = [];
  for (const item of params.ciphers ?? []) {
    const req = await encryptCipherRequest(item, keyRing);
    rawCiphers.push({
      ...(req as unknown as RawCipher),
      id: item.id,
      creationDate: item.creationDate ?? '2026-01-01T00:00:00.000Z',
      revisionDate: item.revisionDate ?? '2026-01-01T00:00:00.000Z',
      deletedDate: null,
      archivedDate: null,
      edit: true,
      viewPassword: true,
      attachments: null,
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
    folders: [],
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
    tokens: {
      accessToken: `tok-${params.email}`,
      refreshToken: `ref-${params.email}`,
      expiresAt: Date.now() + 3600_000,
    },
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

// ============================================================================
// EXT-M01: isSameOriginUrl prefix-bypass regression for START_WEBAUTHN_2FA & WEBAUTHN_2FA_SUBMIT
// ============================================================================

describe('EXT-M01 · WebAuthn 2FA strict origin check rejects prefix bypass', () => {
  it('rejects https://vault.example.com.evil.com in both START_WEBAUTHN_2FA injection and WEBAUTHN_2FA_SUBMIT', async () => {
    vi.resetModules();
    const { tabUpdatedListeners, executeScriptCalls } = installMockChromeEnv();
    const sw = await import('../src/background/service-worker');

    expect(
      sw.isSameOriginUrl(
        'https://vault.example.com.evil.com/webauthn-connector.html',
        'https://vault.example.com'
      )
    ).toBe(false);
    expect(
      sw.isSameOriginUrl(
        'https://vault.example.com/webauthn-connector.html',
        'https://vault.example.com'
      )
    ).toBe(true);

    const startRes = await sw.handleMessage(
      {
        type: 'START_WEBAUTHN_2FA',
        payload: {
          server: { preset: 'custom', baseUrl: 'https://vault.example.com' },
          email: 'm01@example.com',
          masterPassword: 'Password!1',
          challengeOptions: { challenge: 'AQID', rpId: 'vault.example.com' },
          remember: true,
        },
      },
      { id: chrome.runtime.id } as chrome.runtime.MessageSender
    );
    expect(startRes.ok).toBe(true);
    expect(tabUpdatedListeners.length).toBeGreaterThanOrEqual(1);

    // Prefix-bypass redirect on tab 99 MUST NOT trigger script injection
    for (const fn of tabUpdatedListeners) {
      fn(
        99,
        { status: 'complete' },
        { id: 99, status: 'complete', url: 'https://vault.example.com.evil.com/webauthn-connector.html' }
      );
    }
    expect(executeScriptCalls).toHaveLength(0);

    // Legitimate matching origin DOES trigger injection
    for (const fn of tabUpdatedListeners) {
      fn(
        99,
        { status: 'complete' },
        { id: 99, status: 'complete', url: 'https://vault.example.com/webauthn-connector.html' }
      );
    }
    await vi.waitFor(() => {
      expect(executeScriptCalls.length).toBeGreaterThanOrEqual(2);
    });

    const [sessionId] = Array.from(sw.pendingWebAuthnSessions.keys());
    expect(sessionId).toBeDefined();

    // WEBAUTHN_2FA_SUBMIT from prefix-bypass origin MUST be rejected
    const evilSubmit = await sw.handleMessage(
      {
        type: 'WEBAUTHN_2FA_SUBMIT',
        payload: { sessionId, assertionJson: '{}' },
      },
      {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://vault.example.com.evil.com/webauthn-connector.html',
        tab: { id: 99, url: 'https://vault.example.com.evil.com/webauthn-connector.html' },
      } as unknown as chrome.runtime.MessageSender
    );
    expect(evilSubmit.ok).toBe(false);
    expect(sw.pendingWebAuthnSessions.has(sessionId)).toBe(true);
  });
});

// ============================================================================
// EXT-M02: Closure-only guard, intrinsic snapshot, and MessageChannel bridge
// ============================================================================

describe('EXT-M02 · Passkey MAIN/ISOLATED private MessageChannel & zero window leaks', () => {
  it('leaves zero properties or symbols on window, resists intrinsic tampering, and blocks forged window.postMessage responses', async () => {
    vi.resetModules();

    const listeners = new Map<string, Array<(ev: unknown) => void>>();
    const windowPostedMessages: unknown[] = [];
    const sentToBg: Array<Record<string, unknown>> = [];

    const mockCredentials = {
      get: vi.fn(async (_opts?: CredentialRequestOptions) => ({ id: 'native-fallback-get' })),
      create: vi.fn(async (_opts?: CredentialCreationOptions) => ({ id: 'native-fallback-create' })),
    };

    const mockWindow: Record<string, unknown> = {
      location: {
        origin: 'https://app.example.com',
        hostname: 'app.example.com',
        pathname: '/login',
        hash: '',
        href: 'https://app.example.com/login',
      },
      addEventListener: vi.fn((type: string, fn: (ev: unknown) => void) => {
        const list = listeners.get(type) ?? [];
        list.push(fn);
        listeners.set(type, list);
      }),
      removeEventListener: vi.fn((type: string, fn: (ev: unknown) => void) => {
        const list = listeners.get(type) ?? [];
        listeners.set(
          type,
          list.filter((f) => f !== fn)
        );
      }),
      postMessage: vi.fn((data: unknown, _origin?: string, transfer?: Transferable[]) => {
        windowPostedMessages.push({ data, transfer });
        const ev = {
          source: mockWindow,
          origin: 'https://app.example.com',
          data,
          ports: transfer ?? [],
          stopImmediatePropagation: vi.fn(),
        };
        for (const fn of [...(listeners.get('message') ?? [])]) {
          fn(ev);
        }
      }),
      close: vi.fn(),
    };
    mockWindow.top = mockWindow;

    const mockDocument = {
      readyState: 'loading',
      addEventListener: vi.fn(),
      querySelectorAll: vi.fn(() => []),
      getElementById: vi.fn(() => null),
      documentElement: { appendChild: vi.fn() },
    };

    vi.stubGlobal('window', mockWindow);
    vi.stubGlobal('document', mockDocument);
    vi.stubGlobal('navigator', { credentials: mockCredentials });
    vi.stubGlobal('chrome', {
      runtime: {
        id: 'test-ext',
        lastError: null,
        sendMessage: vi.fn((msg: Record<string, unknown>, cb: (r: unknown) => void) => {
          sentToBg.push(msg);
          if (msg.type === 'CONTENT_PASSKEY_QUERY') {
            cb({
              ok: true,
              data: { status: 'unlocked', enabled: true, matches: [] },
            });
            return;
          }
          cb({ ok: true, data: {} });
        }),
        onMessage: { addListener: vi.fn() },
      },
    });

    const beforeKeys = new Set(Object.getOwnPropertyNames(mockWindow));
    const beforeSymbols = new Set(Object.getOwnPropertySymbols(mockWindow));

    // Load ISOLATED autofill.ts in test realm + MAIN passkey-main.ts in an isolated node:vm realm
    await import('../src/content/autofill');
    const passkeyMainPath = path.resolve(__dirname, '../src/content/passkey-main.ts');
    const passkeyMainTs = fs.readFileSync(passkeyMainPath, 'utf8');
    const passkeyMainJs = ts.transpileModule(passkeyMainTs, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.CommonJS,
      },
    }).outputText;

    const vmContext = vm.createContext({
      window: mockWindow,
      document: mockDocument,
      navigator: { credentials: mockCredentials },
      MessageChannel: globalThis.MessageChannel,
      MessageEvent: globalThis.MessageEvent,
      MessagePort: globalThis.MessagePort,
      TextDecoder: globalThis.TextDecoder,
      DOMException: globalThis.DOMException,
      AbortSignal: globalThis.AbortSignal,
      btoa: globalThis.btoa,
      atob: globalThis.atob,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
      crypto: globalThis.crypto,
    });
    vm.runInContext(passkeyMainJs, vmContext, { filename: 'passkey-main.js' });

    // 1. Zero properties or symbols added to window (no __awPasskeyHooked, no __asterWardenInit, no Symbol.for)
    const addedKeys = Object.getOwnPropertyNames(mockWindow).filter((k) => !beforeKeys.has(k));
    const addedSymbols = Object.getOwnPropertySymbols(mockWindow).filter(
      (s) => !beforeSymbols.has(s)
    );
    expect(addedKeys).toEqual([]);
    expect(addedSymbols).toEqual([]);
    expect('__awPasskeyHooked' in mockWindow).toBe(false);
    expect('__asterWardenInit' in mockWindow).toBe(false);

    // 2. Single-use MessageChannel handshake was completed and window handshake listener was removed
    expect(windowPostedMessages).toHaveLength(1);
    expect((windowPostedMessages[0] as { data: { type: string } }).data.type).toBe(
      'AW_PASSKEY_PORT_INIT'
    );
    // Only the desktop relay listener (none on /login) -> 0 passkey listeners remain on window
    expect(listeners.get('message') ?? []).toHaveLength(0);

    // 3. Simulate malicious page script tampering with globals inside the isolated MAIN realm AFTER document_start
    //    (Vitest's own globalThis.Array.from / Array.prototype.map remain untouched!)
    vm.runInContext(
      `
      globalThis.btoa = () => { throw new Error('tampered btoa'); };
      globalThis.atob = () => { throw new Error('tampered atob'); };
      Array.from = () => { throw new Error('tampered Array.from'); };
      Array.prototype.map = () => { throw new Error('tampered Array.prototype.map'); };
      JSON.stringify = () => { throw new Error('tampered JSON.stringify'); };
      JSON.parse = () => { throw new Error('tampered JSON.parse'); };
      `,
      vmContext
    );
    (mockWindow as Record<string, unknown>).postMessage = () => {
      throw new Error('tampered window.postMessage');
    };

    // Trigger credentials.get -> uses MessageChannel exclusively (never window.postMessage)
    const beforeMsgCount = windowPostedMessages.length;
    const getPromise = mockCredentials.get({
      publicKey: {
        challenge: new Uint8Array([1, 2, 3, 4]).buffer,
        rpId: 'app.example.com',
      },
    } as unknown as CredentialRequestOptions);

    // Malicious page script tries to spoof a signed assertion via window.postMessage -> MUST be ignored!
    for (const fn of listeners.get('message') ?? []) {
      fn({
        source: mockWindow,
        origin: 'https://app.example.com',
        data: {
          type: 'AW_PASSKEY_GET_RESPONSE',
          requestId: 'forged',
          action: 'signed',
          assertion: { id: 'evil' },
        },
      });
    }

    const resolved = (await getPromise) as { id: string };
    // Falls back cleanly to native credentials.get via genuine MessageChannel bridge response
    expect(resolved.id).toBe('native-fallback-get');
    expect(sentToBg.some((m) => m.type === 'CONTENT_PASSKEY_QUERY')).toBe(true);
    // Zero AW_PASSKEY_* messages ever touched window.postMessage!
    expect(windowPostedMessages).toHaveLength(beforeMsgCount);
  });
});

// ============================================================================
// EXT-M04: Hardened isVisible() in autofill / visibility.ts
// ============================================================================

describe('EXT-M04 · Hardened isElementVisible() blocks hidden, offscreen, clipped & occluded fields', () => {
  function makeMockEl(opts: {
    rect?: Partial<DOMRect>;
    style?: Partial<CSSStyleDeclaration>;
    checkVisibility?: () => boolean;
    parent?: HTMLElement | null;
  }): HTMLElement {
    const rect = {
      left: 100,
      top: 100,
      right: 300,
      bottom: 136,
      width: 200,
      height: 36,
      x: 100,
      y: 100,
      toJSON: () => ({}),
      ...opts.rect,
    } as DOMRect;
    const style = {
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      clipPath: 'none',
      clip: 'auto',
      overflow: 'visible',
      overflowX: 'visible',
      overflowY: 'visible',
      ...opts.style,
    } as CSSStyleDeclaration;

    const el = {
      parentElement: opts.parent ?? null,
      getBoundingClientRect: () => rect,
      checkVisibility: opts.checkVisibility,
      contains: (other: unknown) => other === el,
      getRootNode: () => document,
      __style: style,
    } as unknown as HTMLElement;
    return el;
  }

  function installDomMocks(opts: {
    hitTarget?: unknown;
    innerWidth?: number;
    innerHeight?: number;
  }) {
    vi.stubGlobal('window', {
      innerWidth: opts.innerWidth ?? 1280,
      innerHeight: opts.innerHeight ?? 800,
      getComputedStyle: (el: HTMLElement) =>
        (el as unknown as { __style: CSSStyleDeclaration }).__style,
    });
    vi.stubGlobal('document', {
      documentElement: { clientWidth: opts.innerWidth ?? 1280, clientHeight: opts.innerHeight ?? 800 },
      elementFromPoint: vi.fn(() => opts.hitTarget ?? null),
    });
  }

  it('rejects offscreen, checkVisibility=false, opacity-0 ancestor, clip-path/overflow-hidden, and occluded elements', () => {
    const visibleInput = makeMockEl({});
    installDomMocks({ hitTarget: visibleInput });
    expect(isElementVisible(visibleInput)).toBe(true);

    // 1. Off-screen (left: -9999px)
    const offscreen = makeMockEl({
      rect: { left: -9999, right: -9799, width: 200, height: 36 },
    });
    installDomMocks({ hitTarget: offscreen });
    expect(isElementVisible(offscreen)).toBe(false);

    // 2. checkVisibility() returns false
    const checkHidden = makeMockEl({ checkVisibility: () => false });
    installDomMocks({ hitTarget: checkHidden });
    expect(isElementVisible(checkHidden)).toBe(false);

    // 3. Ancestor opacity: 0
    const zeroOpacityParent = makeMockEl({ style: { opacity: '0' } });
    const childUnderZeroOpacity = makeMockEl({ parent: zeroOpacityParent });
    installDomMocks({ hitTarget: childUnderZeroOpacity });
    expect(isElementVisible(childUnderZeroOpacity)).toBe(false);

    // 4. Ancestor clip-path: inset(50%)
    const clippedParent = makeMockEl({ style: { clipPath: 'inset(50%)' } });
    const childClipped = makeMockEl({ parent: clippedParent });
    installDomMocks({ hitTarget: childClipped });
    expect(isElementVisible(childClipped)).toBe(false);

    // 5. Ancestor overflow: hidden with 0x0 size
    const overflowZeroParent = makeMockEl({
      rect: { left: 100, top: 100, right: 100, bottom: 100, width: 0, height: 0 },
      style: { overflow: 'hidden' },
    });
    const childOverflowZero = makeMockEl({ parent: overflowZeroParent });
    installDomMocks({ hitTarget: childOverflowZero });
    expect(isElementVisible(childOverflowZero)).toBe(false);

    // 6. Occluded by another element at elementFromPoint
    const overlay = makeMockEl({});
    const occluded = makeMockEl({});
    installDomMocks({ hitTarget: overlay });
    expect(isElementVisible(occluded)).toBe(false);
  });

  it('rejects sr-only clip: rect(1px, 1px, 1px, 1px) & collapsed rects, and respects position:fixed containing blocks', () => {
    // sr-only clip: rect(1px, 1px, 1px, 1px)
    const srOnly = makeMockEl({ style: { clip: 'rect(1px, 1px, 1px, 1px)' } });
    installDomMocks({ hitTarget: srOnly });
    expect(isElementVisible(srOnly)).toBe(false);

    // 1x1 clip area at origin and 1px-slit clips (either dimension <= 1px)
    const onePxBox = makeMockEl({ style: { clip: 'rect(0px, 1px, 1px, 0px)' } });
    installDomMocks({ hitTarget: onePxBox });
    expect(isElementVisible(onePxBox)).toBe(false);

    const horizontalSlit = makeMockEl({ style: { clip: 'rect(0px, 200px, 1px, 0px)' } });
    installDomMocks({ hitTarget: horizontalSlit });
    expect(isElementVisible(horizontalSlit)).toBe(false);

    const verticalSlit = makeMockEl({ style: { clip: 'rect(0px, 1px, 200px, 0px)' } });
    installDomMocks({ hitTarget: verticalSlit });
    expect(isElementVisible(verticalSlit)).toBe(false);

    // Inverted rect (bottom <= top)
    const invertedRect = makeMockEl({ style: { clip: 'rect(10px, 100px, 5px, 0px)' } });
    installDomMocks({ hitTarget: invertedRect });
    expect(isElementVisible(invertedRect)).toBe(false);

    // Large valid clip rect stays visible
    const wideClip = makeMockEl({ style: { clip: 'rect(0px, 200px, 40px, 0px)' } });
    installDomMocks({ hitTarget: wideClip });
    expect(isElementVisible(wideClip)).toBe(true);

    // position: fixed inside 0x0 overflow:hidden ancestor WITHOUT containing block -> visible
    const plainOverflowParent = makeMockEl({
      rect: { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 },
      style: { overflow: 'hidden', transform: 'none', filter: 'none', perspective: 'none', contain: 'none' },
    });
    const fixedChild = makeMockEl({
      parent: plainOverflowParent,
      style: { position: 'fixed' },
    });
    installDomMocks({ hitTarget: fixedChild });
    expect(isElementVisible(fixedChild)).toBe(true);

    // position: fixed inside 0x0 overflow:hidden ancestor WITH containing block -> clipped (false)
    for (const cbStyle of [
      { transform: 'translateX(0px)' },
      { filter: 'blur(0px)' },
      { perspective: '500px' },
      { contain: 'layout' },
      { contain: 'paint' },
      { contain: 'strict' },
      { contain: 'content' },
    ]) {
      const cbOverflowParent = makeMockEl({
        rect: { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 },
        style: { overflow: 'hidden', ...cbStyle },
      });
      const clippedFixed = makeMockEl({
        parent: cbOverflowParent,
        style: { position: 'fixed' },
      });
      installDomMocks({ hitTarget: clippedFixed });
      expect(isElementVisible(clippedFixed)).toBe(false);
    }

    // position: fixed -> containing block ancestor -> outer 0x0 overflow:hidden -> clipped (false)
    const outerZero = makeMockEl({
      rect: { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 },
      style: { overflow: 'hidden' },
    });
    const innerTransform = makeMockEl({
      parent: outerZero,
      style: { transform: 'translateZ(0)', overflow: 'visible' },
    });
    const fixedInsideCbChain = makeMockEl({
      parent: innerTransform,
      style: { position: 'fixed' },
    });
    installDomMocks({ hitTarget: fixedInsideCbChain });
    expect(isElementVisible(fixedInsideCbChain)).toBe(false);
  });
});

// ============================================================================
// EXT-M05: uri-match HTTP downgrade block, localhost port parity & ReDoS guard
// ============================================================================

describe('EXT-M05 · Anti-downgrade URI matching, Host port parity & ReDoS protection', () => {
  it('blocks https:// item URIs from matching plaintext http:// pages', () => {
    expect(
      isUriMatch('http://bank.example.com/login', 'https://bank.example.com', UriMatchType.Domain)
    ).toBe(false);
    expect(
      isUriMatch('http://bank.example.com/login', 'https://bank.example.com', UriMatchType.Host)
    ).toBe(false);
    expect(
      isUriMatch('http://bank.example.com/login', 'https://bank.example.com', UriMatchType.StartsWith)
    ).toBe(false);
    // Explicit http:// item URI on http:// page still matches
    expect(
      isUriMatch('http://legacy.example.org/login', 'http://legacy.example.org', UriMatchType.Domain)
    ).toBe(true);
  });

  it('enforces Host port parity cleanly including localhost', () => {
    expect(
      isUriMatch('http://localhost:3000/login', 'http://localhost:3000/app', UriMatchType.Host)
    ).toBe(true);
    expect(
      isUriMatch('http://localhost:3000/login', 'http://localhost:8080/login', UriMatchType.Host)
    ).toBe(false);
    expect(
      isUriMatch('http://localhost:3000/login', 'http://localhost/login', UriMatchType.Host)
    ).toBe(false);
    expect(
      isUriMatch('http://localhost:80/login', 'http://localhost/login', UriMatchType.Host)
    ).toBe(true);
    expect(
      isUriMatch('https://app.example.com/a', 'http://app.example.com/a', UriMatchType.Host)
    ).toBe(false);
  });

  it('rejects oversized and nested-quantifier ReDoS patterns while permitting safe regexes', () => {
    expect(isSafeRegexPattern('^(a+)+$')).toBe(false);
    expect(isSafeRegexPattern('([a-zA-Z]+)*')).toBe(false);
    expect(isSafeRegexPattern('(a|a)+')).toBe(false);
    expect(isSafeRegexPattern('(.*a){2,}')).toBe(false);
    expect(isSafeRegexPattern('a'.repeat(257))).toBe(false);
    // Polynomial ReDoS: consecutive/adjacent unbounded or overlapping quantifiers & high quantifier count
    expect(isSafeRegexPattern('^.*.*.*.*.*.*.*.*.*.*!$')).toBe(false);
    expect(isSafeRegexPattern('^a+a+a+a+a+a+a+a+a+a+!$')).toBe(false);
    expect(isSafeRegexPattern('^.*.*!$')).toBe(false);
    expect(isSafeRegexPattern('^.+.+!$')).toBe(false);
    expect(isSafeRegexPattern('^a+a+!$')).toBe(false);
    expect(isSafeRegexPattern('^a+b*a+!$')).toBe(false);
    expect(isSafeRegexPattern('^(a+)(a+)$')).toBe(false);
    expect(isSafeRegexPattern('^a?b?c?d?e?f?$')).toBe(false);
    // Separator-interleaved polynomial ReDoS (quantifier matches the separator)
    expect(isSafeRegexPattern('^.*a.*a.*a.*a.*!$')).toBe(false);
    expect(isSafeRegexPattern('^[a-z]+a[a-z]+a[a-z]+a[a-z]+a[a-z]+!$')).toBe(false);
    expect(isSafeRegexPattern('^.{0,100}a.{0,100}a.{0,100}a.{0,100}a.{0,100}!$')).toBe(false);
    // Hex/Unicode escape bypasses & backreferences
    expect(isSafeRegexPattern('^\\x61+a\\x61+a\\x61+a\\x61+a\\x61+!$')).toBe(false);
    expect(isSafeRegexPattern('^\\u0061+a\\u0061+a\\u0061+a\\u0061+a\\u0061+!$')).toBe(false);
    expect(isSafeRegexPattern('^\\u{61}+a\\u{61}+a\\u{61}+a\\u{61}+a\\u{61}+!$')).toBe(false);
    expect(isSafeRegexPattern('^[\\x61-\\x7a]+a[\\x61-\\x7a]+a[\\x61-\\x7a]+!$')).toBe(false);
    expect(isSafeRegexPattern('^(a)\\1+$')).toBe(false);
    expect(isSafeRegexPattern('^(?<x>a)\\k<x>+$')).toBe(false);
    expect(isSafeRegexPattern('^https://example\\.com/[^\\x2f]+/[^\\x2f]+/login$')).toBe(true);

    expect(
      isUriMatch(
        'https://example.com/' + 'a'.repeat(160),
        '^.*a.*a.*a.*a.*!$',
        UriMatchType.RegularExpression
      )
    ).toBe(false);
    expect(
      isUriMatch(
        'https://example.com/' + 'a'.repeat(25),
        '^.*.*.*.*.*.*.*.*.*.*!$',
        UriMatchType.RegularExpression
      )
    ).toBe(false);
    expect(
      isUriMatch(
        'https://example.com/' + 'a'.repeat(30) + '!',
        '^(a+)+$',
        UriMatchType.RegularExpression
      )
    ).toBe(false);
    expect(isSafeRegexPattern('^https://(app|auth)\\.example\\.com/login$')).toBe(true);
    expect(isSafeRegexPattern('^https?://(www\\.)?example\\.com/.*$')).toBe(true);
    expect(isSafeRegexPattern('^https://(?:app|auth)\\.example\\.com/\\d+$')).toBe(true);
    expect(isSafeRegexPattern('^https://example\\.com/[^/]+/[^/]+/login$')).toBe(true);
    expect(
      isUriMatch(
        'https://example.com/org/team/login',
        '^https://example\\.com/[^/]+/[^/]+/login$',
        UriMatchType.RegularExpression
      )
    ).toBe(true);
    expect(
      isUriMatch(
        'https://app.example.com/login',
        '^https://(app|auth)\\.example\\.com/login$',
        UriMatchType.RegularExpression
      )
    ).toBe(true);
    expect(
      isUriMatch(
        'https://corp.example.com/regex/42',
        '^https://corp\\.example\\.com/regex/\\d+$',
        UriMatchType.RegularExpression
      )
    ).toBe(true);
  });
});

// ============================================================================
// EXT-M06: CONTENT_PASSKEY_UNLOCK_DESKTOP & autoLockMinutes === -1 enforcement
// ============================================================================

describe('EXT-M06 · CONTENT_PASSKEY_UNLOCK_DESKTOP hardening & autoLockMinutes=-1 fallback', () => {
  it('enforces syncWithDesktop, rejects silent account mismatch, and schedules fallback alarm for autoLockMinutes=-1', async () => {
    vi.resetModules();
    const accA = await createV1Fixture({
      email: 'alice@example.com',
      password: 'PasswordA!1',
      server: { preset: 'us' },
    });
    accA.sync.profile.privateKey = await encryptBytes(new Uint8Array([1, 2, 3, 4]), accA.userKey);
    const accB = await createV1Fixture({
      email: 'bob@example.com',
      password: 'PasswordB!2',
      server: { preset: 'eu' },
    });

    let desktopEmail = 'bob@example.com';
    let desktopServer: ServerConfig = { preset: 'eu' };
    const { localStore, nativeCalls, alarmsCreated } = installMockChromeEnv({
      nativeHandler: (msg) => {
        if (msg.action === 'unlock_biometric') {
          return {
            ok: true,
            data: {
              email: desktopEmail,
              server: desktopServer,
              unlocked: true,
              userKeyB64: toBase64(accA.userKey.raw),
            },
          };
        }
        return { ok: true, data: {} };
      },
    });

    localStore.set('aw_account', accA.account);
    localStore.set('aw_protected_key', accA.protectedKey);
    localStore.set('aw_encrypted_sync', accA.sync);
    localStore.set('aw_tokens', accA.tokens);
    localStore.set('aw_account_profiles', {
      'us::alice@example.com': {
        id: 'us::alice@example.com',
        account: accA.account,
        tokens: accA.tokens,
        protectedKey: accA.protectedKey,
        encryptedSync: accA.sync,
      },
      'eu::bob@example.com': {
        id: 'eu::bob@example.com',
        account: accB.account,
        tokens: accB.tokens,
        protectedKey: accB.protectedKey,
        encryptedSync: accB.sync,
      },
    });
    localStore.set('aw_settings', { syncWithDesktop: false, autoLockMinutes: -1 });

    const sw = await import('../src/background/service-worker');
    const validSender = {
      id: chrome.runtime.id,
      frameId: 0,
      url: 'https://github.com/login',
      tab: { id: 1, url: 'https://github.com/login' },
    } as unknown as chrome.runtime.MessageSender;

    // 1. syncWithDesktop: false MUST reject without calling native host
    const disabledRes = await sw.handleMessage(
      { type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' },
      validSender
    );
    expect(disabledRes.ok).toBe(false);
    expect(nativeCalls).toHaveLength(0);

    // 2. Enable syncWithDesktop, desktop returns bob@eu while active is alice@us -> MUST reject mismatch without switching!
    await sw.engine.updateSettings({ syncWithDesktop: true, autoLockMinutes: -1 });
    const mismatchRes = await sw.handleMessage(
      { type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' },
      validSender
    );
    expect(mismatchRes.ok).toBe(false);
    expect((await sw.engine.getState(false)).account?.email).toBe('alice@example.com');
    expect((await sw.engine.getState(false)).status).toBe('locked');

    // 3. Matching desktop account unlocks AND schedules fallback AUTO_LOCK_ALARM for autoLockMinutes=-1
    desktopEmail = 'alice@example.com';
    desktopServer = { preset: 'us' };
    alarmsCreated.length = 0;
    const okRes = await sw.handleMessage(
      { type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' },
      validSender
    );
    expect(okRes).toEqual({ ok: true, data: { unlocked: true } });
    expect((await sw.engine.getState(false)).status).toBe('unlocked');
    expect(alarmsCreated.some((a) => a.name === sw.AUTO_LOCK_ALARM)).toBe(true);

    // 4. When fallback alarm fires with no popup port & elapsed >= 1m, autoLockMinutes=-1 MUST lock!
    const { sessionStore } = await Promise.resolve({
      sessionStore: (chrome.storage.session as unknown as { set: (o: Record<string, unknown>) => Promise<void> }),
    });
    await sessionStore.set({ aw_last_user_activity_at: Date.now() - 120_000 });
    await sw.handleAutoLockAlarm();
    expect((await sw.engine.getState(false)).status).toBe('locked');
  });
});

// ============================================================================
// EXT-M07: Inline 20-char generator & content script clipboard clear notification
// ============================================================================

describe('EXT-M07 · Content inline password generator (20 chars + symbols) & clipboard clear notify', () => {
  it('generates 20-char strong password with symbols and notifies background with CONTENT_COPY_SECRET on password/TOTP copy', async () => {
    vi.resetModules();

    const docListeners = new Map<string, Array<(ev: unknown) => void>>();
    const appendedHosts: Array<{ shadow: { querySelector: (s: string) => unknown; querySelectorAll: (s: string) => unknown[] } }> = [];
    const sentMessages: Array<{ type: string; payload?: unknown }> = [];
    const copiedTexts: string[] = [];

    const mockInput = {
      type: 'password',
      name: 'new_password',
      id: 'new_password',
      placeholder: 'New Password',
      disabled: false,
      readOnly: false,
      value: '',
      maxLength: -1,
      form: null,
      getAttribute: () => 'new-password',
      getBoundingClientRect: () => ({ left: 50, top: 50, right: 250, bottom: 86, width: 200, height: 36 }),
      focus: vi.fn(),
      dispatchEvent: vi.fn(),
      contains: () => false,
      getRootNode: () => document,
    };

    const makeMockEl = (tag: string): Record<string, unknown> => {
      const listenersMap = new Map<string, Array<(e: unknown) => void>>();
      const el: Record<string, unknown> = {
        tagName: tag.toUpperCase(),
        style: {},
        className: '',
        innerHTML: '',
        children: [] as unknown[],
        appendChild: vi.fn((child: unknown) => {
          (el.children as unknown[]).push(child);
          return child;
        }),
        remove: vi.fn(),
        addEventListener: vi.fn((type: string, fn: (e: unknown) => void) => {
          const list = listenersMap.get(type) ?? [];
          list.push(fn);
          listenersMap.set(type, list);
        }),
        __trigger: (type: string, ev: unknown) => {
          for (const fn of listenersMap.get(type) ?? []) fn(ev);
        },
        querySelector: vi.fn(() => null),
        querySelectorAll: vi.fn(() => []),
        attachShadow: vi.fn(() => {
          const shadowChildren: Array<Record<string, unknown>> = [];
          const shadow = {
            innerHTML: '',
            appendChild: vi.fn((c: Record<string, unknown>) => {
              shadowChildren.push(c);
              return c;
            }),
            querySelector: vi.fn(() => null),
            querySelectorAll: vi.fn(() => []),
            __children: shadowChildren,
          };
          appendedHosts.push({ shadow });
          return shadow;
        }),
      };
      return el;
    };

    const mockWindow = {
      location: { origin: 'https://signup.example.com', hostname: 'signup.example.com', pathname: '/signup', hash: '', href: 'https://signup.example.com/signup' },
      scrollX: 0,
      scrollY: 0,
      innerWidth: 1280,
      innerHeight: 800,
      matchMedia: () => ({ matches: false }),
      getComputedStyle: () => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
        clipPath: 'none',
        clip: 'auto',
        overflow: 'visible',
        overflowX: 'visible',
        overflowY: 'visible',
      }),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      postMessage: vi.fn(),
    };

    const runtimeListeners: Array<(msg: unknown, sender: unknown, sendResponse: (r: unknown) => void) => boolean> = [];

    vi.stubGlobal('window', mockWindow);
    vi.stubGlobal('HTMLInputElement', function MockHTMLInput() {});
    Object.setPrototypeOf(mockInput, (globalThis.HTMLInputElement as unknown as { prototype: object }).prototype);
    vi.stubGlobal('HTMLFormElement', function MockHTMLForm() {});
    vi.stubGlobal('Event', class MockEvent { constructor(public type: string) {} });
    vi.stubGlobal('navigator', {
      clipboard: {
        writeText: vi.fn(async (t: string) => {
          copiedTexts.push(t);
        }),
      },
    });
    vi.stubGlobal('document', {
      readyState: 'complete',
      title: 'Signup',
      documentElement: {
        clientWidth: 1280,
        clientHeight: 800,
        appendChild: vi.fn(),
      },
      createElement: vi.fn((tag: string) => makeMockEl(tag)),
      querySelectorAll: vi.fn(() => [mockInput]),
      elementFromPoint: vi.fn(() => mockInput),
      addEventListener: vi.fn((type: string, fn: (ev: unknown) => void) => {
        const list = docListeners.get(type) ?? [];
        list.push(fn);
        docListeners.set(type, list);
      }),
    });
    vi.stubGlobal('chrome', {
      runtime: {
        id: 'test-ext',
        lastError: null,
        sendMessage: vi.fn((msg: { type: string; payload?: unknown }, cb: (r: unknown) => void) => {
          sentMessages.push(msg);
          if (msg.type === 'CONTENT_GET_MATCHES') {
            cb({ ok: true, data: { status: 'unlocked', inlineAutofill: true, saveLoginPrompt: true, matches: [] } });
            return;
          }
          cb({ ok: true, data: true });
        }),
        onMessage: {
          addListener: vi.fn((fn) => {
            runtimeListeners.push(fn);
          }),
        },
      },
    });

    await import('../src/content/autofill');

    // Focus password input -> shows trigger button -> mousedown opens popover with 20-char gen button
    for (const fn of docListeners.get('focusin') ?? []) {
      await fn({ target: mockInput });
    }
    const triggerShadow = appendedHosts[0]?.shadow as unknown as { __children: Array<{ __trigger: (t: string, e: unknown) => void }> };
    expect(triggerShadow).toBeDefined();
    triggerShadow.__children[0].__trigger('mousedown', { preventDefault: vi.fn(), stopPropagation: vi.fn() });

    await vi.waitFor(() => {
      expect(appendedHosts.length).toBeGreaterThanOrEqual(2);
    });
    const popoverShadow = appendedHosts[1].shadow as unknown as { __children: Array<{ children: Array<{ className: string; __trigger: (t: string, e: unknown) => void }> }> };
    const card = popoverShadow.__children[1];
    const genBtn = card.children.find((c) => c.className === 'gen-row');
    expect(genBtn).toBeDefined();

    genBtn!.__trigger('mousedown', { preventDefault: vi.fn(), stopPropagation: vi.fn() });
    expect(copiedTexts).toHaveLength(1);
    expect(copiedTexts[0]).toHaveLength(20);
    expect(copiedTexts[0]).toMatch(/[!@#$%^&*]/);
    expect(sentMessages.some((m) => m.type === 'CONTENT_COPY_SECRET')).toBe(true);

    // Also verify TOTP copy in PERFORM_AUTOFILL notifies CONTENT_COPY_SECRET
    sentMessages.length = 0;
    const sendResponse = vi.fn();
    runtimeListeners[0](
      {
        type: 'PERFORM_AUTOFILL',
        payload: { name: 'GitHub', username: 'octo', password: 'pw', totp: '123456' },
      },
      {},
      sendResponse
    );
    expect(copiedTexts).toContain('123456');
    expect(sentMessages.some((m) => m.type === 'CONTENT_COPY_SECRET')).toBe(true);
  });
});

// ============================================================================
// EXT-L01: Unified isValidContentSender across all content-script handlers
// ============================================================================

describe('EXT-L01 · Unified isValidContentSender & hardened all_frames autofill sender checks', () => {
  it('blocks non-top-frame on passkey handlers and blocks spoofed/mismatched/opaque senders on all content handlers', async () => {
    vi.resetModules();
    installMockChromeEnv();
    const sw = await import('../src/background/service-worker');
    await sw.engine.startDemo();

    const topFrameOnlyMessages = [
      { type: 'CONTENT_PASSKEY_QUERY', payload: { rpId: 'github.com', allowCredentialIds: [] } },
      {
        type: 'CONTENT_PASSKEY_SIGN',
        payload: {
          itemId: 'demo-github',
          credentialId: 'c1',
          rpId: 'github.com',
          challengeB64Url: 'AQID',
          origin: 'https://github.com',
        },
      },
      { type: 'CONTENT_PASSKEY_CREATE_QUERY', payload: { rpId: 'github.com', excludeCredentialIds: [] } },
      {
        type: 'CONTENT_PASSKEY_CREATE_SAVE',
        payload: {
          rpId: 'github.com',
          rpName: 'GitHub',
          userIdB64Url: 'AQID',
          userName: 'alex',
          userDisplayName: 'Alex',
          challengeB64Url: 'AQID',
          origin: 'https://github.com',
        },
      },
      { type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' },
    ] as const;

    const autofillFrameMessages = [
      { type: 'CONTENT_GET_MATCHES' },
      { type: 'CONTENT_REQUEST_FILL', payload: { itemId: 'demo-github' } },
      { type: 'CONTENT_OPEN_POPUP' },
      { type: 'CONTENT_COPY_SECRET' },
    ] as const;

    const universalBadSenders = [
      // Wrong extension ID
      {
        id: 'other-extension-id',
        frameId: 0,
        url: 'https://github.com/login',
        tab: { id: 1, url: 'https://github.com/login' },
      },
      // Mismatched top-frame sender.url vs sender.tab.url
      {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://evil.example/iframe',
        tab: { id: 1, url: 'https://github.com/login' },
      },
      // Missing tab.url
      {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://github.com/login',
      },
      // Opaque sandboxed subframe
      {
        id: chrome.runtime.id,
        frameId: 2,
        origin: 'null',
        url: 'https://github.com/login',
        tab: { id: 1, url: 'https://github.com/login' },
      },
      // Non-HTTPS / data: subframe
      {
        id: chrome.runtime.id,
        frameId: 2,
        url: 'about:blank',
        tab: { id: 1, url: 'https://github.com/login' },
      },
    ];

    // Passkey messages strictly reject ANY subframe (frameId !== 0) as well as universal bad senders
    const subframeSender = {
      id: chrome.runtime.id,
      frameId: 1,
      url: 'https://github.com/login',
      tab: { id: 1, url: 'https://github.com/login' },
    };
    for (const msg of topFrameOnlyMessages) {
      for (const badSender of [subframeSender, ...universalBadSenders]) {
        const res = await sw.handleMessage(
          msg as never,
          badSender as unknown as chrome.runtime.MessageSender
        );
        expect(res.ok).toBe(false);
      }
    }

    // Autofill messages reject all universal bad senders
    for (const msg of autofillFrameMessages) {
      for (const badSender of universalBadSenders) {
        const res = await sw.handleMessage(
          msg as never,
          badSender as unknown as chrome.runtime.MessageSender
        );
        expect(res.ok).toBe(false);
      }
    }

    // Cross-site subframe embedded on github.com MUST NEVER receive github.com matches or credentials!
    const crossSiteIframeSender = {
      id: chrome.runtime.id,
      frameId: 3,
      url: 'https://evil.example/ad-frame',
      tab: { id: 1, url: 'https://github.com/login' },
    } as unknown as chrome.runtime.MessageSender;

    const evilMatches = await sw.handleMessage({ type: 'CONTENT_GET_MATCHES' }, crossSiteIframeSender);
    expect(evilMatches.ok).toBe(true);
    if (evilMatches.ok) {
      expect((evilMatches.data as { matches: unknown[] }).matches).toEqual([]);
    }
    const evilFill = await sw.handleMessage(
      { type: 'CONTENT_REQUEST_FILL', payload: { itemId: 'demo-github' } },
      crossSiteIframeSender
    );
    expect(evilFill.ok).toBe(false);

    // Legitimate same-domain login subframe (e.g., signin.github.com / passport iframe) matches its own URL
    const legitSubframeRes = await sw.handleMessage(
      { type: 'CONTENT_GET_MATCHES' },
      {
        id: chrome.runtime.id,
        frameId: 1,
        url: 'https://github.com/login',
        tab: { id: 1, url: 'https://docs.github.com/' },
      } as unknown as chrome.runtime.MessageSender
    );
    expect(legitSubframeRes.ok).toBe(true);
    if (legitSubframeRes.ok) {
      expect((legitSubframeRes.data as { matches: Array<{ id: string }> }).matches.length).toBeGreaterThan(0);
    }

    // Valid top-frame sender succeeds on CONTENT_GET_MATCHES (including same-origin SPA pushState path/query changes)
    const validRes = await sw.handleMessage(
      { type: 'CONTENT_GET_MATCHES' },
      {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://github.com/login',
        tab: { id: 1, url: 'https://github.com/login' },
      } as unknown as chrome.runtime.MessageSender
    );
    expect(validRes.ok).toBe(true);

    const spaPasskeyRes = await sw.handleMessage(
      { type: 'CONTENT_PASSKEY_QUERY', payload: { rpId: 'google.com', allowCredentialIds: [] } },
      {
        id: chrome.runtime.id,
        frameId: 0,
        url: 'https://accounts.google.com/v3/signin/identifier',
        tab: { id: 1, url: 'https://accounts.google.com/v3/signin/challenge/pk?TL=abc' },
      } as unknown as chrome.runtime.MessageSender
    );
    expect(spaPasskeyRes.ok).toBe(true);
  });
});

// ============================================================================
// EXT-L02: KeyRing.userKey is null for V2 org sessions & V1 helpers fail closed
// ============================================================================

describe('EXT-L02 · KeyRing.userKey=null on V2 org sessions and fail-closed V1 guard', () => {
  it('sets keyRing.userKey to null in V2 decryptVault and fails closed on V1 personal encryption/decryption', async () => {
    const orgKey = generateSymmetricKey();
    const keyRing = { userKey: null, orgKeys: new Map([['org-1', orgKey]]) };

    // Personal cipher decrypt fails closed (returns null) when userKey is null
    const personalDec = await decryptCipher(
      {
        id: 'c-personal',
        organizationId: null,
        type: CipherType.Login,
        name: '2.iv|ct|mac',
        favorite: false,
      },
      keyRing
    );
    expect(personalDec).toBeNull();

    // V1 personal encryptCipherRequest fails closed instead of using all-zero key!
    await expect(
      encryptCipherRequest(
        {
          organizationId: null,
          folderId: null,
          type: CipherType.SecureNote,
          name: 'Should Fail',
          notes: 'secret',
          favorite: false,
          reprompt: 0,
          fields: [],
        },
        keyRing
      )
    ).rejects.toThrow(/缺少 V1 用户主密钥/);

    // Missing org key also fails closed
    await expect(
      encryptCipherRequest(
        {
          organizationId: 'org-missing',
          folderId: null,
          type: CipherType.SecureNote,
          name: 'Should Fail Org',
          notes: 'secret',
          favorite: false,
          reprompt: 0,
          fields: [],
        },
        keyRing
      )
    ).rejects.toThrow(/未找到目标组织的加密密钥/);
  });
});

// ============================================================================
// EXT-L03: v2-crypto unpadBytes, CBOR duplicate/proto keys, DataEnvelope namespaces
// ============================================================================

describe('EXT-L03 · V2 unpadBytes, CBOR duplicate/prototype keys & DataEnvelope namespace checks', () => {
  it('validates all padding bytes in unpadBytes', () => {
    expect(Array.from(unpadBytes(new Uint8Array([10, 20, 2, 2])))).toEqual([10, 20]);
    expect(() => unpadBytes(new Uint8Array([10, 20, 99, 2]))).toThrow(/Invalid padding/);
    expect(() => unpadBytes(new Uint8Array([10, 3, 3, 3, 4]))).toThrow(/Invalid padding/);
  });

  it('rejects duplicate CBOR map keys and __proto__/constructor/prototype keys in cborToPlain', () => {
    // Hand-craft CBOR map of 2 entries with duplicate key `1`: A2 01 01 01 02
    const dupIntMap = new Uint8Array([0xa2, 0x01, 0x01, 0x01, 0x02]);
    expect(() => cborDecode(dupIntMap)).toThrow(/Duplicate CBOR map key/);

    // Indefinite map with duplicate string key "a": BF 61 61 01 61 61 02 FF
    const dupIndefMap = new Uint8Array([0xbf, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02, 0xff]);
    expect(() => cborDecode(dupIndefMap)).toThrow(/Duplicate CBOR map key/);

    for (const badKey of ['__proto__', 'constructor', 'prototype']) {
      const m = new Map<string, unknown>([[badKey, { polluted: true }]]);
      expect(() => cborToPlain(cborDecode(cborEncode(m as never)))).toThrow(
        /Forbidden CBOR object key/
      );
    }

    // Distinct CBOR keys `1` (uint) and `"1"` (tstr) decode fine, but collide in cborToPlain
    const intAndStrMap = new Uint8Array([0xa2, 0x01, 0x0a, 0x61, 0x31, 0x14]);
    const decoded = cborDecode(intAndStrMap);
    expect(decoded).toBeInstanceOf(Map);
    expect((decoded as Map<unknown, unknown>).size).toBe(2);
    expect(() => cborToPlain(decoded)).toThrow(/Duplicate CBOR object key/);
  });

  it('enforces HDR_SAFE_OBJECT_NAMESPACE and HDR_SAFE_CONTENT_NAMESPACE in openCipherContentWithKey', async () => {
    const userKey: V2SymmetricKey = {
      alg: -70010,
      keyId: new Uint8Array(16).fill(1),
      keyBytes: new Uint8Array(32).fill(0x33),
      keyOps: [3, 4, 5, 6],
    };
    const session = new V2Session(userKey);
    const sealed = await session.sealCipherContent({
      name: 'Valid V2',
      notes: null,
      typeData: { type: 'secureNote', secureNoteType: 0 },
      fields: [],
      extra: {},
    });

    const parsed = JSON.parse(sealed.data) as {
      format_version: number;
      wrapped_cek: string;
      envelope: string;
    };
    // Craft an envelope with MISSING namespace headers using the same CEK
    const itemKey = await session.unwrapItemKey(sealed.key);
    expect('alg' in itemKey).toBe(true);

    // Tamper envelope: re-seal inner blob with a new CEK omitting namespace headers
    const cek: V2SymmetricKey = {
      alg: 3,
      keyId: new Uint8Array(16).fill(2),
      keyBytes: new Uint8Array(32).fill(0x44),
      keyOps: [3, 4],
    };
    const wrappedCekProt = cborEncode(
      new Map<number, unknown>([
        [1, -70010],
        [4, (itemKey as V2SymmetricKey).keyId],
        [3, 101],
      ]) as never
    );
    const cekAad = cborEncode(['Encrypt0', wrappedCekProt, new Uint8Array(0)]);
    const cekNonce = new Uint8Array(24).fill(7);
    const wrappedCekCt = await xaes256GcmEncrypt(
      (itemKey as V2SymmetricKey).keyBytes,
      cekNonce,
      encodeSymmetricCoseKey(cek),
      cekAad
    );
    const wrappedCek = `7.${toBase64(
      cborEncode([wrappedCekProt, new Map([[5, cekNonce]]), wrappedCekCt])
    )}`;

    const envProtNoNs = cborEncode(
      new Map<number, unknown>([
        [1, 3],
        [4, cek.keyId],
        [3, 'application/x.bitwarden.cbor-padded'],
      ]) as never
    );
    const envAad = cborEncode(['Encrypt0', envProtNoNs, new Uint8Array(0)]);
    const envNonce = new Uint8Array(12).fill(9);
    const cborPayload = cborEncode({
      version: '1',
      content: { name: 'NoNs', notes: null, typeData: { type: 'secureNote' }, fields: [] },
    });
    const padded = new Uint8Array(cborPayload.length + 1);
    padded.set(cborPayload, 0);
    padded[padded.length - 1] = 1;
    const gcmKey = await crypto.subtle.importKey('raw', cek.keyBytes as BufferSource, { name: 'AES-GCM' }, false, ['encrypt']);
    const envCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: envNonce, additionalData: envAad as BufferSource },
        gcmKey,
        padded
      )
    );
    const envelopeNoNs = toBase64(
      cborEncode([envProtNoNs, new Map([[5, envNonce]]), envCt])
    );

    await expect(
      session.openCipherContent({
        id: 'missing-ns',
        type: CipherType.SecureNote,
        key: sealed.key,
        data: JSON.stringify({
          format_version: 1,
          wrapped_cek: wrappedCek,
          envelope: envelopeNoNs,
        }),
      })
    ).rejects.toThrow(/Invalid DataEnvelope (object|content) namespace/);
    void parsed;
  });
});

// ============================================================================
// EXT-L04: TemplatePanels safe URL check & rel=noopener noreferrer
// ============================================================================

describe('EXT-L04 · TemplatePanels URL sanitization blocks javascript: URIs', () => {
  it('validates ^https?: via new URL and omits unsafe anchor hrefs during render', () => {
    expect(sanitizeSafeHttpUrl('https://api.example.com/v1')).toBe('https://api.example.com/v1');
    expect(sanitizeSafeHttpUrl('http://192.168.1.1')).toBe('http://192.168.1.1/');
    expect(sanitizeSafeHttpUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeSafeHttpUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(sanitizeSafeHttpUrl('vbscript:msgbox(1)')).toBeNull();

    const item: VaultItem = {
      id: 'tpl-1',
      organizationId: null,
      folderId: null,
      type: CipherType.SecureNote,
      name: 'API Key',
      notes: '',
      favorite: false,
      reprompt: 0,
      fields: [
        { name: 'aw:template', value: 'api_key', type: FieldType.Text },
        { name: 'Endpoint', value: 'javascript:alert(document.cookie)', type: FieldType.Text },
        { name: 'Secret Key', value: 'sk-test-1234', type: FieldType.Hidden },
      ],
      edit: true,
      viewPassword: true,
    };

    const html = renderToStaticMarkup(
      React.createElement(
        ExtensionI18nProvider,
        { languagePref: 'en', children: null },
        React.createElement(ExtTemplateDetailSection, {
          item,
          spec: {
            id: 'api_key',
            nameZh: 'API 密钥',
            nameEn: 'API Credential',
            icon: 'key',
            accent: '#2563eb',
            fields: [
              { name: 'Endpoint', labelZh: 'API 地址', labelEn: 'Endpoint URL', fieldType: 0, kind: 'url' },
              { name: 'Secret Key', labelZh: 'Secret', labelEn: 'Secret', fieldType: 1 },
            ],
          },
          onCopy: () => {},
        })
      )
    );
    expect(html).not.toContain('href="javascript:');
    expect(html).not.toContain('sk-test-1234');
  });
});

// ============================================================================
// EXT-L05: BrandIcon favicon host filtering, referrerPolicy & accent sanitization
// ============================================================================

describe('EXT-L05 · BrandIcon blocks internal/RFC1918/onion/regex favicons & sets no-referrer', () => {
  it('filters private IPs, internal TLDs, and RegularExpression URIs, sets no-referrer, and sanitizes accent', () => {
    for (const blocked of [
      'https://10.0.0.1/login',
      'https://172.16.5.4/admin',
      'https://192.168.1.1/',
      'https://100.64.0.10/',
      'http://127.0.0.1:8080/',
      'https://169.254.169.254/latest',
      'https://[::1]/',
      'https://nas.local/',
      'https://jira.internal/',
      'https://router.lan/',
      'https://sso.corp/',
      'https://media.home/',
      'https://1.168.192.in-addr.arpa/',
      'https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/',
    ]) {
      expect(extractSafeFaviconHost(blocked, UriMatchType.Domain)).toBeNull();
    }
    expect(
      extractSafeFaviconHost('^https://secret-internal\\.corp/.*$', UriMatchType.RegularExpression)
    ).toBeNull();
    expect(extractSafeFaviconHost('https://www.github.com/login', UriMatchType.Domain)).toBe(
      'github.com'
    );

    expect(sanitizeAccentColor('#2563eb')).toBe('#2563eb');
    expect(sanitizeAccentColor('red; background-image: url(https://evil.com)')).toBe('#6366f1');

    const item: VaultItem = {
      id: 'login-pub',
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: 'GitHub',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'alice',
        password: 'pw',
        totp: '',
        uris: [{ uri: 'https://github.com/login', match: UriMatchType.Domain }],
      },
      fields: [],
      edit: true,
      viewPassword: true,
    };
    const pubHtml = renderToStaticMarkup(
      React.createElement(ItemAvatar, {
        item,
        iconBaseUrl: 'https://icons.bitwarden.net',
        showFavicons: true,
      })
    );
    expect(pubHtml).toContain('referrerPolicy="no-referrer"');
    expect(pubHtml).toContain('https://icons.bitwarden.net/github.com/icon.png');

    const internalItem: VaultItem = {
      ...item,
      id: 'login-int',
      login: {
        ...item.login!,
        uris: [{ uri: 'https://192.168.1.1/login', match: UriMatchType.Host }],
      },
    };
    const intHtml = renderToStaticMarkup(
      React.createElement(ItemAvatar, {
        item: internalItem,
        iconBaseUrl: 'https://icons.bitwarden.net',
        showFavicons: true,
      })
    );
    expect(intHtml).not.toContain('<img');
  });
});

// ============================================================================
// EXT-I01: Clipboard deadline persistence, collections reprompt, UNCONFIRMED_OPS redaction, KDF & RSA bounds
// ============================================================================

describe('EXT-I01 · Clipboard deadline persistence, reprompt collection guard, KDF bounds & Type 0/5/6 rejection', () => {
  it('persists clipboard clear deadline in session storage across restart and clears on lock', async () => {
    vi.resetModules();
    const { sessionStore, alarmsCreated, runtimeMessages } = installMockChromeEnv();
    const sw1 = await import('../src/background/service-worker');
    await sw1.engine.startDemo();

    await sw1.scheduleClipboardClear(30);
    const storedDeadline = sessionStore.get(sw1.CLIPBOARD_CLEAR_DEADLINE_KEY);
    expect(typeof storedDeadline).toBe('number');
    expect(alarmsCreated.some((a) => a.name === 'asterwarden_clipboard_clear')).toBe(true);

    // Simulate SW restart: fresh module instance sees persisted session deadline & clears on LOCK
    vi.resetModules();
    const sw2 = await import('../src/background/service-worker');
    expect(await sw2.hasPendingClipboardClear()).toBe(true);

    await sw2.handleMessage(
      { type: 'LOCK' },
      { id: chrome.runtime.id } as chrome.runtime.MessageSender
    );
    await vi.waitFor(() => {
      expect(runtimeMessages.some((m) => m.type === 'OFFSCREEN_CLEAR_CLIPBOARD')).toBe(true);
    });
    expect(sessionStore.get(sw2.CLIPBOARD_CLEAR_DEADLINE_KEY)).toBeUndefined();
  });

  it('enforces requireItemRepromptAuthorized in updateItemCollections and redacts reprompt=1 names in UNCONFIRMED_OPS', async () => {
    const { adapter, local } = createMemoryStorage();
    const fix = await createV1Fixture({
      email: 'i01@example.com',
      password: 'MasterPassword!1',
      ciphers: [
        {
          id: 'rep-item-1',
          organizationId: null,
          folderId: null,
          collectionIds: ['col-1'],
          type: CipherType.Login,
          name: 'TopSecretProductionDB',
          notes: '',
          favorite: false,
          reprompt: 1,
          revisionDate: '2026-07-01T00:00:00.000Z',
          login: { username: 'admin', password: 'pw', totp: '', uris: [] },
          fields: [],
        },
      ],
    });
    local.set('aw_account', fix.account);
    local.set('aw_protected_key', fix.protectedKey);
    local.set('aw_encrypted_sync', fix.sync);
    local.set('aw_tokens', fix.tokens);

    let apiCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'POST' && url.endsWith('/ciphers')) {
        apiCalls++;
        return new Response('server error', { status: 500 });
      }
      if (url.includes('/collections')) {
        apiCalls++;
        return Response.json({});
      }
      return Response.json(fix.sync);
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const engine = new VaultEngine(adapter);
      await engine.unlock('MasterPassword!1');

      // updateItemCollections on reprompt=1 item MUST fail without authorization
      await expect(engine.updateItemCollections('rep-item-1', ['col-2'])).rejects.toThrow(
        /REPROMPT_REQUIRED/
      );
      expect(apiCalls).toBe(0);

      // Authorize reprompt -> updateItemCollections succeeds
      await engine.authorizeItemReprompt('rep-item-1', 'MasterPassword!1');
      await engine.updateItemCollections('rep-item-1', ['col-2']);
      expect(apiCalls).toBe(1);

      // Failed create of reprompt=1 item redacts name in KEYS.UNCONFIRMED_OPS
      await expect(
        engine.saveItem({
          organizationId: null,
          folderId: null,
          type: CipherType.SecureNote,
          name: 'SecretSeedPhraseTitle',
          notes: 'secret',
          favorite: false,
          reprompt: 1,
          fields: [],
        })
      ).rejects.toThrow(/WRITE_UNCONFIRMED/);

      const rawOps = local.get('aw_unconfirmed_ops') as Array<{ name: string }>;
      expect(rawOps).toHaveLength(1);
      expect(rawOps[0].name).toBe('[Protected Item]');
      expect(JSON.stringify(rawOps)).not.toContain('SecretSeedPhraseTitle');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('enforces KDF bounds and rejects Type 0 key unwrap & Type 5/6 RSA decryption', async () => {
    // 1. KDF bounds
    await expect(
      makeMasterKey('pw', 'a@b.c', { kdf: KdfType.PBKDF2_SHA256, kdfIterations: 4999 })
    ).rejects.toThrow(/PBKDF2/);
    await expect(
      makeMasterKey('pw', 'a@b.c', { kdf: KdfType.PBKDF2_SHA256, kdfIterations: 2_000_001 })
    ).rejects.toThrow(/PBKDF2/);
    await expect(
      makeMasterKey('pw', 'a@b.c', {
        kdf: KdfType.Argon2id,
        kdfMemory: 14,
        kdfIterations: 3,
        kdfParallelism: 4,
      })
    ).rejects.toThrow(/Argon2id memory/);
    await expect(
      makeMasterKey('pw', 'a@b.c', {
        kdf: KdfType.Argon2id,
        kdfMemory: 1025,
        kdfIterations: 3,
        kdfParallelism: 4,
      })
    ).rejects.toThrow(/Argon2id memory/);
    await expect(
      makeMasterKey('pw', 'a@b.c', {
        kdf: KdfType.Argon2id,
        kdfMemory: 64,
        kdfIterations: 1,
        kdfParallelism: 4,
      })
    ).rejects.toThrow(/Argon2id iterations/);
    await expect(
      makeMasterKey('pw', 'a@b.c', {
        kdf: KdfType.Argon2id,
        kdfMemory: 64,
        kdfIterations: 11,
        kdfParallelism: 4,
      })
    ).rejects.toThrow(/Argon2id iterations/);
    await expect(
      makeMasterKey('pw', 'a@b.c', {
        kdf: KdfType.Argon2id,
        kdfMemory: 64,
        kdfIterations: 3,
        kdfParallelism: 17,
      })
    ).rejects.toThrow(/Argon2id parallelism/);

    // 2. Type 0 rejected in key-wrapping unwrap, preserved in decryptToBytes for legacy cipher fields
    const stretched = await stretchMasterKey(new Uint8Array(32).fill(5));
    const iv = new Uint8Array(16).fill(1);
    const aesKey = await crypto.subtle.importKey(
      'raw',
      stretched.encKey as BufferSource,
      { name: 'AES-CBC' },
      false,
      ['encrypt']
    );
    const plain64 = new Uint8Array(64).fill(9);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, plain64)
    );
    const type0Enc = `${EncryptionType.AesCbc256_B64}.${toBase64(iv)}|${toBase64(ct)}`;

    await expect(decryptToBytesAuthenticated(type0Enc, stretched)).rejects.toThrow(
      /Unauthenticated/
    );
    await expect(decryptUserKey(type0Enc, stretched)).rejects.toThrow(/Unauthenticated/);
    // Legacy cipher field decryption still works via decryptToBytes
    expect(await decryptToBytes(type0Enc, stretched)).toEqual(plain64);

    // 3. RSA Type 5/6 and extra `|` segments on Type 3/4 rejected
    const fakePkcs8 = new Uint8Array(32);
    await expect(
      rsaDecrypt(`${EncryptionType.Rsa2048_OaepSha256_HmacSha256_B64}.AQID|BAUG`, fakePkcs8)
    ).rejects.toThrow(/Unsupported RSA encryption type/);
    await expect(
      rsaDecrypt(`${EncryptionType.Rsa2048_OaepSha1_HmacSha256_B64}.AQID|BAUG`, fakePkcs8)
    ).rejects.toThrow(/Unsupported RSA encryption type/);
    await expect(
      rsaDecrypt(`${EncryptionType.Rsa2048_OaepSha256_B64}.AQID|EXTRA`, fakePkcs8)
    ).rejects.toThrow(/Invalid RSA EncString/);
    await expect(
      rsaDecrypt(`${EncryptionType.Rsa2048_OaepSha1_B64}.AQID|EXTRA`, fakePkcs8)
    ).rejects.toThrow(/Invalid RSA EncString/);
  });
});
