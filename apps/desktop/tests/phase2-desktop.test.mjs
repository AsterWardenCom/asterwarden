import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);
const esbuild = require('esbuild');

function loadTsModule(entryRelPath) {
  const entryPath = path.join(desktopRoot, entryRelPath);
  const reactStub = {
    createElement: () => null,
    useState: (init) => [typeof init === 'function' ? init() : init, () => {}],
    useEffect: () => {},
    useLayoutEffect: () => {},
    useRef: (init) => ({ current: init }),
    useMemo: (fn) => fn(),
    useCallback: (fn) => fn,
    useContext: () => ({ L: (zh, en) => en || zh, t: (k) => k, locale: 'en' }),
    createContext: () => ({ Provider: () => null }),
  };
  const built = esbuild.buildSync({
    entryPoints: [entryPath],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'cjs',
    external: ['electron', 'react', 'react-dom', 'lucide-react', 'framer-motion', 'qrcode'],
    alias: {
      '@asterwarden/shared': path.resolve(desktopRoot, '../../packages/shared/src/index.ts'),
    },
  });
  const code = built.outputFiles[0].text;
  const mod = { exports: {} };
  const localRequire = (specifier) => {
    if (specifier === 'react') return { __esModule: true, default: reactStub, ...reactStub };
    if (specifier === 'react-dom') return { __esModule: true, default: {} };
    if (specifier === 'lucide-react') {
      return new Proxy({}, { get: () => () => null });
    }
    if (specifier === 'framer-motion') {
      return {
        motion: new Proxy({}, { get: () => () => null }),
        AnimatePresence: () => null,
      };
    }
    if (specifier === 'qrcode') {
      return { default: { toDataURL: async () => 'data:image/png;base64,AA==' } };
    }
    return require(specifier);
  };
  const fn = vm.runInThisContext(
    `(function(exports, require, module, __filename, __dirname) { ${code}\n})`,
    { filename: entryPath },
  );
  fn(mod.exports, localRequire, mod, entryPath, path.dirname(entryPath));
  return mod.exports;
}

test('DSK-M02: index.html tightens img-src CSP and BrandMark filters Demo/private/internal/regex hosts', () => {
  const html = fs.readFileSync(path.join(desktopRoot, 'index.html'), 'utf8');
  assert.match(html, /img-src 'self' data:;/);
  assert.equal(/img-src[^;]*https:/i.test(html), false);

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /showFavicons:\s*false/);

  const brandMark = loadTsModule('src/components/BrandMark.tsx');
  const {
    isPublicFaviconHost,
    extractFaviconHost,
    resolveIconBaseUrl,
    isSafeFaviconDataUri,
  } = brandMark;

  // Public domains allowed
  assert.equal(isPublicFaviconHost('github.com'), true);
  assert.equal(isPublicFaviconHost('accounts.google.com'), true);

  // Private / RFC1918 / loopback / internal / onion hosts blocked
  for (const blocked of [
    'localhost',
    'sub.localhost',
    '127.0.0.1',
    '10.0.0.1',
    '172.16.0.5',
    '192.168.1.100',
    '[::1]',
    'intranet',
    'printer.local',
    'vault.internal',
    'nas.lan',
    'portal.corp',
    'router.home',
    'service.arpa',
    'hidden.onion',
    '0x7f000001',
    '2130706433',
  ]) {
    assert.equal(isPublicFaviconHost(blocked), false, `Expected ${blocked} to be rejected`);
  }

  // Demo account disables iconBaseUrl and extractFaviconHost
  assert.equal(
    resolveIconBaseUrl({
      userId: '1',
      email: 'demo@example.com',
      name: 'Demo',
      server: { preset: 'us', baseUrl: null },
      isDemo: true,
      kdf: { kdf: 0, kdfIterations: 600000 },
      deviceId: 'dev',
    }),
    '',
  );
  assert.equal(
    resolveIconBaseUrl({
      userId: '1',
      email: 'user@example.com',
      name: 'User',
      server: { preset: 'custom', baseUrl: 'http://192.168.1.10:8000' },
      isDemo: false,
      kdf: { kdf: 0, kdfIterations: 600000 },
      deviceId: 'dev',
    }),
    '',
  );
  assert.equal(
    resolveIconBaseUrl({
      userId: '1',
      email: 'user@example.com',
      name: 'User',
      server: { preset: 'custom', baseUrl: 'https://vault.example.org' },
      isDemo: false,
      kdf: { kdf: 0, kdfIterations: 600000 },
      deviceId: 'dev',
    }),
    'https://vault.example.org/icons',
  );

  // Regex URI matchType=4 & internal URIs blocked in extractFaviconHost
  assert.equal(
    extractFaviconHost({
      id: '1',
      cipherType: 'Login',
      login: {
        username: 'u',
        uris: ['https://github.com/login'],
        uriItems: [{ uri: 'https://github.com/login', matchType: 4 }],
      },
    }),
    null,
  );
  assert.equal(
    extractFaviconHost({
      id: '2',
      cipherType: 'Login',
      login: { username: 'u', uris: ['https://10.1.2.3/admin'] },
    }),
    null,
  );
  assert.equal(
    extractFaviconHost({
      id: '3',
      cipherType: 'Login',
      login: { username: 'u', uris: ['https://GitHub.com/login'] },
    }),
    'github.com',
  );

  // Safe data URI validation (blocks SVG & https)
  assert.equal(isSafeFaviconDataUri('data:image/png;base64,iVBORw0KGgo='), true);
  assert.equal(isSafeFaviconDataUri('data:image/svg+xml;base64,PHN2Zz4='), false);
  assert.equal(isSafeFaviconDataUri('https://icons.bitwarden.net/github.com/icon.png'), false);

  // BrandMark uses fetch_favicon RPC and never embeds raw https:// in <img src>
  const brandSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/BrandMark.tsx'), 'utf8');
  assert.match(brandSrc, /'fetch_favicon'/);
  assert.match(brandSrc, /referrerPolicy="no-referrer"/);
});

test('DSK-M03: approvalQueue enforces FIFO ordering, dedupe, 700ms cooldown, and peer context formatting', () => {
  const {
    APPROVAL_COOLDOWN_MS,
    enqueueUnique,
    dequeueById,
    isApprovalCooldownActive,
    formatPeerContext,
  } = loadTsModule('src/lib/approvalQueue.ts');

  assert.equal(APPROVAL_COOLDOWN_MS, 700);

  let q = [];
  q = enqueueUnique(q, { id: 'req-1', name: 'first' }, (r) => r.id);
  q = enqueueUnique(q, { id: 'req-2', name: 'second' }, (r) => r.id);
  q = enqueueUnique(q, { id: 'req-1', name: 'dup' }, (r) => r.id);
  assert.deepEqual(
    q.map((x) => x.id),
    ['req-1', 'req-2'],
  );
  q = dequeueById(q, 'req-1', (r) => r.id);
  assert.deepEqual(
    q.map((x) => x.id),
    ['req-2'],
  );

  assert.equal(isApprovalCooldownActive(1000, 1000), true);
  assert.equal(isApprovalCooldownActive(1000, 1699), true);
  assert.equal(isApprovalCooldownActive(1000, 1700), false);

  assert.equal(
    formatPeerContext({
      requestId: '1',
      keyName: 'id_ed25519',
      fingerprint: 'SHA256:abc',
      algorithm: 'ssh-ed25519',
      peer_pid: 4242,
      peer_process: 'git-remote-ssh',
    }),
    'git-remote-ssh (PID 4242)',
  );
  assert.equal(
    formatPeerContext({
      requestId: '1',
      keyName: 'id_ed25519',
      fingerprint: 'SHA256:abc',
      algorithm: 'ssh-ed25519',
      peerPid: 999,
    }),
    'PID 999',
  );
  assert.equal(
    formatPeerContext({
      requestId: '1',
      keyName: 'id_ed25519',
      fingerprint: 'SHA256:abc',
      algorithm: 'ssh-ed25519',
    }),
    null,
  );

  const appSrc = fs.readFileSync(path.join(desktopRoot, 'src/App.tsx'), 'utf8');
  assert.match(appSrc, /sshDenyRef\.current\?\.focus\(\)/);
  assert.match(appSrc, /authDenyRef\.current\?\.focus\(\)/);
  assert.match(appSrc, /disabled=\{!sshApproveReady\}/);
  assert.match(appSrc, /disabled=\{authReqBusy \|\| !authApproveReady\}/);
});

test('DSK-M05: ItemEditor masks reprompt secrets and App/AuthScreen/Studios clear transient state', () => {
  const { shouldMaskEditorField, REPROMPT_EDITOR_AUTO_HIDE_MS } = loadTsModule(
    'src/components/ItemEditor.tsx',
  );
  assert.equal(REPROMPT_EDITOR_AUTO_HIDE_MS, 30_000);
  assert.equal(shouldMaskEditorField(false, 'login:password', new Set()), false);
  assert.equal(shouldMaskEditorField(true, 'login:password', new Set()), true);
  assert.equal(shouldMaskEditorField(true, 'login:password', new Set(['login:password'])), false);

  const editorSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/ItemEditor.tsx'), 'utf8');
  assert.match(editorSrc, /window\.addEventListener\('blur',\s*hideAll\)/);
  assert.match(editorSrc, /REPROMPT_EDITOR_AUTO_HIDE_MS/);

  const authSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/AuthScreen.tsx'), 'utf8');
  const backClears = authSrc.match(/setPendingDevice2faReq\(null\)/g) || [];
  assert.ok(backClears.length >= 6, 'Expected AuthScreen to clear pendingDevice2faReq on 2FA back/reset');

  const studiosSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/Studios.tsx'), 'utf8');
  const closeMatch = studiosSrc.match(/const closeExportModal = \(\) => \{[\s\S]*?\};/);
  assert.ok(closeMatch, 'closeExportModal must exist');
  assert.match(closeMatch[0], /setExportPwd\(''\)/);
  assert.match(closeMatch[0], /setExportMasterPwd\(''\)/);

  const appSrc = fs.readFileSync(path.join(desktopRoot, 'src/App.tsx'), 'utf8');
  assert.match(appSrc, /const accountChanged = prevAccountIdRef\.current !== snapshot\.accountId/);
  assert.match(appSrc, /if \(snapshot\.status !== 'unlocked' \|\| accountChanged\)/);
  assert.match(appSrc, /setSshApprovalQueue\(\[\]\)/);
  assert.match(appSrc, /setIncomingAuthQueue\(\[\]\)/);
});

test('DSK-M06: sanitizeHexColor blocks CSS injection in BrandMark, TemplatePanels, and App', () => {
  const { sanitizeHexColor } = loadTsModule('src/components/BrandMark.tsx');
  assert.equal(sanitizeHexColor('#3B82F6'), '#3B82F6');
  assert.equal(sanitizeHexColor(' #059669 '), '#059669');
  assert.equal(sanitizeHexColor('#fff; background: url(https://evil.com)'), '#6366f1');
  assert.equal(sanitizeHexColor('url(https://evil.com/leak.png)'), '#6366f1');
  assert.equal(sanitizeHexColor('#12345'), '#6366f1');
  assert.equal(sanitizeHexColor(null), '#6366f1');
});

test('DSK-L01: zero dangerouslySetInnerHTML in desktop src and Wi-Fi QR uses QRCode.toDataURL + img', () => {
  const srcDir = path.join(desktopRoot, 'src');
  const stack = [srcDir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (/\.(ts|tsx)$/.test(entry.name)) {
        const content = fs.readFileSync(full, 'utf8');
        assert.equal(
          content.includes('dangerouslySetInnerHTML'),
          false,
          `${full} must not use dangerouslySetInnerHTML`,
        );
      }
    }
  }
  const tplPanelsSrc = fs.readFileSync(
    path.join(desktopRoot, 'src/components/TemplatePanels.tsx'),
    'utf8',
  );
  assert.match(tplPanelsSrc, /QRCode\.toDataURL/);
});

test('DSK-L04: QuickAccessWindow honors configured clipboardClearSecs', () => {
  const { formatQuickCopyStatus } = loadTsModule('src/components/QuickAccessWindow.tsx');
  const L = (zh, en) => en || zh;
  assert.equal(formatQuickCopyStatus(15, L), 'Copied. Clipboard clears in 15 seconds.');
  assert.equal(formatQuickCopyStatus(60, L), 'Copied. Clipboard clears in 60 seconds.');
  assert.equal(formatQuickCopyStatus(0, L), 'Copied.');

  const qaSrc = fs.readFileSync(
    path.join(desktopRoot, 'src/components/QuickAccessWindow.tsx'),
    'utf8',
  );
  assert.match(qaSrc, /getAppPrefs\(\)/);
  assert.match(qaSrc, /clearSecs:\s*clipboardClearSecs/);
});

test('DSK-I01: ErrorBoundary hides stack in prod, About distinguishes V8 GC, and reload guards reprompt', () => {
  const mainTsx = fs.readFileSync(path.join(desktopRoot, 'src/main.tsx'), 'utf8');
  assert.match(mainTsx, /isDev && this\.state\.error\.stack/);

  const studiosSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/Studios.tsx'), 'utf8');
  assert.match(studiosSrc, /ZeroizeOnDrop/);
  assert.match(studiosSrc, /V8 GC/);

  const appSrc = fs.readFileSync(path.join(desktopRoot, 'src/App.tsx'), 'utf8');
  const reloadFn = appSrc.match(/const handleReloadLatestForEditor = async \(\) => \{[\s\S]*?\n  \};/);
  assert.ok(reloadFn, 'handleReloadLatestForEditor must exist');
  assert.match(reloadFn[0], /if \(summary\.reprompt\)/);
});
