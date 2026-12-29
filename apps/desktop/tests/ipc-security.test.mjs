import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { FuseV1Options, FuseVersion } from '@electron/fuses';
import { buildFuseConfig, resolveFuseExecutablePath } from '../scripts/apply-fuses.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);
const esbuild = require('esbuild');

function loadElectronModuleWithMock(entryRelPath, electronMock) {
  const entryPath = path.join(desktopRoot, entryRelPath);
  const built = esbuild.buildSync({
    entryPoints: [entryPath],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'cjs',
    external: ['electron'],
    alias: {
      '@asterwarden/shared': path.resolve(desktopRoot, '../../packages/shared/src/index.ts'),
    },
  });
  const code = built.outputFiles[0].text;
  const mod = { exports: {} };
  const localRequire = (specifier) => {
    if (specifier === 'electron') return electronMock;
    return require(specifier);
  };
  const fn = vm.runInThisContext(
    `(function(exports, require, module, __filename, __dirname) { ${code}\n})`,
    { filename: entryPath },
  );
  fn(mod.exports, localRequire, mod, entryPath, path.dirname(entryPath));
  return mod.exports;
}

function createMockElectron() {
  const exposed = {};
  const invoked = [];
  const electronMock = {
    app: {
      isPackaged: false,
      setName() {},
      setAppUserModelId() {},
      commandLine: { appendSwitch() {} },
      getLoginItemSettings() {
        return { openAtLogin: false, launchItems: [] };
      },
      setLoginItemSettings() {},
      disableHardwareAcceleration() {},
      requestSingleInstanceLock() {
        return true;
      },
      quit() {},
      getPath() {
        return desktopRoot;
      },
      getVersion() {
        return '1.3.8';
      },
      getLocale() {
        return 'en-US';
      },
      on() {},
      whenReady() {
        return new Promise(() => {});
      },
    },
    BrowserWindow: class {},
    dialog: {},
    globalShortcut: { unregisterAll() {}, register() { return true; } },
    ipcMain: { handle() {} },
    Menu: { setApplicationMenu() {}, buildFromTemplate() { return {}; } },
    nativeImage: { createFromPath() { return { isEmpty: () => true }; }, createEmpty() { return { isEmpty: () => true }; } },
    nativeTheme: { shouldUseDarkColors: true, themeSource: 'system', on() {} },
    Notification: class { static isSupported() { return false; } },
    powerMonitor: { on() {}, getSystemIdleTime() { return 0; } },
    screen: {},
    session: { defaultSession: { setPermissionRequestHandler() {}, setPermissionCheckHandler() {} } },
    shell: {},
    Tray: class {},
    contextBridge: {
      exposeInMainWorld(key, api) {
        exposed[key] = api;
      },
    },
    ipcRenderer: {
      invoke(channel, ...args) {
        invoked.push({ channel, args });
        return Promise.resolve({ ok: true });
      },
      on() {},
      removeListener() {},
    },
  };
  return { electronMock, exposed, invoked };
}

test('AW-138-H21: assertTrustedIpcSender enforces mainFrame and window webContents identity', () => {
  const { electronMock } = createMockElectron();
  const mainExports = loadElectronModuleWithMock('electron/main.ts', electronMock);
  const { assertTrustedIpcSender, QUICK_ACCESS_ALLOWED_METHODS } = mainExports;

  const mainFrame = { id: 1 };
  const subFrame = { id: 2 };
  const mainWc = { mainFrame };
  const quickWc = { mainFrame: { id: 10 } };
  const unknownWc = { mainFrame: { id: 99 } };

  assert.equal(
    assertTrustedIpcSender(
      { sender: mainWc, senderFrame: mainFrame },
      { allowQuick: false, mainWebContents: mainWc, quickWebContents: quickWc },
    ),
    'main',
  );
  assert.equal(
    assertTrustedIpcSender(
      { sender: quickWc, senderFrame: quickWc.mainFrame },
      { allowQuick: true, mainWebContents: mainWc, quickWebContents: quickWc },
    ),
    'quick',
  );

  // Reject quick window when allowQuick is false
  assert.throws(
    () =>
      assertTrustedIpcSender(
        { sender: quickWc, senderFrame: quickWc.mainFrame },
        { allowQuick: false, mainWebContents: mainWc, quickWebContents: quickWc },
      ),
    /Unauthorized IPC sender/,
  );

  // Reject subframes, null/detached frames (including null === null), and unknown senders
  assert.throws(
    () =>
      assertTrustedIpcSender(
        { sender: mainWc, senderFrame: subFrame },
        { allowQuick: true, mainWebContents: mainWc, quickWebContents: quickWc },
      ),
    /Unauthorized IPC sender/,
  );
  assert.throws(
    () =>
      assertTrustedIpcSender(
        { sender: { mainFrame: null }, senderFrame: null },
        { allowQuick: true, mainWebContents: mainWc, quickWebContents: quickWc },
      ),
    /Unauthorized IPC sender/,
  );
  assert.throws(
    () =>
      assertTrustedIpcSender(
        { sender: unknownWc, senderFrame: unknownWc.mainFrame },
        { allowQuick: true, mainWebContents: mainWc, quickWebContents: quickWc },
      ),
    /Unauthorized IPC sender/,
  );

  assert.deepEqual(
    [...QUICK_ACCESS_ALLOWED_METHODS].sort(),
    ['quick_copy', 'quick_snapshot', 'unlock_biometric'],
  );
});

test('AW-138-H21: every ipcMain.handle in main.ts enforces assertTrustedIpcSender with strict Quick Access split', () => {
  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  const handlerRegex = /ipcMain\.handle\(\s*'([^']+)'/g;
  const channels = [];
  let m;
  while ((m = handlerRegex.exec(mainSrc)) !== null) {
    const channel = m[1];
    const slice = mainSrc.slice(m.index, m.index + 400);
    channels.push({ channel, slice });
  }
  assert.ok(channels.length >= 20, `Expected >= 20 IPC handlers, got ${channels.length}`);

  const expectedAllowQuick = new Set([
    'engine:call',
    'system:get-theme',
    'system:get-prefs',
    'quick-access:hide',
    'main-window:show',
  ]);

  for (const { channel, slice } of channels) {
    assert.match(
      slice,
      /assertTrustedIpcSender\(/,
      `Handler ${channel} must call assertTrustedIpcSender`,
    );
    const hasAllowQuick = /assertTrustedIpcSender\([^)]*allowQuick:\s*true/.test(slice);
    assert.equal(
      hasAllowQuick,
      expectedAllowQuick.has(channel),
      `Handler ${channel} allowQuick mismatch (got ${hasAllowQuick})`,
    );
  }
});

test('AW-138-H21: preload-quick.ts exposes only minimal Quick Access surface and blocks non-allowlisted methods', async () => {
  const { electronMock, exposed, invoked } = createMockElectron();
  loadElectronModuleWithMock('electron/preload-quick.ts', electronMock);

  const quickApi = exposed.asterwarden;
  assert.ok(quickApi);

  const expectedKeys = [
    'getAppPrefs',
    'getSystemTheme',
    'hideQuickAccess',
    'invoke',
    'onEngineEvent',
    'onLanguageChange',
    'onOpenQuickAccess',
    'onSelectItem',
    'onSystemThemeChange',
    'onThemePrefChange',
    'showMainWindow',
  ];
  assert.deepEqual(Object.keys(quickApi).sort(), expectedKeys);

  // Privileged main-window methods MUST NOT exist on quick preload
  for (const forbidden of [
    'setAppPrefs',
    'setWindowTheme',
    'relaunchApp',
    'getCliStatus',
    'installCli',
    'uninstallCli',
    'getVersionInfo',
    'getUpdateState',
    'checkForUpdates',
    'downloadAndInstallUpdate',
    'skipUpdateVersion',
    'onUpdateState',
    'onApprovalSoundChange',
    'pickFile',
    'pickSaveFile',
    'saveSshPublicKey',
    'openExternal',
    'inspectUnconfirmedCreate',
    'resolveUnconfirmedOp',
  ]) {
    assert.equal(forbidden in quickApi, false, `Quick preload must not expose ${forbidden}`);
  }

  // Allowed invoke methods pass through
  await quickApi.invoke('quick_snapshot');
  await quickApi.invoke('quick_copy', { id: '1' });
  await quickApi.invoke('unlock_biometric');
  assert.equal(invoked.length, 3);

  // Disallowed invoke methods reject before IPC
  for (const badMethod of ['get_snapshot', 'export_vault', 'delete_item', 'unlock_password']) {
    await assert.rejects(quickApi.invoke(badMethod), /Unsupported Quick Access action/);
  }
  assert.equal(invoked.length, 3);

  // Verify createQuickAccessWindow uses preload-quick.cjs
  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /preload-quick\.cjs/);
});

test('AW-138-H22: pushEngineStderrLine bounds ring buffer to 100 lines and 32 KiB', () => {
  const { electronMock } = createMockElectron();
  const { pushEngineStderrLine } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  const lines = [];
  const state = { bytes: 0 };
  for (let i = 0; i < 150; i++) {
    pushEngineStderrLine(`line-${i}`, lines, state);
  }
  assert.equal(lines.length, 100);
  assert.equal(lines[0], 'line-50');
  assert.equal(lines[99], 'line-149');

  const bigLines = [];
  const bigState = { bytes: 0 };
  for (let i = 0; i < 20; i++) {
    pushEngineStderrLine('A'.repeat(4096), bigLines, bigState);
  }
  assert.ok(bigState.bytes <= 32 * 1024);
  assert.equal(bigLines.length, 8);
});

test('AW-138-H23: Electron version >= 43, permission denial, DevTools shortcut guard & Fuses config', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, 'package.json'), 'utf8'));
  const electronVer = String(pkg.devDependencies?.electron || '');
  const major = Number.parseInt(electronVer.replace(/^[^0-9]*/, ''), 10);
  assert.ok(major >= 43, `Expected Electron major >= 43, got ${electronVer}`);
  assert.equal(pkg.build?.electronVersion, electronVer);
  assert.equal(pkg.build?.afterPack, './scripts/apply-fuses.mjs');
  assert.equal(pkg.devDependencies?.['electron-builder'], '26.18.0');
  assert.equal(pkg.devDependencies?.['@electron/fuses'], '2.1.3');

  // Fuses path resolution & security flags
  assert.equal(
    resolveFuseExecutablePath({ electronPlatformName: 'win32', appOutDir: 'C:\\out\\win' }),
    path.join('C:\\out\\win', 'AsterWarden.exe'),
  );
  assert.equal(
    resolveFuseExecutablePath({ electronPlatformName: 'linux', appOutDir: '/out/linux' }),
    path.join('/out/linux', 'aster-warden'),
  );
  assert.equal(
    resolveFuseExecutablePath({
      electronPlatformName: 'darwin',
      appOutDir: '/out/mac',
      packager: { appInfo: { productFilename: 'Aster Warden' } },
    }),
    path.join('/out/mac', 'Aster Warden.app'),
  );

  for (const plat of ['win32', 'linux', 'darwin']) {
    const cfg = buildFuseConfig({ electronPlatformName: plat });
    assert.equal(cfg.version, FuseVersion.V1);
    assert.equal(cfg[FuseV1Options.RunAsNode], false);
    assert.equal(cfg[FuseV1Options.EnableNodeOptionsEnvironmentVariable], false);
    assert.equal(cfg[FuseV1Options.EnableNodeCliInspectArguments], false);
    assert.equal(cfg[FuseV1Options.OnlyLoadAppFromAsar], true);
  }

  // DevTools shortcut blocker & main.ts permission/menu checks
  const { electronMock } = createMockElectron();
  const { isBlockedDevToolsShortcut } = loadElectronModuleWithMock('electron/main.ts', electronMock);
  assert.equal(isBlockedDevToolsShortcut({ key: 'F12' }), true);
  assert.equal(isBlockedDevToolsShortcut({ key: 'i', control: true, shift: true }), true);
  assert.equal(isBlockedDevToolsShortcut({ key: 'I', meta: true, alt: true }), true);
  assert.equal(isBlockedDevToolsShortcut({ key: 'c', control: true }), false);

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /setPermissionRequestHandler/);
  assert.match(mainSrc, /setPermissionCheckHandler/);
  assert.match(mainSrc, /Menu\.setApplicationMenu\(null\)/);
  assert.match(mainSrc, /devTools:\s*!app\.isPackaged/);
});

test('AW-138-H24 & AW-138-H09: NSIS/main.ts use absolute PowerShell path and Studios.tsx aligns wordCount >= 4 / default 5', () => {
  const nsh = fs.readFileSync(path.join(desktopRoot, 'build/installer.nsh'), 'utf8');
  const matches = nsh.match(/"\$SYSDIR\\WindowsPowerShell\\v1\.0\\powershell\.exe"/g) || [];
  assert.equal(matches.length, 2);
  // Every powershell.exe occurrence must be preceded by \v1.0\
  assert.equal(/(?<!\\v1\.0\\)powershell\.exe/i.test(nsh), false);

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /'WindowsPowerShell',\s*'v1\.0',\s*'powershell\.exe'/);

  const studiosSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/Studios.tsx'), 'utf8');
  assert.match(studiosSrc, /const \[wordCount, setWordCount\] = useState\(5\)/);
  assert.match(studiosSrc, /disabled=\{wordCount <= 4\}/);
  assert.match(studiosSrc, /Math\.max\(4, n - 1\)/);
});

test('DSK-M01: applyContentProtection enables content protection on both mainWindow and quickWindow', () => {
  const { electronMock } = createMockElectron();
  const { applyContentProtection } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  let enabled = false;
  assert.equal(
    applyContentProtection({
      setContentProtection(val) {
        enabled = val;
      },
    }),
    true,
  );
  assert.equal(enabled, true);
  assert.equal(applyContentProtection(null), false);
  assert.equal(
    applyContentProtection({
      setContentProtection() {
        throw new Error('unsupported');
      },
    }),
    false,
  );

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /applyContentProtection\(mainWindow\)/);
  assert.match(mainSrc, /applyContentProtection\(quickWindow\)/);
});

test('DSK-M03: alertWindowWithoutStealingFocus never calls show() or focus() when unfocused', () => {
  const { electronMock } = createMockElectron();
  const { alertWindowWithoutStealingFocus } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  const calls = [];
  const unfocusedWin = {
    isDestroyed: () => false,
    isFocused: () => false,
    isVisible: () => false,
    isMinimized: () => false,
    restore: () => calls.push('restore'),
    show: () => calls.push('show'),
    focus: () => calls.push('focus'),
    flashFrame: (flag) => calls.push(`flash:${flag}`),
  };
  assert.equal(alertWindowWithoutStealingFocus(unfocusedWin), 'flashed');
  assert.deepEqual(calls, ['flash:true']);

  const focusedCalls = [];
  assert.equal(
    alertWindowWithoutStealingFocus({
      ...unfocusedWin,
      isFocused: () => true,
      flashFrame: (flag) => focusedCalls.push(`flash:${flag}`),
    }),
    'focused',
  );
  assert.deepEqual(focusedCalls, []);
  assert.equal(alertWindowWithoutStealingFocus(null), 'unavailable');
});

test('DSK-M04: validateExternalUrl and validateAndFormatSshPublicKey enforce strict validation', () => {
  const { electronMock } = createMockElectron();
  const { validateExternalUrl, validateAndFormatSshPublicKey } = loadElectronModuleWithMock(
    'electron/main.ts',
    electronMock,
  );

  assert.equal(validateExternalUrl('https://github.com/AsterWardenCom/asterwarden'), 'https://github.com/AsterWardenCom/asterwarden');
  assert.equal(validateExternalUrl('http://localhost:8000/vault'), 'http://localhost:8000/vault');
  assert.equal(validateExternalUrl('http://127.0.0.1:8080/'), 'http://127.0.0.1:8080/');
  assert.equal(validateExternalUrl('http://example.com/login'), null);
  assert.equal(validateExternalUrl('https://user:pass@example.com/'), null);
  assert.equal(validateExternalUrl('https://example.com/\n'), null);
  assert.equal(validateExternalUrl('https://example.com/\tfoo'), null);
  assert.equal(validateExternalUrl('javascript:alert(1)'), null);
  assert.equal(validateExternalUrl('file:///C:/Windows/System32/cmd.exe'), null);

  const validEd = `ssh-ed25519 ${'A'.repeat(40)} user@host`;
  assert.deepEqual(validateAndFormatSshPublicKey('my-key', validEd), {
    safeName: 'my-key.pub',
    line: `${validEd}\n`,
  });
  assert.deepEqual(validateAndFormatSshPublicKey('id_ed25519.pub', `  ${validEd}\n`), {
    safeName: 'id_ed25519.pub',
    line: `${validEd}\n`,
  });
  assert.throws(() => validateAndFormatSshPublicKey('k.pub', `${validEd}\n${validEd}`), /Invalid OpenSSH/);
  assert.throws(() => validateAndFormatSshPublicKey('k.pub', 'not-an-ssh-key AAAA'), /Invalid OpenSSH/);
  assert.throws(() => validateAndFormatSshPublicKey('k.pub', `${validEd}\x00`), /Invalid OpenSSH/);

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /fs\.mkdirSync\(sshDir,\s*\{\s*recursive:\s*true,\s*mode:\s*0o700\s*\}\)/);
  assert.match(mainSrc, /toLowerCase\(\)\.endsWith\('\.pub'\)/);
});

test('DSK-M06: canReplaceCliTarget & linux-after-install.sh refuse to overwrite third-party binaries', () => {
  const { electronMock } = createMockElectron();
  const { canReplaceCliTarget } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  const os = require('node:os');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-cli-guard-'));
  try {
    const missing = path.join(tmpDir, 'missing-aw');
    assert.equal(canReplaceCliTarget(missing, path.join(tmpDir, 'real-aw')), true);

    const regularFile = path.join(tmpDir, 'third-party-aw');
    fs.writeFileSync(regularFile, 'not asterwarden');
    assert.equal(canReplaceCliTarget(regularFile, path.join(tmpDir, 'real-aw')), false);

    if (process.platform !== 'win32') {
      const realAw = path.join(tmpDir, 'real-aw');
      const otherBin = path.join(tmpDir, 'other-aw');
      fs.writeFileSync(realAw, 'aw');
      fs.writeFileSync(otherBin, 'other');

      const ownedLink = path.join(tmpDir, 'owned-link');
      fs.symlinkSync(realAw, ownedLink);
      assert.equal(canReplaceCliTarget(ownedLink, fs.realpathSync(realAw)), true);

      const thirdPartyLink = path.join(tmpDir, 'other-link');
      fs.symlinkSync(otherBin, thirdPartyLink);
      assert.equal(canReplaceCliTarget(thirdPartyLink, fs.realpathSync(realAw)), false);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const afterInstall = fs.readFileSync(path.join(desktopRoot, 'build/linux-after-install.sh'), 'utf8');
  assert.match(afterInstall, /ln -sfn/);
  assert.match(afterInstall, /if \[ -L "\$LINK_PATH" \]/);
  assert.match(afterInstall, /elif \[ ! -e "\$LINK_PATH" \]/);
});

test('DSK-L02: main.ts guards app.whenReady with gotLock and queues cold-start pairing URLs', () => {
  const { electronMock } = createMockElectron();
  const { createPairingQueue, isPairingUrl } = loadElectronModuleWithMock(
    'electron/main.ts',
    electronMock,
  );

  const validUrl = `asterwarden://pair/${'a'.repeat(32)}`;
  assert.equal(isPairingUrl(validUrl), true);
  assert.equal(isPairingUrl('asterwarden://pair/invalid'), false);

  const q = createPairingQueue();
  assert.equal(q.enqueue(['--foo', 'https://evil.com']), null);
  assert.equal(q.enqueue(['--foo', validUrl]), validUrl);
  assert.equal(q.enqueue([validUrl]), validUrl);
  assert.equal(q.size(), 1);
  assert.deepEqual(q.drainAll(), [validUrl]);
  assert.equal(q.size(), 0);

  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /if\s*\(gotLock\)\s*\{\s*app\.whenReady\(\)/);
  assert.match(mainSrc, /drainPendingPairingUrls/);
});

test('DSK-L05: installer.nsh and main.ts preserve REG_EXPAND_SZ (ExpandString) for user PATH', () => {
  const nsh = fs.readFileSync(path.join(desktopRoot, 'build/installer.nsh'), 'utf8');
  assert.match(nsh, /DoNotExpandEnvironmentNames/);
  assert.match(nsh, /RegistryValueKind\]::ExpandString/);
  assert.equal(/SetEnvironmentVariable\s*\(\s*'Path'/i.test(nsh), false);

  const { electronMock } = createMockElectron();
  const {
    WIN_GET_USER_PATH_PS,
    WIN_INSTALL_USER_PATH_PS,
    WIN_UNINSTALL_USER_PATH_PS,
  } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  for (const ps of [WIN_GET_USER_PATH_PS, WIN_INSTALL_USER_PATH_PS, WIN_UNINSTALL_USER_PATH_PS]) {
    assert.match(ps, /DoNotExpandEnvironmentNames/);
  }
  for (const ps of [WIN_INSTALL_USER_PATH_PS, WIN_UNINSTALL_USER_PATH_PS]) {
    assert.match(ps, /RegistryValueKind\]::ExpandString/);
    assert.equal(/SetEnvironmentVariable/i.test(ps), false);
  }
});

test('Windows updater spawns installer detached (survives Electron exit) and locks/restores window controls during update', async () => {
  const { electronMock } = createMockElectron();
  const {
    launchWindowsInstallerDetached,
    applyUpdateWindowLock,
    titleBarOverlayForTheme,
  } = loadElectronModuleWithMock('electron/main.ts', electronMock);

  // 1. launchWindowsInstallerDetached passes detached: true, stdio: 'ignore', shell: false, and unrefs child
  let capturedCall = null;
  let unrefCalled = false;
  await launchWindowsInstallerDetached('C:\\Users\\test\\updates\\setup.exe', (cmd, args, opts) => {
    capturedCall = { cmd, args, opts };
    const fakeChild = {
      once(event, cb) {
        if (event === 'spawn') {
          queueMicrotask(() => cb());
        }
        return fakeChild;
      },
      unref() {
        unrefCalled = true;
      },
    };
    return fakeChild;
  });

  assert.deepEqual(capturedCall, {
    cmd: 'C:\\Users\\test\\updates\\setup.exe',
    args: [],
    opts: {
      detached: true,
      stdio: 'ignore',
      windowsHide: false,
      shell: false,
    },
  });
  assert.equal(unrefCalled, true);

  await assert.rejects(
    launchWindowsInstallerDetached('C:\\Users\\test\\updates\\missing.exe', () => {
      const fakeChild = {
        once(event, cb) {
          if (event === 'error') {
            queueMicrotask(() => cb(new Error('ENOENT')));
          }
          return fakeChild;
        },
        unref() {},
      };
      return fakeChild;
    }),
    /ENOENT/,
  );

  // 2. applyUpdateWindowLock disables/restores Minimize/Maximize/Close and dims Windows titleBarOverlay
  const calls = [];
  const fakeWin = {
    isDestroyed: () => false,
    setMinimizable: (v) => calls.push(['min', v]),
    setMaximizable: (v) => calls.push(['max', v]),
    setClosable: (v) => calls.push(['close', v]),
    setTitleBarOverlay: (o) => calls.push(['overlay', o]),
  };

  assert.equal(applyUpdateWindowLock(fakeWin, true, false, 'win32'), true);
  assert.deepEqual(calls, [
    ['min', false],
    ['max', false],
    ['close', false],
    ['overlay', titleBarOverlayForTheme(false, true)],
  ]);
  assert.notEqual(titleBarOverlayForTheme(false, true).color, titleBarOverlayForTheme(false, false).color);
  assert.notEqual(titleBarOverlayForTheme(true, true).color, titleBarOverlayForTheme(true, false).color);

  calls.length = 0;
  assert.equal(applyUpdateWindowLock(fakeWin, false, true, 'win32'), true);
  assert.deepEqual(calls, [
    ['min', true],
    ['max', true],
    ['close', true],
    ['overlay', titleBarOverlayForTheme(true, false)],
  ]);

  assert.equal(applyUpdateWindowLock(null, true, false, 'win32'), false);
  assert.equal(applyUpdateWindowLock({ isDestroyed: () => true }, true, false, 'win32'), false);

  // 3. Static checks on main.ts wiring
  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');
  assert.match(mainSrc, /await launchWindowsInstallerDetached\(verifiedPath\)/);
  assert.equal(/execFile\(verifiedPath/.test(mainSrc), false);
  assert.match(mainSrc, /if\s*\(!isQuitting\s*&&\s*updateWindowLocked\)\s*\{\s*event\.preventDefault\(\)/);
  assert.match(mainSrc, /function quitAppCleanly\(\)[\s\S]*mainWindow\.setClosable\(true\)[\s\S]*app\.quit\(\)/);
});
