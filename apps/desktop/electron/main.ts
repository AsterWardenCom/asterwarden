import {
  app,
  BrowserWindow,
  dialog,
  globalShortcut,
  ipcMain,
  Menu,
  nativeImage,
  nativeTheme,
  Notification,
  powerMonitor,
  screen,
  shell,
  Tray,
} from 'electron';
import { ChildProcessWithoutNullStreams, execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import {
  resolveLocale,
  tCommon,
  translatePair,
  type LanguagePreference,
  type ResolvedLocale,
} from '@asterwarden/shared';
import {
  compareSemver,
  createInitialUpdateState,
  downloadAndVerifyFile,
  fetchUpdateManifest,
  isValidSha256Hex,
  pickPlatformAsset,
  validateAssetUrl,
  type DesktopUpdateState,
} from './updater';

// Single instance lock & official branding (com.asterwarden.desktop / asterwarden.com)
const APP_USER_MODEL_ID = 'com.asterwarden.desktop';
const AUTOSTART_FLAG = '--autostart';
app.setName('Aster Warden');
app.commandLine.appendSwitch('autoplay-policy', 'no-user-gesture-required');
if (process.platform === 'win32') {
  app.setAppUserModelId(APP_USER_MODEL_ID);
}

const isAutoStartLaunch =
  process.argv.includes(AUTOSTART_FLAG) ||
  (process.platform === 'darwin' && app.getLoginItemSettings().wasOpenedAsHidden);

function isAutoLaunchEnabled(): boolean {
  if (process.platform === 'win32') {
    const withArgs = app.getLoginItemSettings({ args: [AUTOSTART_FLAG] });
    if (withArgs.openAtLogin || withArgs.executableWillLaunchAtLogin) return true;
    const base = app.getLoginItemSettings();
    if (base.openAtLogin || base.executableWillLaunchAtLogin) return true;
    return base.launchItems.some((item) => item.enabled);
  }
  return app.getLoginItemSettings().openAtLogin;
}

function applyAutoLaunchSetting(enabled: boolean) {
  if (enabled) {
    app.setLoginItemSettings({
      openAtLogin: true,
      openAsHidden: true,
      name: 'Aster Warden',
      args: [AUTOSTART_FLAG],
    });
  } else {
    app.setLoginItemSettings({ openAtLogin: false });
    app.setLoginItemSettings({ openAtLogin: false, name: 'Aster Warden' });
    if (process.platform === 'win32') {
      app.setLoginItemSettings({
        openAtLogin: false,
        args: [AUTOSTART_FLAG],
      });
      app.setLoginItemSettings({
        openAtLogin: false,
        name: 'Aster Warden',
        args: [AUTOSTART_FLAG],
      });
    }
  }
}

// Early synchronous GPU preference (must run BEFORE app.whenReady())
function gpuConfigPath(): string {
  return path.join(app.getPath('userData'), 'gpu-config.json');
}

function readHardwareAccelerationPref(): boolean {
  try {
    const raw = fs.readFileSync(gpuConfigPath(), 'utf8');
    const parsed = JSON.parse(raw) as { hardwareAcceleration?: boolean };
    return parsed.hardwareAcceleration !== false;
  } catch {
    return true;
  }
}

function writeHardwareAccelerationPref(enabled: boolean) {
  try {
    fs.mkdirSync(path.dirname(gpuConfigPath()), { recursive: true });
    fs.writeFileSync(gpuConfigPath(), JSON.stringify({ hardwareAcceleration: enabled }), 'utf8');
  } catch {
    // ignore
  }
}

const initialHardwareAcceleration = readHardwareAccelerationPref();
if (!initialHardwareAcceleration) {
  app.disableHardwareAcceleration();
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
}

let mainWindow: BrowserWindow | null = null;
let quickWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let engineProc: ChildProcessWithoutNullStreams | null = null;
let isQuitting = false;

let rpcSeq = 1;
const pendingRpc = new Map<
  number,
  { resolve: (v: unknown) => void; reject: (e: Error) => void }
>();

let appPrefs: {
  autoLaunch: boolean;
  autoLockMins: number;
  clipboardClearSecs: number;
  closeToTray: boolean;
  lockOnSleep: boolean;
  hardwareAcceleration: boolean;
  globalHotkey: string;
  language: LanguagePreference;
  theme: 'system' | 'dark' | 'light';
  autoCheckUpdates: boolean;
  skippedUpdateVersion: string;
  approvalSound: 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off';
} = {
  autoLaunch: true,
  autoLockMins: 15,
  clipboardClearSecs: 30,
  closeToTray: true,
  lockOnSleep: true,
  hardwareAcceleration: initialHardwareAcceleration,
  globalHotkey: 'CommandOrControl+Shift+Space',
  language: 'auto',
  theme: 'system',
  autoCheckUpdates: true,
  skippedUpdateVersion: '',
  approvalSound: 'soft_chime',
};

const CUSTOM_UPDATE_URL = (process.env.ASTERWARDEN_UPDATE_URL || '').trim();
const UPDATE_MANIFEST_URL = CUSTOM_UPDATE_URL || 'https://www.asterwarden.com/updates/latest.json';
const ALLOW_LOOPBACK_UPDATES = Boolean(CUSTOM_UPDATE_URL);
const FOREGROUND_UPDATE_THROTTLE_MS = 10 * 60 * 1000;
let updateState: DesktopUpdateState = createInitialUpdateState(app.getVersion() || '1.1.0');
let updateBusy = false;
let lastAutoUpdateCheckAt = 0;

function triggerForegroundUpdateCheck() {
  if (!appPrefs.autoCheckUpdates || updateBusy) return;
  const now = Date.now();
  if (now - lastAutoUpdateCheckAt < FOREGROUND_UPDATE_THROTTLE_MS) return;
  lastAutoUpdateCheckAt = now;
  void checkForDesktopUpdates(false);
}

function broadcastUpdateState() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('update:state', updateState);
  }
}

async function checkForDesktopUpdates(manual = false): Promise<DesktopUpdateState> {
  if (updateBusy) return updateState;
  lastAutoUpdateCheckAt = Date.now();
  const currentVersion = app.getVersion() || '1.1.0';
  updateState = {
    ...updateState,
    currentVersion,
    status: 'checking',
    error: null,
  };
  broadcastUpdateState();

  try {
    const manifest = await fetchUpdateManifest(UPDATE_MANIFEST_URL, ALLOW_LOOPBACK_UPDATES);
    const hasNewerVersion = compareSemver(manifest.version, currentVersion) > 0;
    const asset = pickPlatformAsset(
      manifest,
      process.platform,
      process.arch,
      ALLOW_LOOPBACK_UPDATES,
    );
    const assetValid = Boolean(
      asset &&
        validateAssetUrl(asset.url, ALLOW_LOOPBACK_UPDATES) &&
        isValidSha256Hex(asset.sha256),
    );
    const hasUpdate = hasNewerVersion && assetValid;
    const skipped =
      hasUpdate &&
      !manual &&
      Boolean(appPrefs.skippedUpdateVersion) &&
      compareSemver(appPrefs.skippedUpdateVersion, manifest.version) === 0;

    updateState = {
      ...updateState,
      status: hasUpdate ? 'available' : 'up_to_date',
      currentVersion,
      latestVersion: manifest.version,
      coreVersion: manifest.coreVersion || currentVersion,
      pubDate: manifest.pubDate || null,
      releaseUrl: manifest.releaseUrl || 'https://github.com/AsterWardenCom/asterwarden/releases',
      notesZh: manifest.notes?.['zh-CN'] || '',
      notesEn: manifest.notes?.en || '',
      notesByLocale: manifest.notes && typeof manifest.notes === 'object' ? { ...manifest.notes } : {},
      assetUrl: assetValid && asset ? asset.url : null,
      assetSha256: assetValid && asset ? asset.sha256 : null,
      hasUpdate,
      skipped,
      progress: 0,
      downloadedBytes: 0,
      totalBytes: 0,
      downloadedPath: null,
      checkedAt: new Date().toISOString(),
      error: null,
    };
  } catch (err) {
    updateState = {
      ...updateState,
      status: manual ? 'error' : updateState.hasUpdate ? 'available' : 'idle',
      checkedAt: new Date().toISOString(),
      error: manual ? (err instanceof Error ? err.message : String(err)) : null,
    };
  }

  broadcastUpdateState();
  return updateState;
}

async function downloadAndInstallDesktopUpdate(): Promise<{ ok: boolean; state: DesktopUpdateState; error?: string }> {
  if (updateBusy) return { ok: false, state: updateState, error: 'Update already in progress' };
  if (!updateState.hasUpdate) {
    return { ok: false, state: updateState, error: 'No update available' };
  }
  if (!updateState.assetUrl || !updateState.assetSha256) {
    if (updateState.releaseUrl && validateAssetUrl(updateState.releaseUrl, ALLOW_LOOPBACK_UPDATES)) {
      await shell.openExternal(updateState.releaseUrl);
      return { ok: true, state: updateState };
    }
    return {
      ok: false,
      state: updateState,
      error: translatePair(
        currentLocale(),
        '当前平台暂未提供直链安装包。',
        'Direct installer package is not published for this platform yet.',
      ),
    };
  }

  const targetUrl = updateState.assetUrl;
  const targetSha256 = updateState.assetSha256;
  updateBusy = true;
  updateState = {
    ...updateState,
    status: 'downloading',
    progress: 0,
    downloadedBytes: 0,
    totalBytes: 0,
    error: null,
  };
  broadcastUpdateState();

  try {
    const destDir = path.join(app.getPath('temp'), 'asterwarden-update');
    const verifiedPath = await downloadAndVerifyFile({
      url: targetUrl,
      expectedSha256: targetSha256,
      destDir,
      allowLoopback: ALLOW_LOOPBACK_UPDATES,
      onProgress: (progress, downloadedBytes, totalBytes) => {
        updateState = { ...updateState, status: 'downloading', progress, downloadedBytes, totalBytes };
        broadcastUpdateState();
      },
      onVerifying: () => {
        updateState = { ...updateState, status: 'verifying', progress: 100 };
        broadcastUpdateState();
      },
    });

    updateState = {
      ...updateState,
      status: 'ready',
      progress: 100,
      downloadedPath: verifiedPath,
      error: null,
    };
    broadcastUpdateState();

    if (process.platform === 'win32') {
      const openErr = await shell.openPath(verifiedPath);
      if (openErr) throw new Error(openErr);
      setTimeout(() => {
        isQuitting = true;
        app.quit();
      }, 900);
    } else if (process.platform === 'darwin') {
      const openErr = await shell.openPath(verifiedPath);
      if (openErr) shell.showItemInFolder(verifiedPath);
    } else {
      shell.showItemInFolder(verifiedPath);
    }

    return { ok: true, state: updateState };
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const msg = rawMsg.includes('SHA-256 verification failed')
      ? translatePair(
          currentLocale(),
          'SHA-256 校验失败，已自动删除不安全的安装包。',
          'SHA-256 checksum mismatch. The downloaded installer has been deleted for your safety.',
        )
      : rawMsg;
    updateState = {
      ...updateState,
      status: 'error',
      error: msg,
    };
    broadcastUpdateState();
    return { ok: false, state: updateState, error: msg };
  } finally {
    updateBusy = false;
  }
}

function currentLocale(): ResolvedLocale {
  return resolveLocale(appPrefs.language, app.getLocale());
}

function resolveEngineBinary(): string {
  const exeName = process.platform === 'win32' ? 'asterwarden-engine.exe' : 'asterwarden-engine';
  // Packaged clients must use their bundled engine. In a checkout npm run
  // build produces a debug engine, even when an older release binary exists.
  if (app.isPackaged) return path.join(process.resourcesPath, exeName);
  const candidates = ['debug', 'release']
    .map(profile => path.resolve(__dirname, '..', '..', '..', 'target', profile, exeName))
    .filter(c => fs.existsSync(c));
  if (candidates.length > 0) {
    candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
    return candidates[0];
  }
  return path.resolve(__dirname, '..', '..', '..', 'target', 'release', exeName);
}

function resolveCliBinary(): string {
  const exeName = process.platform === 'win32' ? 'aw.exe' : 'aw';
  if (app.isPackaged) {
    const inBin = path.join(process.resourcesPath, 'bin', exeName);
    if (fs.existsSync(inBin)) return inBin;
    return path.join(process.resourcesPath, exeName);
  }
  const candidates = ['release', 'debug'].map(profile =>
    path.resolve(__dirname, '..', '..', '..', 'target', profile, exeName),
  );
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0];
}

function runPowerShell(command: string, extraEnv?: Record<string, string>): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
      { env: { ...process.env, ...extraEnv }, timeout: 10000, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error((stderr || err.message || 'PowerShell execution failed').trim()));
        } else {
          resolve((stdout || '').trim());
        }
      },
    );
  });
}

interface CliInstallStatus {
  available: boolean;
  binaryPath: string;
  installedInPath: boolean;
  installTarget: string;
  platform: string;
}

function normalizeWinDir(p: string): string {
  return p.trim().replace(/[\\/]+$/, '').toLowerCase();
}

async function getCliStatus(): Promise<CliInstallStatus> {
  const binaryPath = resolveCliBinary();
  const available = fs.existsSync(binaryPath);

  if (process.platform === 'win32') {
    const binDir = path.dirname(binaryPath);
    const normTarget = normalizeWinDir(binDir);
    let installedInPath = false;
    if (available) {
      try {
        const userPath = await runPowerShell("[Environment]::GetEnvironmentVariable('Path','User')");
        const entries = userPath.split(';').map(normalizeWinDir).filter(Boolean);
        installedInPath = entries.includes(normTarget);
      } catch {
        const entries = (process.env.PATH || '').split(';').map(normalizeWinDir).filter(Boolean);
        installedInPath = entries.includes(normTarget);
      }
    }
    return {
      available,
      binaryPath,
      installedInPath,
      installTarget: binDir,
      platform: process.platform,
    };
  }

  const candidates = ['/usr/local/bin/aw', path.join(os.homedir(), '.local', 'bin', 'aw')];
  let installedInPath = false;
  let installTarget = candidates[0];
  if (available) {
    let realBin = binaryPath;
    try {
      realBin = fs.realpathSync(binaryPath);
    } catch {
      // ignore
    }
    for (const linkPath of candidates) {
      try {
        if (fs.lstatSync(linkPath).isSymbolicLink()) {
          const resolved = fs.realpathSync(linkPath);
          if (resolved === realBin) {
            installedInPath = true;
            installTarget = linkPath;
            break;
          }
        }
      } catch {
        // ignore missing symlink
      }
    }
  }
  return {
    available,
    binaryPath,
    installedInPath,
    installTarget,
    platform: process.platform,
  };
}

async function installCliToPath(): Promise<{ ok: boolean; status: CliInstallStatus; error?: string }> {
  const binaryPath = resolveCliBinary();
  if (!fs.existsSync(binaryPath)) {
    return {
      ok: false,
      status: await getCliStatus(),
      error: translatePair(
        currentLocale(),
        '未找到内置的 aw CLI 可执行文件。',
        'Bundled aw CLI binary was not found.',
      ),
    };
  }

  try {
    if (process.platform === 'win32') {
      const binDir = path.dirname(binaryPath);
      await runPowerShell(
        "$d=$env:AW_CLI_DIR; $n=$d.Trim().TrimEnd('\\'); $p=[Environment]::GetEnvironmentVariable('Path','User'); $items=@(); if($p){ $items=$p -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\\') -ine $n) } }; $items+=$d; [Environment]::SetEnvironmentVariable('Path',($items -join ';'),'User')",
        { AW_CLI_DIR: binDir },
      );
      return { ok: true, status: await getCliStatus() };
    }

    try {
      fs.chmodSync(binaryPath, 0o755);
    } catch {
      // ignore read-only mount
    }
    const targets = ['/usr/local/bin/aw', path.join(os.homedir(), '.local', 'bin', 'aw')];
    let lastErr: unknown = null;
    for (const target of targets) {
      try {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        try {
          fs.unlinkSync(target);
        } catch {
          // ignore if not existing
        }
        fs.symlinkSync(binaryPath, target);
        return { ok: true, status: await getCliStatus() };
      } catch (e) {
        lastErr = e;
      }
    }
    throw lastErr || new Error('Failed to create aw symlink');
  } catch (e) {
    return {
      ok: false,
      status: await getCliStatus(),
      error: e instanceof Error ? e.message : String(e),
    };
  }
}

async function uninstallCliFromPath(): Promise<{ ok: boolean; status: CliInstallStatus; error?: string }> {
  const binaryPath = resolveCliBinary();
  try {
    if (process.platform === 'win32') {
      const binDir = path.dirname(binaryPath);
      await runPowerShell(
        "$d=$env:AW_CLI_DIR; $n=$d.Trim().TrimEnd('\\'); $p=[Environment]::GetEnvironmentVariable('Path','User'); if($p){ $items=$p -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\\') -ine $n) }; [Environment]::SetEnvironmentVariable('Path',($items -join ';'),'User') }",
        { AW_CLI_DIR: binDir },
      );
      return { ok: true, status: await getCliStatus() };
    }

    let realBin = binaryPath;
    try {
      realBin = fs.realpathSync(binaryPath);
    } catch {
      // ignore
    }
    const targets = ['/usr/local/bin/aw', path.join(os.homedir(), '.local', 'bin', 'aw')];
    for (const target of targets) {
      try {
        if (fs.lstatSync(target).isSymbolicLink() && fs.realpathSync(target) === realBin) {
          fs.unlinkSync(target);
        }
      } catch {
        // ignore
      }
    }
    return { ok: true, status: await getCliStatus() };
  } catch (e) {
    return {
      ok: false,
      status: await getCliStatus(),
      error: e instanceof Error ? e.message : String(e),
    };
  }
}

function resolveAssetPath(fileName: string): string | null {
  const candidates = [
    path.join(process.resourcesPath ?? '', 'assets', fileName),
    path.resolve(__dirname, '..', 'assets', fileName),
    path.resolve(__dirname, '..', '..', 'extension', 'public', 'icons', fileName),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function resolveAssetIcon(fileName: string): Electron.NativeImage {
  const found = resolveAssetPath(fileName);
  if (found) {
    const img = nativeImage.createFromPath(found);
    if (!img.isEmpty()) return img;
  }
  return nativeImage.createEmpty();
}

/**
 * Register HKCU AppUserModelId metadata on Windows so Toast Notifications always display
 * "Aster Warden" + the Aster icon instead of `electron.app.Electron` (works in dev & packaged builds).
 */
function registerWindowsNotificationAppId() {
  if (process.platform !== 'win32') return;
  const regKey = `HKCU\\Software\\Classes\\AppUserModelId\\${APP_USER_MODEL_ID}`;
  const iconPath = resolveAssetPath('icon-128.png') ?? resolveAssetPath('icon-32.png');
  execFile('reg.exe', ['add', regKey, '/v', 'DisplayName', '/t', 'REG_SZ', '/d', 'Aster Warden', '/f'], { windowsHide: true }, () => {});
  if (iconPath) {
    execFile('reg.exe', ['add', regKey, '/v', 'IconUri', '/t', 'REG_SZ', '/d', iconPath, '/f'], { windowsHide: true }, () => {});
  }
}

function createWindowIcon(): Electron.NativeImage {
  return resolveAssetIcon('icon-128.png');
}

let trayLocked = true;
let lastSshPrompt = 0;
function createTrayIcon(): Electron.NativeImage {
  // Windows Tray works best with crisp native PNG (16px/32px for DPI scaling)
  if (trayLocked) {
    const locked = resolveAssetIcon('icon-32-locked.png');
    if (!locked.isEmpty()) return locked;
    const locked16 = resolveAssetIcon('icon-16-locked.png');
    if (!locked16.isEmpty()) return locked16;
  }
  const img = resolveAssetIcon('icon-32.png');
  return img.isEmpty() ? resolveAssetIcon('icon-16.png') : img;
}

function broadcastEvent(payload: { event: string; data: unknown }) {
  if (payload.event === 'vault_updated' || payload.event === 'ready') {
    const locked = (payload.data as {status?:string})?.status !== 'unlocked';
    if (locked !== trayLocked) {
      trayLocked = locked;
      tray?.setImage(createTrayIcon());
    }
  }
  if (payload.event === 'ssh_unlock_request' && Date.now() - lastSshPrompt > 15000) {
    lastSshPrompt = Date.now();
    mainWindow?.show();
    mainWindow?.focus();
    if (Notification.isSupported()) {
      const loc = currentLocale();
      const note = new Notification({
        title: 'Aster Warden · SSH Agent',
        body: translatePair(
          loc,
          'SSH 正在请求密钥，请在 30 秒内解锁保险库。',
          'Unlock your vault within 30 seconds to use SSH.',
        ),
      });
      note.on('click', () => mainWindow?.show());
      note.show();
    }
  }
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('engine:event', payload);
  // A second renderer should never receive vault snapshots or approval requests.
  if (quickWindow && !quickWindow.isDestroyed() && ['ready', 'vault_updated'].includes(payload.event)) {
    quickWindow.webContents.send('engine:event', {event: 'quick_refresh', data: null});
  }
  // If SSH Agent or Login-with-Device requests approval, bring Main Window to front & fire OS notification!
  if (
    (payload.event === 'ssh_sign_request' || payload.event === 'auth_request_push') &&
    mainWindow &&
    !mainWindow.isDestroyed()
  ) {
    if (payload.event === 'auth_request_push' && Notification.isSupported()) {
      const req = payload.data as { requestDeviceType?: string; fingerprintPhrase?: string } | null;
      const loc = currentLocale();
      const device = req?.requestDeviceType || translatePair(loc, '新设备', 'New device');
      const fp = req?.fingerprintPhrase ? ` (${req.fingerprintPhrase})` : '';
      new Notification({
        title: translatePair(loc, '新设备登录请求', 'New Device Login Request'),
        body:
          translatePair(
            loc,
            '{device} 正在请求批准登录',
            '{device} wants to sign in',
          ).replace('{device}', device) + fp,
        icon: createWindowIcon(),
      }).show();
    }
    if (!mainWindow.isVisible()) mainWindow.show();
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
}

function startEngine() {
  const bin = resolveEngineBinary();
  engineProc = spawn(bin, [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  const rl = readline.createInterface({ input: engineProc.stdout });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      if (typeof msg.id === 'number' && pendingRpc.has(msg.id)) {
        const entry = pendingRpc.get(msg.id)!;
        pendingRpc.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(msg.error || 'Rust 引擎执行失败'));
        }
      } else if (typeof msg.event === 'string') {
        broadcastEvent({ event: msg.event, data: msg.data });
      }
    } catch {
      // Ignore non-JSON diagnostic lines
    }
  });

  engineProc.on('exit', () => {
    for (const [, p] of pendingRpc) {
      p.reject(new Error('Rust 安全引擎已退出'));
    }
    pendingRpc.clear();
    engineProc = null;
    if (!isQuitting) {
      setTimeout(startEngine, 800);
    }
  });
}

function callEngine<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  return new Promise((resolve, reject) => {
    if (!engineProc || !engineProc.stdin.writable) {
      return reject(new Error('Rust 安全引擎尚未就绪'));
    }
    const id = rpcSeq++;
    pendingRpc.set(id, {
      resolve: (v) => resolve(v as T),
      reject,
    });
    const line = JSON.stringify({ id, method, params }) + '\n';
    engineProc.stdin.write(line);
  });
}

function normalizeThemePreference(value: unknown): 'system' | 'dark' | 'light' {
  return value === 'dark' || value === 'light' || value === 'system' ? value : 'system';
}

function applyThemePreference(mode: 'system' | 'dark' | 'light'): boolean {
  nativeTheme.themeSource = mode;
  const isDark = nativeTheme.shouldUseDarkColors;
  if (mainWindow && !mainWindow.isDestroyed() && process.platform === 'win32') {
    mainWindow.setTitleBarOverlay(titleBarOverlayForTheme(isDark));
  }
  return isDark;
}

function broadcastThemeSync(
  pref: 'system' | 'dark' | 'light',
  isDark: boolean,
  excludeSender?: Electron.WebContents,
) {
  const payload = { pref, isDark };
  for (const win of [mainWindow, quickWindow]) {
    if (win && !win.isDestroyed() && win.webContents !== excludeSender) {
      win.webContents.send('system:theme-pref-changed', payload);
    }
  }
}

function titleBarOverlayForTheme(isDark: boolean) {
  return {
    // Opaque color matching `--aw-sidebar` so Windows DWM renders native hover
    // highlights on Minimize & Maximize (transparent `#00000000` hides their hover).
    color: isDark ? '#0B0F17' : '#F3F4F6',
    symbolColor: isDark ? '#CBD5E1' : '#334155',
    height: 35,
  };
}

function loadRenderer(win: BrowserWindow, query?: Record<string, string>) {
  // Vault links must go through system:open-external, never a privileged renderer.
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', event => event.preventDefault());
  win.webContents.on('will-attach-webview', event => event.preventDefault());
  const devUrl = !app.isPackaged && process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    const qs = query ? `?${new URLSearchParams(query).toString()}` : '';
    void win.loadURL(`${devUrl}${qs}`);
    return;
  }
  const indexPath = path.resolve(__dirname, '..', 'dist', 'index.html');
  void win.loadFile(indexPath, query ? { query } : undefined);
}

function createMainWindow(showWhenReady = true) {
  const isDark = nativeTheme.shouldUseDarkColors;
  mainWindow = new BrowserWindow({
    width: 1260,
    height: 800,
    minWidth: 940,
    minHeight: 620,
    show: false,
    icon: createWindowIcon(),
    backgroundColor: isDark ? '#0B0F17' : '#F8FAFC',
    titleBarStyle: 'hidden',
    titleBarOverlay: process.platform === 'win32' ? titleBarOverlayForTheme(isDark) : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  mainWindow.webContents.on('did-fail-load', (_e, code, desc, url) => {
    console.error(`[AsterWarden] did-fail-load: ${code} ${desc} (${url})`);
  });

  loadRenderer(mainWindow);

  if (showWhenReady) {
    mainWindow.once('ready-to-show', () => {
      mainWindow?.show();
    });
  }

  let lastFocusSyncAt = 0;
  const triggerRevisionCheck = () => {
    if (trayLocked) return;
    const now = Date.now();
    if (now - lastFocusSyncAt < 2000) return;
    lastFocusSyncAt = now;
    void callEngine('sync_if_stale').catch(() => {});
  };

  mainWindow.on('show', () => {
    triggerRevisionCheck();
    triggerForegroundUpdateCheck();
  });
  mainWindow.on('focus', () => {
    triggerRevisionCheck();
    triggerForegroundUpdateCheck();
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting && appPrefs.closeToTray) {
      event.preventDefault();
      if (appPrefs.autoLockMins === -1) {
        quickWindow?.hide();
        void callEngine('lock').then(data => broadcastEvent({event:'vault_updated', data}))
          .catch(() => mainWindow?.show());
      }
      mainWindow?.hide();
    }
  });
}

function createQuickAccessWindow() {
  const isDark = nativeTheme.shouldUseDarkColors;
  quickWindow = new BrowserWindow({
    width: 660,
    height: 460,
    show: false,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    skipTaskbar: true,
    transparent: true,
    backgroundColor: '#00000000',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  loadRenderer(quickWindow, { mode: 'quick' });

  quickWindow.on('hide', () => {
    quickWindow?.webContents.send('engine:event', {event: 'quick_clear', data: null});
  });
  quickWindow.on('blur', () => {
    if (quickWindow && quickWindow.isVisible()) {
      quickWindow.hide();
    }
  });

  // Sync background tone silently
  void isDark;
}

function toggleQuickAccess() {
  if (!quickWindow || quickWindow.isDestroyed()) {
    createQuickAccessWindow();
  }
  if (!quickWindow) return;

  if (quickWindow.isVisible()) {
    quickWindow.hide();
    return;
  }

  const cursorPoint = screen.getCursorScreenPoint();
  const display = screen.getDisplayNearestPoint(cursorPoint);
  const { x, y, width, height } = display.workArea;
  const winW = 660;
  const winH = 460;
  quickWindow.setBounds({
    x: Math.round(x + (width - winW) / 2),
    y: Math.round(y + Math.max(80, (height - winH) / 4)),
    width: winW,
    height: winH,
  });
  quickWindow.show();
  quickWindow.focus();
  quickWindow.webContents.send('ui:focus-quick-access');
}

function registerGlobalHotkey(accel: string): boolean {
  globalShortcut.unregisterAll();
  if (!accel.trim()) return true;
  try {
    return globalShortcut.register(accel, () => {
      toggleQuickAccess();
    });
  } catch {
    return false;
  }
}

function refreshTrayMenu() {
  if (!tray) return;
  const loc = currentLocale();
  tray.setToolTip(`Aster Warden — ${tCommon(loc, 'appTagline')}`);

  const menu = Menu.buildFromTemplate([
    {
      label: tCommon(loc, 'trayOpen'),
      click: () => {
        if (!mainWindow || mainWindow.isDestroyed()) createMainWindow();
        mainWindow?.show();
        mainWindow?.focus();
      },
    },
    {
      label: tCommon(loc, 'trayQuickAccess'),
      accelerator: appPrefs.globalHotkey,
      click: () => toggleQuickAccess(),
    },
    { type: 'separator' },
    {
      label: tCommon(loc, 'trayLock'),
      click: async () => {
        try {
          const snap = await callEngine('lock');
          broadcastEvent({ event: 'vault_updated', data: snap });
        } catch {
          // ignore
        }
      },
    },
    { type: 'separator' },
    {
      label: tCommon(loc, 'trayQuit'),
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);

  tray.setContextMenu(menu);
}

function setupTray() {
  const icon = createTrayIcon();
  tray = new Tray(icon);
  refreshTrayMenu();
  tray.on('click', () => {
    if (!mainWindow || mainWindow.isDestroyed()) {
      createMainWindow();
      return;
    }
    if (mainWindow.isVisible()) {
      mainWindow.focus();
    } else {
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

async function loadSavedPrefs() {
  try {
    const res = await callEngine<{ value: Partial<typeof appPrefs> | null }>('get_setting', {
      key: 'desktop_shell_prefs',
    });
    if (res?.value && typeof res.value === 'object') {
      appPrefs = { ...appPrefs, ...res.value };
    }
    if (app.isPackaged && (process.platform === 'win32' || process.platform === 'darwin')) {
      if (res?.value?.autoLaunch === undefined) {
        applyAutoLaunchSetting(true);
        await callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs });
      } else if (appPrefs.autoLaunch && !isAutoLaunchEnabled()) {
        // NSIS / app upgrades can clear OS startup registry entries; restore saved auto-launch preference.
        applyAutoLaunchSetting(true);
      }
    }
  } catch {
    // defaults
  }
  appPrefs.theme = normalizeThemePreference(appPrefs.theme);
  const effectiveDark = applyThemePreference(appPrefs.theme);
  registerGlobalHotkey(appPrefs.globalHotkey);
  refreshTrayMenu();
  for (const win of [mainWindow, quickWindow]) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('system:language-changed', {
        pref: appPrefs.language,
        locale: currentLocale(),
      });
      win.webContents.send('system:theme-pref-changed', {
        pref: appPrefs.theme,
        isDark: effectiveDark,
      });
    }
  }
}

let pairing = false;
async function handlePairing(argv: string[]) {
  const link = argv.find(a => /^asterwarden:\/\/pair\/[a-p]{32}\/?$/.test(a));
  if (!link || !mainWindow || pairing) return;
  const extensionId = link.split('/')[3];
  pairing = true;
  const loc = currentLocale();
  const L = (zh: string, en: string) => translatePair(loc, zh, en);
  try {
    mainWindow.show();
    const {response} = await dialog.showMessageBox(mainWindow, {
      type:'question', title:'Aster Warden', defaultId:0, cancelId:0,
      message:L('允许此扩展请求桌面解锁？', 'Allow this extension to request desktop unlock?'),
      detail:L(
        '仅在你刚从 Aster Warden 扩展发起配对且 ID 一致时允许。\n',
        'Approve only if you initiated pairing in Aster Warden and the extension ID matches.\n',
      ) + extensionId,
      buttons:[L('取消', 'Cancel'), L('允许配对', 'Pair')],
    });
    if (response !== 1) return;
    await callEngine('install_native_messaging', {extensionId});
    await dialog.showMessageBox(mainWindow,{message:L('扩展已配对', 'Extension paired')});
  } catch {
    dialog.showErrorBox('Aster Warden',L('配对失败，请在设置中重试。', 'Pairing failed. Retry in Settings.'));
  } finally {pairing=false;}
}
app.on('open-url', (ev, url) => { ev.preventDefault(); void app.whenReady().then(() => handlePairing([url])); });
app.on('second-instance', (_ev, argv) => {
  void handlePairing(argv);
  if (mainWindow && !mainWindow.isDestroyed()) {
    if (!mainWindow.isVisible()) mainWindow.show();
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});

app.whenReady().then(async () => {
  registerWindowsNotificationAppId();
  // Silently upgrade any legacy openAtLogin registry entry to include --autostart
  if (process.platform === 'win32' && app.getLoginItemSettings().openAtLogin) {
    applyAutoLaunchSetting(true);
  }
  startEngine();
  if (app.isPackaged) app.setAsDefaultProtocolClient('asterwarden');
  await loadSavedPrefs();
  createMainWindow(!isAutoStartLaunch);
  createQuickAccessWindow();
  setupTray();

  void handlePairing(process.argv);

  // OS Lock Screen / Suspend Auto-Lock (1Password-grade security!)
  const handleOsLock = async () => {
    if (!appPrefs.lockOnSleep) return;
    try {
      const snap = await callEngine('lock');
      broadcastEvent({ event: 'vault_updated', data: snap });
      quickWindow?.hide();
    } catch {
      // ignore
    }
  };
  powerMonitor.on('lock-screen', handleOsLock);
  powerMonitor.on('suspend', handleOsLock);
  powerMonitor.on('resume', triggerForegroundUpdateCheck);
  powerMonitor.on('unlock-screen', triggerForegroundUpdateCheck);

  // OS-level idle auto-lock watcher (stays 100% accurate even when minimized/hidden in tray!)
  let idleLockInFlight = false;
  setInterval(() => {
    if (trayLocked || idleLockInFlight || appPrefs.autoLockMins <= 0) return;
    const idleSecs = powerMonitor.getSystemIdleTime();
    if (idleSecs >= appPrefs.autoLockMins * 60) {
      idleLockInFlight = true;
      void callEngine('lock')
        .then((snap) => {
          broadcastEvent({ event: 'vault_updated', data: snap });
          quickWindow?.hide();
        })
        .catch(() => {})
        .finally(() => {
          idleLockInFlight = false;
        });
    }
  }, 5000);

  nativeTheme.on('updated', () => {
    const isDark = nativeTheme.shouldUseDarkColors;
    if (mainWindow && !mainWindow.isDestroyed() && process.platform === 'win32') {
      mainWindow.setTitleBarOverlay(titleBarOverlayForTheme(isDark));
    }
    // Only notify renderers of OS dark-mode changes while following system so
    // manual 'dark' / 'light' overrides never pollute renderer `systemDark`.
    if (nativeTheme.themeSource === 'system') {
      for (const win of [mainWindow, quickWindow]) {
        if (win && !win.isDestroyed()) {
          win.webContents.send('system:theme-changed', isDark);
        }
      }
    }
  });

  // --- IPC Handlers ---
  ipcMain.handle('engine:call', async (_ev, method: string, params: Record<string, unknown>) => {
    const quick = _ev.sender === quickWindow?.webContents;
    if ((!quick && _ev.sender !== mainWindow?.webContents) || _ev.senderFrame !== _ev.sender.mainFrame) {
      throw new Error('Unsupported engine caller');
    }
    if (quick && !['quick_snapshot', 'quick_copy', 'unlock_biometric'].includes(method)) {
      throw new Error('Unsupported Quick Access action');
    }
    const res = await callEngine<Record<string, unknown>>(method, params);
    // Automatically keep Main Window & Quick Access Window in sync whenever vault state changes!
    if (method !== 'get_snapshot' && res && typeof res === 'object') {
      const maybeSnap =
        'snapshot' in res && res.snapshot && typeof res.snapshot === 'object'
          ? res.snapshot
          : 'status' in res && 'items' in res
            ? res
            : null;
      if (maybeSnap) {
        broadcastEvent({ event: 'vault_updated', data: maybeSnap });
      }
    }
    if (quick && method === 'unlock_biometric') return { unlocked: true };
    return res;
  });

  ipcMain.handle('vault:inspect-unconfirmed-create', async (_ev, seq: number) => {
    if (_ev.sender !== mainWindow?.webContents || _ev.senderFrame !== _ev.sender.mainFrame) {
      throw new Error('Unsupported engine caller');
    }
    return callEngine('inspect_unconfirmed_create', { seq });
  });

  ipcMain.handle(
    'vault:resolve-unconfirmed-op',
    async (
      _ev,
      seq: number,
      discard: boolean,
      options?: {
        matchedRemoteId?: string;
        matchedRemoteRevision?: string;
        expectedAttempts?: number;
        expectedDecisionToken?: string;
      },
    ) => {
      if (_ev.sender !== mainWindow?.webContents || _ev.senderFrame !== _ev.sender.mainFrame) {
        throw new Error('Unsupported engine caller');
      }
      const params: Record<string, unknown> = { seq, discard };
      if (options?.matchedRemoteId !== undefined) {
        params.matchedRemoteId = options.matchedRemoteId;
      }
      if (options?.matchedRemoteRevision !== undefined) {
        params.matchedRemoteRevision = options.matchedRemoteRevision;
      }
      if (options?.expectedAttempts !== undefined) {
        params.expectedAttempts = options.expectedAttempts;
      }
      if (options?.expectedDecisionToken !== undefined) {
        params.expectedDecisionToken = options.expectedDecisionToken;
      }
      const res = await callEngine<Record<string, unknown>>('resolve_unconfirmed_op', params);
      if (res && typeof res === 'object') {
        const maybeSnap =
          'snapshot' in res && res.snapshot && typeof res.snapshot === 'object'
            ? res.snapshot
            : 'status' in res && 'items' in res
              ? res
              : null;
        if (maybeSnap) {
          broadcastEvent({ event: 'vault_updated', data: maybeSnap });
          return maybeSnap;
        }
      }
      return res;
    },
  );

  ipcMain.handle('system:get-theme', () => nativeTheme.shouldUseDarkColors);

  ipcMain.handle('system:set-theme', (_ev, mode: 'system' | 'dark' | 'light') => {
    const normalized = normalizeThemePreference(mode);
    appPrefs = { ...appPrefs, theme: normalized };
    const isDark = applyThemePreference(normalized);
    broadcastThemeSync(normalized, isDark, _ev.sender);
    void callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs }).catch(() => {});
    return isDark;
  });

  ipcMain.handle('system:get-prefs', () => ({
    ...appPrefs,
    resolvedLocale: currentLocale(),
    autoLaunch: app.isPackaged ? isAutoLaunchEnabled() : appPrefs.autoLaunch,
  }));

  ipcMain.handle('system:set-prefs', async (_ev, patch: Partial<typeof appPrefs>) => {
    appPrefs = { ...appPrefs, ...patch };
    if (typeof patch.autoLaunch === 'boolean') {
      applyAutoLaunchSetting(patch.autoLaunch);
    }
    if (typeof patch.hardwareAcceleration === 'boolean') {
      writeHardwareAccelerationPref(patch.hardwareAcceleration);
    }
    if (typeof patch.globalHotkey === 'string') {
      const ok = registerGlobalHotkey(patch.globalHotkey);
      if (!ok) {
        const loc = currentLocale();
        return {
          ok: false,
          error: translatePair(
            loc,
            '全局快捷键注册失败（可能与其他应用冲突）',
            'Failed to register global shortcut (may conflict with another app)',
          ),
        };
      }
      refreshTrayMenu();
    }
    if (typeof patch.language === 'string') {
      refreshTrayMenu();
      const payload = { pref: appPrefs.language, locale: currentLocale() };
      for (const win of [mainWindow, quickWindow]) {
        if (win && !win.isDestroyed()) {
          win.webContents.send('system:language-changed', payload);
        }
      }
    }
    if (typeof patch.theme === 'string') {
      const normalized = normalizeThemePreference(patch.theme);
      appPrefs.theme = normalized;
      const isDark = applyThemePreference(normalized);
      broadcastThemeSync(normalized, isDark, _ev.sender);
    }
    if (typeof patch.approvalSound === 'string') {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('system:approval-sound-changed', appPrefs.approvalSound);
      }
    }
    try {
      await callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs });
    } catch {
      // ignore
    }
    return { ok: true, resolvedLocale: currentLocale() };
  });

  ipcMain.handle(
    'dialog:pick-file',
    async (_ev, options?: { title?: string; filters?: { name: string; extensions: string[] }[] }) => {
      const res = await dialog.showOpenDialog(mainWindow ?? BrowserWindow.getFocusedWindow()!, {
        title: options?.title ?? '选择文件',
        properties: ['openFile'],
        filters: options?.filters,
      });
      return res.canceled ? null : (res.filePaths[0] ?? null);
    },
  );

  ipcMain.handle(
    'dialog:pick-save',
    async (_ev, options?: { title?: string; defaultPath?: string }) => {
      const res = await dialog.showSaveDialog(mainWindow ?? BrowserWindow.getFocusedWindow()!, {
        title: options?.title ?? '保存文件',
        defaultPath: options?.defaultPath,
      });
      return res.canceled ? null : (res.filePath ?? null);
    },
  );

  ipcMain.handle(
    'ssh:save-public-key',
    async (_ev, defaultFilename: string, content: string) => {
      const safeName = path.basename(String(defaultFilename || 'asterwarden-key.pub'));
      const sshDir = path.join(os.homedir(), '.ssh');
      const res = await dialog.showSaveDialog(mainWindow ?? BrowserWindow.getFocusedWindow()!, {
        title: 'Export SSH Public Key (.pub)',
        defaultPath: path.join(sshDir, safeName),
        filters: [
          { name: 'SSH Public Key (*.pub)', extensions: ['pub'] },
          { name: 'All Files', extensions: ['*'] },
        ],
      });
      if (res.canceled || !res.filePath) return null;
      fs.mkdirSync(path.dirname(res.filePath), { recursive: true });
      fs.writeFileSync(res.filePath, `${String(content || '').trim()}\n`, {
        encoding: 'utf8',
        mode: 0o644,
      });
      return { path: res.filePath };
    },
  );

  ipcMain.handle('system:open-external', async (_ev, rawUrl: string) => {
    if (rawUrl.startsWith('https://') || rawUrl.startsWith('http://')) {
      await shell.openExternal(rawUrl);
    }
  });

  ipcMain.handle('system:relaunch', () => {
    isQuitting = true;
    app.relaunch();
    app.exit(0);
  });

  ipcMain.handle('cli:status', () => getCliStatus());
  ipcMain.handle('cli:install', () => installCliToPath());
  ipcMain.handle('cli:uninstall', () => uninstallCliFromPath());

  ipcMain.handle('system:version-info', () => {
    const ver = app.getVersion() || '1.1.0';
    return {
      appVersion: ver,
      coreVersion: ver,
      protocolSupport: 'Bitwarden V1 & V2',
      platform: process.platform,
      arch: process.arch,
    };
  });
  ipcMain.handle('update:get-state', () => updateState);
  ipcMain.handle('update:check', () => checkForDesktopUpdates(true));
  ipcMain.handle('update:download-install', () => downloadAndInstallDesktopUpdate());
  ipcMain.handle('update:skip', async (_ev, version: string) => {
    appPrefs.skippedUpdateVersion = (version || '').trim();
    updateState = {
      ...updateState,
      skipped:
        Boolean(updateState.latestVersion) &&
        compareSemver(appPrefs.skippedUpdateVersion, updateState.latestVersion || '') === 0,
    };
    broadcastUpdateState();
    try {
      await callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs });
    } catch {
      // ignore
    }
    return updateState;
  });

  // Silent background update check (only when enabled in settings)
  setTimeout(() => {
    triggerForegroundUpdateCheck();
  }, 10000);
  setInterval(() => {
    if (appPrefs.autoCheckUpdates) {
      void checkForDesktopUpdates(false);
    }
  }, 4 * 60 * 60 * 1000);

  ipcMain.handle('quick-access:hide', () => {
    quickWindow?.hide();
  });

  ipcMain.handle('main-window:show', (_ev, selectItemId?: string) => {
    quickWindow?.hide();
    if (!mainWindow || mainWindow.isDestroyed()) createMainWindow();
    mainWindow?.show();
    mainWindow?.focus();
    if (selectItemId) {
      mainWindow?.webContents.send('ui:select-item', selectItemId);
    }
  });
});

app.on('before-quit', () => {
  isQuitting = true;
  globalShortcut.unregisterAll();
  if (engineProc) {
    engineProc.kill();
    engineProc = null;
  }
});

app.on('window-all-closed', () => {
  if (!appPrefs.closeToTray) {
    app.quit();
  }
});
