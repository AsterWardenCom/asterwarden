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
  session,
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
  computeKeyId,
  createInitialUpdateState,
  downloadAndVerifyFile,
  fetchUpdateManifest,
  isValidSha256Hex,
  pickPlatformAsset,
  RELEASE_MANIFEST_PUBLIC_KEYS,
  replaceLinuxAppImage,
  resolveUpdateConfig,
  validateAssetUrl,
  validateReleasePageUrl,
  verifyManifestSignature,
  type DesktopUpdateState,
  type UpdateManifest,
} from './updater';
import {
  applyLinuxAutoLaunchSetting,
  isLinuxAutoLaunchEnabled,
  resolveLinuxAutoLaunchExecutable,
  resolveLinuxAutostartFile,
} from './linux-autostart';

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
  (process.platform === 'darwin' && app.getLoginItemSettings().wasOpenedAtLogin);

function isAutoLaunchEnabled(): boolean {
  if (process.platform === 'linux') {
    return isLinuxAutoLaunchEnabled(resolveLinuxAutostartFile());
  }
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
  if (process.platform === 'linux') {
    applyLinuxAutoLaunchSetting(enabled, {
      desktopFilePath: resolveLinuxAutostartFile(),
      executablePath: resolveLinuxAutoLaunchExecutable(process.env, process.execPath),
      autoStartFlag: AUTOSTART_FLAG,
    });
    return;
  }
  if (enabled) {
    app.setLoginItemSettings({
      openAtLogin: true,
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
let mainWindowReady = false;
let tray: Tray | null = null;
let engineProc: ChildProcessWithoutNullStreams | null = null;
let isQuitting = false;

let rpcSeq = 1;
const pendingRpc = new Map<
  number,
  { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }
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
  showFavicons: boolean;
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
  showFavicons: false,
};

const DEFAULT_RELEASE_PAGE_URL = 'https://github.com/AsterWardenCom/asterwarden/releases';
const {
  manifestUrl: UPDATE_MANIFEST_URL,
  allowLoopback: ALLOW_LOOPBACK_UPDATES,
} = resolveUpdateConfig({
  isPackaged: app.isPackaged,
  envUpdateUrl: process.env.ASTERWARDEN_UPDATE_URL,
});
const FOREGROUND_UPDATE_THROTTLE_MS = 10 * 60 * 1000;
let updateState: DesktopUpdateState = createInitialUpdateState(app.getVersion() || '1.1.0');
let lastVerifiedManifest: UpdateManifest | null = null;
let updateBusy = false;
let updateWindowLocked = false;
let lastAutoUpdateCheckAt = 0;

export interface LockableDesktopWindow {
  isDestroyed(): boolean;
  setMinimizable?(minimizable: boolean): void;
  setMaximizable?(maximizable: boolean): void;
  setClosable?(closable: boolean): void;
  setTitleBarOverlay?(options: { color: string; symbolColor: string; height: number }): void;
}

export function applyUpdateWindowLock(
  win: LockableDesktopWindow | null | undefined,
  locked: boolean,
  isDark: boolean,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!win || win.isDestroyed()) return false;
  const enabled = !locked;
  try {
    win.setMinimizable?.(enabled);
  } catch {
    // ignore on unsupported platforms/WMs
  }
  try {
    win.setMaximizable?.(enabled);
  } catch {
    // ignore
  }
  try {
    win.setClosable?.(enabled);
  } catch {
    // ignore
  }
  if (platform === 'win32') {
    try {
      win.setTitleBarOverlay?.(titleBarOverlayForTheme(isDark, locked));
    } catch {
      // ignore
    }
  }
  return true;
}

function setUpdateWindowLocked(locked: boolean) {
  updateWindowLocked = locked;
  applyUpdateWindowLock(mainWindow, locked, nativeTheme.shouldUseDarkColors, process.platform);
}

function quitAppCleanly() {
  isQuitting = true;
  updateWindowLocked = false;
  if (mainWindow && !mainWindow.isDestroyed()) {
    try {
      mainWindow.setClosable(true);
    } catch {
      // ignore
    }
  }
  app.quit();
}

export async function launchWindowsInstallerDetached(
  installerPath: string,
  spawnFn: typeof spawn = spawn,
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    // Must use `detached: true` + `stdio: 'ignore'` + `shell: false`:
    // On Windows, libuv assigns every non-detached child (including all `execFile`
    // children) to `uv_global_job_handle_` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
    // so quitting Electron would immediately terminate the NSIS installer window too.
    const child = spawnFn(installerPath, [], {
      detached: true,
      stdio: 'ignore',
      windowsHide: false,
      shell: false,
    });
    child.once('error', reject);
    child.once('spawn', () => {
      child.unref();
      resolve();
    });
  });
}

function resolveActiveManifestPublicKeys(): Record<string, string> {
  if (app.isPackaged) {
    return RELEASE_MANIFEST_PUBLIC_KEYS;
  }
  const devPubPem = (process.env.ASTERWARDEN_DEV_UPDATE_PUBLIC_KEY || '').trim();
  if (!devPubPem) {
    return RELEASE_MANIFEST_PUBLIC_KEYS;
  }
  try {
    const keyId = computeKeyId(devPubPem);
    return { ...RELEASE_MANIFEST_PUBLIC_KEYS, [keyId]: devPubPem };
  } catch {
    return RELEASE_MANIFEST_PUBLIC_KEYS;
  }
}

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
    const publicKeys = resolveActiveManifestPublicKeys();
    const manifest = await fetchUpdateManifest(
      UPDATE_MANIFEST_URL,
      ALLOW_LOOPBACK_UPDATES,
      publicKeys,
    );
    if (!verifyManifestSignature(manifest, publicKeys)) {
      throw new Error('Update manifest signature verification failed');
    }
    lastVerifiedManifest = manifest;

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

    const safeReleaseUrl =
      manifest.releaseUrl && validateReleasePageUrl(manifest.releaseUrl, ALLOW_LOOPBACK_UPDATES)
        ? manifest.releaseUrl
        : DEFAULT_RELEASE_PAGE_URL;

    updateState = {
      ...updateState,
      status: hasUpdate ? 'available' : 'up_to_date',
      currentVersion,
      latestVersion: manifest.version,
      coreVersion: manifest.coreVersion || currentVersion,
      pubDate: manifest.pubDate || null,
      releaseUrl: safeReleaseUrl,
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
    lastVerifiedManifest = null;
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
  const publicKeys = resolveActiveManifestPublicKeys();
  if (!lastVerifiedManifest || !verifyManifestSignature(lastVerifiedManifest, publicKeys)) {
    return {
      ok: false,
      state: updateState,
      error: 'Update manifest signature verification failed',
    };
  }
  if (!updateState.assetUrl || !updateState.assetSha256) {
    if (
      updateState.releaseUrl &&
      validateReleasePageUrl(updateState.releaseUrl, ALLOW_LOOPBACK_UPDATES)
    ) {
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

  const verifiedAsset = pickPlatformAsset(
    lastVerifiedManifest,
    process.platform,
    process.arch,
    ALLOW_LOOPBACK_UPDATES,
  );
  if (
    !verifiedAsset ||
    verifiedAsset.url !== updateState.assetUrl ||
    verifiedAsset.sha256 !== updateState.assetSha256
  ) {
    return {
      ok: false,
      state: updateState,
      error: 'Update asset does not match verified manifest',
    };
  }

  const targetUrl = verifiedAsset.url;
  const targetSha256 = verifiedAsset.sha256;
  updateBusy = true;
  let quittingForUpdate = false;
  setUpdateWindowLocked(true);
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
    const updateRoot = path.join(app.getPath('userData'), 'updates');
    fs.mkdirSync(updateRoot, { recursive: true, mode: 0o700 });
    const updateRootStat = fs.lstatSync(updateRoot);
    if (updateRootStat.isSymbolicLink() || !updateRootStat.isDirectory()) {
      throw new Error('Unsafe update staging root');
    }
    try {
      fs.chmodSync(updateRoot, 0o700);
    } catch {
      // Best-effort on Windows
    }
    for (const entry of fs.readdirSync(updateRoot, { withFileTypes: true })) {
      if (entry.name.startsWith('stage-')) {
        try {
          fs.rmSync(path.join(updateRoot, entry.name), { recursive: true, force: true });
        } catch {
          // ignore locked/in-use stale stage directory
        }
      }
    }
    const destDir = fs.mkdtempSync(path.join(updateRoot, 'stage-'));
    const destDirStat = fs.lstatSync(destDir);
    if (destDirStat.isSymbolicLink() || !destDirStat.isDirectory()) {
      throw new Error('Unsafe update staging directory');
    }
    try {
      fs.chmodSync(destDir, 0o700);
    } catch {
      // Best-effort on Windows
    }
    const verifiedPath = await downloadAndVerifyFile({
      url: targetUrl,
      expectedSha256: targetSha256,
      destDir,
      allowLoopback: ALLOW_LOOPBACK_UPDATES,
      platform: process.platform,
      manifest: lastVerifiedManifest,
      publicKeys,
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
      await launchWindowsInstallerDetached(verifiedPath);
      quittingForUpdate = true;
      app.releaseSingleInstanceLock();
      setTimeout(() => {
        quitAppCleanly();
      }, 900);
    } else if (process.platform === 'darwin') {
      const openErr = await shell.openPath(verifiedPath);
      if (openErr) shell.showItemInFolder(verifiedPath);
    } else {
      const lowerPath = verifiedPath.toLowerCase();
      if (lowerPath.endsWith('.deb')) {
        const openErr = await shell.openPath(verifiedPath);
        if (openErr) shell.showItemInFolder(verifiedPath);
      } else if (lowerPath.endsWith('.appimage')) {
        try {
          fs.chmodSync(verifiedPath, 0o755);
        } catch {
          // ignore
        }
        const currentAppImage = (process.env.APPIMAGE || '').trim();
        if (currentAppImage) {
          const swap = replaceLinuxAppImage(verifiedPath, currentAppImage);
          if (swap.replaced) {
            quittingForUpdate = true;
            app.releaseSingleInstanceLock();
            await new Promise<void>((resolve, reject) => {
              const child = spawn(swap.targetPath, [], { detached: true, stdio: 'ignore' });
              child.once('error', reject);
              child.once('spawn', () => {
                child.unref();
                resolve();
              });
            });
            setTimeout(() => {
              quitAppCleanly();
            }, 300);
          } else {
            shell.showItemInFolder(verifiedPath);
          }
        } else {
          shell.showItemInFolder(verifiedPath);
        }
      } else {
        shell.showItemInFolder(verifiedPath);
      }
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
    if (!quittingForUpdate) {
      setUpdateWindowLocked(false);
    }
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
  const psExe = path.join(
    process.env.SystemRoot || 'C:\\Windows',
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe',
  );
  return new Promise((resolve, reject) => {
    execFile(
      psExe,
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

export const WIN_GET_USER_PATH_PS =
  "$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$false); if($k){ try { $k.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $k.Dispose() } }";

export const WIN_INSTALL_USER_PATH_PS =
  "$d=$env:AW_CLI_DIR; $n=$d.Trim().TrimEnd('\\'); $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true); if($k){ try { $p=$k.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $kind=[Microsoft.Win32.RegistryValueKind]::ExpandString; try { if($k.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::String -and (-not ($p -match '%'))){ $kind=[Microsoft.Win32.RegistryValueKind]::String } } catch {}; $items=@(); if($p){ $items=$p -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\\') -ine $n) } }; $items+=$d; $k.SetValue('Path',($items -join ';'),$kind) } finally { $k.Dispose() } }";

export const WIN_UNINSTALL_USER_PATH_PS =
  "$d=$env:AW_CLI_DIR; $n=$d.Trim().TrimEnd('\\'); $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true); if($k){ try { $p=$k.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); if($p){ $kind=[Microsoft.Win32.RegistryValueKind]::ExpandString; try { if($k.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::String -and (-not ($p -match '%'))){ $kind=[Microsoft.Win32.RegistryValueKind]::String } } catch {}; $items=$p -split ';' | Where-Object { $_ -and ($_.Trim().TrimEnd('\\') -ine $n) }; $k.SetValue('Path',($items -join ';'),$kind) } } finally { $k.Dispose() } }";

export function canReplaceCliTarget(targetPath: string, expectedRealBin: string): boolean {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ENOENT';
  }
  if (!st.isSymbolicLink()) {
    return false;
  }
  try {
    const linkTarget = fs.readlinkSync(targetPath);
    const resolved = fs.realpathSync(targetPath);
    if (resolved === expectedRealBin) return true;
    if (linkTarget.includes('Aster Warden')) return true;
  } catch {
    try {
      const rawTarget = fs.readlinkSync(targetPath);
      return rawTarget === expectedRealBin || rawTarget.includes('Aster Warden');
    } catch {
      return false;
    }
  }
  return false;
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
        const userPath = await runPowerShell(WIN_GET_USER_PATH_PS);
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
      await runPowerShell(WIN_INSTALL_USER_PATH_PS, { AW_CLI_DIR: binDir });
      return { ok: true, status: await getCliStatus() };
    }

    try {
      fs.chmodSync(binaryPath, 0o755);
    } catch {
      // ignore read-only mount
    }
    let realBin = binaryPath;
    try {
      realBin = fs.realpathSync(binaryPath);
    } catch {
      // ignore
    }
    const targets = ['/usr/local/bin/aw', path.join(os.homedir(), '.local', 'bin', 'aw')];
    let lastErr: unknown = null;
    for (const target of targets) {
      try {
        if (!canReplaceCliTarget(target, realBin)) {
          lastErr = new Error(`Refusing to overwrite non-AsterWarden binary at ${target}`);
          continue;
        }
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
      await runPowerShell(WIN_UNINSTALL_USER_PATH_PS, { AW_CLI_DIR: binDir });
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

function createMacMenuBarIcon(locked: boolean): Electron.NativeImage {
  const name16 = locked ? 'icon-16-locked.png' : 'icon-16.png';
  const name32 = locked ? 'icon-32-locked.png' : 'icon-32.png';
  const path16 = resolveAssetPath(name16);
  const path32 = resolveAssetPath(name32);

  // Build a proper 16x16pt HiDPI image (1x=16px, 2x=32px) so macOS's 22pt menu bar
  // renders a crisp, standard-sized icon instead of an oversized 32x32pt block.
  if (path16 || path32) {
    try {
      const icon = nativeImage.createEmpty();
      if (path16) {
        icon.addRepresentation({
          scaleFactor: 1.0,
          width: 16,
          height: 16,
          buffer: fs.readFileSync(path16),
        });
      }
      if (path32) {
        icon.addRepresentation({
          scaleFactor: 2.0,
          width: 32,
          height: 32,
          buffer: fs.readFileSync(path32),
        });
      }
      if (!icon.isEmpty()) return icon;
    } catch {
      // Fall through to resize fallback below
    }
  }

  const fallback = resolveAssetIcon(name32);
  if (!fallback.isEmpty()) {
    return fallback.resize({ width: 16, height: 16, quality: 'best' });
  }
  return resolveAssetIcon(name16);
}

function createTrayIcon(): Electron.NativeImage {
  if (process.platform === 'darwin') {
    return createMacMenuBarIcon(trayLocked);
  }
  // Windows & Linux Tray works best with crisp native PNG (16px/32px for DPI scaling)
  if (trayLocked) {
    const locked = resolveAssetIcon('icon-32-locked.png');
    if (!locked.isEmpty()) return locked;
    const locked16 = resolveAssetIcon('icon-16-locked.png');
    if (!locked16.isEmpty()) return locked16;
  }
  const img = resolveAssetIcon('icon-32.png');
  return img.isEmpty() ? resolveAssetIcon('icon-16.png') : img;
}

export interface NonStealingAlertWindow {
  isDestroyed(): boolean;
  isFocused(): boolean;
  isVisible(): boolean;
  isMinimized(): boolean;
  restore(): void;
  show(): void;
  focus(): void;
  flashFrame(flag: boolean): void;
}

export function alertWindowWithoutStealingFocus(
  win: NonStealingAlertWindow | null | undefined,
): 'focused' | 'flashed' | 'unavailable' {
  if (!win || win.isDestroyed()) return 'unavailable';
  if (win.isFocused()) return 'focused';
  try {
    win.flashFrame(true);
  } catch {
    // ignore on platforms where flashFrame is unsupported
  }
  return 'flashed';
}

function showMainWindowFromNotification() {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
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
    alertWindowWithoutStealingFocus(mainWindow);
    if (Notification.isSupported()) {
      const loc = currentLocale();
      const note = new Notification({
        title: 'Aster Warden · SSH Agent',
        body: translatePair(
          loc,
          'SSH 正在请求密钥，请在 30 秒内解锁保险库。',
          'Unlock your vault within 30 seconds to use SSH.',
        ),
        icon: createWindowIcon(),
      });
      note.on('click', showMainWindowFromNotification);
      note.show();
    }
  }
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('engine:event', payload);
  // A second renderer should never receive vault snapshots or approval requests.
  if (quickWindow && !quickWindow.isDestroyed() && ['ready', 'vault_updated'].includes(payload.event)) {
    quickWindow.webContents.send('engine:event', {event: 'quick_refresh', data: null});
  }
  // Deterministic non-stealing alert policy: never steal focus from other apps; notify via OS Notification + taskbar flash.
  if (
    (payload.event === 'ssh_sign_request' || payload.event === 'auth_request_push') &&
    mainWindow &&
    !mainWindow.isDestroyed()
  ) {
    if (Notification.isSupported()) {
      const loc = currentLocale();
      if (payload.event === 'auth_request_push') {
        const req = payload.data as { requestDeviceType?: string; fingerprintPhrase?: string } | null;
        const device = req?.requestDeviceType || translatePair(loc, '新设备', 'New device');
        const fp = req?.fingerprintPhrase ? ` (${req.fingerprintPhrase})` : '';
        const note = new Notification({
          title: translatePair(loc, '新设备登录请求', 'New Device Login Request'),
          body:
            translatePair(
              loc,
              '{device} 正在请求批准登录',
              '{device} wants to sign in',
            ).replace('{device}', device) + fp,
          icon: createWindowIcon(),
        });
        note.on('click', showMainWindowFromNotification);
        note.show();
      } else {
        const req = payload.data as { keyName?: string; algorithm?: string } | null;
        const keyDesc = req?.keyName || 'SSH Key';
        const algDesc = req?.algorithm ? ` (${req.algorithm})` : '';
        const note = new Notification({
          title: 'Aster Warden · SSH Agent',
          body: translatePair(
            loc,
            `SSH 签名请求：${keyDesc}${algDesc} — 点击前往桌面端审批`,
            `SSH signing request for ${keyDesc}${algDesc} — click to review`,
          ),
          icon: createWindowIcon(),
        });
        note.on('click', showMainWindowFromNotification);
        note.show();
      }
    }
    alertWindowWithoutStealingFocus(mainWindow);
  }
}

const ENGINE_STDERR_MAX_LINES = 100;
const ENGINE_STDERR_MAX_BYTES = 32 * 1024;
const ENGINE_RESTART_BASE_MS = 1000;
const ENGINE_RESTART_MAX_MS = 30_000;
const ENGINE_HEALTHY_RESET_MS = 30_000;
const ENGINE_MAX_CONSECUTIVE_CRASHES = 8;
const ENGINE_RPC_DEFAULT_TIMEOUT_MS = 30_000;
const ENGINE_RPC_SLOW_TIMEOUT_MS = 180_000;
const SLOW_ENGINE_METHODS = new Set([
  'sync',
  'sync_if_stale',
  'import_vault',
  'upload_attachment',
  'download_attachment',
  'webauthn_2fa',
  'export_vault',
  'export_cxf',
  'create_file_send',
  'check_hibp',
  'unlock_biometric',
  'login_password',
  'login_sso',
  'register_account',
]);

const engineStderrLines: string[] = [];
let engineStderrBytes = 0;
let engineCrashCount = 0;
let engineRestartTimer: ReturnType<typeof setTimeout> | null = null;
let engineHealthyTimer: ReturnType<typeof setTimeout> | null = null;

export function pushEngineStderrLine(
  rawLine: string,
  lines: string[] = engineStderrLines,
  state: { bytes: number } = {
    get bytes() {
      return engineStderrBytes;
    },
    set bytes(v: number) {
      engineStderrBytes = v;
    },
  },
) {
  let line = rawLine;
  let lineBytes = Buffer.byteLength(line, 'utf8');
  if (lineBytes > ENGINE_STDERR_MAX_BYTES) {
    line = Buffer.from(line, 'utf8').subarray(0, ENGINE_STDERR_MAX_BYTES).toString('utf8');
    lineBytes = Buffer.byteLength(line, 'utf8');
  }
  lines.push(line);
  state.bytes += lineBytes;
  while (lines.length > ENGINE_STDERR_MAX_LINES || state.bytes > ENGINE_STDERR_MAX_BYTES) {
    const removed = lines.shift();
    if (removed === undefined) break;
    state.bytes -= Buffer.byteLength(removed, 'utf8');
  }
}

function rejectAllPendingRpc(reason: string) {
  for (const [, entry] of pendingRpc) {
    clearTimeout(entry.timer);
    entry.reject(new Error(reason));
  }
  pendingRpc.clear();
}

function scheduleEngineRestart() {
  if (isQuitting || engineProc !== null || engineRestartTimer !== null) return;
  engineCrashCount += 1;
  if (engineCrashCount > ENGINE_MAX_CONSECUTIVE_CRASHES) {
    const tail = engineStderrLines.slice(-10).join('\n');
    console.error(
      `[AsterWarden] Engine crashed ${engineCrashCount} times consecutively; auto-restart halted.${tail ? `\n${tail}` : ''}`,
    );
    broadcastEvent({
      event: 'engine_crashed',
      data: { crashCount: engineCrashCount, halted: true },
    });
    return;
  }
  const delayMs = Math.min(
    ENGINE_RESTART_MAX_MS,
    ENGINE_RESTART_BASE_MS * Math.pow(2, engineCrashCount - 1),
  );
  engineRestartTimer = setTimeout(() => {
    engineRestartTimer = null;
    if (!isQuitting && engineProc === null) {
      startEngine();
    }
  }, delayMs);
}

function startEngine() {
  if (isQuitting || engineProc) return;
  if (engineRestartTimer) {
    clearTimeout(engineRestartTimer);
    engineRestartTimer = null;
  }
  if (engineHealthyTimer) {
    clearTimeout(engineHealthyTimer);
    engineHealthyTimer = null;
  }

  const bin = resolveEngineBinary();
  const proc = spawn(bin, [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  engineProc = proc;

  let terminated = false;
  const handleTermination = (reason: string) => {
    if (terminated) return;
    terminated = true;
    if (engineHealthyTimer) {
      clearTimeout(engineHealthyTimer);
      engineHealthyTimer = null;
    }
    if (engineProc === proc) {
      engineProc = null;
    }
    rejectAllPendingRpc(reason);
    if (!isQuitting) {
      scheduleEngineRestart();
    }
  };

  engineHealthyTimer = setTimeout(() => {
    engineHealthyTimer = null;
    if (engineProc === proc && !terminated) {
      engineCrashCount = 0;
    }
  }, ENGINE_HEALTHY_RESET_MS);

  proc.stdin.on('error', () => {
    // Handled by callEngine write callback / proc exit
  });

  const rl = readline.createInterface({ input: proc.stdout });
  rl.on('error', () => {});
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      if (typeof msg.id === 'number' && pendingRpc.has(msg.id)) {
        const entry = pendingRpc.get(msg.id)!;
        pendingRpc.delete(msg.id);
        clearTimeout(entry.timer);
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

  const stderrRl = readline.createInterface({ input: proc.stderr });
  stderrRl.on('error', () => {});
  proc.stderr.on('error', () => {});
  stderrRl.on('line', (line) => {
    pushEngineStderrLine(line);
  });

  proc.on('error', (err) => {
    pushEngineStderrLine(`[engine spawn error] ${err.message}`);
    handleTermination(`Rust 安全引擎启动失败: ${err.message}`);
  });

  proc.on('exit', (code, signal) => {
    handleTermination(
      `Rust 安全引擎已退出 (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
    );
  });
}

function callEngine<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  return new Promise((resolve, reject) => {
    const proc = engineProc;
    if (!proc || !proc.stdin.writable) {
      return reject(new Error('Rust 安全引擎尚未就绪'));
    }
    const id = rpcSeq++;
    const timeoutMs = SLOW_ENGINE_METHODS.has(method)
      ? ENGINE_RPC_SLOW_TIMEOUT_MS
      : ENGINE_RPC_DEFAULT_TIMEOUT_MS;
    const timer = setTimeout(() => {
      if (pendingRpc.delete(id)) {
        reject(new Error(`Rust 安全引擎调用超时 (${method}, ${timeoutMs}ms)`));
      }
    }, timeoutMs);
    pendingRpc.set(id, {
      resolve: (v) => resolve(v as T),
      reject,
      timer,
    });
    const line = JSON.stringify({ id, method, params }) + '\n';
    try {
      proc.stdin.write(line, (err) => {
        if (err && pendingRpc.delete(id)) {
          clearTimeout(timer);
          reject(new Error(`Rust 安全引擎写入失败: ${err.message}`));
        }
      });
    } catch (err) {
      if (pendingRpc.delete(id)) {
        clearTimeout(timer);
      }
      reject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

function normalizeThemePreference(value: unknown): 'system' | 'dark' | 'light' {
  return value === 'dark' || value === 'light' || value === 'system' ? value : 'system';
}

function applyThemePreference(mode: 'system' | 'dark' | 'light'): boolean {
  nativeTheme.themeSource = mode;
  const isDark = nativeTheme.shouldUseDarkColors;
  if (mainWindow && !mainWindow.isDestroyed() && process.platform === 'win32') {
    mainWindow.setTitleBarOverlay(titleBarOverlayForTheme(isDark, updateWindowLocked));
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

export function titleBarOverlayForTheme(isDark: boolean, dimmed = false) {
  if (dimmed) {
    return {
      // Match the dimmed modal backdrop (`bg-black/55`) over `--aw-sidebar` so
      // Windows DWM caption controls blend in while disabled during updates.
      color: isDark ? '#05070A' : '#6D6E6F',
      symbolColor: isDark ? '#475569' : '#4B5563',
      height: 35,
    };
  }
  return {
    // Opaque color matching `--aw-sidebar` so Windows DWM renders native hover
    // highlights on Minimize & Maximize (transparent `#00000000` hides their hover).
    color: isDark ? '#0B0F17' : '#F3F4F6',
    symbolColor: isDark ? '#CBD5E1' : '#334155',
    height: 35,
  };
}

export function isBlockedDevToolsShortcut(input: {
  key?: string;
  control?: boolean;
  meta?: boolean;
  shift?: boolean;
  alt?: boolean;
}): boolean {
  const keyUpper = (input.key || '').toUpperCase();
  if (keyUpper === 'F12') return true;
  if (input.control && input.shift && (keyUpper === 'I' || keyUpper === 'J' || keyUpper === 'C')) {
    return true;
  }
  if (input.meta && input.alt && (keyUpper === 'I' || keyUpper === 'J' || keyUpper === 'C')) {
    return true;
  }
  return false;
}

function loadRenderer(win: BrowserWindow, query?: Record<string, string>) {
  // Vault links must go through system:open-external, never a privileged renderer.
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', event => event.preventDefault());
  win.webContents.on('will-attach-webview', event => event.preventDefault());
  if (app.isPackaged) {
    win.webContents.on('before-input-event', (event, input) => {
      if (isBlockedDevToolsShortcut(input)) {
        event.preventDefault();
      }
    });
  }
  const devUrl = !app.isPackaged && process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    const qs = query ? `?${new URLSearchParams(query).toString()}` : '';
    void win.loadURL(`${devUrl}${qs}`);
    return;
  }
  const indexPath = path.resolve(__dirname, '..', 'dist', 'index.html');
  void win.loadFile(indexPath, query ? { query } : undefined);
}

export function applyContentProtection(
  win: { setContentProtection?: (enable: boolean) => void } | null | undefined,
): boolean {
  if (!win || typeof win.setContentProtection !== 'function') return false;
  try {
    win.setContentProtection(true);
    return true;
  } catch {
    return false;
  }
}

function createMainWindow(showWhenReady = true) {
  const isDark = nativeTheme.shouldUseDarkColors;
  mainWindowReady = false;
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
      devTools: !app.isPackaged,
    },
  });
  applyContentProtection(mainWindow);

  mainWindow.webContents.on('did-fail-load', (_e, code, desc, url) => {
    console.error(`[AsterWarden] did-fail-load: ${code} ${desc} (${url})`);
  });

  loadRenderer(mainWindow);

  mainWindow.once('ready-to-show', () => {
    mainWindowReady = true;
    if (showWhenReady) {
      mainWindow?.show();
    }
    void drainPendingPairingUrls();
  });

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
    try {
      mainWindow?.flashFrame(false);
    } catch {
      // ignore
    }
    triggerRevisionCheck();
    triggerForegroundUpdateCheck();
  });

  mainWindow.on('maximize', () => {
    mainWindow?.webContents.send('window:maximized-changed', true);
  });
  mainWindow.on('unmaximize', () => {
    mainWindow?.webContents.send('window:maximized-changed', false);
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting && updateWindowLocked) {
      event.preventDefault();
      return;
    }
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
      preload: path.join(__dirname, 'preload-quick.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
      devTools: !app.isPackaged,
    },
  });
  applyContentProtection(quickWindow);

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
        quitAppCleanly();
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
    if (
      app.isPackaged &&
      (process.platform === 'win32' || process.platform === 'darwin' || process.platform === 'linux')
    ) {
      if (res?.value?.autoLaunch === undefined) {
        applyAutoLaunchSetting(true);
        await callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs });
      } else if (appPrefs.autoLaunch && (!isAutoLaunchEnabled() || process.platform === 'linux')) {
        // NSIS / app upgrades or moved AppImage paths can leave OS startup entries missing or stale.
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

export const PAIRING_URL_RE = /^asterwarden:\/\/pair\/[a-p]{32}\/?$/;

export function isPairingUrl(raw: unknown): raw is string {
  return typeof raw === 'string' && PAIRING_URL_RE.test(raw);
}

export function createPairingQueue() {
  const queue: string[] = [];
  return {
    enqueue(argv: string[]): string | null {
      const link = argv.find((a) => isPairingUrl(a));
      if (!link) return null;
      if (!queue.includes(link)) queue.push(link);
      return link;
    },
    drainAll(): string[] {
      return queue.splice(0, queue.length);
    },
    size(): number {
      return queue.length;
    },
  };
}

const pendingPairingUrls = createPairingQueue();
let pairing = false;

async function handlePairing(argv: string[]) {
  const link = argv.find((a) => isPairingUrl(a));
  if (!link) return;
  if (!mainWindow || mainWindow.isDestroyed() || !mainWindowReady) {
    pendingPairingUrls.enqueue([link]);
    return;
  }
  if (pairing) {
    pendingPairingUrls.enqueue([link]);
    return;
  }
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
  } finally {
    pairing = false;
    void drainPendingPairingUrls();
  }
}

async function drainPendingPairingUrls() {
  if (pairing || !mainWindow || mainWindow.isDestroyed() || !mainWindowReady) return;
  const queued = pendingPairingUrls.drainAll();
  for (const url of queued) {
    await handlePairing([url]);
  }
}

export function validateExternalUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== 'string') return null;
  if (/[\u0000-\u001F\u007F]/.test(rawUrl)) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol === 'https:') {
      return parsed.toString();
    }
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]')
    ) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

const OPENSSH_PUBKEY_RE =
  /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]{16,}(?:\s+\S.*)?$/;

export function validateAndFormatSshPublicKey(
  defaultFilename: string,
  content: string,
): { safeName: string; line: string } {
  const raw = typeof content === 'string' ? content.trim() : '';
  if (!raw || /[\r\n\u0000-\u001F\u007F]/.test(raw) || !OPENSSH_PUBKEY_RE.test(raw)) {
    throw new Error('Invalid OpenSSH public key format');
  }
  const base = path
    .basename(String(defaultFilename || 'asterwarden-key.pub'))
    .replace(/[\r\n\u0000-\u001F\u007F]/g, '');
  const baseClean = !base || base === '.' || base === '..' ? 'asterwarden-key.pub' : base;
  const safeName = baseClean.toLowerCase().endsWith('.pub') ? baseClean : `${baseClean}.pub`;
  return { safeName, line: `${raw}\n` };
}

if (gotLock) {
  app.on('open-url', (ev, url) => {
    ev.preventDefault();
    if (!isPairingUrl(url)) return;
    if (mainWindow && !mainWindow.isDestroyed() && mainWindowReady) {
      void handlePairing([url]);
    } else {
      pendingPairingUrls.enqueue([url]);
    }
  });
  app.on('second-instance', (_ev, argv) => {
    void handlePairing(argv);
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (!mainWindow.isVisible()) mainWindow.show();
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

export const QUICK_ACCESS_ALLOWED_METHODS = new Set([
  'quick_snapshot',
  'quick_copy',
  'unlock_biometric',
]);

export function assertTrustedIpcSender(
  ev: Pick<Electron.IpcMainInvokeEvent, 'sender' | 'senderFrame'>,
  opts: {
    allowQuick?: boolean;
    mainWebContents?: unknown;
    quickWebContents?: unknown;
  } = {},
): 'main' | 'quick' {
  if (!ev?.senderFrame || !ev?.sender?.mainFrame || ev.senderFrame !== ev.sender.mainFrame) {
    throw new Error('Unauthorized IPC sender');
  }
  const mainWc =
    opts.mainWebContents !== undefined
      ? opts.mainWebContents
      : mainWindow && !mainWindow.isDestroyed()
        ? mainWindow.webContents
        : null;
  if (mainWc && ev.sender === mainWc) {
    return 'main';
  }
  if (opts.allowQuick) {
    const quickWc =
      opts.quickWebContents !== undefined
        ? opts.quickWebContents
        : quickWindow && !quickWindow.isDestroyed()
          ? quickWindow.webContents
          : null;
    if (quickWc && ev.sender === quickWc) {
      return 'quick';
    }
  }
  throw new Error('Unauthorized IPC sender');
}

if (gotLock) {
app.whenReady().then(async () => {
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });
  session.defaultSession.setPermissionCheckHandler(() => false);
  if (app.isPackaged) {
    Menu.setApplicationMenu(null);
  }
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
      mainWindow.setTitleBarOverlay(titleBarOverlayForTheme(isDark, updateWindowLocked));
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
  ipcMain.handle('engine:call', async (ev, method: string, params: Record<string, unknown>) => {
    const caller = assertTrustedIpcSender(ev, { allowQuick: true });
    const quick = caller === 'quick';
    if (quick && !QUICK_ACCESS_ALLOWED_METHODS.has(method)) {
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

  ipcMain.handle('vault:inspect-unconfirmed-create', async (ev, seq: number) => {
    assertTrustedIpcSender(ev);
    return callEngine('inspect_unconfirmed_create', { seq });
  });

  ipcMain.handle(
    'vault:resolve-unconfirmed-op',
    async (
      ev,
      seq: number,
      discard: boolean,
      options?: {
        matchedRemoteId?: string;
        matchedRemoteRevision?: string;
        expectedAttempts?: number;
        expectedDecisionToken?: string;
      },
    ) => {
      assertTrustedIpcSender(ev);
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

  ipcMain.handle('system:get-theme', (ev) => {
    assertTrustedIpcSender(ev, { allowQuick: true });
    return nativeTheme.shouldUseDarkColors;
  });

  ipcMain.handle('system:set-theme', (ev, mode: 'system' | 'dark' | 'light') => {
    assertTrustedIpcSender(ev);
    const normalized = normalizeThemePreference(mode);
    appPrefs = { ...appPrefs, theme: normalized };
    const isDark = applyThemePreference(normalized);
    broadcastThemeSync(normalized, isDark, ev.sender);
    void callEngine('set_setting', { key: 'desktop_shell_prefs', value: appPrefs }).catch(() => {});
    return isDark;
  });

  ipcMain.handle('system:get-prefs', (ev) => {
    assertTrustedIpcSender(ev, { allowQuick: true });
    return {
      ...appPrefs,
      resolvedLocale: currentLocale(),
      autoLaunch: app.isPackaged ? isAutoLaunchEnabled() : appPrefs.autoLaunch,
    };
  });

  ipcMain.handle('system:set-prefs', async (ev, patch: Partial<typeof appPrefs>) => {
    assertTrustedIpcSender(ev);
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
      broadcastThemeSync(normalized, isDark, ev.sender);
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
    async (ev, options?: { title?: string; filters?: { name: string; extensions: string[] }[] }) => {
      assertTrustedIpcSender(ev);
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
    async (ev, options?: { title?: string; defaultPath?: string }) => {
      assertTrustedIpcSender(ev);
      const res = await dialog.showSaveDialog(mainWindow ?? BrowserWindow.getFocusedWindow()!, {
        title: options?.title ?? '保存文件',
        defaultPath: options?.defaultPath,
      });
      return res.canceled ? null : (res.filePath ?? null);
    },
  );

  ipcMain.handle(
    'ssh:save-public-key',
    async (ev, defaultFilename: string, content: string) => {
      assertTrustedIpcSender(ev);
      const { safeName, line } = validateAndFormatSshPublicKey(defaultFilename, content);
      const sshDir = path.join(os.homedir(), '.ssh');
      fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
      try {
        fs.chmodSync(sshDir, 0o700);
      } catch {
        // Best-effort on Windows
      }
      const res = await dialog.showSaveDialog(mainWindow ?? BrowserWindow.getFocusedWindow()!, {
        title: 'Export SSH Public Key (.pub)',
        defaultPath: path.join(sshDir, safeName),
        filters: [{ name: 'SSH Public Key (*.pub)', extensions: ['pub'] }],
      });
      if (res.canceled || !res.filePath) return null;
      if (!res.filePath.toLowerCase().endsWith('.pub')) {
        throw new Error('Public key filename must end with .pub');
      }
      const targetDir = path.dirname(res.filePath);
      fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      if (path.resolve(targetDir) === path.resolve(sshDir)) {
        try {
          fs.chmodSync(targetDir, 0o700);
        } catch {
          // Best-effort on Windows
        }
      }
      try {
        if (fs.lstatSync(res.filePath).isSymbolicLink()) {
          throw new Error('Refusing to write SSH public key through a symlink');
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          throw err;
        }
      }
      fs.writeFileSync(res.filePath, line, {
        encoding: 'utf8',
        mode: 0o644,
      });
      return { path: res.filePath };
    },
  );

  ipcMain.handle('system:open-external', async (ev, rawUrl: string) => {
    assertTrustedIpcSender(ev);
    const safeUrl = validateExternalUrl(rawUrl);
    if (safeUrl) {
      await shell.openExternal(safeUrl);
    }
  });

  ipcMain.handle('system:relaunch', (ev) => {
    assertTrustedIpcSender(ev);
    isQuitting = true;
    app.relaunch();
    app.exit(0);
  });

  ipcMain.handle('window:minimize', (ev) => {
    assertTrustedIpcSender(ev);
    if (updateWindowLocked) return;
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.minimize();
    }
  });

  ipcMain.handle('window:toggle-maximize', (ev) => {
    assertTrustedIpcSender(ev);
    if (updateWindowLocked) {
      return Boolean(mainWindow && !mainWindow.isDestroyed() && mainWindow.isMaximized());
    }
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (mainWindow.isMaximized()) {
        mainWindow.unmaximize();
      } else {
        mainWindow.maximize();
      }
      return mainWindow.isMaximized();
    }
    return false;
  });

  ipcMain.handle('window:close', (ev) => {
    assertTrustedIpcSender(ev);
    if (updateWindowLocked) return;
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.close();
    }
  });

  ipcMain.handle('window:is-maximized', (ev) => {
    assertTrustedIpcSender(ev);
    return Boolean(mainWindow && !mainWindow.isDestroyed() && mainWindow.isMaximized());
  });

  ipcMain.handle('cli:status', (ev) => {
    assertTrustedIpcSender(ev);
    return getCliStatus();
  });
  ipcMain.handle('cli:install', (ev) => {
    assertTrustedIpcSender(ev);
    return installCliToPath();
  });
  ipcMain.handle('cli:uninstall', (ev) => {
    assertTrustedIpcSender(ev);
    return uninstallCliFromPath();
  });

  ipcMain.handle('system:version-info', (ev) => {
    assertTrustedIpcSender(ev);
    const ver = app.getVersion() || '1.1.0';
    return {
      appVersion: ver,
      coreVersion: ver,
      protocolSupport: 'Bitwarden V1 & V2',
      platform: process.platform,
      arch: process.arch,
    };
  });
  ipcMain.handle('update:get-state', (ev) => {
    assertTrustedIpcSender(ev);
    return updateState;
  });
  ipcMain.handle('update:check', (ev) => {
    assertTrustedIpcSender(ev);
    return checkForDesktopUpdates(true);
  });
  ipcMain.handle('update:download-install', (ev) => {
    assertTrustedIpcSender(ev);
    return downloadAndInstallDesktopUpdate();
  });
  ipcMain.handle('update:skip', async (ev, version: string) => {
    assertTrustedIpcSender(ev);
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

  ipcMain.handle('quick-access:hide', (ev) => {
    assertTrustedIpcSender(ev, { allowQuick: true });
    quickWindow?.hide();
  });

  ipcMain.handle('main-window:show', (ev, selectItemId?: string) => {
    assertTrustedIpcSender(ev, { allowQuick: true });
    quickWindow?.hide();
    if (!mainWindow || mainWindow.isDestroyed()) createMainWindow();
    mainWindow?.show();
    mainWindow?.focus();
    if (typeof selectItemId === 'string' && selectItemId) {
      mainWindow?.webContents.send('ui:select-item', selectItemId);
    }
  });
});
}

app.on('before-quit', () => {
  isQuitting = true;
  if (engineRestartTimer) {
    clearTimeout(engineRestartTimer);
    engineRestartTimer = null;
  }
  if (engineHealthyTimer) {
    clearTimeout(engineHealthyTimer);
    engineHealthyTimer = null;
  }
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
