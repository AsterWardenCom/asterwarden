import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const LINUX_AUTOSTART_DESKTOP_FILENAME = 'aster-warden.desktop';

export function resolveLinuxAutostartFile(
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = os.homedir(),
): string {
  const xdgConfig = typeof env.XDG_CONFIG_HOME === 'string' ? env.XDG_CONFIG_HOME.trim() : '';
  const configRoot = xdgConfig && path.isAbsolute(xdgConfig)
    ? xdgConfig
    : path.join(homeDir, '.config');
  return path.join(configRoot, 'autostart', LINUX_AUTOSTART_DESKTOP_FILENAME);
}

/**
 * Inside an AppImage, `process.execPath` points to an ephemeral `/tmp/.mount_*` path that
 * disappears on reboot. Prefer `process.env.APPIMAGE` when present.
 */
export function resolveLinuxAutoLaunchExecutable(
  env: NodeJS.ProcessEnv = process.env,
  execPath: string = process.execPath,
): string {
  const appImage = typeof env.APPIMAGE === 'string' ? env.APPIMAGE.trim() : '';
  if (appImage) {
    return appImage;
  }
  return execPath;
}

/**
 * Quote a single Exec argument according to the Freedesktop Desktop Entry specification.
 */
export function formatDesktopExecArg(arg: string): string {
  const escaped = arg
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/`/g, '\\`')
    .replace(/\$/g, '\\$')
    .replace(/%/g, '%%');
  return `"${escaped}"`;
}

export function buildLinuxAutostartDesktopEntry(
  executablePath: string,
  autoStartFlag = '--autostart',
): string {
  const execLine = `${formatDesktopExecArg(executablePath)} ${autoStartFlag}`;
  return [
    '[Desktop Entry]',
    'Type=Application',
    'Version=1.0',
    'Name=Aster Warden',
    'Comment=Open-Source Password Manager',
    `Exec=${execLine}`,
    'Icon=aster-warden',
    'Terminal=false',
    'StartupNotify=false',
    'X-GNOME-Autostart-enabled=true',
    '',
  ].join('\n');
}

export function isLinuxAutoLaunchEnabled(
  desktopFilePath: string = resolveLinuxAutostartFile(),
): boolean {
  try {
    const stat = fs.lstatSync(desktopFilePath);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const content = fs.readFileSync(desktopFilePath, 'utf8');
    if (!/^Exec=.+/m.test(content)) return false;
    if (/^Hidden\s*=\s*true\s*$/im.test(content)) return false;
    if (/^X-GNOME-Autostart-enabled\s*=\s*false\s*$/im.test(content)) return false;
    return true;
  } catch {
    return false;
  }
}

export function applyLinuxAutoLaunchSetting(
  enabled: boolean,
  options: {
    desktopFilePath?: string;
    executablePath?: string;
    autoStartFlag?: string;
  } = {},
): boolean {
  const desktopFilePath = options.desktopFilePath || resolveLinuxAutostartFile();
  if (!enabled) {
    try {
      const stat = fs.lstatSync(desktopFilePath);
      if (stat.isFile() || stat.isSymbolicLink()) {
        fs.unlinkSync(desktopFilePath);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        return false;
      }
    }
    return true;
  }

  const executablePath = options.executablePath || resolveLinuxAutoLaunchExecutable();
  if (!executablePath || /[\r\n\0]/.test(executablePath)) {
    return false;
  }

  try {
    const dir = path.dirname(desktopFilePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      const existing = fs.lstatSync(desktopFilePath);
      if (existing.isSymbolicLink()) {
        fs.unlinkSync(desktopFilePath);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        return false;
      }
    }
    const content = buildLinuxAutostartDesktopEntry(
      executablePath,
      options.autoStartFlag || '--autostart',
    );
    fs.writeFileSync(desktopFilePath, content, { encoding: 'utf8', mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}
