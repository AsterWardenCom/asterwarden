import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);
const esbuild = require('esbuild');

function loadTsModule(entryRelPath) {
  const entryPath = path.join(desktopRoot, entryRelPath);
  const built = esbuild.buildSync({
    entryPoints: [entryPath],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'cjs',
    external: ['electron'],
  });
  const mod = { exports: {} };
  const fn = vm.runInThisContext(
    `(function(exports, require, module, __filename, __dirname) { ${built.outputFiles[0].text}\n})`,
    { filename: entryPath },
  );
  fn(mod.exports, require, mod, entryPath, path.dirname(entryPath));
  return mod.exports;
}

test('Ubuntu 24.04/26.04 .deb scripts configure chrome-sandbox and AppArmor userns profile safely', () => {
  const afterInstall = fs.readFileSync(
    path.join(desktopRoot, 'build/linux-after-install.sh'),
    'utf8',
  );
  const afterRemove = fs.readFileSync(
    path.join(desktopRoot, 'build/linux-after-remove.sh'),
    'utf8',
  );

  // SUID sandbox binary permissions with symlink guard
  assert.match(afterInstall, /SANDBOX_BIN="\/opt\/Aster Warden\/chrome-sandbox"/);
  assert.match(afterInstall, /\[ -f "\$SANDBOX_BIN" \] && \[ ! -L "\$SANDBOX_BIN" \]/);
  assert.match(afterInstall, /chown root:root "\$SANDBOX_BIN"/);
  assert.match(afterInstall, /chmod 4755 "\$SANDBOX_BIN"/);

  // Ubuntu 24.04+/26.04 AppArmor ABI 4.0 profile allowing userns
  assert.match(afterInstall, /APPARMOR_PROFILE="\/etc\/apparmor\.d\/aster-warden"/);
  assert.match(afterInstall, /\[ -f \/etc\/apparmor\.d\/abi\/4\.0 \]/);
  assert.match(afterInstall, /profile aster-warden "\/opt\/Aster Warden\/aster-warden" flags=\(unconfined\)/);
  assert.match(afterInstall, /\buserns,/);
  assert.match(afterInstall, /apparmor_parser -r -T -W "\$APPARMOR_PROFILE"/);

  // Clean unload & removal in after-remove
  assert.match(afterRemove, /APPARMOR_PROFILE="\/etc\/apparmor\.d\/aster-warden"/);
  assert.match(afterRemove, /apparmor_parser -R "\$APPARMOR_PROFILE"/);
  assert.match(afterRemove, /rm -f "\$APPARMOR_PROFILE"/);
});

test('Linux XDG autostart uses APPIMAGE path, escapes Exec safely, and toggles cleanly', () => {
  const {
    resolveLinuxAutostartFile,
    resolveLinuxAutoLaunchExecutable,
    buildLinuxAutostartDesktopEntry,
    isLinuxAutoLaunchEnabled,
    applyLinuxAutoLaunchSetting,
  } = loadTsModule('electron/linux-autostart.ts');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-linux-autostart-'));
  try {
    const customConfig = path.join(tmpRoot, 'xdg-cfg');
    const desktopFile = resolveLinuxAutostartFile({ XDG_CONFIG_HOME: customConfig }, tmpRoot);
    assert.equal(desktopFile, path.join(customConfig, 'autostart', 'aster-warden.desktop'));

    // Prefers APPIMAGE over ephemeral /tmp/.mount_* execPath
    assert.equal(
      resolveLinuxAutoLaunchExecutable(
        { APPIMAGE: '/home/user/Apps/Aster Warden $100%.AppImage' },
        '/tmp/.mount_aster-XYZ/aster-warden',
      ),
      '/home/user/Apps/Aster Warden $100%.AppImage',
    );
    assert.equal(
      resolveLinuxAutoLaunchExecutable({}, '/opt/Aster Warden/aster-warden'),
      '/opt/Aster Warden/aster-warden',
    );

    // Initially disabled
    assert.equal(isLinuxAutoLaunchEnabled(desktopFile), false);

    // Enable writes escaped Exec line with --autostart
    const okEnable = applyLinuxAutoLaunchSetting(true, {
      desktopFilePath: desktopFile,
      executablePath: '/home/user/Apps/Aster Warden $100%.AppImage',
      autoStartFlag: '--autostart',
    });
    assert.equal(okEnable, true);
    assert.equal(isLinuxAutoLaunchEnabled(desktopFile), true);

    const written = fs.readFileSync(desktopFile, 'utf8');
    assert.match(written, /\[Desktop Entry\]/);
    assert.match(
      written,
      /Exec="\/home\/user\/Apps\/Aster Warden \\\$100%%\.AppImage" --autostart/,
    );
    assert.match(written, /X-GNOME-Autostart-enabled=true/);

    // Respects Hidden=true as disabled
    const hiddenEntry = buildLinuxAutostartDesktopEntry('/opt/Aster Warden/aster-warden') + 'Hidden=true\n';
    fs.writeFileSync(desktopFile, hiddenEntry, 'utf8');
    assert.equal(isLinuxAutoLaunchEnabled(desktopFile), false);

    // Disable removes .desktop file
    assert.equal(applyLinuxAutoLaunchSetting(false, { desktopFilePath: desktopFile }), true);
    assert.equal(fs.existsSync(desktopFile), false);
    assert.equal(isLinuxAutoLaunchEnabled(desktopFile), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Linux main window exposes Minimize/Maximize/Close controls via trusted IPC', () => {
  const controlsSrc = fs.readFileSync(
    path.join(desktopRoot, 'src/components/WindowControls.tsx'),
    'utf8',
  );
  const appSrc = fs.readFileSync(path.join(desktopRoot, 'src/App.tsx'), 'utf8');
  const authSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/AuthScreen.tsx'), 'utf8');
  const preloadSrc = fs.readFileSync(path.join(desktopRoot, 'electron/preload.ts'), 'utf8');
  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');

  assert.match(controlsSrc, /windowMinimize/);
  assert.match(controlsSrc, /windowToggleMaximize/);
  assert.match(controlsSrc, /windowClose/);
  assert.match(controlsSrc, /if \(!isLinux\) return null/);

  assert.match(appSrc, /<WindowControls \/>/);
  assert.match(authSrc, /<WindowControls \/>/);

  for (const ch of ['window:minimize', 'window:toggle-maximize', 'window:close', 'window:is-maximized']) {
    assert.match(preloadSrc, new RegExp(ch.replace(':', '\\:')));
    assert.match(mainSrc, new RegExp(`ipcMain\\.handle\\('${ch}'`));
  }
});

test('macOS hides overlapping titlebar logo/name and sizes menu bar tray icon to 16pt HiDPI', () => {
  const appSrc = fs.readFileSync(path.join(desktopRoot, 'src/App.tsx'), 'utf8');
  const authSrc = fs.readFileSync(path.join(desktopRoot, 'src/components/AuthScreen.tsx'), 'utf8');
  const mainSrc = fs.readFileSync(path.join(desktopRoot, 'electron/main.ts'), 'utf8');

  assert.match(appSrc, /!\(window\.asterwarden\?\.platform === 'darwin' \|\| IS_MAC\)/);
  assert.match(authSrc, /!\(window\.asterwarden\?\.platform === 'darwin' \|\| IS_MAC\)/);

  assert.match(mainSrc, /if \(process\.platform === 'darwin'\)\s*\{\s*return createMacMenuBarIcon\(trayLocked\);/);
  assert.match(mainSrc, /scaleFactor:\s*1\.0,\s*width:\s*16,\s*height:\s*16/);
  assert.match(mainSrc, /scaleFactor:\s*2\.0,\s*width:\s*32,\s*height:\s*32/);
});
