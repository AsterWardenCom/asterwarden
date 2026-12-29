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

  // Hicolor icon cache & desktop database refresh
  assert.match(afterInstall, /gtk-update-icon-cache -f -t \/usr\/share\/icons\/hicolor/);
  assert.match(afterInstall, /update-desktop-database \/usr\/share\/applications/);
  assert.match(afterRemove, /gtk-update-icon-cache -f -t \/usr\/share\/icons\/hicolor/);

  // Standard multi-size Linux hicolor icons (16..512) & StartupWMClass/syncDesktopName
  const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, 'package.json'), 'utf8'));
  assert.equal(pkg.build?.linux?.icon, 'build/icons');
  assert.equal(pkg.build?.linux?.syncDesktopName, true);
  assert.equal(pkg.build?.linux?.desktop?.entry?.StartupWMClass, 'aster-warden');
  for (const size of ['16x16.png', '32x32.png', '48x48.png', '128x128.png', '256x256.png', '512x512.png']) {
    assert.ok(
      fs.existsSync(path.join(desktopRoot, 'build/icons', size)),
      `Missing standard Linux hicolor icon apps/desktop/build/icons/${size}`,
    );
  }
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

test('React Rules of Hooks: zero conditional or after-return hook calls in desktop/extension/website TSX', () => {
  const ts = require('typescript');
  const repoRoot = path.resolve(desktopRoot, '../..');

  function walkTsx(dir) {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walkTsx(full));
      else if (full.endsWith('.tsx')) out.push(full);
    }
    return out;
  }

  function isHookCall(node) {
    if (!ts.isCallExpression(node)) return false;
    const expr = node.expression;
    const name = ts.isIdentifier(expr)
      ? expr.text
      : ts.isPropertyAccessExpression(expr)
        ? expr.name.text
        : '';
    return /^use[A-Z]/.test(name);
  }

  const violations = [];
  for (const rel of ['apps/desktop/src', 'apps/extension/src', 'apps/website/src']) {
    for (const file of walkTsx(path.join(repoRoot, rel))) {
      const text = fs.readFileSync(file, 'utf8');
      const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

      const checkComponentBody = (block, compName) => {
        let seenTopLevelReturn = false;
        const scanStmt = (node, conditional) => {
          if (ts.isFunctionLike(node)) return;
          if (ts.isCallExpression(node) && isHookCall(node) && (conditional || seenTopLevelReturn)) {
            const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
            violations.push(
              `${path.relative(repoRoot, file)}:${pos.line + 1} (${compName}, ${seenTopLevelReturn ? 'after-return' : 'conditional'})`,
            );
          }
          if (
            ts.isIfStatement(node) ||
            ts.isConditionalExpression(node) ||
            ts.isForStatement(node) ||
            ts.isForOfStatement(node) ||
            ts.isForInStatement(node) ||
            ts.isWhileStatement(node) ||
            ts.isSwitchStatement(node)
          ) {
            ts.forEachChild(node, (c) => scanStmt(c, true));
            return;
          }
          if (
            ts.isBinaryExpression(node) &&
            (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
              node.operatorToken.kind === ts.SyntaxKind.BarBarToken)
          ) {
            scanStmt(node.left, conditional);
            scanStmt(node.right, true);
            return;
          }
          ts.forEachChild(node, (c) => scanStmt(c, conditional));
        };

        for (const stmt of block.statements) {
          scanStmt(stmt, false);
          if (ts.isReturnStatement(stmt)) {
            seenTopLevelReturn = true;
          } else if (ts.isIfStatement(stmt)) {
            let hasReturn = false;
            const findRet = (n) => {
              if (ts.isFunctionLike(n)) return;
              if (ts.isReturnStatement(n)) {
                hasReturn = true;
                return;
              }
              ts.forEachChild(n, findRet);
            };
            findRet(stmt);
            if (hasReturn) seenTopLevelReturn = true;
          }
        }
      };

      const visit = (node) => {
        if (
          (ts.isFunctionDeclaration(node) ||
            ts.isFunctionExpression(node) ||
            ts.isArrowFunction(node)) &&
          node.body &&
          ts.isBlock(node.body)
        ) {
          let name = node.name ? node.name.text : '';
          if (!name && ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) {
            name = node.parent.name.text;
          }
          if (/^[A-Z]/.test(name)) {
            checkComponentBody(node.body, name);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }
  }

  assert.deepEqual(violations, [], `React hook ordering violations found:\n${violations.join('\n')}`);
});
