import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  canonicalManifestPayload,
  compareSemver,
  computeKeyId,
  DEFAULT_DOWNLOAD_TIMEOUT_MS,
  DEFAULT_MAX_INSTALLER_BYTES,
  DEFAULT_UPDATE_MANIFEST_URL,
  detectLinuxPackageFormat,
  downloadAndVerifyFile,
  fetchUpdateManifest,
  isAllowedInstallerExtension,
  pickPlatformAsset,
  RELEASE_MANIFEST_PUBLIC_KEYS,
  replaceLinuxAppImage,
  resolveUpdateConfig,
  validateAssetUrl,
  validateManifestUrl,
  validateRedirectedAssetUrl,
  validateReleasePageUrl,
  verifyManifestSignature,
} from '../electron/updater.ts';
import { signManifest } from '../../../scripts/generate-update-manifest.mjs';

function makeKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyId = computeKeyId(pubPem);
  return { pubPem, privPem, keyId, publicKeys: { [keyId]: pubPem } };
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

test('verifyManifestSignature: accepts valid Ed25519 signature and fails closed on tampering/unknown/empty keys', () => {
  const { privPem, keyId, publicKeys } = makeKeypair();
  const unsigned = {
    version: '1.3.9',
    coreVersion: '1.3.9',
    pubDate: '2026-12-29T00:00:00.000Z',
    releaseUrl: 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.9',
    notes: { en: 'Security release', 'zh-CN': '安全更新' },
    assets: {
      'win-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/asterwarden-desktop-1.3.9-win-x64-setup.exe',
        sha256: 'a'.repeat(64),
      },
    },
  };

  const signed = signManifest(unsigned, privPem);
  assert.equal(signed.signature.alg, 'Ed25519');
  assert.equal(signed.signature.keyId, keyId);
  assert.equal(verifyManifestSignature(signed, publicKeys), true);

  // Default RELEASE_MANIFEST_PUBLIC_KEYS fails closed when empty (or unknown keyId)
  assert.equal(
    verifyManifestSignature(signed, RELEASE_MANIFEST_PUBLIC_KEYS),
    Object.prototype.hasOwnProperty.call(RELEASE_MANIFEST_PUBLIC_KEYS, keyId),
  );
  assert.equal(verifyManifestSignature(signed, {}), false);
  assert.equal(verifyManifestSignature(signed, { ['f'.repeat(16)]: publicKeys[keyId] }), false);

  // Missing signature / wrong alg / tampered fields
  assert.equal(verifyManifestSignature(unsigned, publicKeys), false);
  assert.equal(
    verifyManifestSignature(
      { ...signed, signature: { ...signed.signature, alg: 'RSA-SHA256' } },
      publicKeys,
    ),
    false,
  );
  assert.equal(verifyManifestSignature({ ...signed, version: '1.4.0' }, publicKeys), false);
  assert.equal(
    verifyManifestSignature(
      {
        ...signed,
        assets: {
          'win-x64': {
            url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil.exe',
            sha256: 'a'.repeat(64),
          },
        },
      },
      publicKeys,
    ),
    false,
  );
  assert.equal(
    Buffer.isBuffer(canonicalManifestPayload(signed)) &&
      canonicalManifestPayload(signed).toString('utf8').startsWith('asterwarden-update-manifest-v1\n'),
    true,
  );
});

test('validateManifestUrl: allows only official asterwarden.com latest.json unless loopback enabled', () => {
  assert.equal(validateManifestUrl('https://www.asterwarden.com/updates/latest.json'), true);
  assert.equal(validateManifestUrl('https://asterwarden.com/updates/latest.json'), true);

  assert.equal(validateManifestUrl('http://www.asterwarden.com/updates/latest.json'), false);
  assert.equal(validateManifestUrl('https://www.asterwarden.com/other/latest.json'), false);
  assert.equal(validateManifestUrl('https://evil.com/updates/latest.json'), false);
  assert.equal(validateManifestUrl('https://user:pass@www.asterwarden.com/updates/latest.json'), false);
  assert.equal(validateManifestUrl('https://www.asterwarden.com:8443/updates/latest.json'), false);
  assert.equal(validateManifestUrl('http://127.0.0.1:8080/latest.json', false), false);
  assert.equal(validateManifestUrl('http://127.0.0.1:8080/latest.json', true), true);
  assert.equal(validateManifestUrl('http://localhost:8080/latest.json', true), true);
});

test('validateReleasePageUrl: allows only official GitHub releases pages', () => {
  assert.equal(validateReleasePageUrl('https://github.com/AsterWardenCom/asterwarden/releases'), true);
  assert.equal(
    validateReleasePageUrl('https://github.com/AsterWardenCom/asterwarden/releases/latest'),
    true,
  );
  assert.equal(
    validateReleasePageUrl('https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.8'),
    true,
  );

  // Reject download URLs, arbitrary HTTPS URLs, HTTP, or other orgs
  assert.equal(
    validateReleasePageUrl(
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8/setup.exe',
    ),
    false,
  );
  assert.equal(validateReleasePageUrl('https://github.com/evil/repo/releases'), false);
  assert.equal(validateReleasePageUrl('https://evil.com/releases'), false);
  assert.equal(validateReleasePageUrl('http://github.com/AsterWardenCom/asterwarden/releases'), false);
  assert.equal(
    validateReleasePageUrl('https://user:pass@github.com/AsterWardenCom/asterwarden/releases'),
    false,
  );
});

test('validateAssetUrl & validateRedirectedAssetUrl: strict host/path allowlists', () => {
  const validAsset =
    'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8/asterwarden-desktop-1.3.8-win-x64-setup.exe';
  assert.equal(validateAssetUrl(validAsset), true);

  // Reject arbitrary HTTPS, release tag pages, and CDN hosts as initial asset URL
  assert.equal(validateAssetUrl('https://evil.com/asterwarden-setup.exe'), false);
  assert.equal(
    validateAssetUrl('https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.8'),
    false,
  );
  assert.equal(
    validateAssetUrl('https://github.com/other/asterwarden/releases/download/v1.3.8/setup.exe'),
    false,
  );
  assert.equal(
    validateAssetUrl('https://objects.githubusercontent.com/github-production-release-asset/foo.exe'),
    false,
  );
  assert.equal(validateAssetUrl('http://127.0.0.1:9000/setup.exe', false), false);
  assert.equal(validateAssetUrl('http://127.0.0.1:9000/setup.exe', true), true);

  // Redirected asset URLs allow GitHub release CDN hosts
  assert.equal(validateRedirectedAssetUrl(validAsset), true);
  assert.equal(
    validateRedirectedAssetUrl(
      'https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345?X-Amz-Signature=abc',
    ),
    true,
  );
  assert.equal(
    validateRedirectedAssetUrl('https://release-assets.githubusercontent.com/asset/setup.exe'),
    true,
  );
  assert.equal(validateRedirectedAssetUrl('https://evil.com/payload.exe'), false);
  assert.equal(validateRedirectedAssetUrl('https://evil.com/payload.exe', true), false);
  assert.equal(
    validateRedirectedAssetUrl('http://objects.githubusercontent.com/foo.exe', false),
    false,
  );
});

test('Platform installer extension enforcement rejects .bat/.ps1 and enforces per-OS extensions', async () => {
  assert.equal(isAllowedInstallerExtension('setup.exe', 'win32'), true);
  assert.equal(isAllowedInstallerExtension('evil.bat', 'win32'), false);
  assert.equal(isAllowedInstallerExtension('evil.ps1', 'win32'), false);
  assert.equal(isAllowedInstallerExtension('app.dmg', 'win32'), false);

  assert.equal(isAllowedInstallerExtension('app.dmg', 'darwin'), true);
  assert.equal(isAllowedInstallerExtension('app.sh', 'darwin'), false);

  assert.equal(isAllowedInstallerExtension('app.AppImage', 'linux'), true);
  assert.equal(isAllowedInstallerExtension('app.deb', 'linux'), true);
  assert.equal(isAllowedInstallerExtension('app.sh', 'linux'), false);

  const badManifest = {
    version: '1.3.9',
    assets: {
      'win-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil.bat',
        sha256: 'b'.repeat(64),
      },
      'mac-arm64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil.ps1',
        sha256: 'b'.repeat(64),
      },
      'linux-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil.sh',
        sha256: 'b'.repeat(64),
      },
    },
  };
  assert.equal(pickPlatformAsset(badManifest, 'win32', 'x64', false), null);
  assert.equal(pickPlatformAsset(badManifest, 'darwin', 'arm64', false), null);
  assert.equal(pickPlatformAsset(badManifest, 'linux', 'x64', false), null);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-updater-ext-'));
  try {
    await assert.rejects(
      downloadAndVerifyFile({
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil.ps1',
        expectedSha256: 'b'.repeat(64),
        destDir: tmpDir,
        platform: 'win32',
      }),
      /disallowed|extension/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('compareSemver orders numeric prerelease segments properly', () => {
  assert.ok(compareSemver('1.3.8-beta.10', '1.3.8-beta.2') > 0);
  assert.ok(compareSemver('1.3.8', '1.3.8-beta.10') > 0);
  assert.equal(compareSemver('v1.3.8', '1.3.8'), 0);
});

test('AW-138-H20: resolveUpdateConfig ignores env override and disables loopback in packaged builds', () => {
  const packaged = resolveUpdateConfig({
    isPackaged: true,
    envUpdateUrl: 'http://127.0.0.1:9999/latest.json',
  });
  assert.equal(packaged.customUpdateUrl, '');
  assert.equal(packaged.allowLoopback, false);
  assert.equal(packaged.manifestUrl, DEFAULT_UPDATE_MANIFEST_URL);
  assert.equal(packaged.manifestUrl, 'https://www.asterwarden.com/updates/latest.json');

  const packagedHttps = resolveUpdateConfig({
    isPackaged: true,
    envUpdateUrl: 'https://evil.example/latest.json',
  });
  assert.equal(packagedHttps.allowLoopback, false);
  assert.equal(packagedHttps.manifestUrl, 'https://www.asterwarden.com/updates/latest.json');

  const devLoopback = resolveUpdateConfig({
    isPackaged: false,
    envUpdateUrl: '  http://127.0.0.1:8080/updates/latest.json  ',
  });
  assert.equal(devLoopback.customUpdateUrl, 'http://127.0.0.1:8080/updates/latest.json');
  assert.equal(devLoopback.allowLoopback, true);
  assert.equal(devLoopback.manifestUrl, 'http://127.0.0.1:8080/updates/latest.json');

  const devDefault = resolveUpdateConfig({ isPackaged: false, envUpdateUrl: '   ' });
  assert.equal(devDefault.allowLoopback, false);
  assert.equal(devDefault.manifestUrl, 'https://www.asterwarden.com/updates/latest.json');
});

test('AW-138-H20: rejects .bat/.cmd/.ps1/.vbs/.lnk installers even with query strings', async () => {
  const dangerousExts = ['.bat', '.cmd', '.ps1', '.vbs', '.lnk'];
  for (const ext of dangerousExts) {
    const bare = `evil${ext}`;
    const withQuery = `https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/evil${ext}?download=1&name=setup.exe`;
    const localWithQuery = `evil${ext}?name=setup.exe`;
    assert.equal(isAllowedInstallerExtension(bare, 'win32'), false, bare);
    assert.equal(isAllowedInstallerExtension(withQuery, 'win32'), false, withQuery);
    assert.equal(isAllowedInstallerExtension(localWithQuery, 'win32'), false, localWithQuery);

    const manifest = {
      version: '1.3.9',
      assets: {
        'win-x64': {
          url: withQuery,
          sha256: 'd'.repeat(64),
        },
      },
    };
    assert.equal(pickPlatformAsset(manifest, 'win32', 'x64', false), null);
  }

  assert.equal(
    isAllowedInstallerExtension(
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.9/asterwarden-setup.exe?dl=1',
      'win32',
    ),
    true,
  );
});

test('End-to-end loopback fetchUpdateManifest + downloadAndVerifyFile with signed manifest, redirect & SHA-256 verification', async () => {
  const { privPem, publicKeys } = makeKeypair();
  const payloadBytes = Buffer.from('MZ-synthetic-verified-windows-installer-payload-1.3.9');
  const payloadHash = sha256Hex(payloadBytes);

  let serverBaseUrl = '';
  let evilRedirectUrl = 'https://evil.example/installer.exe';

  const server = http.createServer((req, res) => {
    if (req.url === '/updates/latest.json') {
      const signed = signManifest(
        {
          version: '1.3.9',
          coreVersion: '1.3.9',
          releaseUrl: 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.9',
          assets: {
            'win-x64': {
              url: `${serverBaseUrl}/download/asterwarden-desktop-1.3.9-win-x64-setup.exe`,
              sha256: payloadHash,
            },
          },
        },
        privPem,
      );
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(signed));
      return;
    }

    if (req.url === '/updates/tampered.json') {
      const signed = signManifest(
        {
          version: '1.3.9',
          assets: {
            'win-x64': {
              url: `${serverBaseUrl}/download/asterwarden-desktop-1.3.9-win-x64-setup.exe`,
              sha256: payloadHash,
            },
          },
        },
        privPem,
      );
      signed.assets['win-x64'].sha256 = '0'.repeat(64);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(signed));
      return;
    }

    if (req.url === '/download/asterwarden-desktop-1.3.9-win-x64-setup.exe') {
      res.writeHead(302, {
        Location: `${serverBaseUrl}/cdn/asterwarden-desktop-1.3.9-win-x64-setup.exe`,
      });
      res.end();
      return;
    }

    if (req.url === '/cdn/asterwarden-desktop-1.3.9-win-x64-setup.exe') {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(payloadBytes.length),
      });
      res.end(payloadBytes);
      return;
    }

    if (req.url === '/download/evil-redirect.exe') {
      res.writeHead(302, { Location: evilRedirectUrl });
      res.end();
      return;
    }

    if (req.url?.startsWith('/download/loop-')) {
      const step = Number(req.url.slice('/download/loop-'.length, req.url.indexOf('.exe')));
      res.writeHead(302, { Location: `${serverBaseUrl}/download/loop-${step + 1}.exe` });
      res.end();
      return;
    }

    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  serverBaseUrl = `http://127.0.0.1:${addr.port}`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-updater-e2e-'));
  try {
    // 1. Fetch & verify signed manifest
    const manifest = await fetchUpdateManifest(
      `${serverBaseUrl}/updates/latest.json`,
      true,
      publicKeys,
    );
    assert.equal(manifest.version, '1.3.9');
    const picked = pickPlatformAsset(manifest, 'win32', 'x64', true);
    assert.ok(picked);

    // 2. Tampered manifest fails closed
    await assert.rejects(
      fetchUpdateManifest(`${serverBaseUrl}/updates/tampered.json`, true, publicKeys),
      /signature verification failed/i,
    );

    // 3. Download through 302 redirect + verify SHA-256
    const destDir = path.join(tmpDir, 'stage');
    const savedPath = await downloadAndVerifyFile({
      url: picked.url,
      expectedSha256: picked.sha256,
      destDir,
      allowLoopback: true,
      platform: 'win32',
      manifest,
      publicKeys,
    });
    assert.equal(path.basename(savedPath), 'asterwarden-desktop-1.3.9-win-x64-setup.exe');
    assert.deepEqual(fs.readFileSync(savedPath), payloadBytes);

    // 4. Redirect to disallowed external host fails
    await assert.rejects(
      downloadAndVerifyFile({
        url: `${serverBaseUrl}/download/evil-redirect.exe`,
        expectedSha256: payloadHash,
        destDir,
        allowLoopback: true,
        platform: 'win32',
      }),
      /not an allowed asset host/i,
    );

    // 5. Redirect loop > 5 hops fails
    await assert.rejects(
      downloadAndVerifyFile({
        url: `${serverBaseUrl}/download/loop-0.exe`,
        expectedSha256: payloadHash,
        destDir,
        allowLoopback: true,
        platform: 'win32',
      }),
      /Too many redirects/i,
    );

    // 6. SHA-256 mismatch fails & cleans up .part files
    await assert.rejects(
      downloadAndVerifyFile({
        url: picked.url,
        expectedSha256: 'c'.repeat(64),
        destDir: path.join(tmpDir, 'stage-bad-hash'),
        allowLoopback: true,
        platform: 'win32',
      }),
      /SHA-256 verification failed/i,
    );
    const badHashFiles = fs.readdirSync(path.join(tmpDir, 'stage-bad-hash'));
    assert.equal(badHashFiles.length, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('DSK-L03: downloadAndVerifyFile enforces 512 MiB default cap, chunk-level maxBytes, and AbortController timeout', async () => {
  assert.equal(DEFAULT_MAX_INSTALLER_BYTES, 512 * 1024 * 1024);
  assert.equal(DEFAULT_DOWNLOAD_TIMEOUT_MS, 5 * 60 * 1000);

  let serverBaseUrl = '';
  const openStalledResponses = [];
  const server = http.createServer((req, res) => {
    if (req.url === '/download/oversized-header.exe') {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(1024 * 1024),
      });
      res.end(Buffer.alloc(1024));
      return;
    }
    if (req.url === '/download/oversized-stream.exe') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.write(Buffer.alloc(600));
      res.write(Buffer.alloc(600));
      res.end();
      return;
    }
    if (req.url === '/download/stalled.exe') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.write(Buffer.from('MZ-partial'));
      openStalledResponses.push(res);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  serverBaseUrl = `http://127.0.0.1:${addr.port}`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-updater-l03-'));
  try {
    await assert.rejects(
      downloadAndVerifyFile({
        url: `${serverBaseUrl}/download/oversized-header.exe`,
        expectedSha256: 'e'.repeat(64),
        destDir: path.join(tmpDir, 'hdr'),
        allowLoopback: true,
        platform: 'win32',
        maxBytes: 1024,
      }),
      /exceeds maximum allowed file size/i,
    );

    const streamDir = path.join(tmpDir, 'stream');
    await assert.rejects(
      downloadAndVerifyFile({
        url: `${serverBaseUrl}/download/oversized-stream.exe`,
        expectedSha256: 'e'.repeat(64),
        destDir: streamDir,
        allowLoopback: true,
        platform: 'win32',
        maxBytes: 1000,
      }),
      /exceeds maximum allowed file size/i,
    );
    assert.equal(fs.readdirSync(streamDir).length, 0);

    const stallDir = path.join(tmpDir, 'stall');
    await assert.rejects(
      downloadAndVerifyFile({
        url: `${serverBaseUrl}/download/stalled.exe`,
        expectedSha256: 'e'.repeat(64),
        destDir: stallDir,
        allowLoopback: true,
        platform: 'win32',
        timeoutMs: 120,
      }),
      /timed out|abort/i,
    );
    assert.equal(fs.readdirSync(stallDir).length, 0);
  } finally {
    for (const r of openStalledResponses) {
      r.destroy();
    }
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Linux updater distinguishes .deb vs AppImage, falls back cleanly, and atomically replaces AppImage', () => {
  assert.equal(
    detectLinuxPackageFormat({ APPIMAGE: '/home/u/AsterWarden.AppImage' }, '/tmp/.mount_aw/aster-warden', () => true),
    'appimage',
  );
  assert.equal(
    detectLinuxPackageFormat({}, '/tmp/.mount_aw123/aster-warden', () => true),
    'appimage',
  );
  assert.equal(
    detectLinuxPackageFormat({}, '/opt/Aster Warden/aster-warden', () => false),
    'deb',
  );
  assert.equal(
    detectLinuxPackageFormat({}, '/custom/aster-warden', (p) => p === '/var/lib/dpkg/status'),
    'deb',
  );
  assert.equal(
    detectLinuxPackageFormat({}, '/custom/aster-warden', () => false),
    'appimage',
  );

  const debHash = 'a'.repeat(64);
  const appImgHash = 'b'.repeat(64);
  const fullManifest = {
    version: '1.3.10',
    assets: {
      'linux-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.10/asterwarden-desktop-1.3.10-linux-x86_64.AppImage',
        sha256: appImgHash,
      },
      'linux-x64-deb': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.10/asterwarden-desktop-1.3.10-linux-amd64.deb',
        sha256: debHash,
      },
    },
  };

  assert.equal(
    pickPlatformAsset(fullManifest, 'linux', 'x64', false, 'deb')?.sha256,
    debHash,
  );
  assert.equal(
    pickPlatformAsset(fullManifest, 'linux', 'x64', false, 'appimage')?.sha256,
    appImgHash,
  );

  // Older manifest without linux-x64-deb falls back cleanly to linux-x64 AppImage
  const legacyManifest = {
    version: '1.3.9',
    assets: { 'linux-x64': fullManifest.assets['linux-x64'] },
  };
  assert.equal(
    pickPlatformAsset(legacyManifest, 'linux', 'x64', false, 'deb')?.sha256,
    appImgHash,
  );

  // Atomic AppImage replacement test
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-appimage-swap-'));
  try {
    const staged = path.join(tmpDir, 'stage-new.AppImage');
    const target = path.join(tmpDir, 'AsterWarden.AppImage');
    fs.writeFileSync(staged, 'NEW_APPIMAGE_BINARY');
    fs.writeFileSync(target, 'OLD_APPIMAGE_BINARY');

    const swap = replaceLinuxAppImage(staged, target);
    assert.equal(swap.replaced, true);
    assert.equal(swap.targetPath, target);
    assert.equal(fs.readFileSync(target, 'utf8'), 'NEW_APPIMAGE_BINARY');
    assert.equal(fs.existsSync(staged), false);

    // Reject invalid/relative target paths
    const bad = replaceLinuxAppImage(target, 'relative/AsterWarden.AppImage');
    assert.equal(bad.replaced, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
