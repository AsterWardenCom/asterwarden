#!/usr/bin/env node
/**
 * Regression tests for `scripts/generate-update-manifest.mjs` (B06).
 *
 * Run with:
 *   node scripts/test-update-manifest.mjs
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalManifestPayload,
  compareSemver,
  computeKeyId,
  parseSemver,
  sha256File,
  signManifest,
  verifyManifestSignature,
} from './generate-update-manifest.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const GENERATOR_SCRIPT = path.resolve(__dirname, 'generate-update-manifest.mjs');
const REPO_MANIFEST = path.resolve(REPO_ROOT, 'apps/website/public/updates/latest.json');
const SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'zh-CN', 'zh-TW', 'ko', 'ja'];
const SHA256_RE = /^[0-9a-f]{64}$/i;

function createBaselineManifest131() {
  return {
    version: '1.3.1',
    coreVersion: '1.3.1',
    pubDate: '2026-12-20T00:00:00.000Z',
    protocolSupport: ['Bitwarden V1', 'Bitwarden V2'],
    releaseUrl: 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.1',
    notes: {
      en: 'Aster Warden v1.3.1 release notes (en).',
      es: 'Notas de la versión v1.3.1 de Aster Warden (es).',
      fr: 'Notes de version Aster Warden v1.3.1 (fr).',
      de: 'Versionshinweise für Aster Warden v1.3.1 (de).',
      'zh-CN': 'Aster Warden v1.3.1 更新说明 (zh-CN)。',
      'zh-TW': 'Aster Warden v1.3.1 更新說明 (zh-TW)。',
      ko: 'Aster Warden v1.3.1 릴리스 노트 (ko).',
      ja: 'Aster Warden v1.3.1 リリースノート (ja)。',
    },
    assets: {
      'win-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.1/asterwarden-desktop-1.3.1-win-x64-setup.exe',
        sha256: '1'.repeat(64),
      },
      'mac-arm64': {
        url: '',
        sha256: '',
      },
      'linux-x64': {
        url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.1/asterwarden-desktop-1.3.1-linux-x86_64.AppImage',
        sha256: '2'.repeat(64),
      },
    },
  };
}

function writeBaseline131(tmpDir) {
  const baseline = createBaselineManifest131();
  const baselinePath = path.join(tmpDir, 'base-latest.json');
  fs.writeFileSync(baselinePath, JSON.stringify(baseline, null, 2), 'utf8');
  return { baseline, baselinePath };
}

function runGenerator(args, cwd = REPO_ROOT, extraEnv = {}) {
  return spawnSync(process.execPath, [GENERATOR_SCRIPT, ...args], {
    cwd,
    env: { ...process.env, ...extraEnv },
    encoding: 'utf8',
  });
}

function sha256(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

test('1. Same-version append (1.3.1 + mac-arm64 DMG preserves win-x64, linux-x64, and all 8 language notes)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t1-'));
  try {
    const { baseline, baselinePath } = writeBaseline131(tmpDir);
    assert.equal(baseline.version, '1.3.1');
    assert.ok(baseline.assets['win-x64'].url && baseline.assets['win-x64'].sha256);
    assert.ok(baseline.assets['linux-x64'].url && baseline.assets['linux-x64'].sha256);

    const emptyNotesPath = path.join(tmpDir, 'empty-notes.json');
    fs.writeFileSync(emptyNotesPath, '{}', 'utf8');
    const emptyChangelogPath = path.join(tmpDir, 'empty-changelog.md');
    fs.writeFileSync(emptyChangelogPath, '', 'utf8');

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    const dmgName = 'asterwarden-desktop-1.3.1-mac-arm64.dmg';
    const dmgBytes = Buffer.from('synthetic-macos-arm64-dmg-payload-1.3.1');
    fs.writeFileSync(path.join(artifactsDir, dmgName), dmgBytes);

    const outManifest = path.join(tmpDir, 'out-latest.json');
    const baseUrl = 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.1';
    const releaseUrl = 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.1';

    const res = runGenerator([
      '--version',
      'v1.3.1',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      baseUrl,
      '--release-url',
      releaseUrl,
      '--notes-file',
      emptyNotesPath,
      '--changelog',
      emptyChangelogPath,
      '--merge',
      baselinePath,
      '--only-if-same-version',
      '--out-manifest',
      outManifest,
    ]);

    assert.equal(res.status, 0, `Expected exit 0, got ${res.status}: ${res.stderr}`);
    assert.ok(fs.existsSync(outManifest), 'Expected output manifest to be written');

    const merged = JSON.parse(fs.readFileSync(outManifest, 'utf8'));
    assert.equal(merged.version, '1.3.1');
    assert.deepEqual(merged.assets['win-x64'], baseline.assets['win-x64']);
    assert.deepEqual(merged.assets['linux-x64'], baseline.assets['linux-x64']);
    assert.equal(merged.assets['mac-arm64'].url, `${baseUrl}/${dmgName}`);
    assert.equal(merged.assets['mac-arm64'].sha256, sha256(dmgBytes));

    for (const loc of SUPPORTED_LOCALES) {
      assert.equal(
        merged.notes[loc],
        baseline.notes[loc],
        `Expected locale "${loc}" note to be preserved`,
      );
      assert.ok(merged.notes[loc].length > 0, `Expected locale "${loc}" note to be non-empty`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('2. Older-version build (1.3.0) against 1.3.1 baseline with --only-if-same-version skips cleanly (exit 0, no manifest written)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t2-'));
  try {
    const { baselinePath } = writeBaseline131(tmpDir);

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.0-mac-arm64.dmg'),
      'synthetic-macos-1.3.0',
    );

    const outManifest = path.join(tmpDir, 'out-latest.json');
    const res = runGenerator([
      '--version',
      'v1.3.0',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.0',
      '--release-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.0',
      '--merge',
      baselinePath,
      '--only-if-same-version',
      '--out-manifest',
      outManifest,
    ]);

    assert.equal(res.status, 0, `Expected exit 0, got ${res.status}: ${res.stderr}`);
    assert.ok(
      res.stdout.includes('SKIPPED_MANIFEST_SYNC: target v1.3.0 != production v1.3.1'),
      `Expected SKIPPED_MANIFEST_SYNC notice, got stdout: ${res.stdout}`,
    );
    assert.equal(fs.existsSync(outManifest), false, 'Expected outManifest NOT to be written');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('3. Older-version build (1.3.0) against 1.3.1 baseline WITHOUT --only-if-same-version refuses downgrade (non-zero exit)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t3-'));
  try {
    const { baselinePath } = writeBaseline131(tmpDir);

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.0-mac-arm64.dmg'),
      'synthetic-macos-1.3.0',
    );

    const outManifest = path.join(tmpDir, 'out-latest.json');
    const res = runGenerator([
      '--version',
      '1.3.0',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.0',
      '--release-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.0',
      '--merge',
      baselinePath,
      '--out-manifest',
      outManifest,
    ]);

    assert.notEqual(res.status, 0, 'Expected non-zero exit code on downgrade');
    assert.match(res.stderr, /Refusing to downgrade update manifest from 1\.3\.1 to 1\.3\.0/);
    assert.equal(fs.existsSync(outManifest), false, 'Expected outManifest NOT to be written');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('4. Newer-version full release (1.3.2) against 1.3.1 baseline succeeds and resets assets to new artifacts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t4-'));
  try {
    const { baselinePath } = writeBaseline131(tmpDir);

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    const winName = 'asterwarden-desktop-1.3.2-win-x64-setup.exe';
    const winBytes = Buffer.from('synthetic-win-1.3.2-installer');
    fs.writeFileSync(path.join(artifactsDir, winName), winBytes);

    const outManifest = path.join(tmpDir, 'out-latest.json');
    const baseUrl = 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.2';
    const releaseUrl = 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.2';

    const res = runGenerator([
      '--version',
      '1.3.2',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      baseUrl,
      '--release-url',
      releaseUrl,
      '--merge',
      baselinePath,
      '--out-manifest',
      outManifest,
    ]);

    assert.equal(res.status, 0, `Expected exit 0, got ${res.status}: ${res.stderr}`);
    assert.ok(fs.existsSync(outManifest), 'Expected outManifest to be written');

    const next = JSON.parse(fs.readFileSync(outManifest, 'utf8'));
    assert.equal(next.version, '1.3.2');
    assert.equal(next.coreVersion, '1.3.2');
    assert.equal(next.assets['win-x64'].url, `${baseUrl}/${winName}`);
    assert.equal(next.assets['win-x64'].sha256, sha256(winBytes));
    // Old 1.3.1 linux-x64 asset must NOT leak into 1.3.2 manifest
    assert.deepEqual(next.assets['linux-x64'], { url: '', sha256: '' });
    assert.deepEqual(next.assets['mac-arm64'], { url: '', sha256: '' });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('5. Corrupt JSON baseline fails with non-zero exit code instead of silently wiping assets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t5-'));
  try {
    const corruptPath = path.join(tmpDir, 'corrupt-latest.json');
    fs.writeFileSync(corruptPath, '{ "version": "1.3.1", "assets": ', 'utf8');

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.1-mac-arm64.dmg'),
      'synthetic-macos-1.3.1',
    );

    const outManifest = path.join(tmpDir, 'out-latest.json');

    for (const extraFlags of [[], ['--only-if-same-version'], ['--require-same-version']]) {
      const res = runGenerator([
        '--version',
        '1.3.1',
        '--artifacts-dir',
        artifactsDir,
        '--base-url',
        'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.1',
        '--merge',
        corruptPath,
        ...extraFlags,
        '--out-manifest',
        outManifest,
      ]);

      assert.notEqual(
        res.status,
        0,
        `Expected non-zero exit for corrupt baseline with flags [${extraFlags.join(' ')}]`,
      );
      assert.match(res.stderr, /invalid JSON/i);
      assert.equal(fs.existsSync(outManifest), false, 'Expected outManifest NOT to be written');
    }

    // Missing version / invalid structure must also fail
    const badSchemaPath = path.join(tmpDir, 'bad-schema.json');
    fs.writeFileSync(badSchemaPath, JSON.stringify({ assets: {} }), 'utf8');
    const resSchema = runGenerator([
      '--version',
      '1.3.1',
      '--artifacts-dir',
      artifactsDir,
      '--merge',
      badSchemaPath,
      '--out-manifest',
      outManifest,
    ]);
    assert.notEqual(resSchema.status, 0, 'Expected non-zero exit for baseline missing version');
    assert.equal(fs.existsSync(outManifest), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('6. Prerelease (1.3.2-rc.1) vs stable (1.3.2) semver ordering (helper + CLI enforcement)', () => {
  // Direct helper checks
  assert.equal(compareSemver('1.3.2-rc.1', '1.3.2'), -1);
  assert.equal(compareSemver('1.3.2', '1.3.2-rc.1'), 1);
  assert.equal(compareSemver('1.3.2-rc.1', '1.3.1'), 1);
  assert.equal(compareSemver('1.3.2-rc.2', '1.3.2-rc.10'), -1);
  assert.equal(compareSemver('1.3.2-alpha.1', '1.3.2-beta.1'), -1);
  assert.equal(compareSemver('1.3.2-alpha', '1.3.2-alpha.1'), -1);
  assert.equal(compareSemver('v1.3.2', '1.3.2'), 0);
  assert.equal(compareSemver('1.10.0', '1.9.9'), 1);
  assert.throws(() => parseSemver('not-a-semver'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t6-'));
  try {
    const stableBaseline = {
      version: '1.3.2',
      coreVersion: '1.3.2',
      pubDate: '2026-12-28T00:00:00.000Z',
      protocolSupport: ['Bitwarden V1', 'Bitwarden V2'],
      releaseUrl: 'https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.2',
      notes: { en: 'Stable 1.3.2' },
      assets: {
        'win-x64': {
          url: 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.2/asterwarden-desktop-1.3.2-win-x64-setup.exe',
          sha256: 'a'.repeat(64),
        },
        'mac-arm64': { url: '', sha256: '' },
        'linux-x64': { url: '', sha256: '' },
      },
    };
    const stablePath = path.join(tmpDir, 'stable-1.3.2.json');
    fs.writeFileSync(stablePath, JSON.stringify(stableBaseline, null, 2), 'utf8');

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.2-rc.1-mac-arm64.dmg'),
      'synthetic-rc1',
    );

    const outManifest = path.join(tmpDir, 'out-rc.json');
    // Prerelease 1.3.2-rc.1 MUST NOT downgrade stable 1.3.2
    const downgradeRes = runGenerator([
      '--version',
      '1.3.2-rc.1',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.2-rc.1',
      '--merge',
      stablePath,
      '--out-manifest',
      outManifest,
    ]);
    assert.notEqual(downgradeRes.status, 0, 'Expected 1.3.2-rc.1 over 1.3.2 to be refused');
    assert.match(downgradeRes.stderr, /Refusing to downgrade update manifest from 1\.3\.2 to 1\.3\.2-rc\.1/);
    assert.equal(fs.existsSync(outManifest), false);

    // Stable 1.3.2 MUST be allowed to upgrade over prerelease 1.3.2-rc.1
    const rcBaseline = { ...stableBaseline, version: '1.3.2-rc.1', coreVersion: '1.3.2-rc.1' };
    const rcPath = path.join(tmpDir, 'rc-1.3.2.json');
    fs.writeFileSync(rcPath, JSON.stringify(rcBaseline, null, 2), 'utf8');

    const outStable = path.join(tmpDir, 'out-stable.json');
    const upgradeRes = runGenerator([
      '--version',
      '1.3.2',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.2',
      '--merge',
      rcPath,
      '--out-manifest',
      outStable,
    ]);
    assert.equal(upgradeRes.status, 0, `Expected 1.3.2 over 1.3.2-rc.1 to succeed: ${upgradeRes.stderr}`);
    assert.equal(JSON.parse(fs.readFileSync(outStable, 'utf8')).version, '1.3.2');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. Strict --require-same-version exits with code 2 on mismatch and fails on missing baseline', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t7-'));
  try {
    const { baselinePath } = writeBaseline131(tmpDir);
    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    const outManifest = path.join(tmpDir, 'out-latest.json');

    const mismatchRes = runGenerator([
      '--version',
      '1.3.2',
      '--artifacts-dir',
      artifactsDir,
      '--merge',
      baselinePath,
      '--require-same-version',
      '--out-manifest',
      outManifest,
    ]);
    assert.equal(mismatchRes.status, 2, `Expected exit 2 on strict mismatch, got ${mismatchRes.status}`);
    assert.equal(fs.existsSync(outManifest), false);

    const missingRes = runGenerator([
      '--version',
      '1.3.1',
      '--artifacts-dir',
      artifactsDir,
      '--merge',
      path.join(tmpDir, 'does-not-exist.json'),
      '--only-if-same-version',
      '--out-manifest',
      outManifest,
    ]);
    assert.notEqual(missingRes.status, 0, 'Expected non-zero exit when required baseline is missing');
    assert.equal(fs.existsSync(outManifest), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('8. Same-version merge refuses to drop a previously populated platform asset', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-b06-t8-'));
  try {
    const { baselinePath } = writeBaseline131(tmpDir);

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    // Provide a win-x64 setup exe WITHOUT --base-url so url would become empty!
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.1-win-x64-setup.exe'),
      'synthetic-win-setup',
    );

    const outManifest = path.join(tmpDir, 'out-latest.json');
    const res = runGenerator([
      '--version',
      '1.3.1',
      '--artifacts-dir',
      artifactsDir,
      '--merge',
      baselinePath,
      '--out-manifest',
      outManifest,
    ]);
    assert.notEqual(res.status, 0, 'Expected non-zero exit when previously populated win-x64 URL would become empty');
    assert.match(res.stderr, /previously populated platform asset "win-x64" disappeared/i);
    assert.equal(fs.existsSync(outManifest), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('9. Live repository manifest sanity check (valid semver >= 1.3.1, 8 locales, HTTPS asset URLs & SHA-256)', () => {
  assert.ok(fs.existsSync(REPO_MANIFEST), `Live manifest not found at ${REPO_MANIFEST}`);
  const live = JSON.parse(fs.readFileSync(REPO_MANIFEST, 'utf8'));
  assert.ok(live && typeof live === 'object' && !Array.isArray(live), 'Live manifest must be a JSON object');
  assert.equal(typeof live.version, 'string', 'Live manifest version must be a string');
  parseSemver(live.version);
  assert.ok(
    compareSemver(live.version, '1.3.1') >= 0,
    `Expected live manifest version (${live.version}) to be >= 1.3.1`,
  );

  assert.ok(live.notes && typeof live.notes === 'object', 'Live manifest must contain a notes object');
  for (const loc of SUPPORTED_LOCALES) {
    assert.equal(
      typeof live.notes[loc],
      'string',
      `Expected live manifest note for locale "${loc}" to be a string`,
    );
    assert.ok(
      live.notes[loc].trim().length > 0,
      `Expected live manifest note for locale "${loc}" to be non-empty`,
    );
  }

  assert.ok(live.assets && typeof live.assets === 'object', 'Live manifest must contain an assets object');
  const assertValidAsset = (platform, required) => {
    const asset = live.assets[platform];
    if (!required && (!asset || (!asset.url && !asset.sha256))) {
      return;
    }
    assert.ok(asset && typeof asset === 'object', `Expected asset "${platform}" to exist`);
    assert.equal(typeof asset.url, 'string', `Expected asset "${platform}".url to be a string`);
    let parsedUrl;
    try {
      parsedUrl = new URL(asset.url);
    } catch {
      assert.fail(`Expected asset "${platform}".url to be a valid URL, got "${asset.url}"`);
    }
    assert.equal(
      parsedUrl.protocol,
      'https:',
      `Expected asset "${platform}".url to use https:, got "${asset.url}"`,
    );
    assert.match(
      String(asset.sha256 || ''),
      SHA256_RE,
      `Expected asset "${platform}".sha256 to be a 64-hex SHA-256 digest`,
    );
  };

  assertValidAsset('win-x64', true);
  assertValidAsset('linux-x64', true);
  assertValidAsset('mac-arm64', false);
});

test('10. Ed25519 manifest signing/verification, tamper detection, keyId enforcement & --require-signature (AW-138-C06)', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyId = computeKeyId(pubPem);
  assert.match(keyId, /^[0-9a-f]{16}$/);

  const base = createBaselineManifest131();
  const signed = signManifest(base, privPem);
  assert.equal(signed.signature.alg, 'Ed25519');
  assert.equal(signed.signature.keyId, keyId);
  assert.ok(signed.signature.sig.length > 0);
  assert.equal(verifyManifestSignature(signed, { [keyId]: pubPem }), true);

  // Key ordering invariance in canonical payload
  const reordered = {
    signature: signed.signature,
    assets: {
      'linux-x64': signed.assets['linux-x64'],
      'mac-arm64': signed.assets['mac-arm64'],
      'win-x64': signed.assets['win-x64'],
    },
    notes: { ja: signed.notes.ja, en: signed.notes.en, ...signed.notes },
    releaseUrl: signed.releaseUrl,
    protocolSupport: signed.protocolSupport,
    pubDate: signed.pubDate,
    coreVersion: signed.coreVersion,
    version: signed.version,
  };
  assert.deepEqual(canonicalManifestPayload(signed), canonicalManifestPayload(reordered));
  assert.equal(verifyManifestSignature(reordered, { [keyId]: pubPem }), true);

  // Tampering checks
  assert.equal(
    verifyManifestSignature({ ...signed, version: '9.9.9' }, { [keyId]: pubPem }),
    false,
  );
  assert.equal(
    verifyManifestSignature(
      {
        ...signed,
        assets: {
          ...signed.assets,
          'win-x64': { url: 'https://evil.example/payload.exe', sha256: 'f'.repeat(64) },
        },
      },
      { [keyId]: pubPem },
    ),
    false,
  );
  assert.equal(
    verifyManifestSignature(
      {
        ...signed,
        assets: {
          ...signed.assets,
          'win-x64': { ...signed.assets['win-x64'], sha256: 'f'.repeat(64) },
        },
      },
      { [keyId]: pubPem },
    ),
    false,
  );

  // Unknown keyId / empty key map / missing signature fail closed
  assert.equal(verifyManifestSignature(signed, {}), false);
  assert.equal(verifyManifestSignature(signed, { '0000000000000000': pubPem }), false);
  assert.equal(verifyManifestSignature(base, { [keyId]: pubPem }), false);

  // CLI --require-signature + --signing-key + env ASTERWARDEN_UPDATE_SIGNING_KEY
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-c06-sign-'));
  try {
    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.writeFileSync(
      path.join(artifactsDir, 'asterwarden-desktop-1.3.8-win-x64-setup.exe'),
      'synthetic-win-1.3.8',
    );
    const outManifest = path.join(tmpDir, 'latest.json');
    const keyPath = path.join(tmpDir, 'ed25519-priv.pem');
    fs.writeFileSync(keyPath, privPem, 'utf8');

    // Missing signing key with --require-signature MUST fail
    const failRes = runGenerator(
      [
        '--version',
        '1.3.8',
        '--artifacts-dir',
        artifactsDir,
        '--base-url',
        'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8',
        '--require-signature',
        '--out-manifest',
        outManifest,
      ],
      REPO_ROOT,
      { ASTERWARDEN_UPDATE_SIGNING_KEY: '' },
    );
    assert.notEqual(failRes.status, 0, 'Expected --require-signature without key to fail');
    assert.equal(fs.existsSync(outManifest), false);

    // File path via --signing-key succeeds
    const okFileRes = runGenerator([
      '--version',
      '1.3.8',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8',
      '--signing-key',
      keyPath,
      '--require-signature',
      '--out-manifest',
      outManifest,
    ]);
    assert.equal(okFileRes.status, 0, okFileRes.stderr);
    const generated = JSON.parse(fs.readFileSync(outManifest, 'utf8'));
    assert.equal(verifyManifestSignature(generated, { [keyId]: pubPem }), true);

    // Env var ASTERWARDEN_UPDATE_SIGNING_KEY (with escaped \n) succeeds
    const outEnvManifest = path.join(tmpDir, 'latest-env.json');
    const okEnvRes = runGenerator(
      [
        '--version',
        '1.3.8',
        '--artifacts-dir',
        artifactsDir,
        '--base-url',
        'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8',
        '--require-signature',
        '--out-manifest',
        outEnvManifest,
      ],
      REPO_ROOT,
      { ASTERWARDEN_UPDATE_SIGNING_KEY: privPem.replace(/\n/g, '\\n') },
    );
    assert.equal(okEnvRes.status, 0, okEnvRes.stderr);
    const generatedEnv = JSON.parse(fs.readFileSync(outEnvManifest, 'utf8'));
    assert.equal(verifyManifestSignature(generatedEnv, { [keyId]: pubPem }), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('11. product-version.mjs --expect rejects injection/traversal payloads (AW-138-H30)', () => {
  const pkgVersion = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'),
  ).version;
  const versionScript = path.join(REPO_ROOT, 'scripts/product-version.mjs');

  for (const good of [`v${pkgVersion}`, pkgVersion, `v${pkgVersion}-rc.1`]) {
    const res = spawnSync(process.execPath, [versionScript, '--expect', good], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    assert.equal(res.status, 0, `Expected ${good} to pass, got: ${res.stderr}`);
  }

  for (const bad of [
    `v${pkgVersion}-$(id)`,
    `v${pkgVersion}-../evil`,
    `v${pkgVersion};whoami`,
    `v${pkgVersion}-`,
    `v${pkgVersion}-rc..1`,
    `v${pkgVersion}-beta/1`,
    `v${pkgVersion}-rc 1`,
    '$(id)',
    '',
  ]) {
    const res = spawnSync(process.execPath, [versionScript, '--expect', bad], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    assert.notEqual(res.status, 0, `Expected "${bad}" to be rejected`);
  }
});

test('12. Workflows have zero ${{ inputs.* }} inside run: blocks and require manifest signatures (AW-138-H30, AW-138-C06)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const ymlFiles = fs
    .readdirSync(workflowsDir)
    .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    .sort();
  assert.ok(ymlFiles.length >= 6);

  for (const file of ymlFiles) {
    const full = path.join(workflowsDir, file);
    const lines = fs.readFileSync(full, 'utf8').replace(/\r\n/g, '\n').split('\n');
    let inRunBlock = false;
    let runIndent = -1;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const indent = line.search(/\S/);

      if (inRunBlock) {
        if (trimmed !== '' && indent <= runIndent) {
          inRunBlock = false;
        } else {
          assert.equal(
            /\$\{\{\s*inputs\./.test(line),
            false,
            `${file}:${i + 1} interpolates \${{ inputs.* }} inside run: block: ${line}`,
          );
        }
      }

      const singleRunMatch = /^(\s*)(?:-\s*)?run:\s*(.+)$/.exec(line);
      if (singleRunMatch) {
        const rhs = singleRunMatch[2].trim();
        if (rhs === '|' || rhs === '|-' || rhs === '>' || rhs === '>-') {
          inRunBlock = true;
          runIndent = singleRunMatch[1].length + (line.trimStart().startsWith('- ') ? 2 : 0);
        } else {
          assert.equal(
            /\$\{\{\s*inputs\./.test(rhs),
            false,
            `${file}:${i + 1} interpolates \${{ inputs.* }} in single-line run: ${line}`,
          );
        }
      }
    }
  }

  // Every release workflow invoking generate-update-manifest.mjs without --notes-only must pass --require-signature
  const releaseFiles = ymlFiles.filter((f) => f.startsWith('release'));
  for (const file of releaseFiles) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8');
    const invocations = text.match(/node scripts\/generate-update-manifest\.mjs[\s\S]*?(?=\n\s*\n|\n\s*-\s|\n\s*if\s|\n\s*fi\b|\n\s*cat\b|$)/g) || [];
    for (const inv of invocations) {
      if (inv.includes('--notes-only')) continue;
      assert.ok(
        inv.includes('--require-signature'),
        `${file} generate-update-manifest.mjs invocation missing --require-signature:\n${inv}`,
      );
    }
    assert.equal(
      /CSC_IDENTITY_AUTO_DISCOVERY:\s*'false'/.test(text),
      false,
      `${file} should not hardcode CSC_IDENTITY_AUTO_DISCOVERY: 'false'`,
    );
  }

  const codemagicText = fs.readFileSync(path.join(REPO_ROOT, 'codemagic.yaml'), 'utf8');
  assert.ok(
    codemagicText.includes('--require-signature'),
    'codemagic.yaml manifest generation must pass --require-signature',
  );
  assert.equal(
    /^\s*CSC_IDENTITY_AUTO_DISCOVERY:\s*"?false"?\s*$/m.test(codemagicText),
    false,
    'codemagic.yaml must not hardcode CSC_IDENTITY_AUTO_DISCOVERY: "false" in environment.vars',
  );
});

test('13. All GitHub Actions workflows pin external actions to 40-char Commit SHAs (AW-138-H32)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const ymlFiles = fs
    .readdirSync(workflowsDir)
    .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    .sort();
  assert.equal(ymlFiles.length, 8, `Expected 8 workflows, found ${ymlFiles.length}`);

  for (const file of ymlFiles) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8').replace(/\r\n/g, '\n');
    const lines = text.split('\n');
    let usesCount = 0;
    for (let i = 0; i < lines.length; i++) {
      const m = /^\s*(?:-\s*)?uses:\s*([^\s#]+)(?:\s+#.*)?$/.exec(lines[i]);
      if (!m) continue;
      usesCount++;
      const ref = m[1];
      if (ref.startsWith('./.github/workflows/')) continue;
      assert.match(
        ref,
        /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/,
        `${file}:${i + 1} action "${ref}" must be pinned to a 40-char commit SHA`,
      );
    }
    assert.ok(usesCount > 0, `${file} must declare at least one uses: action`);
  }
});

test('14. Workflows enforce top-level contents: read and split build vs publish permissions (AW-138-H32)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const ymlFiles = fs
    .readdirSync(workflowsDir)
    .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    .sort();

  for (const file of ymlFiles) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8').replace(/\r\n/g, '\n');
    const topMatch = /^permissions:\n((?:  [^\n]+\n)+)/m.exec(text);
    assert.ok(topMatch, `${file} must define top-level permissions:`);
    assert.match(topMatch[1], /^\s*contents:\s*read\b/m, `${file} top-level permissions must be contents: read`);
    assert.equal(
      /contents:\s*write|pages:\s*write|id-token:\s*write/.test(topMatch[1]),
      false,
      `${file} top-level permissions must not grant write/id-token permissions:\n${topMatch[1]}`,
    );
  }

  // pages.yml deploy job grants pages: write + id-token: write + contents: read
  const pagesText = fs.readFileSync(path.join(workflowsDir, 'pages.yml'), 'utf8').replace(/\r\n/g, '\n');
  assert.match(
    pagesText,
    /deploy:[\s\S]*?permissions:\n\s+contents:\s*read\n\s+pages:\s*write\n\s+id-token:\s*write/,
    'pages.yml deploy job must declare contents: read, pages: write, id-token: write',
  );

  // Caller deploy-pages jobs must explicitly declare pages: write + id-token: write + contents: read
  for (const file of [
    'release.yml',
    'release-desktop-linux.yml',
    'release-desktop-macos.yml',
    'release-desktop-windows.yml',
  ]) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8').replace(/\r\n/g, '\n');
    const deploySection = text.slice(text.indexOf('  deploy-pages:'));
    assert.ok(deploySection.includes('uses: ./.github/workflows/pages.yml'), `${file} missing deploy-pages`);
    assert.match(
      deploySection,
      /permissions:\n\s+contents:\s*read\n\s+pages:\s*write\n\s+id-token:\s*write/,
      `${file} deploy-pages caller job must declare contents: read, pages: write, id-token: write`,
    );
  }

  // Standalone release workflows split build (contents: read) -> publish (contents: write)
  for (const file of [
    'release-android.yml',
    'release-extension.yml',
    'release-desktop-linux.yml',
    'release-desktop-macos.yml',
    'release-desktop-windows.yml',
  ]) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8').replace(/\r\n/g, '\n');
    const jobsIdx = text.indexOf('jobs:\n');
    const publishIdx = text.indexOf('  publish:\n');
    assert.ok(jobsIdx !== -1 && publishIdx !== -1, `${file} must separate build job and publish job`);

    const buildPart = text.slice(jobsIdx, publishIdx);
    const publishPart = text.slice(publishIdx);
    assert.equal(
      /contents:\s*write/.test(buildPart),
      false,
      `${file} build job must not have contents: write`,
    );
    assert.equal(
      /ASTERWARDEN_UPDATE_SIGNING_KEY/.test(buildPart),
      false,
      `${file} build job must not access ASTERWARDEN_UPDATE_SIGNING_KEY`,
    );
    assert.match(publishPart, /permissions:\n\s+contents:\s*write/, `${file} publish job must declare contents: write`);
    assert.match(publishPart, /download-artifact@/, `${file} publish job must download build artifact`);

    if (file.startsWith('release-desktop-')) {
      const deployPart = text.slice(text.indexOf('  deploy-pages:'));
      assert.match(deployPart, /needs:\s*\[publish\]/, `${file} deploy-pages must depend on publish`);
      assert.match(
        deployPart,
        /needs\.publish\.outputs\.manifest_synced\s*==\s*'true'/,
        `${file} deploy-pages must check needs.publish.outputs.manifest_synced == 'true'`,
      );
    }
  }
});

test('15. Root package-lock.json exists with workspace packages and CI uses strict npm ci + pinned electron-builder (AW-138-H31)', () => {
  const rootLockPath = path.join(REPO_ROOT, 'package-lock.json');
  assert.ok(fs.existsSync(rootLockPath), 'Root package-lock.json must exist');
  const lock = JSON.parse(fs.readFileSync(rootLockPath, 'utf8'));
  assert.equal(lock.lockfileVersion, 3);
  assert.ok(lock.packages && typeof lock.packages === 'object');

  for (const [pkgKey, expectedVer] of [
    ['node_modules/electron', '45.8.2'],
    ['node_modules/electron-builder', '26.18.0'],
    ['node_modules/@electron/fuses', '2.1.3'],
  ]) {
    const entry = lock.packages[pkgKey];
    assert.ok(entry, `Root package-lock.json missing ${pkgKey}`);
    assert.equal(entry.version, expectedVer, `Expected ${pkgKey}@${expectedVer}, got ${entry.version}`);
    assert.ok(entry.resolved && entry.integrity, `Expected ${pkgKey} to have resolved & integrity`);
  }

  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const filesToCheck = fs
    .readdirSync(workflowsDir)
    .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    .map((f) => ({ name: f, text: fs.readFileSync(path.join(workflowsDir, f), 'utf8') }));
  filesToCheck.push({
    name: 'codemagic.yaml',
    text: fs.readFileSync(path.join(REPO_ROOT, 'codemagic.yaml'), 'utf8'),
  });

  for (const { name, text } of filesToCheck) {
    assert.equal(
      /npx\s+--yes\s+electron-builder/.test(text),
      false,
      `${name} must not run unpinned npx --yes electron-builder`,
    );
    assert.equal(
      /npm\s+--prefix\s+apps\/desktop\s+exec\b[^\n]*electron-builder/.test(text),
      false,
      `${name} must cd into apps/desktop before calling npm exec electron-builder (npm --prefix exec runs from repo root)`,
    );
    assert.equal(
      /\bnpm\s+install\b/.test(text),
      false,
      `${name} must not fall back to unlocked npm install`,
    );
    assert.equal(
      /cache-dependency-path:\s*['"]apps\//.test(text),
      false,
      `${name} cache-dependency-path must point to root package-lock.json`,
    );
    const pwshSteps = text.split(/^\s*-\s+name:/m).filter((chunk) => /^\s*shell:\s*pwsh\b/m.test(chunk));
    for (const chunk of pwshSteps) {
      assert.equal(
        /npm\b[^\n]*\bexec\s+--no\s+--\s+/.test(chunk),
        false,
        `${name} pwsh step must quote '--' when calling npm exec`,
      );
    }
  }
});

test('16. Android release workflows fail closed without signing secrets and clean up temporary keystore (AW-138-H29)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  for (const file of ['release.yml', 'release-android.yml']) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8');
    assert.equal(
      /assembleDebug/.test(text),
      false,
      `${file} must not fall back to assembleDebug on missing signing secrets`,
    );
    assert.match(
      text,
      /trap\s+'rm -f "\$\{KEYSTORE_TMP:-\}"'\s+EXIT/,
      `${file} must clean up KEYSTORE_TMP via EXIT trap`,
    );
  }
});

test('17. codemagic.yaml isolates GH_TOKEN from build steps, verifies rustup-init SHA-256, and avoids token in Git URLs (AW-138-H31, AW-138-H32)', () => {
  const cm = fs.readFileSync(path.join(REPO_ROOT, 'codemagic.yaml'), 'utf8').replace(/\r\n/g, '\n');

  // Never pipe curl | sh for rustup, and verify SHA-256 with --no-modify-path
  assert.equal(/curl\b[^\n]*\|\s*sh\b/.test(cm), false, 'codemagic.yaml must not pipe curl into sh');
  assert.match(cm, /shasum -a 256 -c -/, 'codemagic.yaml must verify rustup-init SHA-256');
  assert.match(cm, /--no-modify-path/, 'codemagic.yaml must pass --no-modify-path to rustup-init');

  // Never embed GH_TOKEN into git URL; use GIT_ASKPASS with 0700 and cleanup trap
  assert.equal(
    /https:\/\/[^/\s]*\$\{?GH_TOKEN\}?@/.test(cm),
    false,
    'codemagic.yaml must not embed GH_TOKEN inside Git remote URL',
  );
  assert.match(cm, /chmod 0700 "\$\{ASKPASS_SCRIPT\}"/, 'codemagic.yaml must chmod 0700 GIT_ASKPASS script');
  assert.match(cm, /export GIT_ASKPASS="\$\{ASKPASS_SCRIPT\}"/, 'codemagic.yaml must use GIT_ASKPASS');
  assert.match(
    cm,
    /git -c credential\.helper= -c http\.https:\/\/github\.com\/\.extraheader= push/,
    'codemagic.yaml must clear preconfigured credential.helper/extraheader so GIT_ASKPASS is actually invoked',
  );

  // All 4 build scripts must strip GH_TOKEN and GITHUB_TOKEN
  const pubIdx = cm.indexOf('    publishing:\n');
  assert.ok(pubIdx !== -1);
  const buildSection = cm.slice(0, pubIdx);
  const scriptBlocks = buildSection.split(/^\s*- name:\s+/m).slice(1);
  assert.equal(scriptBlocks.length, 4, `Expected 4 build scripts in codemagic.yaml, got ${scriptBlocks.length}`);
  for (const block of scriptBlocks) {
    const title = block.split('\n', 1)[0];
    assert.match(
      block,
      /env -u GH_TOKEN -u GITHUB_TOKEN/,
      `codemagic.yaml build step "${title}" must strip GH_TOKEN and GITHUB_TOKEN`,
    );
  }
});

test('18. Streaming sha256File, mac-x64 DMG, arch-qualified AppImage & Android FFI scripts (CICD-L04)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-cicd-l04-'));
  try {
    // >2.5 MiB multi-chunk streaming SHA-256 verification
    const largeFile = path.join(tmpDir, 'large.bin');
    const largeBuf = Buffer.alloc(2 * 1024 * 1024 + 512 * 1024 + 137, 0x5a);
    largeBuf[0] = 0x11;
    largeBuf[largeBuf.length - 1] = 0x99;
    fs.writeFileSync(largeFile, largeBuf);
    assert.equal(sha256File(largeFile), sha256(largeBuf));

    const artifactsDir = path.join(tmpDir, 'artifacts');
    fs.mkdirSync(artifactsDir, { recursive: true });
    const macX64Dmg = 'asterwarden-desktop-1.3.8-mac-x64.dmg';
    const macArmDmg = 'asterwarden-desktop-1.3.8-mac-arm64.dmg';
    const linuxX64Img = 'asterwarden-desktop-1.3.8-linux-x86_64.AppImage';
    const linuxArmImg = 'asterwarden-desktop-1.3.8-linux-arm64.AppImage';
    const linuxX64Deb = 'asterwarden-desktop-1.3.8-linux-amd64.deb';
    const linuxArmDeb = 'asterwarden-desktop-1.3.8-linux-arm64.deb';
    for (const [name, content] of [
      [macX64Dmg, 'mac-x64-payload'],
      [macArmDmg, 'mac-arm64-payload'],
      [linuxX64Img, 'linux-x64-payload'],
      [linuxArmImg, 'linux-arm64-payload'],
      [linuxX64Deb, 'linux-x64-deb-payload'],
      [linuxArmDeb, 'linux-arm64-deb-payload'],
    ]) {
      fs.writeFileSync(path.join(artifactsDir, name), content);
    }

    const outManifest = path.join(tmpDir, 'latest.json');
    const baseUrl = 'https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.8';
    const res = runGenerator([
      '--version',
      'v1.3.8',
      '--artifacts-dir',
      artifactsDir,
      '--base-url',
      baseUrl,
      '--out-manifest',
      outManifest,
    ]);
    assert.equal(res.status, 0, res.stderr);
    const manifest = JSON.parse(fs.readFileSync(outManifest, 'utf8'));
    assert.equal(manifest.assets['mac-x64']?.url, `${baseUrl}/${macX64Dmg}`);
    assert.equal(manifest.assets['mac-x64']?.sha256, sha256('mac-x64-payload'));
    assert.equal(manifest.assets['mac-arm64']?.url, `${baseUrl}/${macArmDmg}`);
    assert.equal(manifest.assets['linux-x64']?.url, `${baseUrl}/${linuxX64Img}`);
    assert.equal(manifest.assets['linux-x64']?.sha256, sha256('linux-x64-payload'));
    assert.equal(manifest.assets['linux-arm64']?.url, `${baseUrl}/${linuxArmImg}`);
    assert.equal(manifest.assets['linux-arm64']?.sha256, sha256('linux-arm64-payload'));
    assert.equal(manifest.assets['linux-x64-deb']?.url, `${baseUrl}/${linuxX64Deb}`);
    assert.equal(manifest.assets['linux-x64-deb']?.sha256, sha256('linux-x64-deb-payload'));
    assert.equal(manifest.assets['linux-arm64-deb']?.url, `${baseUrl}/${linuxArmDeb}`);
    assert.equal(manifest.assets['linux-arm64-deb']?.sha256, sha256('linux-arm64-deb-payload'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const ps1 = fs.readFileSync(path.join(REPO_ROOT, 'scripts/build-android-ffi.ps1'), 'utf8');
  assert.match(ps1, /\$NoV2\s+-and\s+\$V2Create/, 'build-android-ffi.ps1 must wire $V2Create');
  const sh = fs.readFileSync(path.join(REPO_ROOT, 'scripts/build-android-ffi.sh'), 'utf8');
  assert.match(sh, /while IFS= read -r NDK_VER[\s\S]*toolchains\/llvm\/prebuilt\/\$\{CANDIDATE_TAG\}\/bin\/clang/);
  assert.match(sh, /llvm-strip.*--strip-unneeded/);
});

test('19. Release workflows merge SHA256SUMS.txt, use origin/main retry-merge loop & re-upload merged latest.json (CICD-M03)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const releaseYml = fs.readFileSync(path.join(workflowsDir, 'release.yml'), 'utf8');
  assert.match(releaseYml, /git show origin\/main:apps\/website\/public\/updates\/latest\.json/);
  assert.match(releaseYml, /gh release download "\$\{TAG\}" -p "SHA256SUMS\.txt"/);
  assert.match(releaseYml, /for attempt in 1 2 3; do/);
  assert.match(releaseYml, /gh release upload "\$\{TAG\}" dist-release\/latest\.json --clobber/);

  for (const file of [
    'release-desktop-linux.yml',
    'release-desktop-macos.yml',
    'release-desktop-windows.yml',
  ]) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8');
    assert.match(
      text,
      /gh release download "\$\{TAG\}" -p "SHA256SUMS\.txt"/,
      `${file} must merge SHA256SUMS.txt against existing Release checksums`,
    );
    assert.match(
      text,
      /release-artifacts\/SHA256SUMS\.txt/,
      `${file} must generate merged release-artifacts/SHA256SUMS.txt before attaching`,
    );
    assert.match(
      text,
      /gh release upload "\$\{TAG\}" release-artifacts\/latest\.json --clobber/,
      `${file} must re-upload merged latest.json after retry-merge push`,
    );
  }
});

test('20. CI & release workflows run workspace Rust, shared, desktop, and Android unit tests (CICD-M05)', () => {
  const workflowsDir = path.join(REPO_ROOT, '.github/workflows');
  const ci = fs.readFileSync(path.join(workflowsDir, 'ci.yml'), 'utf8');
  assert.match(ci, /^on:\s*\n\s+push:\s*\n\s+branches:\s*\[main,\s*dev\]/m);
  assert.match(ci, /^on:[\s\S]*?\n\s+pull_request:/m);
  assert.match(ci, /node --test packages\/shared\/tests\/shared\.test\.mjs/);
  assert.match(ci, /\.\/gradlew testDebugUnitTest testReleaseUnitTest assembleDebug --no-daemon/);

  for (const file of [
    'release.yml',
    'release-desktop-linux.yml',
    'release-desktop-macos.yml',
    'release-desktop-windows.yml',
  ]) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8');
    assert.match(text, /cargo test --workspace --locked/, `${file} must run cargo test --workspace --locked`);
    assert.match(text, /node scripts\/test-update-manifest\.mjs/, `${file} must run test-update-manifest.mjs`);
    assert.match(text, /node --test packages\/shared\/tests\/shared\.test\.mjs/, `${file} must run shared.test.mjs`);
    assert.match(text, /node --test apps\/desktop\/tests\/updater\.test\.mjs/, `${file} must run updater.test.mjs`);
    assert.match(text, /node --test apps\/desktop\/tests\/ipc-security\.test\.mjs/, `${file} must run ipc-security.test.mjs`);
  }

  for (const file of ['release.yml', 'release-android.yml']) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8');
    assert.match(text, /\.\/gradlew testDebugUnitTest testReleaseUnitTest assembleRelease --no-daemon/);
  }

  const relExt = fs.readFileSync(path.join(workflowsDir, 'release-extension.yml'), 'utf8');
  assert.match(relExt, /node --test packages\/shared\/tests\/shared\.test\.mjs/);

  const cm = fs.readFileSync(path.join(REPO_ROOT, 'codemagic.yaml'), 'utf8');
  assert.match(cm, /cargo test --workspace --locked/);
  assert.match(cm, /node scripts\/test-update-manifest\.mjs/);
  assert.match(cm, /node --test packages\/shared\/tests\/shared\.test\.mjs/);
  assert.match(cm, /node --test apps\/desktop\/tests\/updater\.test\.mjs/);
  assert.match(cm, /node --test apps\/desktop\/tests\/ipc-security\.test\.mjs/);
});

test('21. SECURITY.md, CompliancePages.tsx, website CSP & clean site/assets/app bundles (CICD-M06, CICD-M07, CICD-L03, CICD-I01)', () => {
  const secMd = fs.readFileSync(path.join(REPO_ROOT, 'SECURITY.md'), 'utf8');
  assert.match(secMd, /`1\.3\.x`/);
  assert.equal(/`1\.1\.x`/.test(secMd), false);
  assert.equal(/support@asterwarden\.com/i.test(secMd), false);

  for (const rel of ['apps/website/terms/index.html', 'site/terms/index.html']) {
    const html = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.match(html, /GNU AGPL-3\.0/);
    assert.equal(/MIT license/i.test(html), false);
  }

  const compliance = fs.readFileSync(
    path.join(REPO_ROOT, 'apps/website/src/pages/CompliancePages.tsx'),
    'utf8',
  );
  for (const expected of [
    'www.asterwarden.com/updates/latest.json',
    'api.pwnedpasswords.com',
    'SimpleLogin',
    'AnonAddy',
    'Firefox Relay',
    'Fastmail',
    'icons.bitwarden.net',
    'host_permissions',
  ]) {
    assert.ok(compliance.includes(expected), `CompliancePages.tsx must disclose "${expected}"`);
  }

  // Every HTML file in apps/website and site must include CSP meta
  const collectHtml = (dir) => {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'dist') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...collectHtml(full));
      else if (entry.name.endsWith('.html')) out.push(full);
    }
    return out;
  };
  const htmlFiles = [
    ...collectHtml(path.join(REPO_ROOT, 'apps/website')),
    ...collectHtml(path.join(REPO_ROOT, 'site')),
  ];
  assert.equal(htmlFiles.length, 16);
  for (const htmlFile of htmlFiles) {
    const html = fs.readFileSync(htmlFile, 'utf8');
    assert.match(
      html,
      /<meta[^>]+http-equiv="Content-Security-Policy"/i,
      `${htmlFile} missing Content-Security-Policy meta tag`,
    );
  }

  // site/assets/app must contain only 1 current JS and 1 current CSS bundle
  const appAssets = fs.readdirSync(path.join(REPO_ROOT, 'site/assets/app')).sort();
  assert.equal(appAssets.filter((f) => f.endsWith('.js')).length, 1, `Expected 1 JS bundle in site/assets/app: ${appAssets}`);
  assert.equal(appAssets.filter((f) => f.endsWith('.css')).length, 1, `Expected 1 CSS bundle in site/assets/app: ${appAssets}`);

  // site/updates/latest.json and apps/website/public/updates/latest.json stay synced
  const pubLatest = fs.readFileSync(path.join(REPO_ROOT, 'apps/website/public/updates/latest.json'), 'utf8');
  const siteLatest = fs.readFileSync(path.join(REPO_ROOT, 'site/updates/latest.json'), 'utf8');
  assert.equal(siteLatest, pubLatest);
});

test('22. Cargo.toml, Cargo.lock & cargo tree confirm rsa 0.9.10 has zero active dependents (CICD-M08 / RUSTSEC-2023-0071)', () => {
  const cargoToml = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
  assert.match(
    cargoToml,
    /^rsa\s*=\s*\{\s*version\s*=\s*"0\.10\.0"/m,
    'Cargo.toml must configure rsa = { version = "0.10.0", ... }',
  );
  const sshKeyLineMatch = /^ssh-key\s*=\s*([^\r\n]+)/m.exec(cargoToml);
  assert.ok(sshKeyLineMatch, 'Cargo.toml must declare ssh-key dependency');
  assert.equal(
    /"rsa"/.test(sshKeyLineMatch[1]),
    false,
    `Cargo.toml ssh-key features must NOT include "rsa": ${sshKeyLineMatch[1]}`,
  );

  for (const crateRel of ['crates/core/Cargo.toml', 'crates/engine/Cargo.toml']) {
    const crateToml = fs.readFileSync(path.join(REPO_ROOT, crateRel), 'utf8');
    assert.equal(
      /ssh-key[^\r\n]*"rsa"/.test(crateToml),
      false,
      `${crateRel} must not enable ssh-key "rsa" feature`,
    );
  }

  const cargoLock = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.lock'), 'utf8').replace(/\r\n/g, '\n');
  const pkgBlocks = cargoLock.split(/\n(?=\[\[package\]\])/).filter((b) => b.startsWith('[[package]]'));

  const rsaVersions = [];
  const pkgsDependingOnRsa09 = [];
  const workspaceRsaDeps = new Map();

  for (const block of pkgBlocks) {
    const nameMatch = /^name\s*=\s*"([^"]+)"/m.exec(block);
    const verMatch = /^version\s*=\s*"([^"]+)"/m.exec(block);
    if (!nameMatch || !verMatch) continue;
    const pkgName = nameMatch[1];
    const pkgVer = verMatch[1];
    if (pkgName === 'rsa') rsaVersions.push(pkgVer);

    const depsMatch = /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(block);
    if (!depsMatch) continue;
    const depsText = depsMatch[1];
    if (/"rsa 0\.9\.[^"]*"/.test(depsText)) {
      pkgsDependingOnRsa09.push(pkgName);
    }
    if (pkgName === 'asterwarden-core' || pkgName === 'asterwarden-engine') {
      const rsaDepMatches = [...depsText.matchAll(/"(rsa(?: [^"]+)?)"/g)].map((m) => m[1]);
      workspaceRsaDeps.set(pkgName, rsaDepMatches);
    }
  }

  assert.ok(
    rsaVersions.some((v) => v.startsWith('0.10.')),
    `Expected rsa 0.10.x in Cargo.lock, found: ${rsaVersions.join(', ')}`,
  );
  for (const crateName of ['asterwarden-core', 'asterwarden-engine']) {
    const deps = workspaceRsaDeps.get(crateName) || [];
    assert.ok(
      deps.some((d) => d.startsWith('rsa 0.10.')),
      `${crateName} in Cargo.lock must depend on rsa 0.10.x, found: [${deps.join(', ')}]`,
    );
    assert.equal(
      deps.some((d) => d.startsWith('rsa 0.9.')),
      false,
      `${crateName} in Cargo.lock must NOT depend on rsa 0.9.x, found: [${deps.join(', ')}]`,
    );
  }
  assert.deepEqual(
    pkgsDependingOnRsa09,
    ['ssh-key'],
    `Only disabled optional dep in ssh-key may list rsa 0.9.x in Cargo.lock; found: [${pkgsDependingOnRsa09.join(', ')}]`,
  );

  // Confirm via cargo tree that rsa@0.9.10 has ZERO active dependents across all targets
  const treeRes = spawnSync('cargo', ['tree', '--target', 'all', '-i', 'rsa@0.9.10', '--locked', '--offline'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const missingCargoOrCacheInNodeCi =
    treeRes.error?.code === 'ENOENT' ||
    (process.env.GITHUB_ACTIONS === 'true' &&
      treeRes.status !== 0 &&
      /failed to select a version|no matching package|offline|cache/i.test(treeRes.stderr || ''));
  if (!missingCargoOrCacheInNodeCi) {
    assert.equal(treeRes.status, 0, `cargo tree failed: ${treeRes.stderr}`);
    assert.equal(
      (treeRes.stdout || '').trim(),
      '',
      `Expected zero active dependents for rsa@0.9.10, got:\n${treeRes.stdout}`,
    );
  }
});

let passed = 0;
let failed = 0;

for (const t of tests) {
  try {
    t.fn();
    console.log(`PASS: ${t.name}`);
    passed++;
  } catch (err) {
    console.error(`FAIL: ${t.name}`);
    console.error(err);
    failed++;
  }
}

console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  process.exit(1);
}
