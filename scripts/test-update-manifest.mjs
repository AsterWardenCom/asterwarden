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
import { compareSemver, parseSemver } from './generate-update-manifest.mjs';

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

function runGenerator(args, cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [GENERATOR_SCRIPT, ...args], {
    cwd,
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
