#!/usr/bin/env node
/**
 * Generate `updates/latest.json`, `SHA256SUMS.txt`, and English GitHub Release notes (`RELEASE_NOTES.md`).
 *
 * Usage:
 *   node scripts/generate-update-manifest.mjs \
 *     --version 1.3.1 \
 *     --artifacts-dir ./release-artifacts \
 *     --base-url https://github.com/AsterWardenCom/asterwarden/releases/download/v1.3.1 \
 *     --release-url https://github.com/AsterWardenCom/asterwarden/releases/tag/v1.3.1 \
 *     --out-manifest apps/website/public/updates/latest.json \
 *     --out-sums ./release-artifacts/SHA256SUMS.txt \
 *     --out-release-notes ./release-body.md
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'zh-CN', 'zh-TW', 'ko', 'ja'];
const MANIFEST_SIGNING_DOMAIN = 'asterwarden-update-manifest-v1\n';

function normalizePem(pem) {
  if (typeof pem !== 'string') return '';
  const trimmed = pem.trim();
  if (!trimmed.includes('\n') && trimmed.includes('\\n')) {
    return trimmed.replace(/\\n/g, '\n');
  }
  return trimmed;
}

function sortJsonValue(value) {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortJsonValue(item)));
  }
  if (value && typeof value === 'object') {
    const sorted = {};
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const k of keys) {
      const v = value[k];
      if (v !== undefined) {
        sorted[k] = sortJsonValue(v);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalManifestPayload(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Manifest must be a JSON object');
  }
  const withoutSignature = {};
  for (const [k, v] of Object.entries(manifest)) {
    if (k !== 'signature' && v !== undefined) {
      withoutSignature[k] = v;
    }
  }
  const sorted = sortJsonValue(withoutSignature);
  return Buffer.from(`${MANIFEST_SIGNING_DOMAIN}${JSON.stringify(sorted)}`, 'utf8');
}

export function computeKeyId(keyInput) {
  const keyObj =
    typeof keyInput === 'string'
      ? crypto.createPublicKey(normalizePem(keyInput))
      : keyInput && typeof keyInput === 'object' && keyInput.type === 'public'
        ? keyInput
        : crypto.createPublicKey(keyInput);
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected Ed25519 key, got ${String(keyObj.asymmetricKeyType)}`);
  }
  const spkiDer = keyObj.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 16);
}

export function signManifest(manifest, privateKeyInput) {
  const privKey =
    typeof privateKeyInput === 'string'
      ? crypto.createPrivateKey(normalizePem(privateKeyInput))
      : privateKeyInput;
  if (!privKey || privKey.type !== 'private' || privKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Signing key must be an Ed25519 private key');
  }
  const pubKey = crypto.createPublicKey(privKey);
  const keyId = computeKeyId(pubKey);
  const payload = canonicalManifestPayload(manifest);
  const sig = crypto.sign(null, payload, privKey).toString('base64');

  const out = {};
  for (const [k, v] of Object.entries(manifest)) {
    if (k !== 'signature' && v !== undefined) {
      out[k] = v;
    }
  }
  out.signature = {
    alg: 'Ed25519',
    keyId,
    sig,
  };
  return out;
}

export function verifyManifestSignature(manifest, publicKeys) {
  try {
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
      return false;
    }
    if (!publicKeys || typeof publicKeys !== 'object' || Array.isArray(publicKeys)) {
      return false;
    }
    const sigObj = manifest.signature;
    if (!sigObj || typeof sigObj !== 'object' || Array.isArray(sigObj)) {
      return false;
    }
    if (sigObj.alg !== 'Ed25519') {
      return false;
    }
    if (typeof sigObj.keyId !== 'string' || !/^[0-9a-f]{16}$/.test(sigObj.keyId)) {
      return false;
    }
    if (typeof sigObj.sig !== 'string' || !sigObj.sig.trim()) {
      return false;
    }
    if (!Object.prototype.hasOwnProperty.call(publicKeys, sigObj.keyId)) {
      return false;
    }
    const rawPem = publicKeys[sigObj.keyId];
    if (typeof rawPem !== 'string' || !rawPem.trim()) {
      return false;
    }
    const pubKey = crypto.createPublicKey(normalizePem(rawPem));
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      return false;
    }
    if (computeKeyId(pubKey) !== sigObj.keyId) {
      return false;
    }
    const sigText = sigObj.sig.trim();
    const sigBuf = Buffer.from(sigText, 'base64');
    if (sigBuf.length !== 64 || sigBuf.toString('base64') !== sigText) {
      return false;
    }
    const payload = canonicalManifestPayload(manifest);
    return crypto.verify(null, payload, pubKey, sigBuf);
  } catch {
    return false;
  }
}

function resolveSigningKey(argVal, envVal) {
  const candidate =
    typeof argVal === 'string' && argVal.trim() && argVal !== 'true'
      ? argVal.trim()
      : typeof envVal === 'string' && envVal.trim()
        ? envVal.trim()
        : '';
  if (!candidate) return null;
  if (candidate.includes('-----BEGIN')) {
    return normalizePem(candidate);
  }
  const resolved = path.resolve(candidate);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Signing key file not found: "${resolved}"`);
  }
  return normalizePem(fs.readFileSync(resolved, 'utf8'));
}

export function parseSemver(version) {
  if (typeof version !== 'string') {
    throw new Error(`Invalid semver version: ${String(version)}`);
  }
  const normalized = version.replace(/^v/i, '').trim();
  const match =
    /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
      normalized,
    );
  if (!match) {
    throw new Error(`Invalid semver version: "${version}"`);
  }
  return {
    raw: normalized,
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : [],
  };
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);

  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const idA = aPre[i];
    const idB = bPre[i];
    if (idA === idB) continue;

    const numA = /^\d+$/.test(idA);
    const numB = /^\d+$/.test(idB);
    if (numA && numB) {
      const nA = Number(idA);
      const nB = Number(idB);
      if (nA !== nB) return nA < nB ? -1 : 1;
    } else if (numA && !numB) {
      return -1;
    } else if (!numA && numB) {
      return 1;
    } else {
      return idA < idB ? -1 : 1;
    }
  }

  return 0;
}

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const key = argv[i];
    if (key.startsWith('--')) {
      const eqIdx = key.indexOf('=');
      if (eqIdx !== -1) {
        out[key.slice(2, eqIdx)] = key.slice(eqIdx + 1);
      } else {
        const name = key.slice(2);
        const val = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : 'true';
        out[name] = val;
      }
    }
  }
  return out;
}

function loadBaselineManifest(mergePath) {
  let rawText;
  try {
    rawText = fs.readFileSync(mergePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read baseline manifest "${mergePath}": ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Baseline manifest "${mergePath}" contains invalid JSON: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Baseline manifest "${mergePath}" must be a JSON object.`);
  }

  if (typeof parsed.version !== 'string' || !parsed.version.trim()) {
    throw new Error(`Baseline manifest "${mergePath}" is missing a valid "version" string.`);
  }

  const normalizedVersion = parsed.version.replace(/^v/i, '').trim();
  try {
    parseSemver(normalizedVersion);
  } catch {
    throw new Error(
      `Baseline manifest "${mergePath}" has an invalid semver "version": "${parsed.version}".`,
    );
  }

  if (!parsed.assets || typeof parsed.assets !== 'object' || Array.isArray(parsed.assets)) {
    throw new Error(`Baseline manifest "${mergePath}" is missing a valid "assets" object.`);
  }

  return {
    manifest: parsed,
    version: normalizedVersion,
    assets: parsed.assets,
  };
}

export function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(1024 * 1024);
    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
    }
    return hash.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

function extractRawChangelogSection(changelogPath, version) {
  if (!changelogPath || !fs.existsSync(changelogPath)) return '';
  const text = fs.readFileSync(changelogPath, 'utf8').replace(/\r\n/g, '\n');
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const headerRe = new RegExp(`^##\\s+\\[${escaped}\\][^\\n]*\\n`, 'm');
  const m = headerRe.exec(text);
  if (!m) return '';
  const start = m.index + m[0].length;
  const rest = text.slice(start);
  const nextHeader = rest.search(/^##\s+\[/m);
  return (nextHeader === -1 ? rest : rest.slice(0, nextHeader)).trim();
}

function markdownToPlainNotes(md) {
  return md
    .replace(/^###\s+(.+)$/gm, '$1:')
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^- /gm, '• ')
    .trim();
}

function loadMultilingualNotes(
  notesFilePath,
  baseVersion,
  fallbackEn,
  overrides = {},
  baselineNotes = null,
) {
  let stored = {};
  if (notesFilePath && fs.existsSync(notesFilePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(notesFilePath, 'utf8'));
      if (parsed && typeof parsed === 'object' && parsed[baseVersion] && typeof parsed[baseVersion] === 'object') {
        stored = parsed[baseVersion];
      }
    } catch {
      // Fall back to baseline or English changelog notes
    }
  }
  const baseNotes = baselineNotes && typeof baselineNotes === 'object' ? baselineNotes : {};
  const en =
    overrides.en ||
    (typeof stored.en === 'string' && stored.en.trim()) ||
    (typeof baseNotes.en === 'string' && baseNotes.en.trim()) ||
    fallbackEn ||
    `Aster Warden v${baseVersion} release.`;
  const out = {};
  for (const loc of SUPPORTED_LOCALES) {
    if (loc === 'en') {
      out[loc] = en;
    } else if (loc === 'zh-CN' && overrides['zh-CN']) {
      out[loc] = overrides['zh-CN'];
    } else if (typeof stored[loc] === 'string' && stored[loc].trim()) {
      out[loc] = stored[loc].trim();
    } else if (typeof baseNotes[loc] === 'string' && baseNotes[loc].trim()) {
      out[loc] = baseNotes[loc].trim();
    } else {
      out[loc] = en;
    }
  }
  return out;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const entry = fs.realpathSync(path.resolve(process.argv[1]));
    const self = fs.realpathSync(fileURLToPath(import.meta.url));
    return process.platform === 'win32'
      ? entry.toLowerCase() === self.toLowerCase()
      : entry === self;
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

function main() {
  const args = parseArgs(process.argv);
  const rawVersion = (args.version || '').replace(/^v/i, '').trim();
  if (!rawVersion) {
    console.error('Error: --version is required (e.g. --version 1.3.1)');
    process.exit(1);
  }

  try {
    parseSemver(rawVersion);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  const baseVersion = rawVersion.split('-')[0];
  const changelogPath = args.changelog ? path.resolve(args.changelog) : path.resolve('CHANGELOG.md');
  const notesFilePath = args['notes-file'] ? path.resolve(args['notes-file']) : path.resolve('release-notes.json');
  const outReleaseNotes = args['out-release-notes'] ? path.resolve(args['out-release-notes']) : null;
  const notesOnly = args['notes-only'] === 'true';

  const rawMarkdownSection = extractRawChangelogSection(changelogPath, baseVersion);
  const plainEnFallback = markdownToPlainNotes(rawMarkdownSection);

  if (outReleaseNotes) {
    const body = rawMarkdownSection
      ? `## What's Changed in v${rawVersion}\n\n${rawMarkdownSection}\n\n---\n\n- **Checksums**: Verified \`SHA256SUMS.txt\` attached below.\n- **Website & Docs**: https://www.asterwarden.com\n`
      : `## Aster Warden v${rawVersion}\n\nStability improvements and security updates.\n\n- **Website & Docs**: https://www.asterwarden.com\n`;
    fs.mkdirSync(path.dirname(outReleaseNotes), { recursive: true });
    fs.writeFileSync(outReleaseNotes, body, 'utf8');
    console.log(`Wrote English release notes: ${outReleaseNotes}`);
  }

  if (notesOnly) {
    process.exit(0);
  }

  const artifactsDir = path.resolve(args['artifacts-dir'] || 'release-artifacts');
  const baseUrl = (args['base-url'] || '').replace(/\/+$/, '');
  const releaseUrl = (args['release-url'] || 'https://github.com/AsterWardenCom/asterwarden/releases').trim();
  const outManifest = path.resolve(args['out-manifest'] || 'apps/website/public/updates/latest.json');
  const outSums = args['out-sums'] ? path.resolve(args['out-sums']) : null;
  const mergePath = args.merge ? path.resolve(args.merge) : null;
  const requireSignature = args['require-signature'] === 'true';

  let signingKeyPem = null;
  try {
    signingKeyPem = resolveSigningKey(
      args['signing-key'],
      process.env.ASTERWARDEN_UPDATE_SIGNING_KEY,
    );
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
  if (requireSignature && !signingKeyPem) {
    console.error(
      'Error: --require-signature is set, but no signing key was provided via --signing-key or ASTERWARDEN_UPDATE_SIGNING_KEY.',
    );
    process.exit(1);
  }

  const requireSameVersion = args['require-same-version'] === 'true';
  const skipOnVersionMismatch = args['skip-on-version-mismatch'] === 'true';
  const onlyIfSameVersion =
    args['only-if-same-version'] === 'true' || (requireSameVersion && skipOnVersionMismatch);
  const needsBaseline = requireSameVersion || onlyIfSameVersion;

  let baseline = null;
  let sameVersionMerge = false;

  if (needsBaseline) {
    if (!mergePath) {
      console.error('Error: --require-same-version / --only-if-same-version requires --merge <path>.');
      process.exit(1);
    }
    if (!fs.existsSync(mergePath)) {
      console.error(`Error: Baseline manifest not found at "${mergePath}".`);
      process.exit(1);
    }
    try {
      baseline = loadBaselineManifest(mergePath);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(1);
    }

    const isSameVersion =
      baseline.version === rawVersion && compareSemver(rawVersion, baseline.version) === 0;
    if (!isSameVersion) {
      if (onlyIfSameVersion) {
        console.log(
          `SKIPPED_MANIFEST_SYNC: target v${rawVersion} != production v${baseline.version}`,
        );
        process.exit(0);
      }
      console.error(
        `Error: Refusing to update manifest: target version ${rawVersion} != production version ${baseline.version}.`,
      );
      process.exit(2);
    }
    sameVersionMerge = true;
  } else if (mergePath && fs.existsSync(mergePath)) {
    try {
      baseline = loadBaselineManifest(mergePath);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(1);
    }

    const cmp = compareSemver(rawVersion, baseline.version);
    if (cmp < 0) {
      console.error(
        `Error: Refusing to downgrade update manifest from ${baseline.version} to ${rawVersion}`,
      );
      process.exit(1);
    }
    if (cmp === 0 && baseline.version === rawVersion) {
      sameVersionMerge = true;
    }
  }

  const notes = loadMultilingualNotes(
    notesFilePath,
    baseVersion,
    plainEnFallback,
    {
      en: args['notes-en'],
      'zh-CN': args['notes-zh'],
    },
    sameVersionMerge ? baseline?.manifest?.notes : null,
  );

  const files = fs.existsSync(artifactsDir)
    ? fs.readdirSync(artifactsDir).filter((f) => fs.statSync(path.join(artifactsDir, f)).isFile())
    : [];

  const sumLines = [];
  const assets = {
    'win-x64': { url: '', sha256: '' },
    'mac-arm64': { url: '', sha256: '' },
    'linux-x64': { url: '', sha256: '' },
  };
  const populatedBaselineKeys = [];

  // Incremental merge: when updating the SAME version (e.g. standalone macOS build attached later),
  // preserve existing platform URLs/hashes and only overwrite platforms built in this run.
  if (sameVersionMerge && baseline) {
    for (const [key, entry] of Object.entries(baseline.assets)) {
      if (
        entry &&
        typeof entry === 'object' &&
        typeof entry.url === 'string' &&
        typeof entry.sha256 === 'string'
      ) {
        assets[key] = { url: entry.url, sha256: entry.sha256 };
        if (entry.url.trim() && entry.sha256.trim()) {
          populatedBaselineKeys.push(key);
        }
      }
    }
  }

  for (const file of files.sort()) {
    if (
      file === 'SHA256SUMS.txt' ||
      file === 'latest.json' ||
      file === 'RELEASE_NOTES.md' ||
      file.endsWith('.blockmap')
    ) {
      continue;
    }
    const full = path.join(artifactsDir, file);
    const hash = sha256File(full);
    sumLines.push(`${hash}  ${file}`);

    const lower = file.toLowerCase();
    // GitHub Releases replaces spaces with dots in uploaded asset names.
    const urlFile = /github\.com\/.+\/releases\/download\//i.test(baseUrl)
      ? file.replace(/\s+/g, '.')
      : file;
    const assetUrl = baseUrl ? `${baseUrl}/${encodeURIComponent(urlFile)}` : '';

    if (lower.endsWith('.exe') && lower.includes('setup')) {
      assets['win-x64'] = { url: assetUrl, sha256: hash };
    } else if (lower.endsWith('.dmg')) {
      if (lower.includes('arm64') || lower.includes('aarch64')) {
        assets['mac-arm64'] = { url: assetUrl, sha256: hash };
      } else if (lower.includes('x64') || lower.includes('x86_64') || lower.includes('intel')) {
        assets['mac-x64'] = { url: assetUrl, sha256: hash };
      }
    } else if (lower.endsWith('.appimage')) {
      if (lower.includes('arm64') || lower.includes('aarch64')) {
        assets['linux-arm64'] = { url: assetUrl, sha256: hash };
      } else {
        assets['linux-x64'] = { url: assetUrl, sha256: hash };
      }
    } else if (lower.endsWith('.deb')) {
      if (lower.includes('arm64') || lower.includes('aarch64')) {
        assets['linux-arm64-deb'] = { url: assetUrl, sha256: hash };
      } else {
        assets['linux-x64-deb'] = { url: assetUrl, sha256: hash };
      }
    }
  }

  if (sameVersionMerge) {
    for (const key of populatedBaselineKeys) {
      const current = assets[key];
      if (!current || !current.url.trim() || !current.sha256.trim()) {
        console.error(
          `Error: Refusing to write manifest for v${rawVersion}: previously populated platform asset "${key}" disappeared during merge.`,
        );
        process.exit(1);
      }
    }
  }

  let manifest = {
    version: rawVersion,
    coreVersion: rawVersion,
    pubDate: new Date().toISOString(),
    protocolSupport: ['Bitwarden V1', 'Bitwarden V2'],
    releaseUrl,
    notes,
    assets,
  };

  if (signingKeyPem) {
    try {
      manifest = signManifest(manifest, signingKeyPem);
    } catch (err) {
      console.error(`Error: Failed to sign update manifest: ${err.message}`);
      process.exit(1);
    }
  } else if (requireSignature) {
    console.error('Error: Refusing to write unsigned update manifest (--require-signature).');
    process.exit(1);
  }

  fs.mkdirSync(path.dirname(outManifest), { recursive: true });
  fs.writeFileSync(outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log(`Wrote update manifest: ${outManifest}`);

  if (outSums && sumLines.length > 0) {
    fs.mkdirSync(path.dirname(outSums), { recursive: true });
    fs.writeFileSync(outSums, `${sumLines.join('\n')}\n`, 'utf8');
    console.log(`Wrote checksums: ${outSums}`);
  }
}

if (isMainModule()) {
  main();
}
