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

const SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'zh-CN', 'zh-TW', 'ko', 'ja'];

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const key = argv[i];
    if (key.startsWith('--')) {
      const name = key.slice(2);
      const val = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : 'true';
      out[name] = val;
    }
  }
  return out;
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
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

function loadMultilingualNotes(notesFilePath, baseVersion, fallbackEn, overrides = {}) {
  let stored = {};
  if (notesFilePath && fs.existsSync(notesFilePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(notesFilePath, 'utf8'));
      if (parsed && typeof parsed === 'object' && parsed[baseVersion] && typeof parsed[baseVersion] === 'object') {
        stored = parsed[baseVersion];
      }
    } catch {
      // Fall back to English changelog notes
    }
  }
  const en = overrides.en || stored.en || fallbackEn || `Aster Warden v${baseVersion} release.`;
  const out = {};
  for (const loc of SUPPORTED_LOCALES) {
    if (loc === 'en') {
      out[loc] = en;
    } else if (loc === 'zh-CN' && overrides['zh-CN']) {
      out[loc] = overrides['zh-CN'];
    } else if (typeof stored[loc] === 'string' && stored[loc].trim()) {
      out[loc] = stored[loc].trim();
    } else {
      out[loc] = en;
    }
  }
  return out;
}

const args = parseArgs(process.argv);
const rawVersion = (args.version || '').replace(/^v/i, '').trim();
if (!rawVersion) {
  console.error('Error: --version is required (e.g. --version 1.3.1)');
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

const notes = loadMultilingualNotes(notesFilePath, baseVersion, plainEnFallback, {
  en: args['notes-en'],
  'zh-CN': args['notes-zh'],
});

const files = fs.existsSync(artifactsDir)
  ? fs.readdirSync(artifactsDir).filter((f) => fs.statSync(path.join(artifactsDir, f)).isFile())
  : [];

const sumLines = [];
const assets = {
  'win-x64': { url: '', sha256: '' },
  'mac-arm64': { url: '', sha256: '' },
  'linux-x64': { url: '', sha256: '' },
};

// Incremental merge: when updating the SAME version (e.g. standalone macOS build attached later),
// preserve existing platform URLs/hashes and only overwrite platforms built in this run.
if (mergePath && fs.existsSync(mergePath)) {
  try {
    const prev = JSON.parse(fs.readFileSync(mergePath, 'utf8'));
    if (prev && prev.version === rawVersion && prev.assets && typeof prev.assets === 'object') {
      for (const key of Object.keys(assets)) {
        const entry = prev.assets[key];
        if (entry && typeof entry.url === 'string' && typeof entry.sha256 === 'string') {
          assets[key] = { url: entry.url, sha256: entry.sha256 };
        }
      }
    }
  } catch {
    // Ignore unreadable previous manifest and generate fresh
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
  } else if (lower.endsWith('.dmg') && (lower.includes('arm64') || lower.includes('aarch64'))) {
    assets['mac-arm64'] = { url: assetUrl, sha256: hash };
  } else if (lower.endsWith('.appimage')) {
    assets['linux-x64'] = { url: assetUrl, sha256: hash };
  }
}

const manifest = {
  version: rawVersion,
  coreVersion: rawVersion,
  pubDate: new Date().toISOString(),
  protocolSupport: ['Bitwarden V1', 'Bitwarden V2'],
  releaseUrl,
  notes,
  assets,
};

fs.mkdirSync(path.dirname(outManifest), { recursive: true });
fs.writeFileSync(outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(`Wrote update manifest: ${outManifest}`);

if (outSums && sumLines.length > 0) {
  fs.mkdirSync(path.dirname(outSums), { recursive: true });
  fs.writeFileSync(outSums, `${sumLines.join('\n')}\n`, 'utf8');
  console.log(`Wrote checksums: ${outSums}`);
}
