#!/usr/bin/env node
/**
 * Generate `updates/latest.json` and `SHA256SUMS.txt` from a release artifacts directory.
 *
 * Usage:
 *   node scripts/generate-update-manifest.mjs \
 *     --version 1.2.0 \
 *     --artifacts-dir ./release-artifacts \
 *     --base-url https://github.com/<owner>/AsterWarden/releases/download/v1.2.0 \
 *     --release-url https://github.com/<owner>/AsterWarden/releases/tag/v1.2.0 \
 *     --out-manifest apps/website/public/updates/latest.json \
 *     --out-sums ./release-artifacts/SHA256SUMS.txt
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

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

function extractChangelogSection(changelogPath, version) {
  if (!changelogPath || !fs.existsSync(changelogPath)) return '';
  const text = fs.readFileSync(changelogPath, 'utf8').replace(/\r\n/g, '\n');
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const headerRe = new RegExp(`^##\\s+\\[${escaped}\\][^\\n]*\\n`, 'm');
  const m = headerRe.exec(text);
  if (!m) return '';
  const start = m.index + m[0].length;
  const rest = text.slice(start);
  const nextHeader = rest.search(/^##\s+\[/m);
  const section = (nextHeader === -1 ? rest : rest.slice(0, nextHeader)).trim();
  // Convert markdown bullets into clean plain-text notes for the Desktop update modal
  return section
    .replace(/^###\s+(.+)$/gm, '$1:')
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^- /gm, '• ')
    .trim();
}

const args = parseArgs(process.argv);
const rawVersion = (args.version || '').replace(/^v/i, '').trim();
if (!rawVersion) {
  console.error('Error: --version is required (e.g. --version 1.2.0)');
  process.exit(1);
}

const artifactsDir = path.resolve(args['artifacts-dir'] || 'release-artifacts');
const baseUrl = (args['base-url'] || '').replace(/\/+$/, '');
const releaseUrl = (args['release-url'] || 'https://github.com/AsterWardenCom/asterwarden/releases').trim();
const outManifest = path.resolve(args['out-manifest'] || 'apps/website/public/updates/latest.json');
const outSums = args['out-sums'] ? path.resolve(args['out-sums']) : null;
const mergePath = args.merge ? path.resolve(args.merge) : null;
const changelogPath = args.changelog ? path.resolve(args.changelog) : path.resolve('CHANGELOG.md');
const autoNotes = extractChangelogSection(changelogPath, rawVersion.split('-')[0]);

const notesZh = args['notes-zh'] || autoNotes || `Aster Warden v${rawVersion} 更新发布。`;
const notesEn = args['notes-en'] || autoNotes || `Aster Warden v${rawVersion} release.`;

const files = fs.existsSync(artifactsDir)
  ? fs.readdirSync(artifactsDir).filter((f) => fs.statSync(path.join(artifactsDir, f)).isFile())
  : [];

const sumLines = [];
const assets = {
  'win-x64': { url: '', sha256: '' },
  'mac-arm64': { url: '', sha256: '' },
  'mac-x64': { url: '', sha256: '' },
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
  if (file === 'SHA256SUMS.txt' || file === 'latest.json' || file.endsWith('.blockmap')) continue;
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
  } else if (lower.endsWith('.dmg')) {
    assets['mac-x64'] = { url: assetUrl, sha256: hash };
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
  notes: {
    'zh-CN': notesZh,
    en: notesEn,
  },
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
