import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface UpdateAsset {
  url: string;
  sha256: string;
}

export interface UpdateManifest {
  version: string;
  coreVersion?: string;
  pubDate?: string;
  protocolSupport?: string[];
  releaseUrl?: string;
  notes?: Record<string, string>;
  assets?: Record<string, UpdateAsset>;
}

export interface DesktopUpdateState {
  status:
    | 'idle'
    | 'checking'
    | 'available'
    | 'up_to_date'
    | 'downloading'
    | 'verifying'
    | 'ready'
    | 'error';
  currentVersion: string;
  latestVersion: string | null;
  coreVersion: string;
  pubDate: string | null;
  releaseUrl: string | null;
  notesZh: string;
  notesEn: string;
  notesByLocale?: Record<string, string>;
  assetUrl: string | null;
  assetSha256: string | null;
  hasUpdate: boolean;
  skipped: boolean;
  progress: number;
  downloadedBytes: number;
  totalBytes: number;
  downloadedPath: string | null;
  checkedAt: string | null;
  error: string | null;
}

export function createInitialUpdateState(currentVersion: string): DesktopUpdateState {
  return {
    status: 'idle',
    currentVersion,
    latestVersion: null,
    coreVersion: currentVersion,
    pubDate: null,
    releaseUrl: null,
    notesZh: '',
    notesEn: '',
    notesByLocale: {},
    assetUrl: null,
    assetSha256: null,
    hasUpdate: false,
    skipped: false,
    progress: 0,
    downloadedBytes: 0,
    totalBytes: 0,
    downloadedPath: null,
    checkedAt: null,
    error: null,
  };
}

function parseSemver(raw: string): { nums: [number, number, number]; pre: string } {
  const clean = raw.trim().replace(/^v/i, '');
  const [corePart, ...preParts] = clean.split('-');
  const segs = (corePart || '0.0.0').split('.').map((s) => {
    const n = parseInt(s, 10);
    return Number.isFinite(n) && n >= 0 ? n : 0;
  });
  return {
    nums: [segs[0] ?? 0, segs[1] ?? 0, segs[2] ?? 0],
    pre: preParts.join('-'),
  };
}

/** Returns > 0 if `a > b`, < 0 if `a < b`, 0 if equal. */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] - pb.nums[i];
  }
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && !pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre);
}

export function currentPlatformAssetKey(
  platform: string = process.platform,
  arch: string = process.arch,
): string {
  if (platform === 'win32') return 'win-x64';
  if (platform === 'darwin') return arch === 'arm64' ? 'mac-arm64' : 'mac-x64';
  return 'linux-x64';
}

export function validateAssetUrl(rawUrl: string, allowLoopback = false): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.protocol === 'https:') return true;
    if (allowLoopback && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function isValidSha256Hex(hex: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(hex.trim());
}

export async function fetchUpdateManifest(
  manifestUrl: string,
  allowLoopback = false,
): Promise<UpdateManifest> {
  if (!validateAssetUrl(manifestUrl, allowLoopback)) {
    throw new Error('Invalid update manifest URL (HTTPS required)');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(manifestUrl, {
      method: 'GET',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const json = (await res.json()) as UpdateManifest;
    if (!json || typeof json.version !== 'string' || !json.version.trim()) {
      throw new Error('Malformed update manifest: missing version');
    }
    return json;
  } finally {
    clearTimeout(timer);
  }
}

function isUsableAsset(
  asset: UpdateAsset | undefined,
  allowLoopback = false,
): asset is UpdateAsset {
  return Boolean(
    asset &&
      typeof asset.url === 'string' &&
      typeof asset.sha256 === 'string' &&
      validateAssetUrl(asset.url.trim(), allowLoopback) &&
      isValidSha256Hex(asset.sha256),
  );
}

export function pickPlatformAsset(
  manifest: UpdateManifest,
  platform: string = process.platform,
  arch: string = process.arch,
  allowLoopback = false,
): UpdateAsset | null {
  const key = currentPlatformAssetKey(platform, arch);
  const direct = manifest.assets?.[key];
  if (isUsableAsset(direct, allowLoopback)) {
    return { url: direct.url.trim(), sha256: direct.sha256.trim().toLowerCase() };
  }
  if (platform === 'darwin') {
    const fallback = manifest.assets?.['mac-x64'];
    if (isUsableAsset(fallback, allowLoopback)) {
      return { url: fallback.url.trim(), sha256: fallback.sha256.trim().toLowerCase() };
    }
  }
  return null;
}

function sanitizeFileName(rawUrl: string, fallbackExt: string): string {
  try {
    const u = new URL(rawUrl);
    const decoded = decodeURIComponent(path.basename(u.pathname || ''));
    const safe = decoded.replace(/[^a-zA-Z0-9._ -]/g, '_').trim();
    if (safe && safe !== '.' && safe !== '..') return safe;
  } catch {
    // fallback below
  }
  return `AsterWarden-Update${fallbackExt}`;
}

export async function downloadAndVerifyFile(options: {
  url: string;
  expectedSha256: string;
  destDir: string;
  allowLoopback?: boolean;
  onProgress?: (pct: number, loaded: number, total: number) => void;
  onVerifying?: () => void;
}): Promise<string> {
  const { url, expectedSha256, destDir, allowLoopback = false, onProgress, onVerifying } = options;

  if (!validateAssetUrl(url, allowLoopback)) {
    throw new Error('Download URL must use HTTPS');
  }
  if (!isValidSha256Hex(expectedSha256)) {
    throw new Error('Missing or invalid SHA-256 checksum in update manifest');
  }

  fs.mkdirSync(destDir, { recursive: true });
  const fallbackExt =
    process.platform === 'win32' ? '.exe' : process.platform === 'darwin' ? '.dmg' : '.AppImage';
  const finalName = sanitizeFileName(url, fallbackExt);
  const finalPath = path.join(destDir, finalName);
  const partPath = `${finalPath}.${Date.now()}.part`;

  const res = await fetch(url, { method: 'GET', redirect: 'follow', cache: 'no-store' });
  if (!res.ok || !res.body) {
    throw new Error(`Download failed (HTTP ${res.status})`);
  }
  if (res.url && !validateAssetUrl(res.url, allowLoopback)) {
    throw new Error('Redirected download URL is not HTTPS');
  }

  const totalBytes = Number(res.headers.get('content-length') || 0);
  const hash = crypto.createHash('sha256');
  const writer = fs.createWriteStream(partPath);
  const reader = res.body.getReader();

  let downloadedBytes = 0;
  let lastEmit = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      hash.update(value);
      downloadedBytes += value.byteLength;
      if (!writer.write(value)) {
        await new Promise<void>((resolve) => writer.once('drain', resolve));
      }
      const now = Date.now();
      if (onProgress && (now - lastEmit >= 120 || (totalBytes > 0 && downloadedBytes >= totalBytes))) {
        lastEmit = now;
        const pct = totalBytes > 0 ? Math.min(99, Math.round((downloadedBytes / totalBytes) * 100)) : 0;
        onProgress(pct, downloadedBytes, totalBytes);
      }
    }
    await new Promise<void>((resolve, reject) => {
      writer.end((err?: Error | null) => (err ? reject(err) : resolve()));
    });

    onVerifying?.();

    const actualBuf = Buffer.from(hash.digest('hex'), 'hex');
    const expectedBuf = Buffer.from(expectedSha256.trim().toLowerCase(), 'hex');
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      throw new Error('SHA-256 verification failed');
    }

    try {
      if (fs.existsSync(finalPath)) fs.unlinkSync(finalPath);
    } catch {
      // ignore stale file lock
    }
    fs.renameSync(partPath, finalPath);
    onProgress?.(100, downloadedBytes, totalBytes || downloadedBytes);
    return finalPath;
  } catch (err) {
    try {
      writer.destroy();
    } catch {
      // ignore
    }
    try {
      if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
    } catch {
      // ignore
    }
    throw err;
  }
}
