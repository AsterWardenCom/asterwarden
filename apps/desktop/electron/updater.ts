import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface UpdateAsset {
  url: string;
  sha256: string;
}

export interface ManifestSignature {
  alg: string;
  keyId: string;
  sig: string;
}

export interface UpdateManifest {
  version: string;
  coreVersion?: string;
  pubDate?: string;
  protocolSupport?: string[];
  releaseUrl?: string;
  notes?: Record<string, string>;
  assets?: Record<string, UpdateAsset>;
  signature?: ManifestSignature;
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

declare const __ASTERWARDEN_RELEASE_PUBLIC_KEYS__: Record<string, string> | undefined;

/**
 * Pinned Ed25519 SPKI public keys for verifying `latest.json` update manifests,
 * keyed by their 16-hex SHA-256 SPKI `keyId` (`computeKeyId(spkiPem)`).
 *
 * Key provisioning:
 * - Production builds populate `__ASTERWARDEN_RELEASE_PUBLIC_KEYS__` at bundle time
 *   via `ASTERWARDEN_UPDATE_PUBLIC_KEYS` (JSON `{ keyId: spkiPem }`) or
 *   `ASTERWARDEN_UPDATE_PUBLIC_KEY` (single SPKI PEM), or commit non-secret SPKI
 *   public keys here once provisioned.
 * - NEVER commit a private signing key anywhere in the repository.
 * - `verifyManifestSignature` fails closed whenever the active key map is empty
 *   or `signature.keyId` is not present in the map.
 */
export const RELEASE_MANIFEST_PUBLIC_KEYS: Record<string, string> =
  typeof __ASTERWARDEN_RELEASE_PUBLIC_KEYS__ !== 'undefined' &&
  __ASTERWARDEN_RELEASE_PUBLIC_KEYS__ &&
  typeof __ASTERWARDEN_RELEASE_PUBLIC_KEYS__ === 'object'
    ? __ASTERWARDEN_RELEASE_PUBLIC_KEYS__
    : {};

const MANIFEST_SIGNING_DOMAIN = 'asterwarden-update-manifest-v1\n';
export const DEFAULT_UPDATE_MANIFEST_URL = 'https://www.asterwarden.com/updates/latest.json';
export const DEFAULT_MAX_INSTALLER_BYTES = 512 * 1024 * 1024;
export const DEFAULT_DOWNLOAD_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_REDIRECT_HOPS = 5;

export interface ResolvedUpdateConfig {
  customUpdateUrl: string;
  manifestUrl: string;
  allowLoopback: boolean;
}

export function resolveUpdateConfig(opts: {
  isPackaged: boolean;
  envUpdateUrl?: string;
}): ResolvedUpdateConfig {
  const customUpdateUrl = !opts.isPackaged ? (opts.envUpdateUrl || '').trim() : '';
  return {
    customUpdateUrl,
    manifestUrl: customUpdateUrl || DEFAULT_UPDATE_MANIFEST_URL,
    allowLoopback: !opts.isPackaged && Boolean(customUpdateUrl),
  };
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

function parseSemver(raw: string): { nums: [number, number, number]; pre: string[] } {
  const clean = raw.trim().replace(/^v/i, '');
  const plusIdx = clean.indexOf('+');
  const withoutBuild = plusIdx >= 0 ? clean.slice(0, plusIdx) : clean;
  const dashIdx = withoutBuild.indexOf('-');
  const corePart = dashIdx >= 0 ? withoutBuild.slice(0, dashIdx) : withoutBuild;
  const prePart = dashIdx >= 0 ? withoutBuild.slice(dashIdx + 1) : '';
  const segs = (corePart || '0.0.0').split('.').map((s) => {
    const n = parseInt(s, 10);
    return Number.isFinite(n) && n >= 0 ? n : 0;
  });
  return {
    nums: [segs[0] ?? 0, segs[1] ?? 0, segs[2] ?? 0],
    pre: prePart ? prePart.split('.') : [],
  };
}

/** Returns > 0 if `a > b`, < 0 if `a < b`, 0 if equal. */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] - pb.nums[i];
  }
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1;
  if (pb.pre.length === 0) return -1;

  const len = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < len; i++) {
    if (i >= pa.pre.length) return -1;
    if (i >= pb.pre.length) return 1;
    const idA = pa.pre[i];
    const idB = pb.pre[i];
    if (idA === idB) continue;
    const numA = /^\d+$/.test(idA);
    const numB = /^\d+$/.test(idB);
    if (numA && numB) {
      const diff = Number(idA) - Number(idB);
      if (diff !== 0) return diff;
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

export type LinuxPackageFormat = 'appimage' | 'deb';

export function detectLinuxPackageFormat(
  env: NodeJS.ProcessEnv = process.env,
  execPath: string = process.execPath,
  existsSync: (p: string) => boolean = fs.existsSync,
): LinuxPackageFormat {
  const appImage = typeof env.APPIMAGE === 'string' ? env.APPIMAGE.trim() : '';
  if (appImage || execPath.startsWith('/tmp/.mount_')) {
    return 'appimage';
  }
  if (
    execPath.startsWith('/opt/Aster Warden/') ||
    execPath.startsWith('/usr/') ||
    existsSync('/var/lib/dpkg/status')
  ) {
    return 'deb';
  }
  return 'appimage';
}

export function currentPlatformAssetKey(
  platform: string = process.platform,
  arch: string = process.arch,
  linuxFormat?: LinuxPackageFormat,
): string {
  if (platform === 'win32') return 'win-x64';
  if (platform === 'darwin') return arch === 'arm64' ? 'mac-arm64' : 'mac-x64';
  const base = arch === 'arm64' ? 'linux-arm64' : 'linux-x64';
  return linuxFormat === 'deb' ? `${base}-deb` : base;
}

function normalizePem(pem: string): string {
  const trimmed = pem.trim();
  if (!trimmed.includes('\n') && trimmed.includes('\\n')) {
    return trimmed.replace(/\\n/g, '\n');
  }
  return trimmed;
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortJsonValue(item)));
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const k of keys) {
      const v = record[k];
      if (v !== undefined) {
        sorted[k] = sortJsonValue(v);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalManifestPayload(manifest: unknown): Buffer {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Malformed update manifest');
  }
  const record = manifest as Record<string, unknown>;
  const withoutSignature: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (k !== 'signature' && v !== undefined) {
      withoutSignature[k] = v;
    }
  }
  const sorted = sortJsonValue(withoutSignature);
  return Buffer.from(`${MANIFEST_SIGNING_DOMAIN}${JSON.stringify(sorted)}`, 'utf8');
}

export function computeKeyId(keyInput: string | crypto.KeyObject): string {
  const pubKey =
    typeof keyInput === 'string'
      ? crypto.createPublicKey(normalizePem(keyInput))
      : keyInput.type === 'public'
        ? keyInput
        : crypto.createPublicKey(keyInput);
  if (pubKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected Ed25519 key, got ${String(pubKey.asymmetricKeyType)}`);
  }
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 16);
}

export function verifyManifestSignature(
  manifest: unknown,
  publicKeys: Record<string, string> = RELEASE_MANIFEST_PUBLIC_KEYS,
): boolean {
  try {
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
      return false;
    }
    if (!publicKeys || typeof publicKeys !== 'object' || Array.isArray(publicKeys)) {
      return false;
    }
    const sigObj = (manifest as Record<string, unknown>).signature;
    if (!sigObj || typeof sigObj !== 'object' || Array.isArray(sigObj)) {
      return false;
    }
    const { alg, keyId, sig } = sigObj as Record<string, unknown>;
    if (alg !== 'Ed25519') {
      return false;
    }
    if (typeof keyId !== 'string' || !/^[0-9a-f]{16}$/.test(keyId)) {
      return false;
    }
    if (typeof sig !== 'string' || !sig.trim()) {
      return false;
    }
    if (!Object.prototype.hasOwnProperty.call(publicKeys, keyId)) {
      return false;
    }
    const rawPem = publicKeys[keyId];
    if (typeof rawPem !== 'string' || !rawPem.trim()) {
      return false;
    }
    const pubKey = crypto.createPublicKey(normalizePem(rawPem));
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      return false;
    }
    if (computeKeyId(pubKey) !== keyId) {
      return false;
    }
    const sigText = sig.trim();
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

function isLoopbackUrl(u: URL): boolean {
  return (
    u.protocol === 'http:' &&
    (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]')
  );
}

function isDefaultHttpsPort(u: URL): boolean {
  return u.protocol === 'https:' && (u.port === '' || u.port === '443');
}

export function validateManifestUrl(rawUrl: string, allowLoopback = false): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return false;
    if (allowLoopback && isLoopbackUrl(u)) return true;
    if (!isDefaultHttpsPort(u)) return false;
    return (
      (u.hostname === 'www.asterwarden.com' || u.hostname === 'asterwarden.com') &&
      u.pathname === '/updates/latest.json'
    );
  } catch {
    return false;
  }
}

export function validateReleasePageUrl(rawUrl: string, allowLoopback = false): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return false;
    if (allowLoopback && isLoopbackUrl(u)) return true;
    if (!isDefaultHttpsPort(u)) return false;
    return (
      u.hostname === 'github.com' &&
      /^\/AsterWardenCom\/asterwarden\/releases(?:\/(?:latest|tag\/[^/?#]+))?\/?$/.test(
        u.pathname,
      )
    );
  } catch {
    return false;
  }
}

export function validateAssetUrl(rawUrl: string, allowLoopback = false): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return false;
    if (allowLoopback && isLoopbackUrl(u)) return true;
    if (!isDefaultHttpsPort(u)) return false;
    return (
      u.hostname === 'github.com' &&
      /^\/AsterWardenCom\/asterwarden\/releases\/download\/[^/]+\/[^/]+$/.test(u.pathname)
    );
  } catch {
    return false;
  }
}

export function validateRedirectedAssetUrl(rawUrl: string, allowLoopback = false): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return false;
    if (allowLoopback && isLoopbackUrl(u)) return true;
    if (!isDefaultHttpsPort(u)) return false;
    if (
      u.hostname === 'github.com' &&
      /^\/AsterWardenCom\/asterwarden\/releases\/download\/[^/]+\/[^/]+$/.test(u.pathname)
    ) {
      return true;
    }
    return (
      u.hostname === 'objects.githubusercontent.com' ||
      u.hostname === 'release-assets.githubusercontent.com'
    );
  } catch {
    return false;
  }
}

export function isAllowedInstallerExtension(
  fileNameOrUrl: string,
  platform: string = process.platform,
): boolean {
  let base = fileNameOrUrl;
  try {
    const u = new URL(fileNameOrUrl);
    base = decodeURIComponent(path.posix.basename(u.pathname || ''));
  } catch {
    const withoutQuery = fileNameOrUrl.split(/[?#]/, 1)[0] ?? '';
    base = path.basename(withoutQuery);
  }
  const lower = base.trim().toLowerCase();
  if (!lower || lower === '.' || lower === '..') return false;
  if (platform === 'win32') return lower.endsWith('.exe');
  if (platform === 'darwin') return lower.endsWith('.dmg');
  return lower.endsWith('.appimage') || lower.endsWith('.deb');
}

export function isValidSha256Hex(hex: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(hex.trim());
}

export async function fetchUpdateManifest(
  manifestUrl: string,
  allowLoopback = false,
  publicKeys: Record<string, string> = RELEASE_MANIFEST_PUBLIC_KEYS,
): Promise<UpdateManifest> {
  if (!validateManifestUrl(manifestUrl, allowLoopback)) {
    throw new Error('Invalid update manifest URL');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    let currentUrl = manifestUrl;
    let res: Response | null = null;
    for (let hop = 0; hop <= 3; hop++) {
      res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        await res.body?.cancel().catch(() => {});
        if (!location || hop === 3) {
          throw new Error('Too many or invalid update manifest redirects');
        }
        const nextUrl = new URL(location, currentUrl).toString();
        if (!validateManifestUrl(nextUrl, allowLoopback)) {
          throw new Error('Redirected update manifest URL is not allowed');
        }
        currentUrl = nextUrl;
        continue;
      }
      break;
    }
    if (!res || !res.ok) {
      throw new Error(`HTTP ${res ? res.status : 'unknown'}`);
    }
    const json = (await res.json()) as UpdateManifest;
    if (!json || typeof json.version !== 'string' || !json.version.trim()) {
      throw new Error('Malformed update manifest: missing version');
    }
    if (!verifyManifestSignature(json, publicKeys)) {
      throw new Error('Update manifest signature verification failed');
    }
    return json;
  } finally {
    clearTimeout(timer);
  }
}

function isUsableAsset(
  asset: UpdateAsset | undefined,
  allowLoopback = false,
  platform: string = process.platform,
): asset is UpdateAsset {
  return Boolean(
    asset &&
      typeof asset.url === 'string' &&
      typeof asset.sha256 === 'string' &&
      validateAssetUrl(asset.url.trim(), allowLoopback) &&
      isAllowedInstallerExtension(asset.url.trim(), platform) &&
      isValidSha256Hex(asset.sha256),
  );
}

export function pickPlatformAsset(
  manifest: UpdateManifest,
  platform: string = process.platform,
  arch: string = process.arch,
  allowLoopback = false,
  linuxFormat?: LinuxPackageFormat,
): UpdateAsset | null {
  const effectiveLinuxFormat =
    platform === 'linux' ? (linuxFormat ?? detectLinuxPackageFormat()) : undefined;
  const key = currentPlatformAssetKey(platform, arch, effectiveLinuxFormat);
  const direct = manifest.assets?.[key];
  if (isUsableAsset(direct, allowLoopback, platform)) {
    return { url: direct.url.trim(), sha256: direct.sha256.trim().toLowerCase() };
  }
  if (platform === 'linux' && effectiveLinuxFormat === 'deb') {
    const appImageKey = currentPlatformAssetKey(platform, arch, 'appimage');
    const fallback = manifest.assets?.[appImageKey];
    if (isUsableAsset(fallback, allowLoopback, platform)) {
      return { url: fallback.url.trim(), sha256: fallback.sha256.trim().toLowerCase() };
    }
  }
  if (platform === 'darwin') {
    const fallback = manifest.assets?.['mac-x64'];
    if (isUsableAsset(fallback, allowLoopback, platform)) {
      return { url: fallback.url.trim(), sha256: fallback.sha256.trim().toLowerCase() };
    }
  }
  return null;
}

/**
 * Atomically replace the running Linux AppImage with a verified download.
 * Copies into a sibling temporary file in the same directory first to avoid EXDEV
 * across mount points, refuses symlinks, sets 0755, then renames over the target.
 */
export function replaceLinuxAppImage(
  verifiedPath: string,
  currentAppImagePath: string,
): { replaced: boolean; targetPath: string; error?: string } {
  const target = (currentAppImagePath || '').trim();
  if (!target || !path.isAbsolute(target) || /[\r\n\0]/.test(target)) {
    return { replaced: false, targetPath: verifiedPath, error: 'Invalid APPIMAGE target path' };
  }
  let tmpTarget = '';
  try {
    const srcStat = fs.lstatSync(verifiedPath);
    if (!srcStat.isFile() || srcStat.isSymbolicLink()) {
      return { replaced: false, targetPath: verifiedPath, error: 'Verified update is not a regular file' };
    }
    const dstStat = fs.lstatSync(target);
    if (!dstStat.isFile() || dstStat.isSymbolicLink()) {
      return { replaced: false, targetPath: verifiedPath, error: 'Refusing to replace non-regular/symlink AppImage' };
    }
    const targetDir = path.dirname(target);
    tmpTarget = path.join(targetDir, `.aster-warden-update-${process.pid}-${Date.now()}.AppImage`);
    fs.copyFileSync(verifiedPath, tmpTarget, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(tmpTarget, 0o755);
    fs.renameSync(tmpTarget, target);
    tmpTarget = '';
    try {
      fs.unlinkSync(verifiedPath);
    } catch {
      // Best-effort cleanup of staged copy
    }
    return { replaced: true, targetPath: target };
  } catch (err) {
    if (tmpTarget) {
      try {
        fs.unlinkSync(tmpTarget);
      } catch {
        // ignore cleanup error
      }
    }
    return {
      replaced: false,
      targetPath: verifiedPath,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function sanitizeFileName(rawUrl: string, fallbackExt: string, platform: string): string {
  try {
    const u = new URL(rawUrl);
    const decoded = decodeURIComponent(path.posix.basename(u.pathname || ''));
    const safe = decoded.replace(/[^a-zA-Z0-9._ -]/g, '_').trim();
    if (safe && safe !== '.' && safe !== '..' && isAllowedInstallerExtension(safe, platform)) {
      return safe;
    }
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
  platform?: string;
  manifest?: UpdateManifest;
  publicKeys?: Record<string, string>;
  maxBytes?: number;
  timeoutMs?: number;
  onProgress?: (pct: number, loaded: number, total: number) => void;
  onVerifying?: () => void;
}): Promise<string> {
  const {
    url,
    expectedSha256,
    destDir,
    allowLoopback = false,
    platform = process.platform,
    manifest,
    publicKeys = RELEASE_MANIFEST_PUBLIC_KEYS,
    maxBytes = DEFAULT_MAX_INSTALLER_BYTES,
    timeoutMs = DEFAULT_DOWNLOAD_TIMEOUT_MS,
    onProgress,
    onVerifying,
  } = options;

  if (manifest !== undefined && !verifyManifestSignature(manifest, publicKeys)) {
    throw new Error('Update manifest signature verification failed');
  }
  if (!validateAssetUrl(url, allowLoopback)) {
    throw new Error('Download URL is not an allowed release asset URL');
  }
  if (!isAllowedInstallerExtension(url, platform)) {
    throw new Error('Download URL does not match an allowed platform installer extension');
  }
  if (!isValidSha256Hex(expectedSha256)) {
    throw new Error('Missing or invalid SHA-256 checksum in update manifest');
  }

  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new Error('Invalid maxBytes download limit');
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error('Invalid download timeout');
  }

  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(destDir, 0o700);
  } catch {
    // Best-effort on Windows
  }

  const fallbackExt = platform === 'win32' ? '.exe' : platform === 'darwin' ? '.dmg' : '.AppImage';
  const finalName = sanitizeFileName(url, fallbackExt, platform);
  if (!isAllowedInstallerExtension(finalName, platform)) {
    throw new Error('Resolved installer filename has disallowed extension');
  }
  const finalPath = path.join(destDir, finalName);
  const partPath = `${finalPath}.${Date.now()}.part`;

  const controller = new AbortController();
  const abortError = new Error('Update download timed out');
  const timer = setTimeout(() => controller.abort(abortError), timeoutMs);

  let writer: fs.WriteStream | null = null;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  try {
    let currentUrl = url;
    let res: Response | null = null;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        cache: 'no-store',
        signal: controller.signal,
      });
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        await res.body?.cancel().catch(() => {});
        if (!location) {
          throw new Error(`Redirect (HTTP ${res.status}) missing Location header`);
        }
        if (hop === MAX_REDIRECT_HOPS) {
          throw new Error('Too many redirects while downloading update');
        }
        const nextUrl = new URL(location, currentUrl).toString();
        if (!validateRedirectedAssetUrl(nextUrl, allowLoopback)) {
          throw new Error('Redirected download URL is not an allowed asset host');
        }
        currentUrl = nextUrl;
        continue;
      }
      break;
    }

    if (!res || !res.ok || !res.body) {
      throw new Error(`Download failed (HTTP ${res ? res.status : 'unknown'})`);
    }

    const totalBytes = Number(res.headers.get('content-length') || 0);
    if (Number.isFinite(totalBytes) && totalBytes > maxBytes) {
      await res.body.cancel().catch(() => {});
      throw new Error('Update installer exceeds maximum allowed file size');
    }

    const hash = crypto.createHash('sha256');
    writer = fs.createWriteStream(partPath, { mode: 0o600 });
    reader = res.body.getReader();

    let downloadedBytes = 0;
    let lastEmit = 0;

    const readWithAbort = async (): Promise<ReadableStreamReadResult<Uint8Array>> => {
      if (controller.signal.aborted) {
        throw controller.signal.reason instanceof Error ? controller.signal.reason : abortError;
      }
      return new Promise<ReadableStreamReadResult<Uint8Array>>((resolve, reject) => {
        const onAbort = () => {
          reject(controller.signal.reason instanceof Error ? controller.signal.reason : abortError);
        };
        controller.signal.addEventListener('abort', onAbort, { once: true });
        reader!.read().then(
          (chunk) => {
            controller.signal.removeEventListener('abort', onAbort);
            resolve(chunk);
          },
          (err) => {
            controller.signal.removeEventListener('abort', onAbort);
            reject(err);
          },
        );
      });
    };

    while (true) {
      const { done, value } = await readWithAbort();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      downloadedBytes += value.byteLength;
      if (downloadedBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error('Update installer exceeds maximum allowed file size');
      }
      hash.update(value);
      if (!writer.write(value)) {
        await new Promise<void>((resolve) => writer!.once('drain', resolve));
      }
      const now = Date.now();
      if (onProgress && (now - lastEmit >= 120 || (totalBytes > 0 && downloadedBytes >= totalBytes))) {
        lastEmit = now;
        const pct = totalBytes > 0 ? Math.min(99, Math.round((downloadedBytes / totalBytes) * 100)) : 0;
        onProgress(pct, downloadedBytes, totalBytes);
      }
    }
    await new Promise<void>((resolve, reject) => {
      writer!.end((err?: Error | null) => (err ? reject(err) : resolve()));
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
      void reader?.cancel().catch(() => {});
    } catch {
      // ignore
    }
    try {
      writer?.destroy();
    } catch {
      // ignore
    }
    try {
      if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
    } catch {
      // ignore
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
