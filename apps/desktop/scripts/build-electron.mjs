import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '..');
const sharedEntry = path.resolve(desktopRoot, '../../packages/shared/src/index.ts');

function normalizePem(pem) {
  const trimmed = String(pem || '').trim();
  if (!trimmed.includes('\n') && trimmed.includes('\\n')) {
    return trimmed.replace(/\\n/g, '\n');
  }
  return trimmed;
}

function computeKeyId(pubKey) {
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 16);
}

function resolveBuildPublicKeys() {
  const rawJson = (process.env.ASTERWARDEN_UPDATE_PUBLIC_KEYS || '').trim();
  if (rawJson) {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('ASTERWARDEN_UPDATE_PUBLIC_KEYS must be a JSON object');
    }
    const out = {};
    for (const [k, v] of Object.entries(parsed)) {
      const pem = normalizePem(v);
      const pub = crypto.createPublicKey(pem);
      if (pub.asymmetricKeyType !== 'ed25519') {
        throw new Error(`Public key "${k}" is not Ed25519`);
      }
      const keyId = computeKeyId(pub);
      if (keyId !== k) {
        throw new Error(`Public key ID mismatch: expected ${keyId}, got ${k}`);
      }
      out[keyId] = pub.export({ type: 'spki', format: 'pem' }).toString();
    }
    return out;
  }

  const rawPub = (process.env.ASTERWARDEN_UPDATE_PUBLIC_KEY || '').trim();
  if (rawPub) {
    const pem = rawPub.includes('-----BEGIN')
      ? normalizePem(rawPub)
      : normalizePem(fs.readFileSync(path.resolve(rawPub), 'utf8'));
    const pub = crypto.createPublicKey(pem);
    if (pub.asymmetricKeyType !== 'ed25519') {
      throw new Error('ASTERWARDEN_UPDATE_PUBLIC_KEY must be an Ed25519 public key');
    }
    return { [computeKeyId(pub)]: pub.export({ type: 'spki', format: 'pem' }).toString() };
  }

  const rawPriv = (process.env.ASTERWARDEN_UPDATE_SIGNING_KEY || '').trim();
  if (rawPriv) {
    const pem = rawPriv.includes('-----BEGIN')
      ? normalizePem(rawPriv)
      : normalizePem(fs.readFileSync(path.resolve(rawPriv), 'utf8'));
    const priv = crypto.createPrivateKey(pem);
    if (priv.asymmetricKeyType !== 'ed25519') {
      throw new Error('ASTERWARDEN_UPDATE_SIGNING_KEY must be an Ed25519 private key');
    }
    const pub = crypto.createPublicKey(priv);
    return { [computeKeyId(pub)]: pub.export({ type: 'spki', format: 'pem' }).toString() };
  }

  return undefined;
}

const publicKeys = resolveBuildPublicKeys();
const define = {};
if (publicKeys) {
  define.__ASTERWARDEN_RELEASE_PUBLIC_KEYS__ = JSON.stringify(publicKeys);
}

await esbuild.build({
  entryPoints: [path.join(desktopRoot, 'electron/main.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  external: ['electron'],
  alias: {
    '@asterwarden/shared': sharedEntry,
  },
  define,
  outfile: path.join(desktopRoot, 'dist-electron/main.cjs'),
});

await esbuild.build({
  entryPoints: [path.join(desktopRoot, 'electron/preload.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  external: ['electron'],
  outfile: path.join(desktopRoot, 'dist-electron/preload.cjs'),
});

await esbuild.build({
  entryPoints: [path.join(desktopRoot, 'electron/preload-quick.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  external: ['electron'],
  outfile: path.join(desktopRoot, 'dist-electron/preload-quick.cjs'),
});
