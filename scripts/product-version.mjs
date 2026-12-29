// package.json is the product version source. Protocol capability headers are independent.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (path) => readFileSync(resolve(root, path), 'utf8');
const { version } = JSON.parse(read('package.json'));
if (
  !/^[1-9]\d{0,3}\.[0-9]{1,2}\.[0-9]{1,2}$/.test(version) ||
  version.split('.').map(Number).join('.') !== version
) {
  throw new Error('Expected major.minor.patch with minor and patch in 0..99');
}

const EXPECT_TAG_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z-]+)*)?$/;
const expectIdx = process.argv.indexOf('--expect');
if (expectIdx !== -1) {
  const rawExpected = (process.argv[expectIdx + 1] || '').trim();
  if (!EXPECT_TAG_RE.test(rawExpected)) {
    throw new Error(
      `Invalid release tag format "${rawExpected}". Expected semver tag like "v${version}" or "v${version}-rc.1".`,
    );
  }
  const baseExpected = rawExpected.replace(/^v/i, '').split('-')[0];
  if (!baseExpected || baseExpected !== version) {
    throw new Error(
      `Release tag "${rawExpected}" does not match package.json version "${version}". ` +
        `Update package.json and run "npm run version:sync" before releasing.`,
    );
  }
}

const [major, minor, patch] = version.split('.').map(Number);
const versionCode = major * 10000 + minor * 100 + patch;
const write = process.argv.includes('--write');
const changes = new Map();

function check(path, pattern, replacement, expected = 1) {
  const original = changes.get(path) ?? read(path);
  let count = 0;
  const next = original.replace(pattern, (_, prefix) => {
    count++;
    return prefix + replacement;
  });
  if (count !== expected) throw new Error('Unexpected version fields in ' + path);
  if (next !== original) changes.set(path, next);
}

for (const path of [
  'apps/desktop/package.json',
  'apps/extension/package.json',
  'apps/extension/public/manifest.json',
  'apps/website/package.json',
  'packages/shared/package.json',
]) {
  check(path, /(^  "version": ")[^"]+/m, version);
}
for (const app of ['desktop', 'extension', 'website']) {
  const path = 'apps/' + app + '/package-lock.json';
  check(path, /(^  "version": ")[^"]+/m, version);
  check(path, /("packages":\s*\{\s*"":\s*\{[^{}]*?"version": ")[^"]+/, version);
}
check('package-lock.json', /(^  "version": ")[^"]+/m, version);
check('package-lock.json', /("packages":\s*\{\s*"":\s*\{[^{}]*?"version": ")[^"]+/, version);
for (const ws of ['apps/desktop', 'apps/extension', 'apps/website', 'packages/shared']) {
  check(
    'package-lock.json',
    new RegExp(`("${ws}":\\s*\\{[^{}]*?"version": ")[^"]+`),
    version,
  );
}
check('Cargo.toml', /(\[workspace\.package\]\s*version = ")[^"]+/, version);
check('Cargo.lock', /(^name = "asterwarden-[^"]+"\r?\nversion = ")[^"]+/gm, version, 5);
const android = 'apps/android/app/build.gradle.kts';
check(android, /(versionName = ")[^"]+/, version);
check(android, /(versionCode = )\d+/, versionCode);
for (const name of readdirSync(resolve(root, '.github/workflows'))) {
  if (!/^release.*\.yml$/.test(name)) continue;
  check('.github/workflows/' + name, /((?:e\.g\. |default: ')v)\d+\.\d+\.\d+/g, version, 2);
}
if (changes.size && !write) {
  throw new Error('Run npm run version:sync to update ' + [...changes.keys()].join(', '));
}
for (const [path, contents] of changes) writeFileSync(resolve(root, path), contents);
console.log('Aster Warden ' + version + ' (Android ' + versionCode + ')');
