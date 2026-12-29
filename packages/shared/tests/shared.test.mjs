import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sharedRoot = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);
const esbuild = require('esbuild');

function loadSharedBundle() {
  const entryPath = path.join(sharedRoot, 'src/index.ts');
  const built = esbuild.buildSync({
    entryPoints: [entryPath],
    bundle: true,
    write: false,
    platform: 'node',
    format: 'cjs',
  });
  const code = built.outputFiles[0].text;
  const mod = { exports: {} };
  const fn = vm.runInThisContext(
    `(function(exports, require, module, __filename, __dirname) { ${code}\n})`,
    { filename: entryPath },
  );
  fn(mod.exports, require, mod, entryPath, path.dirname(entryPath));
  return mod.exports;
}

const shared = loadSharedBundle();

test('CICD-M01: formatApiSnippets uses POSIX single-quoting and prevents shell expansion', () => {
  const normal = shared.formatApiSnippets([
    { name: 'Env Var Name', value: 'OPENAI_API_KEY' },
    { name: 'Secret Key', value: 'sk-live-abc123' },
  ]);
  assert.equal(normal.envExport, "export OPENAI_API_KEY='sk-live-abc123'");
  assert.equal(normal.bearerHeader, 'Authorization: Bearer sk-live-abc123');

  const malicious = shared.formatApiSnippets([
    { name: 'Env Var Name', value: 'BAD;rm -rf /' },
    { name: 'Secret Key', value: "$(whoami)`id`'\"$HOME\r\n" },
  ]);
  assert.equal(malicious.envExport, "export BAD_RM_RF='$(whoami)`id`'\\''\"$HOME'");
  assert.equal(malicious.envExport.includes('`'), true); // inside single quotes, literal
  assert.equal(malicious.envExport.startsWith("export BAD_RM_RF='"), true);
  assert.equal(malicious.envExport.endsWith("'"), true);
  assert.equal(malicious.bearerHeader, 'Authorization: Bearer $(whoami)`id`\'"$HOME');
  assert.equal(malicious.bearerHeader.includes('\n'), false);

  const digitLeading = shared.formatApiSnippets([
    { name: 'Env Var Name', value: '123_KEY' },
    { name: 'Secret Key', value: 'tok-123' },
  ]);
  assert.equal(digitLeading.envExport, "export KEY_123_KEY='tok-123'");
});

test('CICD-M01: formatServerSshCommand strictly validates user, host, and port', () => {
  assert.equal(
    shared.formatServerSshCommand([
      { name: 'Hostname / IP', value: 'prod.example.com' },
      { name: 'Username', value: 'deploy' },
      { name: 'SSH Port', value: '2222' },
    ]),
    'ssh -p 2222 deploy@prod.example.com',
  );
  assert.equal(
    shared.formatServerSshCommand([
      { name: 'Hostname / IP', value: '[::1]' },
      { name: 'Username', value: 'root' },
      { name: 'SSH Port', value: '22' },
    ]),
    'ssh root@[::1]',
  );

  // Reject option injection, whitespace, shell metacharacters, unbracketed colons, and invalid ports
  for (const badHost of [
    '-oProxyCommand=id',
    'host;whoami',
    'host$(id)',
    'host `id`',
    'host with spaces',
    'user@otherhost',
    'host\nid',
    'prod.example.com:9999',
    '::1',
    '[::1]extra',
    '[::1/24]',
    '[::1@evil]',
  ]) {
    assert.equal(
      shared.formatServerSshCommand([{ name: 'Hostname / IP', value: badHost }]),
      null,
      `Expected host "${badHost}" to be rejected`,
    );
  }

  for (const badUser of ['-oPermitLocalCommand=yes', 'root;id', 'a b', 'u@h', '$(id)']) {
    assert.equal(
      shared.formatServerSshCommand([
        { name: 'Hostname / IP', value: 'example.com' },
        { name: 'Username', value: badUser },
      ]),
      null,
      `Expected user "${badUser}" to be rejected`,
    );
  }

  for (const badPort of ['0', '65536', '22;id', '-p22', 'abc']) {
    assert.equal(
      shared.formatServerSshCommand([
        { name: 'Hostname / IP', value: 'example.com' },
        { name: 'SSH Port', value: badPort },
      ]),
      null,
      `Expected port "${badPort}" to be rejected`,
    );
  }
});

test('CICD-M01: formatSshConfigSnippet strips CR/LF/quotes from identityFilePath', () => {
  const injected = shared.formatSshConfigSnippet(
    'GitHub Key',
    '/home/user/.ssh/id_ed25519"\n    ProxyCommand evil\r\n',
  );
  const lines = injected.split('\n');
  assert.equal(lines.length, 5);
  assert.equal(lines.some((l) => l.trim().startsWith('ProxyCommand')), false);
  assert.equal(
    lines[3],
    '    IdentityFile "/home/user/.ssh/id_ed25519    ProxyCommand evil"',
  );

  const quotedSpaces = shared.formatSshConfigSnippet(
    'Work Server',
    'C:\\Users\\Alice Smith\\.ssh\\key.pub',
  );
  assert.match(quotedSpaces, /IdentityFile "C:\\Users\\Alice Smith\\\.ssh\\key\.pub"/);
  assert.equal(quotedSpaces.split('\n').length, 5);

  const emptyAfterSanitize = shared.formatSshConfigSnippet('My Key', '"\r\n\0"');
  assert.match(emptyAfterSanitize, /IdentityFile ~\/\.ssh\/my-key\.pub/);
});

test('CICD-M01: formatDatabaseUri encodes db/user/pass/ssl and rejects unsafe host/port', () => {
  const uri = shared.formatDatabaseUri([
    { name: 'Engine', value: 'PostgreSQL' },
    { name: 'Host', value: 'db.internal.example.com' },
    { name: 'Port', value: '5432' },
    { name: 'Database', value: 'prod?sslmode=disable#' },
    { name: 'Username', value: 'pg:user' },
    { name: 'Password', value: 'p@ss/word?' },
    { name: 'SSL Mode', value: 'verify-full' },
  ]);
  assert.equal(
    uri,
    'postgres://pg%3Auser:p%40ss%2Fword%3F@db.internal.example.com:5432/prod%3Fsslmode%3Ddisable%23?sslmode=verify-full',
  );

  assert.equal(
    shared.formatDatabaseUri([
      { name: 'Engine', value: 'PostgreSQL' },
      { name: 'Host', value: 'evil.com/db?sslmode=disable#' },
    ]),
    null,
  );
  assert.equal(
    shared.formatDatabaseUri([
      { name: 'Engine', value: 'PostgreSQL' },
      { name: 'Host', value: 'db.internal:9999' },
      { name: 'Port', value: '5432' },
    ]),
    null,
  );
  assert.equal(
    shared.formatDatabaseUri([
      { name: 'Engine', value: 'PostgreSQL' },
      { name: 'Host', value: '[::1]' },
      { name: 'Port', value: '5432' },
      { name: 'Database', value: 'prod' },
    ]),
    'postgres://[::1]:5432/prod',
  );
  assert.equal(
    shared.formatDatabaseUri([
      { name: 'Engine', value: 'PostgreSQL' },
      { name: 'Host', value: 'db.example.com' },
      { name: 'Port', value: '99999' },
    ]),
    null,
  );
});

test('CICD-L01: buildOrganizationTree preserves case-colliding collectionIds and caps deep slash nesting', () => {
  const orgs = [{ id: 'org1', name: 'Acme' }];
  const cols = [
    { id: 'c-upper', organizationId: 'org1', name: 'Dev' },
    { id: 'c-lower', organizationId: 'org1', name: 'dev' },
    { id: 'c-sub1', organizationId: 'org1', name: 'Eng/Backend' },
    { id: 'c-sub2', organizationId: 'org1', name: 'eng/Frontend' },
  ];
  const items = [
    { id: 'i1', organizationId: 'org1', collectionIds: ['c-upper'] },
    { id: 'i2', organizationId: 'org1', collectionIds: ['c-lower'] },
    { id: 'i3', organizationId: 'org1', collectionIds: ['c-sub1', 'c-sub2'] },
  ];

  const groups = shared.buildOrganizationTree(orgs, cols, items);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].itemCount, 3);
  assert.equal(groups[0].collectionCount, 4);

  const devNodes = groups[0].collections.filter((n) => n.label.toLowerCase() === 'dev');
  assert.equal(devNodes.length, 2, 'Case-colliding collections must both be preserved');
  assert.notEqual(devNodes[0].key, devNodes[1].key);
  assert.deepEqual(
    devNodes.map((n) => n.collectionId).sort(),
    ['c-lower', 'c-upper'],
  );
  assert.equal(devNodes[0].directCount, 1);
  assert.equal(devNodes[1].directCount, 1);

  const engNode = groups[0].collections.find((n) => n.label.toLowerCase() === 'eng');
  assert.ok(engNode);
  assert.equal(engNode.collectionId, null);
  assert.deepEqual(engNode.descendantCollectionIds.slice().sort(), ['c-sub1', 'c-sub2']);
  assert.equal(engNode.totalCount, 1); // i3 deduplicated across Backend & Frontend

  // Deep slash nesting (> 100 segments) must cap at depth 16 and never stack-overflow
  const deepPath = Array.from({ length: 150 }, (_, idx) => `seg${idx}`).join('/');
  const split = shared.splitCollectionPath(deepPath);
  assert.equal(split.length, 16);
  assert.equal(split[0], 'seg0');
  assert.equal(split[15].startsWith('seg15/seg16/'), true);
  assert.equal(split[15].endsWith('/seg149'), true);

  const deepTree = shared.buildOrganizationTree(
    [{ id: 'org-deep', name: 'Deep' }],
    [{ id: 'c-deep', organizationId: 'org-deep', name: deepPath }],
    [{ id: 'i-deep', organizationId: 'org-deep', collectionIds: ['c-deep'] }],
  );
  assert.equal(deepTree[0].itemCount, 1);
});

test('CICD-L02: extractCustomTemplates validates #RRGGBB color & icon allowlist, plus helpers', () => {
  const templates = shared.extractCustomTemplates([
    {
      id: 'item-bad',
      name: '[Template] Evil',
      fields: [{ name: 'aw:template_def', value: 'v1' }],
      notes: JSON.stringify({
        id: 'evil_tpl',
        name: 'Evil Template',
        icon: '<script>alert(1)</script>',
        color: 'red; background-image: url(https://evil.example/leak)',
        fields: [{ name: 'Token', fieldType: 1 }],
      }),
    },
    {
      id: 'item-good',
      name: '[Template] Good',
      fields: [{ name: 'aw:template_def', value: 'v1' }],
      notes: JSON.stringify({
        id: 'good_tpl',
        name: 'Good Template',
        icon: 'database',
        color: '#0EA5E9',
        fields: [{ name: 'Host', fieldType: 0 }],
      }),
    },
  ]);

  assert.equal(templates.length, 2);
  assert.equal(templates[0].icon, 'sparkles');
  assert.equal(templates[0].accent, '#6366f1');
  assert.equal(templates[1].icon, 'database');
  assert.equal(templates[1].accent, '#0EA5E9');

  assert.equal(shared.sanitizeAccentColor('#12abEF'), '#12abEF');
  assert.equal(shared.sanitizeAccentColor('url(https://evil)'), '#6366f1');
  assert.equal(shared.sanitizeAccentColor('#fff'), '#6366f1');

  assert.equal(shared.isSafeTemplateUrl('https://example.com/path'), true);
  assert.equal(shared.isSafeTemplateUrl('http://127.0.0.1:8080'), true);
  assert.equal(shared.isSafeTemplateUrl('javascript:alert(1)'), false);
  assert.equal(shared.isSafeTemplateUrl('data:text/html,<script>1</script>'), false);
  assert.equal(shared.isSafeTemplateUrl('vbscript:msgbox(1)'), false);
  assert.equal(shared.isSafeTemplateUrl('https://example.com/\n'), false);
});
