import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { describePinnedWsOptionalBranches, inspectPinnedVendorRoutes,
  provePinnedWsPeerAbsence, pinnedVendorPackagePath, verifyPinnedVendorMetadata } from '../linux-first-install-vendor-routes.mjs';

const root = new URL('../../', import.meta.url);
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
// Only the reviewed parser is executable test infrastructure. Vendor fixtures
// below are read and parsed as data, never required/imported or evaluated.
for (const [path, sha256] of [
  ['node_modules/@babel/parser/package.json', '808c30900ff9e55aafff6361e55c21a39556bdcd2d349e0474fde1e985d855af'],
  ['node_modules/@babel/parser/lib/index.js', '201724d1415df7749087d9d6e88af50f2bcafe2eb68dfbe9347f49d3361ff426'],
]) assert.equal(digest(await readFile(new URL(path, root))), sha256, 'offline test parser bytes');
const { parse } = createRequire(import.meta.url)(fileURLToPath(new URL('node_modules/@babel/parser/lib/index.js', root)));
async function fixture(path, packageVersion) {
  const sourceBytes = await readFile(new URL(path, root));
  const program = parse(sourceBytes.toString('utf8'), { sourceType: 'unambiguous', createImportExpressions: true,
    allowReturnOutsideFunction: true, errorRecovery: false, attachComment: false }).program;
  return { path, packageVersion, sourceBytes, program, nodeVersion: '26.12.1' };
}
const umd = [
  ['main', '6dc132e2e792a9616688ff93d10dd671c1fbcfa3301d76bff3e81193d049337d',
    [[1271, './impl/format'], [1314, './impl/edit'], [1358, './impl/scanner'], [1404, './impl/parser']]],
  ['impl/edit', '9ecd115039cf7a478f223e4a9649170c7f5e8fd8016df1b267723b57553f9483',
    [[935, './format'], [977, './parser']]],
  ['impl/format', 'f9e468e436bf1014a4395b1ac70374edb918739ba90b19e6e6a22ca0214564a9',
    [[895, './scanner'], [945, './string-intern']]],
  ['impl/parser', 'a35db1bfb9631dcba643fa42972e9ebe2a318b4de3cac239d29081577a43d688', [[1083, './scanner']]],
  ['impl/scanner', '581d82c4f1aa84b0605369c01f414fb0164ee462e03daa298cb960076a2a9e82', []],
  ['impl/string-intern', 'e590d27909a7c132382fbf9b8c4668054ab425734c1e0789753063356826c30f', []],
];
const umdPath = (suffix) => `node_modules/jsonc-parser/lib/umd/${suffix}.js`;
const tarPath = 'node_modules/tar/dist/esm/index.min.js';
const bufferPath = 'node_modules/ws/lib/buffer-util.js';
const validationPath = 'node_modules/ws/lib/validation.js';
const inputs = [...umd.map(([suffix]) => [umdPath(suffix), '3.3.1']),
  [tarPath, '7.5.22'], [bufferPath, '8.21.0'], [validationPath, '8.21.0']];
const incomplete = (path, reason) => (error) => {
  assert.equal(error.code, 'FIRST_INSTALL_CLOSURE_INCOMPLETE');
  assert.equal(error.path, path);
  assert.equal(error.reason, reason);
  assert.deepEqual(error.missing, [reason]);
  assert.equal(error.unresolved[0].path, path);
  assert.equal(error.unresolved[0].root, 'controller');
  assert.equal(error.unresolved[0].reason, reason);
  return true;
};

test('unreviewed package paths do not acquire a vendor exception', () => {
  for (const path of ['entry.js', 'node_modules/tar/dist/commonjs/index.min.js',
    'node_modules/jsonc-parser/lib/esm/main.js', `copy/${bufferPath}`, `${tarPath}.unknown`, '__proto__']) {
    assert.equal(inspectPinnedVendorRoutes({ path }), null);
    assert.equal(describePinnedWsOptionalBranches({ path }), null);
  }
});

for (const [path] of [[tarPath],[bufferPath],[umdPath('main')]]) {
  test(`vendor ${path} does not acquire changed resolution metadata at the original version`, async () => {
    const bytes = await readFile(new URL(pinnedVendorPackagePath(path), root));
    verifyPinnedVendorMetadata(path, bytes);
    const changed = Buffer.from(JSON.stringify({...JSON.parse(bytes), type:'module', main:'other.js'}));
    assert.throws(() => verifyPinnedVendorMetadata(path, changed), (error) =>
      error.code === 'FIRST_INSTALL_CLOSURE_INCOMPLETE' && error.missing[0] === 'vendor-package-bytes-pin');
  });
}

for (const [suffix, sourceSha256, sites] of umd) {
  test(`jsonc-parser 3.3.1 ${suffix}: only the selected CommonJS factory's literal loads`, async () => {
    const input = await fixture(umdPath(suffix), '3.3.1');
    assert.deepEqual(inspectPinnedVendorRoutes(input), { sourceSha256,
      loads: sites.map(([offset, specifier]) => ({ offset, loader: 'require', specifier })) });
    for (const [offset] of sites) assert.equal(input.sourceBytes.toString('utf8').slice(offset, offset + 8), 'require(');
    assert.equal(describePinnedWsOptionalBranches(input), null);
  });
}

test('tar 7.5.22 exact ESM bundle accounts for every import and the non-loading process alias', async () => {
  const input = await fixture(tarPath, '7.5.22');
  const sites = [
    [93, 'events'], [116, 'fs'], [134, 'node:events'], [178, 'node:stream'], [206, 'node:string_decoder'],
    [14907, 'node:path'], [14933, 'node:fs'], [14957, 'path'], [16421, 'events'], [16460, 'assert'],
    [16483, 'buffer'], [16516, 'zlib'], [16540, 'zlib'], [23278, 'node:path'], [29264, 'node:path'],
    [42725, 'fs'], [42744, 'fs'], [42762, 'path'], [42875, 'node:path'], [57587, 'path'],
    [64282, 'node:fs'], [64306, 'node:assert'], [64334, 'node:crypto'], [64377, 'node:fs'],
    [64400, 'node:path'], [64425, 'fs'], [64787, 'node:fs'], [64811, 'node:path'], [65782, 'node:fs'],
    [65805, 'node:fs/promises'], [65838, 'node:path'], [67950, 'node:path'], [81445, 'node:fs'], [81468, 'node:path'],
  ];
  assert.deepEqual(inspectPinnedVendorRoutes(input), {
    sourceSha256: '1902a2a0b8cc2771f7e2aa0a855e9215a2d1023b1345fd504d28eb9c420c958c',
    loads: sites.map(([offset, specifier]) => ({ offset, loader: 'import', specifier })),
  });
  for (const [offset] of sites) assert.equal(input.sourceBytes.toString('utf8').slice(offset, offset + 6), 'import');
});

test('ws 8.21.0 keeps bufferutil: neither a caught error nor a Node version establishes absence', async () => {
  const input = await fixture(bufferPath, '8.21.0');
  const sourceSha256 = '8b0a45739132f82e25ea13163780abf547ccfe989267f3eb7abb475beec92da3';
  const optional = { offset: 2593, loader: 'require', specifier: 'bufferutil' };
  assert.deepEqual(inspectPinnedVendorRoutes(input), { sourceSha256,
    loads: [{ offset: 40, loader: 'require', specifier: './constants' }, optional] });
  assert.deepEqual(describePinnedWsOptionalBranches(input), { sourceSha256, branches: [{ load: optional,
    guards: [{ offset: 2528, kind: 'environment-falsy', name: 'WS_NO_BUFFER_UTIL' }] }] });
});

test('ws 8.21.0 keeps utf-8-validate: isUtf8 needs independently immutable actual builtin-export evidence', async () => {
  const input = await fixture(validationPath, '8.21.0');
  const sourceSha256 = '41ce8e83d0d434132e1704895fedb91f6703a701b42d91c80954ab29b2845593';
  const optional = { offset: 3686, loader: 'require', specifier: 'utf-8-validate' };
  assert.deepEqual(inspectPinnedVendorRoutes(input), { sourceSha256, loads: [
    { offset: 34, loader: 'require', specifier: 'buffer' },
    { offset: 74, loader: 'require', specifier: './constants' }, optional,
  ] });
  assert.deepEqual(describePinnedWsOptionalBranches(input), { sourceSha256, branches: [{ load: optional, guards: [
    { offset: 3453, kind: 'builtin-export-falsy', specifier: 'buffer', exportName: 'isUtf8', providerOffset: 34 },
    { offset: 3617, kind: 'environment-falsy', name: 'WS_NO_UTF_8_VALIDATE' },
  ] }] });
});

test('every reviewed path requires exact version, raw bytes, Program spans, and fixed target Node', async () => {
  for (const [path, version] of inputs) {
    const input = await fixture(path, version);
    assert.throws(() => inspectPinnedVendorRoutes({ ...input, packageVersion: `${version}-unknown` }),
      incomplete(path, 'vendor-package-version-pin'));
    assert.throws(() => inspectPinnedVendorRoutes({ ...input, nodeVersion: '26.12.2' }),
      incomplete(path, 'vendor-node-version-pin'));
    const changed = Buffer.from(input.sourceBytes); changed[changed.length - 1] ^= 1;
    for (const sourceBytes of [changed, Buffer.concat([input.sourceBytes, Buffer.from('\n')]), input.sourceBytes.toString()]) {
      assert.throws(() => inspectPinnedVendorRoutes({ ...input, sourceBytes }), incomplete(path, 'vendor-source-bytes-pin'));
    }
    assert.throws(() => inspectPinnedVendorRoutes({ ...input, program: null }), incomplete(path, 'vendor-program-shape'));
    assert.throws(() => inspectPinnedVendorRoutes({ ...input, program: { ...input.program, end: input.program.end - 1 } }),
      incomplete(path, 'vendor-program-shape'));
  }
});

test('diagnostic ws 8.23.2 cannot reuse the reviewed 8.21.0 contract', async () => {
  for (const path of [bufferPath, validationPath]) {
    const input = await fixture(path, '8.23.2');
    assert.throws(() => inspectPinnedVendorRoutes(input), incomplete(path, 'vendor-package-version-pin'));
    assert.throws(() => describePinnedWsOptionalBranches(input), incomplete(path, 'vendor-package-version-pin'));
  }
});

test('changed branch, loader binding, alias use, import source, and UTF-16 offsets all refuse with unchanged bytes', async () => {
  for (const [path, version, mutate] of [
    [umdPath('main'), '3.3.1', (p) => { p.body[0].expression.callee.body.body[0].test.operator = '||'; }],
    [umdPath('main'), '3.3.1', (p) => {
      p.body[0].expression.callee.body.body[0].consequent.body[0].declarations[0].init.arguments[0].name = 'unknown';
    }],
    [umdPath('main'), '3.3.1', (p) => { p.body[0].expression.arguments[0].params[0].name = 'unknown'; }],
    [tarPath, '7.5.22', (p) => { p.body.find((n) => n.type === 'ImportDeclaration').source.value = 'node:module'; }],
    [tarPath, '7.5.22', (p) => {
      p.body.find((n) => n.type === 'VariableDeclaration' && n.declarations.some((d) => d.id.name === 'Ds'))
        .declarations.find((d) => d.id.name === 'Ds').init.consequent.name = 'unknown';
    }],
    [tarPath, '7.5.22', (p) => { p.body.find((n) => n.type === 'ImportDeclaration').start += 1; }],
    [bufferPath, '8.21.0', (p) => { p.body.at(-1).test.operator = 'void'; }],
    [validationPath, '8.21.0', (p) => { p.body.at(-1).test.name = 'differentBuiltin'; }],
  ]) {
    const input = await fixture(path, version);
    mutate(input.program);
    assert.throws(() => inspectPinnedVendorRoutes(input), (error) => {
      incomplete(path, 'vendor-ast-pin')(error);
      assert.equal(error.offset, 0);
      assert.equal(error.unresolved[0].offset, 0);
      return true;
    });
  }
});

test('comment/location AST cosmetics do not replace the independent byte pin; cyclic semantic AST data is bounded', async () => {
  const input = await fixture(umdPath('impl/string-intern'), '3.3.1');
  const expected = inspectPinnedVendorRoutes(input);
  input.program.loc = { ignored: true };
  input.program.extra = { ignored: true };
  input.program.leadingComments = [{ type: 'CommentLine', value: 'require(unknown)' }];
  assert.deepEqual(inspectPinnedVendorRoutes(input), expected);
  assert.throws(() => inspectPinnedVendorRoutes({ ...input,
    program: { ...input.program, semanticArray: new Array(100001) } }), incomplete(input.path, 'vendor-ast-bound'));
  input.program.semanticCycle = input.program;
  assert.throws(() => inspectPinnedVendorRoutes(input), incomplete(input.path, 'vendor-ast-bound'));
});

const controller = '/opt/gjc-first-install/g003-first-install-v1/controller';
const peerSearchPaths = [
  `${controller}/node_modules/ws/lib/node_modules`, `${controller}/node_modules/ws/node_modules`,
  `${controller}/node_modules`, '/opt/gjc-first-install/g003-first-install-v1/node_modules',
  '/opt/gjc-first-install/node_modules', '/opt/node_modules', '/node_modules',
  '/peer-home/.node_modules', '/peer-home/.node_libraries', `${controller}/runtime/lib/node`,
];
async function peerInput(path, specifier) {
  return { ...await fixture(path, '8.21.0'), specifier, nodeSha256: '0'.repeat(64),
    controllerRoot: '/private-candidate/controller', environment: { LANG: 'C', LC_ALL: 'C', HOME: '/peer-home' },
    execArgv: [], extensions: ['.js', '.json', '.node'], searchPaths: [...peerSearchPaths], namespace: [
      { runtimeRoot: '/', stagingRoot: '/private-candidate/system' },
      { runtimeRoot: controller, stagingRoot: '/private-candidate/controller' },
    ] };
}

test('optional-peer absence requires an independent Node pin and actual clean peer environment, not builder defaults', async () => {
  for (const [path, specifier] of [[bufferPath, 'bufferutil'], [validationPath, 'utf-8-validate']]) {
    const input = await peerInput(path, specifier);
    await assert.rejects(provePinnedWsPeerAbsence({ ...input, nodeSha256: undefined }),
      incomplete(path, 'vendor-ws-independent-node-image-pin-required'));
    for (const environment of [undefined, {}, { LANG: 'C', LC_ALL: 'C', HOME: 'relative' },
      { LANG: 'C', LC_ALL: 'C', NODE_PATH: '' }, { LANG: 'C', LC_ALL: 'C', NODE_OPTIONS: '--require=peer-hook' },
      { LANG: 'C', LC_ALL: 'C', LD_PRELOAD: '/peer-loader.so' }]) {
      await assert.rejects(provePinnedWsPeerAbsence({ ...input, environment }),
        incomplete(path, 'vendor-ws-actual-clean-peer-environment-required'));
    }
    await assert.rejects(provePinnedWsPeerAbsence({ ...input, execArgv: ['--import=peer-hook'] }),
      incomplete(path, 'vendor-ws-empty-peer-exec-argv-required'));
    await assert.rejects(provePinnedWsPeerAbsence({ ...input, specifier: 'other-peer' }),
      incomplete(path, 'vendor-ws-optional-peer'));
  }
});

test('optional-peer absence refuses partial/reordered/stale search paths, modified extensions, and incomplete namespace', async () => {
  const input = await peerInput(bufferPath, 'bufferutil');
  for (const searchPaths of [input.searchPaths.slice(1), [...input.searchPaths].reverse(),
    [...input.searchPaths.slice(0, -1), '/home/builder/old-stage/controller/runtime/lib/node']]) {
    await assert.rejects(provePinnedWsPeerAbsence({ ...input, searchPaths }),
      incomplete(input.path, 'vendor-ws-complete-ordered-search-paths'));
  }
  await assert.rejects(provePinnedWsPeerAbsence({ ...input, extensions: ['.js', '.node'] }),
    incomplete(input.path, 'vendor-ws-loader-extensions'));
  await assert.rejects(provePinnedWsPeerAbsence({ ...input, namespace: input.namespace.slice(1) }),
    incomplete(input.path, 'vendor-ws-complete-candidate-namespace-required'));
});

const linuxPeer = { skip: process.platform !== 'linux' || process.getuid?.() === 0 ||
  process.versions.node !== '26.12.1' ? 'conditional snapshot checks require nonroot Linux and trusted Node 26.12.1 test infrastructure' : false };
async function candidatePeerFixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-ws-peer-snapshot-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = await peerInput(bufferPath, 'bufferutil');
  input.controllerRoot = join(root, 'controller');
  const systemRoot = join(root, 'system');
  await mkdir(join(systemRoot, controller.slice(1)), { recursive: true });
  for (const path of [bufferPath, validationPath, 'node_modules/ws/package.json']) {
    const target = join(input.controllerRoot, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, await readFile(new URL(path, new URL('../../', import.meta.url))));
  }
  const node = join(input.controllerRoot, 'runtime/bin/node');
  await mkdir(dirname(node), { recursive: true });
  // This is already-running trusted test infrastructure, copied as inert data.
  // This test hash is not an independent approval for an installation candidate.
  await copyFile(process.execPath, node);
  input.nodeSha256 = digest(await readFile(node));
  input.namespace = [{ runtimeRoot: '/', stagingRoot: systemRoot },
    { runtimeRoot: controller, stagingRoot: input.controllerRoot }];
  return { input, systemRoot };
}

test('complete mapped candidate absence remains conditional and never removes a ws require', linuxPeer, async (t) => {
  const { input } = await candidatePeerFixture(t);
  for (const [path, specifier] of [[bufferPath, 'bufferutil'], [validationPath, 'utf-8-validate']]) {
    const source = await fixture(path, '8.21.0');
    const result = await provePinnedWsPeerAbsence({ ...input, ...source, specifier });
    assert.equal(result.kind, 'g004-pinned-ws-peer-candidate-absence-v1');
    assert.equal(result.runtimeBindingVerified, false);
    assert.equal(result.executionApproval, false);
    assert.equal(result.expectedNodeSha256, input.nodeSha256);
    assert.equal(result.measuredNodeSha256, input.nodeSha256);
    assert.deepEqual(result.searchPaths, peerSearchPaths);
    assert.deepEqual(result.probes.map((probe) => probe.path), peerSearchPaths.flatMap((path) =>
      ['', '.js', '.json', '.node'].map((suffix) => `${path}/${specifier}${suffix}`)));
    assert.ok(result.probes.every((probe) => probe.path === probe.missingAt || probe.path.startsWith(`${probe.missingAt}/`)));
    assert.match(result.lookupWitnessSha256, /^[a-f0-9]{64}$/);
    assert.ok(inspectPinnedVendorRoutes(source).loads.some((load) => load.specifier === specifier));
  }
  await assert.rejects(provePinnedWsPeerAbsence({ ...input, nodeSha256: 'f'.repeat(64) }),
    incomplete(input.path, 'vendor-ws-exact-node-elf-bytes'));
});

test('candidate names, extension files, ancestor globals, and broken links are unresolved rather than absent', linuxPeer, async (t) => {
  const { input, systemRoot } = await candidatePeerFixture(t);
  const cases = [
    [join(input.controllerRoot, 'node_modules/ws/lib/node_modules/bufferutil.js'), 'file', 'vendor-ws-peer-name-present'],
    [join(input.controllerRoot, 'node_modules/ws/node_modules/bufferutil'), 'directory', 'vendor-ws-peer-name-present'],
    [join(systemRoot, 'opt/node_modules/bufferutil.json'), 'file', 'vendor-ws-peer-name-present'],
    [join(systemRoot, 'peer-home/.node_libraries/bufferutil.node'), 'file', 'vendor-ws-peer-name-present'],
    [join(input.controllerRoot, 'runtime/lib/node/bufferutil'), 'symlink', 'vendor-ws-symlink-lookup'],
  ];
  for (const [path, kind, reason] of cases) {
    await mkdir(dirname(path), { recursive: true });
    if (kind === 'directory') await mkdir(path);
    else if (kind === 'symlink') await symlink('nonexistent-peer-target', path);
    else await writeFile(path, 'inert candidate data');
    await assert.rejects(provePinnedWsPeerAbsence(input), incomplete(input.path, reason));
    await rm(path, { recursive: true, force: true });
  }
  const unreadable = join(systemRoot, 'peer-home');
  await chmod(unreadable, 0);
  try {
    await assert.rejects(provePinnedWsPeerAbsence(input), incomplete(input.path, 'vendor-ws-lookup-inaccessible'));
  } finally { await chmod(unreadable, 0o700); }
});
