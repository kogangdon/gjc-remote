import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { copyFile, lstat, mkdir, mkdtemp, readFile, rename, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  CONTROLLER_INVENTORY_LIMITS as LIMITS,
  compareControllerLoadEdges,
  loadInstalledControllerInventory,
  parseControllerInventory,
  renderControllerInventoryModule,
  validateControllerInventory,
} from '../src/service-controller-inventory.js';
import {
  buildControllerInventory,
  parseControllerInventorySpecification,
  verifyControllerInventoryStaging,
} from '../scripts/build-controller-inventory.mjs';

// Only temporary, unsigned source fixtures. None is executable-dependency,
// initial trusted-base, native-signature or profile-admission evidence.
const nofollow = process.platform !== 'win32' && Number.isInteger(constants.O_NOFOLLOW) && Number.isInteger(constants.O_NONBLOCK);
const output = 'native-control/src/service-controller-private-inventory.generated.js';
const specificationPath = 'native-control/src/service-status-code-specification.json';
const inventoryModulePrefix = '// Generated from finalized controller/system staging bytes; not a trust bootstrap.\nexport const controllerInventoryText = ';
const inventoryModuleSuffix = ';\n';
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const bytes = (value) => canonicalJsonBytes(value, LIMITS);
const errorIs = (reason) => (error) => error.code === `SERVICE_STATUS_CONTROLLER_INVENTORY_${reason}` && error.message === error.code;

// Inspect the fixed single-export template as data, never as executable JS.
function extractGeneratedInventoryText(moduleText) {
  assert.equal(moduleText.startsWith(inventoryModulePrefix), true);
  assert.equal(moduleText.endsWith(inventoryModuleSuffix), true);
  const text = JSON.parse(moduleText.slice(inventoryModulePrefix.length, -inventoryModuleSuffix.length));
  assert.equal(typeof text, 'string');
  return text;
}

function inventory() {
  return {
    schemaVersion: 2,
    kind: 'gjc-remote-controller-private-code-inventory',
    purpose: 'linux-status-controller-private',
    target: { platform: 'linux', architecture: 'x64' },
    controllerRelease: { sourceCommit: 'a'.repeat(40) },
    objects: [
      { id: 'addon', path: 'native/addon.node', kind: 'native-addon' },
      { id: 'bootstrap', path: 'src/bootstrap.js', kind: 'javascript' },
      { id: 'bridge', path: 'native/private-seed-bridge.node', kind: 'native-addon' },
      { id: 'command', path: 'usr/bin/systemctl', kind: 'elf' },
      { id: 'host', path: 'bin/host', kind: 'elf' },
      { id: 'manifest', path: 'native/manifest.json', kind: 'package-metadata' },
      { id: 'signature', path: 'native/signature.json', kind: 'package-metadata' },
      { id: 'worker', path: 'src/worker.js', kind: 'javascript' },
    ].map((object) => ({ ...object, root: object.id === 'command' ? 'system' : 'controller', byteLength: 1, sha256: 'b'.repeat(64) })),
    actors: { bootstrap: 'bootstrap', worker: 'worker', host: 'host', command: 'command' },
    bridge: 'bridge',
    loadEdges: [
      { from: 'bootstrap', to: 'addon', mechanism: 'require', specifier: '../native/addon.node' },
      { from: 'bootstrap', to: 'bridge', mechanism: 'require', specifier: '../native/private-seed-bridge.node' },
      { from: 'bootstrap', to: 'worker', mechanism: 'import', specifier: './worker.js' },
      { from: 'host', to: 'command', mechanism: 'exec', specifier: '/usr/bin/systemctl' },
      { from: 'worker', to: 'bootstrap', mechanism: 'exec', specifier: './bootstrap.js' },
    ],
    nativeAddon: { addon: 'addon', manifest: 'manifest', signature: 'signature' },
    profileRequirements: ['immutable-load', 'native-purpose-provenance'],
  };
}

function specification(value = inventory()) {
  const objects = value.objects.map(({ byteLength, sha256, ...object }) => object);
  if (!objects.some((object) => object.root === 'controller' && object.path === specificationPath)) {
    objects.push({ id: 'specification', root: 'controller', path: specificationPath, kind: 'package-metadata' });
    objects.sort((left, right) => Buffer.compare(Buffer.from(left.id), Buffer.from(right.id)));
  }
  return { ...value, objects, loadPathAssertions: value.loadEdges.map((edge) => {
    const source = objects.find((object) => object.id === edge.from);
    const absolute = edge.specifier.startsWith('/');
    return { edge: { ...edge }, entry: {
      mode: absolute ? 'absolute-system' : edge.mechanism === 'exec' ? 'worker-module-url' : 'module-relative',
      root: absolute ? 'system' : source?.root,
      path: absolute ? edge.specifier.slice(1) : posix.normalize(posix.join(posix.dirname(source?.path ?? ''), edge.specifier)),
    }, aliases: [] };
  }) };
}

function minimalInventory() {
  const value = inventory();
  value.loadEdges = value.loadEdges.slice(0, 2);
  value.profileRequirements = ['a'];
  return value;
}

async function temporary(t) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-controller-inventory-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

async function staged(t, value = inventory(), locations) {
  const root = locations?.root ?? await temporary(t);
  const systemRoot = locations?.systemRoot ?? await temporary(t);
  await mkdir(join(root, 'native-control/src'), { recursive: true });
  await mkdir(systemRoot, { recursive: true });
  await writeFile(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  const content = new Map();
  for (const object of value.objects) {
    const path = join(object.root === 'system' ? systemRoot : root, ...object.path.split('/'));
    await mkdir(dirname(path), { recursive: true });
    const data = Buffer.from(`unsigned fixture bytes: ${object.id}\n${object.path}\n`);
    await writeFile(path, data);
    content.set(object.id, data);
  }
  const spec = locations?.specification ?? specification(value);
  const specificationBytes = bytes(spec);
  await writeFile(join(root, specificationPath), specificationBytes);
  content.set(spec.objects.find((object) => object.root === 'controller' && object.path === specificationPath).id, specificationBytes);
  return { root, systemRoot, content, specificationBytes };
}

const stagingArguments = (fixture) => ({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
  specificationBytes: fixture.specificationBytes });

// Expected commitments for deliberately invalid routes: inert fixture content,
// not generator observations or an injected resolver in the production API.
function fixtureInventory(fixture) {
  const { loadPathAssertions, ...graph } = JSON.parse(fixture.specificationBytes.toString('utf8'));
  return { ...graph, objects: graph.objects.map((object) => ({ ...object,
    byteLength: fixture.content.get(object.id).length, sha256: hash(fixture.content.get(object.id)) })) };
}

async function stagedLink(t, root, path, target) {
  await mkdir(dirname(join(root, path)), { recursive: true });
  try {
    await symlink(target, join(root, path));
    return true;
  } catch (error) {
    if (!['EPERM', 'EACCES', 'ENOSYS', 'ENOTSUP'].includes(error.code)) throw error;
    t.skip(`Host symlink support unavailable (${error.code}); not route proof`);
    return false;
  }
}

async function routeFixture(t, edgeIndex, operand, aliases) {
  const value = inventory();
  value.loadEdges[edgeIndex].specifier = operand;
  const spec = specification(value);
  spec.loadPathAssertions[edgeIndex].aliases = aliases;
  return staged(t, value, { specification: spec });
}

async function realInventoryCli(args) {
  return new Promise((resolveResult, reject) => {
    execFile(process.execPath, [fileURLToPath(new URL('../scripts/build-controller-inventory.mjs', import.meta.url)), ...args],
      { timeout: 15_000 }, (error, stdout, stderr) => {
        if (error && (error.killed || error.signal || typeof error.code !== 'number')) return reject(error);
        resolveResult({ code: error?.code ?? 0, stdout, stderr });
      });
  });
}

// Copy trusted JS SOURCE into a temporary package to exercise the consumer's
// fixed module-relative data path. Generated fixture bytes are never imported,
// and no generated file is ever written in checkout.
async function installed(t, moduleText) {
  const root = await temporary(t);
  await mkdir(join(root, 'native-control/src'), { recursive: true });
  const shared = join(root, 'node_modules', '@gjc-remote', 'shared');
  await mkdir(shared, { recursive: true });
  await writeFile(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  await writeFile(join(shared, 'package.json'), JSON.stringify({ type: 'module', exports: { './strict-json': './strict-json.js' } }));
  await copyFile(new URL('../../shared/strict-json.js', import.meta.url), join(shared, 'strict-json.js'));
  await copyFile(new URL('../src/service-controller-inventory.js', import.meta.url), join(root, 'native-control/src/service-controller-inventory.js'));
  if (moduleText !== undefined) await writeFile(join(root, output), moduleText);
  const module = await import(pathToFileURL(join(root, 'native-control/src/service-controller-inventory.js')).href);
  return { root, module };
}

// Fault injection is confined to a temporary copy of tooling SOURCE. Production
// APIs acquire their own fs implementation and expose no injection callbacks.
async function faultTooling(t) {
  const fixture = await installed(t);
  const scripts = join(fixture.root, 'native-control/scripts');
  await mkdir(scripts);
  const source = await readFile(new URL('../scripts/build-controller-inventory.mjs', import.meta.url), 'utf8');
  const original = "from 'node:fs/promises'";
  assert.equal(source.split(original).length, 2);
  await writeFile(join(scripts, 'build-controller-inventory.mjs'), source.replace(original, "from './inventory-fs-mock.mjs'"));
  await writeFile(join(scripts, 'inventory-fs-mock.mjs'), `
import * as fs from 'node:fs/promises';
import { constants } from 'node:fs';
export const faults = { closeKinds: [], outputFailure: null, cleanupFailure: null, readFailure: null,
  readThrown: undefined, outputThrown: undefined, cleanupThrown: undefined,
  lstatHook: undefined, beforeOpen: undefined, afterClose: undefined, afterSync: undefined };
export const handles = [];
export const mutations = [];
export const metadata = [];
export const readlink = fs.readlink;
const output = 'service-controller-private-inventory.generated.js';
const raw = () => Object.assign(new Error('EIO private fixture path /do-not-disclose'), { code: 'EIO' });
export async function lstat(path, options) {
  metadata.push(String(path));
  if (faults.cleanupFailure === 'lstat' && String(path).endsWith(output)) throw faults.cleanupThrown ?? raw();
  const stat = await fs.lstat(path, options);
  return faults.lstatHook ? await faults.lstatHook(String(path), stat) : stat;
}
export async function unlink(path) {
  mutations.push({ operation: 'unlink', path: String(path) });
  if (faults.cleanupFailure === 'unlink') throw faults.cleanupThrown ?? raw();
  return fs.unlink(path);
}
export async function open(path, flags, mode) {
  if (faults.beforeOpen) await faults.beforeOpen(String(path), flags);
  if ((flags & constants.O_WRONLY) !== 0) mutations.push({ operation: 'open', path: String(path) });
  const handle = await fs.open(path, flags, mode);
  const kind = (flags & constants.O_WRONLY) !== 0 ? 'output' : 'read';
  const record = { kind, path: String(path), flags, closes: 0 };
  handles.push(record);
  return new Proxy(handle, {
    get(target, key) {
      if (key === 'close') return async () => {
        record.closes += 1;
        await target.close();
        if (faults.afterClose) await faults.afterClose(record);
        if (faults.closeKinds.includes(kind)) throw raw();
      };
      if (key === 'read' && faults.readFailure) return async () => {
        if (faults.readFailure === 'custom') throw faults.readThrown;
        if (faults.readFailure === 'raw') throw raw();
        const code = 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_CHANGED';
        throw Object.assign(new Error(code), { code });
      };
      if (kind === 'output' && key === faults.outputFailure) return async () => { throw faults.outputThrown ?? raw(); };
      if (kind === 'output' && key === 'sync') return async () => {
        await target.sync();
        if (faults.afterSync) await faults.afterSync(record);
      };
      const value = Reflect.get(target, key, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}
`);
  const toolingPath = join(scripts, 'build-controller-inventory.mjs');
  const mockUrl = pathToFileURL(join(scripts, 'inventory-fs-mock.mjs')).href;
  return {
    tooling: await import(pathToFileURL(toolingPath).href),
    mock: await import(mockUrl),
    async cli(args, configure = '') {
      const script = `
        import * as fs from 'node:fs/promises';
        const mock = await import(${JSON.stringify(mockUrl)});
        ${configure}
        process.argv = [process.execPath, ${JSON.stringify(toolingPath)}, ...${JSON.stringify(args)}];
        await import(${JSON.stringify(pathToFileURL(toolingPath).href)});
        process.stdout.write('FS_TRACE:' + JSON.stringify({ handles: mock.handles, mutations: mock.mutations }) + '\\n');
      `;
      return new Promise((resolveResult, reject) => {
        execFile(process.execPath, ['--input-type=module', '-e', script], { timeout: 15_000 }, (error, stdout, stderr) => {
          if (error && (error.killed || error.signal || typeof error.code !== 'number')) return reject(error);
          const lines = stdout.trim().split('\n');
          const trace = lines.pop();
          try {
            assert.equal(trace.startsWith('FS_TRACE:'), true);
            resolveResult({ code: error?.code ?? 0, stdout: lines.join('\n'), stderr, ...JSON.parse(trace.slice('FS_TRACE:'.length)) });
          } catch (failure) { reject(failure); }
        });
      });
    },
  };
}

test('canonical parser accepts Linux targets but never qualifies a graph or brands authority', () => {
  for (const architecture of ['x64', 'arm64']) {
    const value = inventory();
    value.target.architecture = architecture;
    assert.deepEqual(parseControllerInventory(bytes(value), value.target), value);
  }
  const result = validateControllerInventory(minimalInventory());
  assert.equal(result.profileRequirements[0], 'a');
  assert.equal(Object.hasOwn(result, 'qualified'), false);
  assert.equal(Object.hasOwn(result, 'authority'), false);
  const wrong = { platform: 'linux', architecture: 'arm64' };
  assert.throws(() => parseControllerInventory(bytes(inventory()), wrong), errorIs('TARGET_MISMATCH'));
  assert.throws(() => parseControllerInventory(bytes(inventory()), { platform: 'win32', architecture: 'x64' }), errorIs('TARGET_MISMATCH'));
});

test('a distinct ELF bootstrap is a valid logical inventory anchor without admitting a bootstrap profile', () => {
  const value = inventory();
  const bootstrap = value.objects.find((object) => object.id === value.actors.bootstrap);
  bootstrap.kind = 'elf';
  bootstrap.path = 'bin/bootstrap';
  assert.deepEqual(parseControllerInventory(bytes(value)), value);
  // An ELF anchor remains valid schema2 data, not an invented module-base route.
  assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'));
  assert.equal(Object.hasOwn(value, 'qualified'), false);
  value.loadEdges = [
    { from: 'bootstrap', to: 'command', mechanism: 'exec', specifier: '/usr/bin/systemctl' },
    { from: 'worker', to: 'addon', mechanism: 'require', specifier: '../native/addon.node' },
    { from: 'worker', to: 'bridge', mechanism: 'require', specifier: '../native/private-seed-bridge.node' },
    { from: 'worker', to: 'worker', mechanism: 'import', specifier: './worker.js' },
  ];
  assert.deepEqual(parseControllerInventorySpecification(bytes(specification(value))), specification(value));
});

test('strict JSON rejects noncanonical text, duplicates, invalid UTF8, controls, BOM and excess bytes', () => {
  const canonical = bytes(inventory());
  for (const input of [
    Buffer.concat([canonical, Buffer.from('\n')]),
    Buffer.from('{"schemaVersion":2,"schemaVersion":2}'),
    Buffer.from([0xff]),
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), canonical]),
    Buffer.from('{"key":"\\u0000"}'),
    Buffer.alloc(LIMITS.maxBytes + 1, 32),
    Buffer.from('['.repeat(LIMITS.maxDepth + 1) + '0' + ']'.repeat(LIMITS.maxDepth + 1)),
  ]) assert.throws(() => parseControllerInventory(input), errorIs('INVALID'));
});

test('schema rejects unknown fields and malformed scalar types at every record boundary', () => {
  const edits = [
    (v) => { v.extra = true; },
    (v) => { v.schemaVersion = 1; },
    (v) => { v.kind = 'workload'; },
    (v) => { v.purpose = 'application'; },
    (v) => { v.target.extra = true; },
    (v) => { v.target.platform = 'win32'; },
    (v) => { v.target.architecture = 'ia32'; },
    (v) => { v.controllerRelease.extra = true; },
    (v) => { v.controllerRelease.sourceCommit = 'A'.repeat(40); },
    (v) => { v.controllerRelease.sourceCommit = ['a'.repeat(40)]; },
    (v) => { v.objects[0].extra = true; },
    (v) => { v.objects[0].kind = 'binary'; },
    (v) => { v.objects[0].sha256 = 'B'.repeat(64); },
    (v) => { v.objects[0].sha256 = 'b'.repeat(63); },
    (v) => { v.objects[0].id = 'A'; },
    (v) => { v.actors.extra = 'addon'; },
    (v) => { v.nativeAddon.extra = 'addon'; },
    (v) => { delete v.bridge; },
    (v) => { v.bridge = { addon: 'bridge' }; },
    (v) => { v.loadEdges[0].extra = true; },
    (v) => { v.loadEdges[0].mechanism = 'lazy'; },
    (v) => { delete v.nativeAddon.signature; },
    (v) => { v.profileRequirements = 'immutable-load'; },
  ];
  for (const edit of edits) {
    const value = inventory();
    edit(value);
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  }
});

test('paths reject absolute, traversal, aliases, commitment self-records and malformed text', () => {
  for (const path of ['', '/etc/host', '../host', 'a/../host', './host', 'a//host', 'a/', 'C:/host', 'a\\host', output,
    'a\u0000b', 'a\u2028b', '\ud800', 'a'.repeat(256), 'a/'.repeat(16) + 'b']) {
    const value = inventory();
    value.objects[0].path = path;
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  }
  const value = inventory();
  value.objects[0].path = 'a'.repeat(254) + '/b/' + 'c'.repeat(255);
  assert.equal(Buffer.byteLength(value.objects[0].path), LIMITS.pathBytes);
  validateControllerInventory(value);
  value.objects[0].path += 'd';
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
});

test('object/actor/native references, edge uniqueness and reachable nonmetadata closure are enforced', () => {
  const edits = [
    (v) => { v.objects[1].id = v.objects[0].id; },
    (v) => { v.objects[1].path = v.objects[0].path; },
    (v) => { v.objects.reverse(); },
    (v) => { v.actors.worker = 'absent'; },
    (v) => { v.actors.host = 'bootstrap'; },
    (v) => { v.actors.bootstrap = 'manifest'; },
    (v) => { v.actors.command = 'addon'; },
    (v) => { v.actors.worker = 'bootstrap'; },
    (v) => { v.actors.command = 'host'; },
    (v) => { v.actors.bootstrap = 'host'; },
    (v) => { v.actors.worker = 'host'; },
    (v) => { v.bridge = 'absent'; },
    (v) => { v.bridge = 'host'; },
    (v) => { v.bridge = 'addon'; },
    (v) => { v.loadEdges.splice(1, 1); }, // bridge must be reachable
    (v) => { v.nativeAddon.addon = 'host'; },
    (v) => { v.nativeAddon.manifest = 'addon'; },
    (v) => { v.nativeAddon.signature = 'manifest'; },
    (v) => { v.nativeAddon.signature = 'absent'; },
    (v) => { v.loadEdges[0].from = 'absent'; },
    (v) => { v.loadEdges[0].to = 'absent'; },
    (v) => { v.loadEdges[0].from = 'manifest'; },
    (v) => { v.loadEdges[0].mechanism = 'interpreter'; },
    (v) => { v.loadEdges[0].mechanism = 'import'; },
    (v) => { v.loadEdges.push({ ...v.loadEdges[0] }); v.loadEdges.sort(compareControllerLoadEdges); },
    (v) => { v.loadEdges.reverse(); },
    (v) => { v.loadEdges.shift(); }, // addon exists but is unreachable
  ];
  for (const edit of edits) {
    const value = inventory();
    edit(value);
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  }
  const value = inventory();
  value.objects.push({ id: 'zmetadata', root: 'controller', path: 'package.json', kind: 'package-metadata', sha256: 'c'.repeat(64), byteLength: 1 });
  validateControllerInventory(value); // explicit metadata may be disconnected
  value.objects.at(-1).kind = 'javascript';
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
});

test('legitimate cyclic load graphs terminate with a bounded visited walk', () => {
  const value = inventory();
  value.loadEdges.push({ from: 'worker', to: 'bootstrap', mechanism: 'import', specifier: './bootstrap.js' });
  value.loadEdges.push({ from: 'bootstrap', to: 'bootstrap', mechanism: 'require', specifier: './bootstrap.js' });
  value.loadEdges.sort(compareControllerLoadEdges);
  assert.deepEqual(parseControllerInventory(bytes(value)), value);
});

test('all mechanism kinds have valid targets without claiming semantic loader evidence', () => {
  const value = inventory();
  value.loadEdges.push(
    { from: 'host', to: 'command', mechanism: 'dependency', specifier: 'libfixture.so' },
    { from: 'host', to: 'command', mechanism: 'interpreter', specifier: '/fixture/ld.so' },
    { from: 'worker', to: 'addon', mechanism: 'require', specifier: '../native/addon.node' },
    { from: 'worker', to: 'bridge', mechanism: 'dlopen', specifier: '../native/private-seed-bridge.node' },
  );
  value.loadEdges.sort(compareControllerLoadEdges);
  validateControllerInventory(value);
});

test('explicit minimum, maximum and invalid object/edge/requirement counts', () => {
  const minimum = minimalInventory();
  assert.equal(minimum.objects.length, 8);
  assert.equal(minimum.loadEdges.length, 2);
  validateControllerInventory(minimum);
  const tooFew = structuredClone(minimum);
  tooFew.objects.pop();
  assert.throws(() => validateControllerInventory(tooFew), errorIs('INVALID'));
  const tooFewEdges = structuredClone(minimum);
  tooFewEdges.loadEdges.pop();
  assert.throws(() => validateControllerInventory(tooFewEdges), errorIs('INVALID'));
  for (const key of ['objects', 'loadEdges', 'profileRequirements']) {
    const value = inventory();
    value[key] = [];
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  }
  const value = inventory();
  for (let index = value.objects.length; index < LIMITS.objects; index += 1) {
    value.objects.push({ id: `z${String(index).padStart(4, '0')}`, root: 'controller', path: `metadata/${index}.json`, kind: 'package-metadata', byteLength: 1, sha256: 'c'.repeat(64) });
  }
  value.loadEdges = Array.from({ length: LIMITS.loadEdges }, (_, index) => ({
    from: 'bootstrap', to: 'addon', mechanism: 'dlopen', specifier: `addon-${String(index).padStart(4, '0')}`,
  }));
  value.loadEdges.at(-1).to = 'bridge';
  value.profileRequirements = Array.from({ length: LIMITS.profileRequirements }, (_, index) => `r${String(index).padStart(2, '0')}`);
  validateControllerInventory(value);
  parseControllerInventory(bytes(value));
  for (const [key, extra] of [
    ['objects', { id: 'zzextra', root: 'controller', path: 'extra.json', kind: 'package-metadata', byteLength: 1, sha256: 'c'.repeat(64) }],
    ['loadEdges', { from: 'bootstrap', to: 'addon', mechanism: 'dlopen', specifier: 'zextra' }],
    ['profileRequirements', 'zextra'],
  ]) {
    const invalid = structuredClone(value);
    invalid[key].push(extra);
    assert.throws(() => validateControllerInventory(invalid), errorIs('INVALID'));
  }
});

test('byte counts, hashes, logical identifiers and specifiers have tested boundaries', () => {
  for (const byteLength of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, LIMITS.objectBytes + 1, '1']) {
    const value = inventory();
    value.objects[0].byteLength = byteLength;
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  }
  const value = inventory();
  value.objects[0].byteLength = LIMITS.objectBytes;
  value.loadEdges[0].specifier = '<'.repeat(LIMITS.specifierBytes);
  value.profileRequirements = ['a'.repeat(64)];
  validateControllerInventory(value);
  value.loadEdges[0].specifier = 'é'.repeat(LIMITS.specifierBytes / 2);
  validateControllerInventory(value);
  for (const specifier of ['', 'x'.repeat(LIMITS.specifierBytes + 1), 'x\n', '\udfff']) {
    const invalid = structuredClone(value);
    invalid.loadEdges[0].specifier = specifier;
    assert.throws(() => validateControllerInventory(invalid), errorIs('INVALID'));
  }
  for (const requirements of [[], [''], ['a'.repeat(65)], ['a', 'a'], ['b', 'a'], ['not/a/path'], ['a b']]) {
    const invalid = structuredClone(value);
    invalid.profileRequirements = requirements;
    assert.throws(() => validateControllerInventory(invalid), errorIs('INVALID'));
  }
  const total = inventory();
  for (let index = 0; index < 3; index += 1) total.objects[index].byteLength = LIMITS.objectBytes;
  total.objects[3].byteLength = LIMITS.objectBytes - 4;
  assert.equal(total.objects.reduce((sum, object) => sum + object.byteLength, 0), LIMITS.totalObjectBytes);
  validateControllerInventory(total);
  total.objects[3].byteLength += 1;
  assert.throws(() => validateControllerInventory(total), errorIs('INVALID'));
});

test('total canonical JSON accepts its exact byte ceiling and refuses one byte more', () => {
  const value = inventory();
  value.loadEdges = Array.from({ length: LIMITS.loadEdges }, (_, index) => ({
    from: 'bootstrap', to: 'addon', mechanism: 'dlopen', specifier: `e${String(index).padStart(4, '0')}`,
  }));
  value.loadEdges.at(-1).to = 'bridge';
  let remaining = LIMITS.maxBytes - bytes(value).length;
  // Quotation marks cost two canonical JSON bytes; one ordinary character
  // closes any odd remainder. Stable index prefixes preserve edge ordering.
  for (const edge of value.loadEdges) {
    const count = Math.min(LIMITS.specifierBytes - edge.specifier.length, Math.floor(remaining / 2));
    edge.specifier += '"'.repeat(count);
    remaining -= count * 2;
    if (remaining === 1 && edge.specifier.length < LIMITS.specifierBytes) {
      edge.specifier += 'x';
      remaining -= 1;
    }
  }
  assert.equal(remaining, 0);
  assert.equal(bytes(value).length, LIMITS.maxBytes);
  parseControllerInventory(bytes(value));
  value.loadEdges.at(-1).specifier += 'x';
  assert.equal(bytes(value).length, LIMITS.maxBytes + 1);
  assert.throws(() => parseControllerInventory(bytes(value)), errorIs('INVALID'));
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
});

test('tooling specification rejects caller hashes, lengths and unknown graph fields', () => {
  const spec = specification();
  assert.deepEqual(parseControllerInventorySpecification(bytes(spec)), spec);
  for (const extra of [{ sha256: 'a'.repeat(64) }, { byteLength: 12 }, { hash: 'anything' }]) {
    const invalid = structuredClone(spec);
    Object.assign(invalid.objects[0], extra);
    assert.throws(() => parseControllerInventorySpecification(bytes(invalid)), errorIs('INVALID'));
  }
  const invalid = structuredClone(spec);
  invalid.trustKey = 'caller';
  assert.throws(() => parseControllerInventorySpecification(bytes(invalid)), errorIs('INVALID'));
});

test('generated JS uses an inert escaped string literal, never interpolated executable input', () => {
  const value = inventory();
  value.objects[0].path = 'native/quote"backtick`literal.node';
  value.loadEdges[0].specifier = 'quote"\\backslash`</script>&';
  const text = renderControllerInventoryModule(value);
  assert.equal(text.includes('</script>'), false);
  assert.equal(text.includes('\\u003c'), true);
  assert.equal(text.includes('\\u003e'), true);
  assert.equal(text.includes('\\u0026'), true);
  const inventoryText = extractGeneratedInventoryText(text);
  assert.equal(inventoryText, bytes(value).toString('utf8'));
  assert.deepEqual(parseControllerInventory(Buffer.from(inventoryText)), value);
  assert.equal(renderControllerInventoryModule(value), text);
});

test('source checkout absence refuses and installed API takes no paths, hashes, keys or callbacks', async () => {
  await assert.rejects(loadInstalledControllerInventory(), errorIs('UNAVAILABLE'));
  for (const input of [{}, { path: '/tmp/caller' }, { sha256: 'a'.repeat(64) }, { verify: () => true }, undefined]) {
    await assert.rejects(loadInstalledControllerInventory(input), errorIs('INVALID'));
  }
});

test('fixed installed consumer distinguishes missing, malformed and target mismatch; returns only frozen data', async (t) => {
  const absent = await installed(t);
  await assert.rejects(absent.module.loadInstalledControllerInventory(), errorIs('UNAVAILABLE'));
  for (const source of [
    '',
    'export const controllerInventoryText = "{}";',
    'export const controllerInventoryText = 1;',
    'export const controllerInventoryText = "{}"; export const extra = true;',
    'this is not valid javascript !',
  ]) {
    const fixture = await installed(t, source);
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
  }
  const wrong = inventory();
  wrong.target.architecture = process.arch === 'x64' ? 'arm64' : 'x64';
  const mismatch = await installed(t, renderControllerInventoryModule(wrong));
  await assert.rejects(mismatch.module.loadInstalledControllerInventory(), errorIs('TARGET_MISMATCH'));
  const valid = inventory();
  valid.target.architecture = process.arch === 'arm64' ? 'arm64' : 'x64';
  const fixture = await installed(t, renderControllerInventoryModule(valid));
  if (process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch)) {
    const result = await fixture.module.loadInstalledControllerInventory();
    assert.deepEqual(result, valid);
    assert.equal(Object.isFrozen(result), true);
    assert.equal(Object.isFrozen(result.objects[0]), true);
    assert.equal(Object.isFrozen(result.profileRequirements), true);
    assert.throws(() => { result.objects[0].sha256 = 'a'.repeat(64); }, TypeError);
  } else {
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('TARGET_MISMATCH'));
  }
});

test('committed reader hashes the exact installed wrapper before parsing that same snapshot', async (t) => {
  const value = inventory();
  value.target.architecture = process.arch === 'arm64' ? 'arm64' : 'x64';
  const wrapper = renderControllerInventoryModule(value);
  const fixture = await installed(t, wrapper);
  const load = fixture.module.loadCommittedControllerInventoryInternal;
  for (const digest of [undefined, {}, '', hash(wrapper) + '\n', hash(wrapper).toUpperCase()]) {
    await assert.rejects(load(digest), errorIs('INVALID'));
  }
  await assert.rejects(load(hash(bytes(value))), errorIs('COMMITMENT_MISMATCH'));
  if (process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch)) {
    assert.deepEqual(await load(hash(wrapper)), value);
  } else {
    await assert.rejects(load(hash(wrapper)), errorIs('TARGET_MISMATCH'));
  }
  const malformed = await installed(t, 'not a canonical wrapper');
  await assert.rejects(malformed.module.loadCommittedControllerInventoryInternal(hash(wrapper)),
    errorIs('COMMITMENT_MISMATCH'));
});

test('installed consumer rejects benign noncanonical JS envelopes without evaluating them', async (t) => {
  const canonical = renderControllerInventoryModule(inventory());
  const inventoryText = extractGeneratedInventoryText(canonical);
  const literal = JSON.stringify(inventoryText);
  const alternateLiteral = literal.replace('actors', '\\u0061ctors');
  assert.notEqual(alternateLiteral, literal);
  assert.equal(JSON.parse(alternateLiteral), inventoryText);
  for (const source of [
    `// Additional fixture comment.\n${canonical}`,
    `\n${canonical}`,
    `${canonical}\n`,
    `${inventoryModulePrefix}${alternateLiteral}${inventoryModuleSuffix}`,
  ]) {
    const fixture = await installed(t, source);
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
  }
});

test('installed consumer rejects truncated envelopes and invalid UTF8 bytes', async (t) => {
  const canonical = renderControllerInventoryModule(inventory());
  for (const cut of [1, 2, 3, Math.floor(canonical.length / 2)]) {
    const fixture = await installed(t, canonical.slice(0, -cut));
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
  }
  const value = inventory();
  value.objects[0].path = 'native/replacement-�.node';
  const encoded = Buffer.from(renderControllerInventoryModule(value));
  const marker = Buffer.from('�');
  const at = encoded.indexOf(marker);
  assert.notEqual(at, -1);
  for (const invalid of [Buffer.from([0xff]), Buffer.from([0xe2, 0x82])]) {
    const fixture = await installed(t, Buffer.concat([
      encoded.subarray(0, at), invalid, encoded.subarray(at + marker.length),
    ]));
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
  }
});

test('installed consumer rereads the fixed file on independent calls without stale module data or failures', async (t) => {
  const value = inventory();
  value.target.architecture = process.arch === 'arm64' ? 'arm64' : 'x64';
  const updated = structuredClone(value);
  updated.controllerRelease.sourceCommit = 'c'.repeat(40);
  const originalText = renderControllerInventoryModule(value);
  const updatedText = renderControllerInventoryModule(updated);
  assert.equal(Buffer.byteLength(updatedText), Buffer.byteLength(originalText));
  const fixture = await installed(t, originalText);
  const path = join(fixture.root, output);
  const matchesTarget = process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch);
  const expectInventory = async (expected) => {
    if (matchesTarget) {
      const result = await fixture.module.loadInstalledControllerInventory();
      assert.deepEqual(result, expected);
      return result;
    }
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('TARGET_MISMATCH'));
  };
  const first = await expectInventory(value);
  await writeFile(path, updatedText);
  await expectInventory(updated);
  if (matchesTarget) assert.deepEqual(first, value);
  await writeFile(path, updatedText.slice(0, -3));
  await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
  await writeFile(path, updatedText);
  await expectInventory(updated);
  const wrong = structuredClone(updated);
  wrong.target.architecture = process.arch === 'x64' ? 'arm64' : 'x64';
  await writeFile(path, renderControllerInventoryModule(wrong));
  await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('TARGET_MISMATCH'));
  await rm(path);
  await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('UNAVAILABLE'));
  await writeFile(path, originalText);
  await expectInventory(value);
});

test('installed consumer refuses an oversized generated module as data', async (t) => {
  const fixture = await installed(t, '');
  await truncate(join(fixture.root, output), LIMITS.moduleBytes + 1);
  await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('INVALID'));
});

test('nofollow-unavailable platforms refuse without any staging access or fallback', { skip: nofollow }, async () => {
  await assert.rejects(buildControllerInventory({ stagingDirectory: '/not-opened', systemStagingDirectory: '/also-not-opened', specificationBytes: bytes(specification()) }), errorIs('NOFOLLOW_UNSUPPORTED'));
  await assert.rejects(verifyControllerInventoryStaging({ stagingDirectory: '/not-opened', systemStagingDirectory: '/also-not-opened', inventoryBytes: bytes(inventory()), specificationBytes: bytes(specification()) }), errorIs('NOFOLLOW_UNSUPPORTED'));
});

test('generator derives every digest/length from finalized actual bytes and emits deterministic fixed artifact', { skip: !nofollow }, async (t) => {
  const value = inventory();
  value.target.architecture = process.arch === 'arm64' ? 'arm64' : 'x64';
  const first = await staged(t, value);
  const second = await staged(t, value);
  const spec = bytes(specification(value));
  const left = await buildControllerInventory({ stagingDirectory: first.root, systemStagingDirectory: first.systemRoot, specificationBytes: spec });
  const right = await buildControllerInventory({ stagingDirectory: second.root, systemStagingDirectory: second.systemRoot, specificationBytes: spec });
  assert.equal(left.outputPath, join(first.root, output));
  assert.equal(left.inventoryText, right.inventoryText);
  assert.deepEqual(await readFile(left.outputPath), await readFile(right.outputPath));
  assert.deepEqual(left.inventory.objects.map(({ id, byteLength, sha256 }) => ({ id, byteLength, sha256 })),
    specification(value).objects.map(({ id }) => ({ id, byteLength: first.content.get(id).length, sha256: hash(first.content.get(id)) })));
  assert.equal(left.inventory.objects.some((object) => object.path === output), false);
  assert.deepEqual(await verifyControllerInventoryStaging({ stagingDirectory: first.root, systemStagingDirectory: first.systemRoot,
    inventoryBytes: Buffer.from(left.inventoryText), specificationBytes: spec }), left.inventory);
  const generatedText = extractGeneratedInventoryText(await readFile(left.outputPath, 'utf8'));
  assert.equal(generatedText, left.inventoryText);
  assert.deepEqual(parseControllerInventory(Buffer.from(generatedText)), left.inventory);
  await assert.rejects(buildControllerInventory({ stagingDirectory: first.root, systemStagingDirectory: first.systemRoot, specificationBytes: spec }), errorIs('OUTPUT_INVALID'));
  assert.deepEqual(await readFile(left.outputPath), Buffer.from(renderControllerInventoryModule(left.inventory)));
});

test('independent verification detects byte changes including same-length replacements and caller length errors', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const built = await buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) });
  const path = join(fixture.root, 'native/addon.node');
  await writeFile(path, Buffer.alloc(fixture.content.get('addon').length, 0x78));
  await assert.rejects(verifyControllerInventoryStaging({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    inventoryBytes: Buffer.from(built.inventoryText), specificationBytes: bytes(specification()) }), errorIs('BYTES_MISMATCH'));
  await writeFile(path, fixture.content.get('addon'));
  const wrong = structuredClone(built.inventory);
  wrong.objects[0].byteLength += 1;
  await assert.rejects(verifyControllerInventoryStaging({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    inventoryBytes: bytes(wrong), specificationBytes: bytes(specification()) }), errorIs('BYTES_MISMATCH'));
});

test('staged read close failure refuses success once and preserves bounded primary failures', { skip: !nofollow }, async (t) => {
  for (const readFailure of [null, 'raw', 'bounded']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    mock.faults.closeKinds = ['read'];
    mock.faults.readFailure = readFailure;
    const reason = readFailure === null ? 'CLOSE_UNCONFIRMED' : readFailure === 'raw' ? 'FILE_INVALID' : 'FILE_CHANGED';
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
      assert.equal(errorIs(reason)(error), true);
      assert.equal(error.cleanupUncertain, true);
      assert.equal(error.message.includes('do-not-disclose'), false);
      assert.equal(Object.hasOwn(error, 'cause'), false);
      return true;
    });
    assert.deepEqual(mock.handles.map(({ kind, closes }) => ({ kind, closes })), [{ kind: 'read', closes: 1 }]);
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('frozen and accessor-bearing read failures preserve only own-data bounded metadata with close once', { skip: !nofollow }, async (t) => {
  const code = 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_CHANGED';
  for (const mode of ['frozen', 'metadata-accessors', 'code-accessor', 'message-accessor', 'inherited']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    let getters = 0;
    const getter = () => { getters += 1; throw new Error('getter /do-not-disclose'); };
    let thrown;
    if (mode === 'frozen') {
      thrown = Object.freeze({ code, message: code, cause: new Error('/do-not-disclose'), path: '/do-not-disclose', cleanupUncertain: false });
    } else if (mode === 'inherited') {
      thrown = Object.create({ code, message: code, get cleanupUncertain() { return getter(); } });
    } else {
      thrown = { code, message: code };
      for (const key of ['cause', 'path', 'cleanupUncertain']) Object.defineProperty(thrown, key, { get: getter });
      if (mode === 'code-accessor') Object.defineProperty(thrown, 'code', { get: getter });
      if (mode === 'message-accessor') Object.defineProperty(thrown, 'message', { get: getter });
      Object.freeze(thrown);
    }
    mock.faults.readFailure = 'custom';
    mock.faults.readThrown = thrown;
    mock.faults.closeKinds = ['read'];
    const reason = ['frozen', 'metadata-accessors'].includes(mode) ? 'FILE_CHANGED' : 'FILE_INVALID';
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
      assert.equal(errorIs(reason)(error), true);
      assert.notEqual(error, thrown);
      assert.equal(error.cleanupUncertain, true);
      assert.equal(Object.hasOwn(error, 'cause'), false);
      assert.equal(Object.hasOwn(error, 'path'), false);
      assert.equal(error.message.includes('do-not-disclose'), false);
      return true;
    });
    assert.equal(getters, 0);
    assert.deepEqual(mock.handles.map(({ kind, closes }) => ({ kind, closes })), [{ kind: 'read', closes: 1 }]);
  }
});

test('own-data cleanup uncertainty survives sanitization without a new close failure', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { tooling, mock } = await faultTooling(t);
  const code = 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_CHANGED';
  const thrown = Object.freeze({ code, message: code, cleanupUncertain: true, cause: '/do-not-disclose' });
  mock.faults.readFailure = 'custom';
  mock.faults.readThrown = thrown;
  await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
    assert.equal(errorIs('FILE_CHANGED')(error), true);
    assert.notEqual(error, thrown);
    assert.equal(error.cleanupUncertain, true);
    assert.equal(Object.hasOwn(error, 'cause'), false);
    return true;
  });
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
});

test('output close is consumed before one attempt and never turns unconfirmed cleanup into success', { skip: !nofollow }, async (t) => {
  for (const outputFailure of [null, 'writeFile', 'sync', 'stat']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    mock.faults.closeKinds = ['output'];
    mock.faults.outputFailure = outputFailure;
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
      assert.equal(errorIs(outputFailure === null ? 'CLOSE_UNCONFIRMED' : 'OUTPUT_INVALID')(error), true);
      assert.equal(error.cleanupUncertain, true);
      assert.equal(error.message.includes('do-not-disclose'), false);
      return true;
    });
    assert.equal(mock.handles.filter((record) => record.kind === 'output').length, 1);
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    if (outputFailure !== 'stat') await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('output unlink/lstat cleanup faults cannot replace the original bounded refusal', { skip: !nofollow }, async (t) => {
  for (const cleanupFailure of ['unlink', 'lstat']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    mock.faults.outputFailure = 'writeFile';
    mock.faults.cleanupFailure = cleanupFailure;
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
      assert.equal(errorIs('OUTPUT_INVALID')(error), true);
      assert.equal(error.cleanupUncertain, true);
      assert.equal(error.message.includes('do-not-disclose'), false);
      return true;
    });
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
  }
});

test('output sanitization preserves frozen bounded codes and never invokes cleanup metadata accessors', { skip: !nofollow }, async (t) => {
  for (const cleanupFailure of ['unlink', 'lstat']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    let getters = 0;
    const getter = () => { getters += 1; throw new Error('getter /do-not-disclose'); };
    const code = 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_CHANGED';
    const thrown = Object.freeze({ code, message: code, cause: '/do-not-disclose', path: '/do-not-disclose' });
    const cleanupThrown = Object.freeze(Object.defineProperties({}, {
      code: { get: getter }, message: { get: getter }, cause: { get: getter }, cleanupUncertain: { get: getter },
    }));
    mock.faults.outputFailure = 'writeFile';
    mock.faults.outputThrown = thrown;
    mock.faults.closeKinds = ['output'];
    mock.faults.cleanupFailure = cleanupFailure;
    mock.faults.cleanupThrown = cleanupThrown;
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), (error) => {
      assert.equal(errorIs('FILE_CHANGED')(error), true);
      assert.notEqual(error, thrown);
      assert.equal(error.cleanupUncertain, true);
      assert.equal(Object.hasOwn(error, 'cause'), false);
      assert.equal(Object.hasOwn(error, 'path'), false);
      return true;
    });
    assert.equal(getters, 0);
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
  }
});

test('missing, empty, directory and oversized objects never get fake artifacts', { skip: !nofollow }, async (t) => {
  for (const mode of ['missing', 'empty', 'directory', 'oversized']) {
    const fixture = await staged(t);
    const path = join(fixture.root, 'native/addon.node');
    await rm(path);
    if (mode === 'empty') await writeFile(path, Buffer.alloc(0));
    if (mode === 'directory') await mkdir(path);
    if (mode === 'oversized') {
      await writeFile(path, Buffer.from('x'));
      await truncate(path, LIMITS.objectBytes + 1);
    }
    await assert.rejects(buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('private bridge is an actual required staged artifact, not a logical substitute for the service addon', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  await rm(join(fixture.root, 'native/private-seed-bridge.node'));
  await assert.rejects(buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
  await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
});

test('leaf symlinks, symlinked parents and symlink staging root all refuse', { skip: !nofollow }, async (t) => {
  for (const mode of ['leaf', 'parent', 'root']) {
    const fixture = await staged(t);
    const other = await staged(t);
    let root = fixture.root;
    if (mode === 'leaf') {
      const path = join(root, 'native/addon.node');
      await rm(path);
      await symlink(join(other.root, 'native/addon.node'), path);
    } else if (mode === 'parent') {
      await rm(join(root, 'native'), { recursive: true });
      await symlink(join(other.root, 'native'), join(root, 'native'), 'dir');
    } else {
      root = join(await temporary(t), 'linked-staging');
      await symlink(fixture.root, root, 'dir');
    }
    await assert.rejects(buildControllerInventory({ stagingDirectory: root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('generator validates graph and self-exclusion before reading staged files', { skip: !nofollow }, async (t) => {
  const root = await temporary(t);
  const systemRoot = await temporary(t);
  for (const edit of [
    (v) => { v.loadEdges[0].to = 'missing'; },
    (v) => { v.objects[0].path = output; },
    (v) => { v.objects[1].path = v.objects[0].path; },
    (v) => { v.objects[1].id = v.objects[0].id; },
    (v) => { v.nativeAddon.signature = 'missing'; },
  ]) {
    const spec = specification();
    edit(spec);
    await assert.rejects(buildControllerInventory({ stagingDirectory: root, systemStagingDirectory: systemRoot, specificationBytes: bytes(spec) }), errorIs('INVALID'));
  }
  await assert.rejects(lstat(join(root, output)), { code: 'ENOENT' });
});

test('v2 rejects legacy schemas, absent/unknown roots and incorrect fixed role locations', () => {
  const edits = [
    (v) => { v.schemaVersion = 1; },
    (v) => { delete v.schemaVersion; },
    (v) => { v.schemaVersion = 3; },
    (v) => { delete v.objects[0].root; },
    (v) => { v.objects[0].root = 'os'; },
    (v) => { v.objects[0].root = null; },
    ...['bootstrap', 'worker', 'host', 'bridge', 'addon', 'manifest', 'signature'].map((id) =>
      (v) => { v.objects.find((object) => object.id === id).root = 'system'; }),
    (v) => { v.objects.find((object) => object.id === 'command').root = 'controller'; },
    (v) => { v.objects.find((object) => object.id === 'command').path = 'bin/systemctl'; },
    (v) => { v.objects.find((object) => object.id === 'command').path = 'usr/bin/not-systemctl'; },
    (v) => { v.objects.find((object) => object.id === 'command').kind = 'javascript'; },
  ];
  for (const edit of edits) {
    const value = inventory();
    edit(value);
    assert.throws(() => parseControllerInventory(bytes(value)), errorIs('INVALID'));
    assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'));
  }
});

test('root-aware path uniqueness and commitment exclusion retain graph and combined limits', () => {
  const value = inventory();
  value.objects.push({ id: 'zmetadata', root: 'system', path: value.objects[0].path,
    kind: 'package-metadata', byteLength: 1, sha256: 'c'.repeat(64) });
  validateControllerInventory(value);
  value.objects.at(-1).root = 'controller';
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  value.objects.at(-1).root = 'system';
  value.objects.at(-1).path = output;
  validateControllerInventory(value);
  parseControllerInventorySpecification(bytes(specification(value)));
  value.objects.at(-1).root = 'controller';
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));

  const combined = inventory();
  for (const object of combined.objects.slice(0, 4)) object.byteLength = LIMITS.objectBytes;
  combined.objects[3].byteLength -= 4;
  assert.equal(combined.objects[3].root, 'system');
  for (const root of ['controller', 'system']) {
    assert.ok(combined.objects.filter((object) => object.root === root).reduce((sum, object) => sum + object.byteLength, 0) < LIMITS.totalObjectBytes);
  }
  validateControllerInventory(combined);
  combined.objects[3].byteLength += 1;
  assert.throws(() => validateControllerInventory(combined), errorIs('INVALID'));
});

test('both runtime roots and actual cross-root equal paths use different staged bytes, including the system commitment path', { skip: !nofollow }, async (t) => {
  const value = inventory();
  value.objects.push(
    { id: 'zcontroller-runtime', root: 'controller', path: 'lib/runtime.so', kind: 'native-addon', byteLength: 1, sha256: 'c'.repeat(64) },
    { id: 'zsystem-commitment', root: 'system', path: output, kind: 'package-metadata', byteLength: 1, sha256: 'c'.repeat(64) },
    { id: 'zsystem-runtime', root: 'system', path: 'lib/runtime.so', kind: 'elf', byteLength: 1, sha256: 'c'.repeat(64) },
  );
  value.loadEdges.push(
    { from: 'worker', to: 'zcontroller-runtime', mechanism: 'require', specifier: '../lib/runtime.so' },
    { from: 'zcontroller-runtime', to: 'zsystem-runtime', mechanism: 'interpreter', specifier: '/lib/runtime.so' },
  );
  value.loadEdges.sort(compareControllerLoadEdges);
  const fixture = await staged(t, value);
  const { tooling, mock } = await faultTooling(t);
  const built = await tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot, specificationBytes: bytes(specification(value)) });
  for (const id of ['zcontroller-runtime', 'zsystem-runtime', 'zsystem-commitment']) {
    const object = built.inventory.objects.find((entry) => entry.id === id);
    assert.equal(object.sha256, hash(fixture.content.get(id)));
    assert.equal(object.byteLength, fixture.content.get(id).length);
    const path = join(object.root === 'system' ? fixture.systemRoot : fixture.root, object.path);
    assert.equal(mock.handles.filter((record) => record.path === path && record.kind === 'read').length, 2);
  }
  assert.notEqual(built.inventory.objects.find((object) => object.id === 'zcontroller-runtime').sha256,
    built.inventory.objects.find((object) => object.id === 'zsystem-runtime').sha256);
  assert.deepEqual(await readFile(join(fixture.systemRoot, output)), fixture.content.get('zsystem-commitment'));
  assert.deepEqual(mock.mutations, [{ operation: 'open', path: join(fixture.root, output) }]);
  for (const record of mock.handles.filter((entry) => entry.kind === 'read')) {
    assert.equal(record.flags & (constants.O_WRONLY | constants.O_RDWR | constants.O_CREAT | constants.O_TRUNC), 0);
    assert.equal(record.flags & constants.O_NOFOLLOW, constants.O_NOFOLLOW);
    assert.equal(record.flags & constants.O_NONBLOCK, constants.O_NONBLOCK);
  }
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
});

test('actual staging acquisition applies the total byte ceiling across both roots', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { tooling, mock } = await faultTooling(t);
  for (const object of inventory().objects.slice(0, 4)) {
    await truncate(join(object.root === 'system' ? fixture.systemRoot : fixture.root, object.path), LIMITS.objectBytes);
  }
  await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
  assert.equal(mock.handles.length, 4);
  assert.ok(mock.handles.some((record) => record.path === join(fixture.systemRoot, 'usr/bin/systemctl')));
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
  assert.deepEqual(mock.mutations, []);
  await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
});

test('both APIs require explicit absolute roots with no implicit system namespace', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { tooling, mock } = await faultTooling(t);
  for (const invalid of [undefined, '', '.', 'relative-stage']) {
    for (const role of ['controller', 'system']) {
      const args = { stagingDirectory: role === 'controller' ? invalid : fixture.root,
        systemStagingDirectory: role === 'system' ? invalid : fixture.systemRoot };
      await assert.rejects(tooling.buildControllerInventory({ ...args, specificationBytes: bytes(specification()) }), errorIs('ARGUMENTS_INVALID'));
      await assert.rejects(tooling.verifyControllerInventoryStaging({ ...args, inventoryBytes: bytes(inventory()), specificationBytes: bytes(specification()) }), errorIs('ARGUMENTS_INVALID'));
    }
  }
  assert.deepEqual(mock.handles, []);
  assert.deepEqual(mock.mutations, []);
});

test('equal, normalized equal and either nesting direction refuse before any content reads in APIs and CLI', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { tooling, mock, cli } = await faultTooling(t);
  const child = join(fixture.root, 'nested');
  await mkdir(child);
  for (const [controller, system] of [
    [fixture.root, fixture.root],
    [fixture.root, `${fixture.root}/unused/..`],
    [fixture.root, child],
    [child, fixture.root],
  ]) {
    const args = { stagingDirectory: controller, systemStagingDirectory: system };
    await assert.rejects(tooling.buildControllerInventory({ ...args, specificationBytes: bytes(specification()) }), errorIs('ARGUMENTS_INVALID'));
    await assert.rejects(tooling.verifyControllerInventoryStaging({ ...args, inventoryBytes: bytes(inventory()), specificationBytes: bytes(specification()) }), errorIs('ARGUMENTS_INVALID'));
    // Even a missing specification must not be opened before root preflight.
    const result = await cli(['--staging', controller, '--system-staging', system, '--specification', join(fixture.root, 'not-read.json')]);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_ARGUMENTS_INVALID');
    assert.deepEqual(result.handles, []);
    assert.deepEqual(result.mutations, []);
  }
  assert.deepEqual(mock.handles, []);
  assert.deepEqual(mock.mutations, []);
});

test('observed root and root-to-other-ancestry aliases refuse before all content reads including CLI specification', { skip: !nofollow }, async (t) => {
  const parent = await temporary(t);
  const fixture = await staged(t, inventory(), { root: join(parent, 'controller-parent', 'stage'), systemRoot: join(parent, 'system-parent', 'stage') });
  for (const [source, target] of [
    [fixture.root, fixture.systemRoot], [fixture.systemRoot, fixture.root],
    [fixture.root, dirname(fixture.systemRoot)], [fixture.systemRoot, dirname(fixture.root)],
  ]) {
    const { tooling, mock, cli } = await faultTooling(t);
    const alias = await lstat(target, { bigint: true });
    mock.faults.lstatHook = (path, stat) => path === source
      ? { ...stat, dev: alias.dev, ino: alias.ino, isDirectory: () => stat.isDirectory() } : stat;
    const args = { stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot };
    await assert.rejects(tooling.buildControllerInventory({ ...args, specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
    await assert.rejects(tooling.verifyControllerInventoryStaging({ ...args, inventoryBytes: bytes(inventory()), specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
    assert.deepEqual(mock.handles, []);
    assert.deepEqual(mock.mutations, []);
    const configure = `const alias = await fs.lstat(${JSON.stringify(target)}, { bigint: true });
      mock.faults.lstatHook = (path, stat) => path === ${JSON.stringify(source)}
        ? { ...stat, dev: alias.dev, ino: alias.ino, isDirectory: () => stat.isDirectory() } : stat;`;
    const result = await cli(['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', join(parent, 'not-read.json')], configure);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_INVALID');
    assert.deepEqual(result.handles, []);
    assert.deepEqual(result.mutations, []);
  }
});

test('prefix siblings and ordinary shared parents succeed with no system-stage writes', { skip: !nofollow }, async (t) => {
  const parent = await temporary(t);
  const fixture = await staged(t, inventory(), { root: join(parent, 'stage'), systemRoot: join(parent, 'stage-system') });
  const { tooling, mock } = await faultTooling(t);
  const built = await tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    specificationBytes: bytes(specification()) });
  assert.equal(built.outputPath, join(fixture.root, output));
  assert.deepEqual(mock.mutations, [{ operation: 'open', path: built.outputPath }]);
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
});

test('initial root/ancestry identities fence post-acquisition replacement, link, type and observed alias transitions before output', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    for (const level of ['root', 'ancestor']) {
      for (const transition of ['replacement', 'link', 'type', 'alias']) {
        const parent = await temporary(t);
        const fixture = await staged(t, inventory(), { root: join(parent, 'controller-parent', 'stage'), systemRoot: join(parent, 'system-parent', 'stage') });
        const { tooling, mock } = await faultTooling(t);
        const root = role === 'controller' ? fixture.root : fixture.systemRoot;
        const other = role === 'controller' ? fixture.systemRoot : fixture.root;
        const changed = level === 'root' ? root : dirname(root);
        const alias = await lstat(other, { bigint: true });
        let acquired = false;
        mock.faults.afterClose = (record) => {
          if (record.path === join(fixture.root, 'src/worker.js')) acquired = true;
        };
        mock.faults.lstatHook = (path, stat) => {
          if (!acquired || path !== changed) return stat;
          if (transition === 'link' || transition === 'type') return {
            ...stat, isDirectory: () => false, isSymbolicLink: () => transition === 'link', isFile: () => transition === 'type',
          };
          return { ...stat, dev: transition === 'alias' ? alias.dev : stat.dev,
            ino: transition === 'alias' ? alias.ino : stat.ino + 1n, isDirectory: () => stat.isDirectory() };
        };
        await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
          specificationBytes: bytes(specification()) }), (error) => {
          assert.ok(errorIs('FILE_CHANGED')(error) || errorIs('FILE_INVALID')(error));
          return true;
        });
        assert.equal(acquired, true);
        assert.equal(mock.handles.length, specification().objects.length);
        assert.equal(mock.handles.every((record) => record.kind === 'read' && record.closes === 1), true);
        assert.deepEqual(mock.mutations, []);
        await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
      }
    }
  }
});

test('either root rejects missing, empty, directory, oversized and linked objects without output or system writes', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    for (const mode of ['missing', 'empty', 'directory', 'oversized', 'leaf-link', 'parent-link', 'root-link']) {
      const fixture = await staged(t);
      const { tooling, mock } = await faultTooling(t);
      const root = role === 'controller' ? fixture.root : fixture.systemRoot;
      const relative = role === 'controller' ? 'native/addon.node' : 'usr/bin/systemctl';
      const path = join(root, relative);
      let selectedRoot = root;
      if (mode === 'root-link') {
        selectedRoot = join(await temporary(t), 'linked');
        await symlink(root, selectedRoot, 'dir');
      } else if (mode === 'parent-link') {
        const other = await temporary(t);
        await rm(dirname(path), { recursive: true });
        await symlink(other, dirname(path), 'dir');
      } else {
        await rm(path);
        if (mode === 'empty') await writeFile(path, Buffer.alloc(0));
        if (mode === 'directory') await mkdir(path);
        if (mode === 'oversized') {
          await writeFile(path, 'x');
          await truncate(path, LIMITS.objectBytes + 1);
        }
        if (mode === 'leaf-link') {
          const other = join(await temporary(t), 'inert');
          await writeFile(other, 'inert target');
          await symlink(other, path);
        }
      }
      await assert.rejects(tooling.buildControllerInventory({
        stagingDirectory: role === 'controller' ? selectedRoot : fixture.root,
        systemStagingDirectory: role === 'system' ? selectedRoot : fixture.systemRoot,
        specificationBytes: bytes(specification()),
      }), errorIs('FILE_INVALID'));
      assert.equal(mock.handles.every((record) => record.kind === 'read' && record.closes === 1), true);
      assert.deepEqual(mock.mutations, []);
      await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
    }
  }
});

test('either root detects named/open replacement, NOFOLLOW leaf races, opened type changes and final metadata races', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    for (const mode of ['replacement', 'link', 'directory', 'final-stat']) {
      const fixture = await staged(t);
      const { tooling, mock } = await faultTooling(t);
      const root = role === 'controller' ? fixture.root : fixture.systemRoot;
      const id = role === 'controller' ? 'addon' : 'command';
      const path = join(root, role === 'controller' ? 'native/addon.node' : 'usr/bin/systemctl');
      let injected = false;
      if (mode === 'final-stat') {
        let namedStats = 0;
        mock.faults.lstatHook = (named, stat) => {
          if (named === path && ++namedStats === 2) {
            injected = true;
            return { ...stat, mtimeNs: stat.mtimeNs + 1n, isFile: () => stat.isFile() };
          }
          return stat;
        };
      } else {
        mock.faults.beforeOpen = async (named) => {
          if (named !== path || injected) return;
          injected = true;
          await rename(path, `${path}.held`);
          if (mode === 'replacement') await writeFile(path, fixture.content.get(id));
          if (mode === 'directory') await mkdir(path);
          if (mode === 'link') {
            const other = join(await temporary(t), 'inert');
            await writeFile(other, fixture.content.get(id));
            await symlink(other, path);
          }
        };
      }
      await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
        specificationBytes: bytes(specification()) }), errorIs(mode === 'link' ? 'FILE_INVALID' : 'FILE_CHANGED'));
      assert.equal(injected, true);
      assert.equal(mock.handles.every((record) => record.closes === 1), true);
      assert.deepEqual(mock.mutations, []);
    }
  }
});

test('independent second acquisition detects same-length tampering in either root and cleans only its controller output', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    const id = role === 'controller' ? 'addon' : 'command';
    const path = join(role === 'controller' ? fixture.root : fixture.systemRoot,
      role === 'controller' ? 'native/addon.node' : 'usr/bin/systemctl');
    mock.faults.afterSync = async () => writeFile(path, Buffer.alloc(fixture.content.get(id).length, 0x78));
    await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
      specificationBytes: bytes(specification()) }), errorIs('BYTES_MISMATCH'));
    assert.equal(mock.handles.filter((record) => record.path === path).length, 2);
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    assert.deepEqual(mock.mutations, [
      { operation: 'open', path: join(fixture.root, output) },
      { operation: 'unlink', path: join(fixture.root, output) },
    ]);
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('system-root independent verification remeasures tampering and consumes uncertain source close exactly once', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const built = await buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    specificationBytes: bytes(specification()) });
  const path = join(fixture.systemRoot, 'usr/bin/systemctl');
  await writeFile(path, Buffer.alloc(fixture.content.get('command').length, 0x78));
  const { tooling, mock } = await faultTooling(t);
  await assert.rejects(tooling.verifyControllerInventoryStaging({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    inventoryBytes: Buffer.from(built.inventoryText), specificationBytes: bytes(specification()) }), errorIs('BYTES_MISMATCH'));
  assert.deepEqual(mock.mutations, []);
  await writeFile(path, fixture.content.get('command'));
  mock.handles.length = 0;
  mock.faults.afterClose = (record) => {
    if (record.path === path) throw Object.freeze({ code: 'EINTR', message: 'injected after actual fixture descriptor close' });
  };
  await assert.rejects(tooling.verifyControllerInventoryStaging({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    inventoryBytes: Buffer.from(built.inventoryText), specificationBytes: bytes(specification()) }), (error) => {
    assert.equal(errorIs('CLOSE_UNCONFIRMED')(error), true);
    assert.equal(error.cleanupUncertain, true);
    return true;
  });
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
  assert.equal(mock.handles.filter((record) => record.path === path).length, 1);
  assert.deepEqual(mock.mutations, []);
});

test('CLI accepts only the exact six arguments, refuses missing/default/relative roots before opening specification', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { cli } = await faultTooling(t);
  const specPath = join(fixture.root, 'not-read.json');
  for (const args of [
    [],
    ['--staging', fixture.root, '--specification', specPath],
    ['--system-staging', fixture.systemRoot, '--specification', specPath],
    ['--staging', fixture.root, '--system-staging', '.', '--specification', specPath],
    ['--staging', '.', '--system-staging', fixture.systemRoot, '--specification', specPath],
    ['--staging', fixture.root, '--system-staging', '', '--specification', specPath],
    ['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', 'relative.json'],
    ['--staging', fixture.root, '--system-root', fixture.systemRoot, '--specification', specPath],
    ['--staging', fixture.root, '--specification', specPath, '--system-staging', fixture.systemRoot],
    ['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', specPath, '--extra'],
  ]) {
    const result = await cli(args);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_ARGUMENTS_INVALID');
    assert.deepEqual(result.handles, []);
    assert.deepEqual(result.mutations, []);
  }
});

test('CLI measures both explicit stages, emits only fixed output, and never overwrites or writes system staging', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { cli } = await faultTooling(t);
  const specPath = join(await temporary(t), 'specification.json');
  await writeFile(specPath, bytes(specification()));
  const args = ['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', specPath];
  const result = await cli(args);
  assert.equal(result.code, 0);
  assert.equal(result.stderr, '');
  assert.deepEqual(JSON.parse(result.stdout), { kind: 'controller-code-inventory-tooling', objects: 9, qualified: false });
  assert.deepEqual(result.mutations, [{ operation: 'open', path: join(fixture.root, output) }]);
  assert.equal(result.handles.every((record) => record.closes === 1), true);
  assert.equal(result.handles.filter((record) => record.path === join(fixture.systemRoot, 'usr/bin/systemctl')).length, 2);
  const original = await readFile(join(fixture.root, output));
  const repeated = await cli(args);
  assert.equal(repeated.code, 1);
  assert.equal(JSON.parse(repeated.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_OUTPUT_INVALID');
  assert.deepEqual(await readFile(join(fixture.root, output)), original);
  assert.deepEqual(repeated.mutations, [{ operation: 'open', path: join(fixture.root, output) }]);
  await assert.rejects(lstat(join(fixture.systemRoot, output)), { code: 'ENOENT' });
});

test('CLI keeps initial root identities across specification acquisition until the pre-output fence', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    const fixture = await staged(t);
    const { cli } = await faultTooling(t);
    const specPath = join(await temporary(t), 'specification.json');
    await writeFile(specPath, bytes(specification()));
    const changed = role === 'controller' ? fixture.root : fixture.systemRoot;
    // Adjacent tmpfs inodes can name the other root: model replacement, not aliasing.
    const configure = `let replacementIno;
      mock.faults.afterClose = async (record) => {
        if (record.path !== ${JSON.stringify(specPath)}) return;
        const changedStat = await fs.lstat(${JSON.stringify(changed)}, { bigint: true });
        const occupied = new Set([String(changedStat.dev) + ':' + String(changedStat.ino)]);
        for (const path of new Set(mock.metadata)) {
          const snapshot = await fs.lstat(path, { bigint: true });
          if (snapshot.isDirectory()) occupied.add(String(snapshot.dev) + ':' + String(snapshot.ino));
        }
        replacementIno = 1n;
        while (occupied.has(String(changedStat.dev) + ':' + String(replacementIno))) replacementIno += 1n;
      };
      mock.faults.lstatHook = (path, stat) => replacementIno !== undefined && path === ${JSON.stringify(changed)}
        ? { ...stat, ino: replacementIno, isDirectory: () => stat.isDirectory() } : stat;`;
    const result = await cli(['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', specPath], configure);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_CHANGED');
    assert.equal(result.handles[0].path, specPath);
    assert.equal(result.handles.every((record) => record.kind === 'read' && record.closes === 1), true);
    assert.deepEqual(result.mutations, []);
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('non-directory or linked roots and root ancestry refuse before content acquisition in both APIs and CLI', { skip: !nofollow }, async (t) => {
  for (const role of ['controller', 'system']) {
    for (const level of ['root', 'ancestor']) {
      for (const mode of ['link', 'file']) {
        const parent = await temporary(t);
        const fixture = await staged(t, inventory(), { root: join(parent, 'controller-parent', 'stage'), systemRoot: join(parent, 'system-parent', 'stage') });
        const { tooling, mock, cli } = await faultTooling(t);
        const root = role === 'controller' ? fixture.root : fixture.systemRoot;
        const changed = level === 'root' ? root : dirname(root);
        await rename(changed, `${changed}.held`);
        if (mode === 'link') await symlink(`${changed}.held`, changed, 'dir');
        else await writeFile(changed, 'inert non-directory root/ancestor');
        const args = { stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot };
        await assert.rejects(tooling.buildControllerInventory({ ...args, specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
        await assert.rejects(tooling.verifyControllerInventoryStaging({ ...args, inventoryBytes: bytes(inventory()), specificationBytes: bytes(specification()) }), errorIs('FILE_INVALID'));
        assert.deepEqual(mock.handles, []);
        assert.deepEqual(mock.mutations, []);
        const result = await cli(['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', join(parent, 'not-read.json')]);
        assert.equal(result.code, 1);
        assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_FILE_INVALID');
        assert.deepEqual(result.handles, []);
        assert.deepEqual(result.mutations, []);
      }
    }
  }
});

test('failure cleanup never unlinks a replacement output inode and still closes its sole output descriptor once', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const { tooling, mock } = await faultTooling(t);
  const outputPath = join(fixture.root, output);
  const replacement = Buffer.from('unrelated inert replacement output');
  mock.faults.afterSync = async () => {
    await rename(outputPath, `${outputPath}.held`);
    await writeFile(outputPath, replacement);
    await writeFile(join(fixture.systemRoot, 'usr/bin/systemctl'), Buffer.alloc(fixture.content.get('command').length, 0x78));
  };
  await assert.rejects(tooling.buildControllerInventory({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    specificationBytes: bytes(specification()) }), (error) => {
    assert.equal(errorIs('BYTES_MISMATCH')(error), true);
    assert.equal(error.cleanupUncertain, true);
    return true;
  });
  assert.deepEqual(await readFile(outputPath), replacement);
  assert.deepEqual(mock.mutations, [{ operation: 'open', path: outputPath }]);
  assert.equal(mock.handles.every((record) => record.closes === 1), true);
  assert.equal(mock.handles.filter((record) => record.kind === 'output').length, 1);
});

test('CLI refuses unsupported native NOFOLLOW before opening either root or specification', { skip: nofollow }, async (t) => {
  const { cli } = await faultTooling(t);
  const result = await cli(['--staging', '/not-opened', '--system-staging', '/also-not-opened', '--specification', '/never-read.json']);
  assert.equal(result.code, 1);
  assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_NOFOLLOW_UNSUPPORTED');
  assert.deepEqual(result.handles, []);
  assert.deepEqual(result.mutations, []);
});

test('assertions are required exact bounded one-to-one ordered specification-only records', () => {
  const edits = [
    (s) => { delete s.loadPathAssertions; },
    (s) => { s.loadPathAssertions = []; },
    (s) => { s.loadPathAssertions = null; },
    (s) => { s.loadPathAssertions.pop(); },
    (s) => { s.loadPathAssertions.push(structuredClone(s.loadPathAssertions[0])); },
    (s) => { s.loadPathAssertions[1] = structuredClone(s.loadPathAssertions[0]); },
    (s) => { s.loadPathAssertions.reverse(); },
    (s) => { s.loadPathAssertions[0].extra = true; },
    (s) => { s.loadPathAssertions[0].edge.extra = true; },
    (s) => { s.loadPathAssertions[0].edge.specifier = './changed.node'; },
    (s) => { s.loadPathAssertions[0].entry.extra = true; },
    (s) => { s.loadPathAssertions[0].entry.path = 'native/not-the-operand.node'; },
    (s) => { s.loadPathAssertions[0].entry.root = 'system'; },
    (s) => { s.loadPathAssertions[0].entry.mode = 'package-search'; },
    (s) => { delete s.loadPathAssertions[0].aliases; },
    (s) => { s.loadPathAssertions[0].aliases = {}; },
    (s) => { s.loadPathAssertions[0].aliases = [{ path: 'lookup/a.node', target: '../native/addon.node', hash: 'caller' }]; },
    (s) => { s.loadPathAssertions[0].aliases = [{ path: '../a.node', target: '../native/addon.node' }]; },
    (s) => { s.loadPathAssertions[0].aliases = [{ path: 'lookup/a.node', target: '/native/addon.node' }]; },
    (s) => { s.loadPathAssertions[0].aliases = [{ path: 'lookup/a.node', target: 'x'.repeat(513) }]; },
    (s) => { s.loadPathAssertions[0].aliases = Array.from({ length: 17 }, (_, i) => ({ path: `lookup/a${i}.node`, target: 'next.node' })); },
    (s) => { s.loadPathAssertions[0].aliases = Array.from({ length: 2 }, () => ({ path: 'lookup/a.node', target: 'next.node' })); },
    (s) => { s.objects = s.objects.filter((o) => o.path !== specificationPath); },
    (s) => { s.objects.find((o) => o.path === specificationPath).kind = 'javascript'; },
    (s) => { s.objects.find((o) => o.path === specificationPath).root = 'system'; },
    (s) => { s.objects.find((o) => o.path === specificationPath).sha256 = 'a'.repeat(64); },
  ];
  for (const edit of edits) {
    const spec = specification();
    edit(spec);
    assert.throws(() => parseControllerInventorySpecification(bytes(spec)), errorIs('INVALID'));
  }
  const value = inventory();
  value.loadPathAssertions = specification().loadPathAssertions;
  assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
  assert.throws(() => renderControllerInventoryModule(value), errorIs('INVALID'));
});

test('unsupported searches, descriptor namespaces, URL syntax and substituted bases never become verified modes', () => {
  for (const operand of ['addon', '@scope/package', 'node:fs', 'file:///native/addon.node', '../native/addon',
    '../native/', '../native//addon.node', '../native/addon%2enode', '../native/addon.node?x', '../native/addon.node#x',
    '..\\native\\addon.node', '../../../native/addon.node', './a:b.node', './a b.node']) {
    const value = inventory();
    value.loadEdges[0].specifier = operand;
    assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'), operand);
  }
  for (const operand of ['libfixture.so', '$ORIGIN/lib.so', '/proc/self/fd/3', '/proc/123/fd/3', '/dev/fd/3', '/sys/kernel/file']) {
    const value = inventory();
    value.loadEdges[3].specifier = operand;
    assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'), operand);
  }
  for (const edit of [
    (v) => { v.loadEdges[0].mechanism = 'dlopen'; }, // relative dlopen is not a module-relative require
    (v) => { v.loadEdges[3].specifier = 'lib/runtime.so'; v.loadEdges[3].mechanism = 'dependency'; },
    (v) => { v.loadEdges[4].to = 'host'; v.loadEdges[4].specifier = '../bin/host'; },
    (v) => { v.objects.find((o) => o.id === 'bootstrap').kind = 'elf'; },
  ]) {
    const value = inventory();
    edit(value);
    assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'));
  }
});

test('both real API paths reject missing, duplicate, reordered and unsupported assertions before output', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const built = await buildControllerInventory(stagingArguments(fixture));
  const before = await readFile(built.outputPath);
  for (const edit of [
    (s) => { delete s.loadPathAssertions; },
    (s) => { s.loadPathAssertions = []; },
    (s) => { s.loadPathAssertions.pop(); },
    (s) => { s.loadPathAssertions.push(s.loadPathAssertions[0]); },
    (s) => { s.loadPathAssertions[1] = s.loadPathAssertions[0]; },
    (s) => { s.loadPathAssertions.reverse(); },
    (s) => { s.loadPathAssertions[0].entry.mode = 'runtime-fd'; },
    (s) => { s.loadPathAssertions[0].aliases = null; },
    (s) => { s.loadPathAssertions[0].entry.path = 'native/other.node'; },
  ]) {
    const spec = specification();
    edit(spec);
    const args = { ...stagingArguments(fixture), specificationBytes: bytes(spec) };
    await assert.rejects(buildControllerInventory(args), errorIs('INVALID'));
    await assert.rejects(verifyControllerInventoryStaging({ ...args, inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('INVALID'));
    assert.deepEqual(await readFile(built.outputPath), before);
  }
  await assert.rejects(verifyControllerInventoryStaging({ stagingDirectory: fixture.root, systemStagingDirectory: fixture.systemRoot,
    inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('INVALID'));
});

test('canonical specification self-commitment binds supplied bytes, assertions and independent graph projection', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const built = await buildControllerInventory(stagingArguments(fixture));
  const self = built.inventory.objects.find((o) => o.path === specificationPath);
  assert.equal(self.byteLength, fixture.specificationBytes.length);
  assert.equal(self.sha256, hash(fixture.specificationBytes));
  assert.equal(Object.hasOwn(built.inventory, 'loadPathAssertions'), false);
  for (const object of built.inventory.objects) {
    assert.deepEqual(Object.keys(object).sort(), ['byteLength', 'id', 'kind', 'path', 'root', 'sha256']);
  }
  const changed = specification();
  changed.loadPathAssertions[0].aliases = [{ path: 'lookup/unused.node', target: '../native/addon.node' }];
  const changedBytes = bytes(changed);
  // Same graph; assertions alone differ. Neither supplied/staged mismatch nor
  // rewriting the staged policy can override the previously committed policy.
  await assert.rejects(buildControllerInventory({ ...stagingArguments(fixture), specificationBytes: changedBytes }), errorIs('BYTES_MISMATCH'));
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), specificationBytes: changedBytes,
    inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('BYTES_MISMATCH'));
  await writeFile(join(fixture.root, specificationPath), changedBytes);
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), specificationBytes: changedBytes,
    inventoryBytes: Buffer.from(built.inventoryText) }), (e) => errorIs('FILE_INVALID')(e) || errorIs('BYTES_MISMATCH')(e));
  await writeFile(join(fixture.root, specificationPath), fixture.specificationBytes);
  const graph = structuredClone(built.inventory);
  graph.controllerRelease.sourceCommit = 'c'.repeat(40);
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(graph) }), errorIs('BYTES_MISMATCH'));
  // Independent verification is not permitted to invent a self-record either.
  const absent = structuredClone(built.inventory);
  absent.objects = absent.objects.filter((o) => o.path !== specificationPath);
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(absent) }), errorIs('BYTES_MISMATCH'));
});

test('canonical and all direct/nested native generated aliases are excluded only in controller root', () => {
  for (const path of [output,
    'node_modules/@gjc-remote/native-control/src/service-controller-private-inventory.generated.js',
    'node_modules/outer/node_modules/@gjc-remote/native-control/src/service-controller-private-inventory.generated.js',
    'native-control/node_modules/@gjc-remote/native-control/src/service-controller-private-inventory.generated.js']) {
    const value = inventory();
    value.objects.push({ id: 'zcommitment', root: 'controller', path, kind: 'package-metadata', byteLength: 1, sha256: 'b'.repeat(64) });
    assert.throws(() => validateControllerInventory(value), errorIs('INVALID'));
    assert.throws(() => parseControllerInventorySpecification(bytes(specification(value))), errorIs('INVALID'));
    value.objects.at(-1).root = 'system';
    validateControllerInventory(value);
    parseControllerInventorySpecification(bytes(specification(value)));
  }
});

test('module, Worker and system routes follow ordered literal relative/virtual-absolute chains in both acquisitions', { skip: !nofollow }, async (t) => {
  for (const { index, operand, aliases } of [
    { index: 0, operand: '../lookup/addon.node', aliases: [
      { path: 'lookup/addon.node', target: 'second.node' }, { path: 'lookup/second.node', target: '../native/addon.node' },
    ] },
    { index: 3, operand: '/bin/command', aliases: [
      { path: 'bin/command', target: '/sbin/command' }, { path: 'sbin/command', target: '../usr/bin/systemctl' },
    ] },
    { index: 4, operand: './entry/start.js', aliases: [{ path: 'src/entry/start.js', target: '../bootstrap.js' }] },
  ]) {
    const fixture = await routeFixture(t, index, operand, aliases);
    const root = index === 3 ? fixture.systemRoot : fixture.root;
    for (const alias of aliases) if (!await stagedLink(t, root, alias.path, alias.target)) return;
    const built = await buildControllerInventory(stagingArguments(fixture));
    assert.deepEqual(await verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: Buffer.from(built.inventoryText) }), built.inventory);
    // Every independent route read is fresh; changing a link after generation
    // is not masked by the generator's successful observation.
    await rm(join(root, aliases[0].path));
    await symlink(index === 3 ? '/usr/bin/systemctl' : '../native/addon.node', join(root, aliases[0].path));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('ROUTE_MISMATCH'));
  }
});

test('initial module URL dotdot is lexical but later filesystem dotdot follows preceding links', { skip: !nofollow }, async (t) => {
  // The initial URL removes unused/.. without ever looking up unused.
  const lexical = await routeFixture(t, 2, './not-present/../worker.js', []);
  const first = await buildControllerInventory(stagingArguments(lexical));
  await verifyControllerInventoryStaging({ ...stagingArguments(lexical), inventoryBytes: Buffer.from(first.inventoryText) });
  await assert.rejects(lstat(join(lexical.root, 'src/not-present')), { code: 'ENOENT' });

  // /alias -> /usr/lib; only after that expansion does .. reach /usr.
  // Lexically collapsing the operand first would incorrectly seek /bin/systemctl.
  const aliases = [{ path: 'alias', target: '/usr/lib' }];
  const system = await routeFixture(t, 3, '/alias/../bin/systemctl', aliases);
  await mkdir(join(system.systemRoot, 'usr/lib'));
  if (!await stagedLink(t, system.systemRoot, 'alias', '/usr/lib')) return;
  const second = await buildControllerInventory(stagingArguments(system));
  await verifyControllerInventoryStaging({ ...stagingArguments(system), inventoryBytes: Buffer.from(second.inventoryText) });
  await assert.rejects(lstat(join(system.systemRoot, 'bin/systemctl')), { code: 'ENOENT' });

  const relativeAliases = [
    { path: 'lookup/addon.node', target: 'turn/../addon.node' },
    { path: 'lookup/turn', target: '../native/inner' },
  ];
  const relative = await routeFixture(t, 0, '../lookup/addon.node', relativeAliases);
  await mkdir(join(relative.root, 'native/inner'));
  for (const alias of relativeAliases) if (!await stagedLink(t, relative.root, alias.path, alias.target)) return;
  const third = await buildControllerInventory(stagingArguments(relative));
  await verifyControllerInventoryStaging({ ...stagingArguments(relative), inventoryBytes: Buffer.from(third.inventoryText) });
});

test('wrong module/Worker bases and same-byte noncanonical terminals refuse rather than using CWD or hashes', { skip: !nofollow }, async (t) => {
  for (const index of [0, 4]) {
    const operand = index === 0 ? './lookalike.node' : './lookalike.js';
    const fixture = await routeFixture(t, index, operand, []);
    const id = index === 0 ? 'addon' : 'bootstrap';
    const path = index === 0 ? 'src/lookalike.node' : 'src/lookalike.js';
    await writeFile(join(fixture.root, path), fixture.content.get(id));
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('ROUTE_MISMATCH'));
    const spec = JSON.parse(fixture.specificationBytes.toString());
    spec.loadPathAssertions[index].entry.path = index === 0 ? 'lookalike.node' : 'lookalike.js';
    assert.throws(() => parseControllerInventorySpecification(bytes(spec)), errorIs('INVALID'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('both acquisitions reject undeclared, extra, reordered, changed, cyclic, escaping and expanded-overflow links', { skip: !nofollow }, async (t) => {
  const first = { path: 'lookup/addon.node', target: 'second.node' };
  const second = { path: 'lookup/second.node', target: '../native/addon.node' };
  const overflow = `${'x'.repeat(240)}/${'y'.repeat(255)}/${'a'.repeat(10)}.node`;
  assert.equal(Buffer.byteLength(overflow), LIMITS.pathBytes);
  for (const { aliases, links } of [
    { aliases: [], links: [{ ...first, target: '../native/addon.node' }] },
    { aliases: [first, second], links: [{ ...first, target: '../native/addon.node' }] },
    { aliases: [second, first], links: [first, second] },
    { aliases: [{ ...first, target: '../native/private-seed-bridge.node' }], links: [{ ...first, target: '../native/addon.node' }] },
    { aliases: [first, { ...second, target: 'addon.node' }], links: [first, { ...second, target: 'addon.node' }] },
    { aliases: [{ ...first, target: '../../outside.node' }], links: [{ ...first, target: '../../outside.node' }] },
    { aliases: [{ ...first, target: overflow }], links: [{ ...first, target: overflow }] },
  ]) {
    const fixture = await routeFixture(t, 0, '../lookup/addon.node', aliases);
    for (const link of links) if (!await stagedLink(t, fixture.root, link.path, link.target)) return;
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('ROUTE_MISMATCH'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
  for (const operand of ['/../../usr/bin/systemctl', '/lookup/command']) {
    const aliases = operand.startsWith('/lookup') ? [{ path: 'lookup/command', target: '/../../usr/bin/systemctl' }] : [];
    const fixture = await routeFixture(t, 3, operand, aliases);
    for (const link of aliases) if (!await stagedLink(t, fixture.systemRoot, link.path, link.target)) return;
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('ROUTE_MISMATCH'));
  }
});

test('exactly sixteen ordered links succeed and a seventeenth never receives implicit coverage', { skip: !nofollow }, async (t) => {
  for (const count of [16, 17]) {
    const links = Array.from({ length: count }, (_, index) => ({ path: `lookup/l${index}.node`,
      target: index === count - 1 ? '../native/addon.node' : `l${index + 1}.node` }));
    const fixture = await routeFixture(t, 0, '../lookup/l0.node', links.slice(0, 16));
    for (const link of links) if (!await stagedLink(t, fixture.root, link.path, link.target)) return;
    if (count === 16) {
      const built = await buildControllerInventory(stagingArguments(fixture));
      assert.deepEqual(await verifyControllerInventoryStaging({ ...stagingArguments(fixture),
        inventoryBytes: Buffer.from(built.inventoryText) }), built.inventory);
    } else {
      await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
      await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
        inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('ROUTE_MISMATCH'));
    }
  }
});

test('readlink bytes must be bounded strict UTF8, not lossy replacement or normalized text', { skip: !nofollow }, async (t) => {
  for (const target of [Buffer.from([0xff, 0xfe]), Buffer.from([0xef, 0xbb, 0xbf, 0x61]),
    Buffer.from('x'.repeat(LIMITS.pathBytes + 1))]) {
    const fixture = await routeFixture(t, 0, '../lookup/addon.node', [{ path: 'lookup/addon.node', target: '../native/addon.node' }]);
    if (!await stagedLink(t, fixture.root, 'lookup/addon.node', target)) return;
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('ROUTE_MISMATCH'));
  }
});

test('route terminal must remain the canonical acquired object even after equal-byte replacement', { skip: !nofollow }, async (t) => {
  for (const api of ['build', 'verify']) {
    const fixture = await staged(t);
    const baseline = api === 'verify' ? await buildControllerInventory(stagingArguments(fixture)) : undefined;
    const { tooling, mock } = await faultTooling(t);
    const canonical = join(fixture.root, 'native/addon.node');
    let replaced = false;
    mock.faults.afterClose = async (record) => {
      if (replaced || record.path !== canonical) return;
      replaced = true;
      await rename(canonical, `${canonical}.held`);
      await writeFile(canonical, fixture.content.get('addon'));
    };
    const invocation = api === 'build' ? tooling.buildControllerInventory(stagingArguments(fixture))
      : tooling.verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(baseline.inventoryText) });
    await assert.rejects(invocation, errorIs('ROUTE_MISMATCH'));
    assert.equal(replaced, true);
    assert.notEqual((await lstat(canonical, { bigint: true })).ino, (await lstat(`${canonical}.held`, { bigint: true })).ino);
    assert.deepEqual(await readFile(canonical), fixture.content.get('addon'));
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    assert.deepEqual(mock.mutations, []);
  }
});

test('link and traversed-directory replacement during route acquisition are rechecked by both APIs', { skip: !nofollow }, async (t) => {
  for (const api of ['build', 'verify']) {
    for (const kind of ['link', 'directory']) {
      const alias = { path: 'lookup/addon.node', target: '../native/addon.node' };
      const fixture = await routeFixture(t, 0, '../lookup/addon.node', [alias]);
      if (!await stagedLink(t, fixture.root, alias.path, alias.target)) return;
      const baseline = api === 'verify' ? await buildControllerInventory(stagingArguments(fixture)) : undefined;
      const { tooling, mock } = await faultTooling(t);
      const selected = join(fixture.root, kind === 'link' ? alias.path : 'lookup');
      let visits = 0;
      mock.faults.lstatHook = (path, stat) => {
        if (path !== selected || ++visits < 2) return stat;
        return { ...stat, ino: stat.ino + 1n, isDirectory: () => stat.isDirectory(),
          isSymbolicLink: () => stat.isSymbolicLink(), isFile: () => stat.isFile() };
      };
      const invocation = api === 'build' ? tooling.buildControllerInventory(stagingArguments(fixture))
        : tooling.verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(baseline.inventoryText) });
      await assert.rejects(invocation, errorIs('FILE_CHANGED'));
      assert.ok(visits >= 2);
      assert.equal(mock.handles.every((record) => record.closes === 1), true);
      assert.deepEqual(mock.mutations, []);
    }
  }
});

test('public APIs snapshot specification/inventory bytes before the first asynchronous boundary', { skip: !nofollow }, async (t) => {
  for (const api of ['build', 'verify']) {
    const fixture = await staged(t);
    const baseline = api === 'verify' ? await buildControllerInventory(stagingArguments(fixture)) : undefined;
    const specificationBytes = Buffer.from(fixture.specificationBytes);
    const inventoryBytes = baseline ? Buffer.from(baseline.inventoryText) : undefined;
    const invocation = api === 'build' ? buildControllerInventory({ ...stagingArguments(fixture), specificationBytes })
      : verifyControllerInventoryStaging({ ...stagingArguments(fixture), specificationBytes, inventoryBytes });
    specificationBytes.fill(0);
    inventoryBytes?.fill(0);
    const result = await invocation;
    const measured = api === 'build' ? result.inventory : result;
    assert.equal(measured.objects.find((o) => o.path === specificationPath).sha256, hash(fixture.specificationBytes));
  }
});

test('shared, resizable, absent and non-byte policy inputs are never asynchronously consumed', { skip: !nofollow }, async (t) => {
  const fixture = await staged(t);
  const built = await buildControllerInventory(stagingArguments(fixture));
  const unsafe = [undefined, null, fixture.specificationBytes.toString(), new DataView(new ArrayBuffer(8)), new Uint8Array(0)];
  if (typeof SharedArrayBuffer === 'function') {
    const shared = new Uint8Array(new SharedArrayBuffer(fixture.specificationBytes.length));
    shared.set(fixture.specificationBytes);
    unsafe.push(shared);
    // An own-property mask cannot turn shared memory into ordinary memory.
    const masked = new Uint8Array(new SharedArrayBuffer(fixture.specificationBytes.length));
    masked.set(fixture.specificationBytes);
    Object.defineProperty(masked, 'buffer', { value: new ArrayBuffer(masked.length) });
    unsafe.push(masked);
  }
  if (Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'resizable')?.get) {
    const buffer = new ArrayBuffer(fixture.specificationBytes.length, { maxByteLength: LIMITS.maxBytes });
    const resizable = new Uint8Array(buffer);
    resizable.set(fixture.specificationBytes);
    unsafe.push(resizable);
  }
  for (const specificationBytes of unsafe) {
    assert.throws(() => parseControllerInventorySpecification(specificationBytes), errorIs('INVALID'));
    await assert.rejects(buildControllerInventory({ ...stagingArguments(fixture), specificationBytes }), errorIs('INVALID'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), specificationBytes,
      inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('INVALID'));
  }
  if (typeof SharedArrayBuffer === 'function') {
    const shared = new Uint8Array(new SharedArrayBuffer(Buffer.byteLength(built.inventoryText)));
    shared.set(Buffer.from(built.inventoryText));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: shared }), errorIs('INVALID'));
  }
});

test('real CLI resolves virtual-system links, commits canonical policy bytes and is independently verifiable', { skip: !nofollow }, async (t) => {
  const aliases = [{ path: 'lookup/command', target: '/usr/bin/systemctl' }];
  const fixture = await routeFixture(t, 3, '/lookup/command', aliases);
  if (!await stagedLink(t, fixture.systemRoot, aliases[0].path, aliases[0].target)) return;
  const command = await readFile(join(fixture.systemRoot, 'usr/bin/systemctl'));
  const result = await realInventoryCli(['--staging', fixture.root, '--system-staging', fixture.systemRoot,
    '--specification', join(fixture.root, specificationPath)]);
  assert.equal(result.code, 0);
  assert.equal(result.stderr, '');
  assert.deepEqual(JSON.parse(result.stdout), { kind: 'controller-code-inventory-tooling', objects: 9, qualified: false });
  const generatedText = extractGeneratedInventoryText(await readFile(join(fixture.root, output), 'utf8'));
  const measured = await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(generatedText) });
  assert.equal(Object.hasOwn(measured, 'loadPathAssertions'), false);
  assert.deepEqual(await readFile(join(fixture.systemRoot, 'usr/bin/systemctl')), command);
  await assert.rejects(lstat(join(fixture.systemRoot, output)), { code: 'ENOENT' });
  await assert.rejects(lstat(join(fixture.root, 'src/service-controller-private-inventory.generated.js')), { code: 'ENOENT' });
});

test('real CLI refuses missing/unsupported assertions and supplied versus staged policy divergence', { skip: !nofollow }, async (t) => {
  for (const mode of ['missing', 'empty', 'extra', 'duplicate', 'reordered', 'malformed', 'unsupported', 'bare', 'proc',
    'changed-assertion', 'wrong-system-operand']) {
    const fixture = await staged(t);
    const spec = specification();
    if (mode === 'missing') delete spec.loadPathAssertions;
    if (mode === 'empty') spec.loadPathAssertions = [];
    if (mode === 'extra') spec.loadPathAssertions.push(spec.loadPathAssertions[0]);
    if (mode === 'duplicate') spec.loadPathAssertions[1] = spec.loadPathAssertions[0];
    if (mode === 'reordered') spec.loadPathAssertions.reverse();
    if (mode === 'malformed') spec.loadPathAssertions[0].aliases = null;
    if (mode === 'unsupported') spec.loadPathAssertions[0].entry.mode = 'soname-search';
    if (mode === 'bare') {
      spec.loadEdges[0].specifier = 'package';
      spec.loadPathAssertions[0].edge.specifier = 'package';
    }
    if (mode === 'proc') {
      spec.loadEdges[3].specifier = '/proc/self/fd/3';
      spec.loadPathAssertions[3].edge.specifier = '/proc/self/fd/3';
      spec.loadPathAssertions[3].entry.path = 'proc/self/fd/3';
    }
    if (mode === 'changed-assertion') spec.loadPathAssertions[0].aliases = [{ path: 'lookup/unused.node', target: '../native/addon.node' }];
    if (mode === 'wrong-system-operand') spec.loadPathAssertions[3].entry.path = 'another/command';
    const suppliedPath = join(await temporary(t), 'supplied.json');
    await writeFile(suppliedPath, bytes(spec));
    const result = await realInventoryCli(['--staging', fixture.root, '--system-staging', fixture.systemRoot, '--specification', suppliedPath]);
    assert.equal(result.code, 1);
    assert.equal(result.stdout, '');
    assert.deepEqual(JSON.parse(result.stderr), { kind: 'controller-code-inventory-refusal',
      code: `SERVICE_STATUS_CONTROLLER_INVENTORY_${mode === 'changed-assertion' ? 'BYTES_MISMATCH' : 'INVALID'}` });
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('installed consumer ignores obsolete output locations and remains data-only without a staged specification', async (t) => {
  const absent = await installed(t);
  await mkdir(join(absent.root, 'src'));
  await writeFile(join(absent.root, 'src/service-controller-private-inventory.generated.js'), renderControllerInventoryModule(inventory()));
  await assert.rejects(absent.module.loadInstalledControllerInventory(), errorIs('UNAVAILABLE'));
  const value = inventory();
  value.target.architecture = process.arch === 'arm64' ? 'arm64' : 'x64';
  const fixture = await installed(t, renderControllerInventoryModule(value));
  await assert.rejects(lstat(join(fixture.root, specificationPath)), { code: 'ENOENT' });
  if (process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch)) {
    const result = await fixture.module.loadInstalledControllerInventory();
    assert.deepEqual(result, value);
    assert.equal(Object.isFrozen(result.loadEdges), true);
    assert.equal(Object.hasOwn(result, 'loadPathAssertions'), false);
  } else {
    await assert.rejects(fixture.module.loadInstalledControllerInventory(), errorIs('TARGET_MISMATCH'));
  }
});

test('staged specification self-record is an actual bounded ordinary file, never an alias or placeholder', { skip: !nofollow }, async (t) => {
  for (const mode of ['missing', 'empty', 'directory', 'oversized', 'link']) {
    const fixture = await staged(t);
    const path = join(fixture.root, specificationPath);
    await rm(path);
    if (mode === 'empty') await writeFile(path, '');
    if (mode === 'directory') await mkdir(path);
    if (mode === 'oversized') {
      await writeFile(path, 'x');
      await truncate(path, LIMITS.maxBytes + 1);
    }
    if (mode === 'link') {
      const other = join(await temporary(t), 'policy.json');
      await writeFile(other, fixture.specificationBytes);
      if (!await stagedLink(t, fixture.root, specificationPath, other)) return;
    }
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('FILE_INVALID'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('FILE_INVALID'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('mandatory verifier traverses afresh after output and preserves route primary across inode-owned cleanup faults', { skip: !nofollow }, async (t) => {
  for (const cleanupFailure of [null, 'unlink']) {
    const alias = { path: 'lookup/addon.node', target: '../native/addon.node' };
    const fixture = await routeFixture(t, 0, '../lookup/addon.node', [alias]);
    if (!await stagedLink(t, fixture.root, alias.path, alias.target)) return;
    const { tooling, mock } = await faultTooling(t);
    mock.faults.afterSync = async () => {
      await rm(join(fixture.root, alias.path));
      // Equivalent filesystem destination, different literal loader policy.
      await symlink('../native/./addon.node', join(fixture.root, alias.path));
    };
    mock.faults.cleanupFailure = cleanupFailure;
    await assert.rejects(tooling.buildControllerInventory(stagingArguments(fixture)), (error) => {
      assert.equal(errorIs('ROUTE_MISMATCH')(error), true);
      assert.equal(error.cleanupUncertain === true, cleanupFailure !== null);
      assert.equal(Object.hasOwn(error, 'cause'), false);
      return true;
    });
    assert.equal(mock.handles.filter((record) => record.kind === 'output').length, 1);
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    assert.deepEqual(mock.mutations, [
      { operation: 'open', path: join(fixture.root, output) },
      { operation: 'unlink', path: join(fixture.root, output) },
    ]);
    if (cleanupFailure === null) await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('falsy read exceptions remain failures and uncertain close is consumed once, never treated as a missing primary', { skip: !nofollow }, async (t) => {
  for (const thrown of [undefined, null, false, 0, '']) {
    const fixture = await staged(t);
    const { tooling, mock } = await faultTooling(t);
    mock.faults.readFailure = 'custom';
    mock.faults.readThrown = thrown;
    mock.faults.closeKinds = ['read'];
    await assert.rejects(tooling.buildControllerInventory(stagingArguments(fixture)), (error) => {
      assert.equal(errorIs('FILE_INVALID')(error), true);
      assert.equal(error.cleanupUncertain, true);
      return true;
    });
    assert.deepEqual(mock.handles.map(({ kind, closes }) => ({ kind, closes })), [{ kind: 'read', closes: 1 }]);
    assert.deepEqual(mock.mutations, []);
  }
});

test('all four admitted absolute-system mechanisms acquire declared regular targets without search inference', { skip: !nofollow }, async (t) => {
  const value = inventory();
  value.loadEdges.push(...['dependency', 'dlopen', 'interpreter'].map((mechanism) => ({
    from: 'host', to: 'command', mechanism, specifier: '/usr/bin/systemctl',
  })));
  value.loadEdges.sort(compareControllerLoadEdges);
  const fixture = await staged(t, value);
  const built = await buildControllerInventory(stagingArguments(fixture));
  assert.deepEqual(await verifyControllerInventoryStaging({ ...stagingArguments(fixture),
    inventoryBytes: Buffer.from(built.inventoryText) }), built.inventory);
  assert.deepEqual(built.inventory.loadEdges.filter((edge) => edge.from === 'host').map((edge) => edge.mechanism),
    ['dependency', 'dlopen', 'exec', 'interpreter']);
});

test('same-length policy-only changes cannot replace the committed assertion bytes in independent verification', { skip: !nofollow }, async (t) => {
  const alias = { path: 'lookup/addon.node', target: '../native/addon.node' };
  const fixture = await routeFixture(t, 0, '../lookup/addon.node', [alias]);
  if (!await stagedLink(t, fixture.root, alias.path, alias.target)) return;
  const built = await buildControllerInventory(stagingArguments(fixture));
  const changed = JSON.parse(fixture.specificationBytes.toString('utf8'));
  changed.loadPathAssertions[0].aliases[0].target = '../native/other.node';
  const changedBytes = bytes(changed);
  assert.equal(changedBytes.length, fixture.specificationBytes.length);
  await writeFile(join(fixture.root, specificationPath), changedBytes);
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), specificationBytes: changedBytes,
    inventoryBytes: Buffer.from(built.inventoryText) }), errorIs('BYTES_MISMATCH'));
});

test('real APIs and CLI reject canonical/direct/nested generated self-records before touching pre-existing bytes', { skip: !nofollow }, async (t) => {
  for (const path of [output,
    'node_modules/@gjc-remote/native-control/src/service-controller-private-inventory.generated.js',
    'node_modules/outer/node_modules/@gjc-remote/native-control/src/service-controller-private-inventory.generated.js']) {
    const value = inventory();
    value.objects.push({ id: 'zcommitment', root: 'controller', path, kind: 'package-metadata', byteLength: 1, sha256: 'b'.repeat(64) });
    const fixture = await staged(t, value);
    const original = await readFile(join(fixture.root, path));
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('INVALID'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('INVALID'));
    const result = await realInventoryCli(['--staging', fixture.root, '--system-staging', fixture.systemRoot,
      '--specification', join(fixture.root, specificationPath)]);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_INVALID');
    assert.deepEqual(await readFile(join(fixture.root, path)), original);
    if (path !== output) await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('both real APIs refuse relative dlopen, ELF execution, controller dependency and search forms despite valid schema2 graphs', { skip: !nofollow }, async (t) => {
  for (const edit of [
    (v) => { v.loadEdges[0].mechanism = 'dlopen'; },
    (v) => { v.loadEdges[4].to = 'host'; v.loadEdges[4].specifier = '../bin/host'; },
    (v) => { v.loadEdges[3].to = 'host'; v.loadEdges[3].mechanism = 'dependency'; v.loadEdges[3].specifier = 'bin/host'; },
    (v) => { v.loadEdges[3].to = 'host'; v.loadEdges[3].mechanism = 'dependency'; v.loadEdges[3].specifier = '/bin/host'; },
    (v) => { v.loadEdges[3].mechanism = 'dependency'; v.loadEdges[3].specifier = 'libfixture.so'; },
    (v) => { v.loadEdges[0].specifier = '@scope/package'; },
    (v) => { v.loadEdges[3].specifier = '/proc/self/fd/3'; },
  ]) {
    const value = inventory();
    edit(value);
    validateControllerInventory(value); // general schema still admits these declared relations
    const fixture = await staged(t, value);
    await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('INVALID'));
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
      inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('INVALID'));
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

// Package operands are declared data only. These payloads are never imported.
async function packageFixture(t, options = {}) {
  const value = inventory();
  const sourcePath = options.sourcePath ?? 'src/bootstrap.js';
  value.objects.find((object) => object.id === 'bootstrap').path = sourcePath;
  for (const edge of value.loadEdges) {
    if (!edge.specifier.startsWith('.')) continue;
    const source = value.objects.find((object) => object.id === edge.from);
    const target = value.objects.find((object) => object.id === edge.to);
    const relative = posix.relative(posix.dirname(source.path), target.path);
    edge.specifier = relative.startsWith('.') ? relative : `./${relative}`;
  }
  const operands = options.operands ?? ['strict-json', 'service-lifecycle-envelope'];
  const packageDirectory = options.packageDirectory ?? 'shared';
  const candidateDirectory = options.candidateDirectory ?? 'node_modules/@gjc-remote/shared';
  const sourceScope = options.sourceScope ?? 'package.json';
  const packageScope = [packageDirectory, 'package.json'].filter(Boolean).join('/');
  for (const operand of operands) {
    value.objects.push({ id: `shared-${operand}`, root: 'controller',
      path: [packageDirectory, `${operand}.js`].filter(Boolean).join('/'), kind: 'javascript', byteLength: 1, sha256: 'b'.repeat(64) });
    value.loadEdges.push({ from: 'bootstrap', to: `shared-${operand}`, mechanism: 'import', specifier: `@gjc-remote/shared/${operand}` });
  }
  for (const [id, path] of [['package-source', sourceScope], ['package-selected', packageScope]]) {
    assert.equal(value.objects.some((object) => object.path === path), false);
    value.objects.push({ id, root: 'controller', path, kind: 'package-metadata', byteLength: 1, sha256: 'b'.repeat(64) });
  }
  value.objects.sort((left, right) => Buffer.compare(Buffer.from(left.id), Buffer.from(right.id)));
  value.loadEdges.sort(compareControllerLoadEdges);
  const spec = specification(value);
  for (const assertion of spec.loadPathAssertions) {
    if (!assertion.edge.to.startsWith('shared-')) continue;
    assertion.entry = { mode: 'package-exact-export', root: 'controller',
      path: `${candidateDirectory}/${assertion.edge.to.slice('shared-'.length)}.js` };
    assertion.aliases = (options.aliases ?? (packageDirectory === candidateDirectory ? [] : [{
      path: candidateDirectory,
      target: posix.relative(posix.dirname(candidateDirectory), packageDirectory || '.') || '.',
    }])).map((alias) => ({ ...alias }));
  }
  const fixture = await staged(t, value, { root: options.root, systemRoot: options.systemRoot, specification: spec });
  fixture.spec = spec;
  fixture.packageScope = packageScope;
  const sourceMetadata = options.sourceMetadata ?? { name: '@gjc-remote/native-control', type: 'module' };
  const packageMetadata = options.packageMetadata ?? { name: '@gjc-remote/shared', type: 'module',
    exports: Object.fromEntries([...operands.map((operand) => [`./${operand}`, `./${operand}.js`]), ['./*', null]]) };
  for (const [id, path, data] of [['package-source', sourceScope, sourceMetadata], ['package-selected', packageScope, packageMetadata]]) {
    const original = Buffer.isBuffer(data) ? data : Buffer.from(JSON.stringify(data, null, 2) + '\n');
    await writeFile(join(fixture.root, path), original);
    fixture.content.set(id, original);
  }
  for (const alias of spec.loadPathAssertions.find((assertion) => assertion.entry.mode === 'package-exact-export').aliases) {
    if (!await stagedLink(t, fixture.root, alias.path, alias.target)) return undefined;
  }
  return fixture;
}

async function savePackageSpecification(fixture) {
  fixture.specificationBytes = bytes(fixture.spec);
  fixture.content.set('specification', fixture.specificationBytes);
  await writeFile(join(fixture.root, specificationPath), fixture.specificationBytes);
}

async function rejectPackageBoth(fixture, reason = 'ROUTE_MISMATCH') {
  await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs(reason));
  await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture),
    inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs(reason));
  await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
}

test('exact shared operands independently and together use SOURCE lookup and original metadata, not wildcard targets', { skip: !nofollow }, async (t) => {
  for (const operands of [['strict-json'], ['service-lifecycle-envelope'], ['strict-json', 'service-lifecycle-envelope']]) {
    for (const candidateDirectory of ['src/node_modules/@gjc-remote/shared', 'node_modules/@gjc-remote/shared']) {
      const fixture = await packageFixture(t, { operands, packageDirectory: candidateDirectory, candidateDirectory });
      const built = await buildControllerInventory(stagingArguments(fixture));
      assert.deepEqual(await verifyControllerInventoryStaging({ ...stagingArguments(fixture),
        inventoryBytes: Buffer.from(built.inventoryText) }), built.inventory);
      const record = built.inventory.objects.find((object) => object.id === 'package-selected');
      assert.equal(record.sha256, hash(fixture.content.get('package-selected')));
      assert.equal(Object.hasOwn(built.inventory, 'loadPathAssertions'), false);
    }
  }
  const fixture = await packageFixture(t, { sourcePath: 'native-control/src/bootstrap.js', sourceScope: 'native-control/package.json',
    candidateDirectory: 'native-control/node_modules/@gjc-remote/shared' });
  if (!fixture) return;
  const built = await buildControllerInventory(stagingArguments(fixture));
  assert.deepEqual(await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) }), built.inventory);
  for (const aliases of [[{ path: 'node_modules', target: 'packages' }],
    [{ path: 'node_modules/@gjc-remote', target: '../packages/@gjc-remote' }]]) {
    const prefixed = await packageFixture(t, { packageDirectory: 'packages/@gjc-remote/shared', aliases });
    if (!prefixed) return;
    const result = await buildControllerInventory(stagingArguments(prefixed));
    await verifyControllerInventoryStaging({ ...stagingArguments(prefixed), inventoryBytes: Buffer.from(result.inventoryText) });
  }
});

test('package parser admits only the fixed scoped grammar, canonical SOURCE family and unchanged assertion shape', { skip: !nofollow }, async (t) => {
  const fixture = await packageFixture(t);
  if (!fixture) return;
  assert.deepEqual(parseControllerInventorySpecification(fixture.specificationBytes), fixture.spec);
  const packageIndex = fixture.spec.loadPathAssertions.findIndex((assertion) => assertion.entry.mode === 'package-exact-export');
  const edits = [
    (v) => { v.loadPathAssertions[packageIndex].entry.path = 'elsewhere/node_modules/@gjc-remote/shared/strict-json.js'; },
    (v) => { v.loadPathAssertions[packageIndex].entry.root = 'system'; },
    (v) => { v.loadPathAssertions[packageIndex].entry.extra = true; },
    (v) => { v.loadPathAssertions[packageIndex].entry.path = 'node_modules/@gjc-remote/shared/node_modules.js'; },
    (v) => { v.objects.find((object) => object.id === 'bootstrap').path = 'node_modules/p/bootstrap.js'; },
    (v) => { v.objects.find((object) => object.id === 'bootstrap').path = 'src/bootstrap.mjs'; },
  ];
  for (const operand of ['shared/strict-json', '@gjc-remote/shared', '@gjc-remote/shared/strict-json.js', '@gjc-remote/shared/a/b',
    '@Gjc/shared/x', '@gjc-remote/shared/X', '@node_modules/shared/x', '@gjc-remote/node_modules/x', '@gjc-remote/shared/node_modules',
    '@gjc-remote/shared/x%2fy', '@gjc-remote/shared/x?y', `@gjc-remote/shared/${'a'.repeat(65)}`]) {
    edits.push((v) => { v.loadEdges[packageIndex].specifier = operand; v.loadPathAssertions[packageIndex].edge.specifier = operand; });
  }
  for (const mechanism of ['require', 'exec', 'dlopen']) edits.push((v) => {
    v.loadEdges[packageIndex].mechanism = mechanism; v.loadPathAssertions[packageIndex].edge.mechanism = mechanism;
  });
  for (const edit of edits) {
    const changed = structuredClone(fixture.spec);
    edit(changed);
    assert.throws(() => parseControllerInventorySpecification(bytes(changed)), errorIs('INVALID'));
  }
});

test('exact targets come from original export metadata, not operand spelling or hardcoded shared targets', { skip: !nofollow }, async (t) => {
  const fixture = await packageFixture(t, { operands: ['strict-json'], packageMetadata: { name: '@gjc-remote/shared', type: 'module',
    exports: { './strict-json': './alternate.js', './*': { unsupported: true } } } });
  if (!fixture) return;
  const object = fixture.spec.objects.find((entry) => entry.id === 'shared-strict-json');
  await rename(join(fixture.root, object.path), join(fixture.root, 'shared/alternate.js'));
  object.path = 'shared/alternate.js';
  fixture.spec.loadPathAssertions.find((assertion) => assertion.entry.mode === 'package-exact-export').entry.path =
    'node_modules/@gjc-remote/shared/alternate.js';
  await savePackageSpecification(fixture);
  const built = await buildControllerInventory(stagingArguments(fixture));
  assert.equal(built.inventory.objects.find((entry) => entry.id === object.id).path, object.path);
  await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
});

test('package SAFE64, 512-byte/16-component paths and 16-hop bounds include actual limits and never skip nearer overflow', { skip: !nofollow }, async (t) => {
  const grammar = await packageFixture(t, { operands: ['strict-json'] });
  if (!grammar) return;
  const index = grammar.spec.loadPathAssertions.findIndex((assertion) => assertion.entry.mode === 'package-exact-export');
  for (const length of [64, 65]) {
    for (const component of [0, 1, 2]) {
      const changed = structuredClone(grammar.spec);
      const parts = ['gjc-remote', 'shared', 'strict-json'];
      parts[component] = 'a'.repeat(length);
      const operand = `@${parts[0]}/${parts[1]}/${parts[2]}`;
      changed.loadEdges[index].specifier = operand;
      changed.loadPathAssertions[index].edge.specifier = operand;
      changed.loadPathAssertions[index].entry.path = `node_modules/@${parts[0]}/${parts[1]}/strict-json.js`;
      if (length === 64) assert.deepEqual(parseControllerInventorySpecification(bytes(changed)), changed);
      else assert.throws(() => parseControllerInventorySpecification(bytes(changed)), errorIs('INVALID'));
    }
  }
  for (const ancestor of [`${'a'.repeat(255)}/${'b'.repeat(209)}`, Array(12).fill('a').join('/')]) {
    const candidateDirectory = `${ancestor}/node_modules/@gjc-remote/shared`;
    const fixture = await packageFixture(t, { operands: ['strict-json'], sourcePath: `${ancestor}/bootstrap.js`,
      packageDirectory: candidateDirectory, candidateDirectory });
    const entry = fixture.spec.loadPathAssertions.find((assertion) => assertion.entry.mode === 'package-exact-export').entry.path;
    assert.ok(Buffer.byteLength(entry) === 512 || entry.split('/').length === 16);
    const built = await buildControllerInventory(stagingArguments(fixture));
    await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
  }
  for (const ancestor of [`${'a'.repeat(255)}/${'b'.repeat(220)}`, Array(13).fill('a').join('/')]) {
    // The asserted root candidate fits; its nearer SOURCE candidate does not.
    const fixture = await packageFixture(t, { operands: ['strict-json'], sourcePath: `${ancestor}/bootstrap.js` });
    if (!fixture) return;
    parseControllerInventorySpecification(fixture.specificationBytes);
    await rejectPackageBoth(fixture, 'INVALID');
  }
  for (const hops of [16, 17]) {
    const aliases = [{ path: 'node_modules/@gjc-remote/shared', target: '../../link0' }];
    for (let index = 0; index < hops - 1; index += 1) {
      aliases.push({ path: `link${index}`, target: index === hops - 2 ? 'shared' : `link${index + 1}` });
    }
    const fixture = await packageFixture(t, { aliases });
    if (!fixture) return;
    if (hops === 17) await rejectPackageBoth(fixture, 'INVALID');
    else {
      const built = await buildControllerInventory(stagingArguments(fixture));
      await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
    }
  }
});

test('SOURCE own-name branches are distinct from mandatory matching dependency name and explicit module types', { skip: !nofollow }, async (t) => {
  for (const sourceMetadata of [{ type: 'module' }, { type: 'module', name: '' }, { type: 'module', name: 'different' }]) {
    const fixture = await packageFixture(t, { sourceMetadata });
    if (!fixture) return;
    const built = await buildControllerInventory(stagingArguments(fixture));
    await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
  }
  for (const sourceMetadata of [{ type: 'module', name: '@gjc-remote/shared' }, ...[null, false, 1, [], {}].map((name) => ({ type: 'module', name })),
    {}, { type: 'commonjs' }, { type: null }]) {
    const fixture = await packageFixture(t, { sourceMetadata });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
  }
  for (const changes of [{ name: undefined }, { name: 'other' }, { name: null }, { name: 1 }, { type: undefined }, { type: 'commonjs' }]) {
    const fixture = await packageFixture(t, { packageMetadata: { name: '@gjc-remote/shared', type: 'module',
      exports: { './strict-json': './strict-json.js', './service-lifecycle-envelope': './service-lifecycle-envelope.js' }, ...changes } });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
  }
});

test('exact own export never falls back to patterns, conditions, main, index or nested/implicit targets', { skip: !nofollow }, async (t) => {
  for (const exports of [undefined, null, [], './strict-json.js', { default: './strict-json.js' }, { './*': './strict-json.js' },
    ...[null, [], { import: './strict-json.js' }, '../strict-json.js', './nested/strict-json.js', './strict-json', './strict-json.mjs',
      './node_modules.js', './Strict-json.js', '/strict-json.js'].map((target) => ({ './strict-json': target, './*': './strict-json.js' }))]) {
    const fixture = await packageFixture(t, { operands: ['strict-json'], packageMetadata: { name: '@gjc-remote/shared', type: 'module', exports,
      main: './strict-json.js' } });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
  }
  const fixture = await packageFixture(t, { operands: ['strict-json'], packageMetadata: { name: '@gjc-remote/shared', type: 'module',
    exports: { '.': './unused.js', './strict-json': './different.js', './*': null } } });
  if (!fixture) return;
  await rejectPackageBoth(fixture);
});

test('nearest SOURCE scope cannot be skipped for malformed, linked, nonregular or undeclared metadata', { skip: !nofollow }, async (t) => {
  for (const mode of ['undeclared', 'invalid', 'non-module', 'directory', 'link']) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const path = join(fixture.root, 'src/package.json');
    if (mode === 'directory') await mkdir(path);
    else if (mode === 'link') {
      if (!await stagedLink(t, fixture.root, 'src/package.json', '../package.json')) return;
    } else await writeFile(path, mode === 'invalid' ? '{' : JSON.stringify({ type: mode === 'non-module' ? 'commonjs' : 'module' }));
    await rejectPackageBoth(fixture);
  }
  for (const sourceMetadata of [Buffer.from('{'), Buffer.from('{"type":"module","type":"module"}'), { type: 'commonjs' }]) {
    const fixture = await packageFixture(t, { sourceScope: 'src/package.json', sourceMetadata });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
  }
  const outside = await temporary(t);
  await writeFile(join(outside, 'package.json'), '{"type":"module"}');
  const root = join(outside, 'controller');
  await mkdir(root);
  const missing = await packageFixture(t, { root, sourceScope: 'unused-source.json' });
  if (!missing) return;
  await rm(join(root, 'package.json'));
  await rejectPackageBoth(missing); // no host/parent/CWD package scope fallback
  const fixture = await packageFixture(t, { sourceScope: 'src/package.json', sourceMetadata: { type: 'module' } });
  if (!fixture) return;
  await writeFile(join(fixture.root, 'package.json'), '{'); // nearer supported scope wins
  const built = await buildControllerInventory(stagingArguments(fixture));
  await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
});

test('nearer package directories and every NOFOLLOW obstruction block asserted farther C without traversal', { skip: !nofollow }, async (t) => {
  for (const mode of ['directory', 'invalid-metadata', 'valid-metadata', 'file', 'dangling-link', 'directory-link', 'prefix-link']) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const nearer = 'src/node_modules/@gjc-remote/shared';
    if (mode === 'prefix-link') {
      if (!await stagedLink(t, fixture.root, 'src/node_modules', '../node_modules')) return;
    } else if (mode.endsWith('link')) {
      if (!await stagedLink(t, fixture.root, nearer, mode === 'dangling-link' ? 'missing' : '../../../shared')) return;
    } else {
      await mkdir(dirname(join(fixture.root, nearer)), { recursive: true });
      if (mode === 'file') await writeFile(join(fixture.root, nearer), 'not a directory');
      else {
        await mkdir(join(fixture.root, nearer));
        if (mode !== 'directory') await writeFile(join(fixture.root, nearer, 'package.json'), mode === 'invalid-metadata' ? '{' :
          JSON.stringify({ name: '@gjc-remote/shared', type: 'module', exports: { './strict-json': './strict-json.js' } }));
      }
    }
    await rejectPackageBoth(fixture);
  }
  const fixture = await packageFixture(t);
  if (!fixture) return;
  const { tooling, mock } = await faultTooling(t);
  await mkdir(join(fixture.root, 'src/node_modules'));
  mock.faults.lstatHook = (path, stat) => {
    if (path === join(fixture.root, 'src/node_modules')) throw Object.freeze({ code: 'EACCES' });
    return stat;
  };
  for (const api of ['build', 'verify']) {
    await assert.rejects(api === 'build' ? tooling.buildControllerInventory(stagingArguments(fixture)) :
      tooling.verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('FILE_INVALID'));
  }
  assert.deepEqual(mock.mutations, []);
});

test('invalid asserted first C never falls farther to another otherwise valid package', { skip: !nofollow }, async (t) => {
  for (const packageMetadata of [Buffer.from('{'), { name: '@gjc-remote/shared', type: 'commonjs', exports: { './strict-json': './strict-json.js' } },
    { name: '@gjc-remote/shared', type: 'module', exports: { './*': './strict-json.js' } }]) {
    const fixture = await packageFixture(t, { operands: ['strict-json'], candidateDirectory: 'src/node_modules/@gjc-remote/shared',
      packageDirectory: 'src/node_modules/@gjc-remote/shared', packageMetadata });
    const farther = join(fixture.root, 'node_modules/@gjc-remote/shared');
    await mkdir(farther, { recursive: true });
    await writeFile(join(farther, 'package.json'), '{"name":"@gjc-remote/shared","type":"module","exports":{"./strict-json":"./strict-json.js"}}');
    await writeFile(join(farther, 'strict-json.js'), fixture.content.get('shared-strict-json'));
    await rejectPackageBoth(fixture);
  }
});

test('selected package requires declared metadata at the same canonical controller path and a regular immediate-child target', { skip: !nofollow }, async (t) => {
  for (const mode of ['undeclared', 'other-root', 'same-bytes-other-path', 'missing-json', 'json-directory', 'json-link', 'target-missing', 'target-link']) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const record = fixture.spec.objects.find((object) => object.id === 'package-selected');
    if (mode === 'undeclared') fixture.spec.objects.splice(fixture.spec.objects.indexOf(record), 1);
    if (mode === 'other-root' || mode === 'same-bytes-other-path') {
      if (mode === 'other-root') record.root = 'system';
      else record.path = 'other/package.json';
      const path = join(record.root === 'system' ? fixture.systemRoot : fixture.root, record.path);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, fixture.content.get('package-selected'));
    }
    if (mode.startsWith('missing') || mode.startsWith('json-')) {
      await rm(join(fixture.root, fixture.packageScope));
      if (mode === 'json-directory') await mkdir(join(fixture.root, fixture.packageScope));
      if (mode === 'json-link') {
        await writeFile(join(fixture.root, 'same-package.json'), fixture.content.get('package-selected'));
        if (!await stagedLink(t, fixture.root, fixture.packageScope, '../same-package.json')) return;
      }
    }
    if (mode.startsWith('target-')) {
      const path = join(fixture.root, 'shared/strict-json.js');
      await rm(path);
      if (mode === 'target-link') {
        await writeFile(`${path}.held`, fixture.content.get('shared-strict-json'));
        if (!await stagedLink(t, fixture.root, 'shared/strict-json.js', 'strict-json.js.held')) return;
      }
    }
    await savePackageSpecification(fixture);
    const expected = ['missing-json', 'json-directory', 'json-link', 'target-missing', 'target-link'].includes(mode) ? 'FILE_INVALID' : 'ROUTE_MISMATCH';
    await rejectPackageBoth(fixture, expected);
  }
});

test('B1 rejects physical selected node_modules, including empty role-relative root, before package scope consumption', { skip: !nofollow }, async (t) => {
  for (const rootSelected of [false, true]) {
    const parent = await temporary(t);
    const root = rootSelected ? join(parent, 'node_modules') : join(parent, 'controller');
    await mkdir(root);
    const fixture = await packageFixture(t, { root, sourceScope: 'src/package.json',
      packageDirectory: rootSelected ? '' : 'physical/node_modules' });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
    const { tooling, mock } = await faultTooling(t);
    await assert.rejects(tooling.buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
    // Generic CODE hashing is allowed, but this JSON must never be read as package scope.
    assert.equal(mock.handles.filter((record) => record.path === join(root, fixture.packageScope)).length, 1);
    const cli = await realInventoryCli(['--staging', root, '--system-staging', fixture.systemRoot,
      '--specification', join(root, specificationPath)]);
    assert.equal(cli.code, 1);
    assert.equal(JSON.parse(cli.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_ROUTE_MISMATCH');
  }
});

test('SOURCE scope stops before physical node_modules root, but nearer scope and ordinary root/dot aliases remain supported', { skip: !nofollow }, async (t) => {
  const parent = await temporary(t);
  const root = join(parent, 'node_modules');
  await mkdir(root);
  const blocked = await packageFixture(t, { root });
  if (!blocked) return;
  await rejectPackageBoth(blocked);
  const nearerRoot = join(await temporary(t), 'node_modules');
  await mkdir(nearerRoot);
  const nearer = await packageFixture(t, { root: nearerRoot, sourceScope: 'src/package.json', packageDirectory: 'node_modules/@gjc-remote/shared' });
  const built = await buildControllerInventory(stagingArguments(nearer));
  await verifyControllerInventoryStaging({ ...stagingArguments(nearer), inventoryBytes: Buffer.from(built.inventoryText) });
  for (const packageDirectory of ['', 'shared', 'physical/node_modules/shared', 'node_modules/@gjc-remote']) {
    const candidate = 'node_modules/@gjc-remote/shared';
    const relative = posix.relative(posix.dirname(candidate), packageDirectory || '.') || '.';
    const fixture = await packageFixture(t, { packageDirectory, sourceScope: 'src/package.json',
      aliases: [{ path: candidate, target: packageDirectory === '' || packageDirectory === 'node_modules/@gjc-remote' ? relative : `${relative}/.` }] });
    if (!fixture) return;
    const result = await buildControllerInventory(stagingArguments(fixture));
    await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(result.inventoryText) });
  }
});

test('package metadata uses existing strict byte parser, including all explicit number and string restrictions', { skip: !nofollow }, async (t) => {
  const valid = '{"name":"@gjc-remote/shared","type":"module","exports":{"./strict-json":"./strict-json.js"}';
  const malformed = [
    Buffer.from(' '), Buffer.from('[]'), Buffer.from('null'), Buffer.from('true'),
    Buffer.from(`${valid},"n":1.0}`), Buffer.from(`${valid},"n":1e0}`), Buffer.from(`${valid},"n":-0}`),
    Buffer.from(`${valid},"n":9007199254740992}`), Buffer.from(`${valid},"type":"module"}`),
    Buffer.from(`${valid},"n":"\\u0000"}`), Buffer.from(`${valid},"n":"\\u0085"}`), Buffer.from(`${valid},"n":"\\u2028"}`),
    Buffer.from(`${valid},"n":"\\ud800"}`), Buffer.from(`${valid},"\\u0001":0}`),
    Buffer.from(`${valid},}`), Buffer.from(`${valid}/*comment*/}`), Buffer.from(`${valid}} trailing`),
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`${valid}}`)]),
    Buffer.concat([Buffer.from(`${valid},"n":"`), Buffer.from([0xff]), Buffer.from('"}')]),
  ];
  for (const packageMetadata of malformed) {
    const fixture = await packageFixture(t, { operands: ['strict-json'], packageMetadata });
    if (!fixture) return;
    await rejectPackageBoth(fixture);
  }
  const empty = await packageFixture(t, { operands: ['strict-json'] });
  if (!empty) return;
  await writeFile(join(empty.root, empty.packageScope), Buffer.alloc(0));
  await rejectPackageBoth(empty, 'FILE_INVALID');
  const fixture = await packageFixture(t, { operands: ['strict-json'], packageMetadata:
    Buffer.from(`${valid},"n":[0,-1,9007199254740991,-9007199254740991],"extra":"ordinary text"}\n`) });
  if (!fixture) return;
  const built = await buildControllerInventory(stagingArguments(fixture));
  await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
});

test('SOURCE and dependency metadata exact 64KiB, depth12 and 10000-node bounds include meaningful one-over cases', { skip: !nofollow }, async (t) => {
  for (const [role, bound] of [['source', 'bytes'], ['source', 'depth'], ['source', 'nodes'],
    ['package', 'bytes'], ['package', 'depth'], ['package', 'nodes']]) {
    const base = { name: role === 'source' ? '@gjc-remote/native-control' : '@gjc-remote/shared',
      type: 'module', exports: { './strict-json': './strict-json.js' } };
    for (const over of [false, true]) {
      let data;
      if (bound === 'bytes') {
        const plain = JSON.stringify(base);
        data = Buffer.from(plain + ' '.repeat(65536 + Number(over) - Buffer.byteLength(plain)));
        assert.equal(data.length, 65536 + Number(over));
      } else if (bound === 'depth') {
        let nested = null;
        for (let index = 0; index < 11 + Number(over); index += 1) nested = [nested];
        data = Buffer.from(JSON.stringify({ ...base, extra: nested }));
      } else {
        // root,name,type,exports,export string,extra array = six nodes.
        data = Buffer.from(JSON.stringify({ ...base, extra: Array(9994 + Number(over)).fill(null) }));
        assert.ok(data.length < 65536);
      }
      const fixture = await packageFixture(t, { operands: ['strict-json'],
        [role === 'source' ? 'sourceMetadata' : 'packageMetadata']: data });
      if (!fixture) return;
      if (over) await rejectPackageBoth(fixture, bound === 'bytes' ? 'FILE_INVALID' : 'ROUTE_MISMATCH');
      else {
        const built = await buildControllerInventory(stagingArguments(fixture));
        await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) });
      }
    }
  }
});

test('original metadata whitespace and same-length byte changes are committed by both independent consumers', { skip: !nofollow }, async (t) => {
  for (const mode of ['whitespace', 'same-length']) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const built = await buildControllerInventory(stagingArguments(fixture));
    const original = fixture.content.get('package-selected');
    const changed = mode === 'whitespace' ? Buffer.concat([original, Buffer.from(' ')]) : Buffer.from(original.toString().replace('module', 'modulE'));
    if (mode === 'same-length') assert.equal(changed.length, original.length);
    await writeFile(join(fixture.root, fixture.packageScope), changed);
    await assert.rejects(verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: Buffer.from(built.inventoryText) }),
      errorIs(mode === 'whitespace' ? 'FILE_INVALID' : 'BYTES_MISMATCH'));
    await rm(join(fixture.root, output));
    if (mode === 'whitespace') {
      const rebuilt = await buildControllerInventory(stagingArguments(fixture));
      assert.equal(rebuilt.inventory.objects.find((object) => object.id === 'package-selected').sha256, hash(changed));
      assert.notEqual(hash(changed), hash(original));
    } else await assert.rejects(buildControllerInventory(stagingArguments(fixture)), errorIs('ROUTE_MISMATCH'));
  }
});

test('package alias lists are complete, ordered, relative, noncyclic, in-root and shared by metadata and JS routes', { skip: !nofollow }, async (t) => {
  for (const mode of ['missing', 'extra', 'reversed', 'literal-change', 'cycle', 'escape', 'leaf']) {
    const fixture = await packageFixture(t, { aliases: [
      { path: 'node_modules/@gjc-remote/shared', target: '../../lookup' }, { path: 'lookup', target: 'shared' },
    ] });
    if (!fixture) return;
    for (const assertion of fixture.spec.loadPathAssertions.filter((item) => item.entry.mode === 'package-exact-export')) {
      if (mode === 'missing') assertion.aliases.pop();
      if (mode === 'extra') assertion.aliases.push({ path: 'unused', target: 'shared' });
      if (mode === 'reversed') assertion.aliases.reverse();
      if (mode === 'literal-change') assertion.aliases[1].target = './shared';
      if (mode === 'leaf') assertion.aliases.push({ path: 'shared/strict-json.js', target: 'strict-json.js.held' });
    }
    if (mode === 'cycle' || mode === 'escape') {
      await rm(join(fixture.root, 'lookup'));
      if (!await stagedLink(t, fixture.root, 'lookup', mode === 'cycle' ? 'node_modules/@gjc-remote/shared' : '../outside')) return;
      for (const assertion of fixture.spec.loadPathAssertions.filter((item) => item.entry.mode === 'package-exact-export')) {
        assertion.aliases[1].target = mode === 'cycle' ? 'node_modules/@gjc-remote/shared' : '../outside';
      }
    }
    await savePackageSpecification(fixture);
    await rejectPackageBoth(fixture);
  }
});

test('both consumers retain fresh negative witnesses for scope, package and missing-prefix entries and parent identities', { skip: !nofollow }, async (t) => {
  for (const api of ['build', 'verify']) {
    for (const mode of ['scope', 'package', 'prefix', 'prefix-link', 'parent', 'metadata-inode', 'js-inode', 'package-directory', 'metadata-bytes']) {
      const fixture = await packageFixture(t);
      if (!fixture) return;
      const { tooling, mock } = await faultTooling(t);
      let injected = false;
      // Metadata reads happen only after scope and nearer candidate negatives.
      mock.faults.afterClose = async (record) => {
        if (record.path !== join(fixture.root, fixture.packageScope) || mock.handles.filter((item) => item.path === record.path).length < 2 || injected) return;
        injected = true;
        if (mode === 'scope') await writeFile(join(fixture.root, 'src/package.json'), '{"type":"module"}');
        if (mode === 'package' || mode === 'prefix') await mkdir(join(fixture.root,
          mode === 'package' ? 'src/node_modules/@gjc-remote/shared' : 'src/node_modules'), { recursive: true });
        if (mode === 'prefix-link') await symlink('../node_modules', join(fixture.root, 'src/node_modules'));
        if (mode === 'parent') {
          await rename(join(fixture.root, 'src'), join(fixture.root, 'src.held'));
          await mkdir(join(fixture.root, 'src'));
          for (const object of fixture.spec.objects.filter((item) => item.path.startsWith('src/'))) {
            await writeFile(join(fixture.root, object.path), fixture.content.get(object.id));
          }
        }
        if (mode === 'metadata-inode') {
          await rename(record.path, `${record.path}.held`);
          await writeFile(record.path, fixture.content.get('package-selected'));
        }
        if (mode === 'js-inode') {
          const path = join(fixture.root, 'shared/strict-json.js');
          await rename(path, `${path}.held`);
          await writeFile(path, fixture.content.get('shared-strict-json'));
        }
        if (mode === 'package-directory') {
          await rename(join(fixture.root, 'shared'), join(fixture.root, 'shared.held'));
          await mkdir(join(fixture.root, 'shared'));
          for (const object of fixture.spec.objects.filter((item) => item.path.startsWith('shared/'))) {
            await writeFile(join(fixture.root, object.path), fixture.content.get(object.id));
          }
        }
        if (mode === 'metadata-bytes') await writeFile(record.path, Buffer.from(fixture.content.get('package-selected').toString().replace('module', 'modulE')));
      };
      await assert.rejects(api === 'build' ? tooling.buildControllerInventory(stagingArguments(fixture)) :
        tooling.verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(fixtureInventory(fixture)) }),
      (error) => ['FILE_CHANGED', 'ROUTE_MISMATCH', 'BYTES_MISMATCH'].some((reason) => errorIs(reason)(error)));
      assert.equal(injected, true);
      assert.deepEqual(mock.mutations, []);
      assert.equal(mock.handles.every((record) => record.closes === 1), true);
    }
  }
});

test('scope and dependency metadata reacquisitions join full inode identity, not matching bytes alone', { skip: !nofollow }, async (t) => {
  for (const api of ['build', 'verify']) {
    for (const id of ['package-source', 'package-selected']) {
      const fixture = await packageFixture(t);
      if (!fixture) return;
      const { tooling, mock } = await faultTooling(t);
      const object = fixture.spec.objects.find((record) => record.id === id);
      const path = join(fixture.root, object.path);
      let replaced = false;
      mock.faults.afterClose = async (record) => {
        if (record.path !== path || replaced) return;
        replaced = true;
        await rename(path, `${path}.held`);
        await writeFile(path, fixture.content.get(id));
      };
      await assert.rejects(api === 'build' ? tooling.buildControllerInventory(stagingArguments(fixture)) :
        tooling.verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(fixtureInventory(fixture)) }), errorIs('BYTES_MISMATCH'));
      assert.equal(replaced, true);
      assert.equal(mock.handles.filter((record) => record.path === path).length, 2);
      assert.equal(mock.handles.every((record) => record.closes === 1), true);
      assert.deepEqual(mock.mutations, []);
    }
  }
});

test('mandatory verifier reacquires negatives after output sync and performs owned-inode cleanup on new shadows', { skip: !nofollow }, async (t) => {
  for (const mode of ['scope', 'package', 'metadata']) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const { tooling, mock } = await faultTooling(t);
    mock.faults.afterSync = async () => {
      if (mode === 'scope') await writeFile(join(fixture.root, 'src/package.json'), '{"type":"module"}');
      if (mode === 'package') await mkdir(join(fixture.root, 'src/node_modules/@gjc-remote/shared'), { recursive: true });
      if (mode === 'metadata') await writeFile(join(fixture.root, fixture.packageScope),
        Buffer.from(fixture.content.get('package-selected').toString().replace('module', 'modulE')));
    };
    await assert.rejects(tooling.buildControllerInventory(stagingArguments(fixture)), errorIs(mode === 'metadata' ? 'BYTES_MISMATCH' : 'ROUTE_MISMATCH'));
    assert.deepEqual(mock.mutations, [{ operation: 'open', path: join(fixture.root, output) }, { operation: 'unlink', path: join(fixture.root, output) }]);
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
  }
});

test('package metadata failures preserve falsy/frozen failures and consume uncertain close only once', { skip: !nofollow }, async (t) => {
  for (const thrown of [undefined, null, false, 0, '', Object.freeze({ code: 'EIO' })]) {
    const fixture = await packageFixture(t);
    if (!fixture) return;
    const { tooling, mock } = await faultTooling(t);
    mock.faults.afterClose = (record) => {
      if (record.path === join(fixture.root, fixture.packageScope) && mock.handles.filter((item) => item.path === record.path).length === 2) throw thrown;
    };
    await assert.rejects(tooling.buildControllerInventory(stagingArguments(fixture)), (error) => {
      assert.equal(errorIs('CLOSE_UNCONFIRMED')(error), true);
      assert.equal(error.cleanupUncertain, true);
      return true;
    });
    assert.equal(mock.handles.every((record) => record.closes === 1), true);
    assert.deepEqual(mock.mutations, []);
  }
});

test('unchanged exact CLI supports package assertions with qualified:false and refuses unsupported metadata without output', { skip: !nofollow }, async (t) => {
  for (const invalid of [false, true]) {
    const fixture = await packageFixture(t, invalid ? { sourceMetadata: { name: null, type: 'module' } } : {});
    if (!fixture) return;
    const result = await realInventoryCli(['--staging', fixture.root, '--system-staging', fixture.systemRoot,
      '--specification', join(fixture.root, specificationPath)]);
    assert.equal(result.code, invalid ? 1 : 0);
    if (invalid) {
      assert.equal(JSON.parse(result.stderr).code, 'SERVICE_STATUS_CONTROLLER_INVENTORY_ROUTE_MISMATCH');
      await assert.rejects(lstat(join(fixture.root, output)), { code: 'ENOENT' });
    } else {
      assert.equal(JSON.parse(result.stdout).qualified, false);
      await verifyControllerInventoryStaging({ ...stagingArguments(fixture), inventoryBytes: bytes(fixtureInventory(fixture)) });
    }
  }
});
