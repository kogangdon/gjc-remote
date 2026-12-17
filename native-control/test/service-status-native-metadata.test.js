import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { constants, closeSync, fstatSync, readSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawn } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import { verifyPinnedNativeBuildManifest } from '../src/native-provenance.js';
import { CONTROLLER_NATIVE_PURPOSE, controllerNativeContract, controllerNativeSignaturePreimage } from '../src/service-controller-native-provenance.js';
import { serviceStatusNativePolicyBinding } from '../src/service-status-native-policy-binding.js';
import {
  encodeInstalledServiceStatusNativeMetadata,
  measureInstalledServiceStatusNativeProductsInternal,
  parseServiceStatusNativeManifest,
  prepareInstalledStatusImageSetInternal,
  verifyInstalledServiceStatusNative,
} from '../src/service-status-native-provenance.js';

const supported = process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch) && Number.isInteger(constants.O_NOFOLLOW) && Number.isInteger(constants.O_NONBLOCK);
const linuxOnly = { skip: supported ? false : 'requires actual Linux nofollow/nonblock numeric-fd behavior; not exercised on this host' };
const controllerOnly = { skip: supported && process.arch === 'x64' ? false : 'G004 controller authority is Linux x64 only' };
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const bridgeBytes = Buffer.from('INERT unsigned bridge bytes, NOT a native module');
const hostBytes = Buffer.from('INERT unsigned host bytes, NEVER executed');
const canonicalAddonBytes = Buffer.from('INERT canonical addon fixture bytes, NEVER loaded');
const moduleName = 'service-status-native-provenance.js';
const scriptName = 'write-service-status-native-metadata.mjs';
const invalid = (error) => error.code?.startsWith('PRIVATE_NATIVE_') && error.message === error.code && error.operation === 'verify_installed_service_status_native' && error.writes === 0;

// Copy actual JS SOURCE and the maintained shared parser only. These temp
// fixtures never execute a native product or install a production policy.
async function installed(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'gjc-private-native-source-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const dir of ['src', 'scripts', 'build/Release', 'node_modules/@gjc-remote/shared']) await mkdir(join(root, dir), { recursive: true });
  await writeFile(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  const shared = join(root, 'node_modules/@gjc-remote/shared');
  await writeFile(join(shared, 'package.json'), JSON.stringify({ type: 'module', exports: { './strict-json': './strict-json.js' } }));
  await copyFile(new URL('../../shared/strict-json.js', import.meta.url), join(shared, 'strict-json.js'));
  for (const name of ['native-provenance.js', 'capabilities.js',
    'service-controller-native-provenance.js', 'service-status-native-policy-binding.js']) {
    if (name === 'service-status-native-policy-binding.js' && options.policyBinding !== undefined) {
      // Only copied, inert fixture source is selected; never an API argument,
      // production file, environment variable or existence-based discovery.
      await writeFile(join(root, 'src', name), `export const serviceStatusNativePolicyBinding = ${JSON.stringify(options.policyBinding)};\n`);
      continue;
    }
    if (name === 'native-provenance.js' && options.canonicalTrustFault) {
      const source = await readFile(new URL(`../src/${name}`, import.meta.url), 'utf8');
      assert.equal(source.split("from 'node:fs'").length, 2);
      await writeFile(join(root, 'src', name), source.replace("from 'node:fs'", "from './canonical-fs-mock.mjs'"));
      await writeFile(join(root, 'src/canonical-fs-mock.mjs'), `
import * as fs from 'node:fs';
export const { constants, fstatSync, lstatSync, readSync } = fs;
export const opens = [], closes = [], replacements = [];
const fault = ${JSON.stringify(options.canonicalTrustFault)};
export function openSync(...args) {
  if (fault === 'open') throw Object.assign(new Error('sensitive canonical policy open'), { code: 'ENOENT' });
  const fd = fs.openSync(...args);
  opens.push(fd);
  return fd;
}
export function closeSync(fd) {
  closes.push(fd);
  fs.closeSync(fd);
  replacements.push(fs.openSync(new URL('../release-keys/trusted.json', import.meta.url), fs.constants.O_RDONLY));
  throw Object.assign(new Error('sensitive canonical policy close'), { code: 'EINTR', errno: -4 });
}
`);
    } else await copyFile(new URL(`../src/${name}`, import.meta.url), join(root, 'src', name));
  }
  let source = await readFile(new URL(`../src/${moduleName}`, import.meta.url), 'utf8');
  let mock;
  if (options.faults) {
    const original = "from 'node:fs'";
    assert.equal(source.split(original).length, 2);
    source = source.replace(original, "from './numeric-fs-mock.mjs'");
    await writeFile(join(root, 'src/numeric-fs-mock.mjs'), fsMock(options.faults));
    mock = await import(pathToFileURL(join(root, 'src/numeric-fs-mock.mjs')).href);
  }
  if (options.hashFault) {
    const original = "from 'node:crypto'";
    assert.equal(source.split(original).length, 2);
    source = source.replace(original, "from './hash-fault.mjs'");
    await writeFile(join(root, 'src/hash-fault.mjs'), `
import * as crypto from 'node:crypto';
export const createPublicKey = crypto.createPublicKey;
export const verify = crypto.verify;
export function createHash(...args) {
  const hash = crypto.createHash(...args);
  return new Proxy(hash, { get(target, key) {
    if (key === ${JSON.stringify(options.hashFault)}) return () => { throw new Error('sensitive hash failure'); };
    const value = Reflect.get(target, key, target);
    return typeof value === 'function' ? value.bind(target) : value;
  } });
}
`);
  }
  await writeFile(join(root, 'src', moduleName), source);
  let script = await readFile(new URL(`../scripts/${scriptName}`, import.meta.url), 'utf8');
  if (options.outputFault) {
    // Test-only copied CLI injection, not a production output callback option.
    script = `process.stdout.write = (bytes, callback) => {
  const error = new Error('sensitive output failure');
  queueMicrotask(() => { process.stdout.emit('error', error); callback(error); });
  return false;
};
` + script;
  }
  await writeFile(join(root, 'scripts', scriptName), script);
  const bridge = join(root, 'build/Release/service-status-bridge.node');
  const host = join(root, 'build/Release/service-status-host');
  if (!options.noBridge) await writeFile(bridge, options.bridgeBytes ?? bridgeBytes);
  if (!options.noHost) await writeFile(host, options.hostBytes ?? hostBytes);
  const module = await import(pathToFileURL(join(root, 'src', moduleName)).href);
  return { root, bridge, host, module, mock, script: join(root, 'scripts', scriptName),
    controller: options.policyBinding === 'g004-controller' };
}

async function signedInertMetadata(f) {
  const bytes = await f.module.encodeInstalledServiceStatusNativeMetadata();
  const m = parseServiceStatusNativeManifest(bytes);
  // Fixed public test vectors over these inert byte strings. No signing key,
  // release signature, executable image or policy installed outside this fixture.
  const keyId = 'status-inert-fixture-only';
  const publicKeySpki = 'MCowBQYDK2VwAyEAl2iMYmn1iVFvJaTMnfZCKtb6YFv+FdU6nYXQx0PcFl0=';
  const signatures = {
    arm64: 'enKw7utKMCXnjQ4XUTF6+U8I3X2H8o5I9DZpmJIeReMNNN48l5PmGQye4DT0k0FgHSRouoltAey9Pr1YzDfxDA==',
    x64: '/IQBgsSwQ4urVyfL/YccmZsHvOSDvqo1QmZT8kia3m3UVAAcoNt6uKrmNilLIDLbn9QH+FS2A6U1wWCGqPP4Bg==',
  };
  const policy = {
    schemaVersion: 1, purpose: 'gjc.service-status.private-native-policy/v1', authorizedPurpose: m.purpose,
    package: m.package, packageVersion: m.packageVersion, platform: m.platform,
    architectures: ['arm64', 'x64'], artifacts: m.artifacts.map(({ size, sha256, ...identity }) => identity),
    keys: [{ keyId, algorithm: 'ed25519', publicKeySpki }],
  };
  const policyBytes = canonicalJsonBytes(policy);
  const policyDirectory = f.controller ? 'controller-keys' : 'release-keys';
  const metadataDirectory = f.controller ? 'controller-metadata' : 'build/Release';
  const policyPath = join(f.root, policyDirectory, 'service-status-native-policy.json');
  const manifest = join(f.root, metadataDirectory, 'service-status-native.manifest.json');
  const signature = { schemaVersion: 1, purpose: m.purpose, keyId, algorithm: 'ed25519', signature: signatures[process.arch] };
  const signatureBytes = canonicalJsonBytes(signature);
  await mkdir(join(f.root, policyDirectory), { recursive: true });
  await mkdir(join(f.root, metadataDirectory), { recursive: true });
  await writeFile(policyPath, policyBytes);
  await writeFile(manifest, bytes);
  await writeFile(`${manifest}.sig`, signatureBytes);
  return { m, keyId, signatures, policyBytes, policyPath, manifest, signature, signatureBytes };
}

const stockContract = { contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures };
async function signedInertImageSet(f, contract = f.controller ? controllerNativeContract : stockContract) {
  const privateMetadata = await signedInertMetadata(f);
  // Separate fixture-only canonical trust. These keys/policies exist only when
  // this test runs, under its disposable source copy; no native code is loaded.
  const key = generateKeyPairSync('ed25519');
  const keyId = 'canonical-inert-fixture-only';
  const canonicalPolicyBytes = f.controller ? canonicalJsonBytes({
    schemaVersion: 1, purpose: 'gjc.first-install.controller-native-policy/v1',
    authorizedPurpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
    sourceTreeSha256: hash(Buffer.from('explicit inert copied controller source commitment')),
    keys: [{ keyId, algorithm: 'ed25519', publicKeySpki: key.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') }],
  }) : Buffer.from(`${JSON.stringify({ version: 1, keys: [{
    keyId, algorithm: 'ed25519', publicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }),
  }] }, null, 2)}\n`);
  const canonicalManifestBytes = canonicalJsonBytes({
    ...contract, package: '@gjc-remote/native-control', version: '2.1.0',
    platform: 'linux', arch: process.arch, addon: 'native_control.node', sha256: hash(canonicalAddonBytes),
  });
  const controllerSignature = {
    schemaVersion: 1, purpose: CONTROLLER_NATIVE_PURPOSE,
    platform: 'linux', architecture: 'x64', keyId, algorithm: 'ed25519',
    signature: Buffer.alloc(64).toString('base64'),
  };
  const releaseSignatureBytes = canonicalJsonBytes({
    keyId, algorithm: 'ed25519', signature: sign(null, canonicalManifestBytes, key.privateKey).toString('base64'),
  });
  const canonicalSignatureBytes = f.controller ? canonicalJsonBytes({
    ...controllerSignature,
    signature: sign(null, controllerNativeSignaturePreimage(
      canonicalManifestBytes, canonicalPolicyBytes, controllerSignature,
    ), key.privateKey).toString('base64'),
  }) : releaseSignatureBytes;
  const canonicalPolicy = join(f.root, f.controller ? 'controller-keys/canonical-policy.json' : 'release-keys/trusted.json');
  const canonicalManifest = join(f.root, f.controller ? 'controller-metadata/native-control.manifest.json' : 'build/Release/native-control.manifest.json');
  const canonicalAddon = join(f.root, 'build/Release/native_control.node');
  await writeFile(canonicalPolicy, canonicalPolicyBytes);
  await writeFile(canonicalManifest, canonicalManifestBytes);
  await writeFile(`${canonicalManifest}.sig`, canonicalSignatureBytes);
  await writeFile(canonicalAddon, canonicalAddonBytes);
  await copyFile(new URL('../package.json', import.meta.url), join(f.root, 'package.json'));
  const commitment = (bytes) => ({ byteLength: bytes.length, sha256: hash(bytes) });
  return {
    ...privateMetadata, canonicalPolicy, canonicalManifest, canonicalAddon,
    canonicalPolicyBytes, canonicalManifestBytes, canonicalSignatureBytes, releaseSignatureBytes,
    commitments: {
      architecture: process.arch,
      host: commitment(hostBytes), bridge: commitment(bridgeBytes), canonicalAddon: commitment(canonicalAddonBytes),
      privatePolicy: commitment(privateMetadata.policyBytes), canonicalPolicy: commitment(canonicalPolicyBytes),
    },
  };
}

function prepareImageWorker(t, f, metadata, scenario) {
  const worker = new Worker(new URL('../test-fixtures/service-status-prepare-image-worker.mjs', import.meta.url), {
    workerData: { root: f.root, scenario, commitments: metadata.commitments, hostBytes, bridgeBytes, canonicalAddonBytes },
  });
  t.after(() => worker.terminate());
  return new Promise((resolve, reject) => {
    const messages = [];
    worker.on('message', (message) => messages.push(message));
    worker.once('error', reject);
    worker.once('exit', (code) => {
      try {
        assert.equal(code, 0);
        assert.deepEqual(messages, [{ scenario }]);
        resolve();
      } catch (error) { reject(error); }
    });
  });
}

// Controlled fs-import replacement is confined to copied SOURCE under tmpdir.
// Numeric callback fds remain genuine OS fds. No crypto success injection.
function fsMock(initial) {
  return `
import * as fs from 'node:fs';
export const constants = fs.constants;
export const faults = ${JSON.stringify(initial)};
export const events = [];
export const replacements = [];
export const ownership = [];
export const closures = [];
const active = new Map();
export let releaseFirst;
let firstReady;
export const acquiredFirst = new Promise((resolve) => { firstReady = resolve; });
let opens = 0, reads = 0, stats = 0;
const sensitive = () => Object.assign(new Error('sensitive path/key/error /never-disclose'), { code: 'EIO' });
export function open(path, flags, callback) {
  const index = opens++;
  events.push({ kind: 'open', index, flags, path: String(path) });
  if (faults.secondOpen && index === 1) { queueMicrotask(() => callback(sensitive())); return; }
  if (faults.openAt && index === faults.openAt - 1) { queueMicrotask(() => callback(sensitive())); return; }
  fs.open(path, flags, (error, fd) => {
    if (!error) {
      events.push({ kind: 'acquired', fd });
      const owner = { acquisition: ownership.length, fd, path: String(path), closeAttempts: 0, closedBeforeReuse: false };
      ownership.push(owner); active.set(fd, owner);
    }
    if (faults.holdFirst && index === 0) {
      releaseFirst = () => callback(error, fd);
      firstReady();
      return;
    }
    callback(error, fd);
  });
}
export function fstat(fd, options, callback) {
  const index = stats++;
  fs.fstat(fd, options, (error, value) => {
    if (faults.stat && index === faults.stat - 1) { callback(sensitive()); return; }
    if (!error && faults.change && index === 1) {
      Object.defineProperty(value, 'ctimeNs', { value: value.ctimeNs + 1n });
    }
    callback(error, value);
  });
}
export function read(fd, buffer, offset, length, position, callback) {
  const index = reads++;
  events.push({ kind: 'read', fd, length, position });
  if (faults.throwNull) throw null;
  if (faults.read && index === faults.read - 1) { queueMicrotask(() => callback(sensitive())); return; }
  if (faults.eof && index === 0) { queueMicrotask(() => callback(null, 0, buffer)); return; }
  if (faults.growth && position === fs.fstatSync(fd).size) { buffer[0] = 1; queueMicrotask(() => callback(null, 1, buffer)); return; }
  fs.read(fd, buffer, offset, faults.short ? Math.min(length, 16384) : length, position, callback);
}
export function close(fd, callback) {
  const index = events.filter((event) => event.kind === 'close').length;
  events.push({ kind: 'close', fd });
  const owner = active.get(fd);
  if (owner) owner.closeAttempts += 1;
  const attempt = { acquisition: owner?.acquisition ?? null, fd, closedBeforeReuse: false };
  closures.push(attempt);
  if (faults.leaveOpen) { queueMicrotask(() => callback(sensitive())); return; }
  fs.close(fd, (error) => {
    if (!error) {
      try { fs.fstatSync(fd); } catch (closed) { attempt.closedBeforeReuse = closed.code === 'EBADF'; }
      if (owner) owner.closedBeforeReuse = attempt.closedBeforeReuse;
      active.delete(fd);
    }
    const product = owner && (owner.path.endsWith('/build/Release/service-status-host') || owner.path.endsWith('/build/Release/service-status-bridge.node') || owner.path.endsWith('/build/Release/native_control.node'));
    if (!error && ((faults.reuse && index === 0) || (faults.reuseProducts && product))) {
      const replacement = fs.openSync(new URL('../build/Release/service-status-host', import.meta.url), fs.constants.O_RDONLY);
      replacements.push(replacement);
    }
    if (faults.closeAll || (faults.closeAt && index === faults.closeAt - 1)) {
      callback(Object.assign(sensitive(), { code: faults.eintr ? 'EINTR' : 'EIO' })); return;
    }
    callback(error);
  });
}
`;
}
function acquired(mock) { return mock.events.filter((event) => event.kind === 'acquired').map((event) => event.fd); }
function closed(mock) { return mock.events.filter((event) => event.kind === 'close').map((event) => event.fd); }
function assertClosed(fd) { assert.throws(() => fstatSync(fd), { code: 'EBADF' }); }
function child(script, args = []) {
  return new Promise((resolve, reject) => {
    const process = spawn(globalThis.process.execPath, [script, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    const stdout = []; const stderr = [];
    process.on('error', reject);
    process.stdout.on('data', (bytes) => stdout.push(bytes));
    process.stderr.on('data', (bytes) => stderr.push(bytes));
    process.on('close', (code, signal) => resolve({ code, signal, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr).toString('utf8') }));
  });
}

test('private status policy binding defaults to exact inert production source with no runtime selector or discovery', async () => {
  assert.equal(serviceStatusNativePolicyBinding, 'production');
  assert.equal(await readFile(new URL('../src/service-status-native-policy-binding.js', import.meta.url), 'utf8'),
    "export const serviceStatusNativePolicyBinding = 'production';\n");
  const source = await readFile(new URL(`../src/${moduleName}`, import.meta.url), 'utf8');
  assert.match(source, /import \{ serviceStatusNativePolicyBinding \} from '\.\/service-status-native-policy-binding\.js'/);
  assert.match(source, /serviceStatusNativePolicyBinding === 'g004-controller'/);
  assert.match(source, /addonBytes: measured\.bytes/);
  assert.match(source, /inspect\(owner, commitments\.canonicalAddon\.byteLength, true, checkpoint\)/);
  assert.match(source, /bundledTrustBytes: inputs\.canonicalPolicy/);
  assert.doesNotMatch(source, /process\.env|existsSync|accessSync|process\.argv/);
  for (const path of ['../controller-keys/canonical-policy.json',
    '../controller-keys/service-status-native-policy.json',
    '../controller-metadata/native-control.manifest.json',
    '../controller-metadata/native-control.manifest.json.sig',
    '../controller-metadata/service-status-native.manifest.json',
    '../controller-metadata/service-status-native.manifest.json.sig']) {
    assert.ok(source.includes(`new URL('${path}', import.meta.url)`), path);
  }
});

test('unknown static private status binding refuses before filesystem acquisition', async (t) => {
  for (const policyBinding of ['controller', 'g004', '', '__proto__']) {
    const f = await installed(t, { policyBinding, noBridge: true, noHost: true, faults: {} });
    for (const method of [f.module.measureInstalledServiceStatusNativeProductsInternal,
      f.module.encodeInstalledServiceStatusNativeMetadata, f.module.verifyInstalledServiceStatusNative]) {
      await assert.rejects(method(), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_POLICY_BINDING');
    }
    assert.deepEqual(f.mock.events, []);
  }
});

test('module import is inert and installed APIs reject every nonzero argument count without fs acquisition', async (t) => {
  const f = await installed(t, { noBridge: true, noHost: true, faults: {} });
  assert.deepEqual(f.mock.events, []);
  for (const method of [f.module.encodeInstalledServiceStatusNativeMetadata, f.module.measureInstalledServiceStatusNativeProductsInternal, f.module.verifyInstalledServiceStatusNative]) {
    for (const args of [[undefined], [{}], [{ policy: 'other', bridge: 'other', architecture: 'x64', verify: () => true }], ['--sign']]) {
      await assert.rejects(method(...args), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_ARGUMENTS');
    }
  }
  assert.deepEqual(f.mock.events, []);
});

test('unsupported hosts refuse actual installed APIs rather than simulating Linux', { skip: supported ? 'actual Linux covered below' : false }, async () => {
  for (const method of [encodeInstalledServiceStatusNativeMetadata, measureInstalledServiceStatusNativeProductsInternal, verifyInstalledServiceStatusNative]) {
    await assert.rejects(method(), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_TARGET');
  }
});

test('installed image set preparation refuses the main thread before inspecting any inputs or products', async (t) => {
  const f = await installed(t, { noBridge: true, noHost: true, faults: {} });
  const seed = { get createSealedFile() { assert.fail('main thread inspected the seed'); } };
  const budget = { checkpoint() { assert.fail('main thread inspected the budget'); } };
  for (const method of [prepareInstalledStatusImageSetInternal, f.module.prepareInstalledStatusImageSetInternal]) {
    for (const args of [[], [seed], [seed, budget], [seed, budget, undefined], [seed, budget, {}, undefined]]) {
      await assert.rejects(method(...args), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_BOOTSTRAP_REQUIRED');
    }
  }
  assert.deepEqual(f.mock.events, []);
});

test('actual fixed-product measurement is frozen UNAUTHENTICATED data and transfers two live offset-zero caller-owned fds', linuxOnly, async (t) => {
  const f = await installed(t, { faults: {} });
  const measured = await f.module.measureInstalledServiceStatusNativeProductsInternal();
  // Consumer immediately owns BOTH descriptors, before more validation/await.
  const fds = [measured.bridge.fd, measured.host.fd];
  try {
    assert.equal(Object.isFrozen(measured), true);
    assert.equal(Object.isFrozen(measured.bridge), true);
    assert.equal(Object.isFrozen(measured.host), true);
    assert.deepEqual(Object.keys(measured), ['architecture', 'bridge', 'host']);
    assert.equal(measured.architecture, process.arch);
    for (const [index, bytes] of [bridgeBytes, hostBytes].entries()) {
      const record = index === 0 ? measured.bridge : measured.host;
      assert.equal(record.size, bytes.length); assert.equal(record.sha256, hash(bytes));
      const first = Buffer.alloc(1);
      assert.equal(readSync(fds[index], first, 0, 1, null), 1);
      assert.equal(first[0], bytes[0]);
    }
    assert.deepEqual(closed(f.mock), []);
    for (const event of f.mock.events.filter((event) => event.kind === 'read')) {
      assert.ok(event.position >= 0); assert.ok(event.length <= 65536);
    }
    const opens = f.mock.events.filter((event) => event.kind === 'open');
    assert.ok(opens[0].path.endsWith('/build/Release/service-status-bridge.node'));
    assert.ok(opens[1].path.endsWith('/build/Release/service-status-host'));
    for (const event of opens) {
      assert.equal(event.flags & constants.O_NOFOLLOW, constants.O_NOFOLLOW);
      assert.equal(event.flags & constants.O_NONBLOCK, constants.O_NONBLOCK);
      assert.equal(event.flags & (constants.O_WRONLY | constants.O_RDWR | constants.O_CREAT), 0);
    }
  } finally { for (const fd of fds.reverse()) closeSync(fd); }
  for (const fd of fds) assertClosed(fd);
});

test('installed unsigned encoder shares real measurement, short positional reads, hashes and reverse closure before return', linuxOnly, async (t) => {
  const f = await installed(t, { faults: { short: true }, bridgeBytes: Buffer.alloc(65539, 9) });
  const output = await f.module.encodeInstalledServiceStatusNativeMetadata();
  const m = parseServiceStatusNativeManifest(output);
  assert.equal(m.artifacts[0].size, 65539); assert.equal(m.artifacts[0].sha256, hash(Buffer.alloc(65539, 9)));
  assert.equal(m.artifacts[1].sha256, hash(hostBytes));
  assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
  for (const fd of acquired(f.mock)) assertClosed(fd);
  assert.ok(f.mock.events.filter((event) => event.kind === 'open').every((event) => !/policy|manifest|\.sig/.test(event.path)));
});

test('actual file length bounds include min/max pair and refuse zero or >16MiB in either product', linuxOnly, async (t) => {
  for (const [b, h] of [[1, 1], [16777216, 16777216]]) {
    const f = await installed(t, { bridgeBytes: Buffer.alloc(b, 1), hostBytes: Buffer.alloc(h, 2), faults: {} });
    const m = parseServiceStatusNativeManifest(await f.module.encodeInstalledServiceStatusNativeMetadata());
    assert.equal(m.artifacts[0].size, b); assert.equal(m.artifacts[1].size, h);
    assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
  }
  for (const kind of ['bridgeBytes', 'hostBytes']) {
    for (const size of [0, 16777217]) {
      const f = await installed(t, { [kind]: Buffer.alloc(size), faults: {} });
      await assert.rejects(f.module.encodeInstalledServiceStatusNativeMetadata(), (error) => error.code === 'PRIVATE_NATIVE_LENGTH');
      assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
    }
  }
});

test('missing second open, read, EOF, growth, stat and mutation diagnostics close every acquired owner in reverse order', linuxOnly, async (t) => {
  for (const [faults, reason] of [[{ secondOpen: true }, 'OPEN_FAILED'], [{ read: 1 }, 'READ_FAILED'], [{ read: 3 }, 'READ_FAILED'], [{ eof: true }, 'EOF'], [{ growth: true }, 'GROWTH'], [{ stat: 1 }, 'STAT_FAILED'], [{ stat: 2 }, 'STAT_FAILED'], [{ change: true }, 'FILE_CHANGED']]) {
    const f = await installed(t, { faults });
    await assert.rejects(f.module.measureInstalledServiceStatusNativeProductsInternal(), (error) => invalid(error) && error.code === `PRIVATE_NATIVE_${reason}` && !error.cleanupUncertain);
    assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
    for (const fd of acquired(f.mock)) assertClosed(fd);
  }
});

test('late callback acquisition remains owned through second-open failure, without cancellation or a time-bound claim', linuxOnly, async (t) => {
  const f = await installed(t, { faults: { holdFirst: true, secondOpen: true } });
  const pending = f.module.measureInstalledServiceStatusNativeProductsInternal();
  await f.mock.acquiredFirst;
  assert.equal(acquired(f.mock).length, 1);
  assert.deepEqual(closed(f.mock), []);
  f.mock.releaseFirst();
  await assert.rejects(pending, (error) => error.code === 'PRIVATE_NATIVE_OPEN_FAILED');
  assert.deepEqual(closed(f.mock), acquired(f.mock));
  assertClosed(acquired(f.mock)[0]);
});

test('read/hash failure preserves primary with bounded reverse-close uncertainties and no raw diagnostics', linuxOnly, async (t) => {
  for (const options of [{ faults: { read: 1, closeAll: true }, reason: 'READ_FAILED' }, { faults: { throwNull: true, closeAll: true }, reason: 'INVALID' }, { faults: { closeAll: true }, hashFault: 'update', reason: 'HASH_FAILED' }, { faults: { closeAll: true }, hashFault: 'digest', reason: 'HASH_FAILED' }]) {
    const f = await installed(t, options);
    await assert.rejects(f.module.encodeInstalledServiceStatusNativeMetadata(), (error) => {
      assert.ok(invalid(error)); assert.equal(error.code, `PRIVATE_NATIVE_${options.reason}`);
      assert.equal(error.cleanupUncertain, true); assert.equal(error.cleanup.length, 2);
      assert.ok(Object.isFrozen(error.cleanup));
      assert.deepEqual(error.cleanup.map((entry) => entry.acquisition), [1, 0]);
      assert.ok(error.cleanup.every((entry) => entry.code === 'PRIVATE_NATIVE_CLOSE_UNCERTAIN' && Object.isFrozen(entry)));
      assert.equal(/sensitive|never-disclose|EIO/.test(JSON.stringify(error)), false);
      return true;
    });
    assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
  }
});

test('cleanup-only failure refuses bytes/transfer and EINTR never retries a reused numeric fd', linuxOnly, async (t) => {
  const f = await installed(t, { faults: { closeAt: 1, eintr: true, reuse: true } });
  try {
    await assert.rejects(f.module.encodeInstalledServiceStatusNativeMetadata(), (error) => {
      assert.equal(error.code, 'PRIVATE_NATIVE_CLEANUP_FAILED'); assert.equal(error.cleanupUncertain, true);
      assert.deepEqual(error.cleanup, [{ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 1 }]);
      return true;
    });
    assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
    assert.equal(f.mock.replacements.length, 1);
    assert.equal(f.mock.replacements[0], acquired(f.mock)[1]);
    const byte = Buffer.alloc(1);
    assert.equal(readSync(f.mock.replacements[0], byte, 0, 1, null), 1);
    assert.equal(byte[0], hostBytes[0]);
    assert.equal(closed(f.mock).filter((fd) => fd === f.mock.replacements[0]).length, 1);
  } finally { for (const fd of f.mock.replacements) closeSync(fd); }
});

test('a failed close is reported uncertain, never reported as confirmed closure or retried', linuxOnly, async (t) => {
  const f = await installed(t, { faults: { leaveOpen: true } });
  try {
    await assert.rejects(f.module.encodeInstalledServiceStatusNativeMetadata(), (error) => error.code === 'PRIVATE_NATIVE_CLEANUP_FAILED' && error.cleanupUncertain && error.cleanup.length === 2);
    assert.deepEqual(closed(f.mock), acquired(f.mock).reverse());
    for (const fd of acquired(f.mock)) assert.ok(fstatSync(fd).isFile());
  } finally {
    // Only the fault harness knows these simulated failures left live fds.
    for (const fd of acquired(f.mock).reverse()) closeSync(fd);
  }
});

test('regular/nofollow fixed products reject directories and symlinks without following or executing them', linuxOnly, async (t) => {
  const directory = await installed(t, { noHost: true, faults: {} });
  await mkdir(directory.host);
  await assert.rejects(directory.module.encodeInstalledServiceStatusNativeMetadata(), (error) => error.code === 'PRIVATE_NATIVE_FILE_TYPE');
  assert.deepEqual(closed(directory.mock), acquired(directory.mock).reverse());
  const link = await installed(t, { noBridge: true, faults: {} });
  await symlink(link.host, link.bridge);
  await assert.rejects(link.module.measureInstalledServiceStatusNativeProductsInternal(), (error) => error.code === 'PRIVATE_NATIVE_OPEN_FAILED');
  assert.deepEqual(acquired(link.mock), []);
});

test('absent private policy refuses before any product measurement; no canonical authority fallback or override', linuxOnly, async (t) => {
  const f = await installed(t, { faults: {} });
  await assert.rejects(f.module.verifyInstalledServiceStatusNative(), (error) => invalid(error) && error.code === 'PRIVATE_NATIVE_OPEN_FAILED');
  assert.equal(f.mock.events.length, 1);
  assert.ok(f.mock.events[0].path.endsWith('/release-keys/service-status-native-policy.json'));
  assert.deepEqual(acquired(f.mock), []);
  // No policy is created, and inert measured bytes are NEVER authenticated.
});

test('installed verifier returns descriptors for both signed inert products and refuses either same-length mismatch', linuxOnly, async (t) => {
  const f = await installed(t, { faults: {} });
  const { m, keyId, signatures, policyBytes, policyPath, manifest, signature, signatureBytes } = await signedInertMetadata(f);
  function assertPhases(productState) {
    // Numeric fds may be reused across phases; metadata closure must precede
    // the first product open, not imply that those fd numbers stay closed.
    const operations = f.mock.events.filter((event) => event.kind !== 'read');
    const productsOpened = productState !== 'absent';
    assert.equal(acquired(f.mock).length, productsOpened ? 5 : 3);
    const metadataFds = acquired(f.mock).slice(0, 3);
    const productFds = acquired(f.mock).slice(3);
    assert.deepEqual(operations.map((event) => event.kind), [
      'open', 'acquired', 'open', 'acquired', 'open', 'acquired', 'close', 'close', 'close',
      ...(productsOpened ? ['open', 'acquired', 'open', 'acquired'] : []),
      ...(productState === 'closed' ? ['close', 'close'] : []),
    ]);
    assert.deepEqual(operations.filter((event) => event.kind === 'open').map((event) => event.path),
      [policyPath, manifest, `${manifest}.sig`, ...(productsOpened ? [f.bridge, f.host] : [])].map((path) => pathToFileURL(path).href));
    assert.deepEqual(closed(f.mock), [...metadataFds.reverse(), ...(productState === 'closed' ? productFds.slice().reverse() : [])]);
    return productFds;
  }
  async function assertRefused(predicate) {
    f.mock.events.length = 0;
    let transferred;
    try {
      await assert.rejects(async () => { transferred = await f.module.verifyInstalledServiceStatusNative(); }, predicate);
    } finally {
      // Unexpected success must still fail assert.rejects, without leaking
      // either descriptor whose ownership was transferred to this caller.
      if (transferred) {
        try { closeSync(transferred.host.fd); } finally { closeSync(transferred.bridge.fd); }
      }
    }
  }
  f.mock.events.length = 0;
  const verified = await f.module.verifyInstalledServiceStatusNative();
  try {
    assert.deepEqual(assertPhases('transferred'), [verified.bridge.fd, verified.host.fd]);
    assert.equal(verified.activation, 'not-performed');
    assert.equal(verified.keyId, keyId);
    for (const [file, original] of [[verified.bridge, bridgeBytes], [verified.host, hostBytes]]) {
      assert.ok(fstatSync(file.fd).isFile());
      const actual = Buffer.alloc(original.length);
      assert.equal(readSync(file.fd, actual, 0, actual.length, null), actual.length);
      assert.deepEqual(actual, original);
      assert.equal(file.sha256, hash(actual));
    }
  } finally {
    try { closeSync(verified.host.fd); } finally { closeSync(verified.bridge.fd); }
  }
  for (const [path, original] of [[f.host, hostBytes], [f.bridge, bridgeBytes]]) {
    const changed = Buffer.from(original);
    changed[0] ^= 1;
    await writeFile(path, changed);
    try {
      await assertRefused((error) => invalid(error) && error.code === 'PRIVATE_NATIVE_PRODUCT_MISMATCH' && !error.cleanupUncertain);
      for (const fd of assertPhases('closed')) assertClosed(fd);
    } finally { await writeFile(path, original); }
  }
  const otherArch = process.arch === 'x64' ? 'arm64' : 'x64';
  const otherSignatureBytes = canonicalJsonBytes({ ...signature, signature: signatures[otherArch] });
  assert.equal(f.module.verifyServiceStatusNativeMetadata(canonicalJsonBytes({ ...m, arch: otherArch }), policyBytes, otherSignatureBytes).architecture, otherArch);
  await writeFile(`${manifest}.sig`, otherSignatureBytes);
  try {
    await assertRefused((error) => invalid(error) && error.code === 'PRIVATE_NATIVE_SIGNATURE' && !error.cleanupUncertain);
    assertPhases('absent');
    for (const fd of acquired(f.mock)) assertClosed(fd);
  } finally { await writeFile(`${manifest}.sig`, signatureBytes); }
  f.mock.faults.closeAt = 1;
  try {
    await assertRefused((error) => {
      assert.ok(invalid(error)); assert.equal(error.code, 'PRIVATE_NATIVE_CLEANUP_FAILED');
      assert.equal(error.cleanupUncertain, true);
      assert.deepEqual(error.cleanup, [{ code: 'PRIVATE_NATIVE_CLOSE_UNCERTAIN', acquisition: 2 }]);
      assert.ok(Object.isFrozen(error.cleanup)); assert.ok(Object.isFrozen(error.cleanup[0]));
      assert.equal(/sensitive|never-disclose|EIO/.test(JSON.stringify(error)), false);
      return true;
    });
    assertPhases('absent');
  } finally { delete f.mock.faults.closeAt; }
});

for (const [scenario, title] of [
  ['exact', 'returns three exact images with descriptor-only views and cached checked set closure'],
  ['input-mutated', 'captures fixed commitments before asynchronous acquisition'],
  ['invalid-input', 'rejects extra paths, accessors, proxies, wrong target and invalid commitments before acquisition'],
  ['altered-host', 'rejects same-size altered final host bytes'],
  ['altered-bridge', 'rejects same-size altered final bridge bytes'],
  ['altered-canonicalAddon', 'rejects same-size altered final canonical addon bytes'],
  ['seals-bridge', 'refuses an incorrect seal set without leaking a returned owner'],
  ['mode-canonicalAddon', 'refuses a module image with executable-host mode'],
  ['descriptor-bridge', 'retains and closes the returned bridge owner when descriptor lookup throws'],
  ['second-seal-throws', 'closes the partial host image if bridge preparation throws'],
  ['third-seal-throws', 'closes both partial private images if canonical preparation throws'],
  ['partial-close-uncertain', 'preserves the primary preparation failure and uncertain image closure'],
  ['abort-after-host', 'closes an owner retained before the post-host checkpoint'],
  ['abort-after-bridge', 'closes both owners retained before the post-bridge checkpoint'],
  ['abort-after-canonicalAddon', 'closes all owners retained before the post-canonical checkpoint'],
  ['late-aborted', 'refuses transfer after cancellation at the source-close fence'],
  ['late-source-acquisition', 'owns and closes a delayed open callback after cancellation'],
  ['source-close-uncertain', 'refuses source cleanup uncertainty without retrying reused fds'],
  ['image-close-uncertain', 'caches uncertain image close evidence and still closes every peer image'],
  ['image-close-unknown-errno', 'does not promote an unknown positive close errno into native evidence'],
  ['image-close-zero-errno', 'does not invent a successful close or errno from inconsistent evidence'],
  ['image-close-throws', 'sanitizes a throwing image close without skipping peer retirement'],
  ['reentrant-close', 'does not retry or publish clean closure during reentrant set retirement'],
]) {
  test(`installed image set preparation ${title}`, { ...linuxOnly, timeout: 15000 }, async (t) => {
    const f = await installed(t, { faults: {} });
    const metadata = await signedInertImageSet(f);
    await prepareImageWorker(t, f, metadata, scenario);
  });
}

for (const scenario of [
  'private-policy-mismatch', 'canonical-policy-mismatch', 'canonical-policy-raw-mismatch',
  'inventory-host-mismatch', 'inventory-bridge-mismatch', 'inventory-canonicalAddon-mismatch',
  'private-signature-invalid', 'canonical-signature-invalid', 'canonical-policy-untrusted',
  'canonical-policy-close-uncertain', 'canonical-policy-open-unavailable',
  'signed-addon-mismatch', 'missing-canonical-addon', 'canonical-addon-symlink', 'canonical-metadata-open-failure',
]) {
  test(`installed image set preparation refuses ${scenario} without sealing or exposing source descriptors`, { ...linuxOnly, timeout: 15000 }, async (t) => {
    const canonicalTrustFault = scenario === 'canonical-policy-close-uncertain' ? 'close'
      : scenario === 'canonical-policy-open-unavailable' ? 'open' : undefined;
    const f = await installed(t, { faults: {}, canonicalTrustFault });
    const metadata = await signedInertImageSet(f);
    await prepareImageWorker(t, f, metadata, scenario);
  });
}

for (const scenario of ['exact', 'input-mutated', 'invalid-input',
  'private-policy-mismatch', 'canonical-policy-mismatch', 'canonical-policy-raw-mismatch',
  'inventory-host-mismatch', 'inventory-bridge-mismatch', 'inventory-canonicalAddon-mismatch',
  'private-signature-invalid', 'canonical-signature-invalid',
  'private-signature-purpose', 'canonical-signature-purpose', 'canonical-policy-untrusted',
  'signed-addon-mismatch', 'missing-canonical-addon', 'canonical-addon-symlink',
  'altered-host', 'altered-bridge', 'altered-canonicalAddon',
  'third-seal-throws', 'source-close-uncertain', 'image-close-uncertain',
  'late-source-acquisition', 'late-aborted']) {
  test(`static G004 controller image preparation ${scenario} preserves same-FD authentication and retirement`,
    { ...controllerOnly, timeout: 15000 }, async (t) => {
      const f = await installed(t, { policyBinding: 'g004-controller', faults: {} });
      const metadata = await signedInertImageSet(f);
      // Valid controller preparation cannot rely on these production-looking
      // files; wrong or unavailable selected material never falls back to them.
      await mkdir(join(f.root, 'release-keys'), { recursive: true });
      await writeFile(join(f.root, 'release-keys/trusted.json'), 'inert production sentinel; not a policy');
      await writeFile(join(f.root, 'release-keys/service-status-native-policy.json'), 'inert production sentinel');
      await writeFile(join(f.root, 'build/Release/native-control.manifest.json'), 'inert production sentinel');
      await writeFile(join(f.root, 'build/Release/service-status-native.manifest.json'), 'inert production sentinel');
      await prepareImageWorker(t, f, metadata, scenario);
    });
}

test('static G004 controller signatures do not become production native authority or private bridge authority',
  { ...controllerOnly, timeout: 15000 }, async (t) => {
    const f = await installed(t, { policyBinding: 'g004-controller', faults: {} });
    const metadata = await signedInertImageSet(f);
    const packageBytes = await readFile(join(f.root, 'package.json'));
    assert.throws(() => verifyPinnedNativeBuildManifest({
      manifestBytes: metadata.canonicalManifestBytes,
      signatureBytes: metadata.canonicalSignatureBytes,
      packageBytes,
      bundledTrustBytes: metadata.canonicalPolicyBytes,
      platform: 'linux', architecture: 'x64',
    }), { code: 'NATIVE_PROVENANCE_MANIFEST_INVALID' });
    await writeFile(`${metadata.manifest}.sig`, metadata.canonicalSignatureBytes);
    await assert.rejects(f.module.verifyInstalledServiceStatusNative(), invalid);
    // Even a real signature by the same fixture key over the raw manifest is
    // the release contract, not the controller-purpose policy-bound preimage.
    await writeFile(`${metadata.manifest}.sig`, metadata.signatureBytes);
    await writeFile(`${metadata.canonicalManifest}.sig`, metadata.releaseSignatureBytes);
    await prepareImageWorker(t, f, metadata, 'canonical-signature-wrong-contract');
  });

for (const policyBinding of ['production', 'g004-controller']) {
  test(`static ${policyBinding} refuses the other addon contract even signed under its own inert policy`,
    { ...controllerOnly, timeout: 15000 }, async (t) => {
      const f = await installed(t, { policyBinding, faults: {} });
      const metadata = await signedInertImageSet(f, f.controller ? stockContract : controllerNativeContract);
      await prepareImageWorker(t, f, metadata, 'canonical-signature-wrong-contract');
    });

  test(`static ${policyBinding} private status mode never discovers the other policy namespace`,
    { ...controllerOnly, timeout: 15000 }, async (t) => {
      const f = await installed(t, { policyBinding, faults: {} });
      const metadata = await signedInertImageSet({ ...f, controller: !f.controller });
      await prepareImageWorker(t, f, metadata, 'selected-policy-absent');
    });
}

test('CLI stdout is exactly canonical unsigned bytes without newline and stderr labels only the unsigned boundary', linuxOnly, async (t) => {
  const f = await installed(t);
  const result = await child(f.script);
  assert.equal(result.code, 0); assert.equal(result.signal, null);
  assert.deepEqual(result.stdout, await f.module.encodeInstalledServiceStatusNativeMetadata());
  assert.equal(result.stdout.at(-1), 125);
  assert.match(result.stderr, /^UNSIGNED private-native metadata; no authentication or activation\.\n$/);
  assert.equal(parseServiceStatusNativeManifest(result.stdout).artifacts[1].sha256, hash(hostBytes));
});

test('CLI refuses arguments, acquisition/cleanup/output failure with no replacement stdout and bounded stderr', linuxOnly, async (t) => {
  for (const options of [{ noHost: true }, { faults: { secondOpen: true } }, { faults: { closeAll: true } }, { outputFault: true }]) {
    const f = await installed(t, options);
    const result = await child(f.script);
    assert.equal(result.code, 1); assert.equal(result.signal, null);
    assert.equal(result.stdout.length, 0);
    assert.ok(Buffer.byteLength(result.stderr) <= 160);
    assert.equal(/sensitive|never-disclose|Error:/.test(result.stderr), false);
  }
  const f = await installed(t);
  for (const args of [['--sign'], ['--output', 'out.json'], ['--arch', 'x64'], ['--policy', 'other'], ['--help']]) {
    const result = await child(f.script, args);
    assert.equal(result.code, 1); assert.equal(result.stdout.length, 0);
    assert.equal(result.stderr, 'PRIVATE_NATIVE_METADATA_FAILED\n');
  }
});
