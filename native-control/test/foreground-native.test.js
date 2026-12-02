import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import fs, { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path, { dirname, join } from 'node:path';
import test from 'node:test';
import { compileFunction } from 'node:vm';
import {
  FOREGROUND_EXTERNAL_PREREQUISITES,
  FOREGROUND_INVENTORY_PATH,
  FOREGROUND_MANIFEST_PATH,
  FOREGROUND_NATIVE_PATHS,
  buildForegroundDescriptor,
  buildForegroundInventory,
  buildForegroundManifest,
  buildForegroundNativePins,
  foregroundDescriptorBytes,
  foregroundInventoryBytes,
  foregroundManifestBytes,
  verifyForegroundPackageFiles,
} from '@gjc-remote/shared/foreground-package.js';
import * as strictJson from '@gjc-remote/shared/strict-json';
import {
  admitForegroundNative,
  loadForegroundVerifiedAddon,
  sameFacts,
  verifyForegroundNativeBytes,
} from '../src/foreground-native.js';
import { capabilities, capabilitySignatures, contractRevision } from '../src/capabilities.js';
import * as nativeProvenance from '../src/native-provenance.js';

// These tests sign metadata over inert bytes with ephemeral test-only keys.
// No replacement executable, DLL, addon or packaged JS is ever executed.
const packageBytes = readFileSync(new URL('../package.json', import.meta.url));
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const jsonBytes = (value) => Buffer.from(JSON.stringify(value), 'utf8');
const clone = (value) => JSON.parse(JSON.stringify(value));
const foregroundSourceUrl = new URL('../src/foreground-native.js', import.meta.url);

// Evaluate only the checkout source in an isolated lexical scope. The require
// boundary is always modeled, with no production injection seam or image load.
function isolatedForegroundModule({
  moduleUrl = foregroundSourceUrl.href,
  runtime = { platform: 'win32', arch: 'x64', versions: {}, execPath: 'C:\\runtime\\node.exe' },
  bunMain,
  buildSelection,
  descriptor,
  receipt,
  fsBindings = {},
  load = () => assert.fail('unexpected modeled native load'),
} = {}) {
  const imports = {
    'node:buffer': { Buffer },
    'node:crypto': { createPublicKey },
    'node:fs': { ...fs, ...fsBindings },
    'node:module': { createRequire: () => load },
    'node:path': path,
    '@gjc-remote/shared/foreground-package.js': {
      FOREGROUND_EXTERNAL_PREREQUISITES,
      FOREGROUND_NATIVE_PATHS,
      buildForegroundNativePins,
      foregroundDescriptorBytes,
      verifyForegroundPackage: async () => receipt,
    },
    '@gjc-remote/shared/strict-json': strictJson,
    './capabilities.js': { capabilities, contractRevision },
    './native-provenance.js': nativeProvenance,
  };
  const source = readFileSync(foregroundSourceUrl, 'utf8')
    .replace(/^import \{([\s\S]*?)\} from '([^']+)';/gm, (_match, bindings, name) => {
      assert.ok(Object.hasOwn(imports, name), `unmodeled import: ${name}`);
      return `const {${bindings}} = imports[${JSON.stringify(name)}];`;
    })
    .replaceAll('import.meta.url', 'moduleUrl')
    .replace(/^export /gm, '');
  return compileFunction(`'use strict';\n${source}\nreturn {
    admitForegroundNative, isForegroundNativeInvocation, loadForegroundVerifiedAddon,
  };`, ['imports', 'moduleUrl', 'process', 'Bun', '__GJC_FOREGROUND_BUILD__', '__GJC_FOREGROUND_DESCRIPTOR__'])(
    imports, moduleUrl, runtime, bunMain === undefined ? undefined : { main: bunMain }, buildSelection, descriptor,
  );
}

test('packaged loader snapshot: ChangeTime alone is not an authenticated mapping transition', () => {
  const before = { dev: 1n, ino: 2n, mode: 3n, size: 4n, nlink: 1n, mtimeNs: 50n, ctimeNs: 60n };
  assert.equal(sameFacts(before, { ...before }), true);
  assert.equal(sameFacts(before, { ...before, ctimeNs: 61n }), false);
  for (const field of ['dev', 'ino', 'mode', 'size', 'nlink', 'mtimeNs']) {
    assert.equal(sameFacts(before, { ...before, [field]: before[field] + 1n }), false, field);
  }
});

function signingKey(keyId, algorithm = 'ed25519') {
  const pair = algorithm === 'ed25519'
    ? generateKeyPairSync('ed25519')
    : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    entry: { keyId, algorithm, publicKeyPem: pair.publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    signature: (bytes) => jsonBytes({
      keyId,
      algorithm,
      signature: sign(algorithm === 'ed25519' ? null : 'sha256', bytes, pair.privateKey).toString('base64'),
    }),
  };
}

function fixture({ algorithm = 'ed25519', additionalKey = false } = {}) {
  const key = signingKey('fixture-primary', algorithm);
  const keys = [key.entry];
  if (additionalKey) keys.push(signingKey('fixture-rotation').entry);
  const trustedBytes = jsonBytes({ version: 1, keys });
  const addonBytes = Buffer.from('inert native-control image fixture; never loadable');
  const manifest = {
    contractVersion: 5,
    contractRevision,
    package: '@gjc-remote/native-control',
    version: '2.1.0',
    napi: 8,
    platform: 'win32',
    arch: 'x64',
    addon: 'native_control.node',
    sha256: digest(addonBytes),
    capabilities,
    capabilitySignatures,
  };
  const manifestBytes = jsonBytes(manifest);
  return {
    key,
    manifest,
    input: {
      nativeDescriptor: {
        packageName: '@gjc-remote/native-control',
        packageVersion: '2.1.0',
        napiVersion: 8,
        contractVersion: 5,
        contractRevision,
        keys: buildForegroundNativePins(trustedBytes),
      },
      manifestBytes,
      signatureBytes: key.signature(manifestBytes),
      packageBytes,
      trustedBytes,
      addonBytes,
    },
  };
}

function changedInput(original) {
  return Object.fromEntries(Object.entries(original).map(([name, value]) => [
    name, Buffer.isBuffer(value) ? Buffer.from(value) : clone(value),
  ]));
}

function assertRefusal(action, operation = 'verify_foreground_native_bytes') {
  assert.throws(action, (error) => {
    assert.equal(error.code, 'ERR_NATIVE_CONTROL_REFUSED');
    assert.equal(error.operation, operation);
    assert.equal(error.reason, 'foreground-native-addon-unverified');
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, false);
    assert.equal('path' in error || 'cause' in error, false);
    assert.equal(error.message, `${operation} refused: foreground native verification failed`);
    return true;
  });
}

function withoutNativeLoading(action) {
  const previous = process.dlopen;
  let imageLoads = 0;
  let result;
  process.dlopen = () => { imageLoads += 1; assert.fail('data-only verification must not load an image'); };
  try { result = action(); } finally { process.dlopen = previous; }
  assert.equal(imageLoads, 0, 'data-only verification attempted to load an image');
  return result;
}

test('the no-load guard detects an attempted load even when its error is swallowed', () => {
  const previous = process.dlopen;
  assert.throws(() => withoutNativeLoading(() => {
    try { process.dlopen(); } catch { /* Model the verifier sanitizing an exception. */ }
  }), /data-only verification attempted to load an image/);
  assert.equal(process.dlopen, previous);
});

test('physical $bunfs directories stay in checkout mode under Node and stock Bun', () => {
  for (const moduleUrl of [
    'file:///C:/$bunfs/bot/native-control/src/foreground-native.js',
    'file:///C:/QA/$bunfs/bot/native-control/src/foreground-native.js',
    'file:///C:/QA/%24bunfs/bot/native-control/src/foreground-native.js',
    'file:///opt/QA/$bunfs/bot/native-control/src/foreground-native.js',
  ]) {
    for (const bunMain of [undefined, 'C:\\$bunfs\\bot\\src\\bot.js', 'C:\\QA\\$bunfs\\bot\\src\\bot.js', '/opt/QA/$bunfs/bot/src/bot.js']) {
      const native = isolatedForegroundModule({ moduleUrl, bunMain });
      assert.equal(native.isForegroundNativeInvocation(), false, `${moduleUrl}; ${bunMain}`);
    }
  }
});

test('rooted Bun virtual locations remain foreground-only without a build binding', () => {
  for (const selection of [
    { moduleUrl: 'file:///$bunfs/root/gjc-remote-bot.exe' },
    { moduleUrl: 'file:///%24bunfs/root/gjc-remote-bot.exe' },
    { moduleUrl: 'file:///B:/$bunfs/root/gjc-remote-bot.exe' },
    { bunMain: '/$bunfs/root/gjc-remote-bot.exe' },
    { bunMain: 'B:\\$bunfs\\root\\gjc-remote-bot.exe' },
    { bunMain: 'B:/$bunfs/root/gjc-remote-bot.exe' },
    { moduleUrl: 'file:///B:/%7EBUN/root/gjc-remote-bot.exe', bunMain: 'B:/~BUN/root/gjc-remote-bot.exe' },
    { moduleUrl: 'file:///B:/~BUN/root/gjc-remote-bot.exe', bunMain: 'B:/~BUN/root/gjc-remote-bot.exe' },
  ]) {
    const native = isolatedForegroundModule(selection);
    assert.equal(native.isForegroundNativeInvocation(), true, JSON.stringify(selection));
    withoutNativeLoading(() => assertRefusal(() => native.loadForegroundVerifiedAddon(), 'load_native_control'));
  }
});

test('build markers and reserved role EXE names never fall back to checkout loading', () => {
  for (const selection of [
    { buildSelection: true }, { buildSelection: false }, { buildSelection: null },
    { descriptor: null }, { descriptor: {} },
    ...['gjc-remote-bot.exe', 'gjc-remote-daemon.exe', 'GJC-REMOTE-BOT.EXE'].map((name) => ({
      runtime: { platform: 'win32', arch: 'x64', versions: {}, execPath: join('C:', 'QA', name) },
    })),
  ]) {
    const native = isolatedForegroundModule(selection);
    assert.equal(native.isForegroundNativeInvocation(), true, JSON.stringify(selection));
    withoutNativeLoading(() => assertRefusal(() => native.loadForegroundVerifiedAddon(), 'load_native_control'));
  }
});

for (const algorithm of ['ed25519', 'p256']) {
  test(`data verifier authenticates exact signed metadata and inert bytes with ${algorithm} pins`, () => {
    const { input } = fixture({ algorithm, additionalKey: true });
    const receipt = withoutNativeLoading(() => verifyForegroundNativeBytes(input));
    assert.equal(receipt.assurance, 'descriptor-bound-native-bytes-only');
    assert.equal(receipt.manifestSha256, digest(input.manifestBytes));
    assert.equal(receipt.addonSha256, digest(input.addonBytes));
    assert.equal(receipt.signingKeyId, 'fixture-primary');
    assert.equal(receipt.signingKeySpkiSha256, input.nativeDescriptor.keys[0].spkiSha256);
    assert.equal(receipt.signatureAlgorithm, algorithm);
    assert.equal(receipt.addonLoadVerification, 'required');
    assert.equal(receipt.addonExportVerification, 'required');
    assert.ok(Object.isFrozen(receipt));
    assert.ok(Object.isFrozen(receipt.externalPrerequisites));
    assert.ok(receipt.externalPrerequisites.some((value) => value.includes('before launch')));
    assert.ok(receipt.externalPrerequisites.some((value) => value.includes('ancestors')));
    input.addonBytes.fill(0);
    assert.notEqual(receipt.addonSha256, digest(input.addonBytes));
    assertRefusal(() => loadForegroundVerifiedAddon(receipt), 'load_native_control');
  });
}

test('changed addon bytes refuse even when the original manifest signature remains valid', () => {
  const { input } = fixture();
  input.addonBytes = Buffer.from('different inert image fixture');
  withoutNativeLoading(() => assertRefusal(() => verifyForegroundNativeBytes(input)));
});

test('an adjacent-only signing key cannot extend or replace embedded production pins', () => {
  const original = fixture();
  const adjacent = signingKey('adjacent-only');
  const trusted = JSON.parse(original.input.trustedBytes);
  for (const keys of [[...trusted.keys, adjacent.entry], [adjacent.entry]]) {
    const input = changedInput(original.input);
    input.trustedBytes = jsonBytes({ version: 1, keys });
    input.signatureBytes = adjacent.signature(input.manifestBytes);
    withoutNativeLoading(() => assertRefusal(() => verifyForegroundNativeBytes(input)));
  }
  const input = changedInput(original.input);
  input.signatureBytes = adjacent.signature(input.manifestBytes);
  assertRefusal(() => verifyForegroundNativeBytes(input));
});

test('the complete production pin set is mandatory, including unused rotation keys', () => {
  const { input: original } = fixture({ additionalKey: true });
  const input = changedInput(original);
  input.nativeDescriptor.keys.pop();
  assertRefusal(() => verifyForegroundNativeBytes(input));
  for (const trust of [
    { version: 1, keys: [] },
    { version: 1, keys: [JSON.parse(original.trustedBytes).keys[0]] },
    { ...JSON.parse(original.trustedBytes), extra: true },
  ]) {
    const changed = changedInput(original);
    changed.trustedBytes = jsonBytes(trust);
    assertRefusal(() => verifyForegroundNativeBytes(changed));
  }
});

test('strict parsing refuses duplicate fields, BOMs, invalid UTF-8 and signature extensions', () => {
  const original = fixture();
  const duplicateManifest = Buffer.concat([Buffer.from('{"platform":"win32",'), original.input.manifestBytes.subarray(1)]);
  const duplicatePackage = Buffer.concat([Buffer.from('{"name":"@gjc-remote/native-control",'), packageBytes.subarray(1)]);
  const cases = [
    ['manifestBytes', duplicateManifest],
    ['packageBytes', duplicatePackage],
    ['manifestBytes', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original.input.manifestBytes])],
    ['packageBytes', Buffer.from([0xff, 0xfe])],
    ['signatureBytes', jsonBytes({ ...JSON.parse(original.input.signatureBytes), extra: true })],
    ['signatureBytes', Buffer.concat([Buffer.from('{"keyId":"fixture-primary",'), original.input.signatureBytes.subarray(1)])],
    ['trustedBytes', Buffer.concat([Buffer.from('{"version":1,'), original.input.trustedBytes.subarray(1)])],
  ];
  for (const [field, bytes] of cases) {
    const input = changedInput(original.input);
    input[field] = bytes;
    if (field === 'manifestBytes') input.signatureBytes = original.key.signature(bytes);
    assertRefusal(() => verifyForegroundNativeBytes(input));
  }
});

test('noncanonical signatures and native contract drift refuse without image loading', () => {
  const original = fixture();
  const sidecar = JSON.parse(original.input.signatureBytes);
  for (const change of [
    { signature: `${sidecar.signature}\n` },
    { signature: sidecar.signature.replace(/=+$/, '') },
    { signature: Buffer.alloc(63).toString('base64') },
    { algorithm: 'p256' },
    { keyId: 'unreviewed-key' },
  ]) {
    const input = changedInput(original.input);
    input.signatureBytes = jsonBytes({ ...sidecar, ...change });
    assertRefusal(() => verifyForegroundNativeBytes(input));
  }
  for (const change of [
    { contractVersion: 4 }, { contractRevision: contractRevision + 1 }, { napi: 9 },
    { version: '1.0.0' }, { platform: 'linux' }, { arch: 'arm64' },
    { addon: '../native_control.node' }, { capabilities: [] },
    { capabilitySignatures: {} }, { extra: true },
  ]) {
    const input = changedInput(original.input);
    input.manifestBytes = jsonBytes({ ...original.manifest, ...change });
    input.signatureBytes = original.key.signature(input.manifestBytes);
    withoutNativeLoading(() => assertRefusal(() => verifyForegroundNativeBytes(input)));
  }
  const input = changedInput(original.input);
  input.packageBytes = jsonBytes({ ...JSON.parse(packageBytes), version: '1.0.0' });
  assertRefusal(() => verifyForegroundNativeBytes(input));
});

test('byte bounds accept exact metadata limits and refuse empty, oversized or non-byte inputs', () => {
  const original = fixture();
  const limits = { manifestBytes: 1024 * 1024, signatureBytes: 16 * 1024, packageBytes: 1024 * 1024, trustedBytes: 64 * 1024 };
  for (const [field, maximum] of Object.entries(limits)) {
    const input = changedInput(original.input);
    input[field] = Buffer.concat([input[field], Buffer.alloc(maximum - input[field].length, 0x20)]);
    if (field === 'manifestBytes') input.signatureBytes = original.key.signature(input[field]);
    assert.equal(verifyForegroundNativeBytes(input).addonSha256, digest(input.addonBytes));
    input[field] = Buffer.concat([input[field], Buffer.from(' ')]);
    if (field === 'manifestBytes') input.signatureBytes = original.key.signature(input[field]);
    assertRefusal(() => verifyForegroundNativeBytes(input));
  }
  for (const field of [...Object.keys(limits), 'addonBytes']) {
    for (const value of [undefined, Buffer.alloc(0), new Uint8Array([1]), 'not bytes']) {
      const input = changedInput(original.input);
      input[field] = value;
      assertRefusal(() => verifyForegroundNativeBytes(input));
    }
  }
});

test('descriptor shape, key encoding and data-property requirements cannot widen trust', () => {
  const { input: original } = fixture();
  for (const change of [
    { packageVersion: '1.0.0' }, { napiVersion: 9 }, { contractVersion: 4 },
    { contractRevision: contractRevision + 1 }, { keys: [] }, { extra: true },
  ]) {
    const input = changedInput(original);
    Object.assign(input.nativeDescriptor, change);
    assertRefusal(() => verifyForegroundNativeBytes(input));
  }
  for (const change of [
    { publicKeySpkiDer: `${original.nativeDescriptor.keys[0].publicKeySpkiDer}\n` },
    { spkiSha256: '0'.repeat(64) }, { algorithm: 'p256' }, { extra: true },
  ]) {
    const input = changedInput(original);
    Object.assign(input.nativeDescriptor.keys[0], change);
    assertRefusal(() => verifyForegroundNativeBytes(input));
  }
  let reads = 0;
  const input = changedInput(original);
  Object.defineProperty(input.nativeDescriptor, 'keys', { enumerable: true, get() { reads += 1; return []; } });
  assertRefusal(() => verifyForegroundNativeBytes(input));
  assert.equal(reads, 0);
  assertRefusal(() => verifyForegroundNativeBytes({ ...original, packageRoot: 'C:\\untrusted' }));
});

test('a byte receipt, caller options and unbound checkout invocation do not authorize packaged loading', async () => {
  const { input } = fixture();
  const receipt = verifyForegroundNativeBytes(input);
  for (const args of [[], [undefined], [receipt], [{ packageRoot: 'C:\\untrusted' }]]) {
    withoutNativeLoading(() => assertRefusal(() => loadForegroundVerifiedAddon(...args), 'load_native_control'));
  }
  for (const args of [[], [undefined], [{ descriptor: input.nativeDescriptor }]]) {
    await assert.rejects(admitForegroundNative(...args), (error) => {
      assert.equal(error.code, 'ERR_NATIVE_CONTROL_REFUSED');
      assert.equal(error.operation, 'admit_foreground_native');
      assert.equal(error.writes, 0);
      return true;
    });
  }
});

async function stageInertPackage(t, nativeFixture) {
  const packageRoot = await realpath(await mkdtemp(join(tmpdir(), 'gjc-foreground-native-')));
  t.after(() => rm(packageRoot, { recursive: true, force: true }));
  const input = nativeFixture.input;
  const files = new Map([
    [FOREGROUND_NATIVE_PATHS.package, input.packageBytes],
    [FOREGROUND_NATIVE_PATHS.addon, input.addonBytes],
    [FOREGROUND_NATIVE_PATHS.manifest, input.manifestBytes],
    [FOREGROUND_NATIVE_PATHS.signature, input.signatureBytes],
    [FOREGROUND_NATIVE_PATHS.trust, input.trustedBytes],
  ]);
  const put = async (path, bytes) => {
    const absolute = join(packageRoot, ...path.split('/'));
    await mkdir(dirname(absolute), { recursive: true });
    await writeFile(absolute, bytes);
  };
  for (const [path, bytes] of files) await put(path, bytes);
  const inventory = buildForegroundInventory({
    role: 'bot',
    payloadEntries: [...files].map(([path, bytes]) => ({ path, size: bytes.length, sha256: digest(bytes), executablePolicy: 'forbidden' })),
  });
  const manifest = buildForegroundManifest({
    role: 'bot',
    buildId: 'inert-native-fixture',
    source: { commit: '1'.repeat(40), treeOid: '2'.repeat(40) },
    lock: { sha256: '3'.repeat(64) },
    compiler: { name: 'bun', version: '1.4.5', sha256: '4'.repeat(64) },
    native: input.nativeDescriptor,
    sdk: null,
  }, inventory);
  const descriptor = buildForegroundDescriptor(manifest, inventory);
  const executablePath = join(packageRoot, 'gjc-remote-bot.exe');
  await writeFile(executablePath, Buffer.from('inert EXE fixture; never executed'));
  await put(FOREGROUND_INVENTORY_PATH, foregroundInventoryBytes(inventory, { role: 'bot' }));
  await put(FOREGROUND_MANIFEST_PATH, foregroundManifestBytes(manifest, inventory));
  return { packageRoot, files, put, verify: () => verifyForegroundPackageFiles({ descriptor, packageRoot, executablePath }) };
}

test('payload integrity refuses each missing native resource and inert byte changes before native loading', async (t) => {
  const staged = await stageInertPackage(t, fixture());
  const previous = process.dlopen;
  let imageLoads = 0;
  process.dlopen = () => { imageLoads += 1; assert.fail('inert payload admission must never load an image'); };
  try {
    const receipt = await staged.verify();
    assert.equal(receipt.assurance, 'payload-integrity-only');
    for (const [relative, bytes] of staged.files) {
      await rm(join(staged.packageRoot, ...relative.split('/')));
      await assert.rejects(staged.verify());
      await staged.put(relative, bytes);
      await staged.put(relative, Buffer.from('changed inert resource; no executable payload'));
      await assert.rejects(staged.verify());
      await staged.put(relative, bytes);
    }
    await staged.put('libunwind.dll', Buffer.from('undeclared inert companion; not a DLL'));
    await assert.rejects(staged.verify());
  } finally {
    process.dlopen = previous;
  }
  assert.equal(imageLoads, 0);
});

for (const outcome of [
  'verified', 'load-error', 'changed-ctime', 'missing-export',
  'invalid-contract', 'contract-error', 'changed-final-ctime',
]) {
  test(`packaged loader retries preserve the ${outcome} verdict without loading an image`, async (t) => {
    const staged = await stageInertPackage(t, fixture());
    const receipt = await staged.verify();
    const addonPath = join(staged.packageRoot, ...FOREGROUND_NATIVE_PATHS.addon.split('/'));
    const addonDescriptors = new Set();
    let changed = false;
    let loadCalls = 0;
    let contractCalls = 0;
    let readCalls = 0;
    const factsAfterMapping = (facts, isAddon) => {
      // Only the modeled ChangeTime changes. No fixture file is replaced or
      // mutated, and both named/opened views observe the same stable new value.
      if (changed && isAddon) facts.ctimeNs += 1n;
      return facts;
    };
    const addon = Object.fromEntries(capabilities.map((name) => [name, () => assert.fail('inert native capability invoked')]));
    addon.native_control_contract = () => {
      contractCalls += 1;
      if (outcome === 'contract-error') throw new Error('modeled unreadable contract');
      if (outcome === 'invalid-contract') return {};
      if (outcome === 'changed-final-ctime') changed = true;
      return { contractVersion: 5, contractRevision, napi: 8, capabilities, capabilitySignatures };
    };
    if (outcome === 'missing-export') delete addon[capabilities[0]];
    const native = isolatedForegroundModule({
      bunMain: '/$bunfs/root/gjc-remote-bot.exe',
      buildSelection: true,
      descriptor: receipt.descriptor,
      receipt,
      runtime: { platform: 'win32', arch: 'x64', versions: { bun: '1.4.5' }, execPath: receipt.executablePath },
      fsBindings: {
        lstatSync: (path, options) => factsAfterMapping(fs.lstatSync(path, options), path === addonPath),
        openSync: (path, flags) => {
          const fd = fs.openSync(path, flags);
          if (path === addonPath) addonDescriptors.add(fd);
          return fd;
        },
        fstatSync: (fd, options) => factsAfterMapping(fs.fstatSync(fd, options), addonDescriptors.has(fd)),
        readSync: (...args) => { readCalls += 1; return fs.readSync(...args); },
        closeSync: (fd) => { addonDescriptors.delete(fd); fs.closeSync(fd); },
      },
      load: (path) => {
        loadCalls += 1;
        assert.equal(path, addonPath);
        if (outcome === 'load-error') throw new Error('modeled image-load failure');
        if (outcome === 'changed-ctime') changed = true;
        return addon;
      },
    });
    await native.admitForegroundNative();
    if (outcome === 'verified') {
      withoutNativeLoading(() => assert.equal(native.loadForegroundVerifiedAddon(), addon));
      const readsAfterFirst = readCalls;
      withoutNativeLoading(() => assert.equal(native.loadForegroundVerifiedAddon(), addon));
      assert.equal(loadCalls, 2);
      assert.equal(contractCalls, 2);
      assert.ok(readCalls > readsAfterFirst);
    } else {
      withoutNativeLoading(() => assertRefusal(() => native.loadForegroundVerifiedAddon(), 'load_native_control'));
      assert.equal(loadCalls, 1);
      assert.ok(readCalls > 0);
      if (outcome === 'changed-ctime') assert.equal(contractCalls, 0);
      if (outcome === 'changed-final-ctime') assert.equal(contractCalls, 1);
      const readsAfterFirst = readCalls;
      const contractsAfterFirst = contractCalls;
      // Re-awaiting an otherwise valid admission cannot clear a load refusal.
      await native.admitForegroundNative();
      withoutNativeLoading(() => assertRefusal(() => native.loadForegroundVerifiedAddon(), 'load_native_control'));
      assert.equal(loadCalls, 1);
      assert.equal(readCalls, readsAfterFirst);
      assert.equal(contractCalls, contractsAfterFirst);
    }
    assert.equal(addonDescriptors.size, 0);
  });
}
