import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import fsPromises, { copyFile, link, mkdir, mkdtemp, readFile, realpath, rename, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, sep } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { crc32 } from 'node:zlib';
import { capabilities, capabilitySignatures, contractRevision } from '../../native-control/src/capabilities.js';
import { admitPortable as productionAdmitPortable } from '../portable-admission.mjs';

// Only inert files and ephemeral fixture-only signatures are staged. The exact
// verifier sources are copied into an isolated installation with its own pins;
// there is no production verifier override, extraction, image load or network.
const SOURCE = '3eeeee19ce7a20fe5a20056b887ceb4721035578';
const LOCK_SHA256 = '3'.repeat(64);
const NATIVE_ROOT = 'node_modules/@gjc-remote/native-control';
const NATIVE = Object.freeze({
  package: `${NATIVE_ROOT}/package.json`,
  addon: `${NATIVE_ROOT}/build/Release/native_control.node`,
  manifest: `${NATIVE_ROOT}/build/Release/native-control.manifest.json`,
  signature: `${NATIVE_ROOT}/build/Release/native-control.manifest.json.sig`,
  trust: `${NATIVE_ROOT}/release-keys/trusted.json`,
});
const RUNTIME = 'runtime/bun.exe';
const SDK_ADDON = 'node_modules/@gajae-code/natives-win32-x64/native/pi_natives.win32-x64-baseline.node';
const PACKAGE_BYTES = readFileSync(new URL('../../native-control/package.json', import.meta.url));
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const jsonBytes = (value) => Buffer.from(`${JSON.stringify(value)}\n`, 'utf8');
const pathAt = (root, path) => join(root, ...path.split('/'));
const hasCode = (code) => (error) => error?.name === 'PortableAdmissionError' && error.code === `PORTABLE_ADMISSION_${code}`;

async function put(root, path, bytes) {
  const absolute = pathAt(root, path);
  await mkdir(dirname(absolute), { recursive: true });
  await writeFile(absolute, bytes);
}

function signingKey(keyId) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    entry: { keyId, algorithm: 'ed25519', publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() },
    signature: (bytes) => jsonBytes({ keyId, algorithm: 'ed25519', signature: sign(null, bytes, privateKey).toString('base64') }),
  };
}

// A small ordinary stored ZIP, built only to provide valid offline transport
// fixtures. Admission hashes the original ZIP; it never parses or unpacks it.
function storedZip(files) {
  const local = [];
  const central = [];
  let offset = 0;
  for (const [path, bytes] of files) {
    const name = Buffer.from(path, 'utf8');
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0x800, 6);
    header.writeUInt16LE(0x21, 12);
    header.writeUInt32LE(crc32(bytes), 14);
    header.writeUInt32LE(bytes.length, 18);
    header.writeUInt32LE(bytes.length, 22);
    header.writeUInt16LE(name.length, 26);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x800, 8);
    entry.writeUInt16LE(0x21, 14);
    entry.writeUInt32LE(crc32(bytes), 16);
    entry.writeUInt32LE(bytes.length, 20);
    entry.writeUInt32LE(bytes.length, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(offset, 42);
    local.push(header, name, bytes);
    central.push(entry, name);
    offset += header.length + name.length + bytes.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.size, 8);
  end.writeUInt16LE(files.size, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}

async function fixture(t, { role = 'bot', rotation = false } = {}) {
  const created = await mkdtemp(join(tmpdir(), 'gjc-portable-admission-'));
  const directory = await realpath(created);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const verifierRoot = join(directory, 'verifier');
  const verifierFiles = [
    'scripts/portable-admission.mjs',
    'shared/deployment-envelope.js', 'shared/foreground-package.js', 'shared/strict-json.js',
    'native-control/src/capabilities.js', 'native-control/src/foreground-native.js', 'native-control/src/native-provenance.js',
  ];
  for (const path of verifierFiles) {
    const target = pathAt(verifierRoot, path);
    await mkdir(dirname(target), { recursive: true });
    await copyFile(new URL(`../../${path}`, import.meta.url), target);
  }
  await put(verifierRoot, 'package.json', jsonBytes({ private: true, type: 'module' }));
  for (const name of ['deployment-envelope.js', 'foreground-package.js', 'strict-json.js']) {
    await put(verifierRoot, `node_modules/@gjc-remote/shared/${name}`, await readFile(new URL(`../../shared/${name}`, import.meta.url)));
  }
  await put(verifierRoot, 'node_modules/@gjc-remote/shared/package.json', jsonBytes({
    name: '@gjc-remote/shared', type: 'module', exports: { './strict-json': './strict-json.js', './*': './*' },
  }));
  const key = signingKey('fixture-only-primary');
  const keys = [key.entry];
  if (rotation) keys.push(signingKey('fixture-only-rotation').entry);
  const trust = { version: 1, keys };
  const trustBytes = jsonBytes(trust);
  await put(verifierRoot, 'native-control/release-keys/trusted.json', trustBytes);
  const { admitPortable } = await import(pathToFileURL(join(verifierRoot, 'scripts', 'portable-admission.mjs')).href);
  const root = join(directory, 'checkout');
  const addonBytes = Buffer.from('inert addon fixture; never loadable');
  const manifest = {
    contractVersion: 5, contractRevision, package: '@gjc-remote/native-control', version: '2.1.0',
    napi: 8, platform: 'win32', arch: 'x64', addon: 'native_control.node', sha256: digest(addonBytes),
    capabilities, capabilitySignatures,
  };
  const manifestBytes = jsonBytes(manifest);
  const files = new Map([
    [RUNTIME, Buffer.from('inert Bun runtime fixture; never executable')],
    [`${role}/src/${role}.js`, Buffer.from('throw new Error("checkout fixture must never be imported");\n')],
    [NATIVE.package, PACKAGE_BYTES], [NATIVE.addon, addonBytes], [NATIVE.manifest, manifestBytes],
    [NATIVE.signature, key.signature(manifestBytes)], [NATIVE.trust, trustBytes],
    ['shared/transport-fixture.txt', Buffer.from('ordinary inert transport data')], ['empty.txt', Buffer.alloc(0)],
  ]);
  if (role === 'daemon') files.set(SDK_ADDON, Buffer.from('inert SDK addon fixture; never loadable'));
  for (const [path, bytes] of files) await put(root, path, bytes);
  const value = {
    directory, verifierRoot, root, files, key, trust, manifest, admitPortable,
    input: {
      role, root, archive: join(directory, `${role}.zip`), receipt: join(directory, `${role}-receipt.json`),
      receiptSha256: '', source: SOURCE, lockSha256: LOCK_SHA256, bunSha256: digest(files.get(RUNTIME)),
    },
    metadata: { class: 'local-checkout-transport-only', role, source: SOURCE, lockSha256: LOCK_SHA256 },
    async saveReceipt(bytes = jsonBytes(this.metadata)) {
      await writeFile(this.input.receipt, bytes);
      this.input.receiptSha256 = digest(bytes);
    },
    async rebind() {
      const archiveBytes = storedZip(this.files);
      await writeFile(this.input.archive, archiveBytes);
      this.metadata.zipSha256 = digest(archiveBytes);
      this.metadata.count = this.files.size;
      this.metadata.inventory = Object.fromEntries([...this.files].map(([path, bytes]) => [path, [bytes.length, digest(bytes)]]));
      await this.saveReceipt();
    },
    async change(path, bytes) {
      await put(this.root, path, bytes);
      this.files.set(path, bytes);
      await this.rebind();
    },
  };
  await value.rebind();
  return value;
}

for (const role of ['bot', 'daemon']) {
  test(`${role}: authenticates a normal ZIP and the exact physical checkout without executing inputs`, async (t) => {
    const value = await fixture(t, { role });
    const load = t.mock.method(process, 'dlopen', () => assert.fail('admission must not load native images'));
    const receipt = await value.admitPortable(value.input);
    assert.equal(load.mock.callCount(), 0);
    assert.deepEqual(receipt, {
      role, root: value.root, runtime: pathAt(value.root, RUNTIME), archiveSha256: value.metadata.zipSha256, files: value.files.size,
    });
    assert.equal(Object.isFrozen(receipt), true);
    assert.throws(() => { receipt.files = 0; }, TypeError);
    assert.equal(value.files.has('bun.lock'), false);
    if (role === 'daemon') assert.equal(value.files.has(SDK_ADDON), true);
  });
}

test('the real verifier refuses fixture authority even with matching protected receipt and file hashes', async (t) => {
  const value = await fixture(t);
  const load = t.mock.method(process, 'dlopen', () => assert.fail('fixture authority must never load an image'));
  await assert.rejects(productionAdmitPortable(value.input), hasCode('NATIVE_INVALID'));
  assert.equal(load.mock.callCount(), 0);
});

test('captures own input data before asynchronous reads and refuses accessors or extra authority selectors', async (t) => {
  const value = await fixture(t);
  const input = { ...value.input };
  const pending = value.admitPortable(input);
  input.root = join(value.directory, 'not-the-checkout');
  input.role = 'daemon';
  input.source = 'a'.repeat(40);
  input.receiptSha256 = '0'.repeat(64);
  assert.equal((await pending).root, value.root);
  let invoked = false;
  const accessor = { ...value.input };
  Object.defineProperty(accessor, 'root', { enumerable: true, get() { invoked = true; throw new Error('must not run'); } });
  await assert.rejects(value.admitPortable(accessor), hasCode('INPUT_INVALID'));
  assert.equal(invoked, false);
  await assert.rejects(value.admitPortable({ ...value.input, trustedBytes: jsonBytes(value.trust) }), hasCode('INPUT_INVALID'));
  const source = { toString() { invoked = true; throw new Error('must not coerce'); } };
  await assert.rejects(value.admitPortable({ ...value.input, source }), hasCode('INPUT_INVALID'));
  assert.equal(invoked, false);
});

test('requires exactly bot/daemon, a lowercase source ID and full independent SHA-256 values', async (t) => {
  const value = await fixture(t);
  for (const [key, replacement] of [
    ['role', 'client'], ['role', 'BOT'], ['role', ''], ['source', SOURCE.toUpperCase()], ['source', SOURCE.slice(0, 7)],
    ['source', { commit: SOURCE }], ['receiptSha256', undefined], ['receiptSha256', '0'.repeat(63)],
    ['receiptSha256', 'A'.repeat(64)], ['lockSha256', 'sha256:abc'], ['bunSha256', ''],
  ]) {
    await assert.rejects(value.admitPortable({ ...value.input, [key]: replacement }), hasCode('INPUT_INVALID'), key);
  }
  const missing = { ...value.input };
  delete missing.receiptSha256;
  await assert.rejects(value.admitPortable(missing), hasCode('INPUT_INVALID'));
});

test('canonical local paths reject relative, traversal, UNC, device, stream and inside-checkout inputs', async (t) => {
  const value = await fixture(t);
  for (const path of [
    '', 'relative', ` ${value.root}`, `${value.root}${sep}`, `${value.root}${sep}..${sep}checkout`,
    '\\\\server\\share\\checkout', '\\\\?\\C:\\checkout', `${value.root}:stream`, join(value.directory, 'CON.txt'),
    join(value.directory, 'trailing.'), join(value.directory, 'space '),
    join(value.directory, '.cache', 'bot.zip:stream'), join(value.directory, '.cache', 'COM¹.txt'),
    join(value.directory, '.cache', 'CONIN$'), join(value.directory, '.cache', 'trailing.'),
    join(value.directory, '.cache', 'space '), join(value.directory, '.cache', 'invalid?.zip'),
    join(value.directory, '.cache', 'a'.repeat(256)),
    `${join(value.directory, '.cache', 'a')}${sep === '\\' ? '/' : '\\'}b`,
  ]) {
    await assert.rejects(value.admitPortable({ ...value.input, root: path }), hasCode('PATH_INVALID'), path);
  }
  await assert.rejects(value.admitPortable({ ...value.input, archive: join(value.root, 'archive.zip') }), hasCode('PATH_INVALID'));
  await assert.rejects(value.admitPortable({ ...value.input, receipt: join(value.root, 'receipt.json') }), hasCode('PATH_INVALID'));
  await assert.rejects(value.admitPortable({ ...value.input, archive: value.input.receipt }), hasCode('PATH_INVALID'));
});

test('external storage locations do not inherit bundle-only member reservations', async (t) => {
  const value = await fixture(t);
  const storage = join(value.directory, '.cache');
  await mkdir(storage);
  const input = { ...value.input, root: join(storage, 'checkout'), archive: join(storage, 'bot.zip'),
    receipt: join(value.directory, 'bundle-files.json') };
  for (const key of ['root', 'archive', 'receipt']) await rename(value.input[key], input[key]);
  const admitted = await value.admitPortable(input);
  assert.equal(admitted.root, input.root);
  assert.equal(admitted.archiveSha256, value.metadata.zipSha256);
  assert.equal(admitted.files, value.files.size);
  await assert.rejects(value.admitPortable({ ...input, archive: join(input.root, 'bundle-files.json') }), hasCode('PATH_INVALID'));
  await assert.rejects(value.admitPortable({ ...input, receiptSha256: '0'.repeat(64) }), hasCode('HASH_INVALID'));
});

test('authenticates original receipt bytes before parsing and original ZIP bytes before tree admission', async (t) => {
  const value = await fixture(t);
  await assert.rejects(value.admitPortable({ ...value.input, receiptSha256: '0'.repeat(64) }), hasCode('HASH_INVALID'));
  await writeFile(value.input.receipt, Buffer.from('{invalid unauthenticated receipt'));
  await assert.rejects(value.admitPortable(value.input), hasCode('HASH_INVALID'));
  await value.saveReceipt();
  const zip = await readFile(value.input.archive);
  zip[zip.length - 1] ^= 1;
  await writeFile(value.input.archive, zip);
  await assert.rejects(value.admitPortable(value.input), hasCode('HASH_INVALID'));
  await value.rebind();
  await assert.rejects(value.admitPortable({ ...value.input, bunSha256: '0'.repeat(64) }), hasCode('HASH_INVALID'));
  await assert.rejects(value.admitPortable({ ...value.input, lockSha256: '0'.repeat(64) }), hasCode('RECEIPT_INVALID'));
  await assert.rejects(value.admitPortable({ ...value.input, source: 'a'.repeat(40) }), hasCode('RECEIPT_INVALID'));
});

test('receipt schema and role are exact rather than permissive metadata hints', async (t) => {
  const value = await fixture(t);
  const original = structuredClone(value.metadata);
  for (const mutate of [
    (record) => { record.class = 'foreground-package-manifest'; },
    (record) => { record.role = 'daemon'; },
    (record) => { record.source = { commit: SOURCE }; },
    (record) => { record.lockSha256 = '0'.repeat(64); },
    (record) => { record.zipSha256 = 'A'.repeat(64); },
    (record) => { record.count += 1; },
    (record) => { record.count = 0; },
    (record) => { record.count = 100_001; },
    (record) => { record.inventory = []; },
    (record) => { record.extra = true; },
    (record) => { delete record.source; },
  ]) {
    value.metadata = structuredClone(original);
    mutate(value.metadata);
    await value.saveReceipt();
    await assert.rejects(value.admitPortable(value.input), hasCode('RECEIPT_INVALID'));
  }
});

test('strict receipt parsing rejects duplicate fields, duplicate paths, BOM, invalid UTF-8 and trailing input', async (t) => {
  const value = await fixture(t);
  const text = jsonBytes(value.metadata).toString('utf8');
  const duplicatePath = text.replace('"empty.txt":[', '"empty.txt":[0,"' + digest(Buffer.alloc(0)) + '"],"empty.txt":[');
  for (const bytes of [
    Buffer.from(text.replace('{', '{"class":"local-checkout-transport-only",')),
    Buffer.from(duplicatePath), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text)]),
    Buffer.from([0xff]), Buffer.from(`${text}{}`),
    Buffer.from(text.replace(`"count":${value.metadata.count}`, `"count":${value.metadata.count}.0`)),
    Buffer.from('{"nested":'.repeat(9) + '0' + '}'.repeat(9)), Buffer.alloc(0),
  ]) {
    await value.saveReceipt(bytes);
    await assert.rejects(value.admitPortable(value.input), hasCode('RECEIPT_INVALID'));
  }
});

test('inventory tuples require exact nonnegative safe byte counts and lowercase SHA-256', async (t) => {
  const value = await fixture(t);
  for (const tuple of [[0], [0, '0'.repeat(64), true], { size: 0, sha256: '0'.repeat(64) }, [-1, '0'.repeat(64)],
    [0.5, '0'.repeat(64)], [Number.MAX_SAFE_INTEGER + 1, '0'.repeat(64)], [0, 'A'.repeat(64)], [0, null]]) {
    value.metadata.inventory['empty.txt'] = tuple;
    await value.saveReceipt();
    await assert.rejects(value.admitPortable(value.input), hasCode('RECEIPT_INVALID'));
  }
  await value.rebind();
  const negativeZero = jsonBytes(value.metadata).toString('utf8').replace('"empty.txt":[0,', '"empty.txt":[-0,');
  await value.saveReceipt(Buffer.from(negativeZero));
  await assert.rejects(value.admitPortable(value.input), hasCode('RECEIPT_INVALID'));
});

test('Windows inventory paths reject aliases, unsafe components and tree-prefix collisions without touching them', async (t) => {
  const value = await fixture(t);
  const original = structuredClone(value.metadata);
  const cases = [
    ['../outside'], ['./file'], ['/absolute'], ['C:/absolute'], ['a\\b'], ['a//b'], ['a/../b'], ['a/./b'],
    ['a:stream'], ['a/CON.txt'], ['a/COM¹.txt'], ['a/CONIN$'], ['a/LPT²'], ['a/trailing.'], ['a/space '],
    ['a/invalid?.js'], ['a/.git/config'], ['a/.env'], ['a/line\nfeed'], ['a/\ud800'],
    ['a/.cache/payload'], ['a/.gjc/state'], ['a/.gjc-remote-session/state'],
    ['bundle-files.json'], ['BUNDLE-FILES.JSON'], ['bundle-files.json/nested'],
    ['a'.repeat(256)], ['a/'.repeat(64) + 'b'], ['a'.repeat(4097)],
    ['a', 'a/b'], ['A/x', 'a/y'], ['I/x', 'ı/y'], ['file', 'FILE'],
  ];
  for (const paths of cases) {
    value.metadata = structuredClone(original);
    for (const path of paths) value.metadata.inventory[path] = [0, digest(Buffer.alloc(0))];
    value.metadata.count = Object.keys(value.metadata.inventory).length;
    await value.saveReceipt();
    await assert.rejects(value.admitPortable(value.input), (error) =>
      hasCode('PATH_INVALID')(error) || hasCode('RECEIPT_INVALID')(error), paths.join(', '));
  }
});

test('valid 255-character components and 64-segment paths remain literal inventory members', async (t) => {
  const value = await fixture(t);
  await value.change('a'.repeat(255), Buffer.from('bounded component'));
  await value.change('d/'.repeat(63) + 'f', Buffer.alloc(0));
  assert.equal((await value.admitPortable(value.input)).files, value.files.size);
});

test('role entrypoint, runtime and every approved native file are mandatory nonempty inventory entries', async (t) => {
  const value = await fixture(t);
  const original = structuredClone(value.metadata);
  for (const path of [RUNTIME, 'bot/src/bot.js', ...Object.values(NATIVE)]) {
    for (const empty of [false, true]) {
      value.metadata = structuredClone(original);
      if (empty) value.metadata.inventory[path] = [0, digest(Buffer.alloc(0))];
      else delete value.metadata.inventory[path];
      value.metadata.count = Object.keys(value.metadata.inventory).length;
      await value.saveReceipt();
      await assert.rejects(value.admitPortable(value.input), hasCode('RECEIPT_INVALID'), path);
    }
  }
});

test('alternate native roots, native addon locations and any local-dev.json cannot be authenticated into admission', async (t) => {
  const value = await fixture(t);
  const original = structuredClone(value.metadata);
  for (const path of [
    'resources/native-control/package.json', 'native-control/package.json',
    'bot/node_modules/@gjc-remote/native-control/package.json', 'node_modules/@gjc-remote/Native-Control/package.json',
    'node_modules/@gjc-remote/natıve-control/package.json',
    'elsewhere/native_control.node', 'elsewhere/NATIVE_CONTROL.NODE', 'elsewhere/natıve_control.node',
    `${NATIVE_ROOT}/release-keys/local-dev.json`, 'other/LOCAL-DEV.JSON', 'other/local-dev.jſon',
  ]) {
    value.metadata = structuredClone(original);
    value.metadata.inventory[path] = [1, digest(Buffer.from('x'))];
    value.metadata.count += 1;
    await value.saveReceipt();
    await assert.rejects(value.admitPortable(value.input), hasCode('NATIVE_PATH_INVALID'), path);
  }
});

test('receipt, archive, native metadata, individual files and total claimed tree bytes have finite pre-read bounds', async (t) => {
  for (const [path, size] of [
    [RUNTIME, 1024 * 1024 * 1024 + 1], [NATIVE.addon, 256 * 1024 * 1024 + 1],
    [NATIVE.package, 1024 * 1024 + 1], [NATIVE.manifest, 1024 * 1024 + 1],
    [NATIVE.signature, 16 * 1024 + 1], [NATIVE.trust, 64 * 1024 + 1], ['empty.txt', 2 * 1024 * 1024 * 1024 + 1],
  ]) {
    await t.test(path, async (child) => {
      const value = await fixture(child);
      value.metadata.inventory[path][0] = size;
      await value.saveReceipt();
      await assert.rejects(value.admitPortable(value.input), hasCode('LIMIT_EXCEEDED'));
    });
  }
  const total = await fixture(t);
  total.metadata.inventory['empty.txt'][0] = 1024 * 1024 * 1024;
  total.metadata.inventory['shared/transport-fixture.txt'][0] = 1024 * 1024 * 1024;
  await total.saveReceipt();
  await assert.rejects(total.admitPortable(total.input), hasCode('LIMIT_EXCEEDED'));
  for (const [key, maximum] of [['receipt', 32 * 1024 * 1024], ['archive', 1024 * 1024 * 1024]]) {
    const value = await fixture(t);
    await truncate(value.input[key], maximum + 1);
    await assert.rejects(value.admitPortable(value.input), hasCode('FILE_INVALID'));
  }
  const emptyArchive = await fixture(t);
  await writeFile(emptyArchive.input.archive, Buffer.alloc(0));
  emptyArchive.metadata.zipSha256 = digest(Buffer.alloc(0));
  await emptyArchive.saveReceipt();
  await assert.rejects(emptyArchive.admitPortable(emptyArchive.input), hasCode('FILE_INVALID'));
});

test('physical tree admission rejects extra files, empty directories, missing members, type changes, size and hash changes', async (t) => {
  const mutations = [
    ['TREE_INVALID', (value) => put(value.root, 'unlisted.txt', Buffer.from('inert unlisted file'))],
    ['TREE_INVALID', (value) => mkdir(join(value.root, 'unlisted-empty-directory'))],
    ['TREE_INVALID', (value) => rm(pathAt(value.root, 'empty.txt'))],
    ['TREE_INVALID', async (value) => { await rm(pathAt(value.root, RUNTIME)); await mkdir(pathAt(value.root, RUNTIME)); }],
    ['FILE_INVALID', (value) => truncate(pathAt(value.root, RUNTIME), 1)],
    ['HASH_INVALID', async (value) => {
      const bytes = Buffer.from(value.files.get(RUNTIME)); bytes[0] ^= 1; await writeFile(pathAt(value.root, RUNTIME), bytes);
    }],
  ];
  for (const [index, [code, mutate]] of mutations.entries()) {
    await t.test(`physical mutation ${index}`, async (child) => {
      const value = await fixture(child);
      await mutate(value);
      await assert.rejects(value.admitPortable(value.input), hasCode(code));
    });
  }
});

test('receipts, archives and checkout members must be single-link regular physical files', async (t) => {
  for (const select of [(value) => value.input.receipt, (value) => value.input.archive, (value) => pathAt(value.root, NATIVE.addon)]) {
    const value = await fixture(t);
    await link(select(value), join(value.directory, 'extra-hardlink'));
    await assert.rejects(value.admitPortable(value.input), hasCode('FILE_INVALID'));
  }
  for (const key of ['receipt', 'archive']) {
    const value = await fixture(t);
    await rm(value.input[key]);
    await mkdir(value.input[key]);
    await assert.rejects(value.admitPortable(value.input), hasCode('FILE_INVALID'));
  }
});

test('missing physical native resources cannot be replaced by an inventory claim', async (t) => {
  for (const path of Object.values(NATIVE)) {
    const value = await fixture(t);
    await rm(pathAt(value.root, path));
    await assert.rejects(value.admitPortable(value.input), hasCode('TREE_INVALID'), path);
  }
});

test('filesystem failures expose only an admission error code, not local input paths or parser detail', async (t) => {
  const value = await fixture(t);
  await rm(value.input.archive);
  await assert.rejects(value.admitPortable(value.input), (error) => {
    assert.equal(error.name, 'PortableAdmissionError');
    assert.equal(error.message, 'PORTABLE_ADMISSION_FILE_INVALID');
    assert.equal(error.code, error.message);
    assert.equal('path' in error || 'cause' in error, false);
    return true;
  });
});

test('directory junctions or symbolic links cannot redirect the checkout, ancestors or native package root', async (t) => {
  const type = process.platform === 'win32' ? 'junction' : 'dir';
  const rootLink = await fixture(t);
  const movedRoot = join(rootLink.directory, 'moved-checkout');
  await rename(rootLink.root, movedRoot);
  await symlink(movedRoot, rootLink.root, type);
  await assert.rejects(rootLink.admitPortable(rootLink.input), hasCode('FILE_INVALID'));
  const ancestor = await fixture(t);
  const alias = join(ancestor.directory, 'alias');
  await symlink(ancestor.directory, alias, type);
  await assert.rejects(ancestor.admitPortable({ ...ancestor.input, root: join(alias, 'checkout') }), hasCode('FILE_INVALID'));
  const native = await fixture(t);
  const movedNative = join(native.directory, 'moved-native');
  await rename(pathAt(native.root, NATIVE_ROOT), movedNative);
  await symlink(movedNative, pathAt(native.root, NATIVE_ROOT), type);
  await assert.rejects(native.admitPortable(native.input), hasCode('TREE_INVALID'));
});

test('valid transport hashes cannot substitute changed addon, signed bytes, signature, target, contract or package', async (t) => {
  const mutations = [
    async (value) => {
      const bytes = Buffer.from(value.files.get(NATIVE.addon)); bytes[0] ^= 1; await value.change(NATIVE.addon, bytes);
    },
    (value) => value.change(NATIVE.manifest, Buffer.concat([value.files.get(NATIVE.manifest), Buffer.from(' ')])),
    async (value) => {
      const sidecar = JSON.parse(value.files.get(NATIVE.signature));
      const signature = Buffer.from(sidecar.signature, 'base64'); signature[0] ^= 1;
      sidecar.signature = signature.toString('base64'); await value.change(NATIVE.signature, jsonBytes(sidecar));
    },
    async (value) => {
      const sidecar = JSON.parse(value.files.get(NATIVE.signature)); sidecar.extra = true;
      await value.change(NATIVE.signature, jsonBytes(sidecar));
    },
    async (value) => {
      const manifest = { ...value.manifest, platform: 'linux' };
      const bytes = jsonBytes(manifest); await value.change(NATIVE.manifest, bytes);
      await value.change(NATIVE.signature, value.key.signature(bytes));
    },
    async (value) => {
      const bytes = jsonBytes({ ...value.manifest, contractRevision: contractRevision + 1 });
      await value.change(NATIVE.manifest, bytes); await value.change(NATIVE.signature, value.key.signature(bytes));
    },
    async (value) => {
      const packageJson = JSON.parse(PACKAGE_BYTES); packageJson.version = '99.0.0';
      await value.change(NATIVE.package, jsonBytes(packageJson));
    },
    (value) => value.change(NATIVE.signature, signingKey('fixture-only-unpinned').signature(value.files.get(NATIVE.manifest))),
  ];
  for (const [index, mutate] of mutations.entries()) {
    await t.test(`native mutation ${index}`, async (child) => {
      const value = await fixture(child);
      await mutate(value);
      await assert.rejects(value.admitPortable(value.input), hasCode('NATIVE_INVALID'));
    });
  }
});

test('complete physical production trust must equal repo pins, including unused rotation keys', async (t) => {
  const mutations = [
    (trust) => { trust.keys.pop(); },
    (trust) => { trust.keys.push(signingKey('fixture-only-extra').entry); },
    (trust) => { trust.keys[1] = signingKey('fixture-only-rotation').entry; },
    (trust) => { trust.keys = []; },
    (trust) => { trust.keys.push({ ...trust.keys[0] }); },
    (trust) => { trust.keys[0].extra = true; },
  ];
  for (const [index, mutate] of mutations.entries()) {
    await t.test(`trust mutation ${index}`, async (child) => {
      const value = await fixture(child, { rotation: true });
      const trust = structuredClone(value.trust); mutate(trust);
      await value.change(NATIVE.trust, jsonBytes(trust));
      await assert.rejects(value.admitPortable(value.input), hasCode('NATIVE_INVALID'));
    });
  }
  const reordered = await fixture(t, { rotation: true });
  const trust = structuredClone(reordered.trust); trust.keys.reverse();
  await reordered.change(NATIVE.trust, Buffer.from(JSON.stringify(trust, null, 2)));
  assert.equal((await reordered.admitPortable(reordered.input)).files, reordered.files.size);
});

test('substituting an adjacent signing authority and its valid signature does not replace repo pins', async (t) => {
  const value = await fixture(t);
  const replacement = signingKey(value.key.entry.keyId);
  await value.change(NATIVE.trust, jsonBytes({ version: 1, keys: [replacement.entry] }));
  await value.change(NATIVE.signature, replacement.signature(value.files.get(NATIVE.manifest)));
  await assert.rejects(value.admitPortable(value.input), hasCode('NATIVE_INVALID'));
});

test('invalid or unavailable verifier-repository trust cannot fall back to adjacent trust', async (t) => {
  const invalid = await fixture(t);
  await writeFile(join(invalid.verifierRoot, 'native-control', 'release-keys', 'trusted.json'), jsonBytes({ version: 1, keys: [] }));
  await assert.rejects(invalid.admitPortable(invalid.input), hasCode('NATIVE_INVALID'));
  const missing = await fixture(t);
  await rm(join(missing.verifierRoot, 'native-control', 'release-keys', 'trusted.json'));
  await assert.rejects(missing.admitPortable(missing.input), hasCode('FILE_INVALID'));
});

test('post-read mutation of the authenticated receipt or an already-hashed member is detected before returning', async (t) => {
  for (const select of [(value) => value.input.receipt, (value) => pathAt(value.root, 'shared/transport-fixture.txt')]) {
    const value = await fixture(t);
    const originalOpen = fsPromises.open;
    let changed = false;
    fsPromises.open = async function (path, ...args) {
      if (!changed && path === join(value.verifierRoot, 'native-control', 'release-keys', 'trusted.json')) {
        changed = true;
        const target = select(value);
        const bytes = await readFile(target);
        await writeFile(target, Buffer.concat([bytes, Buffer.from(' ')]));
      }
      return originalOpen.call(this, path, ...args);
    };
    syncBuiltinESMExports();
    try {
      await assert.rejects(value.admitPortable(value.input), hasCode('TREE_INVALID'));
      assert.equal(changed, true);
    } finally {
      fsPromises.open = originalOpen;
      syncBuiltinESMExports();
    }
  }
});
