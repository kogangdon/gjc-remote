import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { link, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { Header } from 'tar';
import {
  FOREGROUND_OFFLINE_LIMITS,
  admitForegroundOfflineInputs,
  startForegroundOfflineRegistry,
} from '../scripts/foreground-offline-input.mjs';

const SOURCE_COMMIT = 'd4fea98725882082b203f34f2cd9334a671cce0c';
const digest = (bytes, algorithm = 'sha256', encoding = 'hex') => createHash(algorithm).update(bytes).digest(encoding);
const hasCode = (code) => (error) => error?.name === 'ForegroundOfflineInputError' && error.code === `FOREGROUND_OFFLINE_${code}`;

function tarball(name, version, metadata) {
  const files = [
    ['package/package.json', Buffer.from(JSON.stringify({
      name, version, ...metadata,
      scripts: { install: 'node must-not-execute-offline-input.js' },
    }))],
    ['package/index.js', Buffer.from('throw new Error("offline input code must never execute");\n')],
  ];
  const blocks = [];
  for (const [path, bytes] of files) {
    const header = new Header({ path, size: bytes.length, type: 'File', mode: 0o644, mtime: new Date(0) });
    header.encode();
    blocks.push(header.block, bytes, Buffer.alloc((512 - bytes.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

async function fixture(t, { extraPackages = 0, tempRoot = tmpdir() } = {}) {
  // Qualify fixture-only temp aliases without normalizing admission's caller-supplied paths.
  const root = await realpath(await mkdtemp(join(tempRoot, 'foreground-offline-input-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const inputs = join(root, 'inputs');
  await mkdir(join(inputs, 'sha512'), { recursive: true });
  const sharedMetadata = {
    optionalDependencies: { 'fixture-win': '1.0.0', 'fixture-linux': '1.0.0' },
    peerDependencies: { 'fixture-missing-peer': '*' },
    optionalPeers: ['fixture-missing-peer'],
    bin: { 'fixture-shared': 'bin/fixture.js' },
  };
  const records = [
    { key: 'fixture', name: 'fixture', version: '1.0.0', metadata: {}, roles: ['bot'] },
    {
      key: '@scope/tool', name: '@scope/tool', version: '2.0.0', roles: ['daemon'],
      metadata: { dependencies: { fixture: '^2.0.0', 'fixture-shared': '1.0.0' } },
    },
    { key: '@scope/tool/fixture', name: 'fixture', version: '2.0.0', metadata: {}, roles: ['daemon'] },
    { key: 'fixture-shared', name: 'fixture-shared', version: '1.0.0', metadata: sharedMetadata, roles: ['bot', 'daemon'] },
    { key: 'fixture-win', name: 'fixture-win', version: '1.0.0', metadata: { os: 'win32', cpu: 'x64' }, roles: ['bot', 'daemon'] },
    { key: 'fixture-linux', name: 'fixture-linux', version: '1.0.0', metadata: { os: 'linux', cpu: 'x64' }, roles: [] },
    { key: 'fixture-dev', name: 'fixture-dev', version: '1.0.0', metadata: {}, roles: [] },
    { key: '@scope/tool/fixture-shared', aliasOf: 'fixture-shared' },
  ];
  for (let index = 0; index < extraPackages; index += 1) {
    records.push({ key: `fixture-extra-${index}`, name: `fixture-extra-${index}`, version: '1.0.0', metadata: {}, roles: ['bot'] });
  }
  const lock = {
    lockfileVersion: 1, configVersion: 0,
    workspaces: {
      '': { name: 'gjc-remote', devDependencies: { 'fixture-dev': '1.0.0' } },
      bot: {
        name: '@gjc-remote/bot', version: '1.0.0',
        dependencies: { '@gjc-remote/native-control': '*', '@gjc-remote/shared': '*', fixture: '^1.0.0' },
      },
      daemon: {
        name: '@gjc-remote/daemon', version: '1.0.0',
        dependencies: { '@gjc-remote/native-control': '*', '@gjc-remote/shared': '*', '@scope/tool': '2.0.0' },
      },
      'native-control': {
        name: '@gjc-remote/native-control', version: '1.0.0',
        dependencies: { 'fixture-shared': '1.0.0' }, devDependencies: { 'fixture-dev': '1.0.0' },
      },
      shared: { name: '@gjc-remote/shared', version: '1.0.0' },
    },
    packages: {
      '@gjc-remote/bot': ['@gjc-remote/bot@workspace:bot'],
      '@gjc-remote/daemon': ['@gjc-remote/daemon@workspace:daemon'],
      '@gjc-remote/native-control': ['@gjc-remote/native-control@workspace:native-control'],
      '@gjc-remote/shared': ['@gjc-remote/shared@workspace:shared'],
    },
  };
  const catalog = { format: 1, commit: SOURCE_COMMIT, lockSha256: '', target: 'win32-x64', packages: [] };
  const originalBytes = new Map();
  for (const record of records) {
    if (record.aliasOf) {
      lock.packages[record.key] = structuredClone(lock.packages[record.aliasOf]);
      continue;
    }
    const bytes = tarball(record.name, record.version, record.metadata);
    const integrity = `sha512-${digest(bytes, 'sha512', 'base64')}`;
    lock.packages[record.key] = [`${record.name}@${record.version}`, '', record.metadata, integrity];
    if (record.key.startsWith('fixture-extra-')) lock.workspaces.bot.dependencies[record.name] = '1.0.0';
    if (record.roles.length === 0) continue;
    const file = `sha512/${digest(bytes, 'sha512')}.tgz`;
    catalog.packages.push({ name: record.name, version: record.version, integrity, roles: record.roles, file, bytes: bytes.length });
    originalBytes.set(file, bytes);
    await writeFile(join(inputs, file), bytes);
  }
  const result = {
    root, inputs, catalogPath: join(inputs, 'catalog.json'), lock, catalog, originalBytes,
    async save() {
      this.lockBytes = Buffer.from(`${JSON.stringify(this.lock, null, 2)}\n`);
      this.catalog.lockSha256 = digest(this.lockBytes);
      await this.saveCatalog();
    },
    async saveCatalog() { await writeFile(this.catalogPath, `${JSON.stringify(this.catalog, null, 2)}\n`); },
    input() { return { catalogPath: this.catalogPath, lockBytes: this.lockBytes, sourceCommit: SOURCE_COMMIT }; },
    entry(name, version = '1.0.0') { return this.catalog.packages.find((entry) => entry.name === name && entry.version === version); },
  };
  await result.save();
  return result;
}

async function registry(t, value) {
  const handle = await startForegroundOfflineRegistry(await admitForegroundOfflineInputs(value.input()));
  t.after(() => handle.close());
  return handle;
}

function request(handle, path, { method = 'GET', headers = {}, body } = {}) {
  const url = new URL(handle.registryUrl);
  return new Promise((done, reject) => {
    const outgoing = httpRequest({
      hostname: url.hostname, port: url.port, method, path, agent: false,
      headers: { Host: url.host, ...headers },
    }, (response) => {
      const chunks = [];
      response.on('data', (bytes) => chunks.push(bytes));
      response.on('error', reject);
      response.on('end', () => done({ status: response.statusCode, headers: response.headers, bytes: Buffer.concat(chunks) }));
    });
    outgoing.setTimeout(2000, () => outgoing.destroy(new Error('local registry test request timed out')));
    outgoing.on('error', reject);
    outgoing.end(body);
  });
}

function rawRequest(handle, bytes) {
  const url = new URL(handle.registryUrl);
  return new Promise((done, reject) => {
    const chunks = [];
    const socket = createConnection({ host: url.hostname, port: Number(url.port) }, () => socket.end(bytes));
    socket.setTimeout(2000, () => socket.destroy(new Error('local registry raw request timed out')));
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', (error) => { if (error.code !== 'ECONNRESET') reject(error); });
    socket.on('close', () => done(Buffer.concat(chunks).toString('utf8')));
  });
}

function disconnected(socket) {
  return new Promise((done, reject) => {
    socket.once('close', done);
    socket.on('error', (error) => { if (error.code !== 'ECONNRESET') reject(error); });
  });
}

test('admission independently resolves role closure, nested versions, optional targets and duplicate lock locations', async (t) => {
  const value = await fixture(t);
  const before = Buffer.from(value.lockBytes);
  const admission = await admitForegroundOfflineInputs(value.input());
  assert.equal(admission.sourceCommit, SOURCE_COMMIT);
  assert.equal(admission.lockSha256, digest(before));
  assert.equal(admission.catalogSha256, digest(await readFile(value.catalogPath)));
  assert.equal(admission.packageCount, 5);
  assert.equal(admission.totalTarballBytes, [...value.originalBytes.values()].reduce((sum, bytes) => sum + bytes.length, 0));
  assert.deepEqual(admission.packages.filter((item) => item.name === 'fixture').map((item) => [item.version, item.roles]), [
    ['1.0.0', ['bot']], ['2.0.0', ['daemon']],
  ]);
  const shared = admission.packages.find((item) => item.name === 'fixture-shared');
  assert.deepEqual(shared.roles, ['bot', 'daemon']);
  assert.deepEqual(shared.lockKeys, ['@scope/tool/fixture-shared', 'fixture-shared']);
  assert.equal(admission.packages.some((item) => ['fixture-linux', 'fixture-dev', 'fixture-missing-peer'].includes(item.name)), false);
  for (const item of admission.packages) assert.equal(item.sha256, digest(value.originalBytes.get(item.file)));
  assert.deepEqual(value.lockBytes, before);
  assert.deepEqual((await readdir(value.inputs)).sort(), ['catalog.json', 'sha512']);
  assert.throws(() => { admission.packages[0].roles.push('daemon'); }, TypeError);
  assert.throws(() => { admission.packages[0].bytes = 0; }, TypeError);
  assert.equal(Object.values(admission).some(Buffer.isBuffer), false);
});

test('admission captures caller data before asynchronous reads and never exposes mutable tarball bytes', async (t) => {
  const value = await fixture(t);
  const input = value.input();
  const expected = digest(input.lockBytes);
  const pending = admitForegroundOfflineInputs(input);
  input.sourceCommit = 'f'.repeat(40);
  input.catalogPath = 'untrusted-relative-catalog.json';
  input.lockBytes.fill(0);
  const admission = await pending;
  assert.equal(admission.lockSha256, expected);
  assert.equal(admission.sourceCommit, SOURCE_COMMIT);
  assert.equal(JSON.stringify(admission).includes('offline input code'), false);
  await assert.rejects(startForegroundOfflineRegistry({ ...admission }), hasCode('ADMISSION_INVALID'));
  await assert.rejects(startForegroundOfflineRegistry(null), hasCode('ADMISSION_INVALID'));
});

test('admission rejects accessors and invalid or oversized frozen lock input without invoking accessors', async (t) => {
  const value = await fixture(t);
  let invoked = false;
  const accessor = { lockBytes: value.lockBytes, sourceCommit: SOURCE_COMMIT };
  Object.defineProperty(accessor, 'catalogPath', { enumerable: true, get() { invoked = true; return value.catalogPath; } });
  await assert.rejects(admitForegroundOfflineInputs(accessor), hasCode('INPUT_INVALID'));
  assert.equal(invoked, false);
  for (const lockBytes of [null, new Uint8Array(value.lockBytes), Buffer.alloc(0), Buffer.alloc(FOREGROUND_OFFLINE_LIMITS.lockBytes + 1)]) {
    await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), lockBytes }), hasCode('INPUT_INVALID'));
  }
  await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), sourceCommit: 'HEAD' }), hasCode('INPUT_INVALID'));
  await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), lockBytes: Buffer.from('{"lockfileVersion":1,"lockfileVersion":1}') }), hasCode('LOCK_INVALID'));
  await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), unexpected: true }), hasCode('INPUT_INVALID'));
});

test('strict catalog parsing rejects duplicate keys, invalid UTF-8, BOM, extra fields and identity mismatches', async (t) => {
  const mutations = [
    ['commit', 'a'.repeat(40)], ['lockSha256', '0'.repeat(64)], ['target', 'linux-x64'], ['format', 2], ['unexpected', true],
  ];
  for (const [key, replacement] of mutations) {
    await t.test(key, async (child) => {
      const value = await fixture(child);
      value.catalog[key] = replacement;
      await value.saveCatalog();
      await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('CATALOG_INVALID'));
    });
  }
  for (const bytes of [Buffer.from('{"format":1,"format":1}'), Buffer.from([0xff]), Buffer.from('\ufeff{}')]) {
    const value = await fixture(t);
    await writeFile(value.catalogPath, bytes);
    await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('CATALOG_INVALID'));
  }
});

test('catalog completeness and roles are derived from the lock, not trusted from staging claims', async (t) => {
  const mutations = [
    (value) => value.catalog.packages.pop(),
    (value) => { value.catalog.packages[0] = structuredClone(value.catalog.packages[1]); },
    (value) => { value.entry('fixture').roles = ['daemon']; },
    (value) => { value.entry('fixture-shared').roles = ['bot', 'bot']; },
    (value) => { value.entry('fixture').version = '9.0.0'; },
    (value) => { value.entry('fixture').integrity = `sha512-${Buffer.alloc(64).toString('base64')}`; },
    (value) => {
      const [identity, , , integrity] = value.lock.packages['fixture-dev'];
      value.catalog.packages[0] = { ...value.catalog.packages[0], name: 'fixture-dev', version: identity.split('@').at(-1), integrity };
    },
  ];
  for (let index = 0; index < mutations.length; index += 1) {
    await t.test(`mutation ${index}`, async (child) => {
      const value = await fixture(child);
      mutations[index](value);
      await value.saveCatalog();
      await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('CLOSURE_INVALID'));
    });
  }
});

test('original tarball digest is checked against lock SRI even when catalog hash and byte size agree', async (t) => {
  const value = await fixture(t);
  const entry = value.entry('fixture');
  const bytes = Buffer.from(value.originalBytes.get(entry.file));
  bytes[bytes.length - 1] ^= 1;
  await writeFile(join(value.inputs, entry.file), bytes);
  await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('HASH_INVALID'));
  assert.equal(entry.bytes, bytes.length);
});

test('tarballs must be present, single-link regular files with the exact catalog size', async (t) => {
  const mutations = [
    async (path) => rm(path),
    async (path) => truncate(path, 1),
    async (path) => { await rm(path); await mkdir(path); },
    async (path, value) => link(path, join(value.root, 'extra-hardlink.tgz')),
  ];
  for (let index = 0; index < mutations.length; index += 1) {
    await t.test(`file mutation ${index}`, async (child) => {
      const value = await fixture(child);
      await mutations[index](join(value.inputs, value.entry('fixture').file), value);
      await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('FILE_INVALID'));
    });
  }
});

test('catalog itself rejects hard links and oversized sparse files before reading bytes', async (t) => {
  const linked = await fixture(t);
  await link(linked.catalogPath, join(linked.root, 'catalog-hardlink.json'));
  await assert.rejects(admitForegroundOfflineInputs(linked.input()), hasCode('FILE_INVALID'));
  const oversized = await fixture(t);
  await truncate(oversized.catalogPath, FOREGROUND_OFFLINE_LIMITS.catalogBytes + 1);
  await assert.rejects(admitForegroundOfflineInputs(oversized.input()), hasCode('FILE_INVALID'));
});

test('catalog paths and tarball paths reject traversal, Windows aliases, streams and nonlocal roots', async (t) => {
  const value = await fixture(t);
  for (const catalogPath of [
    'catalog.json', '//server.invalid/share/catalog.json', '\\\\server.invalid\\share\\catalog.json',
    ...(process.platform === 'win32' ? [value.catalogPath.slice(2), value.catalogPath.slice(2).replaceAll('\\', '/')] : []),
    `${value.inputs}/../inputs/catalog.json`, `${value.inputs}/CON.json`, `${value.inputs}/catalog.json:stream`,
    `${value.inputs}/catalog.json.`, `${value.inputs}/catalog.json `, `${value.inputs}/catalog\u0001.json`,
  ]) {
    await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), catalogPath }), hasCode('PATH_INVALID'));
  }
  for (const file of [
    '../outside.tgz', '/absolute.tgz', 'sha512\\file.tgz', 'sha512/../file.tgz', 'sha512/file.tgz:stream',
    `sha512/${'a'.repeat(128)}.tgz`, 'sha512/%2e%2e/file.tgz', `sha512/${'A'.repeat(128)}.tgz`,
  ]) {
    value.entry('fixture').file = file;
    await value.saveCatalog();
    await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('PATH_INVALID'));
  }
});

test('fixtures qualify aliased temporary directories without permitting catalog ancestor links', async (t) => {
  const container = await fixture(t);
  const physical = join(container.root, 'physical-temp');
  const alias = join(container.root, 'temp-alias');
  await mkdir(physical);
  await symlink(physical, alias, process.platform === 'win32' ? 'junction' : 'dir');
  const value = await fixture(t, { tempRoot: alias });
  assert.equal(value.root, join(physical, basename(value.root)));
  assert.equal(value.catalogPath, await realpath(value.catalogPath));
  assert.equal((await admitForegroundOfflineInputs(value.input())).packageCount, value.catalog.packages.length);
  const catalogPath = join(alias, basename(value.root), 'inputs', 'catalog.json');
  await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), catalogPath }), hasCode('PATH_INVALID'));
});

test('catalog and tarball directory junctions or symbolic links cannot redirect admission', async (t) => {
  const value = await fixture(t);
  const alias = join(value.root, 'alias');
  await symlink(value.inputs, alias, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(admitForegroundOfflineInputs({ ...value.input(), catalogPath: join(alias, 'catalog.json') }), hasCode('PATH_INVALID'));
  const bytes = value.originalBytes;
  await rm(join(value.inputs, 'sha512'), { recursive: true });
  const redirected = join(value.root, 'redirected');
  await mkdir(redirected);
  for (const [file, data] of bytes) await writeFile(join(redirected, file.split('/').at(-1)), data);
  await symlink(redirected, join(value.inputs, 'sha512'), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('PATH_INVALID'));
});

test('tarball size and total memory budgets are checked for the whole catalog before buffering', async (t) => {
  for (const bytes of [0, -1, FOREGROUND_OFFLINE_LIMITS.tarballBytes + 1]) {
    const value = await fixture(t);
    value.entry('fixture').bytes = bytes;
    await value.saveCatalog();
    await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('LIMIT_EXCEEDED'));
  }
  const value = await fixture(t, { extraPackages: 4 });
  for (const entry of value.catalog.packages) entry.bytes = FOREGROUND_OFFLINE_LIMITS.tarballBytes;
  await value.saveCatalog();
  await rm(join(value.inputs, 'sha512'), { recursive: true });
  await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode('LIMIT_EXCEEDED'));
});

test('unsafe, ambiguous and unresolved lock metadata fail without admitting catalog claims', async (t) => {
  const mutations = [
    ['LOCK_INVALID', (value) => { value.lock.packages.fixture[1] = 'https://registry.invalid'; }],
    ['LOCK_INVALID', (value) => { value.lock.packages.fixture[2].scripts = { install: 'do-not-run' }; }],
    ['LOCK_INVALID', (value) => { value.lock.packages.fixture[2].dependencies = null; }],
    ['LOCK_INVALID', (value) => { value.lock.packages.fixture[2].os = ['win32', 1]; }],
    ['LOCK_INVALID', (value) => { value.lock.packages.fixture[2].dependencies = { remote: 'https://registry.invalid/a.tgz' }; }],
    ['LOCK_INVALID', (value) => { value.lock.packages['@scope/tool/fixture-shared'][2].bin = 'different-metadata.js'; }],
    ['LOCK_INVALID', (value) => { value.lock.packages['../fixture'] = value.lock.packages.fixture; }],
    ['LOCK_INVALID', (value) => {
      value.lock.packages['@scope/tool'][2].dependencies.fixture = '^1.0.0';
      value.lock.packages['@scope/tool/fixture'][0] = 'fixture@1.0.0';
    }],
    ['CLOSURE_INVALID', (value) => { value.lock.workspaces.bot.dependencies['missing-required'] = '1.0.0'; }],
    ['CLOSURE_INVALID', (value) => { value.lock.workspaces.bot.dependencies.fixture = '^2.0.0'; }],
    ['CLOSURE_INVALID', (value) => { value.lock.packages.fixture[2].os = 'linux'; }],
  ];
  for (let index = 0; index < mutations.length; index += 1) {
    await t.test(`lock mutation ${index}`, async (child) => {
      const value = await fixture(child);
      const [code, mutate] = mutations[index];
      mutate(value);
      await value.save();
      await assert.rejects(admitForegroundOfflineInputs(value.input()), hasCode(code));
    });
  }
});

test('an installed optional peer and negative target rules are included in the independent production closure', async (t) => {
  const value = await fixture(t);
  value.lock.packages['fixture-shared'][2].peerDependencies = { 'fixture-dev': '1.0.0' };
  value.lock.packages['fixture-shared'][2].optionalPeers = ['fixture-dev'];
  value.lock.packages['@scope/tool/fixture-shared'][2] = structuredClone(value.lock.packages['fixture-shared'][2]);
  value.lock.packages['fixture-win'][2] = { os: ['!linux'], cpu: ['x64', '!arm64'] };
  const [identity, , , integrity] = value.lock.packages['fixture-dev'];
  const bytes = tarball('fixture-dev', '1.0.0', {});
  assert.equal(integrity, `sha512-${digest(bytes, 'sha512', 'base64')}`);
  const file = `sha512/${digest(bytes, 'sha512')}.tgz`;
  value.catalog.packages.push({ name: 'fixture-dev', version: identity.split('@').at(-1), integrity, roles: ['bot', 'daemon'], file, bytes: bytes.length });
  await writeFile(join(value.inputs, file), bytes);
  await value.save();
  const admission = await admitForegroundOfflineInputs(value.input());
  assert.deepEqual(admission.packages.find((item) => item.name === 'fixture-dev').roles, ['bot', 'daemon']);
});

test('registry serves only admitted exact bytes and minimal lock metadata at literal IPv4 loopback', async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  const url = new URL(handle.registryUrl);
  assert.equal(url.protocol, 'http:');
  assert.equal(url.hostname, '127.0.0.1');
  assert.notEqual(url.port, '0');
  const response = await request(handle, '/fixture-shared');
  assert.equal(response.status, 200);
  const metadata = JSON.parse(response.bytes).versions['1.0.0'];
  assert.deepEqual(metadata.optionalDependencies, value.lock.packages['fixture-shared'][2].optionalDependencies);
  assert.deepEqual(metadata.peerDependenciesMeta, { 'fixture-missing-peer': { optional: true } });
  assert.equal(metadata.optionalPeers, undefined);
  assert.equal(metadata.scripts, undefined);
  assert.equal(metadata.dist.integrity, value.entry('fixture-shared').integrity);
  assert.equal(metadata.dist.shasum, digest(value.originalBytes.get(value.entry('fixture-shared').file), 'sha1'));
  const tarballUrl = new URL(metadata.dist.tarball);
  assert.equal(tarballUrl.origin, handle.registryUrl);
  const archive = await request(handle, tarballUrl.pathname);
  assert.equal(archive.status, 200);
  assert.deepEqual(archive.bytes, value.originalBytes.get(value.entry('fixture-shared').file));
  assert.equal(archive.headers['content-length'], String(archive.bytes.length));
  assert.equal(archive.headers.connection, 'close');
  assert.equal(handle.snapshot().requests, 2);
  assert.equal(handle.snapshot().failure, null);
});

test('scoped metadata, exact versions, two versions of one name and HEAD use the same admitted bytes', async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  for (const path of ['/@scope/tool', '/@scope%2ftool', '/%40scope%2Ftool']) {
    const response = await request(handle, path);
    assert.equal(response.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(response.bytes).versions), ['2.0.0']);
  }
  const versions = JSON.parse((await request(handle, '/fixture')).bytes).versions;
  assert.deepEqual(Object.keys(versions), ['1.0.0', '2.0.0']);
  for (const [version, metadata] of Object.entries(versions)) {
    const exact = await request(handle, `/fixture/${version}`);
    assert.deepEqual(JSON.parse(exact.bytes), metadata);
    const url = new URL(metadata.dist.tarball);
    const head = await request(handle, url.pathname, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(head.bytes.length, 0);
    assert.equal(head.headers['content-length'], String(value.entry('fixture', version).bytes));
    assert.deepEqual((await request(handle, url.pathname)).bytes, value.originalBytes.get(value.entry('fixture', version).file));
  }
  const head = await request(handle, '/@scope/tool', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.bytes.length, 0);
  assert.ok(Number(head.headers['content-length']) > 0);
});

test('post-admission catalog and filesystem changes cannot substitute served inputs or execute package hooks', async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  await rm(value.inputs, { recursive: true });
  value.lockBytes.fill(0);
  for (const item of handle.admission.packages) {
    const metadata = JSON.parse((await request(handle, `/${item.name}/${item.version}`)).bytes);
    assert.deepEqual((await request(handle, new URL(metadata.dist.tarball).pathname)).bytes, value.originalBytes.get(item.file));
  }
  assert.deepEqual(await readdir(value.root), []);
  assert.equal(handle.snapshot().failure, null);
});

test('unknown requests refuse immediately without forwarding, exposing local paths or admitting arbitrary files', async (t) => {
  const value = await fixture(t);
  await writeFile(join(value.inputs, 'secret.txt'), 'must not be served');
  const handle = await registry(t, value);
  const response = await request(handle, '/secret.txt');
  assert.equal(response.status, 404);
  assert.equal(response.bytes.toString(), 'REQUEST_UNKNOWN\n');
  assert.equal(response.bytes.includes(Buffer.from(value.root)), false);
  const result = await handle.close();
  assert.deepEqual(result, {
    requests: 1, requestLimit: 8 * handle.admission.packageCount + 32, peakConnections: 1,
    closed: true, failure: 'FOREGROUND_OFFLINE_REQUEST_UNKNOWN',
  });
  await assert.rejects(request(handle, '/fixture'));
});

test('malformed paths, foreign authority, unsupported methods and request bodies fail closed', async (t) => {
  const cases = [
    ['/fixture?write=true', {}, 400], ['/fixture#fragment', {}, 400], ['/../fixture', {}, 400],
    ['/%2e%2e/fixture', {}, 400], ['/fixture%252fother', {}, 400], ['/fixture%00', {}, 400],
    ['/%ff', {}, 400], ['//registry.invalid/fixture', {}, 400], ['http://registry.invalid/fixture', {}, 400],
    [`/${'a'.repeat(FOREGROUND_OFFLINE_LIMITS.pathBytes)}`, {}, 400],
    ['/fixture', { headers: { Host: 'registry.invalid' } }, 400],
    ['/fixture', { method: 'POST' }, 405], ['/fixture', { headers: { 'Content-Length': '1' }, body: 'x' }, 405],
    ['/fixture', { headers: { 'Transfer-Encoding': 'chunked' }, body: 'x' }, 405],
    ['/fixture', { headers: { Expect: '100-continue' } }, 405],
  ];
  for (let index = 0; index < cases.length; index += 1) {
    await t.test(`request ${index}`, async (child) => {
      const value = await fixture(child);
      const handle = await registry(child, value);
      const [path, options, status] = cases[index];
      assert.equal((await request(handle, path, options)).status, status);
      assert.equal((await handle.close()).failure, 'FOREGROUND_OFFLINE_REQUEST_INVALID');
    });
  }
});

test('CONNECT, Upgrade, duplicate Host and oversized headers cannot create proxy or unbounded parser lanes', async (t) => {
  const cases = [
    (host) => `CONNECT registry.invalid:443 HTTP/1.1\r\nHost: ${host}\r\n\r\n`,
    (host) => `GET /fixture HTTP/1.1\r\nHost: ${host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`,
    (host) => `GET /fixture HTTP/1.1\r\nHost: ${host}\r\nHost: ${host}\r\n\r\n`,
    (host) => `GET /fixture HTTP/1.1\r\nHost: ${host}\r\nX-Large: ${'x'.repeat(FOREGROUND_OFFLINE_LIMITS.headerBytes)}\r\n\r\n`,
  ];
  for (let index = 0; index < cases.length; index += 1) {
    await t.test(`raw request ${index}`, async (child) => {
      const value = await fixture(child);
      const handle = await registry(child, value);
      await rawRequest(handle, cases[index](new URL(handle.registryUrl).host));
      const result = await handle.close();
      assert.equal(result.failure, 'FOREGROUND_OFFLINE_REQUEST_INVALID');
      assert.ok(result.requests >= 1 && result.requests <= result.requestLimit);
      assert.equal(result.closed, true);
    });
  }
});

test('metadata and tarball requests share the exact finite request budget, then the listener stops', async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  const limit = 8 * handle.admission.packageCount + 32;
  const paths = ['/fixture', '/fixture/-/fixture-1.0.0.tgz'];
  for (let index = 0; index < limit; index += 1) assert.equal((await request(handle, paths[index % 2])).status, 200);
  const { peakConnections, ...result } = await handle.close();
  assert.deepEqual(result, { requests: limit, requestLimit: limit, closed: true, failure: null });
  assert.ok(peakConnections >= 1 && peakConnections <= FOREGROUND_OFFLINE_LIMITS.connections);
  await assert.rejects(request(handle, '/fixture'));
});

test('close is idempotent and resolves with unfinished client headers and no open listener', { timeout: 3000 }, async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  const url = new URL(handle.registryUrl);
  const socket = createConnection({ host: url.hostname, port: Number(url.port) });
  t.after(() => socket.destroy());
  const stopped = disconnected(socket);
  await once(socket, 'connect');
  socket.write('GET /fixture HTTP/1.1\r\n');
  const first = handle.close();
  const second = handle.close();
  assert.strictEqual(first, second);
  const result = await first;
  await stopped;
  assert.equal(result.closed, true);
  assert.equal(result.failure, null);
  assert.strictEqual(await handle.close(), result);
  await assert.rejects(request(handle, '/fixture'));
});

test('connection overflow stops the adapter instead of leaving idle or unobserved clients', { timeout: 3000 }, async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  const url = new URL(handle.registryUrl);
  const stopped = [];
  for (let index = 0; index < FOREGROUND_OFFLINE_LIMITS.connections; index += 1) {
    const socket = createConnection({ host: url.hostname, port: Number(url.port) });
    stopped.push(disconnected(socket));
    t.after(() => socket.destroy());
    await once(socket, 'connect');
  }
  await new Promise(setImmediate);
  const overflow = createConnection({ host: url.hostname, port: Number(url.port) });
  t.after(() => overflow.destroy());
  await disconnected(overflow);
  const result = await handle.close();
  await Promise.all(stopped);
  assert.equal(result.failure, 'FOREGROUND_OFFLINE_CONNECTION_LIMIT');
  assert.equal(result.peakConnections, FOREGROUND_OFFLINE_LIMITS.connections);
  assert.equal(result.closed, true);
});

test('an idle input client hits the bounded request timeout and stops cleanly', { timeout: 15_000 }, async (t) => {
  const value = await fixture(t);
  const handle = await registry(t, value);
  const url = new URL(handle.registryUrl);
  const socket = createConnection({ host: url.hostname, port: Number(url.port) });
  t.after(() => socket.destroy());
  const stopped = disconnected(socket);
  await once(socket, 'connect');
  await stopped;
  const result = await handle.close();
  assert.equal(result.failure, 'FOREGROUND_OFFLINE_REQUEST_TIMEOUT');
  assert.equal(result.closed, true);
});
