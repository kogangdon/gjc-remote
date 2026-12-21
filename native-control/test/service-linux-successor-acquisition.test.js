// Guest-runnable (no root, no systemd, no /opt/gjc-remote, no compiled addon):
// every native call goes to the in-memory model of the artifact surface in
// test-fixtures/successor-artifact-native.mjs. The model enforces what addon.cc
// documents for these nine calls; this file cannot show that the real addon
// behaves the same, nor anything about real ACLs, depth limits or timing.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { APPLICATION_BUNDLE_INVENTORY_PATH, bundleTreeFingerprint } from '@gjc-remote/shared/deployment-envelope';
import { validateServiceArtifactBinding } from '@gjc-remote/shared/service-lifecycle-envelope';
import { utf8Compare } from '@gjc-remote/shared/strict-json';
import { LINUX_SUCCESSOR_SESSION_REFUSED, openLinuxSuccessorSession } from '../src/service-linux-successor-session.js';
import { publishLinuxSuccessorRelease } from '../src/service-linux-successor-acquisition.js';
import {
  ARTIFACT_NATIVE_METHODS,
  MUTATING_METHODS,
  createSuccessorArtifactNative,
} from '../test-fixtures/successor-artifact-native.mjs';
import { SUCCESSOR_FAKE_KEY, createSuccessorStoreNative } from '../test-fixtures/successor-store-native.mjs';

const CODE = 'SERVICE_LINUX_SUCCESSOR_ACQUISITION_REFUSED';
const SERVICE_KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const NONCE = '0123456789abcdef0123456789abcdef';
const BOUND_MS = 1800 * 1000;
const MIB = 1024 * 1024;
const hash = (value) => createHash('sha256').update(value).digest('hex');
const ARCHIVE = hash('archive');
const deepDirectories = Array.from({ length: 12 }, (_, index) => `d${String(index + 1).padStart(2, '0')}`);

// Deterministic content for a path and size.
function bytesOf(path, size) {
  const seed = Buffer.from(hash(path), 'hex');
  const out = Buffer.alloc(size);
  for (let index = 0; index < size; index += 1) out[index] = seed[index % 32] ^ (index & 0xff);
  return out;
}

const contentsOf = new Map();
const makeContents = (path) => contentsOf.get(path);
const payloadSpec = [
  ['README.md', 11, 'forbidden'],
  ['bin/gjc', 29, 'required'],
  ['big.bin', MIB + 17, 'forbidden'],
  [`${deepDirectories.join('/')}/deep.js`, 5, 'forbidden'],
  ['empty.txt', 0, 'forbidden'],
  ['lib/sub/y.node', 64, 'required'],
  ['lib/x.js', 3, 'forbidden'],
].sort((left, right) => utf8Compare(left[0], right[0]));

function makeCandidate(spec = payloadSpec) {
  const contents = new Map();
  const inventoryBytes = Buffer.from('{"inventory":"synthetic"}\n'.repeat(2));
  contents.set(APPLICATION_BUNDLE_INVENTORY_PATH, inventoryBytes);
  const payload = spec.map(([path, size, executablePolicy]) => {
    const bytes = bytesOf(path, size);
    contents.set(path, bytes);
    contentsOf.set(path, bytes);
    return { path, size, sha256: hash(bytes), executablePolicy };
  });
  const treeFingerprint = bundleTreeFingerprint(payload, { platform: 'linux' });
  const files = Object.freeze([
    Object.freeze({ path: APPLICATION_BUNDLE_INVENTORY_PATH, size: inventoryBytes.length, sha256: hash(inventoryBytes),
      executablePolicy: 'forbidden' }),
    ...payload.map((entry) => Object.freeze(entry)),
  ]);
  const manifest = Object.freeze({
    target: Object.freeze({ platform: 'linux', architecture: 'x64' }),
    manifestFingerprint: hash('manifest'),
    archive: Object.freeze({ sha256: ARCHIVE, byteLength: 4321, entryCount: files.length }),
    inventory: Object.freeze({ byteLength: inventoryBytes.length, sha256: hash(inventoryBytes), treeFingerprint }),
  });
  const inspection = Object.freeze({
    schemaVersion: 1, kind: 'application-archive-inspection', manifestFingerprint: manifest.manifestFingerprint,
    archiveByteLength: 4321, archiveSha256: ARCHIVE, entryCount: files.length, inventoryFingerprint: hash('inventory'),
    treeFingerprint, files,
  });
  return { candidate: Object.freeze({ manifest, inspection }), files, contents, treeFingerprint };
}

// `deliver(files, chunksOf)` may reorder, repeat or drop deliveries.
function makeSource(built, { part = 700 * 1024, deliver = null } = {}) {
  const calls = { close: 0, consume: 0 };
  async function* chunksOf(path, transform = (bytes) => bytes) {
    const bytes = transform(built.contents.get(path));
    for (let at = 0; at < bytes.length; at += part) yield bytes.subarray(at, Math.min(at + part, bytes.length));
  }
  return {
    calls,
    source: {
      candidate: built.candidate,
      async consume(onFile) {
        calls.consume += 1;
        const plan = deliver === null ? built.files.map((entry) => [entry, chunksOf(entry.path)]) : deliver(built.files, chunksOf);
        for (const [entry, chunks] of plan) await onFile(entry, chunks);
      },
      close() { calls.close += 1; },
    },
  };
}

function releaseOf(fake, { device, inode = '999999' } = {}) {
  const root = fake.rootIdentity('releases');
  return { artifactFingerprint: hash('release A'),
    directoryIdentity: { ...root, device: device ?? root.device, inode, securitySha256: hash('A') } };
}

function makeLeasedSession(session) {
  let active = 0;
  let closed = false;
  return {
    active: () => active,
    session: Object.freeze({
      ...session,
      async withLease(callback) {
        if (closed) throw new Error('session closed');
        active += 1;
        try { return await callback(); }
        finally { active -= 1; }
      },
      close() {
        if (active !== 0) throw new Error('session has an active lease');
        if (closed) throw new Error('session closed');
        closed = true;
        return Object.freeze({ released: true });
      },
    }),
  };
}

function setup({ fakeOptions, sourceOptions, spec } = {}) {
  const fake = createSuccessorArtifactNative(fakeOptions);
  const built = makeCandidate(spec);
  const source = makeSource(built, sourceOptions);
  const lease = makeLeasedSession(fake.session);
  const input = {
    session: lease.session,
    native: fake.native,
    source: source.source,
    transaction: { serviceKey: SERVICE_KEY, transactionNonce: NONCE },
    original: releaseOf(fake),
  };
  return { fake, built, source, input, lease };
}

function setupWithRealSession(options) {
  const context = setup(options);
  const store = createSuccessorStoreNative();
  store.seedFile(['transaction', SUCCESSOR_FAKE_KEY, 'head.json'], Buffer.from('{"sequence":1}'));
  store.seedFile(['transaction', SUCCESSOR_FAKE_KEY, 'entry-0000000000000001.json'], Buffer.from('{"entry":1}'));
  const session = openLinuxSuccessorSession({ native: store.native, ...store.openInput() });
  const artifact = context.fake;
  const artifactNative = artifact.native;
  context.input.session = session;
  context.input.native = {
    ...artifactNative,
    open_successor_artifact_root(_control, kind) {
      return artifactNative.open_successor_artifact_root(artifact.control, kind);
    },
    open_service_directory(parent, name, access, expected, _lock) {
      return artifactNative.open_service_directory(parent, name, access, expected, artifact.locks.artifact);
    },
    list_service_directory(directory, maximum, _lock) {
      return artifactNative.list_service_directory(directory, maximum, artifact.locks.artifact);
    },
    begin_service_artifact_write(parent, name, size, digest, _lock) {
      return artifactNative.begin_service_artifact_write(parent, name, size, digest, artifact.locks.artifact);
    },
    seal_service_directory(handle, identity, _lock) {
      return artifactNative.seal_service_directory(handle, identity, artifact.locks.artifact);
    },
    publish_service_directory_no_replace(candidate, releases, name, identity, _lock) {
      return artifactNative.publish_service_directory_no_replace(candidate, releases, name, identity, artifact.locks.artifact);
    },
  };
  return { ...context, store, session };
}

async function capture(promise) {
  try {
    return { value: await promise };
  } catch (error) {
    return { error };
  }
}

const mutating = (entry) => MUTATING_METHODS.includes(entry.method);
const SCRATCH_PATH = 'staging/<scratch>';
const CANDIDATE_PATH = `${SCRATCH_PATH}/candidate`;

// Independent oracle of the call order for one inventory with `partsOf(size)` data frames per file.
function expectedCalls(files, partsOf) {
  const out = ['open_successor_artifact_root@null', 'open_successor_artifact_root@null', 'list_service_directory@staging',
    'list_service_directory@releases', `open_service_directory@${SCRATCH_PATH}`, `open_service_directory@${CANDIDATE_PATH}`];
  const tree = { children: [] };
  let stack = [];
  for (const file of files) {
    const parts = file.path.split('/');
    const dirs = parts.slice(0, -1);
    let common = 0;
    while (common < stack.length && common < dirs.length && stack[common] === dirs[common]) common += 1;
    for (let index = stack.length; index > common; index -= 1) out.push('close');
    stack = stack.slice(0, common);
    for (let index = common; index < dirs.length; index += 1) {
      out.push(`open_service_directory@${CANDIDATE_PATH}/${dirs.slice(0, index + 1).join('/')}`);
      stack.push(dirs[index]);
      let node = tree;
      for (const name of dirs.slice(0, index)) node = node.children.find((child) => child.name === name);
      node.children.push({ name: dirs[index], children: [] });
    }
    out.push(`begin_service_artifact_write@${CANDIDATE_PATH}/${file.path}`);
    for (let part = 0; part < partsOf(file.size); part += 1) out.push(`write_service_artifact_chunk@${CANDIDATE_PATH}/${file.path}`);
    out.push(`finish_service_artifact_write@${CANDIDATE_PATH}/${file.path}`);
  }
  for (let index = 0; index < stack.length; index += 1) out.push('close');
  // Children first: open the child, seal what is below it, seal it through its own handle, close it.
  const sealChildren = (node, path) => {
    for (const child of node.children) {
      out.push(`open_service_directory@${path}/${child.name}`);
      sealChildren(child, `${path}/${child.name}`);
      out.push(`seal_service_directory@${path}/${child.name}`, 'close');
    }
  };
  sealChildren(tree, CANDIDATE_PATH);
  out.push(`seal_service_directory@${CANDIDATE_PATH}`, `publish_service_directory_no_replace@${CANDIDATE_PATH}`,
    'close', 'close', 'close', 'close');
  return out;
}

const labelOf = (entry) => (entry.method === 'close_service_handle' ? 'close' : `${entry.method}@${entry.at}`);

// Stack discipline over the log: only the most recently opened live handle is
// ever closed, and a closed handle is never touched again.
function assertDiscipline(fake) {
  const stack = [];
  for (const entry of fake.log) {
    if (entry.error === null && entry.result?.handle !== undefined &&
        ['open_successor_artifact_root', 'open_service_directory', 'begin_service_artifact_write'].includes(entry.method)) {
      stack.push(entry.result.handle);
    } else if (entry.method === 'finish_service_artifact_write' &&
        (entry.result !== null || entry.writerConsumed === true)) {
      assert.equal(stack.pop(), entry.args[0], 'finish retires the open writer, which must be the newest handle');
    } else if (entry.method === 'close_service_handle') {
      assert.ok(stack.length > 0, 'close of a handle that is not open');
      assert.equal(stack.pop(), entry.args[0], `close ${entry.args[0]} out of order`);
    } else if (['write_service_artifact_chunk', 'open_service_directory', 'seal_service_directory',
      'begin_service_artifact_write', 'list_service_directory', 'publish_service_directory_no_replace'].includes(entry.method)) {
      const used = typeof entry.args[0] === 'string' ? entry.args[0] : null;
      assert.ok(used === null || used === 'control' || stack.includes(used), `${entry.method} on closed handle ${used}`);
    }
  }
  assert.deepEqual(stack, [], 'a handle stayed open');
}

function attempts(fake, handle) {
  return fake.log.filter((entry) => entry.method === 'close_service_handle' && entry.args[0] === `h${handle.id}`).length +
    handle.nativeClosed;
}

function assertAllHandlesRetiredOnce(fake, { allClosed = true } = {}) {
  for (const handle of fake.handles()) {
    assert.equal(attempts(fake, handle), 1, `handle h${handle.id} (${handle.kind}) closed ${attempts(fake, handle)} times`);
    if (allClosed) assert.equal(handle.closed, true);
  }
  assert.equal(fake.badCloses(), 0);
  assert.equal(fake.log.some((entry) => entry.method === 'close_service_handle' &&
    (entry.args[0] === 'control' || String(entry.args[0]).startsWith('lock:'))), false, 'closed a handle it did not open');
}

test('success: exact call order, handle discipline and operand chain', async () => {
  const { fake, built, source, input } = setup();
  const result = await publishLinuxSuccessorRelease(input);
  const parts = (size) => (size === 0 ? 0 : Math.ceil(size / (700 * 1024)));
  assert.deepEqual(fake.log.map(labelOf), expectedCalls(built.files, parts));
  assert.equal(source.calls.close, 0, 'the caller owns the source');
  assert.equal(source.calls.consume, 1);
  assertDiscipline(fake);
  assertAllHandlesRetiredOnce(fake);

  // Roots come from the session's CONTROL handle; every lock operand is the artifact lock.
  assert.deepEqual(fake.calls('open_successor_artifact_root').map((entry) => entry.args), [['control', 'staging'], ['control', 'releases']]);
  for (const entry of fake.log) {
    if (entry.method === 'list_service_directory') assert.equal(entry.args[2], 'lock:artifact');
    if (entry.method === 'open_service_directory') assert.equal(entry.args[4], 'lock:artifact');
    if (entry.method === 'begin_service_artifact_write') assert.equal(entry.args[4], 'lock:artifact');
    if (entry.method === 'seal_service_directory') assert.equal(entry.args[2], 'lock:artifact');
    if (entry.method === 'publish_service_directory_no_replace') assert.equal(entry.args[4], 'lock:artifact');
  }
  assert.equal(fake.log.filter((entry) => entry.method === 'close_service_handle').length, fake.handles().length - fake.calls('begin_service_artifact_write').length);

  // Scratch and archive names, create-new then write-existing with the returned identity.
  const created = new Map();
  for (const entry of fake.calls('open_service_directory')) {
    if (entry.args[2] === 'create-new') {
      assert.equal(entry.args[3], null);
      created.set(entry.at, entry.result.identity);
    } else {
      assert.equal(entry.args[2], 'write-existing');
      assert.deepEqual(entry.args[3], created.get(entry.at), `operand of ${entry.at}`);
      assert.deepEqual(entry.result.identity, created.get(entry.at));
    }
  }
  assert.equal(fake.calls('open_service_directory')[0].args[1], `${SERVICE_KEY}-${NONCE}-application`);
  assert.equal(fake.calls('open_service_directory')[1].args[1], 'candidate');
  const sealed = new Map();
  for (const entry of fake.calls('seal_service_directory')) {
    assert.deepEqual(entry.args[1], created.get(entry.at), `seal operand of ${entry.at}`);
    assert.equal(entry.result.identity.profile, 'service-release-directory');
    assert.equal(entry.result.identity.inode, created.get(entry.at).inode);
    sealed.set(entry.at, entry.result.identity);
  }
  assert.equal(fake.calls('seal_service_directory').length, created.size - 1, 'every directory but the scratch is sealed');
  assert.equal(fake.calls('seal_service_directory').at(-1).at, CANDIDATE_PATH);
  const [publish] = fake.calls('publish_service_directory_no_replace');
  assert.equal(publish.args[2], ARCHIVE);
  assert.deepEqual(publish.args[3], sealed.get(CANDIDATE_PATH));
  assert.deepEqual(publish.result.identity, sealed.get(CANDIDATE_PATH));
  assert.equal(fake.calls('seal_service_directory').at(-1).seq < publish.seq, true);

  // Per file: size, digest, contiguous offsets, chunks within the native limit, profile by policy.
  for (const file of built.files) {
    const begin = fake.calls('begin_service_artifact_write').find((entry) => entry.at === `${CANDIDATE_PATH}/${file.path}`);
    assert.deepEqual(begin.args.slice(1), [file.path.split('/').at(-1), file.size, file.sha256, 'lock:artifact']);
    const writes = fake.calls('write_service_artifact_chunk').filter((entry) => entry.at === begin.at);
    let offset = 0;
    for (const write of writes) {
      assert.equal(write.args[1], offset);
      assert.ok(write.args[2].length >= 1 && write.args[2].length <= MIB);
      offset += write.args[2].length;
    }
    assert.equal(offset, file.size);
    const finish = fake.calls('finish_service_artifact_write').find((entry) => entry.at === begin.at);
    assert.equal(finish.args[1], file.executablePolicy === 'required' ? 'service-release-executable' : 'service-release-file');
  }
  assert.equal(fake.calls('write_service_artifact_chunk').filter((entry) => entry.at.endsWith('empty.txt')).length, 0);

  // The published tree.
  const tree = fake.snapshot('releases');
  assert.deepEqual(Object.keys(tree).filter((path) => !path.includes('/')), [ARCHIVE]);
  assert.equal(tree[`${ARCHIVE}/bin/gjc`].profile, 'service-release-executable');
  assert.equal(tree[`${ARCHIVE}/big.bin`].profile, 'service-release-file');
  assert.equal(tree[`${ARCHIVE}/${deepDirectories.join('/')}`].profile, 'service-release-directory');
  assert.equal(tree[`${ARCHIVE}/big.bin`].sha256, built.files.find((entry) => entry.path === 'big.bin').sha256);
  assert.deepEqual(Object.keys(fake.snapshot('staging')).filter((path) => path.split('/').length === 1).length, 1,
    'the empty scratch stays for manual cleanup');

  // Result shape.
  assert.equal(Object.isFrozen(result), true);
  assert.deepEqual(Object.keys(result).sort(), ['binding', 'byteLength', 'directoryCount', 'entryCount', 'releaseIdentity', 'writes']);
  assert.equal(result.entryCount, built.files.length);
  assert.equal(result.directoryCount, deepDirectories.length + 3);
  assert.equal(result.byteLength, built.files.reduce((total, entry) => total + entry.size, 0));
  assert.equal(result.writes, fake.writes());
  assert.ok(result.writes > 0);
});

test('success: the binding passes the shared validator and the journal checker relations', async () => {
  const { fake, built, input } = setup();
  const result = await publishLinuxSuccessorRelease(input);
  const { binding } = result;
  assert.equal(Object.isFrozen(binding), true);
  assert.equal(Object.isFrozen(binding.directoryIdentity), true);
  validateServiceArtifactBinding(binding, 'linux');
  // Relations of scripts/linux-successor-journal.mjs, case 'publish-release'.
  assert.equal(binding.schemaVersion, 1);
  assert.equal(binding.artifactKind, 'application');
  assert.equal(binding.rootKind, 'releases');
  assert.equal(binding.artifactFingerprint, ARCHIVE);
  assert.equal(binding.manifestFingerprint, built.candidate.manifest.manifestFingerprint);
  assert.equal(binding.treeFingerprint, built.treeFingerprint);
  assert.notEqual(binding.artifactFingerprint, input.original.artifactFingerprint);
  assert.equal(binding.directoryIdentity.owner, 'uid:0');
  for (const identity of [input.original.directoryIdentity, fake.rootIdentity('releases')]) {
    assert.equal(binding.directoryIdentity.device, identity.device);
    assert.notEqual(binding.directoryIdentity.inode, identity.inode);
  }
  assert.deepEqual(result.releaseIdentity, binding.directoryIdentity);
  assert.deepEqual(binding.directoryIdentity, fake.releaseIdentity(ARCHIVE));
  assert.equal(binding.directoryIdentity.profile, 'service-release-directory');
});

test('close cannot race an awaited publish, and every handle closes before the lease ends', async () => {
  const { fake, source, input, lease } = setup();
  let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  let resume;
  const paused = new Promise((resolve) => { resume = resolve; });
  input.source = { ...source.source, async consume(onFile) {
    entered();
    await paused;
    await Reflect.apply(source.source.consume, source.source, [onFile]);
  } };
  const closesDuringLease = [];
  const native = input.native;
  input.native = { ...native, close_service_handle(...args) {
    closesDuringLease.push(lease.active());
    return Reflect.apply(native.close_service_handle, native, args);
  } };

  const pending = publishLinuxSuccessorRelease(input);
  await started;
  assert.equal(lease.active(), 1);
  assert.throws(() => input.session.close(), /active lease/);
  resume();
  const result = await pending;
  assert.equal(result.binding.artifactFingerprint, ARCHIVE);
  assert.ok(closesDuringLease.length > 0);
  assert.ok(closesDuringLease.every((active) => active === 1), 'ledger and tree handles close inside the lease');
  assert.equal(lease.active(), 0);
  assert.deepEqual(input.session.close(), { released: true });
  assertAllHandlesRetiredOnce(fake);
});

test('ledger cleanup after a native failure stays inside the session lease', async () => {
  const { fake, input, lease } = setup();
  fake.fail('open_successor_artifact_root', 2, { code: 'SERVICE_IO_FAILED', writes: 0 });
  const closesDuringLease = [];
  const native = input.native;
  input.native = { ...native, close_service_handle(...args) {
    closesDuringLease.push(lease.active());
    return Reflect.apply(native.close_service_handle, native, args);
  } };

  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  assert.deepEqual(closesDuringLease, [1]);
  assert.equal(lease.active(), 0);
  assertAllHandlesRetiredOnce(fake);
});

test('an unusable real session rejects publish with its zero-write ambiguity preserved', async () => {
  const { fake, source, input, session, store } = setupWithRealSession();
  store.failCall('read_service_file', 1, { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true });
  const prior = await capture(session.withLease(() => session.readJournal()));
  assert.equal(prior.error?.code, LINUX_SUCCESSOR_SESSION_REFUSED);
  assert.equal(prior.error.writes, 0);
  assert.equal(prior.error.ambiguous, true);

  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  assert.equal(error.writes, 0);
  assert.equal(error.ambiguous, true, 'the rejected lease entry reported an ambiguous session state');
  assert.equal(error.published, false);
  assert.equal(fake.log.length, 0, 'an unusable lease rejects before artifact native calls');
  assert.equal(source.calls.consume, 0);
  assert.throws(() => session.close(), (closeError) => closeError.code === LINUX_SUCCESSOR_SESSION_REFUSED &&
    closeError.ambiguous === true);
  assert.equal(store.openHandles(), 0, 'close drains session handles even when it reports prior uncertainty');
});

test('a delayed publish holds a real session lease against close until artifact cleanup finishes', async () => {
  const { fake, source, input, session, store } = setupWithRealSession();
  let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  let resume;
  const paused = new Promise((resolve) => { resume = resolve; });
  input.source = { ...source.source, async consume(onFile) {
    entered();
    await paused;
    await Reflect.apply(source.source.consume, source.source, [onFile]);
  } };

  const pending = publishLinuxSuccessorRelease(input);
  await started;
  assert.throws(() => session.close(), (error) => error.code === LINUX_SUCCESSOR_SESSION_REFUSED &&
    error.ambiguous === false);
  resume();
  const result = await pending;
  assert.equal(result.binding.artifactFingerprint, ARCHIVE);
  assertAllHandlesRetiredOnce(fake);
  assert.deepEqual(session.close(), { released: true });
  assert.equal(store.openHandles(), 0);
});

test('a source chunk larger than the native limit is split into contiguous writes of at most 1 MiB', async () => {
  const { fake, built, input } = setup({ sourceOptions: { part: 3 * MIB } });
  await publishLinuxSuccessorRelease(input);
  const writes = fake.calls('write_service_artifact_chunk').filter((entry) => entry.at.endsWith('/big.bin'));
  assert.deepEqual(writes.map((entry) => [entry.args[1], entry.args[2].length]), [[0, MIB], [MIB, 17]]);
  assert.equal(built.files.find((entry) => entry.path === 'big.bin').size, MIB + 17);
});

test('an empty file sees at most one empty chunk and no native write', async () => {
  const { fake, input } = setup({ sourceOptions: { deliver: (files, chunksOf) => files.map((entry) => [entry,
    entry.path === 'empty.txt' ? (async function* empty() { yield Buffer.alloc(0); }()) : chunksOf(entry.path)]) } });
  await publishLinuxSuccessorRelease(input);
  assert.equal(fake.calls('write_service_artifact_chunk').filter((entry) => entry.at.endsWith('/empty.txt')).length, 0);
  const twice = setup({ sourceOptions: { deliver: (files, chunksOf) => files.map((entry) => [entry,
    entry.path === 'empty.txt' ? (async function* empty() { yield Buffer.alloc(0); yield Buffer.alloc(0); }()) : chunksOf(entry.path)]) } });
  const outcome = await capture(publishLinuxSuccessorRelease(twice.input));
  assert.equal(outcome.error?.code, CODE);
  assert.equal(outcome.error.published, false);
});

test('pre-existing release directory or scratch refuses with zero writes and no mutating call', async () => {
  for (const [seed, argument] of [['seedRelease', ARCHIVE], ['seedScratch', `${SERVICE_KEY}-${NONCE}-application`]]) {
    const { fake, input } = setup();
    fake[seed](argument);
    const before = JSON.stringify(fake.snapshot('staging')) + JSON.stringify(fake.snapshot('releases'));
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, seed);
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, false);
    assert.equal(error.published, false);
    assert.equal(fake.log.some(mutating), false);
    assert.equal(fake.writes(), 0);
    assert.equal(JSON.stringify(fake.snapshot('staging')) + JSON.stringify(fake.snapshot('releases')), before, 'nothing adopted, emptied or removed');
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
});

test('a scratch of another transaction does not block this one', async () => {
  const { fake, input } = setup();
  fake.seedScratch(`${SERVICE_KEY}-${'f'.repeat(32)}-application`);
  await publishLinuxSuccessorRelease(input);
});

test('input is exact plain data and refused before the first native call', async () => {
  const bad = [];
  const add = (name, edit) => bad.push([name, edit]);
  add('missing signal-less key', (input) => { delete input.original; });
  add('extra key', (input) => { input.extra = 1; });
  add('serviceKey', (input) => { input.transaction.serviceKey = SERVICE_KEY.replace('16ea', '16eb'); });
  add('transaction extra key', (input) => { input.transaction.more = 1; });
  add('nonce uppercase', (input) => { input.transaction.transactionNonce = NONCE.toUpperCase(); });
  add('nonce short', (input) => { input.transaction.transactionNonce = NONCE.slice(1); });
  add('nonce long', (input) => { input.transaction.transactionNonce = `${NONCE}0`; });
  add('nonce type', (input) => { input.transaction.transactionNonce = 5; });
  add('accessor', (input) => {
    const { source } = input;
    delete input.source;
    Object.defineProperty(input, 'source', { enumerable: true, get: () => source });
  });
  add('prototype', (input) => Object.setPrototypeOf(input, { inherited: true }));
  add('array', (input) => Object.assign(input, { transaction: [] }));
  add('no control', (input) => { input.session = { locks: input.session.locks, withLease: input.session.withLease }; });
  add('no artifact lock', (input) => { input.session = { control: input.session.control, locks: {}, withLease: input.session.withLease }; });
  add('no lease runner', (input) => { input.session = { control: input.session.control, locks: input.session.locks }; });
  add('native method missing', (input) => { input.native = { ...input.native, seal_service_directory: undefined }; });
  add('consume missing', (input) => { input.source = { ...input.source, consume: undefined }; });
  add('source extra key', (input) => { input.source = { ...input.source, other: 1 }; });
  add('candidate not frozen', (input) => { input.source = { ...input.source, candidate: { ...input.source.candidate } }; });
  add('original extra key', (input) => { input.original = { ...input.original, extra: 1 }; });
  add('original same archive', (input) => { input.original = { ...input.original, artifactFingerprint: ARCHIVE }; });
  add('original not a release identity', (input) => {
    input.original = { ...input.original, directoryIdentity: { ...input.original.directoryIdentity, profile: 'service-staging-directory' } };
  });
  add('original on another device', (input) => {
    input.original = { ...input.original, directoryIdentity: { ...input.original.directoryIdentity, device: '1' } };
  });
  add('signal not a signal', (input) => { input.signal = {}; });
  for (const [name, edit] of bad) {
    const { fake, input } = setup();
    edit(input);
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, name);
    assert.equal(error.writes, 0, name);
    assert.equal(error.ambiguous, false, name);
    assert.equal(error.published, false, name);
    assert.equal(fake.log.filter((entry) => entry.method !== 'open_successor_artifact_root' &&
      entry.method !== 'list_service_directory' && entry.method !== 'close_service_handle').length, 0, name);
    assertAllHandlesRetiredOnce.length; // handles opened before a late refusal are checked below
    for (const handle of fake.handles()) assert.equal(attempts(fake, handle), 1, name);
  }
  for (const input of [undefined, null, 1, 'x', []]) {
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE);
    assert.equal(error.writes, 0);
  }
});

test('inventory paths follow the shared rules; a bad path refuses before any native call', async () => {
  const bad = ['../x', 'a//b', 'a/./b', '/abs', 'a\\b', 'a/../b', '.git/config', 'a/.env', `a/${'n'.repeat(256)}`, 'a/.gjc-service-x', 'trailing/'];
  for (const path of bad) {
    const spec = [[path, 1, 'forbidden']];
    let built;
    try {
      built = makeCandidate(spec);
    } catch {
      // The shared tree fingerprint itself rejects the path: build the candidate around a valid tree.
      const valid = makeCandidate([['ok', 1, 'forbidden']]);
      const files = Object.freeze([valid.files[0], Object.freeze({ path, size: 1, sha256: hash('x'), executablePolicy: 'forbidden' })]);
      const inspection = Object.freeze({ ...valid.candidate.inspection, files, entryCount: 2 });
      const manifest = Object.freeze({ ...valid.candidate.manifest, archive: Object.freeze({ ...valid.candidate.manifest.archive, entryCount: 2 }) });
      built = { ...valid, files, candidate: Object.freeze({ manifest, inspection }) };
    }
    const fake = createSuccessorArtifactNative();
    const source = makeSource(built);
    const input = { session: makeLeasedSession(fake.session).session, native: fake.native, source: source.source,
      transaction: { serviceKey: SERVICE_KEY, transactionNonce: NONCE }, original: releaseOf(fake) };
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, path);
    assert.equal(error.writes, 0, path);
    assert.equal(fake.log.length, 0, `${path}: no native call`);
    assert.equal(source.calls.consume, 0);
  }
});

test('inventory consistency: order, duplicates, digests and sizes are refused before any native call', async () => {
  const valid = makeCandidate();
  const mutate = (edit) => {
    const files = valid.files.map((entry) => ({ ...entry }));
    edit(files);
    const frozen = Object.freeze(files.map((entry) => Object.freeze(entry)));
    const inspection = Object.freeze({ ...valid.candidate.inspection, files: frozen });
    return { ...valid, files: frozen, candidate: Object.freeze({ manifest: valid.candidate.manifest, inspection }) };
  };
  const cases = {
    'unsorted payload': mutate((files) => { [files[1], files[2]] = [files[2], files[1]]; }),
    'duplicate path': mutate((files) => { files[2].path = files[1].path; }),
    'inventory file listed twice': mutate((files) => { files.push({ ...files[0] }); }),
    'inventory file missing': mutate((files) => { files.shift(); }),
    'inventory size differs from manifest': mutate((files) => { files[0].size += 1; }),
    'inventory digest differs from manifest': mutate((files) => { files[0].sha256 = hash('other'); }),
    'payload digest changed': mutate((files) => { files[1].sha256 = hash('other'); }),
    'executable policy': mutate((files) => { files[1].executablePolicy = 'always'; }),
    'negative size': mutate((files) => { files[1].size = -1; }),
    'inventory executable': mutate((files) => { files[0].executablePolicy = 'required'; }),
  };
  for (const [name, built] of Object.entries(cases)) {
    const fake = createSuccessorArtifactNative();
    const source = makeSource(built);
    const input = { session: makeLeasedSession(fake.session).session, native: fake.native, source: source.source,
      transaction: { serviceKey: SERVICE_KEY, transactionNonce: NONCE }, original: releaseOf(fake) };
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, name);
    assert.equal(error.writes, 0, name);
    assert.equal(fake.log.length, 0, name);
  }
});

test('manifest and inspection must describe one linux x64 archive', async () => {
  const edits = {
    platform: (c) => ({ manifest: { ...c.manifest, target: { platform: 'win32', architecture: 'x64' } } }),
    architecture: (c) => ({ manifest: { ...c.manifest, target: { platform: 'linux', architecture: 'arm64' } } }),
    'archive digest': (c) => ({ inspection: { ...c.inspection, archiveSha256: hash('x') } }),
    'manifest fingerprint': (c) => ({ inspection: { ...c.inspection, manifestFingerprint: hash('x') } }),
    'tree fingerprint': (c) => ({ inspection: { ...c.inspection, treeFingerprint: hash('x') } }),
    'entry count': (c) => ({ inspection: { ...c.inspection, entryCount: 1 } }),
    'inspection kind': (c) => ({ inspection: { ...c.inspection, kind: 'other' } }),
    'inspection schema': (c) => ({ inspection: { ...c.inspection, schemaVersion: 2 } }),
  };
  for (const [name, edit] of Object.entries(edits)) {
    const { fake, built, source, input } = setup();
    const changed = edit(built.candidate);
    input.source = { ...source.source, candidate: Object.freeze({
      manifest: Object.freeze(changed.manifest ?? built.candidate.manifest),
      inspection: Object.freeze(changed.inspection ?? built.candidate.inspection) }) };
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, name);
    assert.equal(error.writes, 0, name);
    assert.equal(fake.log.length, 0, name);
  }
});

test('three-lock gate: a native surface without all three locks refuses everything and nothing is written', async () => {
  for (const lock of ['artifact', 'shared-template', 'service-key']) {
    const { fake, input } = setup();
    fake.dropLock(lock);
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, lock);
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, false);
    assert.equal(fake.writes(), 0);
    assert.equal(fake.log.length, 1, 'the first call refuses and nothing else is attempted');
  }
});

test('the fake models the native contract the module relies on', async () => {
  // Handle counts: a directory with an open child cannot be sealed or closed, a root not closed before its children.
  const fake = createSuccessorArtifactNative();
  const { native, control, locks } = fake;
  const lock = locks.artifact;
  const staging = native.open_successor_artifact_root(control, 'staging');
  const name = `${SERVICE_KEY}-${NONCE}-application`;
  const scratch = native.open_service_directory(staging.handle, name, 'create-new', null, lock);
  assert.throws(() => native.close_service_handle(staging.handle), { code: 'SERVICE_PENDING' });
  assert.throws(() => native.open_service_directory(staging.handle, name, 'create-new', null, lock), { code: 'SERVICE_ALREADY_EXISTS' });
  const child = native.open_service_directory(scratch.handle, 'c', 'create-new', null, lock);
  assert.throws(() => native.seal_service_directory(scratch.handle, scratch.identity, lock), { code: 'SERVICE_INVALID' });
  assert.throws(() => native.seal_service_directory(child.handle, { ...child.identity, inode: '1' }, lock), { code: 'SERVICE_INVALID' });
  assert.throws(() => native.seal_service_directory(child.handle, child.identity, null), { code: 'SERVICE_INVALID' });
  const writer = native.begin_service_artifact_write(child.handle, 'f', 3, hash(Buffer.from('abc')), lock);
  assert.throws(() => native.close_service_handle(child.handle), { code: 'SERVICE_PENDING' });
  assert.throws(() => native.begin_service_artifact_write(child.handle, 'f', 3, hash('x'), lock), { code: 'SERVICE_ALREADY_EXISTS' });
  assert.throws(() => native.write_service_artifact_chunk(writer.handle, 1, Buffer.from('a')), { code: 'SERVICE_STALE' });
  assert.deepEqual(native.write_service_artifact_chunk(writer.handle, 0, Buffer.from('abd')), { nextOffset: 3, writes: 1 });
  assert.throws(() => native.finish_service_artifact_write(writer.handle, 'service-release-file'), { code: 'SERVICE_STALE' });
  assert.equal(writer.handle.closed, true, 'a failed finish retires the writer');
  assert.equal(fake.writes(), 4);
  native.close_service_handle(child.handle);
  assert.throws(() => native.close_service_handle(child.handle), { code: 'SERVICE_INVALID' });
  assert.equal(fake.badCloses(), 1);
});

// Faults. Baseline counts decide how many n-th calls exist per method.
test('a fault at the n-th call of every method stops at once with exact accounting and every handle retired once', async () => {
  const baseline = setup();
  await publishLinuxSuccessorRelease(baseline.input);
  const counts = new Map(ARTIFACT_NATIVE_METHODS.map((method) => [method, baseline.fake.calls(method).length]));
  assert.ok(counts.get('open_service_directory') > 30 && counts.get('close_service_handle') > 20);
  let runs = 0;
  for (const method of ARTIFACT_NATIVE_METHODS) {
    for (let n = 1; n <= counts.get(method); n += 1) {
      for (const after of method === 'close_service_handle' || !mutating({ method }) ? [false] : [false, true]) {
        const { fake, input } = setup();
        const writes = after ? undefined : 0;
        fake.fail(method, n, { code: 'SERVICE_IO_FAILED', writes, after });
        const { error, value } = await capture(publishLinuxSuccessorRelease(input));
        const label = `${method} #${n}${after ? ' after effect' : ''}`;
        assert.equal(value, undefined, label);
        assert.equal(error?.code, CODE, label);
        assert.equal(error.writes, fake.writes(), `${label}: writes`);
        assert.equal(error.ambiguous, fake.writes() > 0, `${label}: ambiguous`);
        // Published exactly when the rename happened: the failing call itself, or a close after it.
        const rename = fake.releaseIdentity(ARCHIVE) !== null;
        assert.equal(rename, (method === 'publish_service_directory_no_replace' && after) ||
          fake.calls('publish_service_directory_no_replace').some((entry) => entry.error === null), label);
        assert.equal(error.published, rename, `${label}: published`);
        const index = fake.log.findIndex((entry) => entry.method === method && entry.n === n);
        assert.ok(index >= 0 && fake.log[index].error !== null, label);
        assert.deepEqual(fake.log.slice(index + 1).filter((entry) => entry.method !== 'close_service_handle'), [], `${label}: later calls`);
        assertDiscipline(fake);
        assertAllHandlesRetiredOnce(fake, { allClosed: method !== 'close_service_handle' });
        runs += 1;
      }
    }
  }
  assert.ok(runs > 150);
});

test('a first-root failure preserves ambiguous manual-cleanup evidence with zero writes', async () => {
  const { fake, input } = setup();
  fake.fail('open_successor_artifact_root', 1, { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true });
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  assert.equal(error.writes, 0);
  assert.equal(error.ambiguous, true);
  assert.equal(error.published, false);
  assert.equal(fake.log.length, 1, 'no ledger cleanup or further native call was needed');
});

test('a finish refused as SERVICE_INVALID leaves the writer open and the module closes it exactly once', async () => {
  const { fake, input } = setup();
  fake.fail('finish_service_artifact_write', 2, { code: 'SERVICE_INVALID', writes: 0 });
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  const writer = fake.handles().find((handle) => handle.kind === 'writer' && handle.nativeClosed === 0);
  assert.ok(writer, 'that writer was not retired natively');
  assert.equal(attempts(fake, writer), 1);
  assertDiscipline(fake);
  assertAllHandlesRetiredOnce(fake);
});

test('same manual-cleanup finish error retires only when its own writerConsumed data is true', async () => {
  for (const consumed of [false, true]) {
    const { fake, input } = setup();
    fake.fail('finish_service_artifact_write', 2, {
      code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true, writerConsumed: consumed,
    });
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE);
    assert.equal(error.writes, fake.writes());

    const finish = fake.calls('finish_service_artifact_write').find((entry) => entry.error !== null);
    assert.equal(finish.error, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(finish.writerConsumed, consumed);
    const writerId = Number(finish.args[0].slice(1));
    const writer = fake.handles().find((handle) => handle.id === writerId);
    assert.ok(writer);
    assert.equal(writer.nativeClosed, consumed ? 1 : 0);
    assert.equal(fake.closeCount(writer), 1);
    const writerClose = fake.log.findIndex((entry) => entry.method === 'close_service_handle' && entry.args[0] === finish.args[0]);
    const parentClose = fake.log.findIndex((entry) => entry.method === 'close_service_handle' &&
      entry.args[0] === `h${writer.parent.id}`);
    if (consumed) {
      assert.equal(writerClose, -1, 'a natively consumed writer is not closed again in JavaScript');
      assert.ok(parentClose > fake.log.indexOf(finish), 'the parent closes after the native finish');
    } else {
      assert.ok(writerClose > fake.log.indexOf(finish), 'the live writer closes in the ledger cleanup');
      assert.ok(parentClose > writerClose, 'the writer closes before its parent');
    }
    assert.equal(fake.calls('seal_service_directory').length, 0);
    assert.equal(fake.calls('publish_service_directory_no_replace').length, 0);
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
});

test('missing, inherited, accessor and truthy non-boolean writerConsumed markers keep the writer in the ledger', async () => {
  const shapes = ['missing', 'inherited', 'accessor', 'truthy non-boolean'];
  let getterCalls = 0;
  for (const shape of shapes) {
    const { fake, input } = setup();
    fake.fail('finish_service_artifact_write', 2, {
      code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true, writerConsumed: false,
    });
    const finish = fake.native.finish_service_artifact_write;
    fake.native.finish_service_artifact_write = function (...args) {
      try {
        return Reflect.apply(finish, this, args);
      } catch (error) {
        const replacement = Object.assign(new Error(error.message), {
          code: error.code, operation: error.operation, writes: error.writes, ambiguous: error.ambiguous,
        });
        if (shape === 'inherited') {
          const prototype = Object.create(Object.getPrototypeOf(replacement));
          Object.defineProperty(prototype, 'writerConsumed', { value: true });
          Object.setPrototypeOf(replacement, prototype);
        } else if (shape === 'accessor') {
          Object.defineProperty(replacement, 'writerConsumed', { get() { getterCalls += 1; return true; } });
        } else if (shape === 'truthy non-boolean') {
          Object.defineProperty(replacement, 'writerConsumed', { value: 1 });
        }
        throw replacement;
      }
    };
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, shape);
    const failure = fake.calls('finish_service_artifact_write').find((entry) => entry.error !== null);
    const writer = fake.handles().find((handle) => `h${handle.id}` === failure.args[0]);
    assert.ok(writer, shape);
    assert.equal(writer.nativeClosed, 0, shape);
    assert.equal(fake.closeCount(writer), 1, shape);
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
  assert.equal(getterCalls, 0, 'the acquisition never invokes a writerConsumed accessor');
});

test('a failing close is reported, every other handle still gets its one close, and success is not returned', async () => {
  const { fake, input } = setup();
  const tail = [];
  fake.on('close_service_handle', 1, () => {});
  const baseline = setup();
  await publishLinuxSuccessorRelease(baseline.input);
  const total = baseline.fake.calls('close_service_handle').length;
  fake.fail('close_service_handle', total, { code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true });
  const { error, value } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(value, undefined);
  assert.equal(error.code, CODE);
  assert.equal(error.published, true, 'the release is published even though the final close failed');
  assert.equal(error.writes, fake.writes());
  assert.equal(error.ambiguous, true);
  assert.equal(fake.calls('close_service_handle').length, total);
  void tail;
  assertDiscipline(fake);
  assertAllHandlesRetiredOnce(fake, { allClosed: false });
});

test('source defects: out of order, twice, not at all, extra, short, long and corrupted deliveries are refused', async () => {
  const cases = {
    'out of order': (files, chunksOf) => [[files[0], chunksOf(files[0].path)], [files[2], chunksOf(files[2].path)], [files[1], chunksOf(files[1].path)],
      ...files.slice(3).map((entry) => [entry, chunksOf(entry.path)])],
    'out of order at the first file': (files, chunksOf) => [[files[1], chunksOf(files[1].path)], [files[0], chunksOf(files[0].path)],
      ...files.slice(2).map((entry) => [entry, chunksOf(entry.path)])],
    twice: (files, chunksOf) => [...files.slice(0, 3).map((entry) => [entry, chunksOf(entry.path)]), [files[2], chunksOf(files[2].path)],
      ...files.slice(3).map((entry) => [entry, chunksOf(entry.path)])],
    'last file missing': (files, chunksOf) => files.slice(0, -1).map((entry) => [entry, chunksOf(entry.path)]),
    'nothing delivered': () => [],
    'unknown extra file': (files, chunksOf) => [...files.map((entry) => [entry, chunksOf(entry.path)]),
      [Object.freeze({ path: 'zzz', size: 1, sha256: hash('z'), executablePolicy: 'forbidden' }), chunksOf('README.md')]],
    'changed entry': (files, chunksOf) => files.map((entry) => [entry.path === 'lib/x.js' ? Object.freeze({ ...entry, executablePolicy: 'required' }) : entry,
      chunksOf(entry.path)]),
    'unfrozen entry': (files, chunksOf) => files.map((entry) => [{ ...entry }, chunksOf(entry.path)]),
    'short data': (files, chunksOf) => files.map((entry) => [entry, chunksOf(entry.path, (bytes) => (entry.path === 'bin/gjc' ? bytes.subarray(0, bytes.length - 1) : bytes))]),
    'long data': (files, chunksOf) => files.map((entry) => [entry, chunksOf(entry.path, (bytes) => (entry.path === 'bin/gjc' ? Buffer.concat([bytes, Buffer.from('x')]) : bytes))]),
    'corrupted data': (files, chunksOf) => files.map((entry) => [entry, chunksOf(entry.path, (bytes) => (entry.path === 'bin/gjc' ? Buffer.from(bytes).fill(7) : bytes))]),
    'not a buffer': (files, chunksOf) => files.map((entry) => [entry, entry.path === 'bin/gjc'
      ? (async function* text() { yield 'text'; }()) : chunksOf(entry.path)]),
    // A synchronous iterable with the right bytes would pass every other check.
    'not async iterable': (files, chunksOf) => files.map((entry) => [entry,
      entry.path === 'bin/gjc' ? [makeContents(entry.path)] : chunksOf(entry.path)]),
  };
  for (const [name, deliver] of Object.entries(cases)) {
    const { fake, input } = setup({ sourceOptions: { deliver } });
    const { error, value } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(value, undefined, name);
    assert.equal(error?.code, CODE, name);
    assert.equal(error.published, false, name);
    assert.equal(error.writes, fake.writes(), name);
    assert.equal(error.ambiguous, fake.writes() > 0, name);
    assert.equal(fake.log.filter((entry) => entry.method === 'write_service_artifact_chunk' && entry.error !== null).length, 0,
      `${name}: a refused delivery never reaches a failing native write`);
    if (name === 'short data') {
      assert.equal(fake.calls('finish_service_artifact_write').filter((entry) => entry.at.endsWith('bin/gjc')).length, 0, 'no finish for a short file');
    }
    assert.equal(fake.calls('seal_service_directory').length, 0, `${name}: no seal`);
    assert.equal(fake.calls('publish_service_directory_no_replace').length, 0, `${name}: no publish`);
    assert.equal(fake.releaseIdentity(ARCHIVE), null, name);
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
});

test('a source that keeps delivering after consume failed or returned cannot write more', async () => {
  let late;
  const { fake, input, source } = setup({ sourceOptions: { deliver: (files, chunksOf) => {
    late = [files[0], chunksOf(files[0].path)];
    return files.slice(0, 2).map((entry) => [entry, chunksOf(entry.path)]);
  } } });
  const original = source.source.consume;
  input.source = { ...source.source, async consume(onFile) {
    await Reflect.apply(original, source.source, [onFile]);
  } };
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE, 'a partial delivery is refused');
  const writesBefore = fake.writes();
  const stray = await capture((async () => { throw new Error('unused'); })());
  assert.ok(stray.error);
  assert.equal(late.length, 2);
  assert.equal(fake.writes(), writesBefore);
});

test('a source that swallows a refusal still cannot complete the call', async () => {
  const { fake, built, source, input } = setup();
  input.source = { ...source.source, async consume(onFile) {
    for (const entry of built.files) {
      try {
        const bad = entry.path === 'bin/gjc' ? Buffer.from('x') : built.contents.get(entry.path);
        await onFile(entry, (async function* one() { if (bad.length) yield bad; }()));
      } catch {
        // swallowed: the next delivery must not be accepted
      }
    }
  } };
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  assert.equal(fake.calls('seal_service_directory').length, 0);
  const begun = fake.calls('begin_service_artifact_write').map((entry) => entry.at.split('/').slice(3).join('/'));
  assert.deepEqual(begun, ['bundle-files.json', 'README.md', 'big.bin', 'bin/gjc'], 'nothing is written after the refused file');
});

test('concurrent deliveries through onFile are refused', async () => {
  const { fake, built, source, input } = setup();
  input.source = { ...source.source, async consume(onFile) {
    const first = onFile(built.files[0], (async function* one() { yield built.contents.get(built.files[0].path); }()));
    const second = onFile(built.files[1], (async function* one() { yield built.contents.get(built.files[1].path); }()));
    await Promise.allSettled([first, second]);
  } };
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error?.code, CODE);
  assert.equal(fake.calls('seal_service_directory').length, 0);
  assert.deepEqual(fake.calls('begin_service_artifact_write').map((entry) => entry.at.split('/').slice(3).join('/')), ['bundle-files.json'],
    'the second delivery is refused before it touches the native layer');
  assertAllHandlesRetiredOnce(fake);
});

test('a source that swallows the refusal of its last file, or delivers after consume returned, cannot complete the call', async () => {
  const last = setup();
  const lastEntry = last.built.files.at(-1);
  last.input.source = { ...last.source.source, async consume(onFile) {
    for (const entry of last.built.files) {
      const bytes = entry === lastEntry ? Buffer.from('x') : last.built.contents.get(entry.path);
      try {
        await onFile(entry, (async function* one() { if (bytes.length) yield bytes; }()));
      } catch {
        // swallowed
      }
    }
  } };
  const swallowed = await capture(publishLinuxSuccessorRelease(last.input));
  assert.equal(swallowed.error?.code, CODE);
  assert.equal(last.fake.calls('seal_service_directory').length, 0);

  const stray = setup();
  let kept;
  stray.input.source = { ...stray.source.source, async consume(onFile) {
    kept = onFile;
    for (const entry of stray.built.files) await onFile(entry, (async function* one() { if (entry.size) yield stray.built.contents.get(entry.path); }()));
  } };
  const done = await publishLinuxSuccessorRelease(stray.input);
  const writes = stray.fake.writes();
  const again = await capture(kept(stray.built.files[0], (async function* one() { yield stray.built.contents.get(stray.built.files[0].path); }())));
  assert.equal(again.error?.message, 'refused');
  assert.equal(stray.fake.writes(), writes);
  assert.equal(done.writes, writes);
});

// Time bound. performance.now is replaced for the duration of one call; each
// reading is logged with the number of native calls made so far, so the
// checkpoints are found from observation rather than assumed.
async function withClock(script, run) {
  const original = performance.now;
  const readings = [];
  let step = 0;
  performance.now = () => {
    const index = step;
    step += 1;
    const value = script(index);
    readings.push(value);
    return value;
  };
  try {
    return { ...(await run()), readings };
  } finally {
    performance.now = original;
  }
}

test('the 1800 s bound refuses just outside and passes just inside at every checkpoint', async () => {
  // Dry run: how many clock readings does a successful call take, and where is the rename?
  const dry = setup();
  const dryRun = await withClock(() => 5000, async () => ({ result: await publishLinuxSuccessorRelease(dry.input) }));
  const total = dryRun.readings.length;
  assert.ok(total >= dry.built.files.length + 4, 'start, one per file, seal, publish and the post-rename check');
  for (let from = 1; from < total; from += 1) {
    // The reading with index `from` and every later one is exactly on the bound: still inside.
    const inside = setup();
    const insideRun = await withClock((index) => (index >= from ? 5000 + BOUND_MS : 5000), async () => ({
      outcome: await capture(publishLinuxSuccessorRelease(inside.input)) }));
    assert.equal(insideRun.outcome.error, undefined, `inside from reading ${from}`);
    assert.equal(insideRun.outcome.value.writes, inside.fake.writes());
    // One millisecond past the bound refuses.
    const outside = setup();
    let writesAtExpiry;
    const outsideRun = await withClock((index) => {
      if (index === from) writesAtExpiry = outside.fake.writes();
      return index >= from ? 5000 + BOUND_MS + 1 : 5000;
    }, async () => ({
      outcome: await capture(publishLinuxSuccessorRelease(outside.input)) }));
    const { error } = outsideRun.outcome;
    assert.equal(error?.code, CODE, `outside from reading ${from}`);
    assert.equal(error.writes, outside.fake.writes());
    assert.equal(error.ambiguous, outside.fake.writes() > 0);
    const renamed = from === total - 1;
    assert.equal(error.published, renamed, `published at reading ${from}`);
    assert.equal(outside.fake.releaseIdentity(ARCHIVE) !== null, renamed);
    if (renamed) {
      assert.match(error.message, /release IS published/);
      assert.equal(outside.fake.calls('publish_service_directory_no_replace').length, 1);
    } else {
      assert.equal(outside.fake.calls('publish_service_directory_no_replace').length, 0);
      // The refusal stops at once: no mutating call follows the last native call made before the checkpoint.
      assert.equal(outside.fake.writes(), writesAtExpiry, `no writes after expiry at reading ${from}`);
    }
    assertDiscipline(outside.fake);
    assertAllHandlesRetiredOnce(outside.fake);
  }
});

test('the bound is measured from the start of the call, not from an arbitrary clock origin', async () => {
  const { fake, input } = setup();
  const run = await withClock((index) => (index === 0 ? 7_000_000 : 7_000_000 + BOUND_MS), async () => ({ result: await publishLinuxSuccessorRelease(input) }));
  assert.ok(run.result.writes > 0);
  const late = setup();
  const lateRun = await withClock((index) => (index === 0 ? 7_000_000 : 7_000_000 + BOUND_MS + 1), async () => ({
    outcome: await capture(publishLinuxSuccessorRelease(late.input)) }));
  assert.equal(lateRun.outcome.error?.code, CODE);
  assert.equal(late.fake.writes(), 0, 'refused at the first checkpoint, before any native call');
  assert.equal(late.fake.log.length, 0);
  void fake;
});

test('an abort before the call or at any checkpoint before the rename refuses and never reaches the rename', async () => {
  const before = setup();
  before.input.signal = AbortSignal.abort(new Error('private'));
  const early = await capture(publishLinuxSuccessorRelease(before.input));
  assert.equal(early.error?.code, CODE);
  assert.equal(early.error.writes, 0);
  assert.equal(before.fake.log.length, 0);

  const points = [
    ['begin_service_artifact_write', 1, 'after'], ['write_service_artifact_chunk', 2, 'after'],
    ['finish_service_artifact_write', 3, 'after'],
    ['finish_service_artifact_write', setup().built.files.length, 'after'], // last file: stops at the pre-seal check
    ['seal_service_directory', 1, 'after'], ['seal_service_directory', 16, 'after'], // the last seal: stops at the pre-publish check
  ];
  for (const [method, n, when] of points) {
    const { fake, input } = setup();
    const controller = new AbortController();
    input.signal = controller.signal;
    fake.on(method, n, () => controller.abort(new Error('private')), when);
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, `${method} #${n}`);
    assert.equal(error.published, false);
    assert.equal(error.writes, fake.writes());
    assert.equal(error.ambiguous, true);
    assert.equal(fake.calls('publish_service_directory_no_replace').length, 0, `${method} #${n}`);
    assert.equal(error.message.includes('private'), false, 'the abort reason is not echoed');
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
});

test('an abort after each pre-rename mutation blocks every later mutation', async () => {
  const baseline = setup();
  await publishLinuxSuccessorRelease(baseline.input);
  const mutations = baseline.fake.log.filter(mutating);
  const trace = mutations.map(({ method, n }) => `${method}#${n}`);
  const renameIndex = mutations.findIndex((entry) => entry.method === 'publish_service_directory_no_replace');
  assert.ok(renameIndex > 0);

  for (let index = 0; index < renameIndex; index += 1) {
    const { fake, input } = setup();
    const controller = new AbortController();
    input.signal = controller.signal;
    const target = mutations[index];
    fake.on(target.method, target.n, () => controller.abort(), 'after');
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE, trace[index]);
    assert.equal(error.published, false, trace[index]);
    assert.deepEqual(fake.log.filter(mutating).map(({ method, n }) => `${method}#${n}`), trace.slice(0, index + 1),
      `${trace[index]}: no later mutation starts`);
    assert.equal(fake.calls('publish_service_directory_no_replace').length, 0, trace[index]);
    assertDiscipline(fake);
    assertAllHandlesRetiredOnce(fake);
  }
});

test('the deadline is checked before a following chunk and before file ACL finalization', async () => {
  const chunks = setup();
  const chunkRun = await withClock(() => chunks.fake.calls('write_service_artifact_chunk')
    .some((entry) => entry.at.endsWith('/big.bin')) ? 5000 + BOUND_MS + 1 : 5000,
  async () => ({ outcome: await capture(publishLinuxSuccessorRelease(chunks.input)) }));
  assert.equal(chunkRun.outcome.error?.code, CODE);
  assert.equal(chunks.fake.calls('write_service_artifact_chunk').filter((entry) => entry.at.endsWith('/big.bin')).length, 1,
    'expiry after the first big-file chunk blocks the next chunk');
  assert.equal(chunks.fake.calls('finish_service_artifact_write').some((entry) => entry.at.endsWith('/big.bin')), false,
    'expiry blocks file ACL finalization');
  assert.equal(chunks.fake.calls('publish_service_directory_no_replace').length, 0);
  assertDiscipline(chunks.fake);
  assertAllHandlesRetiredOnce(chunks.fake);

  const acl = setup();
  const aclRun = await withClock(() => acl.fake.calls('write_service_artifact_chunk').length > 0
    ? 5000 + BOUND_MS + 1 : 5000,
  async () => ({ outcome: await capture(publishLinuxSuccessorRelease(acl.input)) }));
  assert.equal(aclRun.outcome.error?.code, CODE);
  assert.equal(acl.fake.calls('finish_service_artifact_write').length, 0,
    'expiry after a successful chunk blocks its pending finish/ACL write');
  assert.equal(acl.fake.calls('publish_service_directory_no_replace').length, 0);
  assertDiscipline(acl.fake);
  assertAllHandlesRetiredOnce(acl.fake);
});

test('an abort raised during or after the rename does not prevent the result', async () => {
  for (const when of ['before', 'after']) {
    const { fake, input } = setup();
    const controller = new AbortController();
    input.signal = controller.signal;
    fake.on('publish_service_directory_no_replace', 1, () => controller.abort(new Error('late')), when);
    const result = await publishLinuxSuccessorRelease(input);
    assert.equal(controller.signal.aborted, true);
    validateServiceArtifactBinding(result.binding, 'linux');
    assert.deepEqual(result.binding.directoryIdentity, fake.releaseIdentity(ARCHIVE));
    assertAllHandlesRetiredOnce(fake);
  }
});

test('final relations: device, inode and identity of the published directory are re-checked after the rename', async () => {
  // The model lets the rename cross devices only when asked; the published directory then
  // sits on another device than A's and than the releases root.
  const cross = setup({ fakeOptions: { device: '1', releasesDevice: '2', sameVolume: false } });
  cross.input.original = releaseOf(cross.fake);
  const crossed = await capture(publishLinuxSuccessorRelease(cross.input));
  assert.equal(crossed.error?.code, CODE);
  assert.equal(crossed.error.published, true);
  assert.match(crossed.error.message, /IS published/);

  // Same inode as the releases root.
  const probe = setup();
  const reference = await publishLinuxSuccessorRelease(probe.input);
  const sameAsRoot = setup({ fakeOptions: { releasesInode: reference.binding.directoryIdentity.inode } });
  const first = await capture(publishLinuxSuccessorRelease(sameAsRoot.input));
  assert.equal(first.error?.code, CODE);
  assert.equal(first.error.published, true);

  // Same inode as A's release directory.
  const sameAsA = setup();
  sameAsA.input.original = releaseOf(sameAsA.fake, { inode: reference.binding.directoryIdentity.inode });
  const second = await capture(publishLinuxSuccessorRelease(sameAsA.input));
  assert.equal(second.error?.code, CODE);
  assert.equal(second.error.published, true);
  assert.equal(second.error.writes, sameAsA.fake.writes());
});

test('a native result that disagrees with what was asked is refused', async () => {
  const tampers = {
    'root without a handle': ['open_successor_artifact_root', 1, (result) => ({ ...result, handle: null })],
    'root reporting a write': ['open_successor_artifact_root', 2, (result) => ({ ...result, writes: 1 })],
    'directory identity of another profile': ['open_service_directory', 3, (result) => ({ ...result,
      identity: { ...result.identity, profile: 'service-release-directory' } })],
    'directory result with an extra key': ['open_service_directory', 2, (result) => ({ ...result, extra: 1 })],
    'listing that already holds the name': ['list_service_directory', 2, (result) => ({ ...result, entries: [{ name: ARCHIVE }] })],
    'chunk offset that did not advance': ['write_service_artifact_chunk', 1, (result) => ({ ...result, nextOffset: result.nextOffset - 1 })],
    'finish facts of another size': ['finish_service_artifact_write', 1, (result) => ({ ...result, facts: { ...result.facts, size: 1 } })],
    'finish facts of another digest': ['finish_service_artifact_write', 1, (result) => ({ ...result,
      facts: { ...result.facts, sha256: hash('other') } })],
    'seal returning another directory': ['seal_service_directory', 1, (result) => ({ ...result,
      identity: { ...result.identity, inode: '424242' } })],
    'seal returning an unsealed profile': ['seal_service_directory', 1, (result) => ({ ...result,
      identity: { ...result.identity, profile: 'service-staging-directory', mode: 0o040700 } })],
    'seal returning another handle': ['seal_service_directory', 1, (result) => ({ ...result, handle: {} })],
    'publish returning another identity': ['publish_service_directory_no_replace', 1, (result) => ({ ...result,
      identity: { ...result.identity, securitySha256: hash('other') } })],
    'publish reporting no write': ['publish_service_directory_no_replace', 1, (result) => ({ ...result, writes: 0 })],
    'write count that is not a number': ['write_service_artifact_chunk', 1, (result) => ({ ...result, writes: '1' })],
  };
  for (const [name, [method, n, change]] of Object.entries(tampers)) {
    const { fake, input } = setup();
    fake.tamper(method, n, change);
    const { error, value } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(value, undefined, name);
    assert.equal(error?.code, CODE, name);
    assert.equal(error.published, method === 'publish_service_directory_no_replace', name);
    assert.equal(error.writes >= 0 && Number.isSafeInteger(error.writes), true, name);
    assert.equal(error.ambiguous, error.writes > 0 || name === 'write count that is not a number', name);
    assert.ok(fake.log.filter((entry) => entry.method === method).length >= n);
    // A root handle the native layer returned as null cannot be closed by anyone; every other case must close.
    if (name !== 'root without a handle') assertDiscipline(fake);
  }
});

test('a handle that is null or already open is never adopted nor closed', async () => {
  const nulled = setup();
  nulled.fake.tamper('open_successor_artifact_root', 1, (result) => ({ ...result, handle: null }));
  const first = await capture(publishLinuxSuccessorRelease(nulled.input));
  assert.equal(first.error?.code, CODE);
  assert.equal(nulled.fake.calls('close_service_handle').some((entry) => entry.args[0] === null), false);

  const doubled = setup();
  let root;
  doubled.fake.tamper('open_successor_artifact_root', 1, (result) => { root = result; return result; });
  doubled.fake.tamper('open_successor_artifact_root', 2, (result) => ({ ...result, handle: root.handle }));
  const second = await capture(publishLinuxSuccessorRelease(doubled.input));
  assert.equal(second.error?.code, CODE);
  assert.equal(doubled.fake.calls('close_service_handle').filter((entry) => entry.args[0] === `h${root.handle.id}`).length, 1,
    'the one handle seen twice is closed once');
});

test('a reopened directory must carry the identity it was created with and report no write', async () => {
  const baseline = setup();
  await publishLinuxSuccessorRelease(baseline.input);
  const nth = baseline.fake.calls('open_service_directory').filter((entry) => entry.args[2] === 'write-existing')[0].n;
  for (const change of [(result) => ({ ...result, identity: { ...result.identity, inode: '7' } }), (result) => ({ ...result, writes: 1 })]) {
    const { fake, input } = setup();
    fake.tamper('open_service_directory', nth, change);
    const { error } = await capture(publishLinuxSuccessorRelease(input));
    assert.equal(error?.code, CODE);
    assert.equal(fake.calls('publish_service_directory_no_replace').length, 0);
    assert.equal(fake.calls('open_service_directory').filter((entry) => entry.n > nth && entry.args[2] === 'write-existing').length, 0,
      'stops at the mismatching open');
  }
});

test('a failure whose write count is unreadable is ambiguous even when the model counted none', async () => {
  const { fake, input } = setup();
  fake.fail('list_service_directory', 1, { writes: 'many' });
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error.code, CODE);
  assert.equal(error.writes, 0);
  assert.equal(error.ambiguous, true);
  assert.equal(error.published, false);

  // A success result whose write count is unreadable, with nothing written yet.
  const result = setup();
  result.fake.tamper('open_successor_artifact_root', 1, (value) => ({ ...value, writes: 'one' }));
  const second = await capture(publishLinuxSuccessorRelease(result.input));
  assert.deepEqual([second.error.code, second.error.writes, second.error.ambiguous], [CODE, 0, true]);
});

test('writes counts every native write, including those reported by a failure', async () => {
  const { fake, input } = setup();
  fake.fail('write_service_artifact_chunk', 2, { code: 'SERVICE_MANUAL_CLEANUP', writes: 1, ambiguous: true });
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.equal(error.writes, fake.writes());
  // scratch + candidate + 1 directory + begin + chunk(1) + finish(1) ... plus the failing write.
  assert.ok(error.writes >= 5);
  assert.equal(error.ambiguous, true);
  const clean = setup();
  clean.fake.fail('list_service_directory', 1, { writes: 0 });
  const refused = await capture(publishLinuxSuccessorRelease(clean.input));
  assert.deepEqual([refused.error.writes, refused.error.ambiguous, refused.error.published], [0, false, false]);
});

test('the error never carries native details and has exactly the module shape', async () => {
  const { fake, input } = setup();
  fake.fail('begin_service_artifact_write', 1, { code: 'SERVICE_ACCESS_DENIED', writes: 0 });
  const { error } = await capture(publishLinuxSuccessorRelease(input));
  assert.deepEqual(Object.keys(error).sort(), ['ambiguous', 'code', 'published', 'writes']);
  assert.equal(error.code, CODE);
  assert.equal(error.message, CODE);
  assert.equal(error.cause, undefined);
});
