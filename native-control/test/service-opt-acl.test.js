import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync, closeSync, constants, fstatSync, linkSync, mkdirSync, mkdtempSync, openSync,
  readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, truncateSync, utimesSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const skip = process.platform !== 'linux' || process.getuid?.() !== 1000 || process.geteuid?.() !== 1000
  ? 'requires Linux UID 1000 and the native build toolchain' : false;

function temporaryFixture(context) {
  const cwd = mkdtempSync(join(tmpdir(), 'gjc-opt-acl-'));
  const fd = openSync(cwd, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  context.after(() => {
    closeSync(fd);
    rmSync(cwd, { recursive: true, force: true });
  });
  const st = fstatSync(fd, { bigint: true });
  assert.equal(st.uid, 1000n);
  assert.equal(st.mode & 0o7777n, 0o700n);
  writeFileSync(join(cwd, 'fixture.cc'),
    `constexpr int fixtureFd = ${fd};
constexpr auto fixtureDevice = ${st.dev}ULL, fixtureInode = ${st.ino}ULL;
constexpr char fixtureBase[] = "base";
#include "service-opt-acl.test.cc"
`);
  return cwd;
}

function buildFixture(cwd, name, defines = []) {
  writeFileSync(join(cwd, 'binding.gyp'), JSON.stringify({
    targets: [{
      target_name: name, sources: ['fixture.cc'],
      include_dirs: [cwd, fileURLToPath(new URL('.', import.meta.url)),
        fileURLToPath(new URL('../src/', import.meta.url))],
      cflags_cc: ['-std=c++17', '-fexceptions'], 'cflags_cc!': ['-fno-exceptions'],
      defines: ['NAPI_VERSION=8', ...defines], libraries: ['-lacl'],
    }],
  }));
  const headers = process.env.npm_config_nodedir ?? join(process.execPath, '..', '..');
  assert.ok(isAbsolute(headers), 'provide an absolute local npm_config_nodedir');
  execFileSync(process.execPath, [require.resolve('node-gyp/bin/node-gyp.js'), 'rebuild', `--nodedir=${headers}`], {
    cwd, timeout: 120_000, maxBuffer: 2 * 1024 * 1024,
    env: { PATH: process.env.PATH, HOME: cwd, TMPDIR: cwd, XDG_CACHE_HOME: cwd, npm_config_offline: 'true' },
  });
  return require(join(cwd, 'build', 'Release', `${name}.node`));
}

function addonSource() {
  return readFileSync(new URL('../src/addon.cc', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
}

test('Linux native artifact policy excludes non-root writers and keeps control ACLs', { skip }, (context) => {
  const cwd = temporaryFixture(context);
  mkdirSync(join(cwd, 'base'), { mode: 0o700 });
  // Substitute the fixed OS prefix proof in a private translation unit.
  // The real held/named ACL, lock, witness and recursive checks still run.
  const source = addonSource();
  const prepare = `base_state = PrepareServiceBaseContainer(
        root->root_kind, root->roles, false,
        &base_writes, &prepared_base);`;
  const reopen = `!ServiceStoreOpenFixedParent(
          root->fixed_parent_path, false, &named_parent)`;
  assert.equal(source.split(prepare).length, 2);
  assert.equal(source.split(reopen).length, 2);
  const owned = source.replace(prepare, `++rootChecks;
    if (root->fixed_parent_path != fixtureBase ||
        !CaptureServiceStoreIdentity(root->binding_parent, root->roles,
            ServiceAclProfile::InternalContainerDirectory, &prepared_base)) return false;
    base_state = ServiceContainerState::Ready;`).replace(reopen,
    '(named_parent = openat(fixtureFd, fixtureBase, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0');
  // Map the system role to the fixture owner only for the private I/O cases.
  // Use the real ACL setter, fsync, read-back, identity and hash paths.
  const create = owned.indexOf('bool CreateServiceStoreFile(');
  assert.ok(create > 0);
  const ioSource = owned.slice(0, create).replace(
    'if (LinuxArtifactProfile(profile)) {\n    // Never adopt',
    'if (LinuxArtifactProfile(profile) && roles.system != geteuid()) {\n    // Never adopt',
  ) + owned.slice(create).replace(
    'if (LinuxArtifactProfile(profile) && !LinuxArtifactMutationActor(roles))',
    'if (LinuxArtifactProfile(profile) && roles.system != geteuid() && !LinuxArtifactMutationActor(roles))',
  ).replace('read(handle, buffer.data(), buffer.size());',
    'FixtureRead(handle, buffer.data(), buffer.size());');
  writeFileSync(join(cwd, 'owned-addon.cc'), ioSource);
  // Compile the finish body directly, between the N-API input and error paths.
  const finish = source.indexOf('napi_value FinishServiceArtifactWrite(');
  const start = source.indexOf('uint32_t writes = 0;', finish);
  const end = source.indexOf('if (!valid) {\n    writer->poisoned = true;', start);
  assert.ok(finish > 0 && start > finish && end > start);
  assert.match(source.slice(end, end + 300), /"SERVICE_MANUAL_CLEANUP",\s*"finish_service_artifact_write", writes, true/);
  writeFileSync(join(cwd, 'finish.inc'), source.slice(start, end));
  assert.match(source, /empty, &identity, &writes, &file\) \|\|\s*#ifdef GJC_SUCCESSOR_LOCKS\s*successor_retirement_uncertain \|\|\s*#endif\s*!FlushServiceStoreDirectory\(parent->object\)\) \{[^}]*"SERVICE_MANUAL_CLEANUP",\s*"begin_service_artifact_write", writes, writes != 0/);
  const fixture = buildFixture(cwd, 'opt_acl');
  assert.equal(fixture.profiles, 8);
  assert.equal(fixture.deepRootChecks, 1);
  assert.equal(fixture.targetAndLockChecks, 2);
  assert.equal(fixture.stateChecks, 1);
  assert.equal(fixture.simpleLookups, 1);
  assert.equal(fixture.simpleGroupLists, 0);
  assert.equal(fixture.ioChecks, 1);
});

function buildController(cwd) {
  let source = addonSource();
  // Unit seam only: map the artifact owner to UID 1000, replace registered
  // anchors with local named objects. Do not replace session/lock checks.
  for (const [before, after] of [
    ['roles.system == 0 && getuid() == 0 && geteuid() == 0;',
      'roles.system == 1000 && getuid() == 1000 && geteuid() == 1000;'],
    ['return metadata.st_uid == 0 &&\n      !(metadata.st_mode &',
      'return metadata.st_uid == 1000 &&\n      !(metadata.st_mode &'],
    ['roles.system != 0 || !LinuxArtifactMetadataSafe(metadata)',
      'roles.system != 1000 || !LinuxArtifactMetadataSafe(metadata)'],
    ['read(handle, buffer.data(), buffer.size());', 'FixtureUnexpectedRead(handle, buffer.data(), buffer.size());'],
    ['if (closedir(stream) != 0 && directory->root_kind == "staging")',
      'if (FixtureClosedir(stream) != 0 && directory->root_kind == "staging")'],
    ['#include "service-install-batch-linux.inc"', '#include "install-batch-fixture.inc"'],
    ['napi_property_descriptor methods[] = {\n    {"open_verified_parent"',
      'return InstallFixtureInit(env, exports);\n  napi_property_descriptor methods[] = {\n    {"open_verified_parent"'],
    ['bool RevalidateServiceStoreHandle(ServiceStoreHandle* handle) {',
      `bool FixtureAnchor(ServiceStoreHandle*);
bool RevalidateServiceStoreHandle(ServiceStoreHandle* handle) {
  if (handle && (handle->kind == ServiceStoreHandleKind::Root ||
                 handle->kind == ServiceStoreHandleKind::Lock)) return FixtureAnchor(handle);`],
  ]) {
    assert.equal(source.split(before).length, 2, before);
    source = source.replace(before, after);
  }
  writeFileSync(join(cwd, 'owned-addon.cc'), source);
  return buildFixture(cwd, 'install_acl', ['GJC_INSTALL_SESSION_V3=1']);
}

const binding = {
  serviceKey: `bot-${'a'.repeat(64)}`, transactionNonce: 'b'.repeat(32),
  bindingSha256: 'c'.repeat(64), archiveSha256: 'd'.repeat(64), deadlineMs: 100124, files: 1, bytes: 3,
};
const scratchName = `${binding.serviceKey}-${binding.transactionNonce}-application`;
const inventory = 'bundle-files.json';
const invalid = { code: 'SERVICE_INVALID', writes: 0, ambiguous: false };
const manual = (writes) => ({ code: 'SERVICE_MANUAL_CLEANUP', writes, ambiguous: true });
const deadline = { ...invalid, code: 'SERVICE_ACQUISITION_DEADLINE_EXCEEDED' };

test('Linux V3 native unit: local identity, frame, close, original barrier and publication faults', {
  skip: skip || (process.arch !== 'x64' && 'requires x64'),
}, (context) => {
  const cwd = temporaryFixture(context);
  const f = buildController(cwd);
  let index = 0;
  function run(check, overrides = {}) {
    const anchors = f.create(++index);
    const { staging, releases, artifact, 'service-key': service } = anchors;
    const base = join(cwd, String(index));
    if (index === 1) {
      // What the store receives for its own records: size and times of files only.
      const control = f.control(releases);
      const [child, record, ...others] = f.list(control, 10, artifact).entries;
      f.close(control);
      f.fault('');
      assert.deepEqual([Object.keys(child), Object.keys(record), others], [['name', 'identity'], ['name', 'state', 'identity'], []]);
      assert.deepEqual([child.name, record.name, record.state.split(':')[1]], ['child', 'record', record.identity.inode]);
    }
    const path = join(base, 'staging', scratchName, 'candidate');
    const destination = join(base, 'releases', binding.archiveSha256);
    const open = (parent, name) => f.open(parent, name, 'create-new', null, artifact);
    const scratch = open(staging, scratchName);
    const root = open(scratch.handle, 'candidate');
    f.watch(root.handle);
    assert.equal(f.trace(), 'sync sync sync sync');
    assert.equal(root.identity.mode & 0o777, 0o700);
    f.fault('');
    const begin = (params) => f.begin_install_v3(root.handle, artifact, params);
    if (index === 1) {
      for (const bad of [{ files: 0 }, { bytes: 0 }, { deadlineMs: 100123 }, { deadlineMs: 700124 },
        { transactionNonce: 'e'.repeat(32) }, { archiveSha256: 'bad' }, { serviceKey: 'bot' }]) {
        assert.throws(() => begin({ ...binding, ...bad }), { ...invalid, operation: 'begin_install_v3' });
      }
    }
    const { session, writes } = begin({ ...binding, ...overrides });
    assert.equal(writes, 0);
    const consume = (extra = {}) => f.consume_install_v3(session, {
      parentHandle: root.handle, name: inventory, size: 3, executable: false,
      offset: 0, data: Buffer.from('abc'), final: true, ...extra,
    });
    const list = (dir = root) => f.list(dir.handle, 10, artifact).entries;
    const seal = (dir = root) => f.seal_install_v3(session, dir.handle, dir.identity);
    const publish = (sourceIdentity) => f.publish_install_v3(session, releases,
      { sourceIdentity, bindingSha256: binding.bindingSha256 });
    const closeError = check({ root, scratch, artifact, session, path, destination,
      begin, consume, list, seal, publish, open });
    const close = () => f.close_install_v3(session);
    if (closeError) assert.throws(close, closeError);
    else assert.deepEqual(close(), { writes: 0 });
    assert.throws(close, invalid);
    for (const handle of [root.handle, scratch.handle, service, artifact, releases, staging]) f.close(handle);
  }

  const limit = 1024 * 1024;
  run(({ root, scratch, artifact, path, begin, consume, list, seal, open }) => {
    assert.throws(() => begin(binding), invalid);
    assert.throws(() => f.open(scratch.handle, 'candidate', 'write-existing', root.identity, artifact),
      { code: 'SERVICE_ACCESS_DENIED' });
    assert.throws(() => f.generic(root.handle, 'single', 3, binding.archiveSha256, artifact), invalid);
    const first = consume();
    assert.equal(first.writes, 4);
    const child = open(root.handle, 'nested');
    const data = Buffer.alloc(limit, 42);
    const frame = { parentHandle: child.handle, name: 'bin', size: limit + 1, executable: true };
    assert.deepEqual(consume({ ...frame, data, final: false }), { writes: 3, identity: null });
    const last = consume({ ...frame, offset: limit, data: Buffer.from('!') });
    assert.equal(last.writes, 1);
    assert.equal(last.identity.profile, 'service-release-executable');
    const file = join(path, 'nested', 'bin');
    const st = statSync(file, { bigint: true });
    assert.deepEqual(readFileSync(file), Buffer.concat([data, Buffer.from('!')]));
    assert.equal(last.identity.inode, String(st.ino));
    assert.equal(last.identity.device, String(st.dev));
    assert.equal(last.identity.mode, Number(st.mode));
    assert.equal(last.identity.owner, 'uid:1000');
    assert.match(last.identity.securitySha256, /^[0-9a-f]{64}$/);
    assert.equal(consume({ name: 'empty', size: 0, data: Buffer.alloc(0) }).writes, 3);
    assert.deepEqual(list(child), [{ name: 'bin', size: limit + 1, identity: last.identity }]);
    const nested = seal(child);
    f.close(child.handle);
    const entries = list();
    assert.deepEqual(entries.find((entry) => entry.name === inventory).identity, first.identity);
    assert.deepEqual(entries.find((entry) => entry.name === 'nested').identity, nested.identity);
    assert.equal(f.trace(), 'write close write write close close');
    assert.equal(seal().writes, 1);
    assert.equal(f.trace(), 'write close write write close close barrier');
  }, { files: 3, bytes: limit + 4 });

  function assertStopped({ root, destination, seal, publish }, trace) {
    assert.throws(() => seal(), { ...invalid, operation: 'seal_install_v3' });
    assert.throws(() => publish(root.identity), { ...invalid, operation: 'publish_install_v3' });
    assert.equal(f.trace(), trace); // no barrier, rename or parent sync
    assert.throws(() => statSync(destination), { code: 'ENOENT' });
  }

  // An attached zero-byte frame succeeds above. Keep size, offset, final,
  // inventory ordering and budget valid so only detachment disqualifies it.
  run((state) => {
    const { consume, path } = state;
    consume();
    const backing = new ArrayBuffer(1);
    const data = Buffer.from(backing);
    structuredClone(backing, { transfer: [backing] });
    assert.equal(data.length, 0);
    assert.throws(() => consume({ name: 'empty', size: 0, data }),
      { ...invalid, operation: 'consume_install_v3' });
    assert.deepEqual(readdirSync(path), [inventory]);
    assertStopped(state, 'write close detached');
  }, { files: 2 });

  run((state) => {
    const { consume, open, root, path } = state;
    consume();
    const child = open(root.handle, 'nested');
    f.wrongNonce(child.handle);
    assert.throws(() => consume({ parentHandle: child.handle, name: 'bin' }),
      { ...invalid, operation: 'consume_install_v3' });
    assert.deepEqual(readdirSync(join(path, 'nested')), []);
    f.close(child.handle);
    assertStopped(state, 'write close');
  }, { files: 2, bytes: 6 });

  run((state) => {
    state.consume({ data: Buffer.from('a'), final: false });
    f.fault('mount');
    assert.throws(() => state.consume({ offset: 1, data: Buffer.from('bc') }),
      { ...manual(0), operation: 'consume_install_v3' });
    assert.equal(readFileSync(join(state.path, inventory), 'utf8'), 'a');
    assertStopped(state, 'mount close');
  });

  for (const fault of ['mount', 'closedir']) {
    run((state) => {
      state.consume();
      f.fault(fault);
      const stale = { code: 'SERVICE_STALE', operation: 'list_service_directory', writes: 0, ambiguous: true };
      assert.throws(() => state.list(), stale);
      assert.equal(f.trace(), fault);
      f.fault('');
      assert.throws(() => state.list(), stale); // clearing the fault cannot revive the session
      assertStopped(state, '');
    });
  }

  for (const bad of [
    { name: 'other' }, { executable: true }, { offset: 1, data: Buffer.from('bc') },
    { name: '../outside' }, { name: 'bad\0name' }, { parentHandle: {} }, { extra: true },
    { data: new Uint8Array(3) }, { data: Buffer.from(new SharedArrayBuffer(3)) },
    { data: Buffer.alloc(0) }, { data: Buffer.alloc(4) }, { final: false }, { size: 3.5 },
    { size: limit + 1, data: Buffer.alloc(limit + 1) }, { size: 2 ** 31 + 1 },
  ]) {
    run(({ consume, path }) => {
      assert.throws(() => consume(bad), { ...invalid, operation: 'consume_install_v3' });
      assert.throws(() => consume(), invalid);
      assert.deepEqual(readdirSync(path), []);
      assert.equal(f.trace(), '');
    }, { bytes: bad.size === limit + 1 ? limit + 1 : 3 });
  }

  for (const [fault, writes, events] of [
    ['stage', 1, 'close'], ['release', 3, 'write close'], ['zero', 2, 'write close'],
    ['oversized', 3, 'write close'], ['partial', 3, 'write write close'],
    ['expire-write', 3, 'write close'], ['close', 4, 'write close'],
  ]) {
    run(({ consume }) => {
      f.fault(fault);
      assert.throws(() => consume(), manual(writes), fault);
      assert.equal(f.trace(), events, fault);
      if (fault === 'close') return manual(0);
    });
    assert.equal(f.trace(), events, fault);
  }

  for (const drift of ['size', 'acl', 'link', 'name', 'state', 'offset', 'expired', 'parent']) {
    run(({ consume, path }) => {
      consume({ data: Buffer.from('a'), final: false });
      const file = join(path, inventory);
      if (drift === 'size') truncateSync(file, 0);
      if (drift === 'acl') chmodSync(file, 0o600);
      if (drift === 'link') linkSync(file, join(path, 'alias'));
      if (drift === 'state') utimesSync(file, 1, 1);
      if (drift === 'name') {
        renameSync(file, join(path, 'old'));
        symlinkSync('old', file);
      }
      if (drift === 'parent') renameSync(path, `${path}-moved`);
      f.fault(drift === 'expired' ? 'expired' : '');
      assert.throws(() => consume({ data: Buffer.from('bc'), offset: drift === 'offset' ? 0 : 1,
        final: drift !== 'offset' }), manual(0), drift);
      assert.equal(f.trace(), 'close', drift);
    });
  }

  run(({ consume, seal }) => {
    f.fault('interrupt');
    assert.equal(consume().writes, 4);
    assert.throws(() => seal(), invalid); // no stable listing
    assert.equal(f.trace(), 'write write close');
  });
  run(({ consume }) => {
    consume({ data: Buffer.from('a'), final: false });
    f.fault('close');
    return manual(0);
  });
  assert.equal(f.trace(), 'close');
  run(({ path, consume }) => {
    const file = join(path, inventory);
    symlinkSync('missing', file);
    assert.throws(() => consume(), { ...invalid, code: 'SERVICE_ALREADY_EXISTS' });
    assert.deepEqual(readdirSync(path), [inventory]);
    assert.equal(f.trace(), '');
  });
  for (const fault of ['EIO', 'ENOSPC', 'EINTR', 'lock', 'layout', 'expire-barrier', 'expired']) {
    run(({ consume, list, seal }) => {
      consume();
      list();
      f.fault(fault);
      assert.throws(() => seal(), fault === 'expired' ? deadline : manual(1), fault);
      assert.throws(() => seal());
      assert.equal(f.trace(), fault === 'expired' ? '' : fault === 'layout' ? 'barrier changed' : 'barrier');
    });
  }

  for (const fault of ['', 'source', 'destination', 'both', 'close', 'late-error', 'expire-rename', 'expired', 'exists']) {
    run(({ consume, list, seal, publish, destination, path }) => {
      consume();
      list();
      const { identity } = seal();
      assert.equal(f.trace(), 'write close barrier');
      f.fault(fault);
      const submit = () => publish(identity);
      if (fault === 'exists' || fault === 'expired') {
        if (fault === 'exists') mkdirSync(destination);
        assert.throws(submit, fault === 'expired' ? deadline : { ...invalid, code: 'SERVICE_ALREADY_EXISTS' });
        assert.equal(f.trace(), '');
        assert.equal(readFileSync(join(path, inventory), 'utf8'), 'abc');
        return;
      }
      if (!fault || fault === 'expire-rename') assert.equal(submit().writes, 1);
      else assert.throws(submit, manual(fault === 'late-error' ? 0 : 1), fault);
      assert.throws(submit);
      assert.equal(f.trace(), fault === 'late-error' ? 'rename source destination' : 'rename source destination close');
      assert.equal(readFileSync(join(destination, inventory), 'utf8'), 'abc');
      assert.throws(() => statSync(path), { code: 'ENOENT' });
      if (fault === 'late-error') return manual(0);
    });
  }
});
