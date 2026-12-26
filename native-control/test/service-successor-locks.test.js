import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, closeSync, constants, fstatSync, linkSync, mkdtempSync, openSync,
  readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertSuccessorNativeExports } from '../src/service-successor-native-provenance.js';

const require = createRequire(import.meta.url);
const linux = process.platform === 'linux' && process.arch === 'x64';
const skip = !linux || process.getuid() !== 1000 || process.geteuid() !== 1000;
const invalid = { code: 'SERVICE_INVALID', writes: 0 };
const stale = { code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true };

function replace(source, from, to) {
  assert.equal(source.split(from).length, 2, from);
  return source.replace(from, to);
}

function build(t, { child = false, failClose = false, fullRoot = false } = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'gjc-lock-probe-'));
  const fd = openSync(cwd, constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY);
  t.after(() => { closeSync(fd); rmSync(cwd, { recursive: true, force: true }); });
  const st = fstatSync(fd, { bigint: true });
  assert.equal(st.mode & 0o777n, 0o700n);
  const src = fileURLToPath(new URL('../src/', import.meta.url));
  const fixtures = fileURLToPath(new URL('../test-fixtures/', import.meta.url));
  let addon = readFileSync(join(src, 'addon.cc'), 'utf8').replaceAll('\r\n', '\n');
  // Use a private owned directory instead of /var/lib and the real nonroot
  // fixture actor. Keep the original registration, syscall and witness checks.
  addon = replace(addon, '#include "service-successor-locks-linux.inc"', `
constexpr int fixtureFd = ${child ? 3 : fd};
constexpr auto fixtureDevice = ${st.dev}ULL, fixtureInode = ${st.ino}ULL;
bool FixturePrivateRoot();
void FixtureChecked(ServiceStoreHandle* handle);
#include "service-successor-locks-linux.inc"`);
  const control = readFileSync(join(src, 'service-successor-locks-linux.inc'), 'utf8');
  writeFileSync(join(cwd, 'service-successor-locks-linux.inc'), replace(control,
    'bool SuccessorActor(const InventoryRoles& roles) {',
    'bool SuccessorActor(const InventoryRoles& roles) { return FixturePrivateRoot() && !successor_retirement_uncertain;'));
  if (fullRoot) {
    // Run the root check beyond the origin records. The container is a private
    // directory instead of /var/lib/gjc-remote. The actor check, the checks of
    // /var/lib and the container witness do not run here.
    for (const [before, after] of [
      [`base_state = PrepareServiceBaseContainer(
        root->root_kind, root->roles, false,
        &base_writes, &prepared_base);`, `FixtureChecked(root);
    if (!CaptureServiceStoreIdentity(root->binding_parent, root->roles,
            ServiceAclProfile::InternalContainerDirectory, &prepared_base)) return false;
    base_state = ServiceContainerState::Ready;`],
      [`!ServiceStoreOpenFixedParent(
          root->fixed_parent_path, false, &named_parent)`,
        '(named_parent = openat(fixtureFd, "base", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0'],
      [`  if (!ServiceStoreOpenRelativeFile(
          handle->root->object, handle->witness_name,`, `  FixtureChecked(handle);
  if (!ServiceStoreOpenRelativeFile(
          handle->root->object, handle->witness_name,`],
      ['const int result = ::close(fd);',
        'int result = ::close(fd); if (fixtureLoseClose > 0 && --fixtureLoseClose == 0) result = -1;'],
      ['int close(int fd) {', 'uint32_t fixtureLoseClose = 0;\nint close(int fd) {'],
    ]) addon = replace(addon, before, after);
  } else {
    addon = replace(addon, 'if (!CheckSuccessorOrigin(root)) return false;', 'return CheckSuccessorOrigin(root);');
  }
  addon = replace(addon, 'napi_value NativeControlContract(napi_env env, napi_callback_info) {',
    '#include "successor-lock-fixture.inc"\nnapi_value NativeControlContract(napi_env env, napi_callback_info) {');
  addon = replace(addon, '"open_successor_control", nullptr, SuccessorOpenControl,',
    (fullRoot ? ['Trace', 'MoveLocksAfter', 'LoseClose', 'Poison', 'RetakeFlock'] : []).map((name) =>
      `"${name[0].toLowerCase()}${name.slice(1)}", nullptr, Fixture${name}, nullptr, nullptr, nullptr, napi_default, nullptr},\n    {`).join('') +
    '"drop", nullptr, FixtureDropFlock, nullptr, nullptr, nullptr, napi_default, nullptr},\n    {"fixture", nullptr, FixtureControl,');
  if (failClose) {
    // Inject a lost acknowledgement after release, never retry a numeric fd.
    addon = replace(addon, 'const int result = ::close(fd);',
      'int result = ::close(fd); if (fixtureLostFd == fd) { fixtureLostFd = -1; result = -1; }');
    addon = replace(addon, 'int close(int fd) {', 'int fixtureLostFd = -1;\nint close(int fd) {');
    addon = replace(addon, 'const bool lost = handle->kind == ServiceStoreHandleKind::Lock',
      'if (handle->lock_held) fixtureLostFd = handle->object;\n  const bool lost = handle->kind == ServiceStoreHandleKind::Lock');
  }
  writeFileSync(join(cwd, 'fixture.cc'), addon);
  const headers = process.env.npm_config_nodedir ?? resolve(dirname(process.execPath), '..');
  const binary = join(cwd, 'fixture.node');
  execFileSync('/usr/bin/g++', ['-std=c++17', '-fexceptions', '-fPIC', '-shared', '-O1', '-DNAPI_VERSION=8',
    '-DGJC_SUCCESSOR_LOCKS=1', ...(fullRoot ? ['-DFIXTURE_FULL_ROOT=1'] : []), '-I', join(headers, 'include/node'), '-I', src, '-I', fixtures, 'fixture.cc', '-lacl', '-o', binary],
  { cwd, timeout: 120000, env: { PATH: '/usr/bin:/bin', TMPDIR: cwd } });
  if (child) return { binary, cwd, fd };
  const addonUnderTest = require(binary);
  const origin = addonUnderTest.fixture();
  const acquire = (scope, pair = origin[scope], key = scope === 'service-key' ? origin.key : null) => {
    const result = addonUnderTest.acquire_successor_lock(origin.handle, scope, key, pair);
    assert.equal(result.writes, 0);
    assert.deepEqual(result.identity, pair.lock);
    return result.handle;
  };
  return { cwd, origin, acquire, addon: addonUnderTest, close: addonUnderTest.close_service_handle, drop: addonUnderTest.drop };
}

test('successor binary has no first-install or stock authority', { skip: !linux }, () => {
  const addon = require('../build/Release/native_successor_controller.node');
  assertSuccessorNativeExports(addon);
  assert.throws(() => addon.open_successor_control('control', {}, 'create-new'), invalid);
  assert.throws(() => addon.acquire_successor_lock({}, 'artifact', null, 'exclusive'), invalid);
  assert.throws(() => addon.close_service_handle({}), invalid);
});

test('successor session v2 keeps the lock surface and refuses every new export without three held locks', { skip: !linux }, () => {
  const addon = require('../build/Release/native_successor_controller.node');
  // Real binary, no fixture: nothing is held, so the shared gate must refuse first.
  for (const name of ['open_successor_artifact_root', 'open_service_directory', 'read_service_file',
    'list_service_directory', 'publish_service_file_atomic', 'remove_service_object_exact',
    'begin_service_artifact_write', 'write_service_artifact_chunk', 'finish_service_artifact_write',
    'seal_service_directory', 'publish_service_directory_no_replace', 'open_service_external_root',
    'read_service_external_object', 'read_file_facts_no_follow', 'verify_exact_service_acl',
    'open_linux_service_scope', 'read_linux_service_object', 'publish_linux_service_object',
    'remove_linux_service_object', 'read_boot_id', 'read_process_facts', 'read_linux_service_cgroup']) {
    assert.throws(() => addon[name](...new Array(addon.native_control_contract().capabilitySignatures[name].length).fill({})), invalid, name);
  }
});

test('existing-only successor locks are ordered, origin-bound and not repaired', { skip }, t => {
  const { cwd, origin, acquire, close, drop } = build(t);
  const base = join(cwd, 'control');
  const path = join(base, 'locks', 'artifact.lock');
  const witness = join(base, '.gjc-service-lock-artifact.v1');
  const before = [path, witness].map(p => statSync(p).ino);
  const contender = () => spawnSync('/usr/bin/flock', ['-n', path, '/usr/bin/true'], { timeout: 3000 });
  assert.throws(() => acquire('shared-template'), invalid);
  assert.throws(() => acquire('artifact', { ...origin.artifact, witness: origin.artifact.lock }), stale);
  assert.equal(contender().status, 0);
  const artifact = acquire('artifact');
  assert.equal(contender().status, 1);
  for (const name of ['native_control', 'native_install_controller']) {
    const foreign = require(`../build/Release/${name}.node`);
    assert.throws(() => foreign.close_service_handle(artifact), invalid);
    assert.equal(contender().status, 1);
  }
  assert.throws(() => acquire('service-key'), invalid);
  const shared = acquire('shared-template');
  assert.throws(() => acquire('service-key', undefined, 'bot'), invalid);
  const service = acquire('service-key');
  assert.throws(() => close(shared), { code: 'SERVICE_PENDING' });
  assert.throws(() => close(origin.handle), { code: 'SERVICE_PENDING' });
  close(service); close(shared); close(artifact);
  assert.throws(() => close(artifact), invalid);
  assert.deepEqual([path, witness].map(p => statSync(p).ino), before);
  assert.equal(contender().status, 0);
  for (const file of [path, witness]) {
    const saved = `${file}.held`;
    renameSync(file, saved);
    assert.throws(() => acquire('artifact'), stale);
    assert.throws(() => statSync(file), { code: 'ENOENT' });
    writeFileSync(file, readFileSync(saved), { mode: 0o600 });
    assert.throws(() => acquire('artifact'), stale);
    unlinkSync(file);
    renameSync(saved, file);
    linkSync(file, `${file}.alias`);
    assert.throws(() => acquire('artifact'), stale);
    unlinkSync(`${file}.alias`);
  }
  renameSync(path, `${path}.held`); renameSync(witness, `${witness}.held`);
  assert.throws(() => acquire('artifact'), { code: 'SERVICE_STALE', writes: 0 });
  for (const file of [path, witness]) {
    assert.throws(() => statSync(file), { code: 'ENOENT' });
    renameSync(`${file}.held`, file);
  }
  const lost = acquire('artifact');
  assert.equal(drop(lost), lost);
  assert.throws(() => acquire('shared-template'), stale);
  assert.throws(() => close(lost), stale);
  assert.throws(() => acquire('artifact'), stale);
  close(origin.handle);
});

test('the three-lock gate checks the complete CONTROL root once and still refuses every lasting change', { skip }, t => {
  const { cwd, origin, acquire, addon, close, drop } = build(t, { fullRoot: true });
  const control = join(cwd, 'base', 'control');
  const scopes = ['artifact', 'shared-template', 'service-key'];
  // read_boot_id does nothing with CONTROL, so its checks are those of the gate.
  const gate = () => addon.read_boot_id();
  const roots = () => addon.trace().split(' ').filter((name) => name === 'root').length;
  const refuses = (label, expected = invalid) => assert.throws(gate, expected, label);

  const changeAndRestore = (path, replacement) => {
    renameSync(path, `${path}.kept`);
    if (replacement) writeFileSync(path, readFileSync(`${path}.kept`), { mode: 0o600 });
    return () => {
      if (replacement) unlinkSync(path);
      renameSync(`${path}.kept`, path);
    };
  };
  const append = (path) => {
    const before = readFileSync(path);
    writeFileSync(path, Buffer.concat([before, Buffer.from('x')]));
    return () => writeFileSync(path, before);
  };
  const link = (path) => { linkSync(path, `${path}.alias`); return () => unlinkSync(`${path}.alias`); };
  const mode = (path) => {
    const before = statSync(path).mode & 0o777;
    chmodSync(path, 0o700);
    return () => chmodSync(path, before);
  };
  const service = readdirSync(join(control, 'locks')).filter((name) => /^service-[0-9a-f]{64}\.lock$/.test(name));
  assert.equal(service.length, 1);
  const files = ['artifact', 'shared-template', service[0].slice(0, -'.lock'.length)].map((name) =>
    [join(control, 'locks', `${name}.lock`), join(control, `.gjc-service-lock-${name}.v1`)]);

  addon.trace();
  const held = [acquire(scopes[0])];
  assert.equal(roots(), 2);
  held.push(acquire(scopes[1]));
  assert.equal(roots(), 4);
  // A damaged earlier lock refuses the third one and leaves the root unusable.
  for (const file of files.slice(0, 2).flat()) {
    const restore = changeAndRestore(file, true);
    assert.throws(() => acquire(scopes[2]), stale, file);
    restore();
    assert.throws(() => acquire(scopes[2]), stale, file);
    addon.poison(origin.handle, false);
  }
  for (const handle of held) {
    drop(handle);
    assert.throws(() => acquire(scopes[2]), stale, 'an earlier flock was lost');
    addon.retakeFlock(handle);
    addon.poison(origin.handle, false);
  }
  addon.trace();
  held.push(acquire(scopes[2]));
  assert.equal(roots(), 4);

  gate();
  assert.equal(addon.trace(), 'artifact shared-template root service-key');

  // Every lock on its own: its file, its witness, its flock and its handle.
  for (const [index, pair] of files.entries()) {
    for (const path of pair) {
      for (const [label, change] of Object.entries({
        missing: () => changeAndRestore(path, false), replaced: () => changeAndRestore(path, true),
        content: () => append(path), link: () => link(path), mode: () => mode(path),
      })) {
        const restore = change();
        refuses(`${scopes[index]} ${label}: ${path}`);
        restore();
        gate();
      }
    }
    drop(held[index]);
    refuses(`${scopes[index]} flock`);
    assert.equal(addon.retakeFlock(held[index]), held[index]);
    gate();
    addon.poison(held[index], true);
    refuses(`${scopes[index]} poisoned`);
    addon.poison(held[index], false);
    gate();
  }

  // The root, its container, its records and every recorded child directory.
  const floor = join(control, 'floor');
  const witness = join(cwd, 'base', 'root-witness');
  for (const [label, change] of Object.entries({
    'root name': () => changeAndRestore(control, false), 'root mode': () => mode(control),
    'container mode': () => mode(join(cwd, 'base')),
    'root witness replaced': () => changeAndRestore(witness, true), 'root witness content': () => append(witness),
    'registration content': () => append(join(floor, 'store-registration.json')),
    'registration replaced': () => changeAndRestore(join(floor, 'store-registration.json'), true),
    'incarnation content': () => append(join(floor, 'history', 'registration-incarnation.json')),
    'history name': () => changeAndRestore(join(floor, 'history'), false),
    ...Object.fromEntries(['locks', 'floor', 'transaction', 'manifest', 'reference', 'tombstone', 'manual'].flatMap((name) => [
      [`${name} name`, () => changeAndRestore(join(control, name), false)], [`${name} mode`, () => mode(join(control, name))],
    ])),
  })) {
    const restore = change();
    refuses(label);
    restore();
    gate();
  }
  addon.poison(origin.handle, true);
  refuses('root poisoned');
  addon.poison(origin.handle, false);
  gate();

  // The held lock directory stays valid when its name moves away. Only a root
  // check after the first two locks can see that.
  addon.trace();
  addon.moveLocksAfter('shared-template');
  refuses('locks moved between the checks');
  assert.equal(addon.trace(), 'artifact shared-template root');
  renameSync(join(control, 'locks.moved'), join(control, 'locks'));
  gate();

  // A lost close anywhere in the call is never a success.
  let closes = 0;
  for (; closes < 1000; closes += 1) {
    addon.loseClose(closes + 1);
    try { gate(); } catch (error) {
      assert.deepEqual({ code: error.code, writes: error.writes, ambiguous: error.ambiguous }, stale, `close ${closes + 1}`);
      continue;
    }
    break;
  }
  assert.ok(addon.loseClose(0) > 0 && closes > 10 && closes < 1000, `${closes} closes`);
  gate();
  for (const handle of [...held].reverse()) close(handle);
  close(origin.handle);
});

test('retaining only the final lock keeps preceding flock descriptions alive through GC', { skip }, t => {
  const { binary, cwd, fd } = build(t, { child: true });
  const code = `
    const assert = require('node:assert/strict');
    const { spawnSync } = require('node:child_process');
    const addon = require('./fixture.node');
    const root = addon.fixture();
    addon.acquire_successor_lock(root.handle, 'artifact', null, root.artifact);
    addon.acquire_successor_lock(root.handle, 'shared-template', null, root['shared-template']);
    const last = addon.acquire_successor_lock(root.handle, 'service-key', root.key, root['service-key']);
    global.gc();
    setImmediate(() => {
      global.gc();
      setImmediate(() => {
        for (const name of ['artifact', 'shared-template']) {
          const child = spawnSync('/usr/bin/flock', ['-n', 'control/locks/' + name + '.lock', '/usr/bin/true']);
          assert.ifError(child.error);
          assert.equal(child.status, 1);
        }
        addon.close_service_handle(last.handle);
      });
    });`;
  const child = spawnSync(process.execPath, ['--expose-gc', '--input-type=commonjs', '-e', code],
    { cwd: dirname(binary), stdio: ['ignore', 'pipe', 'pipe', fd], timeout: 10000, encoding: 'utf8' });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
  assert.equal(spawnSync('/usr/bin/flock', ['-n', join(cwd, 'control/locks/artifact.lock'), '/usr/bin/true']).status, 0);
});

test('an uncertain close stays terminal after the descriptor has been retired', { skip }, t => {
  const { acquire, close, origin } = build(t, { failClose: true });
  const artifact = acquire('artifact');
  assert.throws(() => close(artifact), stale);
  assert.throws(() => close(artifact), stale);
  assert.throws(() => acquire('artifact'), stale);
  assert.throws(() => close(origin.handle), stale);
});
