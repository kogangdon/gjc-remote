// Linux UID 1000 only. The addon is compiled from the real addon.cc with the
// same private-root fixture seam as service-successor-locks.test.js.
//
// What this file really exercises (fixture addon, real lock/ACL/CAS code):
//   * the 26 export names and their order, and the exports that must be absent;
//   * rejection with zero writes while only two of the three locks are held;
//   * rejection of other keys, other paths, forbidden object kinds and names
//     outside the allow-lists, and of expected=null/non-null mismatches;
//   * read, create-only publish, compare-and-set publish and exact removal of
//     allow-listed CONTROL files, and that a rejection never freezes the process.
// What it does NOT exercise (an unprivileged fixture cannot): staging/releases
// roots under /opt, systemd scopes, cgroups, external roots, artifact writers,
// seal/publish of release directories, and the real root actor. For those
// exports only the gate/argument/name refusal paths are checked, never an
// accepted call.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { closeSync, constants, fstatSync, mkdtempSync, openSync, readFileSync, readdirSync,
  rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertSuccessorNativeExports, successorNativeContract } from '../src/service-successor-native-provenance.js';

const require = createRequire(import.meta.url);
const linux = process.platform === 'linux' && process.arch === 'x64';
const skip = !linux || process.getuid() !== 1000 || process.geteuid() !== 1000;
const invalid = { code: 'SERVICE_INVALID', writes: 0 };

const forbidden = ['terminate_linux_service_cgroup', 'open_service_root', 'acquire_service_lock',
  'begin_install_v3', 'consume_install_v3', 'seal_install_v3', 'publish_install_v3', 'close_install_v3',
  'set_exact_service_acl', 'open_service_artifact_reader', 'read_service_artifact_chunk',
  'open_service_artifact_source', 'enumerate_process_tree', 'create_exclusive_temp', 'replace_existing_atomic',
  'create_absent_exclusive', 'remove_verified_file', 'set_exact_role_acl'];

function replace(source, from, to) {
  assert.equal(source.split(from).length, 2, from);
  return source.replace(from, to);
}

function build(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'gjc-surface-probe-'));
  const fd = openSync(cwd, constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY);
  t.after(() => { closeSync(fd); rmSync(cwd, { recursive: true, force: true }); });
  const st = fstatSync(fd, { bigint: true });
  assert.equal(st.mode & 0o777n, 0o700n);
  const src = fileURLToPath(new URL('../src/', import.meta.url));
  const fixtures = fileURLToPath(new URL('../test-fixtures/', import.meta.url));
  let addon = readFileSync(join(src, 'addon.cc'), 'utf8').replaceAll('\r\n', '\n');
  addon = replace(addon, '#include "service-successor-locks-linux.inc"', `
constexpr int fixtureFd = ${fd};
constexpr auto fixtureDevice = ${st.dev}ULL, fixtureInode = ${st.ino}ULL;
bool FixturePrivateRoot();
#include "service-successor-locks-linux.inc"`);
  const control = readFileSync(join(src, 'service-successor-locks-linux.inc'), 'utf8');
  writeFileSync(join(cwd, 'service-successor-locks-linux.inc'), replace(control,
    'bool SuccessorActor(const InventoryRoles& roles) {',
    'bool SuccessorActor(const InventoryRoles& roles) { return FixturePrivateRoot() && !successor_retirement_uncertain;'));
  addon = replace(addon, 'if (!CheckSuccessorOrigin(root)) return false;', 'return CheckSuccessorOrigin(root);');
  addon = replace(addon, 'napi_value NativeControlContract(napi_env env, napi_callback_info) {',
    '#include "successor-lock-fixture.inc"\nnapi_value NativeControlContract(napi_env env, napi_callback_info) {');
  addon = replace(addon, '"open_successor_control", nullptr, OpenServiceRoot,',
    '"drop", nullptr, FixtureDropFlock, nullptr, nullptr, nullptr, napi_default, nullptr},\n    {"fixture", nullptr, FixtureControl,');
  writeFileSync(join(cwd, 'fixture.cc'), addon);
  const headers = process.env.npm_config_nodedir ?? resolve(dirname(process.execPath), '..');
  const binary = join(cwd, 'fixture.node');
  execFileSync('/usr/bin/g++', ['-std=c++17', '-fexceptions', '-fPIC', '-shared', '-O1', '-DNAPI_VERSION=8',
    '-DGJC_SUCCESSOR_LOCKS=1', '-I', join(headers, 'include/node'), '-I', src, '-I', fixtures, 'fixture.cc', '-lacl', '-o', binary],
  { cwd, timeout: 120000, env: { PATH: '/usr/bin:/bin', TMPDIR: cwd } });
  const addonUnderTest = require(binary);
  const origin = addonUnderTest.fixture();
  const acquire = (scope) => {
    const pair = origin[scope];
    const result = addonUnderTest.acquire_successor_lock(origin.handle, scope, scope === 'service-key' ? origin.key : null, pair);
    assert.equal(result.writes, 0);
    return result.handle;
  };
  return { cwd, origin, addon: addonUnderTest, acquire };
}

const bytesOf = (text) => Buffer.from(text);
const snapshot = (cwd) => ['transaction', 'manifest', 'tombstone', 'reference', 'floor', 'manual']
  .map(name => `${name}:${JSON.stringify(readdirSync(join(cwd, 'control', name), { recursive: true }).sort())}`).join('|');

function hold(env, count = 3) {
  const held = [env.acquire('artifact')];
  if (count > 1) held.push(env.acquire('shared-template'));
  if (count > 2) held.push(env.acquire('service-key'));
  return held;
}

function release(env, held) { for (const handle of [...held].reverse()) env.addon.close_service_handle(handle); }

function openKeyed(env, space, locks, access = 'read-existing') {
  const write = access !== 'read-existing';
  const parent = env.addon.open_service_directory(env.origin.handle, space, write ? 'write-existing' : 'read-existing',
    env.origin.identities[space], write ? locks[0] : null).handle;
  const keyed = env.addon.open_service_directory(parent, env.origin.key, access,
    env.origin.identities[`${space}/${env.origin.key}`], access === 'read-existing' ? null : locks[2]);
  return { parent, keyed: keyed.handle };
}

test('the successor binary exports exactly the 26 contract names in contract order and none of the withheld ones', { skip: !linux }, () => {
  const addon = require('../build/Release/native_successor_controller.node');
  assertSuccessorNativeExports(addon);
  const names = [...successorNativeContract.capabilities, 'native_control_contract'];
  assert.equal(names.length, 26);
  assert.deepEqual(Reflect.ownKeys(addon), names);
  for (const name of forbidden) assert.equal(addon[name], undefined, name);
  assert.equal(addon.native_control_contract().successorSessionVersion, 2);
});

test('the fixture addon has the 25 other exports in contract order (its fixture hook takes the place of open_successor_control)', { skip }, (t) => {
  const { addon } = build(t);
  const names = [...successorNativeContract.capabilities, 'native_control_contract'].filter(name => name !== 'open_successor_control');
  assert.deepEqual(Reflect.ownKeys(addon).filter(name => name !== 'drop' && name !== 'fixture'), names);
  for (const name of forbidden) assert.equal(addon[name], undefined, name);
  assert.deepEqual(addon.native_control_contract(), successorNativeContract);
});

test('with only two locks held every new export refuses with zero writes', { skip }, (t) => {
  const env = build(t);
  const { addon, origin, cwd } = env;
  const held = hold(env, 3);
  const { parent, keyed } = openKeyed(env, 'manifest', held, 'write-existing');
  const before = snapshot(cwd);
  addon.close_service_handle(held[2]);
  const two = held.slice(0, 2);
  const roles = { management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 };
  const calls = {
    open_successor_artifact_root: [origin.handle, 'staging'],
    open_service_directory: [origin.handle, 'transaction', 'read-existing', origin.identities.transaction, null],
    read_service_file: [keyed, 'current.json', 1024],
    list_service_directory: [keyed, 10, two[0]],
    publish_service_file_atomic: [keyed, 'current.json', bytesOf('{}'), null, two[0]],
    remove_service_object_exact: [keyed, 'current.json', {}, two[0]],
    begin_service_artifact_write: [keyed, 'x', 1, '0'.repeat(64), two[0]],
    write_service_artifact_chunk: [keyed, 0, bytesOf('x')],
    finish_service_artifact_write: [keyed, 'service-release-file'],
    seal_service_directory: [keyed, origin.identities['manifest/' + origin.key], two[0]],
    publish_service_directory_no_replace: [keyed, parent, 'a'.repeat(64), origin.identities['manifest/' + origin.key], two[0]],
    open_service_external_root: [`/opt/gjc-remote/releases/${'a'.repeat(64)}`, 'sdk-install', roles],
    read_service_external_object: [keyed, '', 'directory', 1024],
    read_file_facts_no_follow: [`/opt/gjc-remote/releases/${'a'.repeat(64)}/x`, 1024],
    verify_exact_service_acl: [`/opt/gjc-remote/releases/${'a'.repeat(64)}/x`, roles, 'service-release-file'],
    open_linux_service_scope: [roles, null, 'read-existing'],
    read_linux_service_object: [keyed, 'daemon-dropin'],
    publish_linux_service_object: [keyed, 'daemon-dropin', bytesOf('x'), null, two[0]],
    remove_linux_service_object: [keyed, 'daemon-dropin', {}, two[0]],
    read_boot_id: [],
    read_process_facts: [process.pid],
    read_linux_service_cgroup: [`/sys/fs/cgroup/system.slice/gjc-remote-daemon@${origin.key}.service`],
  };
  assert.equal(Object.keys(calls).length, 22);
  for (const [name, args] of Object.entries(calls)) assert.throws(() => addon[name](...args), invalid, name);
  assert.equal(snapshot(cwd), before);
  // None of the refusals latched the process: the third lock and the surface work again.
  const service = env.acquire('service-key');
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  addon.close_service_handle(keyed);
  addon.close_service_handle(parent);
  addon.close_service_handle(service);
  release(env, two);
});

test('allow-listed CONTROL files are read, created, compare-and-set and removed exactly', { skip }, (t) => {
  const env = build(t);
  const { addon, cwd } = env;
  const held = hold(env);
  const { parent, keyed } = openKeyed(env, 'manifest', held, 'write-existing');
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  const first = addon.publish_service_file_atomic(keyed, 'current.json', bytesOf('{"a":1}'), null, held[2]);
  assert.equal(first.writes > 0, true);
  const read = addon.read_service_file(keyed, 'current.json', 1024);
  assert.deepEqual(read.bytes, bytesOf('{"a":1}'));
  assert.deepEqual(read.facts, first.facts);
  // create-only is refused for an existing file, with the file untouched.
  assert.throws(() => addon.publish_service_file_atomic(keyed, 'current.json', bytesOf('{"a":2}'), null, held[2]),
    { code: 'SERVICE_ALREADY_EXISTS' });
  assert.deepEqual(readFileSync(join(cwd, 'control/manifest', env.origin.key, 'current.json')), bytesOf('{"a":1}'));
  const second = addon.publish_service_file_atomic(keyed, 'current.json', bytesOf('{"a":2}'), { facts: first.facts, bytes: read.bytes }, held[2]);
  assert.deepEqual(readFileSync(join(cwd, 'control/manifest', env.origin.key, 'current.json')), bytesOf('{"a":2}'));
  // A stale operand is refused and the next exact operation still works.
  assert.throws(() => addon.publish_service_file_atomic(keyed, 'current.json', bytesOf('{"a":3}'), { facts: first.facts, bytes: read.bytes }, held[2]),
    { code: 'SERVICE_STALE' });
  assert.throws(() => addon.remove_service_object_exact(keyed, 'current.json', { facts: first.facts, bytes: read.bytes }, held[2]),
    { code: 'SERVICE_STALE' });
  addon.remove_service_object_exact(keyed, 'current.json', { facts: second.facts, bytes: bytesOf('{"a":2}') }, held[2]);
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  assert.deepEqual(addon.list_service_directory(keyed, 10, held[0]).entries, []);
  addon.close_service_handle(keyed);
  addon.close_service_handle(parent);
  release(env, held);
});

test('other keys, paths, kinds, names and expected-operand shapes refuse with zero writes', { skip }, (t) => {
  const env = build(t);
  const { addon, origin, cwd } = env;
  const held = hold(env);
  const { parent: manifestParent, keyed: manifest } = openKeyed(env, 'manifest', held, 'write-existing');
  const { parent: transactionParent, keyed: transaction } = openKeyed(env, 'transaction', held, 'write-existing');
  const before = snapshot(cwd);
  const roles = { management: 1000, bot: 999, recovery: 995, daemon: 997, system: 0 };
  const other = `${'a'.repeat(8)}-${'b'.repeat(64)}`;
  const fact = { facts: { kind: 'linux-file-v1' }, bytes: bytesOf('x') };
  // another service key and CONTROL directories that are not part of the surface
  assert.throws(() => addon.open_service_directory(manifestParent, other, 'read-existing', origin.identities['manifest/' + origin.key], null), invalid);
  assert.throws(() => addon.open_service_directory(manifestParent, other, 'create-new', null, held[2]), invalid);
  assert.throws(() => addon.open_service_directory(origin.handle, 'locks', 'read-existing', origin.identities.locks, null), invalid);
  assert.throws(() => addon.open_service_directory(origin.handle, 'transaction', 'create-new', null, held[2]), invalid);
  assert.throws(() => addon.open_service_directory(manifestParent, origin.key, 'create-new', null, held[2]), invalid);
  // names outside the allow-list, per directory
  for (const name of ['other.json', 'head.json', 'entry-1.json', 'current.json.tmp', '../current.json', '', 'x/y']) {
    assert.throws(() => addon.publish_service_file_atomic(manifest, name, bytesOf('x'), null, held[2]), invalid, name);
  }
  for (const name of ['current.json', 'head.json.bak', 'entry-00000000000000001.json', 'entry-000000000000000x.json', 'entry-0000000000000001.json.x']) {
    assert.throws(() => addon.publish_service_file_atomic(transaction, name, bytesOf('x'), null, held[2]), invalid, name);
  }
  // null/non-null expected operand rules
  assert.throws(() => addon.publish_service_file_atomic(transaction, 'head.json', bytesOf('{}'), null, held[2]), invalid);
  assert.throws(() => addon.publish_service_file_atomic(transaction, 'entry-0000000000000001.json', bytesOf('{}'), fact, held[2]), invalid);
  // removal: only manifest files, and only with a file-shaped operand
  assert.throws(() => addon.remove_service_object_exact(manifest, 'current.json', null, held[2]), invalid);
  assert.throws(() => addon.remove_service_object_exact(manifest, 'unknown.json', fact, held[2]), invalid);
  assert.throws(() => addon.remove_service_object_exact(transaction, 'head.json', fact, held[2]), invalid);
  assert.throws(() => addon.remove_service_object_exact(manifestParent, env.origin.key, origin.identities['manifest/' + origin.key], held[2]), invalid);
  // reads are CONTROL only; other services and objects refuse
  assert.throws(() => addon.read_linux_service_object(manifest, 'daemon-dropin'), invalid);
  assert.throws(() => addon.open_linux_service_scope(roles, other, 'read-existing'), invalid);
  assert.throws(() => addon.open_linux_service_scope(roles, 'bot', 'read-existing'), invalid);
  assert.throws(() => addon.open_linux_service_scope({ ...roles, bot: 1 }, null, 'read-existing'), invalid);
  for (const kind of ['daemon-template', 'enablement-directory', 'bot-unit']) {
    assert.throws(() => addon.publish_linux_service_object(manifest, kind, bytesOf('x'), null, held[2]), invalid, kind);
    assert.throws(() => addon.remove_linux_service_object(manifest, kind, {}, held[2]), invalid, kind);
  }
  // paths: prefix, traversal and profiles
  for (const path of ['/opt/gjc-remote/releases', '/opt/gjc-remote/releases/', '/opt/gjc-remote/releases/../x',
    '/opt/gjc-remote/releases//x', '/opt/gjc-remote/other/x', '/etc/passwd', 'relative/path']) {
    assert.throws(() => addon.read_file_facts_no_follow(path, 1024), invalid, path);
    assert.throws(() => addon.verify_exact_service_acl(path, roles, 'service-release-file'), invalid, path);
  }
  assert.throws(() => addon.verify_exact_service_acl(`/opt/gjc-remote/releases/${'a'.repeat(64)}`, roles, 'service-control-file'), invalid);
  assert.throws(() => addon.open_service_external_root(`/opt/gjc-remote/releases/${'a'.repeat(63)}`, 'sdk-install', roles), invalid);
  assert.throws(() => addon.open_service_external_root(`/opt/gjc-remote/releases/${'a'.repeat(64)}/x`, 'sdk-install', roles), invalid);
  assert.throws(() => addon.open_service_external_root(`/opt/gjc-remote/releases/${'a'.repeat(64)}`, 'config', roles), invalid);
  assert.throws(() => addon.open_service_external_root(`/opt/gjc-remote/releases/${'a'.repeat(64)}`, 'retained-state', roles), invalid);
  assert.throws(() => addon.open_successor_artifact_root(origin.handle, 'control'), invalid);
  assert.throws(() => addon.open_successor_artifact_root(origin.handle, 'shawl'), invalid);
  assert.throws(() => addon.open_successor_artifact_root(manifest, 'staging'), invalid);
  assert.throws(() => addon.read_linux_service_cgroup('/sys/fs/cgroup/system.slice/gjc-remote-bot.service'), invalid);
  assert.throws(() => addon.read_linux_service_cgroup(`/sys/fs/cgroup/system.slice/gjc-remote-daemon@${other}.service`), invalid);
  assert.throws(() => addon.read_linux_service_cgroup('/sys/fs/cgroup/system.slice/../x'), invalid);
  assert.throws(() => addon.finish_service_artifact_write(manifest, 'service-control-file'), invalid);
  assert.throws(() => addon.begin_service_artifact_write(manifest, 'x', 1, '0'.repeat(64), held[0]), invalid);
  assert.equal(snapshot(cwd), before);
  // after all of those refusals the process is not frozen and exact work still succeeds
  const made = addon.publish_service_file_atomic(manifest, 'startup.json', bytesOf('{}'), null, held[2]);
  assert.equal(made.writes > 0, true);
  addon.remove_service_object_exact(manifest, 'startup.json', { facts: made.facts, bytes: bytesOf('{}') }, held[2]);
  for (const handle of [transaction, transactionParent, manifest, manifestParent]) addon.close_service_handle(handle);
  release(env, held);
});

test('the same refusals hold after one handle is closed twice and a ghost handle is used', { skip }, (t) => {
  const env = build(t);
  const { addon } = env;
  const held = hold(env);
  const { parent, keyed } = openKeyed(env, 'manifest', held, 'write-existing');
  addon.close_service_handle(keyed);
  assert.throws(() => addon.read_service_file(keyed, 'current.json', 1024), invalid);
  assert.throws(() => addon.publish_service_file_atomic(keyed, 'current.json', bytesOf('{}'), null, held[2]), invalid);
  assert.throws(() => addon.read_service_file({}, 'current.json', 1024), invalid);
  assert.throws(() => addon.read_service_file(held[0], 'current.json', 1024), invalid);
  addon.close_service_handle(parent);
  release(env, held);
});
