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
// The private staging/releases fixture also exercises artifact writes, depth
// limits, sealing and publication. Systemd scope and cgroup tests use a private
// temporary root and a UID-1000 actor seam; they never contact host services.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, closeSync, constants, existsSync, fstatSync, mkdirSync, mkdtempSync, openSync,
  readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertSuccessorNativeExports, successorNativeContract } from '../src/service-successor-native-provenance.js';
import { createSuccessorArtifactNative } from '../test-fixtures/successor-artifact-native.mjs';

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

function build(t, { artifacts = false, systemd = false, latchAfterOpen = false, latchAfterPublish = false,
  latchAfterFinish = false, loseOnAbsence = false, loseOnChunk = false } = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'gjc-surface-probe-'));
  const fd = openSync(cwd, constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY);
  t.after(() => { closeSync(fd); rmSync(cwd, { recursive: true, force: true }); });
  const st = fstatSync(fd, { bigint: true });
  assert.equal(st.mode & 0o777n, 0o700n);
  const src = fileURLToPath(new URL('../src/', import.meta.url));
  const fixtures = fileURLToPath(new URL('../test-fixtures/', import.meta.url));
  let addon = readFileSync(join(src, 'addon.cc'), 'utf8').replaceAll('\r\n', '\n');
  let systemdDirectory = null;
  let cgroupRoot = null;
  if (systemd) {
    // Compile the real systemd code against a private tree. Only its absolute
    // roots, root-only actor/ownership assumptions, and fault injection seams
    // are replaced in this temporary fixture source.
    const systemdBase = join(cwd, 'systemd-root');
    systemdDirectory = join(systemdBase, 'etc', 'systemd', 'system');
    cgroupRoot = join(cwd, 'cgroup', 'system.slice');
    mkdirSync(systemdDirectory, { recursive: true, mode: 0o755 });
    for (const directory of [systemdBase, join(systemdBase, 'etc'), join(systemdBase, 'etc', 'systemd'), systemdDirectory]) {
      chmodSync(directory, 0o755);
    }
    const privateSystemdPath = systemdDirectory.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
    const privateCgroupPath = cgroupRoot.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
    assert.ok(addon.includes('/etc/systemd/system'));
    addon = addon.replaceAll('/etc/systemd/system', privateSystemdPath);
    assert.ok(addon.includes('/sys/fs/cgroup/system.slice'));
    addon = addon.replaceAll('/sys/fs/cgroup/system.slice', privateCgroupPath);
    const policyPath = join(cwd, 'service-linux-systemd-policy.inc');
    let policy = readFileSync(join(src, 'service-linux-systemd-policy.inc'), 'utf8');
    const openRoot = 'open("/",\n      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)';
    assert.equal(policy.split(openRoot).length - 1, 2);
    policy = policy.replaceAll(openRoot,
      `open(${JSON.stringify(systemdBase)},\n      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)`);
    policy = replace(policy, 'return metadata.st_uid == 0 && metadata.st_gid == 0 &&',
      'return metadata.st_uid == getuid() && metadata.st_gid == getgid() &&');
    policy = replace(policy, 'return getuid() == 0 && geteuid() == 0;',
      'return getuid() == 1000 && geteuid() == 1000;');
    policy = replace(policy, 'fchown(object, 0, 0)', 'fchown(object, getuid(), getgid())');
    assert.equal(policy.split('"/etc/systemd/system"').length - 1, 2);
    policy = policy.replaceAll('"/etc/systemd/system"', JSON.stringify(systemdDirectory));
    writeFileSync(policyPath, policy);
    const systemdInclude = '#include "service-linux-systemd-policy.inc"';
    addon = replace(addon, systemdInclude, `
static std::string fixtureSystemdFailure;
static bool fixtureSystemdAclTampered = false;
bool FixtureSystemdFail(const char* site) {
  if (fixtureSystemdFailure != site) return false;
  fixtureSystemdFailure.clear();
  errno = EIO;
  return true;
}
bool FixtureSystemdTamperAcl(int parent, const std::string& name) {
  if (fixtureSystemdFailure != "moved-acl") return true;
  fixtureSystemdFailure.clear();
  int object = openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (object < 0) return false;
  acl_t access = acl_from_text("u::rwx,u:123456:rwx,g::r-x,m::r-x,o::r-x");
  fixtureSystemdAclTampered = access && acl_set_fd(object, access) == 0;
  if (access) acl_free(access);
  const bool closed = close(object) == 0;
  return fixtureSystemdAclTampered && closed;
}
${systemdInclude}`);
    // closedir is performed before simulating its error so the test never leaks
    // the scan descriptor while still exercising the retirement-uncertain path.
    addon = replace(addon, 'const bool closed = closedir(stream) == 0;',
      'const bool closed = closedir(stream) == 0 && !FixtureSystemdFail("closedir");');
    addon = replace(addon, 'RenameAt2(parent, spec.leaf_name,\n                    quarantine, 1) == 0',
      '!FixtureSystemdFail("rename") && RenameAt2(parent, spec.leaf_name,\n                    quarantine, 1) == 0');
    addon = replace(addon, 'unlinkat(parent, quarantine.c_str(),\n                     AT_REMOVEDIR) == 0',
      '!FixtureSystemdFail("rmdir") && unlinkat(parent, quarantine.c_str(),\n                     AT_REMOVEDIR) == 0');
    addon = replace(addon,
      'RevalidateLinuxSystemdNamedDescriptor(\n                parent, quarantine, moved.value, moved_identity,\n                &final_moved_identity) &&',
      'FixtureSystemdTamperAcl(parent, quarantine) &&\n            RevalidateLinuxSystemdNamedDescriptor(\n                parent, quarantine, moved.value, moved_identity,\n                &final_moved_identity) &&');
    addon = replace(addon, 'removed = fsync(parent) == 0;',
      'removed = !FixtureSystemdFail("fsync") && fsync(parent) == 0;');
  }
  if (latchAfterOpen) addon = replace(addon,
    'ServiceSetUint32(env, result, "writes", writes);\n#ifdef GJC_INSTALL_SESSION_V3\n  step.complete = true;\n#endif\n  return result;\n}\n\nstruct ServiceStoreFileFacts',
    'ServiceSetUint32(env, result, "writes", writes);\n#ifdef GJC_INSTALL_SESSION_V3\n  step.complete = true;\n#endif\n  successor_retirement_uncertain = true;\n  return result;\n}\n\nstruct ServiceStoreFileFacts');
  if (latchAfterPublish) addon = replace(addon,
    'ServiceSetUint32(env, result, "writes", writes);\n  return result;\n}\n\nbool CaptureAllowedServiceDirectoryIdentity',
    'ServiceSetUint32(env, result, "writes", writes);\n  successor_retirement_uncertain = true;\n  return result;\n}\n\nbool CaptureAllowedServiceDirectoryIdentity');
  if (latchAfterFinish) addon = replace(addon,
    '#ifdef GJC_SUCCESSOR_LOCKS\n  return SuccessorFinishResultValue(env, facts, writes);\n#else',
    '#ifdef GJC_SUCCESSOR_LOCKS\n  successor_retirement_uncertain = true;\n  return SuccessorFinishResultValue(env, facts, writes);\n#else');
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
  const fixtureInclude = '#include "successor-lock-fixture.inc"\n';
  const systemdFailureMethod = systemd ? `napi_value FixtureSystemdFailureAt(napi_env env, napi_callback_info info) {
  napi_value args[1], result;
  std::string site;
  if (!InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &site)) {
    ServiceError(env, "SERVICE_INVALID", "fixture_systemd_failure_at");
    return nullptr;
  }
  fixtureSystemdFailure = site;
  napi_get_undefined(env, &result);
  return result;
}
` : '';
  const systemdAclTamperedMethod = systemd ? `napi_value FixtureSystemdAclTampered(napi_env env, napi_callback_info) {
  napi_value result;
  napi_get_boolean(env, fixtureSystemdAclTampered, &result);
  return result;
}
` : '';
  addon = replace(addon, 'napi_value NativeControlContract(napi_env env, napi_callback_info) {',
    fixtureInclude + systemdFailureMethod + systemdAclTamperedMethod + 'napi_value NativeControlContract(napi_env env, napi_callback_info) {');
  const fixtureHookNames = ['artifacts', 'seed', 'lose', 'deepRelease', 'closeNegative', 'openLocks', 'reenter',
    'clearWeakDuringNextCall', 'lockCount', 'clearLockWeak',
    ...(systemd ? ['systemdFailureAt', 'systemdAclTampered'] : [])];
  addon = replace(addon, '"open_successor_control", nullptr, SuccessorOpenControl,',
    fixtureHookNames.map(name => '"' + name + '", nullptr, Fixture' + name[0].toUpperCase() + name.slice(1) + ', nullptr, nullptr, nullptr, napi_default, nullptr},\n    {').join('') +
    '"drop", nullptr, FixtureDropFlock, nullptr, nullptr, nullptr, napi_default, nullptr},\n    {"fixture", nullptr, FixtureControl,');
  // Lost acknowledgement of a close after release, as in service-successor-locks.test.js.
  addon = replace(addon, 'const int result = ::close(fd);',
    'int result = ::close(fd); if (fixtureLostFd == fd) { fixtureLostFd = -1; result = -1; }');
  addon = replace(addon, 'int close(int fd) {', 'int fixtureLostFd = -1;\nint close(int fd) {');
  if (loseOnChunk) addon = replace(addon,
    'if (close(named) != 0 || successor_retirement_uncertain) return false;\n#else\n  close(named);\n#endif\n  return sizes;',
    'fixtureLostFd = named;\n  if (close(named) != 0 || successor_retirement_uncertain) return false;\n#else\n  close(named);\n#endif\n  return sizes;');
  if (loseOnAbsence) {
    addon = replace(addon, 'int fixtureLostFd = -1;', 'int fixtureLostFd = -1; bool probingAbsence = false;');
    addon = replace(addon, 'if (error == ENOENT) {\n      *absent = true;\n      return RevalidateServiceStoreHandle(parent);',
      'if (error == ENOENT) {\n      *absent = true;\n      probingAbsence = true;\n      return RevalidateServiceStoreHandle(parent);');
    addon = replace(addon, '      if (close(named) != 0 || successor_retirement_uncertain) return false;',
      'if (probingAbsence) fixtureLostFd = named;\n      if (close(named) != 0 || successor_retirement_uncertain) return false;');
  }
  if (artifacts) {
    // Unit seam only: the artifact owner and the root actor become the test user and
    // /opt/gjc-remote becomes <cwd>/optbase. Lock gate, place rules, name rules, ACL,
    // witness and revalidation code stay the real ones.
    for (const [before, after] of [
      ['roles.system == 0 && getuid() == 0 && geteuid() == 0;', 'roles.system == 1000 && getuid() == 1000 && geteuid() == 1000;'],
      ['return metadata.st_uid == 0 &&\n      !(metadata.st_mode &', 'return metadata.st_uid == 1000 &&\n      !(metadata.st_mode &'],
      ['roles.system != 0 || !LinuxArtifactMetadataSafe(metadata)', 'roles.system != 1000 || !LinuxArtifactMetadataSafe(metadata)'],
      ['*parent_path = "/opt/gjc-remote";', `*parent_path = "${cwd}/optbase";`],
      ['ServiceContainerState PrepareServiceBaseContainer(\n    const std::string& root_kind, const InventoryRoles& roles,\n    bool create, uint32_t* writes,\n    ServiceStoreIdentity* container_identity) {\n  ServiceContainerSpec spec;',
        'ServiceContainerState FixtureBase(const InventoryRoles&, ServiceStoreIdentity*);\nServiceContainerState PrepareServiceBaseContainer(\n    const std::string& root_kind, const InventoryRoles& roles,\n    bool create, uint32_t* writes,\n    ServiceStoreIdentity* container_identity) {\n  if (ServiceOptRoot(root_kind)) return FixtureBase(roles, container_identity);\n  ServiceContainerSpec spec;'],
    ]) addon = replace(addon, before, after);
  }
  writeFileSync(join(cwd, 'fixture.cc'), addon);
  const headers = process.env.npm_config_nodedir ?? resolve(dirname(process.execPath), '..');
  const binary = join(cwd, 'fixture.node');
  execFileSync('/usr/bin/g++', ['-std=c++17', '-fexceptions', '-fPIC', '-shared', '-O1', '-DNAPI_VERSION=8',
    '-DGJC_SUCCESSOR_LOCKS=1', '-DFIXTURE_SURFACE=1', ...(artifacts ? ['-DFIXTURE_ARTIFACTS=1'] : []), '-I', join(headers, 'include/node'), '-I', src, '-I', fixtures, 'fixture.cc', '-lacl', '-o', binary],
  { cwd, timeout: 120000, env: { PATH: '/usr/bin:/bin', TMPDIR: cwd } });
  const addonUnderTest = require(binary);
  const origin = addonUnderTest.fixture();
  const acquire = (scope) => {
    const pair = origin[scope];
    const result = addonUnderTest.acquire_successor_lock(origin.handle, scope, scope === 'service-key' ? origin.key : null, pair);
    assert.equal(result.writes, 0);
    return result.handle;
  };
  return { cwd, origin, addon: addonUnderTest, acquire, systemdDirectory, cgroupRoot };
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
  const fixtureMethods = ['drop', 'fixture', 'artifacts', 'seed', 'lose', 'deepRelease', 'closeNegative',
    'openLocks', 'reenter', 'clearWeakDuringNextCall', 'lockCount', 'clearLockWeak'];
  assert.deepEqual(Reflect.ownKeys(addon).filter(name => !fixtureMethods.includes(name)), names);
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
  // Unlike the application addon, this one reports no size and times in a listing.
  assert.deepEqual(addon.list_service_directory(keyed, 10, held[0]).entries.map(Object.keys), [['name', 'identity']]);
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

// ---- Staging and releases roots (accepted calls run for real in the fixture) ----
// The fixture maps the artifact owner and the root actor to UID 1000 and
// /opt/gjc-remote to a private directory. Nothing else is replaced.
const scratchOf = (env, nonce = 'a'.repeat(32)) => `${env.origin.key}-${nonce}-application`;
const releaseName = 'e'.repeat(64);

function artifactEnv(t, options) {
  const env = build(t, { artifacts: true, ...options });
  env.addon.artifacts();
  env.held = hold(env);
  env.staging = env.addon.open_successor_artifact_root(env.origin.handle, 'staging').handle;
  env.releases = env.addon.open_successor_artifact_root(env.origin.handle, 'releases').handle;
  env.mkdir = (parent, name) => env.addon.open_service_directory(parent, name, 'create-new', null, env.held[0]);
  return env;
}

function putFile(env, parent, name, text, profile = 'service-release-file') {
  const data = bytesOf(text);
  const begun = env.addon.begin_service_artifact_write(parent, name, data.length, createHash('sha256').update(data).digest('hex'), env.held[0]);
  env.addon.write_service_artifact_chunk(begun.handle, 0, data);
  return env.addon.finish_service_artifact_write(begun.handle, profile);
}

function assertWriterConsumed(error, expected) {
  const descriptor = Object.getOwnPropertyDescriptor(error, 'writerConsumed');
  assert.ok(descriptor, 'writerConsumed is an own property');
  assert.equal(Object.hasOwn(descriptor, 'value'), true, 'writerConsumed is a data property');
  assert.equal(typeof descriptor.value, 'boolean');
  assert.equal(descriptor.value, expected);
  assert.equal(descriptor.get, undefined);
  assert.equal(descriptor.set, undefined);
}

function closeLatched(env, handles) {
  for (const handle of handles) {
    assert.throws(() => env.addon.close_service_handle(handle), error => error.code === 'SERVICE_MANUAL_CLEANUP');
  }
}

const descriptorCount = () => readdirSync('/proc/self/fd').length;

test('the artifact double reports writer consumption only for the current finish call', () => {
  const fixture = createSuccessorArtifactNative();
  const { native, control, locks } = fixture;
  const staging = native.open_successor_artifact_root(control, 'staging');
  const scratchName = `gjc-first-install-daemon-${'a'.repeat(64)}-${'b'.repeat(32)}-application`;
  const scratch = native.open_service_directory(
    staging.handle, scratchName, 'create-new', null, locks.artifact);
  const empty = Buffer.alloc(0);
  const writer = native.begin_service_artifact_write(
    scratch.handle, 'empty', 0, createHash('sha256').update(empty).digest('hex'), locks.artifact);

  const finished = native.finish_service_artifact_write(writer.handle, 'service-release-file');
  assert.equal(finished.facts.size, 0);
  assert.equal(fixture.calls('finish_service_artifact_write')[0].writerConsumed, true);
  assert.equal(Object.hasOwn(finished, 'writerConsumed'), false);
  assert.throws(() => native.finish_service_artifact_write(writer.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_INVALID');
    assertWriterConsumed(error, false);
    return true;
  });
  assert.equal(fixture.calls('finish_service_artifact_write')[1].writerConsumed, false);
  assert.equal(fixture.closeCount(writer.handle), 1, 'the rejected second finish does not consume it again');

  native.close_service_handle(scratch.handle);
  native.close_service_handle(staging.handle);
});

const deepNames = ['node_modules', '@gajae-code', 'coding-agent', 'dist', 'types', 'defaults', 'gjc', 'extensions',
  'grok-cli-vendor', 'src', 'models'];

test('a release tree with the signed archives\' 12-component file paths is created, written, listed and sealed bottom-up', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon } = env;
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const candidate = env.mkdir(scratch.handle, 'candidate');
  const chain = [candidate];
  for (const name of deepNames) chain.push(env.mkdir(chain.at(-1).handle, name));
  assert.equal(chain.length, 12);
  const written = putFile(env, chain.at(-1).handle, 'catalog.d.ts', 'export {};\n');
  assert.equal(written.facts.size, 11);
  assert.deepEqual(addon.list_service_directory(chain.at(-1).handle, 10, env.held[0]).entries.map(entry => entry.name), ['catalog.d.ts']);
  let sealed;
  for (let index = chain.length - 1; index >= 0; --index) {
    sealed = addon.seal_service_directory(chain[index].handle, chain[index].identity, env.held[0]);
    addon.close_service_handle(chain[index].handle);
  }
  assert.equal(sealed.identity.profile, 'service-release-directory');
  const top = addon.seal_service_directory(scratch.handle, scratch.identity, env.held[0]);
  addon.publish_service_directory_no_replace(scratch.handle, env.releases, releaseName, top.identity, env.held[0]);
  assert.equal(readFileSync(join(env.cwd, 'optbase/releases', releaseName, 'candidate', ...deepNames, 'catalog.d.ts'), 'utf8'), 'export {};\n');
});

test('the directory depth bound is scratch + candidate + 64 levels: the last level is created, one more is refused', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon } = env;
  // staging: path.size() of the parent is 1 for the scratch; a directory may sit at 66 names.
  let current = env.mkdir(env.staging, scratchOf(env));
  const chain = [current];
  for (let level = 2; level <= 66; ++level) {
    current = env.mkdir(current.handle, level === 2 ? 'candidate' : 'd' + level);
    chain.push(current);
  }
  assert.equal(chain.length, 66);
  assert.throws(() => env.mkdir(current.handle, 'd67'), invalid);
  assert.deepEqual(addon.list_service_directory(current.handle, 10, env.held[0]).entries, []);
  // releases: read-only opens follow the same bound.
  const identities = addon.deepRelease(67);
  let parent = env.releases;
  const opened = [];
  for (let level = 1; level <= 66; ++level) {
    const name = level === 1 ? releaseName : 'n' + level;
    parent = addon.open_service_directory(parent, name, 'read-existing', identities[level - 1], null).handle;
    opened.push(parent);
  }
  assert.throws(() => addon.open_service_directory(parent, 'n67', 'read-existing', identities[66], null), invalid);
  for (const handle of opened.reverse()) addon.close_service_handle(handle);
  for (const entry of chain.reverse()) addon.close_service_handle(entry.handle);
});

// ---- Rules that earlier tests never reached: every operand below is well-formed, so the ----
// ---- successor rule is the only thing that can refuse, and the neighbouring call succeeds. ----
const uid = (value) => ({ kind: 'uid', value: `uid:${value}` });
const roleSet = (over = {}) => ({ management: uid(1000), bot: uid(999), recovery: uid(995), daemon: uid(997), system: uid(0), ...over });
const expectedOf = (read) => ({ facts: read.facts, bytes: read.bytes });
const otherKey = `alpha-${'b'.repeat(64)}`;
const absentRelease = `/opt/gjc-remote/releases/${'a'.repeat(64)}`;
const fileAt = (env, ...parts) => join(env.cwd, 'control', ...parts);

test('transaction entries are create-only, head.json is compare-and-set only, and no manifest name is removable there', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const { keyed } = openKeyed(env, 'transaction', env.held, 'write-existing');
  const entry = 'entry-0000000000000001.json';
  assert.equal(addon.publish_service_file_atomic(keyed, entry, bytesOf('{"n":1}'), null, env.held[2]).writes > 0, true);
  const read = addon.read_service_file(keyed, entry, 1024);
  // a replace of an existing entry is refused by the rule, not by a malformed operand
  assert.throws(() => addon.publish_service_file_atomic(keyed, entry, bytesOf('{"n":2}'), expectedOf(read), env.held[2]), invalid);
  assert.deepEqual(readFileSync(fileAt(env, 'transaction', origin.key, entry)), bytesOf('{"n":1}'));
  // head.json cannot be created, but a planted head is replaced by compare-and-set
  assert.throws(() => addon.publish_service_file_atomic(keyed, 'head.json', bytesOf('{"h":0}'), null, env.held[2]), invalid);
  assert.equal(existsSync(fileAt(env, 'transaction', origin.key, 'head.json')), false);
  addon.seed(`transaction/${origin.key}`, 'head.json', '{"h":1}', 'file');
  const head = addon.read_service_file(keyed, 'head.json', 1024);
  addon.publish_service_file_atomic(keyed, 'head.json', bytesOf('{"h":2}'), expectedOf(head), env.held[2]);
  assert.deepEqual(readFileSync(fileAt(env, 'transaction', origin.key, 'head.json')), bytesOf('{"h":2}'));
  // a manifest-named file inside transaction/<key> is not removable
  addon.seed(`transaction/${origin.key}`, 'current.json', '{}', 'file');
  const planted = addon.read_service_file(keyed, 'current.json', 1024);
  assert.throws(() => addon.remove_service_object_exact(keyed, 'current.json', expectedOf(planted), env.held[2]), invalid);
  assert.equal(existsSync(fileAt(env, 'transaction', origin.key, 'current.json')), true);
});

test('manifest removal needs a file-shaped operand and an allow-listed name; other names and directories stay', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const { keyed } = openKeyed(env, 'manifest', env.held, 'write-existing');
  const dir = ['manifest', origin.key];
  addon.seed(dir.join('/'), 'other.json', '{}', 'file');
  const other = addon.read_service_file(keyed, 'other.json', 1024);
  assert.throws(() => addon.remove_service_object_exact(keyed, 'other.json', expectedOf(other), env.held[2]), invalid);
  assert.equal(existsSync(fileAt(env, ...dir, 'other.json')), true);
  const planted = addon.seed(dir.join('/'), 'startup.json', '', 'directory');
  assert.throws(() => addon.remove_service_object_exact(keyed, 'startup.json', { identity: planted }, env.held[2]), invalid);
  assert.equal(existsSync(fileAt(env, ...dir, 'startup.json')), true);
  let expectedFileShape = true;
  const fileDescriptorsRead = new Set();
  const changesFromFileToDirectory = new Proxy({}, {
    getPrototypeOf: () => Object.prototype,
    ownKeys: () => expectedFileShape ? ['facts', 'bytes'] : ['identity'],
    getOwnPropertyDescriptor: (_target, name) => {
      if (expectedFileShape && (name === 'facts' || name === 'bytes')) {
        fileDescriptorsRead.add(name);
        if (fileDescriptorsRead.size === 2) expectedFileShape = false;
        return { configurable: true, enumerable: true, writable: false,
          value: name === 'facts' ? other.facts : other.bytes };
      }
      if (!expectedFileShape && name === 'identity') {
        return { configurable: true, enumerable: true, writable: false, value: planted };
      }
      return undefined;
    },
  });
  assert.throws(() => addon.remove_service_object_exact(keyed, 'startup.json', changesFromFileToDirectory, env.held[2]));
  assert.equal(existsSync(fileAt(env, ...dir, 'startup.json')), true);
  // the neighbouring allowed call: an allow-listed file with a file-shaped operand is removed
  addon.seed(dir.join('/'), 'current.json', '{}', 'file');
  const current = addon.read_service_file(keyed, 'current.json', 1024);
  assert.deepEqual(addon.remove_service_object_exact(keyed, 'current.json', expectedOf(current), env.held[2]).removed, true);
  assert.equal(existsSync(fileAt(env, ...dir, 'current.json')), false);
});

test('tombstone, reference, floor and floor history files follow their create/replace rules exactly', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const { held } = env;
  const open = (parent, name, access, identity, lock) => addon.open_service_directory(parent, name, access, identity, lock).handle;
  // tombstone/<key>/current.json is create-only
  const tombstones = open(origin.handle, 'tombstone', 'write-existing', origin.identities.tombstone, held[0]);
  const tombstone = addon.open_service_directory(tombstones, origin.key, 'create-new', null, held[2]).handle;
  addon.publish_service_file_atomic(tombstone, 'current.json', bytesOf('{"t":1}'), null, held[2]);
  const mark = addon.read_service_file(tombstone, 'current.json', 1024);
  assert.throws(() => addon.publish_service_file_atomic(tombstone, 'current.json', bytesOf('{"t":2}'), expectedOf(mark), held[2]), invalid);
  assert.throws(() => addon.publish_service_file_atomic(tombstone, 'other.json', bytesOf('{}'), null, held[2]), invalid);
  assert.deepEqual(readFileSync(fileAt(env, 'tombstone', origin.key, 'current.json')), bytesOf('{"t":1}'));
  // reference/<key>.json is compare-and-set only and only for this key
  const references = open(origin.handle, 'reference', 'write-existing', origin.identities.reference, held[0]);
  const name = `${origin.key}.json`;
  assert.throws(() => addon.publish_service_file_atomic(references, name, bytesOf('{"r":0}'), null, held[0]), invalid);
  assert.equal(existsSync(fileAt(env, 'reference', name)), false);
  addon.seed('reference', name, '{"r":1}', 'file');
  addon.seed('reference', `${otherKey}.json`, '{"r":1}', 'file');
  assert.throws(() => addon.publish_service_file_atomic(references, name, bytesOf('{"r":9}'), null, held[0]), invalid);
  const other = addon.read_service_file(references, `${otherKey}.json`, 1024);
  assert.throws(() => addon.publish_service_file_atomic(references, `${otherKey}.json`, bytesOf('{"r":9}'), expectedOf(other), held[0]), invalid);
  const reference = addon.read_service_file(references, name, 1024);
  addon.publish_service_file_atomic(references, name, bytesOf('{"r":2}'), expectedOf(reference), held[0]);
  assert.deepEqual(readFileSync(fileAt(env, 'reference', name)), bytesOf('{"r":2}'));
  // floor records are compare-and-set only
  const floor = open(origin.handle, 'floor', 'write-existing', origin.identities.floor, held[0]);
  for (const record of ['application-linux-x64.json', 'application-linux-x64.witness.json']) {
    assert.throws(() => addon.publish_service_file_atomic(floor, record, bytesOf('{"f":0}'), null, held[0]), invalid, record);
    assert.equal(existsSync(fileAt(env, 'floor', record)), false);
    addon.seed('floor', record, '{"f":1}', 'file');
    const planted = addon.read_service_file(floor, record, 1024);
    addon.publish_service_file_atomic(floor, record, bytesOf('{"f":2}'), expectedOf(planted), held[0]);
    assert.deepEqual(readFileSync(fileAt(env, 'floor', record)), bytesOf('{"f":2}'));
  }
  assert.throws(() => addon.publish_service_file_atomic(floor, 'other.json', bytesOf('{}'), null, held[0]), invalid);
  // floor history records are create-only, one directory level below floor/history
  const history = open(floor, 'history', 'write-existing', origin.identities['floor/history'], held[0]);
  assert.throws(() => addon.publish_service_file_atomic(history, 'intent.json', bytesOf('{}'), null, held[0]), invalid);
  const generation = addon.open_service_directory(history, 'g1', 'create-new', null, held[0]).handle;
  for (const record of ['intent.json', 'state.json']) {
    addon.publish_service_file_atomic(generation, record, bytesOf('{"h":1}'), null, held[0]);
    const made = addon.read_service_file(generation, record, 1024);
    assert.throws(() => addon.publish_service_file_atomic(generation, record, bytesOf('{"h":2}'), expectedOf(made), held[0]), invalid, record);
    assert.throws(() => addon.publish_service_file_atomic(generation, record, bytesOf('{"h":3}'), null, held[0]), { code: 'SERVICE_ALREADY_EXISTS' });
    assert.deepEqual(readFileSync(fileAt(env, 'floor', 'history', 'g1', record)), bytesOf('{"h":1}'));
  }
  assert.throws(() => addon.publish_service_file_atomic(generation, 'other.json', bytesOf('{}'), null, held[0]), invalid);
});

test('reads refuse the locks directory and every handle outside CONTROL; write opens need a held lock', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const locks = addon.openLocks(origin.handle);
  assert.throws(() => addon.read_service_file(locks, 'artifact.lock', 1024), invalid);
  const scratch = env.mkdir(env.staging, scratchOf(env));
  assert.throws(() => addon.read_service_file(scratch.handle, 'x', 1024), invalid);
  assert.throws(() => addon.read_service_file(env.staging, 'x', 1024), invalid);
  assert.throws(() => addon.read_service_file(env.releases, 'x', 1024), invalid);
  // a write-existing open without a lock is refused by the rule (not later by the shared access check)
  assert.throws(() => addon.open_service_directory(origin.handle, 'manifest', 'write-existing', origin.identities.manifest, null), invalid);
  // the neighbouring allowed opens: read-only without a lock, write with the artifact lock
  addon.close_service_handle(addon.open_service_directory(origin.handle, 'manifest', 'read-existing', origin.identities.manifest, null).handle);
  addon.close_service_handle(addon.open_service_directory(origin.handle, 'manifest', 'write-existing', origin.identities.manifest, env.held[0]).handle);
  assert.equal(addon.read_service_file(openKeyed(env, 'manifest', env.held).keyed, 'current.json', 1024), null);
});

test('a negative descriptor never latches retirement, a lost close acknowledgement does, and a dropped flock is refused', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const { parent, keyed } = openKeyed(env, 'manifest', env.held);
  assert.equal(addon.closeNegative(), 9);
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  // flock released behind the addon's back: the gate refuses (SuccessorLockPrefix -> SuccessorOwnsLock)
  addon.drop(env.held[1]);
  assert.throws(() => addon.read_service_file(keyed, 'current.json', 1024), invalid);
  assert.throws(() => addon.open_service_directory(origin.handle, 'manifest', 'read-existing', origin.identities.manifest, null), invalid);
  // a lost close acknowledgement latches the process; every later call is refused as uncertain
  addon.lose(keyed);
  assert.throws(() => addon.close_service_handle(keyed), { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true });
  assert.throws(() => addon.read_service_file(parent, 'current.json', 1024), { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true });
});

test('successor callbacks refuse nested close and keep all lock wrappers pinned for the callback', { skip }, (t) => {
  const env = build(t);
  const { addon } = env;
  env.held = hold(env);
  const { keyed } = openKeyed(env, 'manifest', env.held);
  let nestedCloseRefused = false;
  addon.reenter(() => {
    try {
      addon.close_service_handle(env.held[2]);
    } catch (error) {
      nestedCloseRefused = error.code === 'SERVICE_INVALID';
    }
  });
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  assert.equal(nestedCloseRefused, true);

  addon.clearWeakDuringNextCall();
  addon.reenter(() => {
    env.held = null;
    if (globalThis.gc) globalThis.gc();
  });
  assert.equal(addon.read_service_file(keyed, 'current.json', 1024), null);
  if (globalThis.gc) globalThis.gc();
});

test('an empty weak lock reference refuses before the operation starts', { skip }, (t) => {
  const env = build(t);
  const { addon } = env;
  env.held = hold(env);
  const { keyed } = openKeyed(env, 'manifest', env.held);
  assert.equal(addon.clearLockWeak(env.held[1]), true);
  assert.throws(() => addon.read_service_file(keyed, 'current.json', 1024), invalid);
  release(env, env.held);
});

test('a latch after an open hides success and closes the unreturned native handle', { skip }, (t) => {
  const env = build(t, { latchAfterOpen: true });
  const { addon, origin } = env;
  env.held = hold(env);
  const before = readdirSync('/proc/self/fd').length;
  assert.throws(() => addon.open_service_directory(
    origin.handle, 'manifest', 'read-existing', origin.identities.manifest, null),
  { code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true });
  assert.equal(readdirSync('/proc/self/fd').length, before);
});

test('a lost close during writer revalidation stops before the next chunk', { skip }, (t) => {
  const env = artifactEnv(t, { loseOnChunk: true });
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const data = bytesOf('abc');
  const writer = env.addon.begin_service_artifact_write(scratch.handle, 'file', data.length,
    createHash('sha256').update(data).digest('hex'), env.held[0]);
  assert.throws(() => env.addon.write_service_artifact_chunk(writer.handle, 0, data),
    { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true, writes: 0 });
  assert.equal(readFileSync(join(env.cwd, 'optbase/.staging', scratchOf(env), 'file')).length, 0);
});

test('finish refusals carry own false, successful finish and other errors keep their existing surface', { skip }, (t) => {
  const env = artifactEnv(t);
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const empty = Buffer.alloc(0);
  const writer = env.addon.begin_service_artifact_write(scratch.handle, 'empty', 0,
    createHash('sha256').update(empty).digest('hex'), env.held[0]);
  const data = bytesOf('x');
  const next = env.addon.begin_service_artifact_write(scratch.handle, 'other', data.length,
    createHash('sha256').update(data).digest('hex'), env.held[0]);
  assert.throws(() => env.addon.write_service_artifact_chunk(next.handle, 1, data), error => {
    assert.equal(error.code, 'SERVICE_STALE');
    assert.equal(Object.hasOwn(error, 'writerConsumed'), false);
    return true;
  });
  env.addon.write_service_artifact_chunk(next.handle, 0, data);
  const propertyNames = ['facts', 'writes', 'kind'];
  const previousProperties = new Map(propertyNames.map(name =>
    [name, Object.getOwnPropertyDescriptor(Object.prototype, name)]));
  let propertySetterCalls = 0;
  let nextFinished;
  try {
    for (const name of propertyNames) {
      Object.defineProperty(Object.prototype, name, {
        configurable: true,
        set() { propertySetterCalls += 1; throw new Error('unexpected inherited setter'); },
      });
    }
    nextFinished = env.addon.finish_service_artifact_write(next.handle, 'service-release-file');
  } finally {
    for (const [name, descriptor] of previousProperties) {
      if (descriptor) Object.defineProperty(Object.prototype, name, descriptor);
      else delete Object.prototype[name];
    }
  }
  assert.equal(propertySetterCalls, 0, 'success and facts use own data properties');
  assert.equal(nextFinished.facts.size, 1);
  assert.equal(Object.hasOwn(nextFinished, 'writerConsumed'), false);
  assert.throws(() => env.addon.finish_service_artifact_write(next.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_INVALID');
    assertWriterConsumed(error, false);
    return true;
  });

  env.addon.close_service_handle(env.held[2]);
  env.held = env.held.slice(0, 2);
  const previous = Object.getOwnPropertyDescriptor(Error.prototype, 'writerConsumed');
  let setterCalls = 0;
  Object.defineProperty(Error.prototype, 'writerConsumed', {
    configurable: true,
    get() { return undefined; },
    set() { setterCalls += 1; },
  });
  try {
    assert.throws(() => env.addon.finish_service_artifact_write(writer.handle, 'service-release-file'), error => {
      assert.equal(error.code, 'SERVICE_INVALID');
      assertWriterConsumed(error, false);
      return true;
    });
  } finally {
    if (previous) Object.defineProperty(Error.prototype, 'writerConsumed', previous);
    else delete Error.prototype.writerConsumed;
  }
  assert.equal(setterCalls, 0, 'the native marker definition bypasses an inherited setter');
  env.addon.close_service_handle(writer.handle);
  env.addon.close_service_handle(scratch.handle);
  env.addon.close_service_handle(env.staging);
  env.addon.close_service_handle(env.releases);
  release(env, env.held);
  assert.equal(env.addon.lockCount(), 0);
});

test('a lost close during finish initial revalidation reports writerConsumed false and drains the live writer', { skip }, (t) => {
  const env = artifactEnv(t, { loseOnChunk: true });
  const baseline = descriptorCount();
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const empty = Buffer.alloc(0);
  const writer = env.addon.begin_service_artifact_write(scratch.handle, 'empty', 0,
    createHash('sha256').update(empty).digest('hex'), env.held[0]);
  const beforeFinish = descriptorCount();
  assert.throws(() => env.addon.finish_service_artifact_write(writer.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(error.ambiguous, true);
    assertWriterConsumed(error, false);
    return true;
  });
  assert.equal(descriptorCount(), beforeFinish, 'the temporary revalidation descriptor was retired');
  closeLatched(env, [writer.handle, scratch.handle]);
  assert.equal(descriptorCount(), baseline, 'writer and parent descriptors were drained');
  closeLatched(env, [env.staging, env.releases, ...[...env.held].reverse()]);
  assert.equal(env.addon.lockCount(), 0);
});

test('finish failures after initial revalidation report writerConsumed true', { skip }, (t) => {
  const env = artifactEnv(t);
  const baseline = descriptorCount();
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const data = bytesOf('x');
  const writer = env.addon.begin_service_artifact_write(scratch.handle, 'short', 1,
    createHash('sha256').update(data).digest('hex'), env.held[0]);
  assert.throws(() => env.addon.finish_service_artifact_write(writer.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_STALE');
    assertWriterConsumed(error, true);
    return true;
  });
  env.addon.close_service_handle(scratch.handle);
  assert.equal(descriptorCount(), baseline, 'the native writer and its parent were both retired');
  env.addon.close_service_handle(env.staging);
  env.addon.close_service_handle(env.releases);
  release(env, env.held);
  assert.equal(env.addon.lockCount(), 0);

  const lost = artifactEnv(t);
  const lostBaseline = descriptorCount();
  const lostScratch = lost.mkdir(lost.staging, scratchOf(lost));
  const empty = Buffer.alloc(0);
  const lostWriter = lost.addon.begin_service_artifact_write(lostScratch.handle, 'empty', 0,
    createHash('sha256').update(empty).digest('hex'), lost.held[0]);
  lost.addon.lose(lostWriter.handle);
  assert.throws(() => lost.addon.finish_service_artifact_write(lostWriter.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(error.ambiguous, true);
    assertWriterConsumed(error, true);
    return true;
  });
  closeLatched(lost, [lostScratch.handle]);
  assert.equal(descriptorCount(), lostBaseline, 'the close acknowledgement was lost after the writer fd closed');
  closeLatched(lost, [lost.staging, lost.releases, ...[...lost.held].reverse()]);
  assert.equal(lost.addon.lockCount(), 0);
});

test('Complete replacement after a successful finish preserves the consumed marker and drains locks', { skip }, (t) => {
  const normal = artifactEnv(t);
  const normalScratch = normal.mkdir(normal.staging, scratchOf(normal));
  const normalEmpty = Buffer.alloc(0);
  const normalWriter = normal.addon.begin_service_artifact_write(normalScratch.handle, 'empty', 0,
    createHash('sha256').update(normalEmpty).digest('hex'), normal.held[0]);
  const expectedWrites = normal.addon.finish_service_artifact_write(normalWriter.handle, 'service-release-file').writes;
  normal.addon.close_service_handle(normalScratch.handle);
  normal.addon.close_service_handle(normal.staging);
  normal.addon.close_service_handle(normal.releases);
  release(normal, normal.held);
  assert.equal(normal.addon.lockCount(), 0);

  const env = artifactEnv(t, { latchAfterFinish: true });
  const baseline = descriptorCount();
  const scratch = env.mkdir(env.staging, scratchOf(env));
  const empty = Buffer.alloc(0);
  const writer = env.addon.begin_service_artifact_write(scratch.handle, 'empty', 0,
    createHash('sha256').update(empty).digest('hex'), env.held[0]);
  assert.throws(() => env.addon.finish_service_artifact_write(writer.handle, 'service-release-file'), error => {
    assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(error.ambiguous, true);
    assert.equal(Object.hasOwn(error, 'writes'), true);
    assert.equal(Number.isSafeInteger(error.writes), true);
    assert.equal(error.writes, expectedWrites, 'Complete replacement preserves the shared finish write count');
    assertWriterConsumed(error, true);
    return true;
  });
  closeLatched(env, [scratch.handle]);
  assert.equal(descriptorCount(), baseline, 'writer and parent descriptors were retired before the result was replaced');
  closeLatched(env, [env.staging, env.releases, ...[...env.held].reverse()]);
  assert.equal(env.addon.lockCount(), 0);
});

test('a lost close during absent-file revalidation refuses before creating a temporary file', { skip }, (t) => {
  const env = build(t, { loseOnAbsence: true });
  const held = hold(env);
  const { keyed } = openKeyed(env, 'manifest', held, 'write-existing');
  const path = join(env.cwd, 'control/manifest', env.origin.key);
  const before = readdirSync(path);
  assert.throws(() => env.addon.publish_service_file_atomic(
    keyed, 'current.json', bytesOf('{}'), null, held[2]),
  { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true, writes: 0 });
  assert.deepEqual(readdirSync(path), before);
});

test('a latch after a committed publish blocks its result but preserves writes and drains locks', { skip }, (t) => {
  const env = build(t, { latchAfterPublish: true });
  const { addon, origin } = env;
  env.held = hold(env);
  const { keyed } = openKeyed(env, 'manifest', env.held, 'write-existing');
  let error;
  assert.throws(() => addon.publish_service_file_atomic(
    keyed, 'current.json', bytesOf('{"committed":true}'), null, env.held[2]),
  caught => {
    error = caught;
    return caught.code === 'SERVICE_MANUAL_CLEANUP';
  });
  assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
  assert.equal(error.ambiguous, true);
  assert.ok(error.writes > 0);
  assert.deepEqual(readFileSync(fileAt(env, 'manifest', origin.key, 'current.json')),
    bytesOf('{"committed":true}'));
  assert.throws(() => addon.read_service_file(keyed, 'current.json', 1024),
    { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true });
  for (const handle of [...env.held].reverse()) {
    assert.throws(() => addon.close_service_handle(handle),
      { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true });
  }
  assert.equal(addon.lockCount(), 0);
});

test('staging scratch names, read-only releases, finish profiles, seal and publish follow the rules exactly', { skip }, (t) => {
  const env = artifactEnv(t);
  const { addon, origin } = env;
  const { key } = origin;
  const good = '0123456789abcdef'.repeat(2);
  const bad = ['other', `${key}-${'a'.repeat(32)}`, `${key}-${'A'.repeat(32)}-application`, `${key}-${'a'.repeat(31)}-application`,
    `${key}-${'a'.repeat(33)}-application`, `${otherKey}-${good}-application`, `${key}_${good}-application`,
    `${key}-${good}-applicatioX`, `${key}-${good}-application-x`];
  for (const name of bad) assert.throws(() => env.mkdir(env.staging, name), invalid, name);
  assert.deepEqual(addon.list_service_directory(env.staging, 10, env.held[0]).entries, []);
  const scratch = env.mkdir(env.staging, scratchOf(env, good));
  assert.deepEqual(addon.list_service_directory(env.staging, 10, env.held[0]).entries.map(entry => entry.name), [scratchOf(env, good)]);
  // releases roots are read-only and hold only fingerprint names
  assert.throws(() => addon.open_service_directory(env.releases, releaseName, 'create-new', null, env.held[0]), invalid);
  const identities = addon.deepRelease(2);
  assert.throws(() => addon.open_service_directory(env.releases, releaseName, 'write-existing', identities[0], env.held[0]), invalid);
  const release = addon.open_service_directory(env.releases, releaseName, 'read-existing', identities[0], null);
  assert.deepEqual(addon.list_service_directory(release.handle, 10, env.held[0]).entries.map(entry => entry.name), ['n2']);
  // artifact writes: only a scratch child, only the two release profiles at finish
  const data = bytesOf('abc');
  const sha = createHash('sha256').update(data).digest('hex');
  const begun = addon.begin_service_artifact_write(scratch.handle, 'one', 3, sha, env.held[0]);
  addon.write_service_artifact_chunk(begun.handle, 0, data);
  assert.throws(() => addon.finish_service_artifact_write(begun.handle, 'service-staging-file'), invalid);
  const finished = addon.finish_service_artifact_write(begun.handle, 'service-release-executable');
  assert.equal(finished.facts.size, 3);
  assert.equal(putFile(env, scratch.handle, 'two', 'abc').facts.size, 3);
  assert.deepEqual(addon.list_service_directory(scratch.handle, 10, env.held[0]).entries.map(entry => [entry.name, entry.identity.profile]),
    [['one', 'service-release-executable'], ['two', 'service-release-file']]);
  const sealed = addon.seal_service_directory(scratch.handle, scratch.identity, env.held[0]);
  assert.throws(() => addon.publish_service_directory_no_replace(scratch.handle, env.releases, 'not-a-fingerprint', sealed.identity, env.held[0]), invalid);
  assert.throws(() => addon.publish_service_directory_no_replace(scratch.handle, env.staging, releaseName.replace(/e/g, 'f'), sealed.identity, env.held[0]), invalid);
  addon.publish_service_directory_no_replace(scratch.handle, env.releases, releaseName.replace(/e/g, 'f'), sealed.identity, env.held[0]);
  assert.equal(readFileSync(join(env.cwd, 'optbase/releases', 'f'.repeat(64), 'two'), 'utf8'), 'abc');
  assert.equal(existsSync(join(env.cwd, 'optbase/.staging', scratchOf(env, good))), false);
});

test('the successor key, other roles and the release path rules refuse well-formed operands; the neighbouring calls are accepted', { skip }, (t) => {
  const env = build(t, { systemd: true });
  const { addon, origin } = env;
  const held = hold(env);
  const fp = 'a'.repeat(64);
  const roles = roleSet();
  // Linux scopes: this key and no key are accepted; another key or other roles are not
  addon.close_service_handle(addon.open_linux_service_scope(roles, origin.key, 'read-existing').handle);
  addon.close_service_handle(addon.open_linux_service_scope(roles, null, 'read-existing').handle);
  assert.throws(() => addon.open_linux_service_scope(roles, otherKey, 'read-existing'), invalid);
  assert.throws(() => addon.open_linux_service_scope(roleSet({ bot: uid(997), daemon: uid(999) }), origin.key, 'read-existing'), invalid);
  const scope = addon.open_linux_service_scope(roles, origin.key, 'read-existing').handle;
  const checkRead = (handle, kind) => {
    const result = addon.read_linux_service_object(handle, kind);
    assert.equal(result.snapshot.objectKind, kind);
    assert.equal(result.writes, 0);
    return result.snapshot;
  };
  checkRead(scope, 'daemon-dropin');
  checkRead(scope, 'enablement-link');
  const directory = checkRead(scope, 'daemon-dropin-directory');
  for (const lock of held) {
    assert.throws(() => addon.remove_linux_service_object(scope, 'daemon-dropin-directory', directory, lock), invalid);
  }
  assert.throws(() => addon.publish_linux_service_object(scope, 'daemon-dropin-directory', bytesOf('x'), null, held[2]), invalid);
  assert.throws(() => addon.read_linux_service_object(scope, 'daemon-template'), invalid);
  assert.throws(() => addon.remove_linux_service_object(scope, 'daemon-dropin-directory', {}, held[2]), invalid);
  assert.throws(() => addon.read_linux_service_cgroup(`/sys/fs/cgroup/system.slice/gjc-remote-daemon@${otherKey}.service`), invalid);
  assert.equal(addon.read_linux_service_cgroup(`${env.cgroupRoot}/gjc-remote-daemon@${origin.key}.service`), null);
  addon.close_service_handle(scope);
  const sharedScope = addon.open_linux_service_scope(roles, null, 'read-existing').handle;
  assert.throws(() => addon.read_linux_service_object(sharedScope, 'daemon-dropin-directory'), invalid);
  for (const kind of ['daemon-template', 'enablement-directory']) {
    const snapshot = checkRead(sharedScope, kind);
    assert.throws(() => addon.remove_linux_service_object(sharedScope, kind, snapshot, held[2]), invalid);
    assert.throws(() => addon.publish_linux_service_object(sharedScope, kind, bytesOf('x'), null, held[2]), invalid);
  }
  addon.close_service_handle(sharedScope);
  // External roots and absolute paths. /opt/gjc-remote/releases does not exist in the guest, so
  // the accepted calls open an absent root and observe absence; no accepted call reads a real release.
  const root = `/opt/gjc-remote/releases/${fp}`;
  const external = addon.open_service_external_root(root, 'sdk-install', roles);
  assert.equal(addon.read_service_external_object(external.handle, 'x', 'bytes', 1024).kind, 'absent');
  addon.close_service_handle(external.handle);
  assert.throws(() => addon.open_service_external_root(root, 'config', roles), invalid);
  assert.throws(() => addon.open_service_external_root(root, 'retained-state', roles), invalid);
  assert.throws(() => addon.open_service_external_root(`${root}/x`, 'sdk-install', roles), invalid);
  assert.throws(() => addon.open_service_external_root(root.slice(0, -1), 'sdk-install', roles), invalid);
  assert.throws(() => addon.open_service_external_root(root, 'sdk-install', roleSet({ bot: uid(997), daemon: uid(999) })), invalid);
  assert.equal(addon.read_file_facts_no_follow(`${root}/x`, 1024), null);
  assert.equal(addon.verify_exact_service_acl(`${root}/x`, roles, 'service-release-file'), false);
  assert.equal(addon.verify_exact_service_acl(`${root}/x`, roles, 'service-release-directory'), false);
  assert.equal(addon.verify_exact_service_acl(`${root}/x`, roles, 'service-release-executable'), false);
  for (const path of [`${root}/../${fp}/x`, `${root}/./x`, `${root}//x`, `/etc/${'a'.repeat(30)}/passwd`, `/opt/gjc-remote/other/${fp}/x`]) {
    assert.throws(() => addon.read_file_facts_no_follow(path, 1024), invalid, path);
    assert.throws(() => addon.verify_exact_service_acl(path, roles, 'service-release-file'), invalid, path);
  }
  assert.throws(() => addon.verify_exact_service_acl(`${root}/x`, roles, 'service-control-file'), invalid);
  assert.throws(() => addon.verify_exact_service_acl(`${root}/x`, roleSet({ bot: uid(997), daemon: uid(999) }), 'service-release-file'), invalid);
  release(env, held);
});

test('the UID-1000 compiled systemd fixture removes only an exact empty drop-in directory and preserves failure boundaries', { skip }, (t) => {
  const env = build(t, { systemd: true });
  const { addon, origin, systemdDirectory } = env;
  const held = hold(env);
  let scope = null;
  const dropin = join(systemdDirectory, `gjc-remote-daemon@${origin.key}.service.d`);
  const createDropin = () => {
    mkdirSync(dropin, { mode: 0o755 });
    chmodSync(dropin, 0o755);
  };
  const observeDropin = () => addon.read_linux_service_object(scope, 'daemon-dropin-directory').snapshot;
  const removeDropin = (expected, lock = held[2]) =>
    addon.remove_linux_service_object(scope, 'daemon-dropin-directory', expected, lock);
  let retirementLatched = false;
  let handlesClosed = false;
  try {
    scope = addon.open_linux_service_scope(roleSet(), origin.key, 'mutate').handle;
    createDropin();
    let expected = observeDropin();
    assert.equal(expected.state, 'directory');
    assert.throws(() => removeDropin({ ...expected, state: 'absent' }), { code: 'SERVICE_STALE', writes: 0 });

    for (const lock of held.slice(0, 2)) {
      assert.throws(() => removeDropin(expected, lock), invalid);
    }
    assert.equal(existsSync(dropin), true, 'the wrong lock cannot move the directory');

    const child = join(dropin, 'unexpected.conf');
    writeFileSync(child, '[Service]\n', { mode: 0o644 });
    assert.throws(() => removeDropin(observeDropin()), { code: 'SERVICE_STALE', writes: 0 });
    assert.equal(readFileSync(child, 'utf8'), '[Service]\n');
    rmSync(child);

    addon.systemdFailureAt('rename');
    assert.throws(() => removeDropin(observeDropin()), { code: 'SERVICE_STALE', writes: 0 });
    assert.equal(existsSync(dropin), true, 'a failed no-replace rename leaves the original name intact');

    addon.systemdFailureAt('moved-acl');
    assert.throws(() => removeDropin(observeDropin()), {
      code: 'SERVICE_MANUAL_CLEANUP', writes: 1, ambiguous: true,
    });
    assert.equal(addon.systemdAclTampered(), true, 'the quarantine ACL was changed after isolation');
    assert.equal(existsSync(dropin), false, 'failed post-isolation identity verification does not restore the name');
    const aclQuarantines = readdirSync(systemdDirectory).filter(name => name.startsWith('.gjc-service-linux-rmdir-'));
    assert.equal(aclQuarantines.length, 1, 'ACL revalidation failure leaves one quarantine for manual cleanup');
    rmSync(join(systemdDirectory, aclQuarantines[0]), { recursive: true, force: true });

    createDropin();
    addon.systemdFailureAt('rmdir');
    assert.throws(() => removeDropin(observeDropin()), {
      code: 'SERVICE_MANUAL_CLEANUP', writes: 1, ambiguous: true,
    });
    assert.equal(existsSync(dropin), false, 'the original name is absent after quarantine');
    const quarantines = readdirSync(systemdDirectory).filter(name => name.startsWith('.gjc-service-linux-rmdir-'));
    assert.equal(quarantines.length, 1, 'a failed rmdir leaves exactly the quarantined directory');
    rmSync(join(systemdDirectory, quarantines[0]), { recursive: true, force: true });

    createDropin();
    addon.systemdFailureAt('fsync');
    assert.throws(() => removeDropin(observeDropin()), {
      code: 'SERVICE_MANUAL_CLEANUP', writes: 2, ambiguous: true,
    });
    assert.equal(existsSync(dropin), false, 'fsync failure does not restore or retry a removed directory');
    assert.deepEqual(readdirSync(systemdDirectory), [], 'a failed parent fsync leaves no quarantine');

    createDropin();
    const removed = removeDropin(observeDropin());
    assert.equal(removed.writes, 2);
    assert.equal(removed.snapshot.state, 'absent');
    assert.equal(existsSync(dropin), false);
    assert.deepEqual(readdirSync(systemdDirectory), []);

    createDropin();
    expected = observeDropin();
    addon.systemdFailureAt('closedir');
    let scanCloseError;
    assert.throws(() => removeDropin(expected), error => {
      scanCloseError = error;
      return true;
    });
    retirementLatched = scanCloseError.code === 'SERVICE_MANUAL_CLEANUP' && scanCloseError.ambiguous === true;
    assert.equal(scanCloseError.code, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(scanCloseError.writes, 0);
    assert.equal(scanCloseError.ambiguous, true);
    assert.equal(existsSync(dropin), true, 'a scan-close failure is before rename and writes nothing');
    assert.throws(() => observeDropin(), { code: 'SERVICE_MANUAL_CLEANUP', writes: 0, ambiguous: true });
    closeLatched(env, [scope, ...[...held].reverse()]);
    handlesClosed = true;
    assert.equal(addon.lockCount(), 0);
  } finally {
    if (!handlesClosed) {
      if (retirementLatched) closeLatched(env, [...(scope ? [scope] : []), ...[...held].reverse()]);
      else {
        if (scope) addon.close_service_handle(scope);
        release(env, held);
      }
    }
  }
});
