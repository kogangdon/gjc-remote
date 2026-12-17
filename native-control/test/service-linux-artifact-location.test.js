import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { capabilitySignatures, contractRevision } from '../src/index.js';

const require = createRequire(import.meta.url);
const addonPath = fileURLToPath(new URL('../build/Release/native_control.node', import.meta.url));
const source = readFileSync(new URL('../src/addon.cc', import.meta.url), 'utf8');
const linux = readFileSync(new URL('../src/service-artifact-location-linux.inc', import.meta.url), 'utf8');
const releasesRoot = '/opt/gjc-remote/releases';
const planFields = [
  'schemaVersion', 'rootKind', 'artifactFingerprint', 'relativePath',
  'absoluteRoot', 'absolutePath', 'anchorIdentityFingerprint', 'missingSegments',
  'existingDirectoryIdentity', 'intentFingerprint', 'writes',
];
const resolveFields = [
  'schemaVersion', 'publishedPath', 'absolutePath', 'directoryIdentity',
  'fileIdentity', 'fileSha256', 'writes',
];

function section(text, start, end) {
  const begin = text.indexOf(start);
  const finish = text.indexOf(end, begin + start.length);
  assert.ok(begin >= 0 && finish > begin, `${start} is a bounded source section`);
  return text.slice(begin, finish);
}

function receiptFields(text) {
  return [...text.matchAll(/(?:ServiceSetString|ServiceSetUint32|napi_set_named_property|ServiceObservationSetNullableIdentity)\(\s*env,\s*result,\s*"([^"]+)"/g)]
    .map((match) => match[1]);
}

function nativeLinux(context) {
  if (process.platform !== 'linux' || process.geteuid() === 0) {
    context.skip('requires a non-root Linux caller; this test never elevates');
    return null;
  }
  assert.equal(existsSync(addonPath), true, 'build the current Linux addon before running native evidence');
  const addon = require(addonPath);
  const contract = addon.native_control_contract();
  assert.equal(contract.contractVersion, 5);
  assert.equal(contract.contractRevision, contractRevision);
  for (const name of ['plan_service_artifact_location', 'resolve_service_artifact_location']) {
    assert.deepEqual(contract.capabilitySignatures[name], capabilitySignatures[name]);
    assert.equal(typeof addon[name], 'function');
  }
  return addon;
}

function rolesFor(addon) {
  const management = addon.current_os_principal();
  assert.deepEqual(management, { kind: 'uid', value: `uid:${process.geteuid()}` });
  const users = [...new Set(readFileSync('/etc/passwd', 'utf8').split('\n')
    .map((line) => line.split(':')[2])
    .filter((uid) => /^(0|[1-9][0-9]*)$/.test(uid)))]
    .map((uid) => `uid:${uid}`)
    .filter((uid) => uid !== 'uid:0' && uid !== management.value);
  assert.ok(users.length >= 3, 'the fixture needs three distinct existing workload/recovery users');
  return {
    management,
    bot: { kind: 'uid', value: users[0] },
    recovery: { kind: 'uid', value: users[1] },
    daemon: { kind: 'uid', value: users[2] },
    system: { kind: 'uid', value: 'uid:0' },
  };
}

function snapshot(path) {
  try {
    const value = lstatSync(path, { bigint: true });
    return Object.fromEntries([
      'dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs',
    ].map((key) => [key, value[key]]));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function zeroWriteError(code, reason) {
  return (error) => {
    assert.equal(error.code, code);
    assert.equal(error.reason, reason);
    assert.equal(error.writes, 0);
    return true;
  };
}

test('Linux dispatch preserves the Windows artifact-location signatures and receipt schemas', () => {
  assert.match(source, /#ifdef __linux__\s*#include "service-artifact-location-linux\.inc"(?:\s*#include "service-external-observation-linux\.inc")?\s*#endif/);
  const plan = section(source, 'napi_value PlanServiceArtifactLocation(', 'napi_value ResolveServiceArtifactLocation(');
  const resolve = section(source, 'napi_value ResolveServiceArtifactLocation(', 'napi_value OpenServiceExternalRoot(');
  assert.match(plan, /InventoryArgs\(env, info, 4, args\)/);
  assert.match(plan, /InventoryRolesArg\(env, args\[3\], &roles\)/);
  assert.match(plan, /#elif defined\(__linux__\)[\s\S]*PlanLinuxServiceArtifactLocation\(/);
  assert.match(resolve, /InventoryArgs\(env, info, 3, args\)/);
  assert.match(resolve, /#elif defined\(__linux__\)[\s\S]*ResolveLinuxServiceArtifactLocation\(/);
  assert.deepEqual(receiptFields(plan), planFields);
  assert.deepEqual(receiptFields(resolve), resolveFields);
  assert.deepEqual(receiptFields(section(linux,
    'napi_value PlanLinuxServiceArtifactLocation(', 'bool LinuxServiceArtifactFileStable(')), planFields);
  assert.deepEqual(receiptFields(linux.slice(linux.indexOf('napi_value ResolveLinuxServiceArtifactLocation('))), resolveFields);
});

test('Linux locations retain protected fixed ancestors, exact namespace history, and witnessed absence without writes', () => {
  assert.match(linux, /kLinuxServiceReleasesPath = "\/opt\/gjc-remote\/releases"/);
  assert.match(linux, /open\("\/", O_RDONLY \| O_DIRECTORY \| O_CLOEXEC \| O_NOFOLLOW\)/);
  assert.match(linux, /VerifyBootstrapAnchor\(object, roles, true\)/);
  assert.match(linux, /CaptureExternalAncestorIdentity\(object, identity\)/);
  assert.match(linux, /CaptureServiceStoreIdentity\(object, roles, profile, identity\)/);
  assert.match(linux, /ServiceStoreOpenRelativeDirectory\(\s*directories\.back\(\)\.object\.value, name, false/);
  const relativeOpen = section(source, 'bool ServiceStoreOpenRelativeDirectory(\n#ifdef _WIN32', 'bool ServiceStoreOpenRelativeContainer(');
  assert.match(relativeOpen, /openat\(parent, name\.c_str\(\),\s*O_RDONLY \| O_DIRECTORY \| O_CLOEXEC \| O_NOFOLLOW\)/);
  for (const helper of [
    'ServiceContainerWitnessNonce', 'ServiceContainerWitnessContent',
    'ServiceRootWitnessNonce', 'ServiceRootWitnessContent',
    'WitnessStable', 'DirectoriesStable', 'AT_SYMLINK_NOFOLLOW',
  ]) assert.ok(linux.includes(helper), helper);
  assert.match(linux, /if \(errno != ENOENT\) return false/);
  assert.match(linux, /ObserveAbsence\(anchor, spec\.name\)/);
  assert.match(linux, /spec\.identity \+ "\.pending"/);
  assert.match(linux, /path != directory\.path/);
  assert.match(linux, /root_kind != "releases"[\s\S]*SERVICE_UNSUPPORTED/);
  assert.doesNotMatch(linux, /\b(?:getenv|mkdir|mkdirat|unlink|unlinkat|rename|renameat|chmod|fchmod|chown|fchown|write|pwrite)\s*\(|O_CREAT|O_TRUNC|O_WRONLY|O_RDWR/);
});

test('Linux resolution checks actual bytes and single-link identity after reading and revalidates every named ancestor', () => {
  const resolve = linux.slice(linux.indexOf('napi_value ResolveLinuxServiceArtifactLocation('));
  assert.match(resolve, /root->root_path != kLinuxServiceReleasesPath/);
  assert.match(resolve, /current->root != root/);
  assert.match(resolve, /retained_directories\.size\(\) >= 64/);
  assert.match(resolve, /O_RDONLY \| O_NONBLOCK \| O_CLOEXEC \| O_NOFOLLOW/);
  assert.match(resolve, /!S_ISREG\(before\.st_mode\) \|\| before\.st_nlink != 1/);
  assert.match(resolve, /HashRetainedServiceArtifact\(\s*file\.value, directory, false, kServiceArtifactMaxBytes, &facts\)/);
  assert.match(resolve, /facts\.sha256 != expected_sha256/);
  assert.ok((resolve.match(/RevalidateServiceStoreHandle\(directory\)/g) ?? []).length >= 2);
  assert.ok((resolve.match(/observation\.Revalidate\(\)/g) ?? []).length >= 2);
  assert.ok((resolve.match(/LinuxServiceArtifactFileStable\(/g) ?? []).length >= 2);
  for (const field of ['st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_size', 'st_mtim', 'st_ctim']) {
    assert.ok(section(linux, 'bool SameLinuxServiceArtifactMetadata(', 'bool CaptureLinuxServiceArtifactDirectory(').includes(field), field);
  }
  const stable = section(linux, 'bool LinuxServiceArtifactFileStable(', 'napi_value ResolveLinuxServiceArtifactLocation(');
  assert.match(stable, /CaptureServiceStoreIdentity\(file, roles, identity\.profile, &actual\)/);
  assert.match(stable, /fstatat\(parent, name\.c_str\(\), &named, AT_SYMLINK_NOFOLLOW\)/);
  assert.match(stable, /CaptureServiceStoreObjectPath\(file, &path\) && path == expected_path/);
  assert.match(resolve, /ServiceStoreIdentityValue\(env, containing\.identity\)/);
});

test('native Linux input, role, unsupported-root, and forged-handle refusals are zero-write', (context) => {
  const addon = nativeLinux(context);
  if (addon === null) return;
  const roles = rolesFor(addon);
  const fingerprint = 'a'.repeat(64);
  const longDirectory = Array(15).fill('x'.repeat(255)).join('/');
  const remaining = 4096 - `${releasesRoot}/${fingerprint}/${longDirectory}/`.length;
  const absoluteLimitPath = `${longDirectory}/${'y'.repeat(remaining)}`;
  for (const relativePath of [
    '/opt/gjc-remote/releases/entry.js', '../entry.js', 'bin/../../entry.js',
    'bin\\entry.js', 'bin//entry.js', 'bin/', './entry.js', 'entry.js\0suffix',
    'x'.repeat(256), 'bin/.gjc-service-foreign', 'a/'.repeat(64) + 'entry.js',
    absoluteLimitPath,
  ]) {
    assert.throws(() => addon.plan_service_artifact_location('releases', fingerprint, relativePath, roles),
      zeroWriteError('SERVICE_INVALID', 'invalid-input'), relativePath);
  }
  for (const invalid of ['A'.repeat(64), 'a'.repeat(63), '/opt']) {
    assert.throws(() => addon.plan_service_artifact_location('releases', invalid, 'bot/src/bot.js', roles),
      zeroWriteError('SERVICE_INVALID', 'invalid-input'));
  }
  assert.throws(() => addon.plan_service_artifact_location('shawl', fingerprint, 'shawl', roles),
    zeroWriteError('SERVICE_UNSUPPORTED', 'unsupported'));
  assert.throws(() => addon.plan_service_artifact_location('/tmp/releases', fingerprint, 'entry.js', roles),
    zeroWriteError('SERVICE_INVALID', 'invalid-input'));
  const unauthorized = { ...roles, management: roles.bot, bot: roles.management };
  assert.throws(() => addon.plan_service_artifact_location('releases', fingerprint, 'bot/src/bot.js', unauthorized),
    zeroWriteError('SERVICE_ACCESS_DENIED', 'access-denied'));
  assert.throws(() => addon.resolve_service_artifact_location({}, 'bot/src/bot.js', fingerprint),
    zeroWriteError('SERVICE_INVALID', 'invalid-input'));
});

test('native non-root Linux first install requires protected anchors to plan a release without creating it', (context) => {
  const addon = nativeLinux(context);
  if (addon === null) return;
  const observedPaths = [
    '/', '/opt', '/opt/gjc-remote',
    '/opt/.gjc-service-opt-container.v1',
    '/opt/.gjc-service-opt-gjc-remote.pending',
  ];
  if (observedPaths.slice(2).some((path) => snapshot(path) !== null)) {
    context.skip('requires a fresh isolated Linux filesystem; does not mutate an installed or foreign namespace');
    return;
  }
  const roles = rolesFor(addon);
  const before = observedPaths.map(snapshot);
  // Hosted runners can use a writable /opt for tool caches. Determine the
  // expected outcome independently, never from the addon's return code.
  const unsafe = before.slice(0, 2).some(({ uid, mode }) => uid !== 0n || (mode & 0o7022n) !== 0n);
  context.diagnostic(`anchor uid:mode ${before.slice(0, 2).map(s => `${s.uid}:${s.mode.toString(8)}`).join(' ')}`);
  const names = readdirSync('/opt').sort();
  for (const relativePath of ['bot/src/bot.js', 'bin/Entry.js', 'bin/entry.js']) {
    const fingerprint = createHash('sha256').update(`linux-location:${relativePath}`).digest('hex');
    if (unsafe) {
      assert.throws(() => addon.plan_service_artifact_location('releases', fingerprint, relativePath, roles),
        zeroWriteError('SERVICE_ACCESS_DENIED', 'access-denied'));
      continue;
    }
    const receipt = addon.plan_service_artifact_location('releases', fingerprint, relativePath, roles);
    assert.deepEqual(Object.keys(receipt), planFields);
    assert.equal(receipt.schemaVersion, 1);
    assert.equal(receipt.rootKind, 'releases');
    assert.equal(receipt.artifactFingerprint, fingerprint);
    assert.equal(receipt.relativePath, relativePath);
    assert.equal(receipt.absoluteRoot, releasesRoot);
    assert.equal(receipt.absolutePath, `${releasesRoot}/${fingerprint}/${relativePath}`);
    assert.deepEqual(receipt.missingSegments, ['gjc-remote', 'releases', fingerprint, ...relativePath.split('/')]);
    assert.equal(receipt.existingDirectoryIdentity, null);
    assert.match(receipt.anchorIdentityFingerprint, /^[0-9a-f]{64}$/);
    assert.match(receipt.intentFingerprint, /^[0-9a-f]{64}$/);
    assert.equal(receipt.writes, 0);
    assert.deepEqual(addon.plan_service_artifact_location('releases', fingerprint, relativePath, roles), receipt);
  }
  assert.deepEqual(observedPaths.map(snapshot), before);
  assert.deepEqual(readdirSync('/opt').sort(), names);
});
