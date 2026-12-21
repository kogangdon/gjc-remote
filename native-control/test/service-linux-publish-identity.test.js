import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const require = createRequire(import.meta.url);
const source = readFileSync(new URL('../src/addon.cc', import.meta.url), 'utf8');
const policy = readFileSync(new URL('../src/service-linux-systemd-policy.inc', import.meta.url), 'utf8');
const fixture = fileURLToPath(new URL('../test-fixtures/linux-publish-comparison-addon.cc', import.meta.url));

function section(begin, end) {
  const start = source.indexOf(begin);
  const finish = source.indexOf(end, start + begin.length);
  assert.ok(start >= 0 && finish > start, `${begin} is a bounded source section`);
  return source.slice(start, finish);
}

function independentFacts(path) {
  const facts = lstatSync(path, { bigint: true });
  return {
    device: facts.dev.toString(), inode: facts.ino.toString(),
    mode: Number(facts.mode), owner: `uid:${facts.uid}`,
    size: Number(facts.size), mtime: facts.mtimeNs.toString(), ctime: facts.ctimeNs.toString(),
  };
}

function assertActualIdentity(actual, independent) {
  for (const field of ['device', 'inode', 'mode', 'owner']) {
    assert.equal(actual[field], independent[field], `${field} matches independent lstat`);
  }
}

test('Linux publication keeps directory creation authority through the final name check and checked closes', () => {
  const directory = section('bool CreateLinuxSystemdDirectory(', 'bool CreateLinuxSystemdFile(');
  const publish = section('napi_value PublishLinuxServiceObject(', 'bool LinuxDirectoryEmpty(');
  assert.match(directory, /uint32_t\* writes, int\* result/);
  assert.match(directory, /\*result = directory/);
  assert.doesNotMatch(directory, /\bclose\(/);
  assert.match(publish, /CreateLinuxSystemdDirectory\(\s*parent, spec\.leaf_name, &published\.directory_identity, &writes, &created\)/);
  const snapshot = publish.indexOf('ReadLinuxServiceObjectSnapshot(scope, object_kind, &after)');
  const binding = publish.indexOf('LinuxPublishedServiceObjectMatches(spec, published, after)');
  const held = publish.indexOf('CaptureLinuxSystemdIdentity(created, directory, &held)');
  const name = publish.indexOf('LinuxSystemdNamedIdentityMatches(parent, spec.leaf_name, held, directory)');
  const close = publish.indexOf('if (created >= 0 && close(created) != 0) changed = false;');
  const parentClose = publish.indexOf('if (parent >= 0 && close(parent) != 0) changed = false;');
  const result = publish.indexOf('return LinuxServiceObjectResultValue(env, after, writes);');
  assert.ok(snapshot >= 0 && binding > snapshot && held > binding && name > held);
  assert.ok(close > name && parentClose > close && result > parentClose);
  assert.match(policy, /fstatat\(parent, name\.c_str\(\), &named, AT_SYMLINK_NOFOLLOW\)/);
  assert.match(policy, /named\.st_ino\) == identity\.inode/);
  assert.match(publish, /if \(!changed\)[\s\S]*writes == 0 \? "SERVICE_IO_FAILED"\s*: "SERVICE_MANUAL_CLEANUP"/);
  assert.match(publish, /if \(!observed\)[\s\S]*"SERVICE_MANUAL_CLEANUP",\s*"publish_linux_service_object", writes, true/);
});

test('Linux final publication observations compare created identity as well as content for every object kind', () => {
  const comparator = section('bool LinuxPublishedServiceObjectMatches(', 'napi_value PublishLinuxServiceObject(');
  assert.match(comparator, /actual\.state == "directory"/);
  assert.match(comparator, /SameServicePhysicalIdentity\(actual\.directory_identity,\s*published\.directory_identity\)/);
  assert.match(comparator, /SameServiceStoreFileFacts\(actual\.file_facts, published\.file_facts\)/);
  assert.match(comparator, /SameLinuxSymlinkFacts\(actual\.link_facts, published\.link_facts\)/);
  const publish = section('napi_value PublishLinuxServiceObject(', 'bool LinuxDirectoryEmpty(');
  assert.match(publish, /before, !expected_null, &published\.file_facts, &writes, &created/);
  assert.match(publish, /parent, spec, &published\.link_facts, &writes/);
  const file = section('bool PublishLinuxSystemdFile(', 'bool CreateLinuxServiceSymlink(');
  assert.match(file, /&candidate_identity, writes, created/);
  assert.doesNotMatch(file, /\bclose\(/);
  assert.match(file, /published->identity, candidate_identity/);
});

test('systemd policy is root-local, exact 0644 or 0755, no default ACLs, and independent of G002 profiles', () => {
  assert.match(policy, /metadata\.st_uid == 0 && metadata\.st_gid == 0/);
  assert.match(policy, /S_IFDIR \| 0755 : S_IFREG \| 0644/);
  assert.match(policy, /directory \|\| metadata\.st_nlink == 1/);
  assert.match(policy, /getuid\(\) == 0 && geteuid\(\) == 0/);
  assert.match(policy, /count == 3 && owner && group && other/);
  assert.match(policy, /LinuxSystemdExactAccessAcl\(access, directory\)/);
  assert.match(policy, /LinuxSystemdEmptyDefaultAcl\(object\)/);
  assert.match(policy, /LinuxSystemdDefaultAclEmpty\(defaults\)/);
  assert.match(policy, /acl_delete_def_file\(descriptor\.c_str\(\)\)/);
  assert.match(policy, /fchown\(object, 0, 0\)/);
  assert.match(policy, /"u::rwx,g::r-x,o::r-x" : "u::rw-,g::r--,o::r--"/);
  const systemd = section('bool LinuxScopeServiceKey(', 'bool ResidualTargetUnderRoot(');
  assert.doesNotMatch(systemd, /\b(?:BuildPosixServiceAcl|CaptureServiceStoreIdentity|CreateServiceStoreFile|CreateServiceStoreDirectory)\(/);
  assert.match(section('bool LinuxServiceMutationLock(', 'bool CreateLinuxSystemdDirectory('), /!LinuxSystemdMutationActor\(\)/);
  assert.match(section('bool ReadLinuxSystemdFile(', 'bool ReadLinuxSymlink('), /LinuxSystemdPolicyMetadata\(before, false\)/);
  assert.match(section('bool ReadLinuxSymlink(', 'bool OpenLinuxObjectContainer('), /before\.st_gid != 0 \|\| before\.st_nlink != 1/);
  const target = section('bool VerifyLinuxSystemdLinkTarget(', 'bool ReadLinuxServiceObjectSnapshot(');
  assert.match(target, /O_RDONLY \| O_NONBLOCK \| O_CLOEXEC \| O_NOFOLLOW/);
  assert.match(target, /CaptureLinuxSystemdIdentity\(target\.value, false, &identity\)/);
  assert.match(target, /const bool closed = target\.Close\(\)/);
  assert.match(section('napi_value PublishLinuxServiceObject(', 'bool LinuxDirectoryEmpty('),
    /VerifyLinuxSystemdLinkTarget\(scope, spec\) &&\s*CreateLinuxServiceSymlink\(/);
  const snapshot = section('napi_value LinuxServiceObjectSnapshotValue(', 'napi_value LinuxServiceObjectResultValue(');
  assert.match(snapshot, /"containerIdentity",[\s\S]*LinuxParentIdentityValue\(env, snapshot\.container_identity\)/);
  assert.match(snapshot, /LinuxParentIdentityValue\(env, snapshot\.directory_identity\)/);
  assert.doesNotMatch(snapshot, /ServiceStoreIdentityValue\(/);
});

test('systemd scopes retain every protected canonical ancestor and all success paths check descriptor closes', () => {
  assert.match(policy, /const char\* segments\[\] = \{"etc", "systemd", "system"\}/);
  assert.match(policy, /openat\(current\.value, segment,\s*O_RDONLY \| O_DIRECTORY \| O_CLOEXEC \| O_NOFOLLOW\)/);
  assert.match(policy, /external_ancestor_identities\.push_back/);
  assert.match(policy, /canonical != "\/etc\/systemd\/system"/);
  assert.match(policy, /CaptureLinuxSystemdIdentity\(held, true, &actual\)/);
  assert.match(policy, /CaptureLinuxSystemdIdentity\(named\.value, true, &named_identity\)/);
  assert.match(policy, /const bool closed = named\.Close\(\)/);
  assert.match(source, /return RevalidateLinuxSystemdScope\(handle\)/);
  const read = section('bool ReadLinuxServiceObjectSnapshot(', 'napi_value LinuxServiceObjectSnapshotValue(');
  assert.match(read, /RevalidateLinuxObjectContainer\(/);
  assert.match(read, /const bool closed = close\(parent\) == 0/);
  assert.match(section('bool ReadLinuxSystemdFile(', 'bool ReadLinuxSymlink('), /const bool closed = file\.Close\(\)/);
  const remove = section('napi_value RemoveLinuxServiceObject(', 'bool ResidualTargetUnderRoot(');
  const descriptor = section('bool RevalidateLinuxSystemdNamedDescriptor(', 'napi_value RemoveLinuxServiceObject(');
  assert.match(descriptor, /CaptureLinuxSystemdIdentity\(object, true, actual\) &&\s*SameServicePhysicalIdentity\(\*actual, expected\) &&\s*LinuxSystemdNamedIdentityMatches\(parent, name, \*actual, true\)/);
  assert.match(remove, /RevalidateLinuxSystemdNamedDescriptor\(\s*parent, spec\.leaf_name, directory\.value,\s*before\.directory_identity, &identity\)/);
  assert.match(remove, /RevalidateLinuxSystemdNamedDescriptor\(\s*parent, quarantine, moved\.value,\s*before\.directory_identity, &moved_identity\)/);
  assert.match(remove, /const bool closed = moved\.Close\(\)/);
  assert.match(remove, /const bool closed = directory\.Close\(\)/);
  assert.match(remove, /if \(close\(parent\) != 0\) removed = false/);
});

test('native publication comparator rejects independently observed valid replacement inodes even with identical content', {
  skip: process.platform !== 'linux' || process.geteuid?.() === 0
    ? 'requires non-root Linux and the existing native build toolchain; never elevates'
    : false,
}, (context) => {
  // Build only the read-only test adapter into a private temporary directory.
  // This is not a production addon, authorization test, service mutation, or
  // live race/exploit. Every replacement is a deterministic owned-temp rename.
  const owned = mkdtempSync(join(tmpdir(), 'gjc-linux-publish-identity-'));
  context.after(() => rmSync(owned, { recursive: true, force: true }));
  const build = join(owned, 'fixture-build');
  const objects = join(owned, 'objects');
  mkdirSync(build, { mode: 0o700 });
  mkdirSync(objects, { mode: 0o700 });
  writeFileSync(join(build, 'fixture.cc'), '#include "linux-publish-comparison-addon.cc"\n');
  writeFileSync(join(build, 'binding.gyp'), JSON.stringify({
    targets: [{
      target_name: 'linux_publish_comparison',
      sources: ['fixture.cc'],
      include_dirs: [dirname(fixture)],
      cflags_cc: ['-std=c++17', '-fexceptions'],
      'cflags_cc!': ['-fno-exceptions'],
      defines: ['NAPI_VERSION=8'],
      libraries: ['-lacl'],
    }],
  }));
  const nodeGyp = require.resolve('node-gyp/bin/node-gyp.js');
  const built = spawnSync(process.execPath, [nodeGyp, 'rebuild'], {
    cwd: build, encoding: 'utf8', timeout: 120_000, maxBuffer: 2 * 1024 * 1024,
  });
  assert.equal(built.error, undefined, built.error?.message);
  assert.equal(built.status, 0, `private comparison fixture build failed:\n${built.stdout}\n${built.stderr}`);
  const native = require(join(build, 'build', 'Release', 'linux_publish_comparison.node'));
  assert.deepEqual(Object.getOwnPropertyNames(native), [
    'comparePublication', 'classifyAccessAcl', 'classifyMetadata',
    'classifyDefaultAcl', 'inspectOwnedPolicy',
  ]);
  // Pure predicate unit doubles exercise root modes/ACLs without performing
  // root actions or treating these inputs as observed ownership evidence.
  assert.equal(native.classifyAccessAcl('u::rw-,g::r--,o::r--', 'file'), true);
  assert.equal(native.classifyAccessAcl('u::rwx,g::r-x,o::r-x', 'directory'), true);
  for (const [acl, kind] of [
    ['u::rw-,g::rw-,o::r--', 'file'],
    ['u::rw-,g::r--,o::rw-', 'file'],
    ['u::rwx,g::rwx,o::r-x', 'directory'],
    ['u::rwx,g::r-x,o::rwx', 'directory'],
    ['u::rw-,u:12345:rw-,g::r--,m::r--,o::r--', 'file'],
    ['u::rwx,u:12345:rwx,g::r-x,m::r-x,o::r-x', 'directory'],
    ['u::rw-,g::r--,g:12345:rw-,m::r--,o::r--', 'file'],
    ['u::rw-,g::---,o::---', 'file'],
    ['u::rwx,g::---,o::---', 'directory'],
  ]) assert.equal(native.classifyAccessAcl(acl, kind), false, `${kind}: ${acl}`);
  assert.equal(native.classifyDefaultAcl(''), true);
  for (const acl of ['u::rwx,g::r-x,o::r-x', 'u::rwx,g::rwx,o::rwx',
    'u::rwx,u:12345:rwx,g::r-x,m::r-x,o::r-x']) {
    assert.equal(native.classifyDefaultAcl(acl), false, `any inherited ACL is refused: ${acl}`);
  }
  assert.equal(native.classifyMetadata(0o100644, 0, 0, 1, 'file'), true);
  assert.equal(native.classifyMetadata(0o040755, 0, 0, 2, 'directory'), true);
  for (const [mode, uid, gid, links, kind] of [
    [0o100644, process.geteuid(), 0, 1, 'file'],
    [0o040755, process.geteuid(), 0, 2, 'directory'],
    [0o100644, 0, 12345, 1, 'file'],
    [0o040755, 0, 12345, 2, 'directory'],
    [0o100664, 0, 0, 1, 'file'], [0o040775, 0, 0, 2, 'directory'],
    [0o100646, 0, 0, 1, 'file'], [0o040757, 0, 0, 2, 'directory'],
    [0o104644, 0, 0, 1, 'file'], [0o042755, 0, 0, 2, 'directory'],
    [0o100644, 0, 0, 2, 'file'], [0o120777, 0, 0, 1, 'file'],
    [0o010644, 0, 0, 1, 'file'], [0o100644, 0, 0, 1, 'directory'],
  ]) assert.equal(native.classifyMetadata(mode, uid, gid, links, kind), false);
  const bytes = Buffer.from('[Unit]\nDescription=owned identity comparison only\n');
  const target = '../gjc-owned-comparison-target';
  for (const kind of ['directory', 'global-directory', 'file', 'symlink']) {
    const name = `${kind}-published`;
    const second = `${kind}-replacement`;
    const held = `${kind}-held`;
    for (const entry of [name, second]) {
      const path = join(objects, entry);
      if (kind === 'directory' || kind === 'global-directory') {
        mkdirSync(path, { mode: 0o755 });
        chmodSync(path, 0o755);
      } else if (kind === 'file') {
        writeFileSync(path, bytes, { mode: 0o644 });
        chmodSync(path, 0o644);
      }
      else symlinkSync(target, path);
    }
    const created = independentFacts(join(objects, name));
    const replacement = independentFacts(join(objects, second));
    assert.notEqual(created.inode, replacement.inode, `${kind}: two independently allocated objects`);
    assert.equal(created.mode, replacement.mode);
    assert.equal(created.owner, replacement.owner);
    assert.equal(created.size, replacement.size);
    const same = native.comparePublication(objects, name, name, kind);
    assert.equal(same.matches, true, `${kind}: same actual object is accepted`);
    assertActualIdentity(same.publishedFacts, created);
    assertActualIdentity(same.actualFacts, created);
    assert.equal(same.writes, 0);
    if (kind !== 'symlink') {
      const inspection = native.inspectOwnedPolicy(objects, name,
        kind === 'file' ? 'file' : 'directory');
      assertActualIdentity(inspection, created);
      assert.equal(inspection.accessAllowed, true);
      assert.equal(inspection.defaultsEmpty, true);
      assert.equal(inspection.metadataAllowed, false, 'actual nonroot ownership is refused');
      assert.equal(inspection.policyAllowed, false, 'matching mode/ACL alone grants no root-policy authority');
      assert.equal(inspection.writes, 0);
    }

    // Preserve A at another owned name; publish B under A's original name.
    // Facts for A and B come from separate lstat calls, never copied fixtures.
    renameSync(join(objects, name), join(objects, held));
    renameSync(join(objects, second), join(objects, name));
    const heldFacts = independentFacts(join(objects, held));
    const namedFacts = independentFacts(join(objects, name));
    assert.equal(heldFacts.inode, created.inode);
    assert.equal(namedFacts.inode, replacement.inode);
    const names = readdirSync(objects).sort();
    const observed = native.comparePublication(objects, held, name, kind);
    assertActualIdentity(observed.publishedFacts, heldFacts);
    assertActualIdentity(observed.actualFacts, namedFacts);
    if (kind === 'file') {
      assert.match(observed.publishedFacts.securitySha256, /^[a-f0-9]{64}$/);
      assert.equal(observed.publishedFacts.securitySha256, observed.actualFacts.securitySha256,
        `${kind}: the actual ACL fingerprint is the same; inode identity decides`);
    }
    if (kind === 'file') {
      const digest = createHash('sha256').update(bytes).digest('hex');
      assert.equal(observed.publishedFacts.sha256, digest);
      assert.equal(observed.actualFacts.sha256, digest);
    } else if (kind === 'symlink') {
      assert.equal(observed.publishedTarget, target);
      assert.equal(observed.actualTarget, target);
    }
    assert.equal(observed.matches, false, `${kind}: valid B cannot be credited as created A`);
    assert.equal(observed.writes, 0);
    assert.equal(native.comparePublication(objects, name, name, kind).matches, true,
      `${kind}: B is independently well formed, not a type/content rejection`);
    assert.deepEqual(independentFacts(join(objects, held)), heldFacts);
    assert.deepEqual(independentFacts(join(objects, name)), namedFacts);
    assert.deepEqual(readdirSync(objects).sort(), names);
  }
  linkSync(join(objects, 'file-published'), join(objects, 'file-alias'));
  const hardlinked = independentFacts(join(objects, 'file-published'));
  const hardlinkInspection = native.inspectOwnedPolicy(objects, 'file-published', 'file');
  assertActualIdentity(hardlinkInspection, hardlinked);
  assert.equal(hardlinkInspection.links, 2);
  assert.equal(hardlinkInspection.metadataAllowed, false);
  assert.equal(hardlinkInspection.policyAllowed, false);
  assert.equal(hardlinkInspection.writes, 0);
});
