import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { capabilitySignatures } from '../src/capabilities.js';
import { serviceNativeIdentityFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';

const require = createRequire(import.meta.url);
const source = readFileSync(new URL('../src/addon.cc', import.meta.url), 'utf8');
const linux = readFileSync(new URL('../src/service-external-observation-linux.inc', import.meta.url), 'utf8');
const fixture = fileURLToPath(new URL('../test-fixtures/linux-external-observation-addon.cc', import.meta.url));
const identityKeys = ['profile', 'kind', 'device', 'inode', 'mode', 'owner', 'securitySha256'];
const observationKeys = ['kind', 'identity', 'absence', 'bytes', 'entries', 'writes'];

function section(text, begin, end) {
  const start = text.indexOf(begin);
  const finish = text.indexOf(end, start + begin.length);
  assert.ok(start >= 0 && finish > start, `${begin} is a bounded source section`);
  return text.slice(start, finish);
}

function facts(path) {
  const metadata = lstatSync(path, { bigint: true });
  return Object.fromEntries(['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeNs', 'ctimeNs']
    .map((key) => [key, metadata[key].toString()]));
}

function actualIdentity(identity, path, profile) {
  const metadata = lstatSync(path, { bigint: true });
  assert.deepEqual(Object.keys(identity), identityKeys);
  assert.equal(identity.kind, 'linux-service-object-v1');
  assert.equal(identity.profile, profile);
  assert.equal(identity.device, metadata.dev.toString());
  assert.equal(identity.inode, metadata.ino.toString());
  assert.equal(identity.mode, Number(metadata.mode));
  assert.equal(identity.owner, `uid:${metadata.uid}`);
  assert.match(identity.securitySha256, /^[0-9a-f]{64}$/);
}

function zeroWrite(code, reason) {
  return (error) => {
    assert.equal(error.code, code);
    if (reason !== undefined) assert.equal(error.reason, reason);
    assert.equal(error.writes, 0);
    return true;
  };
}

test('Linux external observations preserve both public signatures and both existing result schemas', () => {
  assert.deepEqual(capabilitySignatures.open_service_external_root, ['absolutePath', 'profile', 'roles']);
  assert.deepEqual(capabilitySignatures.read_service_external_object,
    ['externalRootHandle', 'relativePath', 'mode', 'maxBytes']);
  assert.match(source, /#ifdef __linux__\s*#include "service-artifact-location-linux\.inc"\s*#include "service-external-observation-linux\.inc"\s*#endif/);
  const open = section(source, 'napi_value OpenServiceExternalRoot(', 'napi_value ReadServiceExternalObject(');
  const read = section(source, 'napi_value ReadServiceExternalObject(', 'napi_value ReadWin32BootClock(');
  assert.match(open, /#elif defined\(__linux__\)[\s\S]*OpenLinuxServiceExternalRoot\(/);
  assert.match(read, /#elif defined\(__linux__\)[\s\S]*ReadLinuxServiceExternalObject\(/);
  assert.match(open, /#if defined\(_WIN32\) && defined\(_WIN64\)/);
  assert.match(read, /#if defined\(_WIN32\) && defined\(_WIN64\)/);
  const root = section(linux, 'napi_value OpenLinuxServiceExternalRoot(', 'struct LinuxExternalObject');
  for (const key of ['handle', 'profile', 'absolutePath', 'rootIdentity', 'absence', 'writes']) {
    assert.ok(root.includes(`"${key}"`), `external-root field ${key}`);
  }
  const observation = section(linux, 'napi_value LinuxExternalObservationValue(', 'napi_value ReadLinuxServiceExternalObject(');
  for (const key of observationKeys) assert.ok(observation.includes(`"${key}"`), `observation field ${key}`);
  assert.match(observation, /ServiceObservationAbsenceValue\(env, \*anchor, missing\)/);
  assert.match(observation, /ServiceSetUint32\(env, result, "writes", 0\)/);
});

test('Linux external source retains no-follow authority, stable bounded bytes/listings, role policy, and checked closes', () => {
  for (const helper of [
    'RevalidateLinuxExternalRoot', 'RevalidateLinuxExternalObject', 'LinuxExternalSameMetadata',
    'CaptureLinuxExternalAncestor', 'CaptureLinuxExternalIdentity', 'LinuxExternalListsEqual',
    'LinuxExternalHistoryIdentity', 'LinuxExternalEmptyDefaultAcl', 'PrincipalCanAccess',
  ]) assert.ok(linux.includes(`${helper}(`), helper);
  assert.match(linux, /open\("\/", O_RDONLY \| O_DIRECTORY \| O_CLOEXEC \| O_NOFOLLOW\)/);
  assert.match(linux, /O_RDONLY \| O_NONBLOCK \|\s*O_CLOEXEC \| O_NOFOLLOW/);
  assert.match(linux, /fstatat\([\s\S]*AT_SYMLINK_NOFOLLOW/);
  assert.match(linux, /before\.st_nlink != 1/);
  assert.match(linux, /getpwuid\(principal\)/);
  assert.match(linux, /actual_path == path/);
  assert.match(linux, /\*count > 100000ULL - root->external_observed_entries/);
  assert.match(linux, /entries->values\.size\(\) >= 10000/);
  assert.match(linux, /64ULL \* 1024ULL \* 1024ULL/);
  assert.match(linux, /16ULL \* 1024ULL : 1024ULL \* 1024ULL/);
  assert.match(linux, /components\.back\(\) == "\.env" && maximum > 256ULL \* 1024ULL/);
  assert.match(linux, /if \(error != ENOENT\) return fail\(error\)/);
  assert.match(linux, /F_DUPFD_CLOEXEC/);
  assert.match(linux, /if \(!named\.Close\(\)\)/);
  assert.match(linux, /closedir\(listing_guard\.release\(\)\) != 0/);
  assert.match(linux, /if \(!retire\(\)\) \{ root->poisoned = true/);
  assert.doesNotMatch(linux, /\b(?:mkdir|mkdirat|unlink|unlinkat|rename|renameat|chmod|fchmod|chown|fchown|write|pwrite|fsync)\s*\(|O_CREAT|O_TRUNC|O_WRONLY|O_RDWR/);
});

test('native Linux observes only owned temporary objects; helper results are not full-root authority receipts', {
  skip: process.platform !== 'linux' || process.geteuid?.() === 0
    ? 'requires the non-root Linux native toolchain; never elevates or uses a guest/service'
    : false,
}, async (context) => {
  // Private compilation permits deterministic mutations of owned temp objects
  // without weakening the product's refusal of /tmp as an external ancestor.
  const base = mkdtempSync(join(tmpdir(), 'gjc-linux-external-observation-'));
  context.after(() => rmSync(base, { recursive: true, force: true }));
  const build = join(base, 'fixture-build');
  mkdirSync(build, { mode: 0o700 });
  writeFileSync(join(build, 'fixture.cc'), '#include "linux-external-observation-addon.cc"\n');
  writeFileSync(join(build, 'binding.gyp'), JSON.stringify({
    targets: [{
      target_name: 'linux_external_observation', sources: ['fixture.cc'],
      include_dirs: [dirname(fixture)], cflags_cc: ['-std=c++17', '-fexceptions'],
      'cflags_cc!': ['-fno-exceptions'], defines: ['NAPI_VERSION=8'], libraries: ['-lacl'],
    }],
  }));
  const built = spawnSync(process.execPath, [require.resolve('node-gyp/bin/node-gyp.js'), 'rebuild'], {
    cwd: build, encoding: 'utf8', timeout: 120_000, maxBuffer: 2 * 1024 * 1024,
  });
  assert.equal(built.error, undefined, built.error?.message);
  assert.equal(built.status, 0, `private observation fixture build failed:\n${built.stdout}\n${built.stderr}`);
  const native = require(join(build, 'build', 'Release', 'linux_external_observation.node'));
  const users = [...new Set(readFileSync('/etc/passwd', 'utf8').split('\n')
    .map((line) => line.split(':')[2]).filter((uid) => /^(0|[1-9][0-9]*)$/.test(uid)))]
    .filter((uid) => uid !== '0' && uid !== String(process.geteuid()));
  assert.ok(users.length >= 3, 'requires three other existing distinct role accounts');
  const principal = (uid) => ({ kind: 'uid', value: `uid:${uid}` });
  const roles = {
    management: principal(process.geteuid()), bot: principal(users[0]), recovery: principal(users[1]),
    daemon: principal(users[2]), system: principal(0),
  };

  function ownedFixture() {
    const root = mkdtempSync(join(base, 'gjc-linux-external-observation-'));
    mkdirSync(join(root, 'nested'), { mode: 0o700 });
    writeFileSync(join(root, 'plain.txt'), 'alpha\nsecond\n');
    writeFileSync(join(root, 'empty.txt'), '');
    writeFileSync(join(root, '.env'), 'FIXTURE_ONLY=yes\n');
    writeFileSync(join(root, 'long-line.txt'), 'x'.repeat(16 * 1024 + 1));
    writeFileSync(join(root, 'nested', 'value.txt'), 'nested fixture\n');
    native.prepareOwnedFixture(root, roles);
    return root;
  }
  const inspect = (root, relative, mode, maximum = 0, mutate = null) =>
    native.inspectOwnedFixture(root, roles, relative, mode, maximum, mutate);

  await context.test('only the matching private workload can anchor its missing session child', () => {
    const root = mkdtempSync(join(base, 'gjc-linux-external-observation-'));
    assert.equal(native.checkPrivateDaemonAncestor(root, roles), true);
    chmodSync(root, 0o720);
    assert.equal(native.checkPrivateDaemonAncestor(root, roles), false);
    chmodSync(root, 0o700);
    native.setOwnedDefaultAcl(root, roles);
    assert.equal(native.checkPrivateDaemonAncestor(root, roles), false);
  });

  await context.test('actual no-follow identities, bounded bytes, first-line and empty-file observations have writes zero', () => {
    const root = ownedFixture();
    const before = facts(join(root, 'plain.txt'));
    const result = inspect(root, 'plain.txt', 'bytes', 1024);
    assert.equal(result.stable, true);
    assert.deepEqual(Object.keys(result.observation), observationKeys);
    actualIdentity(result.observation.identity, join(root, 'plain.txt'), 'service-daemon-config-file');
    assert.equal(result.observation.bytes.toString(), 'alpha\nsecond\n');
    assert.equal(result.observation.kind, 'file');
    assert.equal(result.observation.absence, null);
    assert.equal(result.observation.entries, null);
    assert.equal(result.observation.writes, 0);
    assert.deepEqual(facts(join(root, 'plain.txt')), before);
    assert.equal(inspect(root, 'plain.txt', 'first-line', 6).observation.bytes.toString(), 'alpha\n');
    assert.equal(inspect(root, 'empty.txt', 'bytes', 1).observation.bytes.length, 0);
    assert.equal(inspect(root, 'plain.txt', 'facts').observation.bytes, null);
    assert.throws(() => inspect(root, 'plain.txt', 'bytes', 4), zeroWrite('SERVICE_OUTPUT_LIMIT', 'limit'));
    assert.throws(() => inspect(root, 'long-line.txt', 'first-line', 16 * 1024), zeroWrite('SERVICE_OUTPUT_LIMIT', 'limit'));
  });

  await context.test('bounded listings preserve case-sensitive names and actual identities without writes', () => {
    const root = ownedFixture();
    const beforeNames = readdirSync(root).sort();
    const before = facts(root);
    const { stable, observation } = inspect(root, '', 'directory');
    assert.equal(stable, true);
    actualIdentity(observation.identity, root, 'service-daemon-config-directory');
    assert.deepEqual(observation.entries.map(({ name }) => name), beforeNames);
    for (const entry of observation.entries) {
      assert.deepEqual(Object.keys(entry), ['name', 'kind', 'identity']);
      actualIdentity(entry.identity, join(root, entry.name),
        `service-daemon-config-${entry.kind === 'directory' ? 'directory' : 'file'}`);
    }
    assert.equal(observation.bytes, null);
    assert.equal(observation.absence, null);
    assert.equal(observation.writes, 0);
    assert.deepEqual(facts(root), before);
  });

  await context.test('controlled same-byte replacement and same-inode mutations cannot become stable positive observations', () => {
    for (const mutation of ['replacement', 'content', 'permissions', 'directory']) {
      const root = ownedFixture();
      const replacement = mutation === 'replacement' ? ownedFixture() : null;
      const relative = mutation === 'directory' ? '' : 'plain.txt';
      const mode = mutation === 'directory' ? 'directory' : 'bytes';
      const result = inspect(root, relative, mode, mutation === 'directory' ? 0 : 1024, () => {
        if (mutation === 'replacement') {
          // This distinct-copy candidate already has the same valid role ACL
          // and bytes. Inode replacement alone must invalidate the binding.
          renameSync(join(replacement, 'plain.txt'), join(root, 'plain.txt'));
        } else if (mutation === 'content') {
          writeFileSync(join(root, 'plain.txt'), 'changed same inode\n');
        } else if (mutation === 'permissions') {
          chmodSync(join(root, 'plain.txt'), 0o600);
        } else {
          renameSync(join(root, 'plain.txt'), join(root, 'renamed.txt'));
        }
      });
      assert.equal(result.stable, false, mutation);
      assert.equal(result.observation, null, mutation);
    }
  });

  await context.test('symlinks, hardlinks, unreadability, unsafe ACLs and default ACLs refuse with writes zero', () => {
    for (const invalid of ['symlink', 'hardlink', 'unreadable', 'group-write', 'default-acl', 'unsafe-name']) {
      const root = ownedFixture();
      if (invalid === 'symlink') symlinkSync('plain.txt', join(root, 'alias.txt'));
      if (invalid === 'hardlink') linkSync(join(root, 'plain.txt'), join(root, 'alias.txt'));
      if (invalid === 'unreadable') chmodSync(join(root, 'plain.txt'), 0o000);
      if (invalid === 'group-write') chmodSync(join(root, 'plain.txt'), 0o666);
      if (invalid === 'default-acl') native.setOwnedDefaultAcl(root, roles);
      if (invalid === 'unsafe-name') writeFileSync(join(root, 'bad\nname'), 'owned negative fixture');
      assert.throws(() => inspect(root, '', 'directory'), (error) => {
        assert.ok(['SERVICE_STALE', 'SERVICE_ACCESS_DENIED'].includes(error.code), `${invalid}: ${error.code}`);
        assert.equal(error.writes, 0);
        return true;
      }, invalid);
    }
  });

  await context.test('public admission refuses unsafe POSIX paths, role substitutions, forged handles, and unsafe temp ancestry', () => {
    const root = ownedFixture();
    for (const path of ['/', 'relative/path', `${root}//nested`, `${root}/../nested`, `${root}/.`,
      `${root}/`, `${root}\\nested`, `${root}/bad\0name`, `${root}/bad\nname`, `${root}/${'x'.repeat(256)}`]) {
      assert.throws(() => native.open_service_external_root(path, 'config', roles), zeroWrite('SERVICE_INVALID', 'invalid-input'), path);
    }
    assert.throws(() => native.open_service_external_root(root, 'config', { ...roles, daemon: roles.bot }),
      zeroWrite('SERVICE_INVALID', 'invalid-input'));
    assert.throws(() => native.open_service_external_root(root, 'config', { ...roles, management: roles.bot, bot: roles.management }),
      zeroWrite('SERVICE_ACCESS_DENIED', 'access-denied'));
    assert.throws(() => native.read_service_external_object({}, 'plain.txt', 'bytes', 1024),
      zeroWrite('SERVICE_INVALID', 'invalid-input'));
    assert.throws(() => native.close_service_handle({}), zeroWrite('SERVICE_INVALID'));
    assert.throws(() => native.open_service_external_root(root, 'config', roles),
      zeroWrite('SERVICE_ACCESS_DENIED', 'access-denied'));
  });

  await context.test('root catalog ACL predicates distinguish the workload without fabricated ownership receipts', () => {
    const uid = (role) => roles[role].value.slice(4);
    const configAcl = (directory) => [
      `u::${directory ? 'rwx' : 'rw-'}`,
      ...['management', 'recovery', 'daemon'].map((role) => `u:${uid(role)}:${directory ? 'r-x' : 'r--'}`),
      'g::---', `m::${directory ? 'r-x' : 'r--'}`, 'o::---',
    ].join(',');
    for (const directory of [true, false]) {
      const profile = `service-daemon-config-${directory ? 'directory' : 'file'}`;
      const acl = configAcl(directory);
      assert.equal(native.classifyRootConfigAcl(acl, roles, profile), true);
      assert.equal(native.classifyRootConfigAcl(acl.replace(`u:${uid('daemon')}:`, `u:${uid('bot')}:`), roles, profile), false);
      assert.equal(native.classifyRootConfigAcl(acl.replace('o::---', 'o::r--'), roles, profile), false);
      assert.equal(native.classifyRootConfigAcl(acl.replace('g::---', 'g::rw-'), roles, profile), false);
      assert.equal(native.classifyRootConfigAcl(acl.replace(/m::[^,]+/, 'm::rwx'), roles, profile), false);
      assert.equal(native.classifyRootConfigAcl(directory ? 'u::rwx,g::r-x,o::r-x' : 'u::rw-,g::r--,o::r--', roles, profile), false);
    }
  });

  await context.test('skipping group lookups never changes the decision on an ancestor', () => {
    const root = mkdtempSync(join(base, 'gjc-linux-external-observation-'));
    const uid = (role) => roles[role].value.slice(4);
    const named = (rights, other) => ['recovery', 'bot', 'daemon'].map((role) => `u:${uid(role)}:${rights}`).join(',') +
      `,g::---,m::r-x,o::${other}`;
    // [ACL, does membership decide, allowed for a member, allowed for others]
    const cases = [
      ['u::rwx,g::r-x,o::r-x', false, true, true],
      ['u::rwx,g::--x,o::--x', false, true, true],
      ['u::rwx,g::r--,o::r--', false, false, false],
      ['u::rwx,g::---,o::---', false, false, false],
      ['u::rwx,g::r-x,o::---', true, true, false],
      ['u::rwx,g::---,o::r-x', true, false, true],
      ['u::rwx,g::r-x,m::r-x,o::r-x', true, true, true],
      ['u::rwx,g::r-x,m::---,o::r-x', true, false, true],
      [`u::rwx,g::r-x,g:${process.getegid()}:---,m::r-x,o::r-x`, true, true, true],
      [`u::rwx,${named('r-x', '---')}`, null, true, true],
      [`u::rwx,${named('---', 'r-x')}`, null, false, false],
    ];
    for (const [acl, decides, member, other] of cases) {
      for (const policy of ['bot', 'daemon', 'unresolved']) {
        for (const [answer, expected] of [['member', member], ['other', other]]) {
          const result = native.compareAncestor(root, roles, acl, policy, answer);
          const label = `${acl} ${policy} ${answer}: ${JSON.stringify(result)}`;
          assert.equal(result.plain, expected, label);
          assert.equal(result.sweep, expected, label);
          assert.equal(result.sweepLookups > 0, decides === true, label);
          assert.equal(result.plainLookups > 0, decides !== null, label);
        }
        // Without an answer from the group database, only a decision that does
        // not depend on it may still be made.
        const failed = native.compareAncestor(root, roles, acl, policy, 'fail');
        assert.equal(failed.plain, decides === null && member, `${acl} ${policy} fail`);
        assert.equal(failed.sweep, decides !== true && member, `${acl} ${policy} fail`);
      }
    }
    for (const [acl] of cases.slice(0, 8)) {
      const { plain, sweep } = native.compareAncestor(root, roles, acl, 'daemon', 'missing');
      assert.deepEqual({ plain, sweep }, { plain: false, sweep: false }, `${acl} without an account`);
    }
  });

  await context.test('public optional absence retains a protected ancestor, closes explicitly, and never creates a name', () => {
    // Unlike the fixed release root, a config path need not be under /opt.
    // Exercise the positive path even when /opt is a writable tool cache.
    const parent = '/usr';
    const absent = `${parent}/${basename(base)}/missing-config`;
    assert.throws(() => lstatSync(`${parent}/${basename(base)}`), { code: 'ENOENT' });
    const before = facts(parent);
    const descriptors = readdirSync('/proc/self/fd').length;
    native.takeGroupLists();
    const opened = native.open_service_external_root(absent, 'config', roles);
    assert.ok(native.takeGroupLists() > 0, 'opening a root looks up account groups');
    try {
      assert.deepEqual(Object.keys(opened), ['handle', 'profile', 'absolutePath', 'rootIdentity', 'absence', 'writes']);
      assert.equal(opened.profile, 'config');
      assert.equal(opened.absolutePath, absent);
      assert.equal(opened.rootIdentity, null);
      assert.equal(opened.writes, 0);
      actualIdentity(opened.absence.parentIdentity, parent, 'service-preserved-container-directory');
      assert.match(serviceNativeIdentityFingerprint(opened.absence.parentIdentity, 'linux',
        'service-preserved-container-directory'), /^[a-f0-9]{64}$/);
      assert.throws(() => serviceNativeIdentityFingerprint(opened.absence.parentIdentity, 'linux'));
      assert.throws(() => serviceNativeIdentityFingerprint(opened.absence.parentIdentity, 'linux', 'service-release-directory'));
      assert.deepEqual(opened.absence.missingSegments, [basename(base), 'missing-config']);
      const read = native.read_service_external_object(opened.handle, 'subdir/config.json', 'bytes', 1024);
      assert.equal(native.takeGroupLists(), 0, 'group membership cannot change access to a plain ancestor');
      assert.deepEqual(Object.keys(read), observationKeys);
      assert.equal(read.kind, 'absent');
      assert.equal(read.identity, null);
      assert.equal(read.bytes, null);
      assert.equal(read.entries, null);
      assert.equal(read.writes, 0);
      assert.deepEqual(read.absence.parentIdentity, opened.absence.parentIdentity);
      assert.deepEqual(read.absence.missingSegments, [basename(base), 'missing-config', 'subdir', 'config.json']);
    } finally {
      native.close_service_handle(opened.handle);
    }
    assert.equal(native.close_service_handle(opened.handle), undefined);
    assert.throws(() => native.read_service_external_object(opened.handle, 'entry.json', 'facts', 0),
      zeroWrite('SERVICE_INVALID', 'invalid-input'));
    assert.deepEqual(facts(parent), before);
    assert.equal(readdirSync('/proc/self/fd').length, descriptors);
    assert.throws(() => lstatSync(`${parent}/${basename(base)}`), { code: 'ENOENT' });
  });
});
