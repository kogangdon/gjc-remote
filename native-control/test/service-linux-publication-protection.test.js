import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createFirstInstallPublicationGuardInternal } from '../src/service-linux-publication-protection.js';
import { FIRST_INSTALL_ARCHIVE } from '../src/service-linux-install-candidate.js';

const linux = { skip: process.platform !== 'linux' || process.getuid?.() === 0 ? 'requires nonroot Linux' : false };
const refusal = { code: 'SERVICE_PENDING', writes: 0, ambiguous: false };

test('no launcher handoff, authority callback or runtime flag can select the publication path', () => {
  for (const value of [null, true, {}, () => true, { approved: true }, { fd: 7 }]) {
    assert.throws(() => createFirstInstallPublicationGuardInternal(value), refusal);
  }
});

test('ordinary caller has no installation authority', linux, () => {
  const guard = createFirstInstallPublicationGuardInternal();
  assert.throws(() => guard.verifyPrerequisite(), { ...refusal, reason: 'installer-identity' });
  assert.throws(() => guard.verifyPrerequisite(), { ...refusal, reason: 'invalid-phase' });
});

// Model only credential/manager observations and the starting directory. All
// opens, lookups via /proc/self/fd, links, replacements and closes are real.
// No test path or bypass switch is accepted by the product guard.
function fixture(t) {
  const root = fs.mkdtempSync(join(tmpdir(), 'gjc-directory-'));
  const opt = join(root, 'opt');
  fs.mkdirSync(opt, 0o755);
  fs.mkdirSync(join(opt, 'other-product'));
  const container = join(opt, 'gjc-remote');
  const releases = join(container, 'releases');
  const release = join(releases, FIRST_INSTALL_ARCHIVE);
  const state = { manager: root, foreign: null, closeFailure: false, namespaceMismatch: false };
  const { openSync, fstatSync, lstatSync, statSync, closeSync } = fs;
  const fds = new Set();
  function modeled(stat) {
    stat.uid = stat.ino === state.foreign ? 1000n : 0n;
    return stat;
  }
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
    fs.rmSync(root, { recursive: true, force: true });
    assert.equal(fds.size, 0);
  });
  t.mock.method(process, 'getuid', () => 0);
  t.mock.method(process, 'geteuid', () => 0);
  t.mock.method(fs, 'openSync', (path, flags) => {
    const fd = openSync(path === '/' ? root : path, flags);
    fds.add(fd);
    return fd;
  });
  t.mock.method(fs, 'closeSync', (fd) => {
    assert.equal(fds.delete(fd), true);
    closeSync(fd);
    if (state.closeFailure) throw new Error('injected close failure');
  });
  t.mock.method(fs, 'fstatSync', (fd, options) => modeled(fstatSync(fd, options)));
  t.mock.method(fs, 'lstatSync', (path, options) => modeled(lstatSync(path === '/' ? root :
    path === '/proc/1/root/opt' ? join(state.manager, 'opt') : path, options)));
  t.mock.method(fs, 'statSync', (path, options) => {
    if (path === '/proc/1/root') return modeled(statSync(state.manager, options));
    if (path === '/proc/1/ns/mnt') return statSync(state.namespaceMismatch ? '/proc/self/ns/net' : '/proc/self/ns/mnt', options);
    return statSync(path, options);
  });
  syncBuiltinESMExports();
  return { root, opt, container, releases, release, state, guard: createFirstInstallPublicationGuardInternal() };
}

test('ordinary writable filesystem: fresh prerequisite, staged ancestors and immutable name binding', linux, (t) => {
  const { guard, container, releases, release } = fixture(t);
  assert.deepEqual(guard.verifyPrerequisite(), { writes: 0 });
  fs.mkdirSync(container, 0o750);
  guard.revalidate();
  fs.mkdirSync(releases, 0o750);
  guard.revalidate();
  fs.mkdirSync(release, 0o750);
  assert.deepEqual(guard.verifyPublished(), { writes: 0 });
  guard.revalidate();
  fs.renameSync(release, release + '-old');
  fs.mkdirSync(release, 0o750);
  assert.throws(() => guard.revalidate(), { ...refusal, reason: 'directory-substitution' });
  assert.throws(() => guard.revalidate(), { ...refusal, reason: 'invalid-phase' });
});

for (const name of ['gjc-remote', '.gjc-service-opt-container.v1', '.gjc-service-opt-gjc-remote.pending']) {
  test(`fresh install rejects existing or dangling ${name} before bootstrap`, linux, (t) => {
    const { opt, guard } = fixture(t);
    fs.symlinkSync('missing-target', join(opt, name));
    assert.throws(() => guard.verifyPrerequisite(), { ...refusal, reason: 'existing-installation' });
  });
}
for (const [name, mutate] of Object.entries({
  'writable root': ({ root }) => fs.chmodSync(root, 0o777),
  'writable group or ACL mask': ({ opt }) => fs.chmodSync(opt, 0o775),
  'unprivileged owner': ({ opt, state }) => { state.foreign = fs.statSync(opt, { bigint: true }).ino; },
  'different manager root': ({ opt, state }) => { state.manager = opt; },
  'different manager mount namespace': ({ state }) => { state.namespaceMismatch = true; },
  'parent symlink': ({ root, opt }) => { fs.renameSync(opt, join(root, 'real')); fs.symlinkSync('real', opt); },
})) {
  test(`refuse ${name}`, linux, (t) => {
    const subject = fixture(t);
    mutate(subject);
    assert.throws(() => subject.guard.verifyPrerequisite(), refusal);
  });
}
for (const key of ['container', 'releases', 'release']) {
  test(`refuse writable ${key} during publication`, linux, (t) => {
    const subject = fixture(t);
    subject.guard.verifyPrerequisite();
    fs.mkdirSync(subject.release, { recursive: true, mode: 0o750 });
    fs.chmodSync(subject[key], 0o752);
    assert.throws(() => subject.guard.verifyPublished(), refusal);
  });
}

test('an interrupted close is ambiguous and remaining descriptors are still closed', linux, (t) => {
  const { state, guard } = fixture(t);
  state.closeFailure = true;
  assert.throws(() => guard.verifyPrerequisite(), { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true });
});
