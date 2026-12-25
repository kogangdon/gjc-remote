import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import { openLinuxSuccessorSession } from '../../native-control/src/service-linux-successor-session.js';
import { firstInstallReportFixture } from '../../native-control/test-fixtures/successor-floor.mjs';
import { createSuccessorStoreNative, SUCCESSOR_FAKE_KEY } from '../../native-control/test-fixtures/successor-store-native.mjs';
import { validateLinuxSuccessorG1Snapshot } from '../collect-linux-successor-anchor.mjs';
import { collectLinuxSuccessorSnapshot } from '../collect-linux-successor-snapshot.mjs';
import { CONTROL, JSON_LIMITS } from '../linux-first-install-snapshot.mjs';

const fileIdentity = ({ device, inode, mode, owner, securitySha256 }) =>
  ({ profile: 'service-control-file', kind: 'linux-service-object-v1', device, inode, mode, owner, securitySha256 });

const ROOT_WITNESS = '/var/lib/gjc-remote/.gjc-service-control-root.v1';
// The names an installed store really has, read from the retained G001 guest record.
const LOCK_WITNESSES = Object.fromEntries(Object.entries({ artifact: 'artifact', 'shared-template': 'shared-template',
  'service-key': 'service-b54c8875a993c13698aa481e3847867d2c9ff81b3f67691c4236a9b535d816c4' })
  .map(([scope, name]) => [`${CONTROL}/.gjc-service-lock-${name}.v1`, scope]));

/** A read-only native store holding exactly the fixture's records. */
function storeOf(snapshot, serviceKey) {
  const { rootBinding } = snapshot.records.registration.value;
  let inode = 900_000;
  const identity = (profile, mode) => ({ ...rootBinding.identity, profile, mode, inode: String(inode += 1) });
  const directories = new Map(Object.entries(rootBinding.directoryIdentities)
    .map(([name, value]) => [`${CONTROL}/${name}`, value]));
  for (const name of ['manifest', 'transaction']) {
    directories.set(`${CONTROL}/${name}/${serviceKey}`, identity('service-control-directory', 0o40770));
  }
  directories.set(snapshot.history.path, snapshot.history.identity);
  const files = new Map();
  const add = ({ path, facts, value }) => files.set(path, { facts, value });
  Object.values(snapshot.records).forEach(add);
  snapshot.journalEntries.forEach(add);
  for (const entry of snapshot.history.entries) {
    directories.set(entry.path, entry.identity);
    add(entry.state);
    if (entry.intent) add(entry.intent);
  }

  const open = [];
  const calls = [];
  const witnesses = [];
  const witnessBytes = new Map([[ROOT_WITNESS, 'root witness']]);
  const live = (handle, kind) => {
    assert.ok(open.includes(handle) && handle.kind === kind);
    return handle;
  };
  const opened = (kind, fields) => {
    const handle = { kind, ...fields };
    open.push(handle);
    return handle;
  };
  const native = {
    open_service_root(kind, access) {
      assert.deepEqual([kind, access], ['control', 'read-existing']);
      return { handle: opened('root', { path: CONTROL }), rootBinding, writes: 0 };
    },
    acquire_service_lock(root, scope, key, access) {
      live(root, 'root');
      assert.equal(access, 'shared-existing');
      calls.push([scope, key]);
      const value = identity('service-control-file', 0o100660);
      const { device, inode, mode, owner, securitySha256 } = value;
      witnessBytes.set(scope, `GJC_REMOTE_SERVICE_LOCK_V1\n${rootBinding.rootNonce}\n${rootBinding.rolesFingerprint}\n${scope}\n` +
        `${key ?? ''}\nservice-control-file:${device}:${inode}:${mode}:${owner}:${securitySha256}\n`);
      return { handle: opened('lock', { scope }), identity: value, writes: 0 };
    },
    open_service_directory(parent, name, access, expected, lock) {
      assert.ok(open.includes(parent) && access === 'read-existing' && live(lock, 'lock').scope === 'artifact');
      const path = `${parent.path}/${name}`;
      assert.deepEqual(expected, directories.get(path));
      return { handle: opened('directory', { path }), identity: expected, writes: 0 };
    },
    list_service_directory({ path }, _maximum, lock) {
      live(lock, 'lock');
      const entries = [...[...directories].map(([name, value]) => [name, value]),
        ...[...files].map(([name, { facts }]) => [name, fileIdentity(facts)])]
        .filter(([name]) => name.slice(0, name.lastIndexOf('/')) === path)
        .map(([name, value]) => ({ name: name.slice(name.lastIndexOf('/') + 1), identity: value }));
      return { directoryIdentity: directories.get(path), entries, writes: 0 };
    },
    read_service_file(parent, name) {
      const file = files.get(`${live(parent, 'directory').path}/${name}`);
      return file ? { bytes: canonicalJsonBytes(file.value, JSON_LIMITS), facts: file.facts, writes: 0 } : null;
    },
    read_file_facts_no_follow(path) {
      witnesses.push(path);
      const { profile: _profile, ...facts } = identity('service-control-file', 0o100660);
      const bytes = witnessBytes.get(LOCK_WITNESSES[path] ?? path);
      assert.ok(bytes !== undefined, path);
      return { ...facts, kind: 'linux-file-v1', size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
    },
    verify_exact_service_acl(_path, profile) { return profile === 'service-control-file'; },
    close_service_handle(handle) {
      assert.equal(open.at(-1), handle, 'handles close in reverse order');
      open.pop();
    },
  };
  return { native, open, calls, witnesses, witnessBytes, files, directories };
}

async function prepared(t, options) {
  const fixture = await firstInstallReportFixture(t, options);
  const snapshot = fixture.documents['protected-running.json'].before;
  const { serviceKey } = fixture.candidate.subjects;
  const store = storeOf(snapshot, serviceKey);
  const collect = () => collectLinuxSuccessorSnapshot({ native: store.native, serviceKey, bootId: snapshot.bootId,
    actor: snapshot.actor, readBootNs: () => { assert.equal(store.calls.length, 3); return snapshot.atBootNs; } });
  return { snapshot, serviceKey, store, collect };
}

for (const createEnablementDirectory of [false, true]) {
  test(`reads the whole ${createEnablementDirectory ? 38 : 35}-entry installation into a valid G1 snapshot`, async (t) => {
    const { snapshot, serviceKey, store, collect } = await prepared(t, { createEnablementDirectory });
    const result = collect();
    const { absences, ...rest } = result.snapshot;
    const { absences: expected, ...expectedRest } = snapshot;
    assert.deepEqual(rest, expectedRest);
    assert.deepEqual(absences.map(({ path }) => path), expected.map(({ path }) => path));
    assert.ok(absences.every((item) => item.parentIdentity === store.directories.get(item.parentPath)));
    validateLinuxSuccessorG1Snapshot(result.snapshot, { bootId: snapshot.bootId, collectorSha256: snapshot.actor.codeSha256 });

    assert.deepEqual(store.calls, [['artifact', null], ['shared-template', null], ['service-key', serviceKey]]);
    assert.deepEqual(Object.keys(result.session.locks), ['artifact', 'shared-template', 'service-key']);
    const { origin } = result.session;
    assert.deepEqual(origin.registration, fileIdentity(snapshot.records.registration.facts));
    assert.deepEqual(origin.incarnation, fileIdentity(snapshot.records.incarnation.facts));
    assert.equal(origin.registrationSha256, snapshot.records.registration.facts.sha256);
    assert.equal(origin.bindingFingerprint, snapshot.records.registration.value.rootBinding.bindingFingerprint);
    assert.deepEqual(store.witnesses, [...Object.keys(LOCK_WITNESSES), ROOT_WITNESS]);
    assert.equal(store.open.length, 0);

    // The bundle opens the session that a successor controller uses.
    assert.equal(serviceKey, SUCCESSOR_FAKE_KEY);
    const { registration } = snapshot.records;
    const control = createSuccessorStoreNative({ registration: registration.value, registrationFacts: registration.facts });
    const session = openLinuxSuccessorSession({ native: control.native, ...result.session, roles: control.openInput().roles });
    assert.equal(session.readFloorBindings().registrationFingerprint, registration.value.registrationFingerprint);
    assert.deepEqual(session.close(), { released: true });
  });
}

test('refuses a leftover object or a failed read and still closes every handle', async (t) => {
  for (const change of [
    (store, key) => store.files.set(`${CONTROL}/manifest/${key}/previous.json`, [...store.files.values()][0]),
    (store, key) => store.directories.set(`${CONTROL}/tombstone/${key}`, [...store.directories.values()][0]),
    (store, key) => store.files.delete(`${CONTROL}/manifest/${key}/startup.json`),
    (store) => { store.native.verify_exact_service_acl = () => false; },
    // A witness replaced between the native check and the path read.
    (store) => { store.witnessBytes.set = () => {}; for (const scope of Object.values(LOCK_WITNESSES)) {
      Map.prototype.set.call(store.witnessBytes, scope, 'another lock'); } },
    (store) => { store.native.acquire_service_lock = () => { throw new Error('SERVICE_PENDING'); }; },
  ]) {
    const { serviceKey, store, collect } = await prepared(t, { createEnablementDirectory: false });
    change(store, serviceKey);
    assert.throws(collect);
    assert.equal(store.open.length, 0);
  }
});
