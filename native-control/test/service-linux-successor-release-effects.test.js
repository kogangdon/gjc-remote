import assert from 'node:assert/strict';
import test from 'node:test';
import { nextLinuxSuccessorStep } from '../../scripts/linux-successor-journal.mjs';
import { successorJournalFloorInput } from '../../scripts/test-fixtures/linux-successor-journal.mjs';
import { firstInstallReportFixture } from '../test-fixtures/successor-floor.mjs';
import { createLinuxSuccessorReleaseEffects } from '../src/service-linux-successor-release-effects.js';

const NATIVE_METHODS = Object.freeze(['open_successor_artifact_root', 'open_service_directory', 'list_service_directory',
  'begin_service_artifact_write', 'write_service_artifact_chunk', 'finish_service_artifact_write', 'seal_service_directory',
  'publish_service_directory_no_replace', 'close_service_handle']);
const ACTIONS = Object.freeze({
  update: Object.freeze(['reserve', 'publish-release', 'commit-floor', 'verify-publications']),
  rollback: Object.freeze(['verify-publications']),
  recover: Object.freeze(['reserve', 'publish-release', 'commit-floor', 'verify-publications']),
});

function setup() {
  let leases = 0;
  const noCall = () => { throw new Error('unexpected session call'); };
  const session = Object.freeze({
    control: Object.freeze({}),
    roles: Object.freeze({ management: 'management', bot: 'bot', recovery: 'recovery', daemon: 'daemon', system: 'system' }),
    locks: Object.freeze({ artifact: Object.freeze({}), sharedTemplate: Object.freeze({}), serviceKey: Object.freeze({}) }),
    withLease: async (callback) => { leases += 1; return callback(); },
    readJournal: noCall,
    appendEntry: noCall,
    readRecord: noCall,
    publishRecord: noCall,
    listFloorHistory: noCall,
    readFloorBindings: noCall,
    listFloorHistoryFiles: noCall,
    createFloorHistory: noCall,
    readFloorHistory: noCall,
    publishFloorHistory: noCall,
    removeRecord: noCall,
    close: noCall,
  });
  const native = Object.freeze(Object.fromEntries(NATIVE_METHODS.map((name) => [name, noCall])));
  return { session, native, leases: () => leases };
}

function scoped(session) {
  const value = {};
  for (const key of Reflect.ownKeys(session)) {
    if (['readJournal', 'appendEntry', 'close'].includes(key)) continue;
    Object.defineProperty(value, key, Object.getOwnPropertyDescriptor(session, key));
  }
  return Object.freeze(value);
}

function refused(error) {
  assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_RELEASE_EFFECT_REFUSED');
  assert.equal(error.writes, 0);
  assert.equal(error.ambiguous, false);
  return true;
}

function contextFor(session, extra = {}) {
  return Object.freeze({ request: Object.freeze({}), authority: Object.freeze({}), session: scoped(session),
    operation: 'update', step: Object.freeze({ operation: 'update', serviceGeneration: 2, transactionId: 'tx-release',
      transactionNonce: '1'.repeat(32), ordinal: 1, action: 'reserve', substep: 'observed', expected: null }),
    document: Buffer.from('{}'), retained: Buffer.from('{}'), publicationRevalidation: null, ...extra });
}

test('returns only frozen release actions for the selected operation', () => {
  const { session, native } = setup();
  for (const [operation, actions] of Object.entries(ACTIONS)) {
    const release = createLinuxSuccessorReleaseEffects({ operation, session, native });
    assert.ok(Object.isFrozen(release));
    assert.ok(Object.isFrozen(release.effects));
    assert.deepEqual(Object.keys(release.effects).sort(), [...actions].sort());
    assert.ok(Object.values(release.effects).every((effect) => Object.isFrozen(effect)));
    assert.equal(Object.isFrozen(release.revalidatePublications), true);
  }
});

test('requires the bound CONTROL session and artifact native surface', () => {
  const { session, native } = setup();
  assert.throws(() => createLinuxSuccessorReleaseEffects({ operation: 'update', session }), TypeError);
  assert.throws(() => createLinuxSuccessorReleaseEffects({ operation: 'uninstall', session, native }), TypeError);
  assert.throws(() => createLinuxSuccessorReleaseEffects({ operation: 'update', session: Object.freeze({}), native }), TypeError);
});

test('rejects a caller-supplied evidence field before any session or native operation', async () => {
  const bound = setup();
  const release = createLinuxSuccessorReleaseEffects({ operation: 'update', session: bound.session, native: bound.native });
  await assert.rejects(release.effects.reserve(contextFor(bound.session, { evidence: 'f'.repeat(64) })), refused);
  assert.equal(bound.leases(), 0);
});

test('rejects a scoped session from another lease before reading the supplied journal', async () => {
  const bound = setup();
  const other = setup();
  const release = createLinuxSuccessorReleaseEffects({ operation: 'update', session: bound.session, native: bound.native });
  const input = Object.freeze({ request: Object.freeze({}), authority: Object.freeze({}), session: scoped(other.session),
    operation: 'update', step: Object.freeze({ operation: 'update', serviceGeneration: 2, transactionId: 'tx-release',
      transactionNonce: '1'.repeat(32), ordinal: 1, action: 'reserve', substep: 'observed', expected: null }),
    document: Buffer.from('{}'), retained: Buffer.from('{}'), publicationRevalidation: null });
  await assert.rejects(release.effects.reserve(input), refused);
  assert.equal(bound.leases(), 0);
  assert.equal(other.leases(), 0);
});

test('rejects a caller-substituted reserve step before inspecting signed sources or opening a lease', async (t) => {
  const fixture = await firstInstallReportFixture(t);
  const floorInput = successorJournalFloorInput(fixture.documents['protected-running.json'].before, fixture.candidate, 'reserve');
  const next = nextLinuxSuccessorStep(floorInput.documentBytes, floorInput.retainedBytes);
  assert.equal(next.action, 'reserve');
  assert.equal(next.substep, 'observed');
  const bound = setup();
  const release = createLinuxSuccessorReleaseEffects({ operation: 'update', session: bound.session, native: bound.native });
  const step = Object.freeze({ ...next, expected: 'f'.repeat(64) });
  const input = contextFor(bound.session, { step, document: floorInput.documentBytes, retained: floorInput.retainedBytes });
  await assert.rejects(release.effects.reserve(input), refused);
  assert.equal(bound.leases(), 0);
});

test('R1 revalidation rejects caller-added publication assertions before source inspection', async () => {
  const bound = setup();
  const release = createLinuxSuccessorReleaseEffects({ operation: 'recover', session: bound.session, native: bound.native });
  const input = Object.freeze({ request: Object.freeze({}), authority: Object.freeze({}), checkpoint: Object.freeze({}),
    authorization: Object.freeze({}), session: scoped(bound.session), journal: Object.freeze({
      document: Buffer.from('{}'), retained: Buffer.from('{}'),
    }), expected: Object.freeze({ transactionId: 'tx-release', transactionNonce: '1'.repeat(32),
      originalBindingFingerprint: '2'.repeat(64), candidateBindingFingerprint: '3'.repeat(64) }),
    sourceVerified: true });
  await assert.rejects(release.revalidatePublications(input), refused);
  assert.equal(bound.leases(), 0);
});

test('rollback does not expose update acquisition or floor actions', async () => {
  const { session, native } = setup();
  const release = createLinuxSuccessorReleaseEffects({ operation: 'rollback', session, native });
  assert.deepEqual(Object.keys(release.effects), ['verify-publications']);
  await assert.rejects(release.revalidatePublications(Object.freeze({})), refused);
});
