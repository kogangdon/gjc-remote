import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { firstInstallReportFixture } from '../test-fixtures/successor-floor.mjs';
import { createSuccessorEvidenceFenceProvider } from '../../scripts/test-fixtures/linux-successor-evidence.mjs';
import { exerciseSuccessorJournal } from '../../scripts/test-fixtures/linux-successor-journal.mjs';
import {
  appendLinuxSuccessorEntry,
  headLinuxSuccessorEntry,
  nextLinuxSuccessorStep,
  planLinuxSuccessorTransaction,
  projectLinuxSuccessorReferences,
} from '../../scripts/linux-successor-journal.mjs';
import { createLinuxSuccessorRecordEffects, publishLinuxSuccessorStartup } from '../src/service-linux-successor-record-effects.js';

const LIMITS = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const ACTIONS = Object.freeze({
  update: ['protect-provisional', 'retain-old-resource', 'retain-old-manifest', 'publish-current-resource',
    'publish-current-manifest', 'promote-references'],
  rollback: ['remove-previous-manifest', 'remove-previous-resource', 'retain-old-resource', 'retain-old-manifest',
    'publish-current-resource', 'publish-current-manifest', 'promote-references'],
  uninstall: ['publish-tombstone', 'remove-startup', 'remove-previous-manifest', 'remove-previous-resource',
    'remove-current-manifest', 'remove-current-resource', 'release-references'],
});
const encode = (value) => canonicalJsonBytes(value, LIMITS);
const hash = (value) => canonicalJsonHash(value, LIMITS);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

let scenarios;
test.before(async (t) => {
  const fixture = await firstInstallReportFixture(t);
  const provider = createSuccessorEvidenceFenceProvider();
  const generated = exerciseSuccessorJournal(fixture.documents['protected-running.json'].before, fixture.candidate,
    { fenceHeadSha256: provider.fenceHeadSha256 });
  scenarios = new Map();
  for (const name of ['full', 'direct']) {
    const [documentBytes] = generated[name];
    const document = parseCanonicalJsonBytes(documentBytes, LIMITS);
    scenarios.set(name, { document, entries: document.entries, frames: buildFrames(document) });
  }
});

function buildFrames(finalDocument) {
  const anchor = finalDocument.anchor;
  const initialHead = anchor.snapshot.records.journalHead.value;
  let documentBytes = encode({ anchor, entries: [], head: initialHead });
  let retainedBytes = encode({ anchorFingerprint: hash(anchor), headFingerprint: initialHead.headFingerprint,
    pendingFingerprint: null });
  const frames = [{ document: documentBytes, retained: retainedBytes }];
  for (const row of finalDocument.entries) {
    const step = nextLinuxSuccessorStep(documentBytes, retainedBytes);
    let pendingBytes;
    if (step === null) {
      assert.equal(row.action, 'prepared');
      pendingBytes = planLinuxSuccessorTransaction(documentBytes, retainedBytes, {
        operation: row.operation,
        transactionId: row.transactionId,
        transactionNonce: row.transactionNonce,
        authorityFingerprint: row.plan.authorityFingerprint,
        candidate: row.operation === 'update' ? {
          applicationManifestFingerprint: row.plan.candidate.applicationManifestFingerprint,
          releaseTreeFingerprint: row.plan.candidate.releaseTreeFingerprint,
          compatibilityFingerprint: row.plan.candidate.compatibilityFingerprint,
        } : null,
        suppressedCandidate: row.operation === 'update' ? row.plan.suppressedCandidate : null,
        afterResource: row.operation === 'update' ? row.plan.afterResource : null,
        fenceHeadSha256: row.fenceHeadSha256,
      });
    } else {
      assert.equal(step.action, row.action);
      assert.equal(step.substep, row.substep);
      pendingBytes = appendLinuxSuccessorEntry(documentBytes, retainedBytes, {
        fenceHeadSha256: row.fenceHeadSha256,
        ...(row.substep === 'observed' && row.action !== 'committed' ? { evidence: row.evidence } : {}),
      });
    }
    const pending = parseCanonicalJsonBytes(pendingBytes, LIMITS);
    const retained = parseCanonicalJsonBytes(retainedBytes, LIMITS);
    const pendingRetained = encode({ ...retained, pendingFingerprint: pending.entries.at(-1).transactionFingerprint });
    const headBytes = headLinuxSuccessorEntry(pendingBytes, pendingRetained);
    const head = parseCanonicalJsonBytes(headBytes, LIMITS);
    documentBytes = encode({ anchor, entries: pending.entries, head });
    retainedBytes = encode({ ...retained, headFingerprint: head.headFingerprint, pendingFingerprint: null });
    frames.push({ document: documentBytes, retained: retainedBytes });
  }
  return frames;
}

function factsFor(bytes, seed, bump) {
  return { ...seed, inode: String(BigInt(seed.inode) + BigInt(bump)), size: bytes.length, sha256: sha256(bytes) };
}

function setRecord(world, name, bytes) {
  world.nextInode += 1;
  world.records.set(name, { bytes: Buffer.from(bytes), facts: factsFor(bytes, world.seedFacts, world.nextInode) });
}

function worldBefore(scenario, count) {
  const { document, entries, frames } = scenario;
  const snapshot = document.anchor.snapshot;
  const world = { records: new Map(), seedFacts: structuredClone(snapshot.records.references.facts), nextInode: 0, writes: 0 };
  for (const [name, record] of [['manifest:current', snapshot.records.manifest], ['resource:current', snapshot.records.resource],
    ['startup', snapshot.records.startup], ['references', snapshot.records.references]]) {
    world.records.set(name, { bytes: encode(record.value), facts: structuredClone(record.facts) });
  }
  for (let index = 0; index < count; index += 1) {
    const row = entries[index];
    if (row.substep !== 'observed') continue;
    if (row.action === 'observe-startup') {
      setRecord(world, 'startup', encode(row.evidence));
    } else if (row.action === 'protect-provisional' || row.action === 'promote-references' || row.action === 'release-references') {
      const next = frames[index + 1];
      setRecord(world, 'references', projectLinuxSuccessorReferences(next.document, next.retained));
    } else if (row.action === 'retain-old-resource') {
      setRecord(world, 'resource:previous', world.records.get('resource:current').bytes);
    } else if (row.action === 'retain-old-manifest') {
      setRecord(world, 'manifest:previous', world.records.get('manifest:current').bytes);
    } else if (row.action === 'publish-current-resource') {
      setRecord(world, 'resource:current', encode(row.evidence));
    } else if (row.action === 'publish-current-manifest') {
      setRecord(world, 'manifest:current', encode(row.evidence));
    } else if (row.action === 'publish-tombstone') {
      setRecord(world, 'tombstone', encode(row.evidence));
    } else if (row.action === 'remove-startup') {
      world.records.delete('startup');
    } else if (row.action === 'remove-previous-manifest') {
      world.records.delete('manifest:previous');
    } else if (row.action === 'remove-previous-resource') {
      world.records.delete('resource:previous');
    } else if (row.action === 'remove-current-manifest') {
      world.records.delete('manifest:current');
    } else if (row.action === 'remove-current-resource') {
      world.records.delete('resource:current');
    }
  }
  return world;
}

function sessionFor(world, { conflictOnPublish = null, tamperAfterPublish = null } = {}) {
  function refused(writes = 0, ambiguous = false) {
    throw Object.assign(new Error('mock CONTROL CAS refused'), { code: 'SERVICE_CONTROL_CONFLICT', writes, ambiguous });
  }

  function readRecord(name) {
    const record = world.records.get(name);
    return record === undefined ? Object.freeze({ present: false }) : Object.freeze({ present: true,
      bytes: Buffer.from(record.bytes), facts: structuredClone(record.facts) });
  }

  function publishRecord(name, bytes, expected) {
    if (conflictOnPublish === name) {
      const changed = encode({ external: true });
      setRecord(world, name, changed);
      refused();
    }
    const current = world.records.get(name);
    if (expected === null ? current !== undefined : current === undefined || !current.bytes.equals(expected.bytes) ||
        !assertFactsEqual(current.facts, expected.facts)) refused();
    const copy = Buffer.from(bytes);
    world.nextInode += 1;
    const facts = factsFor(copy, world.seedFacts, world.nextInode);
    world.records.set(name, { bytes: copy, facts });
    world.writes += 1;
    if (tamperAfterPublish === name) {
      const changed = encode({ externalAfterWrite: true });
      world.nextInode += 1;
      world.records.set(name, { bytes: changed, facts: factsFor(changed, world.seedFacts, world.nextInode) });
    }
    return Object.freeze({ facts: structuredClone(facts), writes: 1 });
  }

  function removeRecord(name, expected) {
    const current = world.records.get(name);
    if (current === undefined || !current.bytes.equals(expected.bytes) || !assertFactsEqual(current.facts, expected.facts)) refused();
    world.records.delete(name);
    world.writes += 1;
    return Object.freeze({ removed: true, writes: 1 });
  }

  return Object.freeze({ readRecord, publishRecord, removeRecord });
}

function assertFactsEqual(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function inputFor(scenario, index, session) {
  const { document, retained } = scenario.frames[index];
  const step = nextLinuxSuccessorStep(document, retained);
  const scopedSession = Object.freeze({ readRecord: session.readRecord, publishRecord: session.publishRecord,
    removeRecord: session.removeRecord });
  return Object.freeze({ request: Object.freeze({}), authority: Object.freeze({}), session: scopedSession,
    operation: step.operation, step, document, retained, publicationRevalidation: null, handoverCommit: null });
}

test('returns only frozen effects owned by the selected operation', () => {
  const session = sessionFor({ records: new Map(), seedFacts: { inode: '1' }, nextInode: 0, writes: 0 });
  for (const [operation, actions] of Object.entries(ACTIONS)) {
    const effects = createLinuxSuccessorRecordEffects({ operation, session });
    assert.ok(Object.isFrozen(effects));
    assert.deepEqual(Object.keys(effects).sort(), [...actions].sort());
    assert.ok(Object.values(effects).every((effect) => Object.isFrozen(effect)));
  }
  assert.deepEqual(Object.keys(createLinuxSuccessorRecordEffects({ operation: 'recover', session })).sort(),
    [...ACTIONS.update].sort());
  assert.throws(() => createLinuxSuccessorRecordEffects({ operation: 'update' }), TypeError);
});

test('each record effect uses checker-derived evidence and CONTROL CAS/readback', () => {
  const targets = [];
  for (const scenario of scenarios.values()) {
    for (const [index, row] of scenario.entries.entries()) {
      if (row.substep === 'observed' && ACTIONS[row.operation]?.includes(row.action)) {
        targets.push({ scenario, index, row });
      }
    }
  }
  assert.ok(targets.length >= 20);
  for (const { scenario, index, row } of targets) {
    const world = worldBefore(scenario, index);
    const session = sessionFor(world);
    const effects = createLinuxSuccessorRecordEffects({ operation: row.operation, session });
    const input = inputFor(scenario, index, session);
    const result = effects[row.action](input);
    assert.deepEqual(result, { evidence: row.evidence, writes: 1, ambiguous: false },
      `${row.operation}/${row.action}`);
    assert.equal(world.writes, 1, `${row.operation}/${row.action} writes once`);
  }
});

test('each trial replaces the startup record that the later uninstall removes', () => {
  const scenario = scenarios.get('full');
  const trials = scenario.entries.map((row, index) => ({ row, index }))
    .filter(({ row }) => row.action === 'observe-startup' && row.substep === 'observed');
  assert.deepEqual(trials.map(({ row }) => row.operation), ['update', 'rollback']);
  for (const { row, index } of trials) {
    const world = worldBefore(scenario, index);
    const session = sessionFor(world);
    assert.ok(publishLinuxSuccessorStartup(session, row.evidence) > 0);
    assert.ok(world.records.get('startup').bytes.equals(encode(row.evidence)));
    // The same or an older generation never replaces the record.
    assert.throws(() => publishLinuxSuccessorStartup(session, row.evidence),
      { code: 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED', writes: 0, ambiguous: false });
  }
});

test('rejects a caller-substituted step before any record mutation', () => {
  const scenario = scenarios.get('full');
  const index = scenario.entries.findIndex((row) => row.action === 'protect-provisional' && row.substep === 'observed');
  const world = worldBefore(scenario, index);
  const session = sessionFor(world);
  const effects = createLinuxSuccessorRecordEffects({ operation: 'update', session });
  const input = inputFor(scenario, index, session);
  const step = Object.freeze({ ...input.step, expected: 'f'.repeat(64) });
  assert.throws(() => effects['protect-provisional'](Object.freeze({ ...input, step })),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED' && error.writes === 0 && !error.ambiguous);
  assert.equal(world.writes, 0);
});

test('rejects CONTROL records bound to a different old application before protecting the provisional binding', () => {
  const scenario = scenarios.get('full');
  const index = scenario.entries.findIndex((row) => row.operation === 'update' && row.action === 'protect-provisional' &&
    row.substep === 'observed');
  const world = worldBefore(scenario, index);
  const candidateResource = scenario.entries.find((row) => row.operation === 'update' &&
    row.action === 'publish-current-resource' && row.substep === 'observed').evidence;
  const candidateManifest = scenario.entries.find((row) => row.operation === 'update' &&
    row.action === 'publish-current-manifest' && row.substep === 'observed').evidence;
  setRecord(world, 'resource:current', encode(candidateResource));
  setRecord(world, 'manifest:current', encode(candidateManifest));
  const session = sessionFor(world);
  const effects = createLinuxSuccessorRecordEffects({ operation: 'update', session });
  assert.throws(() => effects['protect-provisional'](inputFor(scenario, index, session)),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED' && error.writes === 0 && !error.ambiguous);
  assert.equal(world.writes, 0);
});

test('refuses to promote from a CONTROL reference record without the checker-projected provisional binding', () => {
  const scenario = scenarios.get('full');
  const index = scenario.entries.findIndex((row) => row.operation === 'update' && row.action === 'promote-references' &&
    row.substep === 'observed');
  const world = worldBefore(scenario, index);
  setRecord(world, 'references', encode(scenario.document.anchor.snapshot.records.references.value));
  const session = sessionFor(world);
  const effects = createLinuxSuccessorRecordEffects({ operation: 'update', session });
  assert.throws(() => effects['promote-references'](inputFor(scenario, index, session)),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED' && error.writes === 0 && !error.ambiguous);
  assert.equal(world.writes, 0);
});

test('a CONTROL compare-and-swap conflict is refused without reporting a write', () => {
  const scenario = scenarios.get('full');
  const index = scenario.entries.findIndex((row) => row.action === 'protect-provisional' && row.substep === 'observed');
  const world = worldBefore(scenario, index);
  const session = sessionFor(world, { conflictOnPublish: 'references' });
  const effects = createLinuxSuccessorRecordEffects({ operation: 'update', session });
  assert.throws(() => effects['protect-provisional'](inputFor(scenario, index, session)),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED' && error.writes === 0 && !error.ambiguous);
  assert.equal(world.writes, 0);
});

test('a publish whose readback changes is reported as ambiguous', () => {
  const scenario = scenarios.get('full');
  const index = scenario.entries.findIndex((row) => row.action === 'protect-provisional' && row.substep === 'observed');
  const world = worldBefore(scenario, index);
  const session = sessionFor(world, { tamperAfterPublish: 'references' });
  const effects = createLinuxSuccessorRecordEffects({ operation: 'update', session });
  assert.throws(() => effects['protect-provisional'](inputFor(scenario, index, session)),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_RECORD_EFFECT_REFUSED' && error.writes === 1 && error.ambiguous);
});
