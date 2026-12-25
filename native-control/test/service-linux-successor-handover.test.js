import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import { collectLinuxSuccessorAnchor } from '../../scripts/collect-linux-successor-anchor.mjs';
import {
  createSuccessorEvidenceFenceProvider, sealSuccessorEvidence,
} from '../../scripts/test-fixtures/linux-successor-evidence.mjs';
import { exerciseSuccessorJournal } from '../../scripts/test-fixtures/linux-successor-journal.mjs';
import { firstInstallReportFixture } from '../test-fixtures/successor-floor.mjs';
import { linuxSuccessorEvidenceDigest } from '../../scripts/linux-successor-evidence.mjs';
import { inspectLinuxSuccessorHandoverBoundary } from '../src/service-linux-successor-handover.js';

const LIMITS = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const refuse = { code: 'SERVICE_PENDING', writes: 0, ambiguous: false };

let fixture, evidence;
test.before(async t => {
  fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const fenceProvider = createSuccessorEvidenceFenceProvider();
  const documents = exerciseSuccessorJournal(snapshot, fixture.candidate,
    { fenceHeadSha256: fenceProvider.fenceHeadSha256 });
  evidence = fenceProvider.finish(documents);
});

function boundaryFixture(point) {
  const snapshot = fixture.documents['protected-running.json'].before;
  const key = point.toLowerCase();
  const [document, retained] = evidence.documents[key];
  const { records: fixedRecords, headSha256: fixedHeadSha256 } = evidence.fenceRecordsByScenario[`${key}Checkpoint`];
  const complete = evidence.fenceRecordsByScenario[key];
  const handoverIndex = complete.records.findIndex(record => record.kind === 'handover');
  assert.ok(handoverIndex > 0);
  const growingRecords = complete.records.slice(0, handoverIndex);
  const marker = fixedRecords.find(record => record.kind === 'checkpoint');
  const stop = growingRecords.find(record => record.kind === 'registry-stop');
  assert.ok(marker && (point === 'R2') === Boolean(stop));
  const { anchor, head, entries } = JSON.parse(document);
  const last = entries.at(-1);
  const original = { ...marker.transaction, anchorFingerprint: last.anchorFingerprint, stopPoint: point };
  const request = { schemaVersion: 1, target: { component: 'daemon', hostId: 'gjc-first-install-daemon' },
    roles: anchor.installation.roles, acceptServiceDisruption: true,
    expected: { transactionId: last.transactionId, journalFingerprint: last.transactionFingerprint } };
  const control = { head: { bytes: canonicalJsonBytes(head) }, pending: null,
    entries: [...anchor.snapshot.journalEntries.map(row => row.value), ...entries].map((value, index) =>
      ({ sequence: index + 1, bytes: canonicalJsonBytes(value) })) };
  const checkpoint = { point, journal: { document, retained }, fenceHeadSha256: marker.fenceHeadSha256,
    predecessor: marker.predecessor };
  const g1 = collectLinuxSuccessorAnchor({
    expected: { machineId: 'b'.repeat(32), bootId: snapshot.bootId, collectorSha256: snapshot.actor.codeSha256,
      startupWitnessSha256: linuxSuccessorEvidenceDigest(fixture.documents['startup-witness.json']) },
    snapshotBytes: canonicalJsonBytes(snapshot, LIMITS),
    startupWitnessBytes: canonicalJsonBytes(fixture.documents['startup-witness.json']),
    sampleBytes: canonicalJsonBytes(fixedRecords[0]), excerptBytes: canonicalJsonBytes(fixedRecords[1]),
    g1Clock: { monotonicNs: fixedRecords[2].monotonicNs, boottimeNs: fixedRecords[2].boottimeNs,
      monotonicAfterNs: fixedRecords[2].monotonicAfterNs },
  });
  const fixedPrefix = { machine: anchor.machine, boot: anchor.boot, sampler: fixedRecords[0].sampler, checkpoint,
    verifiedG1MarkerSha256: g1.proposedG1RecordSha256,
    originalDelegationBytes: canonicalJsonBytes(original), requestBytes: canonicalJsonBytes(request), control,
    records: fixedRecords, headSha256: fixedHeadSha256 };
  const growingEvidence = { records: growingRecords,
    headSha256: linuxSuccessorEvidenceDigest(growingRecords.at(-1)),
    journal: { document, retained }, recoveryDelegationSha256: null };
  const input = { fixedPrefix, growingEvidence,
    observerStop: stop ? { request: stop.request, response: stop.response } : null };
  return { input, fixedRecords, growingRecords, stop };
}

test('R1 controller retirement precedes the daemon stop', () => {
  const { input } = boundaryFixture('R1');
  const result = inspectLinuxSuccessorHandoverBoundary(input);
  assert.equal(result.point, 'R1');
  assert.equal(result.observerStop, null);
  assert.equal(result.socket, null);
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input, observerStop: {} }), refuse);
});

test('R2 handover preflight returns only sampled retirement evidence and a CAS head', () => {
  const { input, stop } = boundaryFixture('R2');
  const beforeLocks = inspectLinuxSuccessorHandoverBoundary(input);
  assert.equal(beforeLocks.scope, 'handover-preflight-evidence');
  assert.equal(beforeLocks.point, 'R2');
  assert.equal(beforeLocks.writes, 0);
  assert.equal(beforeLocks.stopExpectedAtNs, stop.response.stopExpectedAtNs);
  assert.equal(beforeLocks.stopCommitment, stop.response.stopCommitment);
  assert.deepEqual(beforeLocks.observerStop, { request: stop.request, response: stop.response });
  assert.deepEqual(beforeLocks.socket, stop.request.socket);
  assert.equal(beforeLocks.casHeadSha256, input.growingEvidence.headSha256);
  assert.match(beforeLocks.retirementFenceSha256, /^[0-9a-f]{64}$/);
  assert.ok(Object.isFrozen(beforeLocks) && Object.isFrozen(beforeLocks.observerStop) &&
    Object.isFrozen(beforeLocks.socket) && Object.isFrozen(beforeLocks.predecessor));

  const underLocks = inspectLinuxSuccessorHandoverBoundary({ ...input,
    expectedRetirementFenceSha256: beforeLocks.retirementFenceSha256 });
  assert.equal(underLocks.retirementFenceSha256, beforeLocks.retirementFenceSha256);
  assert.equal(underLocks.casHeadSha256, beforeLocks.casHeadSha256);
  assert.equal(underLocks.scope, 'handover-preflight-evidence');

  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input,
    expectedRetirementFenceSha256: '0'.repeat(64) }), refuse);
});

test('checkpoint-only, substituted stop/socket, or altered retirement facts cannot pass R2 handover preflight', () => {
  const { input, fixedRecords, growingRecords } = boundaryFixture('R2');
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input,
    growingEvidence: { ...input.growingEvidence, records: fixedRecords, headSha256: input.fixedPrefix.headSha256 } }), refuse);
  const substitutedPrefix = structuredClone(growingRecords);
  substitutedPrefix[0].managerLogLevel = 'debug';
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input,
    growingEvidence: { ...input.growingEvidence, records: substitutedPrefix } }), refuse);

  const changedSocket = structuredClone(input.observerStop);
  changedSocket.request.socket.remotePort++;
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input, observerStop: changedSocket }), refuse);
  const changedTick = structuredClone(input.observerStop);
  changedTick.response.stopExpectedAtNs = String(BigInt(changedTick.response.stopExpectedAtNs) + 1n);
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input, observerStop: changedTick }), refuse);

  const rejectResealed = mutate => {
    const records = structuredClone(growingRecords);
    mutate(records);
    const headSha256 = sealSuccessorEvidence(records);
    assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input,
      growingEvidence: { ...input.growingEvidence, records, headSha256 } }), refuse);
  };
  const retirementIndex = growingRecords.findIndex(record => record.kind === 'controller-retirement');
  assert.ok(retirementIndex >= 2);
  rejectResealed(records => { records[retirementIndex - 2].cgroupExists = true; });
  rejectResealed(records => { records[retirementIndex - 2].bootId = 'abcd1234-0000-0000-0000-0123456789ab'; });
  rejectResealed(records => { records[retirementIndex - 2].sampler.pid++; });
  rejectResealed(records => { records[retirementIndex - 2].monotonicNs = '1'; });
  rejectResealed(records => {
    for (let index = retirementIndex - 2; index < records.length; index++) {
      records[index].monotonicNs = String(BigInt(records[index].monotonicNs) + 11_000_000_000n);
      records[index].boottimeNs = String(BigInt(records[index].boottimeNs) + 11_000_000_000n);
    }
  });
  rejectResealed(records => { records[retirementIndex - 1].toCursor = 'invalid-cursor'; });
  rejectResealed(records => {
    const exit = records[retirementIndex - 1].records.find(row =>
      row.__SEQNUM === records[retirementIndex].eventSeqnum);
    assert.ok(exit);
    exit.MESSAGE = 'Main process exited with a substituted result';
  });
  rejectResealed(records => {
    records[retirementIndex - 1].range.lossNotices = 1;
  });

  const detachedJournal = Buffer.from(input.growingEvidence.journal.document);
  detachedJournal[0] ^= 1;
  assert.throws(() => inspectLinuxSuccessorHandoverBoundary({ ...input,
    growingEvidence: { ...input.growingEvidence,
      journal: { ...input.growingEvidence.journal, document: detachedJournal } } }), refuse);
});
