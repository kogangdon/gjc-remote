import assert from 'node:assert/strict';
import test from 'node:test';
import {
  LINUX_SUCCESSOR_EVIDENCE_LIMITS, LINUX_SUCCESSOR_EVIDENCE_NOT_SHOWN,
  linuxSuccessorEvidenceDigest, verifyLinuxSuccessorEvidence,
} from '../linux-successor-evidence.mjs';
import { exerciseSuccessorJournal } from '../test-fixtures/linux-successor-journal.mjs';
import { buildSuccessorEvidence, createSuccessorEvidenceFenceProvider } from '../test-fixtures/linux-successor-evidence.mjs';
import { firstInstallReportFixture } from '../../native-control/test-fixtures/successor-floor.mjs';

const invalid = error => error?.message === 'LINUX_SUCCESSOR_EVIDENCE_INVALID';

test('canonical evidence digest ignores object insertion order but binds values', () => {
  assert.equal(linuxSuccessorEvidenceDigest({ kind: 'sample', index: 1 }),
    linuxSuccessorEvidenceDigest({ index: 1, kind: 'sample' }));
  assert.notEqual(linuxSuccessorEvidenceDigest({ kind: 'sample', index: 1 }),
    linuxSuccessorEvidenceDigest({ kind: 'sample', index: 2 }));
});

test('offline verifier reports the sampled-profile blind spots explicitly', () => {
  assert.deepEqual(LINUX_SUCCESSOR_EVIDENCE_LIMITS, {
    stopNs: 35_000_000_000n, quietNs: 30_000_000_000n,
    intervalGapNs: 1_000_000_000n, looseGapNs: 10_000_000_000n,
    clockBracketNs: 10_000n,
  });
  assert.deepEqual(LINUX_SUCCESSOR_EVIDENCE_NOT_SHOWN, [
    'original-process-held-and-seen-to-exit', 'exit-time-finer-than-sample-gap',
    'daemon-handled-sigterm', 'signal-from-another-local-process',
    'exclusive-controller-locks', 'recovery-delegation-authentication', 'resumption-authority',
  ]);
});

test('malformed, proxied, and accessor-bearing inputs fail with one generic error', () => {
  const malformed = { records: [], headSha256: '0'.repeat(64),
    journal: { document: Buffer.alloc(0), retained: Buffer.alloc(0) }, checkpoint: null, recoveryDelegationSha256: null };
  assert.throws(() => verifyLinuxSuccessorEvidence(malformed), invalid);
  assert.throws(() => verifyLinuxSuccessorEvidence({ ...malformed, recoveryDelegationSha256: 'not-a-digest' }), invalid);
  assert.throws(() => verifyLinuxSuccessorEvidence({ ...malformed, records: new Proxy([], {}) }), invalid);

  const accessor = { ...malformed };
  Object.defineProperty(accessor, 'records', { enumerable: true, get() { throw new Error('getter executed'); } });
  assert.throws(() => verifyLinuxSuccessorEvidence(accessor), invalid);
});

test('nested chain accessors are rejected without execution before journal work', () => {
  let called = false;
  const record = {};
  Object.defineProperty(record, 'kind', { enumerable: true, get() { called = true; throw new Error('getter executed'); } });
  const input = { records: [record, {}], headSha256: '0'.repeat(64),
    journal: { document: Buffer.alloc(0), retained: Buffer.alloc(0) }, checkpoint: null, recoveryDelegationSha256: null };
  assert.throws(() => verifyLinuxSuccessorEvidence(input), invalid);
  assert.equal(called, false);
});

test('publication-revalidation payload accessors are rejected before journal work', () => {
  let called = false;
  const record = { kind: 'publication-revalidation', current: {} };
  Object.defineProperty(record.current, 'manifestFingerprint', {
    enumerable: true,
    get() { called = true; throw new Error('getter executed'); },
  });
  const input = { records: [record, {}], headSha256: '0'.repeat(64),
    journal: { document: Buffer.alloc(0), retained: Buffer.alloc(0) }, checkpoint: null, recoveryDelegationSha256: null };
  assert.throws(() => verifyLinuxSuccessorEvidence(input), invalid);
  assert.equal(called, false);
});

test('clock envelopes reject invalid brackets, ordering, offset, sample-gap upper bounds, and quiet lower bounds', async t => {
  const fixture = await firstInstallReportFixture(t);
  const provider = createSuccessorEvidenceFenceProvider();
  const journal = exerciseSuccessorJournal(fixture.documents['protected-running.json'].before, fixture.candidate,
    { fenceHeadSha256: provider.fenceHeadSha256 });
  const evidence = provider.finish(journal);
  const pair = evidence.documents.full;
  const build = (edit, options = {}) => buildSuccessorEvidence(pair[0], { ...options, ...(edit ? { edit } : {}) });
  const verify = built => verifyLinuxSuccessorEvidence({ records: built.records, headSha256: built.headSha256,
    journal: { document: built.journalPair[0], retained: built.journalPair[1] },
    checkpoint: null, recoveryDelegationSha256: null });
  const reject = mutate => {
    assert.throws(() => verify(build(mutate)), invalid);
  };
  assert.equal(verify(build()).consistent, true);

  // PID 1 reports an announced stop as deactivating until the process exits.
  const stopping = (records, SubState = 'stop-sigterm') => {
    const stop = records.findIndex(record => record.kind === 'registry-stop');
    const alive = records.slice(stop).find(record => record.kind === 'sample' && record.process !== null);
    assert.ok(alive !== undefined && records.indexOf(alive) <
      records.findIndex(record => record.kind === 'sample' && record.process === null));
    Object.assign(alive.manager, { ActiveState: 'deactivating', SubState });
  };
  assert.equal(verify(build(records => stopping(records))).consistent, true);
  reject(records => stopping(records, 'stop-sigkill'));
  reject(records => {
    const stop = records.findIndex(record => record.kind === 'registry-stop');
    const alive = records.slice(0, stop).findLast(record => record.kind === 'sample');
    Object.assign(alive.manager, { ActiveState: 'deactivating', SubState: 'stop-sigterm' });
  });

  reject(records => { delete records.find(record => record.kind === 'excerpt').monotonicAfterNs; });
  reject(records => {
    const record = records.find(item => item.kind === 'sample');
    record.monotonicAfterNs = String(BigInt(record.monotonicNs) - 1n);
  });
  reject(records => {
    const record = records.find(item => item.kind === 'sample');
    record.monotonicAfterNs = String(BigInt(record.monotonicNs) + 10_001n);
  });
  reject(records => {
    const record = records[2], previous = records[1];
    const before = BigInt(previous.monotonicAfterNs) - 1n;
    const offset = BigInt(records[0].boottimeNs) - BigInt(records[0].monotonicNs);
    record.monotonicNs = String(before);
    record.monotonicAfterNs = String(before);
    record.boottimeNs = String(before + offset);
  });
  reject(records => {
    const record = records[1];
    const offset = BigInt(records[0].boottimeNs) - BigInt(records[0].monotonicNs);
    record.boottimeNs = String(BigInt(record.monotonicNs) + offset - 1n);
  });
  reject(records => {
    const retirement = records.find(record => record.kind === 'registry-retire');
    retirement.request.maxSampleGapNs = String(BigInt(retirement.request.maxSampleGapNs) + 1n);
  });

  const shiftSuffix = (records, start, delta) => {
    for (const record of records.slice(start)) {
      record.monotonicNs = String(BigInt(record.monotonicNs) + delta);
      record.monotonicAfterNs = String(BigInt(record.monotonicAfterNs) + delta);
      record.boottimeNs = String(BigInt(record.boottimeNs) + delta);
    }
  };
  reject(records => {
    const indexes = records.flatMap((record, index) => record.kind === 'sample' ? [index] : []);
    const first = records[indexes[0]], second = records[indexes[1]];
    const gap = BigInt(second.monotonicAfterNs) - BigInt(first.monotonicNs);
    shiftSuffix(records, indexes[1], 10_000_000_001n - gap);
  });
  reject(records => {
    const retirement = records.findIndex(record => record.kind === 'registry-retire');
    const indexes = records.flatMap((record, index) => index < retirement && record.kind === 'sample' ? [index] : []);
    const exitIndex = indexes.findIndex(index => records[index].process === null);
    const previous = records[indexes[exitIndex]], nextIndex = indexes[exitIndex + 1];
    const next = records[nextIndex];
    const gap = BigInt(next.monotonicAfterNs) - BigInt(previous.monotonicNs);
    shiftSuffix(records, nextIndex, 1_000_000_001n - gap);
  });
  reject(records => {
    const retirement = records.findIndex(record => record.kind === 'registry-retire');
    const indexes = records.flatMap((record, index) => index < retirement && record.kind === 'sample' ? [index] : []);
    const exitIndex = indexes.findIndex(index => records[index].process === null);
    const exit = records[indexes[exitIndex]];
    const quietIndex = indexes.find(index => index > indexes[exitIndex] &&
      BigInt(records[index].monotonicNs) - BigInt(exit.monotonicAfterNs) >= LINUX_SUCCESSOR_EVIDENCE_LIMITS.quietNs &&
      BigInt(records[index].boottimeNs) - BigInt(exit.boottimeNs) >= LINUX_SUCCESSOR_EVIDENCE_LIMITS.quietNs);
    assert.ok(quietIndex !== undefined);
    const elapsed = BigInt(records[quietIndex].monotonicNs) - BigInt(exit.monotonicAfterNs);
    const shrink = elapsed - LINUX_SUCCESSOR_EVIDENCE_LIMITS.quietNs + 1n;
    assert.ok(shrink > 0n && shrink <= LINUX_SUCCESSOR_EVIDENCE_LIMITS.clockBracketNs);
    exit.monotonicAfterNs = String(BigInt(exit.monotonicAfterNs) + shrink);
  });
  assert.throws(() => verify(build(records => {
    const exit = records.find(record => record.kind === 'sample' && record.process === null);
    exit.monotonicAfterNs = String(BigInt(exit.monotonicAfterNs) + 1n);
  }, { exitDelay: LINUX_SUCCESSOR_EVIDENCE_LIMITS.stopNs })), invalid);
});
