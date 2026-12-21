import assert from 'node:assert/strict';
import test from 'node:test';
import {
  LINUX_SUCCESSOR_EVIDENCE_LIMITS, LINUX_SUCCESSOR_EVIDENCE_NOT_SHOWN,
  linuxSuccessorEvidenceDigest, verifyLinuxSuccessorEvidence,
} from '../linux-successor-evidence.mjs';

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
