import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import test from 'node:test';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '../../shared/strict-json.js';
import { firstInstallReportFixture } from '../../native-control/test-fixtures/successor-floor.mjs';
import { buildSuccessorEvidence } from '../test-fixtures/linux-successor-evidence.mjs';
import { successorJournalFloorInput } from '../test-fixtures/linux-successor-journal.mjs';
import { inspectLinuxSuccessorJournal } from '../linux-successor-journal.mjs';
import {
  collectLinuxSuccessorAnchor, runLinuxSuccessorAnchor,
} from '../collect-linux-successor-anchor.mjs';

const LINUX_UID1000 = process.platform === 'linux' && process.arch === 'x64' &&
  process.getuid?.() === 1000 && process.geteuid?.() === 1000;
const SNAPSHOT_LIMITS = { maxBytes: 64 * 1024 * 1024, maxDepth: 64, maxNodes: 2_000_000 };
const RECORD_LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxNodes: 200000 };
const hash = value => canonicalJsonHash(value, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
const invalid = { message: 'LINUX_SUCCESSOR_ANCHOR_INVALID' };

function observedInput(snapshot, candidate, startupWitness) {
  const journal = successorJournalFloorInput(snapshot, candidate, 'reserve');
  const evidence = buildSuccessorEvidence(journal.documentBytes);
  const [sample, excerpt] = evidence.records;
  const monotonicNs = String(BigInt(excerpt.monotonicAfterNs) + 1n);
  const monotonicAdvance = BigInt(monotonicNs) - BigInt(excerpt.monotonicNs);
  return {
    expected: {
      machineId: 'b'.repeat(32),
      bootId: snapshot.bootId,
      collectorSha256: snapshot.actor.codeSha256,
      startupWitnessSha256: canonicalJsonHash(startupWitness, RECORD_LIMITS),
    },
    snapshotBytes: canonicalJsonBytes(snapshot, SNAPSHOT_LIMITS),
    startupWitnessBytes: canonicalJsonBytes(startupWitness, RECORD_LIMITS),
    sampleBytes: canonicalJsonBytes(sample, RECORD_LIMITS),
    excerptBytes: canonicalJsonBytes(excerpt, RECORD_LIMITS),
    g1Clock: {
      monotonicNs,
      boottimeNs: String(BigInt(excerpt.boottimeNs) + monotonicAdvance),
      monotonicAfterNs: monotonicNs,
    },
  };
}

for (const createEnablementDirectory of [false, true]) {
  const expectedCount = createEnablementDirectory ? 38 : 35;
  test(`assembles the complete ${expectedCount}-entry G1 anchor, initial journal, pins and first g1 marker`, async t => {
    const fixture = await firstInstallReportFixture(t, { createEnablementDirectory });
    const snapshot = fixture.documents['protected-running.json'].before;
    assert.equal(snapshot.journalEntries.length, expectedCount);
    const input = observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']);
    const result = collectLinuxSuccessorAnchor(input);

    const document = parseCanonicalJsonBytes(result.documentBytes, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
    const pins = parseCanonicalJsonBytes(result.retainedBytes, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
    const anchor = parseCanonicalJsonBytes(result.anchorBytes, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
    const g1 = parseCanonicalJsonBytes(result.g1RecordBytes, RECORD_LIMITS);

    assert.equal(anchor.machine, input.expected.machineId);
    assert.equal(anchor.boot, snapshot.bootId);
    assert.equal(anchor.collector, snapshot.actor.codeSha256);
    assert.equal(anchor.snapshot.journalEntries.length, expectedCount);
    assert.equal(g1.daemon.pid, 42001);
    assert.equal(g1.daemon.startTicks, '123456');
    assert.equal(g1.daemon.invocationId, sampleFrom(input).manager.InvocationID);
    assert.equal(document.entries.length, 0);
    assert.equal(document.head.headFingerprint, snapshot.records.journalHead.value.headFingerprint);
    assert.deepEqual(pins, {
      anchorFingerprint: hash(anchor),
      headFingerprint: document.head.headFingerprint,
      pendingFingerprint: null,
    });
    assert.equal(g1.kind, 'g1');
    assert.equal(g1.index, 2);
    assert.equal(g1.monotonicNs, input.g1Clock.monotonicNs);
    assert.equal(g1.boottimeNs, input.g1Clock.boottimeNs);
    assert.equal(g1.monotonicAfterNs, input.g1Clock.monotonicAfterNs);
    assert.equal(g1.previous, g1.fenceHeadSha256);
    assert.equal(g1.anchorFingerprint, pins.anchorFingerprint);
    assert.equal(result.proposedG1RecordSha256, canonicalJsonHash(g1, RECORD_LIMITS));

    const inspected = inspectLinuxSuccessorJournal(result.documentBytes, result.retainedBytes);
    assert.equal(inspected.pending, false);
    assert.equal(inspected.generation, 1);
    assert.equal(inspected.floor, 15);
    assert.equal(result.externalLimits.serviceControlWrites, 0);
    assert.equal(result.externalLimits.guestReadPerformed, false);
    assert.equal(result.externalLimits.independentPinRetentionRequired, true);
  });
}

function sampleFrom(input) {
  return parseCanonicalJsonBytes(input.sampleBytes, RECORD_LIMITS);
}

test('rejects independently expected boot/collector mismatches and incomplete G1 snapshots', async t => {
  const fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const input = observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']);

  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    expected: { ...input.expected, bootId: 'ffffffff-ffff-ffff-ffff-ffffffffffff' },
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    expected: { ...input.expected, collectorSha256: 'f'.repeat(64) },
  }), invalid);
  const startupWitness = parseCanonicalJsonBytes(input.startupWitnessBytes, RECORD_LIMITS);
  const substituted = structuredClone(startupWitness);
  substituted.preEnableJournalEvidence.journalRecords[0].cursor = 'substituted';
  substituted.preEnableWitness.journalEvidenceFingerprint = hash(substituted.preEnableJournalEvidence);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input, startupWitnessBytes: canonicalJsonBytes(substituted, RECORD_LIMITS),
  }), invalid);
  // Even an independently pinned file can contain inconsistent evidence.
  for (const change of [
    w => { w.preEnableWitness.peer.pid++; },
    w => { w.preEnableWitness.daemon.startTime = '2'; },
    w => { w.preEnableWitness.clientSocket.inode = '111'; },
    w => { w.preEnableWitness.peerSocket.fds = [999]; },
    w => { w.preEnableWitness.events.pongAtNs = w.preEnableWitness.events.pingAtNs; },
    w => { w.preEnableJournalEvidence.journalRecords.unshift({ ...w.journalEvidence.journalRecords[0], cursor: 'inserted' }); },
    w => { w.preEnableJournalEvidence.journalRecords.push({ ...w.journalEvidence.journalRecords[0], cursor: 'other', pid: 1 }); },
    w => { w.preEnableJournalEvidence.journalRecords.push({ ...w.journalEvidence.journalRecords[0] }); },
    w => { w.preEnableJournalEvidence.originalBoundary.bootId = 'linux:ffffffff-ffff-ffff-ffff-ffffffffffff'; },
  ]) {
    const changed = structuredClone(startupWitness);
    change(changed);
    changed.preEnableWitness.originalBoundaryFingerprint = hash(changed.preEnableJournalEvidence.originalBoundary);
    changed.preEnableWitness.journalEvidenceFingerprint = hash(changed.preEnableJournalEvidence);
    assert.throws(() => collectLinuxSuccessorAnchor({
      ...input, expected: { ...input.expected, startupWitnessSha256: hash(changed) },
      startupWitnessBytes: canonicalJsonBytes(changed, RECORD_LIMITS),
    }), invalid);
  }
  for (const name of ['journalEvidence', 'preEnableJournalEvidence', 'applicationWitness', 'preEnableWitness']) {
    const altered = structuredClone(startupWitness);
    if (name.endsWith('Evidence')) altered[name].journalRecords[0].cursor = 'replaced';
    else altered[name].journalEvidenceFingerprint = '0'.repeat(64);
    assert.throws(() => collectLinuxSuccessorAnchor({
      ...input, expected: { ...input.expected, startupWitnessSha256: hash(altered) },
      startupWitnessBytes: canonicalJsonBytes(altered, RECORD_LIMITS),
    }), invalid);
  }
  startupWitness.trial.invocationId = 'd'.repeat(32);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    startupWitnessBytes: canonicalJsonBytes(startupWitness, RECORD_LIMITS),
  }), invalid);

  const incomplete = structuredClone(snapshot);
  incomplete.journalEntries.pop();
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    snapshotBytes: canonicalJsonBytes(incomplete, SNAPSHOT_LIMITS),
  }), invalid);
});

test('rejects sample/excerpt reordering, broken chain links, physical drift and unobserved marker time', async t => {
  const fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const input = observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']);
  const sample = parseCanonicalJsonBytes(input.sampleBytes, RECORD_LIMITS);
  const excerpt = parseCanonicalJsonBytes(input.excerptBytes, RECORD_LIMITS);

  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    sampleBytes: canonicalJsonBytes({ ...sample, index: 1 }, RECORD_LIMITS),
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    excerptBytes: canonicalJsonBytes({ ...excerpt, previous: '0'.repeat(64) }, RECORD_LIMITS),
  }), invalid);

  for (const mutate of [
    s => { s.objects.template.sha256 = 'a'.repeat(64); },
    s => { s.process.pid++; s.manager.MainPID = s.manager.ExecMainPID = String(s.process.pid); },
    s => { s.process.startTicks = '123457'; },
    s => { s.objects.dropin.sha256 = '9'.repeat(64); },
    s => { s.manager.InvocationID = 'd'.repeat(32); },
  ]) {
    const changed = structuredClone(sample);
    mutate(changed);
    assert.throws(() => collectLinuxSuccessorAnchor({
      ...input, sampleBytes: canonicalJsonBytes(changed, RECORD_LIMITS),
      excerptBytes: canonicalJsonBytes({ ...excerpt, previous: canonicalJsonHash(changed, RECORD_LIMITS) }, RECORD_LIMITS),
    }), invalid);
  }
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { ...input.g1Clock, boottimeNs: '1' },
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { monotonicNs: '1', boottimeNs: '1', monotonicAfterNs: '1' },
  }), invalid);
  const tooEarly = String(BigInt(excerpt.monotonicAfterNs) - 1n);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { monotonicNs: tooEarly, boottimeNs: input.g1Clock.boottimeNs,
      monotonicAfterNs: tooEarly },
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { monotonicNs: input.g1Clock.monotonicNs, boottimeNs: input.g1Clock.boottimeNs },
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { ...input.g1Clock, monotonicAfterNs: String(BigInt(input.g1Clock.monotonicNs) - 1n) },
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { ...input.g1Clock, monotonicAfterNs: String(BigInt(input.g1Clock.monotonicNs) + 10_001n) },
  }), invalid);
  const maxBracket = collectLinuxSuccessorAnchor({
    ...input,
    g1Clock: { ...input.g1Clock, monotonicAfterNs: String(BigInt(input.g1Clock.monotonicNs) + 10_000n) },
  });
  assert.equal(parseCanonicalJsonBytes(maxBracket.g1RecordBytes, RECORD_LIMITS).monotonicAfterNs,
    String(BigInt(input.g1Clock.monotonicNs) + 10_000n));
  const laterSnapshot = parseCanonicalJsonBytes(input.snapshotBytes, SNAPSHOT_LIMITS);
  laterSnapshot.atBootNs = String(BigInt(input.g1Clock.boottimeNs) + 1n);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    snapshotBytes: canonicalJsonBytes(laterSnapshot, SNAPSHOT_LIMITS),
  }), invalid);
});

test('rejects shared backing stores and proxies before copying canonical input buffers', async t => {
  const fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const input = observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']);
  const shared = new SharedArrayBuffer(input.snapshotBytes.length);
  let accessed = false;
  Object.defineProperty(input.snapshotBytes, 'valueOf', { get() { accessed = true; throw new Error('unexpected'); } });
  assert.equal(collectLinuxSuccessorAnchor(input).assurance, 'offline-consistency-only');
  assert.equal(accessed, false);
  new Uint8Array(shared).set(input.snapshotBytes);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    snapshotBytes: Buffer.from(shared),
  }), invalid);
  assert.throws(() => collectLinuxSuccessorAnchor({
    ...input,
    snapshotBytes: new Proxy(input.snapshotBytes, {}),
  }), invalid);
});

test('checks intrinsic byte length against the snapshot cap before making an owned copy', async t => {
  const oversized = Buffer.alloc(64 * 1024 * 1024 + 1);
  let copiedOversized = false;
  const originalFrom = Buffer.from;
  Buffer.from = function from(value, ...args) {
    if (value === oversized) copiedOversized = true;
    return originalFrom.call(Buffer, value, ...args);
  };
  try {
    assert.throws(() => collectLinuxSuccessorAnchor({
      expected: { machineId: 'b'.repeat(32), bootId: '01234567-89ab-cdef-0123-456789abcdef',
        collectorSha256: 'c'.repeat(64), startupWitnessSha256: 'e'.repeat(64) },
      snapshotBytes: oversized,
      startupWitnessBytes: Buffer.from('{}'),
      sampleBytes: Buffer.from('{}'),
      excerptBytes: Buffer.from('{}'),
      g1Clock: { monotonicNs: '1', boottimeNs: '1', monotonicAfterNs: '1' },
    }), invalid);
  } finally {
    Buffer.from = originalFrom;
  }
  assert.equal(copiedOversized, false);
});

test('requires the G1 monotonic-after option on the command line', async () => {
  await assert.rejects(runLinuxSuccessorAnchor([
    '--snapshot', 'snapshot.json',
    '--sample', 'sample.json',
    '--excerpt', 'excerpt.json',
    '--startup-witness', 'startup-witness.json',
    '--startup-witness-sha256', 'e'.repeat(64),
    '--machine-id', 'b'.repeat(32),
    '--boot-id', '01234567-89ab-cdef-0123-456789abcdef',
    '--collector-sha256', 'c'.repeat(64),
    '--g1-monotonic-ns', '1',
    '--g1-boottime-ns', '1',
  ]), { message: 'LINUX_SUCCESSOR_ANCHOR_USAGE' });
});

test('pins remain an independently supplied contract, not a value the journal reader repairs', async t => {
  const fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const result = collectLinuxSuccessorAnchor(observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']));
  const pins = parseCanonicalJsonBytes(result.retainedBytes, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
  const changed = canonicalJsonBytes({ ...pins, headFingerprint: 'f'.repeat(64) }, { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
  assert.throws(() => inspectLinuxSuccessorJournal(result.documentBytes, changed), /LINUX_SUCCESSOR_JOURNAL_INVALID/);
});

test('Linux UID-1000 command reads private inputs and returns one canonical byte bundle on stdout', {
  skip: LINUX_UID1000 ? false : 'requires Linux x64 UID 1000 for the command boundary',
}, async t => {
  const fixture = await firstInstallReportFixture(t);
  const snapshot = fixture.documents['protected-running.json'].before;
  const input = observedInput(snapshot, fixture.candidate, fixture.documents['startup-witness.json']);
  const root = await mkdtemp(join(tmpdir(), 'gjc-successor-anchor-command-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const files = {
    snapshot: join(root, 'snapshot.json'),
    startupWitness: join(root, 'startup-witness.json'),
    sample: join(root, 'sample.json'),
    excerpt: join(root, 'excerpt.json'),
  };
  await writeFile(files.snapshot, input.snapshotBytes, { flag: 'wx', mode: 0o600 });
  await writeFile(files.startupWitness, input.startupWitnessBytes, { flag: 'wx', mode: 0o600 });
  await writeFile(files.sample, input.sampleBytes, { flag: 'wx', mode: 0o600 });
  await writeFile(files.excerpt, input.excerptBytes, { flag: 'wx', mode: 0o600 });
  const outputBytes = await runLinuxSuccessorAnchor([
    '--snapshot', files.snapshot,
    '--sample', files.sample,
    '--excerpt', files.excerpt,
    '--startup-witness', files.startupWitness,
    '--startup-witness-sha256', input.expected.startupWitnessSha256,
    '--machine-id', input.expected.machineId,
    '--boot-id', input.expected.bootId,
    '--collector-sha256', input.expected.collectorSha256,
    '--g1-monotonic-ns', input.g1Clock.monotonicNs,
    '--g1-boottime-ns', input.g1Clock.boottimeNs,
    '--g1-monotonic-after-ns', input.g1Clock.monotonicAfterNs,
  ]);
  const bundle = parseCanonicalJsonBytes(outputBytes, { maxBytes: 80 << 20, maxDepth: 64, maxNodes: 2_000_000 });

  assert.equal(bundle.serviceControlWrites, 0);
  assert.deepEqual(Object.keys(bundle.artifacts).sort(), ['anchor', 'document', 'g1', 'retained']);
  const expected = collectLinuxSuccessorAnchor(input);
  assert.deepEqual(Buffer.from(bundle.artifacts.g1.bytesBase64, 'base64'), expected.g1RecordBytes);
  assert.deepEqual(Buffer.from(bundle.artifacts.document.bytesBase64, 'base64'), expected.documentBytes);
  assert.deepEqual(Buffer.from(bundle.artifacts.retained.bytesBase64, 'base64'), expected.retainedBytes);
  assert.deepEqual(canonicalJsonBytes(bundle, { maxBytes: 80 << 20, maxDepth: 64, maxNodes: 2_000_000 }), outputBytes);
});
