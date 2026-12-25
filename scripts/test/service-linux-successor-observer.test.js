import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createLinuxSuccessorObserver, LINUX_SUCCESSOR_OBSERVER_LIMITS, settleLinuxSuccessorSample,
} from '../service-linux-successor-observer.mjs';
import { linuxSuccessorEvidenceDigest } from '../linux-successor-evidence.mjs';
import { LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT as UNIT } from '../linux-successor-journal-range.mjs';

const CODE = 'LINUX_SUCCESSOR_OBSERVER_REFUSED';
const BOOT = 'a1b2c3d4-0102-0304-0506-0708090a0b0c';
const BOOT32 = BOOT.replaceAll('-', '');
const DOMAIN = '0123456789abcdef0123456789abcdef';
const ZERO = '0'.repeat(64);
const CURSOR = sequence => `s=${DOMAIN};i=${BigInt(sequence).toString(16)};b=${BOOT32};m=1;t=2;x=3`;

function manager(overrides = {}) {
  return {
    ActiveState: 'active', ControlGroup: `/system.slice/${UNIT}`, ExecMainCode: '0', ExecMainPID: '4242',
    ExecMainStartTimestampMonotonic: '123456', ExecMainStatus: '0', InvocationID: 'a'.repeat(32),
    LoadState: 'loaded', MainPID: '4242', NRestarts: '0', NeedDaemonReload: 'no', Restart: 'no',
    Result: 'success', SubState: 'running', UnitFileState: 'enabled',
    ...overrides,
  };
}

function facts(label) {
  return { dev: '2049', ino: '1001', mode: '33188', uid: '0', sha256: label.repeat(64) };
}

function sample(overrides = {}) {
  return {
    manager: manager(), managerLogLevel: 'info', unitLogLevelMax: '-1',
    process: { pid: 4242, startTicks: '90001' }, cgroupExists: true,
    objects: { dropin: facts('a'), enablementLink: facts('b'), template: facts('c') },
    ...overrides,
  };
}

function journalRow(sequence) {
  return {
    MESSAGE: 'Started GJC successor service.', PRIORITY: '6', UNIT, _BOOT_ID: BOOT32, _PID: '1',
    __CURSOR: CURSOR(sequence), __MONOTONIC_TIMESTAMP: '1', __SEQNUM: String(sequence), __SEQNUM_ID: DOMAIN,
  };
}

function journalRange(fromCursor, overrides = {}) {
  return {
    fromCursor, toCursor: CURSOR(11),
    range: { seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '11', count: 1, lossNotices: 0 },
    records: [journalRow(11)],
    ...overrides,
  };
}

function source(overrides = {}) {
  let clock = 0n;
  return {
    readBootId: () => BOOT,
    readSampler: pid => ({ pid, startTicks: '12345' }),
    readCursor: () => CURSOR(10),
    readClocks: () => {
      clock += 10n;
      return { monotonicNs: String(1000n + clock), boottimeNs: String(2000n + clock),
        monotonicAfterNs: String(1000n + clock) };
    },
    readSample: () => sample(),
    readJournalRange: fromCursor => journalRange(fromCursor),
    ...overrides,
  };
}

function appendStore({ mutateReceipt = null } = {}) {
  let head = ZERO;
  const records = [];
  return {
    records,
    get head() { return head; },
    async append(record, expected) {
      assert.equal(expected.previousHeadSha256, head);
      const previousHeadSha256 = head;
      const proposed = linuxSuccessorEvidenceDigest(record);
      assert.equal(expected.proposedHeadSha256, proposed);
      records.push(record);
      head = proposed;
      const receipt = { previousHeadSha256, headSha256: head, durable: true };
      mutateReceipt?.(receipt);
      return receipt;
    },
  };
}

test('captures pre-G1 scope, appends sample then complete unfiltered excerpt, and extends the same chain', async () => {
  const store = appendStore();
  const observer = createLinuxSuccessorObserver({ append: store.append, source: source() });

  assert.equal(observer.bootId, BOOT);
  assert.equal(observer.initialCursor, CURSOR(10));
  assert.deepEqual(observer.sampler, { pid: process.pid, startTicks: '12345' });
  assert.equal(observer.headSha256, ZERO);
  const fence = await observer.sampleFence();

  assert.deepEqual(store.records.map(record => record.kind), ['sample', 'excerpt']);
  assert.equal(store.records[0].index, 0);
  assert.equal(store.records[0].previous, ZERO);
  assert.equal(store.records[1].index, 1);
  assert.equal(store.records[1].previous, linuxSuccessorEvidenceDigest(store.records[0]));
  assert.equal(fence.sample.monotonicNs, '1010');
  assert.equal(fence.sample.boottimeNs, '2010');
  assert.equal(fence.excerpt.monotonicNs, '1020');
  assert.equal(fence.excerpt.boottimeNs, '2020');
  assert.equal(fence.excerpt.fromCursor, CURSOR(10));
  assert.equal(fence.excerpt.toCursor, CURSOR(11));
  assert.equal(fence.excerpt.range.lossNotices, 0);
  assert.equal(observer.headSha256, fence.headSha256);

  const clock = observer.observeClocks();
  const previous = observer.headSha256;
  const marker = {
    schemaVersion: 1, profile: 'linux-daemon-successor-sampled-v1', index: 2, previous,
    kind: 'g1', bootId: BOOT, sampler: observer.sampler,
    ...clock,
    anchorFingerprint: 'd'.repeat(64), physicalFingerprint: 'e'.repeat(64), fenceHeadSha256: previous,
    daemon: {
      unit: UNIT, invocationId: 'a'.repeat(32), pid: 4242, startTicks: '90001', cgroup: `/system.slice/${UNIT}`,
    },
  };
  await observer.appendPreparedRecord(marker, clock);
  assert.deepEqual(store.records.map(record => record.kind), ['sample', 'excerpt', 'g1']);
  assert.equal(observer.headSha256, store.head);
  assert.equal(observer.failed, false);
});

test('only the fixed handover controller can contribute PID 1 rows alongside the daemon', async () => {
  const predecessorUnit = 'gjc-successor-controller-r2-1.service';
  const capture = unit => createLinuxSuccessorObserver({
    predecessorUnit, append: appendStore().append,
    source: source({ readJournalRange(fromCursor, bootId, controllers) {
      assert.deepEqual(controllers, [predecessorUnit]);
      assert.equal(bootId, BOOT);
      return journalRange(fromCursor, { records: [{ ...journalRow(11), UNIT: unit }] });
    } }),
  });
  const fence = await capture(predecessorUnit).sampleFence();
  assert.equal(fence.excerpt.records[0].UNIT, predecessorUnit);
  await assert.rejects(capture('gjc-successor-controller-other.service').sampleFence(), { code: CODE });
  assert.throws(() => createLinuxSuccessorObserver({ predecessorUnit: 'other.service',
    append: appendStore().append, source: source() }), { code: CODE });
});

test('journal loss after a committed sample refuses the incomplete fence and forbids retry', async () => {
  const store = appendStore();
  const observer = createLinuxSuccessorObserver({
    append: store.append,
    source: source({ readJournalRange: fromCursor => journalRange(fromCursor, {
      range: { seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '11', count: 1, lossNotices: 1 },
    }) }),
  });

  await assert.rejects(observer.sampleFence(), { code: CODE });
  assert.deepEqual(store.records.map(record => record.kind), ['sample']);
  assert.equal(observer.failed, true);
  await assert.rejects(observer.sampleFence(), { code: CODE });
  assert.equal(store.records.length, 1);
});

test('missing physical facts and manager/process disagreement fail before sample append', async t => {
  const missing = appendStore();
  const missingObserver = createLinuxSuccessorObserver({
    append: missing.append,
    source: source({ readSample: () => {
      const value = sample();
      delete value.objects.template;
      return value;
    } }),
  });
  await t.test('missing template fact', async () => {
    await assert.rejects(missingObserver.sampleFence(), { code: CODE });
    assert.equal(missing.records.length, 0);
    assert.equal(missingObserver.failed, true);
  });

  const mismatch = appendStore();
  const mismatchObserver = createLinuxSuccessorObserver({
    append: mismatch.append,
    source: source({ readSample: () => sample({ manager: manager({ MainPID: '4243' }) }) }),
  });
  await t.test('manager PID does not match sampled process', async () => {
    await assert.rejects(mismatchObserver.sampleFence(), { code: CODE });
    assert.equal(mismatch.records.length, 0);
    assert.equal(mismatchObserver.failed, true);
  });
});

const terminating = { ActiveState: 'deactivating', SubState: 'stop-sigterm' };

async function announcedStop(later) {
  const store = appendStore();
  const samples = [sample(), later];
  const observer = createLinuxSuccessorObserver({ append: store.append,
    source: source({ readSample: () => samples.shift(), readJournalRange: fromCursor => ({ fromCursor, toCursor: fromCursor,
      range: { seqnumId: DOMAIN, firstSeqnum: '11', lastSeqnum: '10', count: 0, lossNotices: 0 }, records: [] }) }) });
  await observer.sampleFence();
  const clock = observer.observeClocks();
  await observer.appendPreparedRecord({ schemaVersion: 1, profile: 'linux-daemon-successor-sampled-v1', index: 2,
    previous: observer.headSha256, kind: 'registry-stop', bootId: BOOT, sampler: observer.sampler, ...clock,
    request: {}, response: {} }, clock);
  return observer.sampleFence();
}

test('a stopping process is alive only after its own announced stop', async () => {
  const fence = await announcedStop(sample({ manager: manager(terminating) }));
  assert.equal(fence.sample.manager.SubState, 'stop-sigterm');
  // Same state for a replaced process, or for the kill phase, is refused.
  await assert.rejects(announcedStop(sample({ manager: manager(terminating), process: { pid: 4242, startTicks: '90002' } })),
    { code: CODE });
  await assert.rejects(announcedStop(sample({ manager: manager({ ...terminating, InvocationID: 'b'.repeat(32) }) })), { code: CODE });
  await assert.rejects(announcedStop(sample({ manager: manager({ ...terminating, SubState: 'stop-sigkill' }) })), { code: CODE });
  const unannounced = createLinuxSuccessorObserver({ append: appendStore().append,
    source: source({ readSample: () => sample({ manager: manager(terminating) }) }) });
  await assert.rejects(unannounced.sampleFence(), { code: CODE });
});

test('the excerpt is bounded by the clock of its own sample', async () => {
  const bounds = [];
  const observer = createLinuxSuccessorObserver({ append: appendStore().append,
    source: source({ readJournalRange(fromCursor, _boot, _units, notAfterNs) {
      bounds.push(notAfterNs);
      return journalRange(fromCursor, { records: [{ ...journalRow(11), __MONOTONIC_TIMESTAMP: '3' }] });
    } }) });
  await assert.rejects(observer.sampleFence(), { code: CODE });
  assert.deepEqual(bounds, ['1010']);
});

test('cursor mismatch and a non-durable append receipt stop the chain without a retry', async t => {
  const cursorStore = appendStore();
  const cursorObserver = createLinuxSuccessorObserver({
    append: cursorStore.append,
    source: source({ readJournalRange: fromCursor => journalRange(fromCursor, { fromCursor: CURSOR(9) }) }),
  });
  await assert.rejects(cursorObserver.sampleFence(), { code: CODE });
  assert.deepEqual(cursorStore.records.map(record => record.kind), ['sample']);
  assert.equal(cursorObserver.failed, true);

  const nondurable = appendStore({ mutateReceipt(receipt) { receipt.durable = false; } });
  const nondurableObserver = createLinuxSuccessorObserver({ append: nondurable.append, source: source() });
  await assert.rejects(nondurableObserver.sampleFence(), { code: CODE });
  assert.deepEqual(nondurable.records.map(record => record.kind), ['sample']);
  assert.equal(nondurableObserver.failed, true);
});

test('refuses a boot change after pre-G1 cursor capture', async () => {
  let bootReads = 0;
  const store = appendStore();
  const observer = createLinuxSuccessorObserver({
    append: store.append,
    source: source({ readBootId: () => (++bootReads === 1 ? BOOT : 'ffffffff-ffff-ffff-ffff-ffffffffffff') }),
  });
  await assert.rejects(observer.sampleFence(), { code: CODE });
  assert.equal(store.records.length, 0);
  assert.equal(observer.failed, true);
});

test('a mixed read is repeated only until the settle limit and an error is never repeated', () => {
  const settled = sample();
  const reads = [null, null, settled];
  assert.equal(settleLinuxSuccessorSample(() => reads.shift(), () => 0), settled);
  assert.equal(reads.length, 0);

  let now = 0;
  let count = 0;
  assert.throws(() => settleLinuxSuccessorSample(() => { count += 1; now += 400; return null; }, () => now), { code: CODE });
  assert.equal(count, 3);

  count = 0;
  assert.throws(() => settleLinuxSuccessorSample(() => { count += 1; throw new Error('read'); }, () => 0), /read/);
  assert.equal(count, 1);
});

test('exports bounded fixed observation limits without claiming a guest was contacted', () => {
  assert.deepEqual(LINUX_SUCCESSOR_OBSERVER_LIMITS, {
    commandTimeoutMs: 5000, settleMs: 1000, managerOutputBytes: 64 * 1024, recordBytes: 1 << 20, objectBytes: 1 << 20,
  });
});
