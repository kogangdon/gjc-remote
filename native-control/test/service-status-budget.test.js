import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { createStatusOperationBudget } from '../src/service-status-budget.js';
import { readBoundedStdin } from '../src/service-entrypoint-runtime.js';

const MAX_NS = (1n << 64n) - 1n;

for (const deadlineNs of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '1']) {
  test(`budget rejects invalid absolute deadline ${String(deadlineNs)} before clock access`, () => {
    let reads = 0;
    assert.throws(() => createStatusOperationBudget({ clock: () => { reads += 1; return 0n; }, deadlineNs }), TypeError);
    assert.equal(reads, 0);
  });
}

test('deadline 1n is constructor-valid but a positive clock immediately reaches DEADLINE', () => {
  const budget = createStatusOperationBudget({ clock: () => 1n, deadlineNs: 1n });
  assert.equal(budget.signal.reason.reason, 'DEADLINE');
  assert.equal(budget.checkpoint().remainingNs, 0n);
  budget.seal();
});

for (const deadlineNs of [2n, MAX_NS]) {
  test(`budget admits inclusive absolute deadline bound ${deadlineNs}`, () => {
    const budget = createStatusOperationBudget({ clock: () => 1n, deadlineNs });
    const state = budget.checkpoint();
    assert.equal(state.admitted, true);
    assert.equal(state.remainingNs, deadlineNs - 1n);
    budget.seal();
  });
}

test('budget requires an explicit qualified clock instead of a JS-clock fallback', () => {
  assert.throws(() => createStatusOperationBudget({ deadlineNs: 1n }), TypeError);
});

for (const sample of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '1']) {
  test(`invalid clock sample ${String(sample)} revokes admission`, () => {
    const budget = createStatusOperationBudget({ clock: () => sample, deadlineNs: MAX_NS });
    assert.equal(budget.signal.aborted, true);
    assert.equal(budget.signal.reason.reason, 'CLOCK_FAILED');
    assert.equal(budget.checkpoint().admitted, false);
    assert.equal(budget.checkpoint().observedNs, null);
  });
}

test('clock exceptions remain private and fail closed', () => {
  const budget = createStatusOperationBudget({ clock: () => { throw new Error('private clock detail'); }, deadlineNs: 10n });
  assert.deepEqual(budget.signal.reason, { reason: 'CLOCK_FAILED', observedNs: null });
  assert.equal(String(budget.signal.reason).includes('private'), false);
});

test('BigInt nanoseconds retain precision above the JS safe-integer boundary', () => {
  let now = (1n << 53n) + 123n;
  const deadlineNs = now + 3n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs });
  assert.equal(budget.checkpoint().remainingNs, 3n);
  now += 2n;
  assert.equal(budget.checkpoint().remainingNs, 1n);
  now += 1n;
  assert.equal(budget.checkpoint().admitted, false);
  assert.equal(budget.signal.reason.reason, 'DEADLINE');
});

for (const now of [10n, 11n]) {
  test(`already expired absolute deadline refuses immediately at ${now}`, () => {
    const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: 10n });
    assert.equal(budget.signal.aborted, true);
    assert.equal(budget.signal.reason.reason, 'DEADLINE');
    assert.equal(budget.checkpoint().remainingNs, 0n);
  });
}

test('monotonic regression is sticky and cannot be repaired by a later clock sample', () => {
  let now = 10n;
  let reads = 0;
  const budget = createStatusOperationBudget({ clock: () => { reads += 1; return now; }, deadlineNs: 100n });
  now = 9n;
  assert.equal(budget.checkpoint().stop.reason, 'CLOCK_FAILED');
  const stoppedReads = reads;
  now = 20n;
  assert.equal(budget.checkpoint().admitted, false);
  assert.equal(reads, stoppedReads);
});

test('first STOP wins without waiting for a new clock call', () => {
  let reads = 0;
  const budget = createStatusOperationBudget({ clock: () => { reads += 1; return 1n; }, deadlineNs: 100n });
  const before = reads;
  const first = budget.stop('SIGINT');
  assert.strictEqual(budget.stop('SIGTERM'), first);
  assert.strictEqual(budget.stop('PROTOCOL'), first);
  assert.strictEqual(budget.signal.reason, first);
  assert.equal(reads, before);
  assert.equal(budget.checkpoint().admitted, false);
  assert.ok(Object.isFrozen(first));
});

test('an early timer wakeup cannot restart the absolute operation budget', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 1n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: 10n });
  now = 2n;
  t.mock.timers.tick(1);
  assert.equal(budget.signal.aborted, false);
  assert.equal(budget.checkpoint().deadlineNs, 10n);
  now = 10n;
  t.mock.timers.tick(1);
  assert.equal(budget.signal.reason.reason, 'DEADLINE');
});

test('long deadlines use bounded timer chunks without numeric overflow', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 1n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: MAX_NS });
  t.mock.timers.tick(2_147_483_646);
  assert.equal(budget.signal.aborted, false);
  now = MAX_NS;
  t.mock.timers.tick(1);
  assert.equal(budget.signal.reason.reason, 'DEADLINE');
  assert.equal(budget.checkpoint().deadlineNs, MAX_NS);
});

test('a checkpoint observes expiry even if the JS timer has not run', () => {
  let now = 1n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: 100n });
  now = 100n;
  assert.equal(budget.checkpoint().admitted, false);
  assert.equal(budget.signal.reason.reason, 'DEADLINE');
});

test('work seal cancels only the owned timer and ignores late computation STOP', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let reads = 0;
  const budget = createStatusOperationBudget({ clock: () => { reads += 1; return 1n; }, deadlineNs: 10n });
  let unrelatedTimer = false;
  setTimeout(() => { unrelatedTimer = true; }, 1);
  const sealed = budget.seal();
  const before = reads;
  assert.equal(sealed.sealed, true);
  assert.equal(sealed.admitted, false);
  assert.equal(budget.stop('SIGTERM'), null);
  t.mock.timers.tick(100);
  assert.equal(budget.signal.aborted, false);
  assert.equal(reads, before);
  assert.equal(unrelatedTimer, true);
});

test('seal cannot erase an already-observed deadline', () => {
  let now = 1n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: 10n });
  now = 10n;
  assert.equal(budget.seal().stop.reason, 'DEADLINE');
  assert.equal(budget.signal.aborted, true);
});

test('deadline cancellation releases silent input listeners, not the borrowed input', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 1n;
  const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: 10n });
  const stdin = new PassThrough();
  const pending = readBoundedStdin(stdin, 8, budget.signal);
  now = 10n;
  t.mock.timers.tick(1);
  await assert.rejects(pending, { code: 'SERVICE_ABORTED' });
  assert.equal(stdin.destroyed, false);
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stdin.listenerCount(event), 0);
  stdin.destroy();
});

test('final observation requires a work seal even after STOP and never reads on rejection', () => {
  let reads = 0;
  const budget = createStatusOperationBudget({ clock: () => { reads += 1; return 1n; }, deadlineNs: MAX_NS });
  const before = reads;
  assert.throws(() => budget.observeFinalClock(), TypeError);
  budget.stop('SIGINT');
  assert.throws(() => budget.observeFinalClock(), TypeError);
  assert.equal(reads, before);
  budget.seal();
});

for (const finalNs of [10n, 100n, MAX_NS]) {
  test(`one fresh cached frozen final observation at ${finalNs} never changes sealed work`, (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let now = 10n, reads = 0;
    const budget = createStatusOperationBudget({ clock: () => { reads += 1; return now; }, deadlineNs: 100n });
    const sealed = budget.seal();
    const before = reads;
    now = finalNs;
    assert.deepEqual(budget.checkpoint(), sealed);
    assert.equal(reads, before);
    const finalClock = budget.observeFinalClock();
    assert.deepEqual(finalClock, { state: 'observed', observedNs: finalNs });
    assert.ok(Object.isFrozen(finalClock));
    assert.equal(reads, before + 1);
    now = 0n;
    assert.strictEqual(budget.observeFinalClock(), finalClock);
    assert.deepEqual(budget.checkpoint(), sealed);
    assert.equal(budget.stop('SIGTERM'), null);
    t.mock.timers.tick(1000);
    assert.equal(reads, before + 1);
    assert.equal(budget.signal.aborted, false, 'beyond-deadline measurement is not work expiry');
  });
}

for (const finalSample of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '1', 9n, 'throw']) {
  test(`invalid final sample ${String(finalSample)} is sanitized and cached without changing first STOP`, () => {
    let reads = 0;
    let final = false;
    const budget = createStatusOperationBudget({ clock: () => {
      reads += 1;
      if (!final) return 10n;
      if (finalSample === 'throw') throw new Error('private final clock diagnostic');
      return finalSample;
    }, deadlineNs: MAX_NS });
    const first = budget.stop('SIGINT');
    const sealed = budget.seal();
    const before = reads;
    final = true;
    const observation = budget.observeFinalClock();
    assert.deepEqual(observation, { state: 'failed', observedNs: null, code: 'CLOCK_FAILED' });
    assert.ok(Object.isFrozen(observation));
    assert.strictEqual(budget.observeFinalClock(), observation);
    assert.strictEqual(budget.stop('SIGTERM'), first);
    assert.strictEqual(budget.signal.reason, first);
    assert.deepEqual(first, { reason: 'SIGINT', observedNs: 10n });
    assert.deepEqual(budget.checkpoint(), sealed);
    assert.equal(reads, before + 1);
    assert.equal(JSON.stringify(observation).includes('private'), false);
  });
}

for (const initialSample of [0n, 10n]) {
  test(`valid final observation cannot repair prior clock failure from ${initialSample}`, () => {
    let now = initialSample;
    const budget = createStatusOperationBudget({ clock: () => now, deadlineNs: MAX_NS });
    if (initialSample === 10n) { now = 9n; budget.checkpoint(); }
    const first = budget.signal.reason;
    assert.equal(first.reason, 'CLOCK_FAILED');
    budget.seal();
    now = 20n;
    assert.deepEqual(budget.observeFinalClock(), { state: 'observed', observedNs: 20n });
    assert.strictEqual(budget.signal.reason, first);
    assert.equal(budget.checkpoint().admitted, false);
    assert.equal(budget.checkpoint().observedNs, initialSample === 0n ? null : 10n);
  });
}

test('fresh valid final measurement after STOP never rewrites stopped work or arms timers', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = 10n;
  let reads = 0;
  const budget = createStatusOperationBudget({ clock: () => { reads += 1; return now; }, deadlineNs: 100n });
  assert.ok(Object.isFrozen(budget));
  const first = budget.stop('SIGTERM');
  const stopped = budget.checkpoint();
  const sealed = budget.seal();
  const before = reads;
  now = MAX_NS;
  const finalClock = budget.observeFinalClock();
  assert.deepEqual(finalClock, { state: 'observed', observedNs: MAX_NS });
  assert.ok(Object.isFrozen(finalClock));
  assert.strictEqual(budget.observeFinalClock(), finalClock);
  assert.strictEqual(budget.stop('SIGINT'), first);
  assert.strictEqual(budget.signal.reason, first);
  assert.deepEqual(first, { reason: 'SIGTERM', observedNs: 10n });
  assert.equal(stopped.observedNs, 10n);
  assert.deepEqual(budget.checkpoint(), sealed);
  t.mock.timers.tick(1000);
  assert.equal(reads, before + 1);
});
