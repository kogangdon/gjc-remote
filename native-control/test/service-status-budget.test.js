import test from 'node:test';
import assert from 'node:assert/strict';
import { getEventListeners, once } from 'node:events';
import { PassThrough } from 'node:stream';
import { Worker } from 'node:worker_threads';
import {
  adoptStatusOperationBudget,
  createStatusOperationBudget,
  STATUS_OPERATION_DURATION_NS as DURATION_NS,
} from '../src/service-status-budget.js';
import { parseServiceRequest } from '../src/service-cli.js';
import { readBoundedStdin } from '../src/service-entrypoint-runtime.js';

const MAX_NS = (1n << 64n) - 1n;
const REASONS = ['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE',
  'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS', 'OUTPUT_LIMIT'];

function timersFor(t) {
  const all = [], live = new Set();
  t.mock.method(globalThis, 'setTimeout', (callback, milliseconds) => {
    const timer = { callback, milliseconds };
    all.push(timer);
    live.add(timer);
    return timer;
  });
  t.mock.method(globalThis, 'clearTimeout', (timer) => live.delete(timer));
  return { all, live, fire(timer = all.at(-1)) {
    assert.equal(live.delete(timer), true, 'only a live timer may fire');
    timer.callback();
  } };
}

function operation(t, options = { clock: () => 10n }) {
  const owner = createStatusOperationBudget(options);
  const budget = owner.claim();
  t.after(() => owner.dispose());
  return { owner, budget };
}

function retire(owner, budget) {
  assert.equal(budget.claimActors(), true);
  budget.seal();
  owner.dispose();
  assert.equal(owner.retire(), true);
}

test('construction is cold and claim takes the first native sample and one fixed 20s timer', (t) => {
  const timers = timersFor(t), controller = new AbortController();
  let reads = 0;
  const owner = createStatusOperationBudget({ clock: () => { reads += 1; return 123n; }, signal: controller.signal });
  assert.ok(Object.isFrozen(owner));
  assert.equal(reads, 0);
  assert.equal(timers.all.length, 0);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  const budget = owner.claim();
  assert.ok(Object.isFrozen(budget));
  assert.equal(reads, 1);
  assert.equal(timers.live.size, 1);
  assert.equal(timers.all[0].milliseconds, 20_000);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
  const state = budget.checkpoint();
  assert.equal(state.admitted, true);
  assert.equal(state.t0Ns, 123n);
  assert.equal(state.deadlineNs, 20_000_000_123n);
  assert.equal(state.remainingNs, 20_000_000_000n);
  owner.dispose();
  assert.equal(timers.live.size, 0);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  assert.equal(budget.decision().reason, 'PROTOCOL', 'cleanup is not a valid-DONE seal');
});

for (const options of [undefined, null, {}, { clock: 1 }, { clock: async () => 1n },
  { clock: () => 1n, signal: {} }, { clock: () => 1n, deadlineNs: 10n },
  { clock: () => 1n, durationNs: DURATION_NS }, { clock: () => 1n, timeout: 20_000 }]) {
  test(`invalid fixed arguments are cold (${String(options)})`, (t) => {
    const timers = timersFor(t);
    assert.throws(() => createStatusOperationBudget(options), TypeError);
    assert.equal(timers.all.length, 0);
  });
}

test('obsolete deadline input and clock accessors are rejected without invoking a clock/getter', (t) => {
  const timers = timersFor(t);
  let reads = 0;
  const clock = () => { reads += 1; return 1n; };
  assert.throws(() => createStatusOperationBudget({ clock, deadlineNs: MAX_NS }), TypeError);
  assert.throws(() => createStatusOperationBudget({ get clock() { reads += 1; return clock; } }), TypeError);
  assert.equal(reads, 0);
  assert.equal(timers.all.length, 0);
});

for (const sample of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '1', Promise.resolve(1n), 'throw',
  MAX_NS - DURATION_NS + 1n, MAX_NS]) {
  test(`invalid/overflowing startup ${String(sample)} stops without a timer or listener`, (t) => {
    const timers = timersFor(t), controller = new AbortController();
    let reads = 0;
    const owner = createStatusOperationBudget({ clock: () => {
      reads += 1;
      if (sample === 'throw') throw new Error('private startup clock diagnostic');
      return sample;
    }, signal: controller.signal });
    const budget = owner.claim();
    assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CLOCK_FAILED' });
    assert.equal(budget.checkpoint().admitted, false);
    assert.equal(budget.checkpoint().deadlineNs, null);
    assert.equal(budget.signal.aborted, true);
    assert.equal(budget.signal.reason.reason, 'CLOCK_FAILED');
    assert.equal(timers.all.length, 0);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    assert.throws(() => owner.claim(), TypeError);
    assert.throws(() => budget.transfer(), TypeError);
    owner.dispose();
    budget.claimActors();
    assert.throws(() => owner.retire(), TypeError);
    assert.throws(() => owner.observeFinalClock(), TypeError);
    assert.equal(reads, 1);
    assert.equal(JSON.stringify(budget.decision()).includes('private'), false);
  });
}

for (const t0Ns of [1n, (1n << 53n) + 123n, MAX_NS - DURATION_NS]) {
  test(`exact positive uint64 startup ${t0Ns} retains bigint precision`, (t) => {
    const timers = timersFor(t);
    const { budget } = operation(t, { clock: () => t0Ns });
    const state = budget.checkpoint();
    assert.equal(state.admitted, true);
    assert.equal(state.t0Ns, t0Ns);
    assert.equal(state.deadlineNs, t0Ns + DURATION_NS);
    assert.equal(state.remainingNs, DURATION_NS);
    assert.equal(timers.all[0].milliseconds, 20_000);
  });
}

test('overlapping/reentrant operation claims reject without sampling or disturbing the first owner', async (t) => {
  const timers = timersFor(t);
  let reads = 0, owner;
  owner = createStatusOperationBudget({ clock: () => {
    reads += 1;
    assert.throws(() => owner.claim(), TypeError, 'claim is atomic before the first clock call');
    return 10n;
  } });
  const budget = owner.claim();
  const [one, two] = await Promise.allSettled([
    Promise.resolve().then(() => owner.claim()), Promise.resolve().then(() => owner.claim()),
  ]);
  assert.equal(one.status, 'rejected');
  assert.equal(two.status, 'rejected');
  assert.ok(one.reason instanceof TypeError);
  assert.ok(two.reason instanceof TypeError);
  assert.equal(reads, 1);
  assert.equal(timers.live.size, 1);
  assert.equal(timers.all.length, 1);
  assert.deepEqual(budget.decision(), { state: 'open' });
  assert.equal(budget.signal.aborted, false);
  assert.equal(budget.claimActors(), true);
  assert.equal(budget.claimActors(), false);
  assert.equal(reads, 1, 'actors-stage claims are not new intervals');
  budget.seal();
  const before = reads;
  assert.throws(() => owner.claim(), TypeError);
  assert.equal(budget.claimActors(), false);
  owner.dispose();
  owner.retire();
  assert.throws(() => owner.claim(), TypeError);
  assert.equal(reads, before);
  assert.equal(timers.live.size, 0);
  assert.deepEqual(budget.decision(), { state: 'sealed' });
});

test('disposal before claim or during the first synchronous sample cannot start work later', (t) => {
  const timers = timersFor(t);
  let reads = 0;
  const cold = createStatusOperationBudget({ clock: () => { reads += 1; return 10n; } });
  cold.dispose();
  assert.throws(() => cold.claim(), TypeError);
  assert.equal(reads, 0);
  let owner;
  owner = createStatusOperationBudget({ clock: () => { reads += 1; owner.dispose(); return 10n; } });
  const budget = owner.claim();
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'PROTOCOL' });
  assert.equal(timers.all.length, 0);
  assert.equal(reads, 1);
});

test('worker adoption has no sample/timer/finalizer and shares the once-only actors latch', (t) => {
  const timers = timersFor(t);
  const { owner, budget } = operation(t);
  let workerReads = 0;
  const transferred = structuredClone(budget.transfer());
  const worker = adoptStatusOperationBudget({ clock: () => { workerReads += 1; return 11n; }, ...transferred });
  assert.equal(workerReads, 0);
  assert.equal(timers.all.length, 1);
  assert.equal(worker.observeFinalClock, undefined);
  assert.equal(worker.retire, undefined);
  assert.equal(budget.observeFinalClock, undefined);
  assert.equal(budget.dispose, undefined);
  assert.equal(worker.claimActors(), true);
  assert.equal(budget.claimActors(), false);
  assert.equal(worker.checkpoint().deadlineNs, budget.checkpoint().deadlineNs);
  assert.equal(workerReads, 1);
  assert.throws(() => adoptStatusOperationBudget({ clock: () => { workerReads += 1; return 12n; }, ...transferred }), TypeError);
  assert.equal(workerReads, 1);
  assert.equal(timers.live.size, 1);
  assert.deepEqual(budget.decision(), { state: 'open' });
  owner.dispose();
  assert.equal(worker.checkpoint().stop.reason, 'PROTOCOL');
});

for (const variant of ['missing-clock', 'wrong-t0', 'wrong-deadline', 'not-shared', 'wrong-size', 'unclaimed', 'extra-option']) {
  test(`invalid adoption ${variant} leaves the real claim untouched`, (t) => {
    const timers = timersFor(t);
    const { budget } = operation(t);
    let reads = 0;
    const valid = { clock: () => { reads += 1; return 10n; }, ...budget.transfer() };
    const options = { ...valid };
    if (variant === 'missing-clock') delete options.clock;
    if (variant === 'wrong-t0') options.t0Ns += 1n;
    if (variant === 'wrong-deadline') options.deadlineNs += 1n;
    if (variant === 'not-shared') options.control = new ArrayBuffer(valid.control.byteLength);
    if (variant === 'wrong-size') options.control = new SharedArrayBuffer(8);
    if (variant === 'unclaimed') options.control = new SharedArrayBuffer(valid.control.byteLength);
    if (variant === 'extra-option') options.deadline = 1n;
    assert.throws(() => adoptStatusOperationBudget(options), TypeError);
    assert.equal(reads, 0);
    assert.deepEqual(budget.decision(), { state: 'open' });
    assert.equal(timers.live.size, 1);
    const worker = adoptStatusOperationBudget(valid);
    assert.equal(worker.checkpoint().admitted, true, 'bad adoption did not consume the real adoption latch');
    assert.equal(reads, 1);
    assert.equal(timers.all.length, 1);
  });
}

for (const reason of REASONS) {
  test(`first ${reason} STOP is shared, immediate, frozen, and cannot become another reason/seal`, (t) => {
    const timers = timersFor(t);
    let reads = 0;
    const { budget } = operation(t, { clock: () => { reads += 1; return 10n; } });
    const worker = adoptStatusOperationBudget({ clock: () => { reads += 1; return 11n; }, ...budget.transfer() });
    const first = budget.stop(reason);
    assert.equal(reads, 1, 'revocation never calls a clock');
    assert.deepEqual(first, { reason, observedNs: 10n });
    assert.ok(Object.isFrozen(first));
    assert.strictEqual(budget.stop('PROTOCOL'), first);
    assert.strictEqual(budget.signal.reason, first);
    assert.deepEqual(worker.decision(), { state: 'stopped', reason });
    assert.equal(worker.signal.reason.reason, reason);
    assert.equal(worker.checkpoint().admitted, false);
    assert.equal(worker.seal().sealed, false);
    assert.equal(budget.seal().sealed, false);
    assert.equal(reads, 1);
    assert.equal(timers.live.size, 0);
  });
}

test('invalid STOP reasons neither sample nor consume the shared decision', (t) => {
  const timers = timersFor(t);
  let reads = 0;
  const { budget } = operation(t, { clock: () => { reads += 1; return 10n; } });
  for (const reason of [undefined, null, 'SIGNAL', 'ABORTED', 'TIMEOUT', {}, 1]) {
    assert.throws(() => budget.stop(reason), TypeError);
  }
  assert.deepEqual(budget.decision(), { state: 'open' });
  assert.equal(reads, 1);
  assert.equal(timers.live.size, 1);
});

test('B cannot originate main-observed POSIX signal reasons', (t) => {
  const timers = timersFor(t);
  const { budget } = operation(t);
  let reads = 0;
  const worker = adoptStatusOperationBudget({ clock: () => { reads += 1; return 11n; }, ...budget.transfer() });
  assert.throws(() => worker.stop('SIGINT'), TypeError);
  assert.throws(() => worker.stop('SIGTERM'), TypeError);
  assert.deepEqual(budget.decision(), { state: 'open' });
  assert.equal(reads, 0);
  assert.equal(timers.live.size, 1);
  assert.equal(worker.stop('H_SIGNAL').reason, 'H_SIGNAL');
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'H_SIGNAL' });
  assert.equal(timers.live.size, 0);
});

for (const reason of ['SIGINT', 'SIGTERM', new DOMException('timeout', 'TimeoutError'), undefined]) {
  test(`caller AbortSignal ${String(reason)} never fabricates POSIX/deadline provenance`, (t) => {
    const timers = timersFor(t), controller = new AbortController();
    const { budget } = operation(t, { clock: () => 10n, signal: controller.signal });
    controller.abort(reason);
    assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CALLER_ABORT' });
    assert.equal(budget.signal.reason.reason, 'CALLER_ABORT');
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    assert.equal(timers.live.size, 0);
  });
}

test('already-aborted caller signal is applied before any input fence and creates no timer', async (t) => {
  const timers = timersFor(t), controller = new AbortController();
  controller.abort('SIGTERM');
  const { budget } = operation(t, { clock: () => 10n, signal: controller.signal });
  const stdin = new PassThrough();
  await assert.rejects(readBoundedStdin(stdin, 8, budget.signal), { code: 'SERVICE_ABORTED' });
  assert.equal(budget.checkpoint().stop.reason, 'CALLER_ABORT');
  assert.equal(timers.all.length, 0);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  assert.equal(stdin.destroyed, false);
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stdin.listenerCount(event), 0);
  stdin.destroy();
});

test('caller cancellation during the first synchronous sample is latched before the first fence', (t) => {
  const timers = timersFor(t), controller = new AbortController();
  const { budget } = operation(t, { clock: () => { controller.abort('SIGINT'); return 10n; }, signal: controller.signal });
  assert.equal(budget.checkpoint().admitted, false);
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CALLER_ABORT' });
  assert.equal(timers.all.length, 0);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
});

test('an early main timer wakeup resamples the same D and keeps exactly one timer', (t) => {
  const timers = timersFor(t);
  let now = 10n, reads = 0;
  const { budget } = operation(t, { clock: () => { reads += 1; return now; } });
  const deadlineNs = 10n + DURATION_NS;
  now += 1n;
  timers.fire();
  assert.equal(reads, 2);
  assert.equal(timers.live.size, 1);
  assert.equal(timers.all[1].milliseconds, 20_000, 'ceil conversion cannot expire a sub-ms remainder early');
  now = deadlineNs - 1n;
  timers.fire();
  assert.equal(timers.live.size, 1);
  assert.equal(timers.all[2].milliseconds, 1);
  now = deadlineNs;
  timers.fire();
  assert.equal(timers.live.size, 0);
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'DEADLINE' });
  assert.equal(budget.checkpoint().deadlineNs, deadlineNs);
  assert.equal(reads, 4);
});

for (const delta of [-1n, 0n, 1n]) {
  test(`native checkpoint at D${delta < 0n ? '' : '+'}${delta} decides without waiting for the main timer`, (t) => {
    const timers = timersFor(t);
    let now = 10n;
    const { budget } = operation(t, { clock: () => now });
    now += DURATION_NS + delta;
    const state = budget.checkpoint();
    assert.equal(state.admitted, delta < 0n);
    assert.equal(state.remainingNs, delta < 0n ? 1n : 0n);
    assert.equal(state.stop?.reason ?? null, delta < 0n ? null : 'DEADLINE');
    assert.equal(timers.live.size, delta < 0n ? 1 : 0);
  });
}

test('stalled input is cancelled at the winning deadline without destroying borrowed stdin', async (t) => {
  const timers = timersFor(t);
  let now = 10n;
  const { owner, budget } = operation(t, { clock: () => now });
  const stdin = new PassThrough();
  const pending = readBoundedStdin(stdin, 8, budget.signal);
  now += DURATION_NS;
  timers.fire();
  await assert.rejects(pending, { code: 'SERVICE_ABORTED' });
  assert.equal(stdin.destroyed, false);
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stdin.listenerCount(event), 0);
  assert.equal(timers.live.size, 0);
  assert.equal(budget.stop('SIGTERM').reason, 'DEADLINE');
  owner.dispose();
  assert.throws(() => owner.retire(), TypeError, 'stdin startup alone is not operation/actor settlement');
  stdin.destroy();
});

test('accepted malformed canonical input disarms in the owning finally without a test teardown seal', async (t) => {
  const timers = timersFor(t), controller = new AbortController();
  let reads = 0;
  const owner = createStatusOperationBudget({ clock: () => { reads += 1; return 10n; }, signal: controller.signal });
  const budget = owner.claim();
  const stdin = new PassThrough();
  const pending = readBoundedStdin(stdin, 64, budget.signal);
  stdin.end('{not canonical}');
  try {
    const input = await pending;
    assert.throws(() => parseServiceRequest(input.bytes, 'status'), { code: 'SERVICE_INVALID' });
  } finally {
    owner.dispose();
  }
  assert.equal(timers.live.size, 0);
  assert.equal(timers.all.length, 1);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  assert.equal(reads, 1);
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'PROTOCOL' });
  assert.throws(() => owner.observeFinalClock(), TypeError);
  for (const event of ['readable', 'end', 'error', 'close']) assert.equal(stdin.listenerCount(event), 0);
});

for (const sample of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '10', 9n, 'throw']) {
  test(`invalid/regressing native fence sample ${String(sample)} is sticky and sanitized`, (t) => {
    const timers = timersFor(t);
    let now = 10n, reads = 0;
    const { budget } = operation(t, { clock: () => {
      reads += 1;
      if (now === 'throw') throw new Error('private clock diagnostic');
      return now;
    } });
    now = sample;
    const stopped = budget.checkpoint();
    assert.equal(stopped.admitted, false);
    assert.equal(stopped.stop.reason, 'CLOCK_FAILED');
    assert.equal(stopped.observedNs, 10n);
    const before = reads;
    now = 20n;
    assert.equal(budget.checkpoint().admitted, false);
    assert.equal(budget.seal().sealed, false);
    assert.equal(reads, before);
    assert.equal(timers.live.size, 0);
    assert.equal(JSON.stringify(budget.decision()).includes('private'), false);
  });
}

test('delayed lower publication is not a regression across samplers; each own regression is', (t) => {
  timersFor(t);
  let mainNow = 10n, workerNow = 15n, interleave = true;
  const { budget } = operation(t, { clock: () => mainNow });
  const worker = adoptStatusOperationBudget({ clock: () => {
    if (interleave) {
      mainNow = 20n;
      assert.equal(budget.checkpoint().admitted, true);
      interleave = false;
    }
    return workerNow;
  }, ...budget.transfer() });
  const state = worker.checkpoint();
  assert.equal(state.admitted, true);
  assert.equal(state.observedNs, 15n);
  assert.equal(state.maximumNs, 20n);
  mainNow = 21n;
  assert.equal(budget.checkpoint().admitted, true);
  workerNow = 14n;
  assert.equal(worker.checkpoint().stop.reason, 'CLOCK_FAILED');
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CLOCK_FAILED' });
});

test('a worker sample below shared t0 fails even before its second sample', (t) => {
  timersFor(t);
  const { budget } = operation(t);
  const worker = adoptStatusOperationBudget({ clock: () => 9n, ...budget.transfer() });
  assert.equal(worker.checkpoint().stop.reason, 'CLOCK_FAILED');
  assert.equal(budget.checkpoint().maximumNs, 10n);
});

test('STOP winning during a synchronous clock sample denies the subsequent action and seal', (t) => {
  timersFor(t);
  const { budget } = operation(t);
  let grants = 0;
  const worker = adoptStatusOperationBudget({ clock: () => { budget.stop('SIGINT'); return 11n; }, ...budget.transfer() });
  if (worker.checkpoint().admitted) grants += 1;
  assert.equal(grants, 0);
  assert.equal(worker.seal().sealed, false);
  assert.deepEqual(worker.decision(), { state: 'stopped', reason: 'SIGINT' });
});

test('cancellation inside a failing in-progress native sample keeps its winning reason', (t) => {
  timersFor(t);
  const { budget } = operation(t);
  const worker = adoptStatusOperationBudget({ clock: () => {
    budget.stop('CALLER_ABORT');
    throw new Error('private late clock failure');
  }, ...budget.transfer() });
  assert.equal(worker.checkpoint().stop.reason, 'CALLER_ABORT');
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CALLER_ABORT' });
});

test('an already-admitted synchronous action can finish after STOP but cannot reserve another', (t) => {
  timersFor(t);
  const { budget } = operation(t);
  const worker = adoptStatusOperationBudget({ clock: () => 11n, ...budget.transfer() });
  let completed = 0, next = 0;
  if (worker.checkpoint().admitted) {
    budget.stop('CALLER_ABORT'); // M's CAS during an already admitted native producer.
    completed += 1;
  }
  if (worker.checkpoint().admitted) next += 1;
  assert.equal(completed, 1);
  assert.equal(next, 0);
  assert.equal(worker.signal.reason.reason, 'CALLER_ABORT');
});

test('STOP arriving inside the DONE seal sample wins over OPEN-to-SEALED', (t) => {
  timersFor(t);
  const { budget } = operation(t);
  const worker = adoptStatusOperationBudget({ clock: () => { budget.stop('SIGTERM'); return 11n; }, ...budget.transfer() });
  const state = worker.seal();
  assert.equal(state.sealed, false);
  assert.equal(state.stop.reason, 'SIGTERM');
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'SIGTERM' });
});

test('seal samples once and freezes success/refusal against late signal/deadline without clearing foreign timers', (t) => {
  const timers = timersFor(t), controller = new AbortController();
  let now = 10n, reads = 0;
  const { owner, budget } = operation(t, { clock: () => { reads += 1; return now; }, signal: controller.signal });
  let foreignFired = false;
  const foreignTimer = setTimeout(() => { foreignFired = true; }, 1);
  const worker = adoptStatusOperationBudget({ clock: () => 11n, ...budget.transfer() });
  const sealed = worker.seal();
  assert.equal(sealed.sealed, true);
  assert.equal(sealed.admitted, false);
  assert.deepEqual(budget.decision(), { state: 'sealed' });
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  assert.deepEqual([...timers.live], [foreignTimer]);
  const before = reads;
  now += DURATION_NS + 1n;
  controller.abort('SIGTERM');
  assert.equal(budget.stop('SIGTERM'), null);
  assert.equal(budget.seal().sealed, true);
  assert.equal(budget.signal.aborted, false);
  assert.equal(worker.signal.aborted, false);
  assert.equal(reads, before);
  timers.fire(foreignTimer);
  assert.equal(foreignFired, true);
  owner.dispose();
  assert.deepEqual(budget.decision(), { state: 'sealed' });
});

for (const winner of ['DEADLINE', 'SIGTERM', 'CALLER_ABORT']) {
  test(`${winner} winning before seal cannot be erased by DONE or a later cause`, (t) => {
    timersFor(t);
    let now = 10n;
    const controller = new AbortController();
    const { budget } = operation(t, { clock: () => now, signal: controller.signal });
    if (winner === 'DEADLINE') { now += DURATION_NS; budget.checkpoint(); }
    if (winner === 'SIGTERM') budget.stop('SIGTERM');
    if (winner === 'CALLER_ABORT') controller.abort();
    now += DURATION_NS;
    const state = budget.seal();
    assert.equal(state.sealed, false);
    assert.equal(state.stop.reason, winner);
    assert.equal(budget.stop('SIGINT').reason, winner);
    assert.deepEqual(budget.decision(), { state: 'stopped', reason: winner });
  });
}

for (const cause of ['CALLER_ABORT', 'DEADLINE']) {
  test(`M remains responsive to ${cause} while real B is synchronously blocked; shared control denies its next fence`, async (t) => {
    const timers = timersFor(t), controller = new AbortController();
    let now = 10n;
    const { owner, budget } = operation(t, { clock: () => now, signal: controller.signal });
    const gate = new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT);
    const worker = new Worker(`
      const { parentPort, workerData } = require('node:worker_threads');
      import(workerData.module).then(({ adoptStatusOperationBudget }) => {
        const gate = new Int32Array(workerData.gate);
        let reads = 0, timerCalls = 0;
        const originalTimer = globalThis.setTimeout;
        globalThis.setTimeout = () => { timerCalls += 1; throw new Error('B must not own a work timer'); };
        const budget = adoptStatusOperationBudget({ clock: () => { reads += 1; return 11n; }, ...workerData.control });
        const first = budget.checkpoint();
        parentPort.postMessage({ ready: first.admitted });
        Atomics.wait(gate, 0, 0);
        const signalBeforeFence = budget.signal.aborted;
        const state = budget.checkpoint();
        globalThis.setTimeout = originalTimer;
        parentPort.postMessage({ signalBeforeFence, admitted: state.admitted, decision: budget.decision(),
          reason: budget.signal.reason.reason, reads, timerCalls });
        parentPort.close();
      }).catch((error) => { throw error; });
    `, { eval: true, workerData: { module: new URL('../src/service-status-budget.js', import.meta.url).href,
      gate, control: budget.transfer() } });
    t.after(() => worker.terminate());
    const exited = once(worker, 'exit');
    const [ready] = await once(worker, 'message');
    assert.equal(ready.ready, true);
    if (cause === 'CALLER_ABORT') controller.abort();
    else { now += DURATION_NS; timers.fire(); }
    assert.deepEqual(budget.decision(), { state: 'stopped', reason: cause });
    assert.equal(timers.live.size, 0);
    const result = once(worker, 'message');
    Atomics.store(new Int32Array(gate), 0, 1);
    Atomics.notify(new Int32Array(gate), 0);
    const [observed] = await result;
    assert.equal(observed.signalBeforeFence, false, 'queued/wakeup signal is not the authority');
    assert.equal(observed.admitted, false);
    assert.deepEqual(observed.decision, { state: 'stopped', reason: cause });
    assert.equal(observed.reason, cause);
    assert.equal(observed.reads, 1, 'the post-STOP fence needs no new native sample');
    assert.equal(observed.timerCalls, 0);
    assert.deepEqual(await exited, [0]);
    owner.dispose();
  });
}

test('final capability requires startup, actors-stage use, explicit teardown and retirement without reading on rejection', (t) => {
  const timers = timersFor(t);
  let reads = 0;
  const owner = createStatusOperationBudget({ clock: () => { reads += 1; return 10n; } });
  assert.throws(() => owner.observeFinalClock(), TypeError);
  assert.throws(() => owner.retire(), TypeError);
  assert.equal(reads, 0);
  const budget = owner.claim();
  assert.throws(() => owner.observeFinalClock(), TypeError);
  assert.throws(() => owner.retire(), TypeError);
  assert.equal(budget.claimActors(), true);
  budget.seal();
  assert.throws(() => owner.observeFinalClock(), TypeError);
  assert.throws(() => owner.retire(), TypeError, 'a seal is not local teardown/retirement');
  owner.dispose();
  const before = reads;
  assert.throws(() => owner.observeFinalClock(), TypeError);
  assert.equal(owner.retire(), true);
  assert.equal(owner.retire(), false);
  assert.equal(reads, before);
  assert.equal(timers.live.size, 0);
  assert.deepEqual(owner.observeFinalClock(), { state: 'observed', observedNs: 10n, elapsedNs: 0n });
  assert.equal(reads, before + 1);
});

for (const fault of ['timer', 'listener']) {
  test(`uncertain main ${fault} teardown still wakes input but permanently prohibits a final read`, async (t) => {
    const timers = timersFor(t), controller = new AbortController();
    let reads = 0;
    const { owner, budget } = operation(t, { clock: () => { reads += 1; return 10n; }, signal: controller.signal });
    assert.equal(budget.claimActors(), true);
    const failure = new Error('private main teardown failure');
    if (fault === 'timer') {
      t.mock.method(globalThis, 'clearTimeout', (timer) => { timers.live.delete(timer); throw failure; });
    } else {
      const remove = controller.signal.removeEventListener;
      t.mock.method(controller.signal, 'removeEventListener', function (...args) {
        remove.apply(this, args);
        throw failure;
      });
    }
    const stdin = new PassThrough();
    const pending = readBoundedStdin(stdin, 8, budget.signal);
    assert.throws(() => owner.dispose(), (error) => error === failure);
    await assert.rejects(pending, { code: 'SERVICE_ABORTED' });
    assert.equal(budget.signal.aborted, true);
    assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'PROTOCOL' });
    assert.equal(timers.live.size, 0);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    owner.dispose();
    assert.throws(() => owner.retire(), TypeError);
    assert.throws(() => owner.observeFinalClock(), TypeError);
    assert.equal(reads, 1);
    assert.equal(stdin.destroyed, false);
    stdin.destroy();
  });
}

for (const stopped of [false, true]) {
  for (const finalNs of [10n, 10n + DURATION_NS, MAX_NS]) {
    test(`one cached final sample ${finalNs} includes cleanup without relabelling work (stopped=${stopped})`, (t) => {
      const timers = timersFor(t);
      let now = 10n, reads = 0;
      const { owner, budget } = operation(t, { clock: () => { reads += 1; return now; } });
      if (stopped) budget.stop('SIGINT');
      const first = budget.signal.reason;
      retire(owner, budget);
      const decision = budget.decision(), before = reads;
      now = finalNs;
      const finalClock = owner.observeFinalClock();
      assert.deepEqual(finalClock, { state: 'observed', observedNs: finalNs, elapsedNs: finalNs - 10n });
      assert.ok(Object.isFrozen(finalClock));
      assert.equal(reads, before + 1);
      now = 0n;
      assert.strictEqual(owner.observeFinalClock(), finalClock);
      assert.strictEqual(budget.signal.reason, first);
      assert.deepEqual(budget.decision(), decision);
      assert.equal(budget.checkpoint().admitted, false);
      assert.equal(reads, before + 1);
      assert.equal(timers.live.size, 0);
    });
  }
}

for (const sample of [undefined, null, 0n, -1n, MAX_NS + 1n, 1, NaN, Infinity, '10', 9n, 'throw']) {
  test(`invalid final sample ${String(sample)} is sanitized, cached and never retried`, (t) => {
    timersFor(t);
    let now = 10n, reads = 0;
    const { owner, budget } = operation(t, { clock: () => {
      reads += 1;
      if (now === 'throw') throw new Error('private final diagnostic');
      return now;
    } });
    const first = budget.stop('SIGTERM');
    retire(owner, budget);
    const before = reads;
    now = sample;
    const observed = owner.observeFinalClock();
    assert.deepEqual(observed, { state: 'failed', observedNs: null, code: 'CLOCK_FAILED' });
    assert.ok(Object.isFrozen(observed));
    now = 100n;
    assert.strictEqual(owner.observeFinalClock(), observed);
    assert.strictEqual(budget.stop('SIGINT'), first);
    assert.strictEqual(budget.signal.reason, first);
    assert.equal(reads, before + 1);
    assert.equal(JSON.stringify(observed).includes('private'), false);
  });
}

for (const finalNs of [19n, 20n]) {
  test(`final M sample ${finalNs} must reach B's published maximum even when M's own history permits it`, (t) => {
    timersFor(t);
    let now = 10n;
    const { owner, budget } = operation(t, { clock: () => now });
    const worker = adoptStatusOperationBudget({ clock: () => 20n, ...budget.transfer() });
    assert.equal(worker.claimActors(), true);
    assert.equal(worker.seal().sealed, true);
    owner.dispose();
    owner.retire();
    now = finalNs;
    const observed = owner.observeFinalClock();
    assert.equal(observed.state, finalNs < 20n ? 'failed' : 'observed');
    if (finalNs === 20n) assert.equal(observed.elapsedNs, 10n);
    assert.deepEqual(budget.decision(), { state: 'sealed' });
  });
}

test('a valid final observation cannot repair an earlier qualified clock failure', (t) => {
  timersFor(t);
  let now = 10n;
  const { owner, budget } = operation(t, { clock: () => now });
  now = 9n;
  assert.equal(budget.checkpoint().stop.reason, 'CLOCK_FAILED');
  const first = budget.signal.reason;
  retire(owner, budget);
  now = 20n;
  assert.deepEqual(owner.observeFinalClock(), { state: 'observed', observedNs: 20n, elapsedNs: 10n });
  assert.strictEqual(budget.signal.reason, first);
  assert.deepEqual(budget.decision(), { state: 'stopped', reason: 'CLOCK_FAILED' });
});
