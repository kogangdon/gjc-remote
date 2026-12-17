import { types } from 'node:util';

// Private M/B control, not host qualification or proof of resource retirement.
// Both trusted isolates supply the same qualified native CLOCK_MONOTONIC domain.
export const STATUS_OPERATION_DURATION_NS = 20_000_000_000n;
const MAX_NS = (1n << 64n) - 1n;
const NS_PER_MS = 1_000_000n;
const MAX_TIMER_MS = 2_147_483_647n;
const OPEN = 0;
const SEALED = 1;
const REASONS = Object.freeze([
  'SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE',
  'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS', 'OUTPUT_LIMIT',
]);
const DECISION = 0;
const CLAIM = 1;
const ACTORS = 2;
const ADOPT = 3;
const HEADER_BYTES = 4 * Int32Array.BYTES_PER_ELEMENT;
const CONTROL_BYTES = HEADER_BYTES + 3 * BigUint64Array.BYTES_PER_ELEMENT;
const T0 = 0;
const DEADLINE = 1;
const MAXIMUM = 2;

function invalid() {
  throw new TypeError('invalid status operation budget');
}

function validNanoseconds(value) {
  return typeof value === 'bigint' && value > 0n && value <= MAX_NS;
}

function validateOptions(options, keys) {
  if (!options || typeof options !== 'object' || types.isProxy(options) ||
      Object.getPrototypeOf(options) !== Object.prototype) invalid();
  const descriptors = Object.getOwnPropertyDescriptors(options);
  if (Reflect.ownKeys(descriptors).some((key) => !keys.includes(key) ||
      !descriptors[key].enumerable || !Object.hasOwn(descriptors[key], 'value'))) invalid();
  if (!Object.hasOwn(descriptors, 'clock') || typeof options.clock !== 'function' ||
      types.isAsyncFunction(options.clock)) invalid();
}

function publishMaximum(times, now) {
  let maximum = Atomics.load(times, MAXIMUM);
  while (now > maximum) {
    const previous = Atomics.compareExchange(times, MAXIMUM, maximum, now);
    if (previous === maximum) return;
    maximum = previous;
  }
}

function createStage({ clock, control, t0Ns, deadlineNs, initialNs, mainOwned = false, onTerminal = () => {} }) {
  const words = new Int32Array(control, 0, 4);
  const times = new BigUint64Array(control, HEADER_BYTES, 3);
  const abort = new AbortController();
  let lastNs = initialNs;
  let firstStop = null;
  const synchronize = (state) => {
    if (state === OPEN) return;
    try { onTerminal(); } finally {
      if (state !== SEALED) {
        const reason = REASONS[state - 2];
        if (reason === undefined) invalid();
        if (firstStop === null) {
          // A qualified observation, never an asserted signal-arrival timestamp.
          firstStop = Object.freeze({ reason, observedNs: Atomics.load(times, MAXIMUM) || null });
          abort.abort(firstStop);
        }
      }
    }
  };
  const stop = (reason) => {
    const index = REASONS.indexOf(reason);
    if (index === -1 || (!mainOwned && (reason === 'SIGINT' || reason === 'SIGTERM'))) {
      throw new TypeError('invalid status stop reason');
    }
    const previous = Atomics.compareExchange(words, DECISION, OPEN, index + 2);
    synchronize(previous === OPEN ? index + 2 : previous);
    return firstStop;
  };
  const snapshot = (state, admitted = false) => {
    synchronize(state);
    return Object.freeze({
      admitted,
      sealed: state === SEALED,
      t0Ns,
      observedNs: lastNs,
      maximumNs: Atomics.load(times, MAXIMUM) || null,
      deadlineNs,
      remainingNs: lastNs === null || deadlineNs === null || lastNs >= deadlineNs ? 0n : deadlineNs - lastNs,
      stop: firstStop,
    });
  };
  const checkpoint = () => {
    let state = Atomics.load(words, DECISION);
    if (state !== OPEN) return snapshot(state);
    let now;
    try { now = clock(); } catch { /* Sanitized below. */ }
    if (!validNanoseconds(now) || now < t0Ns || (lastNs !== null && now < lastNs)) {
      stop('CLOCK_FAILED');
    } else {
      lastNs = now;
      // Compare against this sampler's history, not another isolate's later
      // publication. Only the maximum is shared for the final M observation.
      publishMaximum(times, now);
      if (now >= deadlineNs) stop('DEADLINE');
    }
    // The OPEN-preserving CAS reserves exactly the synchronous action that
    // immediately follows this checkpoint. Messages/signals cannot grant it.
    state = Atomics.compareExchange(words, DECISION, OPEN, OPEN);
    return snapshot(state, state === OPEN);
  };
  return Object.freeze({
    signal: abort.signal,
    checkpoint,
    stop,
    decision() {
      const state = Atomics.load(words, DECISION);
      synchronize(state);
      return Object.freeze(state === OPEN ? { state: 'open' } : state === SEALED ?
        { state: 'sealed' } : { state: 'stopped', reason: REASONS[state - 2] });
    },
    claimActors() {
      return Atomics.compareExchange(words, ACTORS, 0, 1) === 0;
    },
    // Only target-valid canonical DONE with no outstanding request may seal.
    // Resource retirement is a later, independently evidenced obligation.
    seal() {
      const state = checkpoint();
      if (!state.admitted) return state;
      const previous = Atomics.compareExchange(words, DECISION, OPEN, SEALED);
      return snapshot(previous === OPEN ? SEALED : previous);
    },
    transfer() {
      if (!validNanoseconds(t0Ns) || !validNanoseconds(deadlineNs)) invalid();
      return Object.freeze({ control, t0Ns, deadlineNs });
    },
  });
}

// Cold construction has no clock/timer/listener side effects. Only M may own
// this capability; its claim occurs immediately before the bounded stdin read.
export function createStatusOperationBudget(options = {}) {
  validateOptions(options, ['clock', 'signal']);
  const { clock, signal } = options;
  if (signal !== undefined && !(signal instanceof AbortSignal)) invalid();
  const control = new SharedArrayBuffer(CONTROL_BYTES);
  const words = new Int32Array(control, 0, 4);
  const times = new BigUint64Array(control, HEADER_BYTES, 3);
  let budget = null;
  let timer = null;
  let listening = false;
  let disposed = false;
  let retired = false;
  let teardownFailed = false;
  let finalClock = null;
  const disarm = () => {
    let failed = false, error;
    if (timer !== null) {
      const ownedTimer = timer;
      timer = null;
      try { clearTimeout(ownedTimer); } catch (cause) { failed = true; error = cause; }
    }
    if (listening) {
      listening = false;
      try { signal.removeEventListener('abort', onCancel); } catch (cause) { failed = true; error ??= cause; }
    }
    if (failed) {
      teardownFailed = true;
      throw error;
    }
  };
  const onCancel = () => budget.stop('CALLER_ABORT');
  const arm = (remainingNs) => {
    const delay = (remainingNs + NS_PER_MS - 1n) / NS_PER_MS;
    timer = setTimeout(() => {
      timer = null;
      const state = budget.checkpoint();
      if (state.admitted) arm(state.remainingNs);
    }, Number(delay > MAX_TIMER_MS ? MAX_TIMER_MS : delay));
  };
  return Object.freeze({
    claim() {
      if (disposed || Atomics.compareExchange(words, CLAIM, 0, 1) !== 0) {
        throw new TypeError('status operation budget already claimed or disposed');
      }
      let t0Ns;
      try { t0Ns = clock(); } catch { /* Sanitized below. */ }
      const validStart = validNanoseconds(t0Ns);
      const deadlineNs = validStart && t0Ns <= MAX_NS - STATUS_OPERATION_DURATION_NS ?
        t0Ns + STATUS_OPERATION_DURATION_NS : null;
      if (validStart) {
        Atomics.store(times, T0, t0Ns);
        Atomics.store(times, MAXIMUM, t0Ns);
      }
      if (deadlineNs !== null) Atomics.store(times, DEADLINE, deadlineNs);
      budget = createStage({ clock, control, t0Ns: validStart ? t0Ns : null,
        deadlineNs, initialNs: validStart ? t0Ns : null, mainOwned: true, onTerminal: disarm });
      if (deadlineNs === null) {
        budget.stop('CLOCK_FAILED');
        return budget;
      }
      if (disposed) {
        budget.stop('PROTOCOL');
        return budget;
      }
      try {
        if (signal !== undefined) {
          listening = true;
          signal.addEventListener('abort', onCancel, { once: true });
          if (signal.aborted) onCancel();
        }
        if (budget.decision().state === 'open') arm(STATUS_OPERATION_DURATION_NS);
      } catch (error) {
        budget.stop('PROTOCOL');
        disarm();
        throw error;
      }
      return budget;
    },
    dispose() {
      disposed = true;
      // A rejected input/setup is not a valid DONE. Revoke remaining work,
      // never manufacture a successful seal as a cleanup convenience.
      try { budget?.stop('PROTOCOL'); } finally { disarm(); }
    },
    get stoppedBeforeActors() {
      return disposed && !teardownFailed && budget !== null && Atomics.load(words, ACTORS) === 0 &&
        budget.decision().state === 'stopped';
    },
    retire() {
      if (!disposed || teardownFailed || budget === null || Atomics.load(times, DEADLINE) === 0n ||
          Atomics.load(words, ACTORS) !== 1 || budget.decision().state === 'open') {
        throw new TypeError('status operation retirement is not confirmed');
      }
      // M calls only after the full preparation/input/actor/B/port barrier and
      // valid terminal candidate. This acknowledgement does not prove it.
      const first = !retired;
      retired = true;
      return first;
    },
    observeFinalClock() {
      if (!retired) throw new TypeError('status operation retirement is not confirmed');
      if (finalClock !== null) return finalClock;
      let now;
      try { now = clock(); } catch { /* Sanitized once; never retried. */ }
      const t0Ns = Atomics.load(times, T0);
      finalClock = Object.freeze(validNanoseconds(now) && now >= Atomics.load(times, MAXIMUM) ?
        { state: 'observed', observedNs: now, elapsedNs: now - t0Ns } :
        { state: 'failed', observedNs: null, code: 'CLOCK_FAILED' });
      return finalClock;
    },
  });
}

// This adopts the already claimed operation, not a second budget/interval.
// Passing the private shared control is restricted to trusted M/B isolates.
export function adoptStatusOperationBudget(options = {}) {
  validateOptions(options, ['clock', 'control', 't0Ns', 'deadlineNs']);
  const { clock, control, t0Ns, deadlineNs } = options;
  if (!types.isSharedArrayBuffer(control) || control.byteLength !== CONTROL_BYTES ||
      !validNanoseconds(t0Ns) || t0Ns > MAX_NS - STATUS_OPERATION_DURATION_NS ||
      deadlineNs !== t0Ns + STATUS_OPERATION_DURATION_NS) invalid();
  const words = new Int32Array(control, 0, 4);
  const times = new BigUint64Array(control, HEADER_BYTES, 3);
  const decision = Atomics.load(words, DECISION);
  if (Atomics.load(words, CLAIM) !== 1 || ![0, 1].includes(Atomics.load(words, ACTORS)) ||
      decision < OPEN || decision >= REASONS.length + 2 || Atomics.load(times, T0) !== t0Ns ||
      Atomics.load(times, DEADLINE) !== deadlineNs || Atomics.load(times, MAXIMUM) < t0Ns) invalid();
  if (Atomics.compareExchange(words, ADOPT, 0, 1) !== 0) {
    throw new TypeError('status operation budget already adopted');
  }
  return createStage({ clock, control, t0Ns, deadlineNs, initialNs: t0Ns });
}
