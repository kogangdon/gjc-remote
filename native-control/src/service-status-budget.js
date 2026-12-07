// Private F operation budget. The qualified host must supply CLOCK_MONOTONIC
// nanoseconds from the shared kernel time namespace; no JS-clock fallback exists.
// This module does not qualify a host or prove native cleanup/child settlement.
const MAX_NS = (1n << 64n) - 1n;
const NS_PER_MS = 1_000_000n;
const MAX_TIMER_MS = 2_147_483_647n;
const STOP_REASONS = new Set(['SIGINT', 'SIGTERM', 'DEADLINE', 'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS']);

function validNanoseconds(value) {
  return typeof value === 'bigint' && value > 0n && value <= MAX_NS;
}

export function createStatusOperationBudget({ clock, deadlineNs } = {}) {
  if (typeof clock !== 'function' || !validNanoseconds(deadlineNs)) {
    throw new TypeError('invalid status operation budget');
  }
  const abort = new AbortController();
  let lastNs = null;
  let firstStop = null;
  let timer = null;
  let sealed = false;
  let finalClock = null;

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };
  const stop = (reason) => {
    if (!STOP_REASONS.has(reason)) throw new TypeError('invalid status stop reason');
    if (sealed || firstStop !== null) return firstStop;
    // This is the last qualified clock observation, not an assertion of the
    // exact signal-arrival time. Revocation never waits for another clock call.
    firstStop = Object.freeze({ reason, observedNs: lastNs });
    clearTimer();
    abort.abort(firstStop);
    return firstStop;
  };
  const sample = () => {
    if (firstStop !== null || sealed) return lastNs;
    let now;
    try { now = clock(); } catch { stop('CLOCK_FAILED'); return lastNs; }
    if (!validNanoseconds(now) || (lastNs !== null && now < lastNs)) {
      stop('CLOCK_FAILED');
      return lastNs;
    }
    lastNs = now;
    if (now >= deadlineNs) stop('DEADLINE');
    return now;
  };
  const checkpoint = () => {
    const now = sample();
    return Object.freeze({
      admitted: !sealed && firstStop === null,
      sealed,
      observedNs: now,
      deadlineNs,
      remainingNs: now === null || now >= deadlineNs ? 0n : deadlineNs - now,
      stop: firstStop,
    });
  };
  const arm = () => {
    timer = null;
    const state = checkpoint();
    if (!state.admitted) return;
    const delay = (state.remainingNs + NS_PER_MS - 1n) / NS_PER_MS;
    // Long deadlines and early timer wakeups resample the SAME absolute
    // deadline. Neither creates a new per-stage or cleanup budget.
    timer = setTimeout(arm, Number(delay > MAX_TIMER_MS ? MAX_TIMER_MS : delay));
  };

  arm();
  return Object.freeze({
    signal: abort.signal,
    checkpoint,
    stop,
    observeFinalClock() {
      if (!sealed) throw new TypeError('status operation work is not sealed');
      if (finalClock !== null) return finalClock;
      let now;
      try { now = clock(); } catch { /* Sanitized below; never retry. */ }
      finalClock = Object.freeze(validNanoseconds(now) && (lastNs === null || now >= lastNs) ?
        { state: 'observed', observedNs: now } :
        { state: 'failed', observedNs: null, code: 'CLOCK_FAILED' });
      return finalClock;
    },
    // Work seal only: delivery, descriptor closure and child reaping still
    // require their own real evidence. A late signal cannot relabel the work.
    seal() {
      const state = checkpoint();
      sealed = true;
      clearTimer();
      return Object.freeze({ ...state, admitted: false, sealed: true });
    },
  });
}
