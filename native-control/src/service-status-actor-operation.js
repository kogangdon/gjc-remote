import { ChildProcess } from 'node:child_process';
import { Stream } from 'node:stream';
import { types } from 'node:util';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { ERROR_MESSAGES, REQUEST_LIMITS, parseServiceRequest } from './service-cli.js';
import { createStatusListenerJournalInternal } from './service-status-ownership.js';
import { prepareStatusActorSessionInternal } from './service-status-session.js';

const TARGET_KEYS = Object.freeze(['serviceKey', 'component', 'platform', 'architecture']);
const ABORT_REASONS = new Set(['SIGINT', 'SIGTERM', 'DEADLINE', 'CALLER_ABORT', 'H_SIGNAL']);
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferGetter = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const offsetGetter = Object.getOwnPropertyDescriptor(typedArray, 'byteOffset').get;
const lengthGetter = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;

function invalid() { throw new TypeError('invalid private status actor operation'); }
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}
function snapshot(value, limit) {
  if (types.isProxy(value) || !types.isUint8Array(value)) invalid();
  try {
    const buffer = bufferGetter.call(value);
    const length = lengthGetter.call(value);
    if (types.isSharedArrayBuffer(buffer) || length > limit) invalid();
    return Buffer.from(new Uint8Array(buffer, offsetGetter.call(value), length));
  } catch { invalid(); }
}
function requestTarget(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== TARGET_KEYS.length) invalid();
  const target = {};
  for (const key of TARGET_KEYS) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field?.enumerable || !Object.hasOwn(field, 'value') || typeof field.value !== 'string') invalid();
    target[key] = field.value;
  }
  if (target.platform !== 'linux' || !['x64', 'arm64'].includes(target.architecture)) invalid();
  return Object.freeze(target);
}
function preparationEvidence(value) {
  const keys = ['cleanupConfirmed', 'retirementConfirmed'];
  if (value === null || typeof value !== 'object' || types.isProxy(value) || !Object.isFrozen(value) ||
      Reflect.ownKeys(value).length !== keys.length) invalid();
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'boolean') invalid();
    result[key] = descriptor.value;
  }
  return Object.freeze(result);
}

// Creation is property-read-free: ledger the returned handle before calling
// observe(), validation, or ANY fallible child/descriptor/listener inspection.
function actorRecord(actor, side, fail, ownedStreams) {
  const closed = deferred(), exited = deferred();
  const listeners = createStatusListenerJournalInternal();
  const streams = [];
  const state = { error: false, neverStarted: false, exit: null, close: null,
    terminationAttempted: false, terminationAccepted: null, terminationFailed: false, registrationFailed: false,
    invalidHandle: false };
  const onError = () => {
    state.error = true;
    if (actor.pid === undefined) state.neverStarted = true;
    fail(`${side}-spawn`, state.neverStarted ? 'SERVICE_STATUS_SPAWN_FAILED' : 'SERVICE_STATUS_PEER_LOSS');
  };
  const onExit = (code, signal) => {
    state.exit = Object.freeze({ code: Number.isInteger(code) ? code : null, signaled: signal != null });
    exited.resolve();
    fail(side, 'SERVICE_STATUS_PEER_LOSS');
  };
  const onClose = (code, signal) => {
    state.close = Object.freeze({ code: Number.isInteger(code) ? code : null, signaled: signal != null });
    if (state.neverStarted) exited.resolve();
    closed.resolve();
    fail(side, 'SERVICE_STATUS_PEER_LOSS');
  };
  const discover = (intrinsic) => {
    for (const get of [() => actor.stdin, () => actor.stdout, () => actor.stderr, () => actor.stdio?.[3]]) {
      const stream = get();
      if (!(stream instanceof Stream) || [process.stdin, process.stdout, process.stderr].includes(stream) ||
          ownedStreams.has(stream)) continue;
      const close = deferred();
      const evidence = { closeObserved: false, releaseAttempted: false, failed: false };
      const entry = { stream, evidence, close: close.promise };
      streams.push(entry); // Own the pipe before even its first subscription.
      ownedStreams.add(stream); // Deduplicate only AFTER retaining the owner.
      const onStreamClose = () => { evidence.closeObserved = true; close.resolve(); };
      const onStreamError = () => { evidence.failed = true; fail(`${side}-stdio`, 'SERVICE_STATUS_IO_FAILED'); };
      // Retain callbacks in the record if a registration fails midway.
      entry.observe = (safe) => {
        listeners.listen(stream, 'close', onStreamClose, safe);
        listeners.listen(stream, 'error', onStreamError, safe);
      };
      entry.observe(intrinsic);
      // Even this getter can throw after a real pipe was returned. Its record
      // and event guards already exist, so recovery cannot skip ownership.
      if (stream.closed === true) { evidence.closeObserved = true; close.resolve(); }
    }
  };
  const observe = (intrinsic = false) => {
    listeners.listen(actor, 'error', onError, intrinsic);
    listeners.listen(actor, 'exit', onExit, intrinsic);
    listeners.listen(actor, 'close', onClose, intrinsic);
    discover(intrinsic);
  };
  return {
    actor, side, state, listeners,
    observe() { observe(); },
    recoverObservation() {
      state.registrationFailed = true;
      // The genuine Node ChildProcess/Stream remains ours after an overridden
      // .on method throws. Install essential guards using EventEmitter's
      // intrinsic; even these attempts are journalled and may stay uncertain.
      // A persistent newListener failure cannot fabricate retirement.
      try { observe(true); } catch {}
      for (const entry of streams) { try { entry.observe(true); } catch {} }
    },
    async retire() {
      if (state.invalidHandle) { await listeners.retire(); return; }
      for (const { stream, evidence } of streams) {
        if (evidence.closeObserved || stream.destroyed || evidence.releaseAttempted) continue;
        evidence.releaseAttempted = true;
        try { stream.destroy(); } catch { evidence.failed = true; }
      }
      if (state.exit === null && state.close === null && !state.neverStarted &&
          Number.isSafeInteger(actor.pid) && actor.pid > 0 && !state.terminationAttempted) {
        state.terminationAttempted = true;
        try { state.terminationAccepted = actor.kill('SIGTERM') === true; }
        catch { state.terminationFailed = true; }
      }
      await Promise.all([closed.promise, exited.promise, ...streams.map((entry) => entry.close)]);
      await listeners.retire();
    },
    evidence() {
      return Object.freeze({ ...state, listeners: listeners.evidence,
        stdio: Object.freeze(streams.map(({ evidence }) => Object.freeze({ ...evidence }))) });
    },
  };
}

function validActor(actor, side, other) {
  const streams = [actor.stdout, actor.stderr, actor.stdio?.[3], ...(side === 'worker' ? [actor.stdin] : [])];
  if ((side === 'host' && actor.stdin !== null) || actor === other ||
      new Set(streams).size !== streams.length || streams.some((stream) => !(stream instanceof Stream) ||
      [process.stdin, process.stdout, process.stderr].includes(stream) || typeof stream.destroy !== 'function' ||
      other?.stdio?.includes(stream))) return false;
  if (streams.slice(0, 3).some((stream) => typeof stream.read !== 'function' ||
      stream.readableObjectMode === true || stream.readableEncoding != null)) return false;
  return typeof actor.stdio[3].write === 'function' && actor.stdio[3].writableObjectMode !== true &&
    (side !== 'worker' || (typeof actor.stdin.write === 'function' && typeof actor.stdin.end === 'function' &&
      actor.stdin.writableObjectMode !== true));
}

/**
 * Private post-admission actors-stage owner. B already holds the fixed profile,
 * native clock/control, protected images and exact borrowed spawn descriptors.
 * No qualification, public activation, pathname reopening or final-clock read.
 * The closures synchronously return fresh ChildProcess handles; a throwing
 * producer retains anything it did not return. closePreparation is consumed
 * once on success AND partial acquisition, before bytes/authority can start.
 * Malformed calls reject before claiming or touching any preparation owner.
 */
export async function runStatusActorOperationInternal({
  input, target, nonce, budget, signal, spawnHost, spawnWorker, closePreparation,
} = {}) {
  const expectedTarget = requestTarget(target);
  const bytes = snapshot(input, REQUEST_LIMITS.maxBytes);
  const operationNonce = snapshot(nonce, 16);
  const request = parseServiceRequest(bytes, 'status', expectedTarget);
  if (operationNonce.length !== 16 || expectedTarget.component !== request.target.component ||
      expectedTarget.serviceKey !== serviceKeyForTarget(request.target) || !budget ||
      ['claimActors', 'checkpoint', 'stop', 'seal', 'decision'].some((key) => typeof budget[key] !== 'function') ||
      !(budget.signal instanceof AbortSignal) || (signal !== undefined && !(signal instanceof AbortSignal)) ||
      typeof spawnHost !== 'function' || typeof spawnWorker !== 'function' || typeof closePreparation !== 'function' ||
      types.isAsyncFunction(spawnHost) || types.isAsyncFunction(spawnWorker) || types.isAsyncFunction(closePreparation)) invalid();
  // Failed/repeated claim touches no previous owner's signals, timer or state.
  if (!budget.claimActors()) invalid();
  const acquired = [];
  const ownedStreams = new Set();
  const listeners = createStatusListenerJournalInternal();
  let failure = null;
  let handedOff = false;
  let phase = 'acquisition';
  let preparation = Object.freeze({ cleanupConfirmed: false, retirementConfirmed: false });
  let preparationAttempted = false;
  let transaction = null;
  const remember = (failedPhase, code) => { failure ??= Object.freeze({ phase: failedPhase, code }); };
  const fail = (failedPhase, code) => {
    if (handedOff) return;
    remember(failedPhase, code);
    budget.stop('PEER_LOSS');
  };
  const onCancel = () => budget.stop('CALLER_ABORT'); // Only M may attest actual POSIX signal provenance.
  const onStop = () => {
    const decision = budget.decision();
    if (!handedOff && decision.state === 'stopped') remember(phase,
      ABORT_REASONS.has(decision.reason) ? 'SERVICE_ABORTED' : 'SERVICE_STATUS_BUDGET_FAILED');
  };
  const closeImages = () => {
    if (preparationAttempted) return;
    preparationAttempted = true;
    try { preparation = preparationEvidence(closePreparation()); }
    catch { remember('preparation', 'SERVICE_STATUS_PREPARATION_UNRESOLVED'); }
    if (!preparation.cleanupConfirmed || !preparation.retirementConfirmed) {
      remember('preparation', 'SERVICE_STATUS_PREPARATION_UNRESOLVED');
      budget.stop('PROTOCOL');
    }
  };
  const admitted = () => {
    if (signal?.aborted) onCancel();
    if (failure !== null) return false;
    const state = budget.checkpoint();
    if (!state.admitted) onStop();
    return state.admitted;
  };
  const acquire = (spawn, side, other) => {
    phase = `${side}-spawn`;
    if (!admitted()) return null;
    const actor = spawn();
    // Identity comparison is non-fallible; an already-owned handle needs one
    // retirement record, never a second impossible exit/close obligation.
    if (acquired.some((record) => record.actor === actor)) invalid();
    const record = actorRecord(actor, side, fail, ownedStreams);
    acquired.push(record); // Before even type/shape validation or .on.
    if (types.isProxy(actor) || !(actor instanceof ChildProcess)) { record.state.invalidHandle = true; invalid(); }
    try { record.observe(); }
    catch { record.recoverObservation(); throw new TypeError('private actor observation failed'); }
    if (!validActor(actor, side, other)) invalid();
    return actor;
  };

  try {
    listeners.listen(budget.signal, 'abort', onStop);
    if (signal !== undefined) listeners.listen(signal, 'abort', onCancel);
    const host = acquire(spawnHost, 'host');
    const worker = host ? acquire(spawnWorker, 'worker', host) : null;
    closeImages(); // Cleanup is legal after STOP and never consumes a new grant.
    if (worker && admitted()) {
      phase = 'session-prepare';
      transaction = prepareStatusActorSessionInternal({ worker, host, nonce: operationNonce, budget,
        target: expectedTarget, requestInput: bytes, preparation });
      // Registration may reenter lifecycle callbacks before the session has
      // installed its corresponding watcher. Acquisition retains those facts:
      // never transfer an already failed/closed handle and await a second exit.
      if (!transaction.prepared || failure !== null) throw new TypeError('private session preparation failed');
      const committed = transaction.commit(); // Explicit synchronous acknowledgement, not a Promise.
      handedOff = true;
      const retired = Promise.all(acquired.map((record) => record.listeners.retire()));
      committed.activate();
      const [candidate] = await Promise.all([committed.outcome, retired]);
      await listeners.retire();
      return Object.freeze({ ...candidate, acquisition: Object.freeze({ sessionStarted: true,
        requestSubmitted: candidate.worker.input.requestSubmitted, input: candidate.worker.input.lease,
        preparationAttempted, cleanupConfirmed: candidate.cleanupConfirmed, retirementConfirmed: true }) });
    }
  } catch (error) {
    if (handedOff) throw error; // Session ownership never reverts after commit.
    remember(phase, phase === 'session-prepare' ? 'SERVICE_STATUS_SETUP_FAILED' : 'SERVICE_STATUS_SPAWN_FAILED');
    budget.stop('PROTOCOL');
  }

  closeImages();
  // Rollback owns only session subscriptions; acquisition owns actual children.
  const rollback = transaction?.rollback();
  await Promise.all([rollback, ...acquired.map((record) => record.retire())]);
  await listeners.retire();
  const cleanupConfirmed = acquired.length === 0 && preparation.cleanupConfirmed;
  const retirementConfirmed = preparation.retirementConfirmed && !acquired.some((record) => record.state.invalidHandle);
  const decision = budget.decision();
  const code = failure?.code === 'SERVICE_ABORTED' ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED';
  return Object.freeze({ ok: false,
    receipt: Object.freeze({ status: 'refused', operation: 'status', code, message: ERROR_MESSAGES[code],
      writes: 0, ambiguous: !cleanupConfirmed || !retirementConfirmed }),
    computationSettled: false, failure, stop: decision.state === 'stopped' ? decision.reason : null, decision,
    writes: Object.freeze({ state: 'confirmed', count: 0 }), cleanupConfirmed, retirementConfirmed, preparation,
    worker: acquired.find((record) => record.side === 'worker')?.evidence() ?? null,
    host: acquired.find((record) => record.side === 'host')?.evidence() ?? null,
    acquisition: Object.freeze({ sessionStarted: false, requestSubmitted: false, preparationAttempted,
      retirementConfirmed, cleanupConfirmed }) });
}
