import { parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { validateServiceKey } from '@gjc-remote/shared/service-lifecycle-envelope';
import { ChildProcess } from 'node:child_process';
import { constants } from 'node:os';
import { types } from 'node:util';
import { ERROR_MESSAGES, canonicalServiceReceipt } from './service-cli.js';
import { beginServiceOutputInternal } from './service-output-lease.js';
import { createStatusListenerJournalInternal } from './service-status-ownership.js';
import { STATUS_MESSAGE_TYPE as T, STATUS_PROTOCOL } from './service-status-protocol.js';
import { createStatusTransport } from './service-status-transport.js';

const EMPTY = Buffer.alloc(0);
const OUTPUT_LIMIT = 64 * 1024;
const REPORT_LIMIT = 4096;
const JSON_LIMITS = { maxBytes: STATUS_PROTOCOL.maximumPayloadBytes, maxDepth: 64, maxNodes: 100_000 };
const TARGET_KEYS = Object.freeze(['serviceKey', 'component', 'platform', 'architecture']);
const ABORT_REASONS = new Set(['SIGINT', 'SIGTERM', 'DEADLINE', 'CALLER_ABORT', 'H_SIGNAL']);
const STOP_REASONS = new Set([...ABORT_REASONS, 'OUTPUT_LIMIT', 'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS']);
const SETTLED_PREPARATION = Object.freeze({ cleanupConfirmed: true, retirementConfirmed: true });

function exact(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function requestTarget(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== TARGET_KEYS.length) {
    throw new TypeError('invalid private status target');
  }
  const target = {};
  for (const key of TARGET_KEYS) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') {
      throw new TypeError('invalid private status target');
    }
    target[key] = descriptor.value;
  }
  if (!['bot', 'daemon'].includes(target.component) ||
      !['linux:x64', 'linux:arm64', 'win32:x64'].includes(`${target.platform}:${target.architecture}`)) {
    throw new TypeError('invalid private status target');
  }
  try { validateServiceKey(target.serviceKey, target.component); }
  catch { throw new TypeError('invalid private status target'); }
  return Object.freeze(target);
}

function workerReport(bytes) {
  const report = parseStrictJsonBytes(bytes, { maxBytes: REPORT_LIMIT, maxDepth: 4, maxNodes: 32 });
  if (!exact(report, ['computationSettled', 'protocolSettled', 'bridgeClose', 'moduleClose', 'canonicalModuleClose']) ||
      typeof report.computationSettled !== 'boolean' || typeof report.protocolSettled !== 'boolean') throw new Error('report');
  for (const key of ['bridgeClose', 'moduleClose', 'canonicalModuleClose']) {
    const close = report[key];
    if (!exact(close, ['attempted', 'explicitlyClosed', 'closeErrno']) ||
        typeof close.attempted !== 'boolean' || typeof close.explicitlyClosed !== 'boolean' ||
        !(close.closeErrno === null || (Number.isSafeInteger(close.closeErrno) && close.closeErrno >= 0 &&
          close.closeErrno <= 0x7fffffff)) ||
        (!close.attempted && (close.explicitlyClosed || close.closeErrno !== null)) ||
        (close.explicitlyClosed && close.closeErrno !== 0) ||
        (!close.explicitlyClosed && close.closeErrno === 0) ||
        (key !== 'bridgeClose' && close.closeErrno !== null && close.closeErrno !== 0 &&
          !Object.values(constants.errno).includes(close.closeErrno))) throw new Error('report');
  }
  return Object.freeze({ ...report, bridgeClose: Object.freeze(report.bridgeClose),
    moduleClose: Object.freeze(report.moduleClose), canonicalModuleClose: Object.freeze(report.canonicalModuleClose) });
}

// Interpret closure/success evidence only; argv and command output remain opaque.
function commandEvidence(bytes) {
  if (bytes.length < 40 || bytes.length > 40 + 2 * OUTPUT_LIMIT) throw new Error('result');
  const [version, kind, stage, errno, code, signal, flags, adopted, stdoutBytes, stderrBytes] =
    Array.from({ length: 10 }, (_, index) => bytes.readUInt32BE(index * 4));
  if (version !== 1 || ![1, 2, 3].includes(kind) || (flags & ~1023) !== 0 ||
      stdoutBytes > OUTPUT_LIMIT || stderrBytes > OUTPUT_LIMIT || bytes.length !== 40 + stdoutBytes + stderrBytes ||
      (flags & 52) !== 52 || ((flags & 8) !== 0 && (flags & 259) !== 259) ||
      (kind === 1 && (stage !== 0 || errno !== 0 || code > 255 || signal !== 0 || flags !== 1023)) ||
      (kind === 2 && (stage !== 0 || errno !== 0 || code !== 0xffffffff || signal < 1 || signal > 64 || flags !== 1023)) ||
      (kind === 3 && (stage === 0 ||
        ((flags & 8) === 0 && (code !== 0xffffffff || signal !== 0)) ||
        ((flags & 8) !== 0 && !((code <= 255 && signal === 0) ||
          (code === 0xffffffff && signal >= 1 && signal <= 64)))))) throw new Error('result');
  return Object.freeze({ kind, stage, errno, code, signal, flags, adopted, stdoutBytes, stderrBytes });
}

function transportEvidence(transport) {
  const e = transport.evidence;
  return Object.freeze({ protocolSettled: e.protocolSettled, outboundDelivered: e.outboundDelivered,
    readableEnded: e.readableEnded, closeObserved: e.closeObserved, closeHadError: e.closeHadError,
    failed: e.failure !== null });
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

/**
 * Private synchronous ownership transaction, not a launcher or qualifier.
 * prepare registers observers without any control/request bytes. Acquisition
 * retains its handles until commit returns an explicit acknowledgement. Failed
 * prepare/commit rolls back subscriptions only; acquisition still retires the
 * actors. activate is a distinct synchronous step AFTER acknowledgement.
 *
 * The session owns the linked input-write slot before activation. Its candidate
 * cannot settle before invoked callbacks, actual closes and deferred listener
 * retirement. It never samples a final clock: only M can finalize after B and
 * every other owner have retired. A successful candidate is not public status
 * evidence; the installed seam additionally requires two real successful probes.
 */
export function prepareStatusActorSessionInternal({
  worker, host, nonce, budget, target, requestInput = null, preparation = SETTLED_PREPARATION,
} = {}) {
  const expectedTarget = requestTarget(target);
  if (!budget || ['checkpoint', 'stop', 'seal', 'decision'].some((key) => typeof budget[key] !== 'function') ||
      !budget.signal || !worker || !host || worker === host || worker.stdio?.[3] === host.stdio?.[3] ||
      (requestInput !== null && (!Buffer.isBuffer(requestInput) || requestInput.length > STATUS_PROTOCOL.maximumPayloadBytes)) ||
      !exact(preparation, ['cleanupConfirmed', 'retirementConfirmed']) ||
      preparation.cleanupConfirmed !== true || preparation.retirementConfirmed !== true) {
    throw new TypeError('invalid private status actor session');
  }
  const publicStreams = [process.stdin, process.stdout, process.stderr];
  for (const actor of [worker, host]) {
    if (typeof actor.on !== 'function' || typeof actor.removeListener !== 'function' ||
        !actor.stdout || !actor.stderr || !actor.stdio?.[3] ||
        [actor.stdout, actor.stderr, actor.stdio[3]].some((stream) => publicStreams.includes(stream))) {
      throw new TypeError('invalid private status actor');
    }
  }
  const workerInput = worker.stdin ?? null;
  if ((requestInput !== null && workerInput === null) || (workerInput !== null &&
      (publicStreams.includes(workerInput) || typeof workerInput.on !== 'function' ||
      typeof workerInput.removeListener !== 'function' || typeof workerInput.destroy !== 'function'))) {
    throw new TypeError('invalid owned private worker input');
  }
  const listeners = createStatusListenerJournalInternal();
  const inputListeners = createStatusListenerJournalInternal();
  const inputClosed = deferred();
  const inputSlot = { lease: null, endAttempted: false, failed: false, settled: deferred() };
  const outcome = deferred();
  let committed = false;
  let activated = false;
  let prepared = false;
  let rolledBack = false;
  let rollbackPromise = null;
  let failure = null;
  let settlementFailed = false;
  let receipt = null;
  let computationAmbiguous = false;
  let computationSettled = false;
  let sealed = false;
  let revoked = null;
  let hostReady = false;
  let initialGranted = false;
  let workerDone = false;
  let hostDone = false;
  let pendingCheck = null;
  let hostPending = null;
  let hostId = 0n;
  let commandsForwarded = 0;
  let commandsSettled = 0;
  let commandsSucceeded = 0;
  let commandsCanceled = 0;
  let nativeUnknown = false;
  let nativeComplete = true;
  let lastCommand = null;
  let reconciliationScheduled = false;
  let w, h, ws, hs;
  const inputEvidence = { present: workerInput !== null, releaseAttempted: false,
    closeObserved: workerInput?.closed === true, failed: false, endObserved: false };
  const remember = (phase, code, physical = true) => {
    failure ??= Object.freeze({ phase, code });
    if (physical) settlementFailed = true;
  };
  const listen = (emitter, event, callback) => listeners.listen(emitter, event, callback);
  const send = (transport, action, side) => {
    if (!activated || !transport || transport.evidence.failure !== null) return false;
    try { action(); return true; }
    catch { broken(side, 'PROTOCOL'); return false; }
  };
  const replyWorker = (id, payload) => send(w, () => w.respond(id, payload), 'worker');
  const finishHost = () => {
    if (!h || hostDone || hostPending !== null || (!workerDone && revoked === null) || h.evidence.failure) return;
    hostDone = true;
    send(h, () => h.done(), 'host');
  };
  const stopTransport = (transport, side) => {
    if (!transport || transport.evidence.failure || transport.evidence.protocolSettled ||
        (side === 'worker' ? workerDone : hostDone)) return;
    send(transport, () => transport.stop(Buffer.from(revoked, 'ascii')), side);
  };
  const releaseWorkerInput = () => {
    if (!committed || workerInput === null || inputEvidence.releaseAttempted || workerInput.destroyed ||
        inputEvidence.closeObserved) return;
    inputEvidence.releaseAttempted = true;
    try { workerInput.destroy(); }
    catch { inputEvidence.failed = true; remember('worker-input', 'SERVICE_STATUS_IO_FAILED'); }
  };
  function revoke(reason) {
    if (sealed) return; // A legal late stop never relabels sealed computation.
    let decision = budget.decision();
    // B observes main SIGINT/SIGTERM decisions; it must not claim to originate
    // either POSIX reason through its restricted stop capability.
    if (decision.state === 'open') { budget.stop(reason); decision = budget.decision(); }
    if (decision.state === 'sealed') return;
    revoked ??= decision.state === 'stopped' ? decision.reason : reason;
    remember('revocation', ABORT_REASONS.has(revoked) ? 'SERVICE_ABORTED' : 'SERVICE_STATUS_SESSION_REVOKED',
      !ABORT_REASONS.has(revoked));
    if (!activated) return;
    stopTransport(h, 'host');
    stopTransport(w, 'worker');
    releaseWorkerInput();
    if (pendingCheck !== null) {
      const id = pendingCheck;
      pendingCheck = null;
      replyWorker(id, EMPTY);
    }
    // Decode dispatch can expose STOP before a coalesced actual RESULT. Only
    // retire a genuinely unstarted correlation after that batch has completed.
    if (!reconciliationScheduled) {
      reconciliationScheduled = true;
      const pendingAtStop = hostPending;
      queueMicrotask(() => {
        reconciliationScheduled = false;
        if (pendingAtStop !== null && hostPending === pendingAtStop && h &&
            h.evidence.failure === null && h.outstandingRequestId === null) {
          hostPending = null;
          if (pendingAtStop.type === T.INVOKE) {
            commandsCanceled += 1;
            replyWorker(pendingAtStop.workerId, EMPTY);
          }
        }
        finishHost();
      });
    }
    finishHost();
  }
  function broken(side, reason) {
    remember(side, reason === 'PROTOCOL' ? 'SERVICE_STATUS_PROTOCOL_FAILED' : 'SERVICE_STATUS_PEER_LOSS');
    if (side === 'host' && hostPending?.type === T.INVOKE) nativeUnknown = true;
    if (!committed) return;
    (side === 'worker' ? w : h)?.dispose();
    if (side === 'host') w?.dispose(); // Actual EOF/error, never synthetic H bytes.
    releaseWorkerInput();
    if (!sealed) revoke(reason);
  }
  const peerStop = (bytes, side) => {
    const reason = bytes.toString('utf8');
    if (side === 'worker') {
      // The fixed W entrypoint/core never calls bridge.stop(). The bridge only
      // observes F STOP/RESULT snapshots; its optional low-level stop method
      // accepts arbitrary bytes and is not caller/deadline authority. Tolerate
      // only an echo of an ALREADY established shared reason, never a new one.
      const decision = budget.decision();
      if (decision.state === 'stopped' && reason === decision.reason) { syncStop(); return; }
      broken('worker', 'PROTOCOL');
      return;
    }
    if (side === 'host' && reason === 'OUTPUT_LIMIT') {
      // Operational failure, not malformed framing or clean cancellation. H
      // still owes the admitted command's actual RESULT and checked cleanup.
      remember('host-output', 'SERVICE_STATUS_OUTPUT_LIMIT');
      if (!sealed) revoke('OUTPUT_LIMIT');
      return;
    }
    if (reason === revoked) return; // RESULT may snapshot our own earlier STOP.
    if (side === 'host' && !['DEADLINE', 'SIGNAL'].includes(reason)) { broken('host', 'PROTOCOL'); return; }
    if (sealed) return;
    revoke(reason === 'DEADLINE' ? 'DEADLINE' : 'H_SIGNAL');
  };
  const checkpoint = () => {
    if (!activated || revoked !== null || sealed) return false;
    if (w?.stopEvidence !== null && w?.stopEvidence !== undefined) { peerStop(w.stopEvidence, 'worker'); return false; }
    if (h?.stopEvidence !== null && h?.stopEvidence !== undefined) { peerStop(h.stopEvidence, 'host'); return false; }
    if (h?.evidence.failure) { broken('host', 'PEER_LOSS'); return false; }
    for (const [actor, side] of [[worker, 'worker'], [host, 'host']]) {
      if (actor.stdio[3].destroyed || actor.stdio[3].closed) { broken(side, 'PEER_LOSS'); return false; }
    }
    // One OPEN-preserving atomic fence admits exactly the next sync action.
    const state = budget.checkpoint();
    return state.admitted && revoked === null && !sealed;
  };
  const syncStop = () => {
    const decision = budget.decision();
    if (decision.state === 'stopped') revoke(STOP_REASONS.has(decision.reason) ? decision.reason : 'PROTOCOL');
  };
  const grantCheck = () => {
    if (pendingCheck === null || !hostReady) return;
    const id = pendingCheck;
    pendingCheck = null;
    if (!checkpoint()) { syncStop(); replyWorker(id, EMPTY); return; }
    if (replyWorker(id, EMPTY)) initialGranted = true;
  };
  const forward = (event) => {
    if (revoked !== null) { replyWorker(event.requestId, EMPTY); return; }
    if (!hostReady || !initialGranted || hostPending !== null) { broken('worker', 'PROTOCOL'); return; }
    if (hostId === STATUS_PROTOCOL.maximumUint64) { broken('host', 'PROTOCOL'); return; }
    const id = hostId + 1n;
    if (!checkpoint()) { syncStop(); replyWorker(event.requestId, EMPTY); return; }
    hostId = id;
    hostPending = { type: T.INVOKE, hostId, workerId: event.requestId };
    commandsForwarded += 1;
    send(h, () => h.enqueue({ type: T.INVOKE, requestId: hostId, payload: event.payload }), 'host');
  };
  const onWorker = (event) => {
    if (event.type === T.STOP) peerStop(event.payload, 'worker');
    else if (event.type === T.CHECK) {
      if (workerDone || pendingCheck !== null) { broken('worker', 'PROTOCOL'); return; }
      pendingCheck = event.requestId;
      if (revoked !== null) { pendingCheck = null; replyWorker(event.requestId, EMPTY); }
      else grantCheck();
    } else if (event.type === T.INVOKE) forward(event);
    else if (event.type === T.DONE) {
      if (hostPending?.type === T.INVOKE || pendingCheck !== null) { broken('worker', 'PROTOCOL'); return; }
      try {
        const parsed = parseCanonicalJsonBytes(event.payload, JSON_LIMITS);
        if (parsed.operation !== 'status' ||
            (parsed.status === 'ok' && (!initialGranted ||
              TARGET_KEYS.some((key) => parsed.receipt?.[key] !== expectedTarget[key]))) ||
            !canonicalServiceReceipt(parsed).equals(event.payload)) throw new Error('receipt');
        receipt = parsed;
        // Preserve the worker's store/write uncertainty before any outer
        // transport/actor failure can independently increase public ambiguity.
        computationAmbiguous = parsed.status === 'refused' && parsed.ambiguous;
      } catch { broken('worker', 'PROTOCOL'); return; }
      computationSettled = true;
      // The V2 bootstrap also binds the canonical result to the original
      // deployment and finishes its typed observation before OPEN->SEALED.
      budget.seal(receipt);
      const decision = budget.decision();
      sealed = decision.state === 'sealed';
      if (!sealed) syncStop();
      workerDone = true;
      if (receipt.status !== 'ok') remember('computation', receipt.code, false);
      send(w, () => w.acknowledge(), 'worker');
      finishHost();
    } else broken('worker', 'PROTOCOL');
  };
  const onHost = (event) => {
    if (event.type === T.STOP) { peerStop(event.payload, 'host'); return; }
    if (event.type === T.ACK) return;
    if (event.type !== T.RESULT || hostPending === null || event.requestId !== hostPending.hostId) {
      broken('host', 'PROTOCOL'); return;
    }
    const request = hostPending;
    hostPending = null;
    if (event.stop !== null) peerStop(event.stop, 'host');
    if (request.type === T.CHECK) {
      if (!event.canceled && event.stop === null && event.payload.length === 0) { hostReady = true; grantCheck(); }
      else if (!event.canceled && event.payload.length !== 0) broken('host', 'PROTOCOL');
    } else {
      if (event.canceled) commandsCanceled += 1;
      else {
        try {
          lastCommand = commandEvidence(event.payload);
          commandsSettled += 1;
          if (lastCommand.kind === 1 && lastCommand.code === 0 && lastCommand.signal === 0 && lastCommand.flags === 1023) {
            commandsSucceeded += 1;
          }
          nativeComplete = nativeComplete && lastCommand.flags === 1023;
        } catch { nativeUnknown = true; remember('host-result', 'SERVICE_STATUS_NATIVE_UNRESOLVED'); revoke('PROTOCOL'); }
      }
      replyWorker(request.workerId, event.payload); // An admitted command owes its actual bytes even after STOP.
    }
    finishHost();
  };

  const observeActor = (actor, side) => {
    const close = deferred(), exit = deferred();
    const outputs = [actor.stdout, actor.stderr].map((stream) => {
      const done = deferred();
      listen(stream, 'end', done.resolve);
      listen(stream, 'close', done.resolve);
      return done.promise;
    });
    const state = { exit: null, close: null, error: false, stdoutBytes: 0, stderrBytes: 0,
      stdoutEof: false, stderrEof: false, report: null };
    let reportChunks = [];
    let reportOverflow = false;
    listen(actor.stdout, 'data', (bytes) => {
      if (!Buffer.isBuffer(bytes)) { remember(`${side}-stdout`, 'SERVICE_STATUS_OUTPUT_INVALID'); revoke('PROTOCOL'); return; }
      const limit = side === 'worker' ? REPORT_LIMIT : OUTPUT_LIMIT;
      state.stdoutBytes = Math.min(limit + 1, state.stdoutBytes + bytes.length);
      if (state.stdoutBytes > limit) {
        reportChunks = []; reportOverflow = true;
        remember(`${side}-stdout`, 'SERVICE_STATUS_OUTPUT_LIMIT'); revoke('PROTOCOL');
      } else if (side === 'worker') reportChunks.push(Buffer.from(bytes));
    });
    listen(actor.stderr, 'data', (bytes) => {
      if (!Buffer.isBuffer(bytes)) { remember(`${side}-stderr`, 'SERVICE_STATUS_OUTPUT_INVALID'); revoke('PROTOCOL'); return; }
      state.stderrBytes = Math.min(OUTPUT_LIMIT + 1, state.stderrBytes + bytes.length);
      if (state.stderrBytes > OUTPUT_LIMIT) { remember(`${side}-stderr`, 'SERVICE_STATUS_OUTPUT_LIMIT'); revoke('PROTOCOL'); }
    });
    listen(actor.stdout, 'end', () => {
      state.stdoutEof = true;
      if (side === 'worker') {
        try {
          if (reportOverflow) throw new Error('overflow');
          state.report = workerReport(Buffer.concat(reportChunks));
          if (!state.report.computationSettled || !state.report.protocolSettled ||
              !state.report.bridgeClose.explicitlyClosed) remember('worker-report', 'SERVICE_STATUS_BRIDGE_UNRESOLVED');
          if (!state.report.moduleClose.explicitlyClosed) remember('worker-report', 'SERVICE_STATUS_MODULE_UNRESOLVED');
          if (!state.report.canonicalModuleClose.explicitlyClosed) remember('worker-report', 'SERVICE_STATUS_CANONICAL_MODULE_UNRESOLVED');
        } catch { remember('worker-report', 'SERVICE_STATUS_REPORT_INVALID'); revoke('PROTOCOL'); }
        reportChunks = [];
      }
    });
    listen(actor.stderr, 'end', () => { state.stderrEof = true; });
    for (const stream of [actor.stdout, actor.stderr]) {
      listen(stream, 'error', () => { remember(`${side}-output`, 'SERVICE_STATUS_IO_FAILED'); revoke('PEER_LOSS'); });
    }
    let neverStarted = false;
    listen(actor, 'error', () => {
      state.error = true;
      if (actor instanceof ChildProcess && actor.pid === undefined) {
        neverStarted = true;
        remember(`${side}-spawn`, 'SERVICE_STATUS_SPAWN_FAILED');
      }
      broken(side, 'PEER_LOSS');
    });
    listen(actor, 'exit', (code, signal) => {
      state.exit = Object.freeze({ code: Number.isInteger(code) ? code : null,
        signal: ['SIGINT', 'SIGTERM', 'SIGKILL'].includes(signal) ? signal : signal ? 'OTHER' : null });
      exit.resolve();
      if (code !== 0 || signal != null || !(side === 'worker' ? workerDone : hostDone)) broken(side, 'PEER_LOSS');
    });
    listen(actor, 'close', (code, signal) => {
      state.close = Object.freeze({ code: Number.isInteger(code) ? code : null, signaled: signal != null });
      if (code !== 0 || signal != null) broken(side, 'PEER_LOSS');
      if (neverStarted) exit.resolve();
      close.resolve();
    });
    return { state, closed: Promise.all([close.promise, exit.promise, ...outputs]) };
  };

  const rollback = () => {
    if (committed) throw new TypeError('committed status session cannot roll back');
    if (rollbackPromise === null) {
      rolledBack = true;
      rollbackPromise = Promise.all([listeners.retire(), inputListeners.retire(), w?.rollback(), h?.rollback()]);
    }
    return rollbackPromise;
  };
  try {
    if (workerInput !== null) {
      inputListeners.listen(workerInput, 'error', () => {
        inputEvidence.failed = true;
        remember('worker-input', 'SERVICE_STATUS_IO_FAILED');
        if (!sealed) revoke('PEER_LOSS');
      });
      inputListeners.listen(workerInput, 'finish', () => { inputEvidence.endObserved = true; });
      inputListeners.listen(workerInput, 'close', () => { inputEvidence.closeObserved = true; inputClosed.resolve(); });
    }
    if (workerInput === null || workerInput.closed === true) inputClosed.resolve();
    w = createStatusTransport({ stream: worker.stdio[3], nonce, role: 'responder', ownership: 'owned', onEvent: onWorker, deferred: true });
    h = createStatusTransport({ stream: host.stdio[3], nonce, role: 'requester', ownership: 'owned', onEvent: onHost, deferred: true });
    w.prepare();
    h.prepare();
    ws = observeActor(worker, 'worker');
    hs = observeActor(host, 'host');
    listen(budget.signal, 'abort', () => { if (activated && !sealed) syncStop(); });
    prepared = failure === null;
  } catch { remember('setup', 'SERVICE_STATUS_SETUP_FAILED'); }

  const startInput = () => {
    if (requestInput === null) { inputSlot.settled.resolve(); return; }
    try {
      inputSlot.lease = beginServiceOutputInternal(workerInput, requestInput, { beforeWrite: checkpoint });
      const lease = inputSlot.lease;
      const delivered = lease.completion.then(() => {
        if (workerInput.destroyed || workerInput.closed) throw new Error('private input closed');
        inputSlot.endAttempted = true;
        workerInput.end(); // Retirement, not a new work grant; no extra callback is invoked.
      });
      void Promise.all([delivered.catch(() => {
        if (lease.evidence.writeInvoked) { inputSlot.failed = true; remember('worker-input', 'SERVICE_STATUS_IO_FAILED'); }
        syncStop();
        if (!sealed && budget.decision().state === 'open') revoke('PEER_LOSS');
        releaseWorkerInput();
      }), lease.ownershipSettled]).then(() => inputSlot.settled.resolve());
    } catch {
      inputSlot.failed = true;
      remember('worker-input', 'SERVICE_STATUS_IO_FAILED');
      if (!sealed) revoke('PEER_LOSS');
      releaseWorkerInput();
      inputSlot.settled.resolve();
    }
  };
  const collect = async () => {
    await Promise.all([w.delivery, h.delivery, w.closed, h.closed, w.ownershipSettled, h.ownershipSettled,
      ws.closed, hs.closed, inputClosed.promise, inputSlot.settled.promise]);
    w.dispose(); h.dispose();
    await Promise.all([listeners.retire(), inputListeners.retire()]);
    const workerTransport = transportEvidence(w), hostTransport = transportEvidence(h);
    const transportClean = (e) => e.protocolSettled && e.outboundDelivered && e.readableEnded &&
      e.closeObserved && !e.closeHadError && !e.failed;
    const actorClean = (s) => !s.error && s.exit?.code === 0 && s.exit.signal === null &&
      s.close?.code === 0 && !s.close.signaled && s.stdoutEof && s.stderrEof;
    const actorClosed = (s) => s.exit !== null && s.close !== null && s.stdoutEof && s.stderrEof;
    const transportClosed = (e) => e.readableEnded && e.closeObserved;
    if (!transportClean(workerTransport) || !transportClean(hostTransport) || !actorClean(ws.state) || !actorClean(hs.state)) {
      remember('settlement', 'SERVICE_STATUS_UNSETTLED');
    }
    if (!ws.state.report?.bridgeClose.explicitlyClosed || !ws.state.report?.computationSettled || !ws.state.report?.protocolSettled) {
      remember('worker-report', 'SERVICE_STATUS_BRIDGE_UNRESOLVED');
    }
    if (!ws.state.report?.moduleClose.explicitlyClosed) remember('worker-report', 'SERVICE_STATUS_MODULE_UNRESOLVED');
    if (!ws.state.report?.canonicalModuleClose.explicitlyClosed) remember('worker-report', 'SERVICE_STATUS_CANONICAL_MODULE_UNRESOLVED');
    // Only H's documented clean exit0 certifies its checked native closes.
    // Actual exit3 (or any other nonzero/signal) cannot be promoted by fd3 EOF.
    const hostExplicitlyClosed = transportClean(hostTransport) && actorClean(hs.state);
    const nativeSettled = nativeComplete && !nativeUnknown && hostPending === null && commandsForwarded === commandsSettled;
    if (!nativeSettled) remember('native', 'SERVICE_STATUS_NATIVE_UNRESOLVED');
    const cleanupConfirmed = receipt !== null && !computationAmbiguous && preparation.cleanupConfirmed &&
      transportClosed(workerTransport) && hostExplicitlyClosed &&
      actorClosed(ws.state) && ws.state.report?.bridgeClose.explicitlyClosed === true &&
      ws.state.report?.moduleClose.explicitlyClosed === true && ws.state.report?.canonicalModuleClose.explicitlyClosed === true &&
      nativeSettled && (workerInput === null || inputEvidence.closeObserved);
    const settlementConfirmed = !settlementFailed && cleanupConfirmed && transportClean(workerTransport) && actorClean(ws.state) &&
      ws.state.report?.computationSettled === true && ws.state.report?.protocolSettled === true &&
      !inputEvidence.failed && !inputSlot.failed;
    const decision = budget.decision();
    const ok = failure === null && decision.state === 'sealed' && receipt?.status === 'ok' && computationSettled && settlementConfirmed;
    if (receipt?.status === 'ok' && !ok) {
      const code = ABORT_REASONS.has(decision.reason) ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED';
      receipt = Object.freeze({ status: 'refused', operation: 'status', code,
        message: ERROR_MESSAGES[code], writes: receipt.writes, ambiguous: true });
    } else if (receipt?.status === 'refused' && (!settlementConfirmed || receipt.writes > 0)) {
      receipt = Object.freeze({ ...receipt, ambiguous: true });
    }
    const submitted = inputSlot.lease?.evidence.writeInvoked === true;
    return Object.freeze({ ok, receipt, computationSettled, failure, stop: revoked, decision,
      writes: Object.freeze({ state: !computationAmbiguous && (receipt !== null || (!submitted && !initialGranted)) ?
        'confirmed' : 'unknown', count: receipt?.writes ?? 0 }),
      cleanupConfirmed, retirementConfirmed: true, preparation,
      worker: Object.freeze({ ...ws.state, transport: workerTransport,
        input: Object.freeze({ ...inputEvidence, requestSubmitted: submitted, endAttempted: inputSlot.endAttempted,
          lease: inputSlot.lease?.evidence ?? null }) }),
      host: Object.freeze({ ...hs.state, transport: hostTransport, explicitlyClosed: hostExplicitlyClosed,
        commandsForwarded, commandsSettled, commandsSucceeded, commandsCanceled, nativeSettled, nativeUnknown, lastCommand }) });
  };
  return Object.freeze({
    prepared,
    rollback,
    commit() {
      if (!prepared || committed || rolledBack) throw new TypeError('invalid status session commit');
      committed = true;
      return Object.freeze({ outcome: outcome.promise, activate() {
        if (activated) throw new TypeError('status session already activated');
        activated = true;
        // Every observer and the empty input-lease slot already has an owner.
        for (const [transport, side] of [[w, 'worker'], [h, 'host']]) {
          transport.activate();
          void transport.delivery.then((e) => { if (e.failure) broken(side, 'PROTOCOL'); });
          void transport.closed.then((e) => { if (e.failure) broken(side, 'PEER_LOSS'); });
        }
        if (budget.decision().state === 'stopped') syncStop();
        else if (checkpoint()) {
          hostId = 1n;
          hostPending = { type: T.CHECK, hostId };
          send(h, () => h.enqueue({ type: T.CHECK, requestId: hostId, payload: EMPTY }), 'host');
        } else syncStop();
        startInput();
        void collect().then(outcome.resolve);
      } });
    },
  });
}

// Direct private callers already own both handles and request production. The
// operation owner uses prepare/commit itself to retain acquisition on failure.
export async function runStatusActorSessionInternal(options) {
  const prepared = prepareStatusActorSessionInternal(options);
  if (!prepared.prepared) {
    await prepared.rollback();
    throw new TypeError('private status session preparation failed');
  }
  const committed = prepared.commit();
  committed.activate();
  return committed.outcome;
}
