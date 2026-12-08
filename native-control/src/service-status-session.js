import { parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { ChildProcess } from 'node:child_process';
import { constants } from 'node:os';
import { canonicalServiceReceipt } from './service-cli.js';
import { STATUS_MESSAGE_TYPE as T, STATUS_PROTOCOL } from './service-status-protocol.js';
import { createStatusTransport } from './service-status-transport.js';

const EMPTY = Buffer.alloc(0);
const OUTPUT_LIMIT = 64 * 1024;
const REPORT_LIMIT = 4096;
const JSON_LIMITS = { maxBytes: STATUS_PROTOCOL.maximumPayloadBytes, maxDepth: 64, maxNodes: 100_000 };
const MAX_NS = (1n << 64n) - 1n;

function exact(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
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

// Interpret closure evidence only; argv and command output remain opaque to F.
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
          (code === 0xffffffff && signal >= 1 && signal <= 64)))))) {
    throw new Error('result');
  }
  return Object.freeze({ kind, stage, errno, code, signal, flags, adopted, stdoutBytes, stderrBytes });
}

function transportEvidence(transport) {
  const e = transport.evidence;
  return Object.freeze({ protocolSettled: e.protocolSettled, outboundDelivered: e.outboundDelivered,
    readableEnded: e.readableEnded, closeObserved: e.closeObserved, closeHadError: e.closeHadError,
    failed: e.failure !== null });
}

/**
 * Private F composition ONLY. The caller has already qualified and started W/H,
 * their private owned fd3 streams and the supplied CLOCK_MONOTONIC budget. In
 * particular this function is not a launcher, qualifier or production entrypoint.
 * A clean protocol/actor shutdown and a refused service receipt are independent.
 * W's private report requires separate bridgeClose, moduleClose (fd5) and
 * canonicalModuleClose (fd6) evidence; neither module closure nor actor exit
 * contributes to H native settlement.
 * No timer, kill, process-death inference or ACK substitutes for explicit closure.
 */
export async function runStatusActorSessionInternal({ worker, host, nonce, budget } = {}) {
  if (!budget || typeof budget.checkpoint !== 'function' || typeof budget.stop !== 'function' ||
      typeof budget.seal !== 'function' || typeof budget.observeFinalClock !== 'function' || !budget.signal ||
      !worker || !host || worker === host || worker.stdio?.[3] === host.stdio?.[3]) {
    throw new TypeError('invalid private status actor session');
  }
  for (const actor of [worker, host]) {
    if (typeof actor.on !== 'function' || typeof actor.removeListener !== 'function' ||
        !actor.stdout || !actor.stderr || !actor.stdio?.[3]) throw new TypeError('invalid private status actor');
  }
  const workerInput = worker.stdin ?? null;
  if (workerInput !== null && (workerInput === process.stdin || typeof workerInput.on !== 'function' ||
      typeof workerInput.removeListener !== 'function' || typeof workerInput.destroy !== 'function')) {
    throw new TypeError('invalid owned private worker input');
  }
  let failure = null;
  let receipt = null;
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
  let commandsCanceled = 0;
  let nativeUnknown = false;
  let nativeComplete = true;
  let lastCommand = null;
  let reconciliationScheduled = false;
  let w;
  let h;
  const inputEvidence = { present: workerInput !== null, releaseAttempted: false,
    closeObserved: workerInput?.closed === true, failed: false };
  let resolveInput;
  const inputClosed = workerInput === null ? Promise.resolve() :
    new Promise((resolve) => { resolveInput = resolve; });
  const removers = [];
  let teardownStarted = false;
  const teardown = () => {
    if (teardownStarted) return;
    teardownStarted = true;
    sealed = true;
    let teardownFailed = false;
    let teardownError;
    for (const action of [() => budget.seal(), ...removers, () => w?.dispose(), () => h?.dispose()]) {
      try { action(); } catch (error) {
        if (!teardownFailed) { teardownFailed = true; teardownError = error; }
      }
    }
    if (teardownFailed) throw teardownError;
  };
  const remember = (phase, code) => { failure ??= Object.freeze({ phase, code }); };
  const listen = (emitter, name, callback) => {
    if (typeof emitter.addEventListener === 'function') {
      emitter.addEventListener(name, callback);
      removers.push(() => emitter.removeEventListener(name, callback));
    } else {
      emitter.on(name, callback);
      removers.push(() => emitter.removeListener(name, callback));
    }
  };
  const send = (transport, action, side) => {
    if (!transport || transport.evidence.failure !== null) return false;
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
    if (sealed || workerInput === null || inputEvidence.releaseAttempted || workerInput.destroyed ||
        inputEvidence.closeObserved) return;
    inputEvidence.releaseAttempted = true;
    // Destroy, rather than queue end behind a retained producer write. This
    // private parent pipe belongs to the actor session, never public stdin.
    // Its closure only releases bootstrap input; it proves no native cleanup.
    try { workerInput.destroy(); }
    catch { inputEvidence.failed = true; remember('worker-input', 'SERVICE_STATUS_IO_FAILED'); }
  };
  function revoke(reason) {
    if (revoked === null) revoked = reason;
    remember('revocation', ['SIGINT', 'SIGTERM', 'DEADLINE'].includes(reason) ?
      'SERVICE_ABORTED' : 'SERVICE_STATUS_SESSION_REVOKED');
    budget.stop(reason);
    // H revocation is never gated on W's CHECK, RESULT, DONE or ACK.
    stopTransport(h, 'host');
    stopTransport(w, 'worker');
    releaseWorkerInput();
    if (pendingCheck !== null) {
      const id = pendingCheck;
      pendingCheck = null;
      replyWorker(id, EMPTY); // sticky STOP, not a checkpoint grant
    }
    // receive() decodes a whole event batch before dispatching callbacks. A
    // coalesced STOP + actual RESULT can therefore expose null correlation
    // during the STOP callback. Retire only after that batch has dispatched;
    // otherwise we would replace a real admitted command result with EMPTY.
    if (!reconciliationScheduled) {
      reconciliationScheduled = true;
      const pendingAtStop = hostPending;
      queueMicrotask(() => {
        reconciliationScheduled = false;
        // STOP can also retract a genuinely unstarted request, for which H owes
        // no RESULT. This is cancellation, NEVER native command-close proof.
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
    const transport = side === 'worker' ? w : h;
    // Destroy only our owned endpoint; its actual close remains separately
    // awaited. Never invent an H RESULT to release a blocked native W.
    transport?.dispose();
    revoke(reason);
    if (side === 'host') w?.dispose(); // real EOF/error, not fabricated RESULT
  }
  const checkpoint = () => {
    // A later STOP in the same decoded batch is already sticky even when its
    // callback has not run. Never grant from an earlier CHECK/INVOKE callback.
    if (revoked !== null || sealed) return false;
    if ((w && w.stopEvidence !== null) || (h && h.stopEvidence !== null)) {
      remember('peer-stop', 'SERVICE_ABORTED');
      revoke('PEER_LOSS');
      return false;
    }
    if (h?.evidence.failure) { broken('host', 'PEER_LOSS'); return false; }
    const state = budget.checkpoint();
    if (!state.admitted || revoked !== null || sealed) return false;
    return true;
  };
  const grantCheck = () => {
    if (pendingCheck === null || !hostReady) return;
    if (!checkpoint()) { revoke(budget.signal.reason?.reason ?? 'PROTOCOL'); return; }
    const id = pendingCheck;
    pendingCheck = null;
    if (replyWorker(id, EMPTY)) initialGranted = true;
  };
  const forward = (event) => {
    if (revoked !== null) { replyWorker(event.requestId, EMPTY); return; }
    if (!hostReady || !initialGranted || hostPending !== null) { broken('worker', 'PROTOCOL'); return; }
    if (!checkpoint()) {
      revoke(budget.signal.reason?.reason ?? 'PROTOCOL');
      replyWorker(event.requestId, EMPTY);
      return;
    }
    if (hostId === STATUS_PROTOCOL.maximumUint64) { broken('host', 'PROTOCOL'); return; }
    hostId += 1n;
    hostPending = { type: T.INVOKE, hostId, workerId: event.requestId };
    commandsForwarded += 1;
    send(h, () => h.enqueue({ type: T.INVOKE, requestId: hostId, payload: event.payload }), 'host');
  };
  const onWorker = (event) => {
    if (event.type === T.STOP) { remember('worker', 'SERVICE_ABORTED'); revoke('PEER_LOSS'); }
    else if (event.type === T.CHECK) {
      if (workerDone || pendingCheck !== null) { broken('worker', 'PROTOCOL'); return; }
      pendingCheck = event.requestId;
      if (revoked !== null) { const id = pendingCheck; pendingCheck = null; replyWorker(id, EMPTY); }
      else grantCheck();
    } else if (event.type === T.INVOKE) forward(event);
    else if (event.type === T.DONE) {
      if (hostPending?.type === T.INVOKE || pendingCheck !== null) { broken('worker', 'PROTOCOL'); return; }
      try {
        const parsed = parseCanonicalJsonBytes(event.payload, JSON_LIMITS);
        if (parsed.operation !== 'status' || parsed.writes !== 0 ||
            (parsed.status === 'ok' && !initialGranted) ||
            !canonicalServiceReceipt(parsed).equals(event.payload)) throw new Error('receipt');
        receipt = parsed;
      } catch { broken('worker', 'PROTOCOL'); return; }
      computationSettled = true;
      // seal samples the same absolute deadline once; afterward even signals
      // arriving during report/EOF/close collection cannot relabel the work.
      budget.seal();
      sealed = true;
      workerDone = true;
      if (receipt.status !== 'ok') remember('computation', receipt.code);
      send(w, () => w.acknowledge(), 'worker');
      finishHost();
    } else broken('worker', 'PROTOCOL');
  };
  const onHost = (event) => {
    if (event.type === T.STOP) { remember('host', 'SERVICE_ABORTED'); revoke('PEER_LOSS'); return; }
    if (event.type === T.ACK) return;
    if (event.type !== T.RESULT || hostPending === null || event.requestId !== hostPending.hostId) {
      broken('host', 'PROTOCOL'); return;
    }
    const request = hostPending;
    hostPending = null;
    if (event.stop !== null) { remember('host', 'SERVICE_ABORTED'); revoke('PEER_LOSS'); }
    if (request.type === T.CHECK) {
      if (!event.canceled && event.stop === null && event.payload.length === 0) {
        hostReady = true;
        grantCheck();
      } else if (!event.canceled && event.payload.length !== 0) broken('host', 'PROTOCOL');
    } else {
      if (event.canceled) commandsCanceled += 1;
      else {
        try {
          lastCommand = commandEvidence(event.payload);
          commandsSettled += 1;
          nativeComplete = nativeComplete && lastCommand.flags === 1023;
        }
        catch { nativeUnknown = true; remember('host-result', 'SERVICE_STATUS_NATIVE_UNRESOLVED'); revoke('PROTOCOL'); }
      }
      // Even after STOP an admitted command retires with H's ACTUAL bytes.
      replyWorker(request.workerId, event.payload);
    }
    finishHost();
  };

  const observeActor = (actor, side) => {
    let resolveClose;
    const closed = new Promise((resolve) => { resolveClose = resolve; });
    let resolveExit;
    const exited = new Promise((resolve) => { resolveExit = resolve; });
    const outputs = [actor.stdout, actor.stderr].map((stream) => new Promise((resolve) => {
      listen(stream, 'end', resolve);
      listen(stream, 'close', resolve); // Terminal close without EOF is not successful cleanup.
    }));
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
          if (!state.report.canonicalModuleClose.explicitlyClosed) {
            remember('worker-report', 'SERVICE_STATUS_CANONICAL_MODULE_UNRESOLVED');
          }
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
      // A failed Node spawn has no PID and emits error -> close, not exit.
      // An error on an existing child (e.g. a failed send) makes no such claim.
      if (actor instanceof ChildProcess && actor.pid === undefined) {
        neverStarted = true;
        remember(`${side}-spawn`, 'SERVICE_STATUS_SPAWN_FAILED');
      }
      broken(side, 'PEER_LOSS');
    });
    listen(actor, 'exit', (code, signal) => {
      state.exit = Object.freeze({ code: Number.isInteger(code) ? code : null,
        signal: signal === 'SIGINT' || signal === 'SIGTERM' || signal === 'SIGKILL' ? signal : signal ? 'OTHER' : null });
      resolveExit();
      if (code !== 0 || signal != null || !(side === 'worker' ? workerDone : hostDone)) broken(side, 'PEER_LOSS');
    });
    listen(actor, 'close', (code, signal) => {
      state.close = Object.freeze({ code: Number.isInteger(code) ? code : null, signaled: signal != null });
      if (code !== 0 || signal != null) broken(side, 'PEER_LOSS');
      // An actor close does not stand in for fd3 close, EOF or bridge.close().
      // Only waive the impossible exit wait; keep exit evidence null.
      if (neverStarted) resolveExit();
      resolveClose();
    });
    return { state, closed: Promise.all([closed, exited, ...outputs]) };
  };

  try {
    if (workerInput !== null) {
      const onInputError = () => {
        inputEvidence.failed = true;
        remember('worker-input', 'SERVICE_STATUS_IO_FAILED');
        if (!sealed) revoke('PEER_LOSS');
      };
      const detachInput = () => {
        workerInput.removeListener('error', onInputError);
        workerInput.removeListener('close', onInputClose);
        resolveInput();
      };
      let inputRetirementScheduled = false;
      const onInputClose = () => {
        inputEvidence.closeObserved = true;
        // Keep our error guard through queued write callbacks and nextTick
        // errors. A still-open owned pipe retains its owner indefinitely.
        if (!inputRetirementScheduled) {
          inputRetirementScheduled = true;
          setImmediate(detachInput);
        }
      };
      workerInput.on('error', onInputError);
      workerInput.on('close', onInputClose);
      if (workerInput.closed === true) onInputClose();
    }
    w = createStatusTransport({ stream: worker.stdio[3], nonce, role: 'responder', ownership: 'owned', onEvent: onWorker });
    h = createStatusTransport({ stream: host.stdio[3], nonce, role: 'requester', ownership: 'owned', onEvent: onHost });
    const ws = observeActor(worker, 'worker');
    const hs = observeActor(host, 'host');
    for (const [transport, side] of [[w, 'worker'], [h, 'host']]) {
      transport.delivery.then((evidence) => { if (evidence.failure) broken(side, 'PROTOCOL'); });
      transport.closed.then((evidence) => { if (evidence.failure) broken(side, 'PEER_LOSS'); });
    }
    const onAbort = () => {
      if (sealed) return;
      const reason = budget.signal.reason?.reason;
      remember('budget', reason === 'SIGINT' || reason === 'SIGTERM' || reason === 'DEADLINE' ?
        'SERVICE_ABORTED' : 'SERVICE_STATUS_BUDGET_FAILED');
      revoke(['SIGINT', 'SIGTERM', 'DEADLINE', 'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS'].includes(reason) ? reason : 'PROTOCOL');
    };
    listen(budget.signal, 'abort', onAbort);
    for (const signal of ['SIGINT', 'SIGTERM']) listen(process, signal, () => { if (!sealed) budget.stop(signal); });
    // An empty H CHECK proves initialization only, not executable or service
    // authority. The producer must qualify all artifacts before calling F.
    if (budget.signal.aborted) onAbort();
    else if (checkpoint()) {
      hostId = 1n;
      hostPending = { type: T.CHECK, hostId };
      send(h, () => h.enqueue({ type: T.CHECK, requestId: hostId, payload: EMPTY }), 'host');
    }
    await Promise.all([w.delivery, h.delivery, w.closed, h.closed,
      w.ownershipSettled, h.ownershipSettled, ws.closed, hs.closed, inputClosed]);
    const workerTransport = transportEvidence(w);
    const hostTransport = transportEvidence(h);
    const transportClean = (e) => e.protocolSettled && e.outboundDelivered && e.readableEnded &&
      e.closeObserved && !e.closeHadError && !e.failed;
    const actorClean = (s) => !s.error && s.exit?.code === 0 && s.exit.signal === null &&
      s.close?.code === 0 && !s.close.signaled && s.stdoutEof && s.stderrEof;
    const transportClosed = (e) => e.readableEnded && e.closeObserved;
    const actorClosed = (s) => s.exit !== null && s.close !== null && s.stdoutEof && s.stderrEof;
    if (!transportClean(workerTransport) || !transportClean(hostTransport) || !actorClean(ws.state) || !actorClean(hs.state)) {
      remember('settlement', 'SERVICE_STATUS_UNSETTLED');
    }
    if (!ws.state.report?.bridgeClose.explicitlyClosed || !ws.state.report?.computationSettled || !ws.state.report?.protocolSettled) {
      remember('worker-report', 'SERVICE_STATUS_BRIDGE_UNRESOLVED');
    }
    if (!ws.state.report?.moduleClose.explicitlyClosed) {
      remember('worker-report', 'SERVICE_STATUS_MODULE_UNRESOLVED');
    }
    if (!ws.state.report?.canonicalModuleClose.explicitlyClosed) {
      remember('worker-report', 'SERVICE_STATUS_CANONICAL_MODULE_UNRESOLVED');
    }
    const hostExplicitlyClosed = transportClosed(hostTransport) && actorClosed(hs.state);
    const nativeSettled = nativeComplete && !nativeUnknown && hostPending === null && commandsForwarded === commandsSettled;
    if (!nativeSettled) remember('native', 'SERVICE_STATUS_NATIVE_UNRESOLVED');
    const cleanupConfirmed = transportClosed(workerTransport) && hostExplicitlyClosed && actorClosed(ws.state) &&
      ws.state.report?.bridgeClose.explicitlyClosed === true && ws.state.report?.moduleClose.explicitlyClosed === true &&
      ws.state.report?.canonicalModuleClose.explicitlyClosed === true &&
      nativeSettled && (workerInput === null || inputEvidence.closeObserved);
    teardown();
    // Both transport ownership promises and owned-input retirement have already
    // completed. Neither failed delivery nor actor exit supplies that evidence.
    let finalClock = Object.freeze({ state: 'not-observed', observedNs: null, reason: 'CLEANUP_UNCONFIRMED' });
    if (cleanupConfirmed) {
      try {
        const observation = budget.observeFinalClock();
        if (!observation || !Object.isFrozen(observation) ||
            Reflect.ownKeys(observation).some((key) => typeof key !== 'string' ||
              !Object.hasOwn(Object.getOwnPropertyDescriptor(observation, key), 'value')) ||
            Reflect.ownKeys(observation).length !== (observation.state === 'observed' ? 2 : 3) ||
            (!(exact(observation, ['state', 'observedNs']) && observation.state === 'observed' &&
              typeof observation.observedNs === 'bigint' && observation.observedNs > 0n && observation.observedNs <= MAX_NS) &&
            !(exact(observation, ['state', 'observedNs', 'code']) && observation.state === 'failed' &&
              observation.observedNs === null && observation.code === 'CLOCK_FAILED'))) throw new Error('clock');
        finalClock = observation;
      } catch { finalClock = Object.freeze({ state: 'failed', observedNs: null, code: 'CLOCK_FAILED' }); }
    }
    if (finalClock.state !== 'observed') remember('final-clock', 'SERVICE_STATUS_BUDGET_FAILED');
    return Object.freeze({ ok: failure === null && revoked === null && receipt?.status === 'ok' && computationSettled &&
      nativeSettled && ws.state.report?.canonicalModuleClose.explicitlyClosed === true && finalClock.state === 'observed',
      receipt, computationSettled, failure, stop: revoked, finalClock,
      worker: Object.freeze({ ...ws.state, transport: workerTransport, input: Object.freeze({ ...inputEvidence }) }),
      host: Object.freeze({ ...hs.state, transport: hostTransport, explicitlyClosed: hostExplicitlyClosed,
        commandsForwarded, commandsSettled, commandsCanceled, nativeSettled, nativeUnknown, lastCommand }) });
  } catch (error) {
    if (!sealed) revoke('PROTOCOL');
    throw error;
  } finally {
    // This is a work seal only, never resource evidence. It also disarms the
    // supplied budget on setup failure without introducing a cleanup timeout.
    teardown();
  }
}
