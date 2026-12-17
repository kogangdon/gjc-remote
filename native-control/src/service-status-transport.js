import {
  STATUS_MESSAGE_TYPE,
  STATUS_PROTOCOL,
  createStatusProtocolEndpoint,
} from './service-status-protocol.js';
import { createStatusListenerJournalInternal } from './service-status-ownership.js';

const { RESULT, STOP, DONE, ACK } = STATUS_MESSAGE_TYPE;
const EMPTY = Buffer.alloc(0);
const FRAME_BYTES = STATUS_PROTOCOL.headerBytes + STATUS_PROTOCOL.maximumChunkBytes;

function transportError(reason) {
  const error = new Error(`SERVICE_STATUS_TRANSPORT_${reason}`);
  error.code = error.message;
  return error;
}

/**
 * Private, already-authorized binary duplex only. This module opens no channel
 * and grants no authority. onEvent receives the protocol's immutable snapshots;
 * application admission/results and DONE/ACK remain explicit caller decisions.
 *
 * enqueue({type, requestId, payload}), respond(id, payload), stop(payload),
 * done(payload), acknowledge() all synchronously validate, then schedule I/O.
 * Invalid protocol operations poison this transport and throw the first error.
 * Callback throws/rejections and stream failures poison it without throwing from
 * an event handler. No further pull/admission is permitted after failure.
 *
 * evidence.protocolSettled is only the DONE/ACK handshake (the ACK writer can
 * reach it before its write callback). delivery ALWAYS RESOLVES a point-in-time
 * evidence snapshot: ok means handshake plus every local write callback and any
 * required drain, NOT peer receipt, EOF, native cleanup, command/process exit or
 * reaping. A later failure is still visible in evidence.failure. readableEnded
 * separately records EOF; a partial/premature EOF fails. closed resolves ONLY on
 * an actual stream close event and can remain pending forever. No timeout exists.
 * Immediate clean close may complete delivery before deferred bookkeeping only
 * after all local write acknowledgements and protocol end validation succeed.
 * closeHadError combines net.Socket's close argument with generic Duplex's
 * stream.errored evidence; neither replaces the first recorded failure.
 *
 * dispose is idempotent and denies further work. It destroys an owned stream
 * once, never ends/destroys a borrowed stream, and never removes caller-owned
 * listeners. ownershipSettled separately resolves a frozen ownership record,
 * never a delivery/success claim, after actual close, invoked write callbacks,
 * invocation completion and deferred retirement of only our listeners. Missing
 * required drain at close is terminal-unavailable, not acknowledged output.
 * Missing callback or actual close can keep ownershipSettled pending forever.
 */
export function createStatusTransport({ stream, nonce, role, ownership, onEvent, deferred = false } = {}) {
  if (ownership !== 'owned' && ownership !== 'borrowed') {
    throw new TypeError('explicit status stream ownership is required');
  }
  if (!stream || typeof stream.read !== 'function' || typeof stream.write !== 'function' ||
      typeof stream.on !== 'function' || typeof stream.removeListener !== 'function' ||
      (ownership === 'owned' && typeof stream.destroy !== 'function') ||
      stream.readableObjectMode === true || stream.writableObjectMode === true ||
      stream.readableEncoding != null || typeof onEvent !== 'function') {
    throw new TypeError('invalid private status duplex');
  }
  const endpoint = createStatusProtocolEndpoint({ nonce, role });
  let failure = null;
  let disposed = false;
  let destroyRequested = false;
  let readableEnded = false;
  let closeObserved = false;
  let closeHadError = false;
  let outboundDelivered = false;
  let idle = true;
  let inFlight = null;
  let scheduled = false;
  let reading = false;
  let resolveDelivery;
  let resolveClosed;
  let resolveOwnership;
  let retirementScheduled = false;
  let terminalDrain = 'satisfied';
  let prepared = false;
  let preparationAttempted = false;
  let activated = false;
  let rolledBack = false;
  const listeners = createStatusListenerJournalInternal();
  const delivery = new Promise((resolve) => { resolveDelivery = resolve; });
  const closed = new Promise((resolve) => { resolveClosed = resolve; });
  const ownershipSettled = new Promise((resolve) => { resolveOwnership = resolve; });

  function evidence() {
    return Object.freeze({
      ok: failure === null && outboundDelivered,
      protocolState: endpoint.state,
      protocolSettled: endpoint.state === 'SETTLED',
      outboundDelivered,
      pendingFrameBytes: inFlight?.size ?? 0,
      readableEnded,
      closeObserved,
      closeHadError,
      disposed,
      destroyRequested,
      failure,
    });
  }

  function fail(error) {
    if (failure === null) {
      failure = error instanceof Error ? error : transportError('IO_FAILED');
      resolveDelivery(evidence());
    }
  }

  function checkDelivery() {
    if (failure === null && !disposed && endpoint.state === 'SETTLED' && idle && inFlight === null) {
      outboundDelivered = true;
      resolveDelivery(evidence());
    }
  }

  function schedule() {
    if (!activated || scheduled || failure !== null || disposed || closeObserved) return;
    scheduled = true;
    setImmediate(() => {
      scheduled = false;
      pump();
    });
  }

  function classifyTerminalDrain(frame) {
    // Close can run inside write, before its return tells us whether a drain
    // was required. Only the observation AT close counts, never a later drain.
    if (closeObserved && frame.returned && frame.needsDrain && !frame.drainedAtClose) {
      terminalDrain = 'terminal-unavailable';
    }
  }

  function retireOwnership() {
    if (!closeObserved || retirementScheduled ||
        (inFlight !== null && (!inFlight.returned ||
          (inFlight.invoked && !inFlight.callbackDone)))) return;
    retirementScheduled = true;
    // All real obligations are complete. Keep guards through nextTick errors
    // queued by the last callback/close/invocation, then retire only our own.
    setImmediate(async () => {
      inFlight = null;
      await listeners.retire();
      resolveOwnership(Object.freeze({
        state: 'settled',
        closeObserved: true,
        callbacksRetired: true,
        drain: terminalDrain,
        listenersRetired: true,
      }));
    });
  }

  function checkWrite(frame) {
    classifyTerminalDrain(frame);
    if (closeObserved) {
      retireOwnership();
      return;
    }
    if (!frame.returned || frame.scheduled || (frame.invoked && !frame.callbackDone) ||
        (frame.needsDrain && !frame.drained)) return;
    frame.scheduled = true;
    // Keep error/close listeners and this frame through the next turn. A write
    // callback can precede write's return, a throw, drain, or a nextTick error.
    setImmediate(() => {
      if (inFlight !== frame) return;
      if (closeObserved) {
        retireOwnership();
        return;
      }
      inFlight = null;
      if (failure !== null || disposed || closeObserved) return;
      schedule();
    });
  }

  function pump() {
    if (failure !== null || disposed || closeObserved || inFlight !== null) return;
    try {
      // end() has already validated the endpoint's empty queue. Calling pull
      // after it would manufacture EOF failure and could discard a pending ACK.
      const bytes = readableEnded ? null : endpoint.pull(FRAME_BYTES);
      if (bytes === null) {
        idle = true;
        checkDelivery();
        return;
      }
      idle = false;
      const frame = { size: bytes.length, invoked: false, returned: false, callbackDone: false,
        needsDrain: false, drained: false, drainedAtClose: false, scheduled: false };
      inFlight = frame;
      try {
        if (stream.destroyed || stream.closed || stream.writableEnded) {
          fail(transportError('CLOSED'));
        } else {
          // One complete bounded frame per write. Never pull again until both
          // acknowledgements complete; STOP cannot truncate handed-off bytes.
          const write = stream.write;
          frame.invoked = true;
          frame.needsDrain = write.call(stream, bytes, (error) => {
            frame.callbackDone = true;
            if (error) fail(error);
            checkWrite(frame);
          }) === false;
        }
      } catch (error) {
        fail(error);
      }
      frame.returned = true;
      checkWrite(frame);
    } catch (error) {
      fail(error);
    }
  }

  function onDrain() {
    if (inFlight === null) return;
    inFlight.drained = true;
    checkWrite(inFlight);
  }

  function onReadable() {
    if (!activated || reading || failure !== null || disposed || readableEnded || closeObserved) return;
    reading = true;
    try {
      while (failure === null && !disposed && !readableEnded && !closeObserved) {
        // Do not request more than currently buffered: read(n) otherwise waits
        // for n bytes and can deadlock a fragmented duplex request/reply.
        const available = stream.readableLength;
        const bytes = stream.read(Math.min(FRAME_BYTES, available > 0 ? available : 1));
        if (bytes === null) break;
        if (!Buffer.isBuffer(bytes) || bytes.length > FRAME_BYTES) {
          throw transportError('BYTES');
        }
        // Receive validates terminal ACK tails before granting any events or
        // scheduling delivery; do not defer that refusal to stream EOF.
        const events = endpoint.receive(bytes);
        idle = false; // receive may itself have queued a canceled RESULT.
        for (const event of events) {
          if (failure !== null || disposed) break;
          // Observe rejected asynchronous callbacks without awaiting them or
          // granting any additional application/forward authority.
          const result = onEvent(event);
          Promise.resolve(result).catch(fail);
        }
        schedule();
      }
    } catch (error) {
      fail(error);
    } finally {
      reading = false;
    }
  }

  function onEnd() {
    if (readableEnded) return;
    readableEnded = true;
    if (failure !== null || disposed || closeObserved) return;
    try {
      endpoint.end();
      idle = true;
      // EOF does NOT acknowledge the pending write callback/drain or discard
      // its record. Normal peer half-close can precede that local completion.
      checkDelivery();
    } catch (error) {
      fail(error);
    }
  }

  function onClose(hadError) {
    if (closeObserved) return;
    closeObserved = true;
    closeHadError = hadError === true || stream.errored != null;
    if (inFlight !== null) {
      inFlight.drainedAtClose = inFlight.drained;
      classifyTerminalDrain(inFlight);
    }
    // Native peers may close immediately after ACK, before checkWrite's next
    // turn clears an already-acknowledged frame. Validate actual local write
    // acknowledgements AND the protocol's empty decoder/queue, not that turn's
    // bookkeeping. close itself never supplies a missing callback or drain.
    if (failure === null && !disposed && !closeHadError && endpoint.state === 'SETTLED' &&
        (inFlight === null || (inFlight.returned && inFlight.callbackDone &&
          (!inFlight.needsDrain || inFlight.drained)))) {
      try {
        if (!readableEnded) endpoint.end();
        inFlight = null;
        idle = true;
        checkDelivery();
      } catch (error) {
        fail(error);
      }
    }
    if (!outboundDelivered || closeHadError) fail(transportError('CLOSED'));
    resolveClosed(evidence());
    // Close alone cannot retire an invoked callback or an unfinished write.
    retireOwnership();
  }

  function enqueue(metadata) {
    if (failure !== null) throw failure;
    if (disposed || closeObserved) {
      const error = transportError(disposed ? 'DISPOSED' : 'CLOSED');
      fail(error);
      throw failure;
    }
    try {
      endpoint.enqueue(metadata);
      idle = false;
      schedule();
    } catch (error) {
      fail(error);
      throw failure;
    }
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    if (!outboundDelivered) fail(transportError('DISPOSED'));
    if (ownership === 'owned' && !stream.destroyed) {
      destroyRequested = true;
      try { stream.destroy(); } catch (error) { fail(error); }
    }
  }

  const transport = Object.freeze({
    prepare() {
      if (preparationAttempted || activated || rolledBack) throw new TypeError('invalid status transport preparation');
      preparationAttempted = true;
      for (const [event, listener] of [['readable', onReadable], ['end', onEnd], ['drain', onDrain],
        ['error', fail], ['close', onClose]]) listeners.listen(stream, event, listener);
      prepared = true;
    },
    activate() {
      if (!prepared || activated || rolledBack) throw new TypeError('invalid status transport activation');
      activated = true;
      // No buffered event dispatch or write runs in the ownership handoff.
      setImmediate(() => {
        if (stream.destroyed || stream.closed || stream.writableEnded) fail(transportError('CLOSED'));
        else if (stream.readableEnded) onEnd();
        else onReadable();
      });
    },
    rollback() {
      if (activated) throw new TypeError('committed status transport cannot roll back');
      rolledBack = true;
      disposed = true;
      // Acquisition still owns the stream. Roll back subscriptions only.
      return listeners.retire();
    },
    enqueue,
    respond(requestId, payload) { enqueue({ type: RESULT, requestId, payload }); },
    stop(payload) { enqueue({ type: STOP, requestId: 0n, payload }); },
    done(payload = EMPTY) { enqueue({ type: DONE, requestId: 0n, payload }); },
    acknowledge() { enqueue({ type: ACK, requestId: 0n, payload: EMPTY }); },
    dispose,
    delivery,
    closed,
    ownershipSettled,
    get evidence() { return evidence(); },
    get stopEvidence() { return endpoint.stop; },
    get outstandingRequestId() { return endpoint.outstandingRequestId; },
  });
  if (!deferred) {
    try { transport.prepare(); transport.activate(); }
    catch (error) { void transport.rollback(); throw error; }
  }
  return transport;
}
