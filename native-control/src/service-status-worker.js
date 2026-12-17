import {
  ERROR_MESSAGES,
  canonicalServiceReceipt,
  parseServiceArgv,
  parseServiceRequest,
  runServiceCli,
} from './service-cli.js';
import { runWithServiceStatusCheckpointsInternal } from './service-store.js';

// Private W core only. The owner supplies an already-transferred native bridge;
// this module neither loads an addon from client input nor qualifies a host.
const MAX_REQUEST_ID = (1n << 64n) - 1n;
const MAX_PAYLOAD = 256 * 1024;
const MAX_OUTPUT = 64 * 1024;
const SAFE_CODE = /^(?:SERVICE|DEPLOYMENT|NATIVE|RELEASE|INVENTORY)_[A-Z0-9_]{1,63}$/;
const ORDERLY_STOPS = new Set(['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'DEADLINE', 'H_SIGNAL']);

function ownValue(value, key) {
  try { return Object.getOwnPropertyDescriptor(value, key)?.value; } catch { return undefined; }
}

function safeCode(value, fallback = 'SERVICE_IO_FAILED') {
  return typeof value === 'string' && SAFE_CODE.test(value) ? value : fallback;
}

function failure(code, ambiguous = false) {
  return Object.assign(new Error(ERROR_MESSAGES[code] ?? ERROR_MESSAGES.SERVICE_FAILED), {
    code, writes: 0, ambiguous,
  });
}

function refusal(code, operation) {
  return Object.freeze({
    status: 'refused', operation, code,
    message: ERROR_MESSAGES[code] ?? ERROR_MESSAGES.SERVICE_FAILED,
    writes: 0, ambiguous: false,
  });
}

// H's sole command codec: BE argc, then BE byte length + printable ASCII for
// each argv entry, including argv[0]. H, not W, owns executable qualification.
function encodeArgv(argv) {
  if (!Array.isArray(argv) || argv.length < 1 || argv.length > 64) throw failure('SERVICE_INVALID');
  const chunks = [];
  const count = Buffer.alloc(4);
  count.writeUInt32BE(argv.length);
  chunks.push(count);
  let total = 4;
  for (const argument of argv) {
    if (typeof argument !== 'string' || argument.length > 4096 || !/^[\x20-\x7e]*$/.test(argument)) {
      throw failure('SERVICE_INVALID');
    }
    const bytes = Buffer.from(argument, 'ascii');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    total += 4 + bytes.length;
    if (total > MAX_PAYLOAD) throw failure('SERVICE_INVALID');
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks, total);
}

function decodeCommandResult(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 40 || bytes.length > 40 + 2 * MAX_OUTPUT) {
    throw failure('SERVICE_IO_FAILED', true);
  }
  const [version, kind, stage, errno, code, signal, flags, , outLength, errLength] =
    Array.from({ length: 10 }, (_, index) => bytes.readUInt32BE(index * 4));
  // Every flag is required, independently of STOP/ACK/bridge close. A launch
  // refusal, incomplete reap/EOF/close, or unknown codec is not a command result.
  if (version !== 1 || stage !== 0 || errno !== 0 || flags !== 1023 ||
      outLength > MAX_OUTPUT || errLength > MAX_OUTPUT || bytes.length !== 40 + outLength + errLength ||
      !((kind === 1 && code <= 255 && signal === 0) ||
        (kind === 2 && code === 0xffffffff && signal >= 1 && signal <= 64))) {
    throw failure('SERVICE_IO_FAILED', true);
  }
  let stdout;
  let stderr;
  try {
    // Fatal decoding prevents distinct invalid manager bytes collapsing to
    // replacement characters across probes. ignoreBOM preserves leading BOM
    // bytes as text too; each non-streaming decode validates a complete field.
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    stdout = decoder.decode(bytes.subarray(40, 40 + outLength));
    stderr = decoder.decode(bytes.subarray(40 + outLength));
  } catch {
    throw failure('SERVICE_IO_FAILED', true);
  }
  return Object.freeze({ code: kind === 1 ? code : 128 + signal, stdout, stderr, writes: 0 });
}

/**
 * One private whole-session worker. No handles, exceptions, peer payloads, or
 * arbitrary bridge evidence escape in the bounded outcome. A refusal receipt
 * is computation evidence, never proof of protocol settlement or native close.
 */
export async function runServiceStatusWorkerInternal(options = {}) {
  let bridge;
  let operation = 'service';
  let receipt = null;
  let computationSettled = false;
  let protocolSettled = false;
  let bridgeClose = Object.freeze({ attempted: false, explicitlyClosed: false, closeErrno: null });
  let firstFailure = null;
  let phase = 'validation';
  let lastRequestId = 0n;
  let stopped = null;
  const remember = (at, error, fallback) => {
    firstFailure ??= Object.freeze({ phase: at, code: safeCode(ownValue(error, 'code'), fallback) });
  };
  const request = (type, payload, at) => {
    try {
      if (stopped !== null) throw stopped;
      if (lastRequestId >= MAX_REQUEST_ID) throw failure('SERVICE_IO_FAILED', true);
      const id = lastRequestId + 1n;
      lastRequestId = id;
      const reply = bridge.request(type, id, payload);
      if (ownValue(reply, 'requestId') !== id || typeof ownValue(reply, 'canceled') !== 'boolean' ||
          !(ownValue(reply, 'stop') === null || Buffer.isBuffer(ownValue(reply, 'stop'))) ||
          !Buffer.isBuffer(ownValue(reply, 'payload')) || ownValue(reply, 'payload').length > MAX_PAYLOAD) {
        throw failure('SERVICE_IO_FAILED', true);
      }
      if (reply.canceled || reply.stop !== null) {
        const reason = reply.stop?.toString('utf8');
        const code = reason === 'OUTPUT_LIMIT' ? 'SERVICE_OUTPUT_LIMIT' :
          reason === undefined || ORDERLY_STOPS.has(reason) ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED';
        stopped = failure(code, code === 'SERVICE_IO_FAILED');
        throw stopped;
      }
      return reply.payload;
    } catch (error) {
      remember(at, error);
      // Native bridge errors have no writes metadata. Translate privately so
      // the CLI does not mistake a read-only transport failure for unknown writes.
      stopped ??= failure(safeCode(ownValue(error, 'code')), ownValue(error, 'ambiguous') !== false);
      throw stopped;
    }
  };
  const checkpoint = ({ operation: name, phase: boundary }) => {
    if (typeof name !== 'string' || !/^[a-z][a-z0-9_]{0,95}$/.test(name) ||
        !['INITIAL', 'CONSTRUCT', 'BEFORE', 'AFTER'].includes(boundary)) throw failure('SERVICE_INVALID');
    request(1, Buffer.from(JSON.stringify({ operation: name, phase: boundary }), 'ascii'), 'checkpoint');
    return true;
  };
  const invoke = (argv) => {
    try { return decodeCommandResult(request(2, encodeArgv(argv), 'invoke')); }
    catch (error) { remember('invoke', error); stopped ??= error; throw error; }
  };

  try {
    // Read only bridge + argv before rejecting nonstatus, including recover.
    // In particular, dependency/input getters cannot construct authority here.
    bridge = options.bridge;
    const argv = options.argv ?? [];
    operation = parseServiceArgv(argv);
    if (operation !== 'status') throw failure('SERVICE_INVALID');
    const input = options.input;
    const architecture = options.architecture ?? process.arch;
    parseServiceRequest(input, operation, { platform: 'linux', architecture });
    phase = 'checkpoint';
    checkpoint({ operation: 'status', phase: 'INITIAL' });
    phase = 'computation';
    const suppliedFactory = options.lifecycleFactory;
    if (typeof suppliedFactory !== 'function') throw failure('SERVICE_INVALID');
    const checkConstruction = () => checkpoint({ operation: 'status', phase: 'CONSTRUCT' });
    receipt = await runWithServiceStatusCheckpointsInternal(checkpoint, () => runServiceCli({
      argv, input, platform: 'linux', architecture,
      lifecycleFactory: (context) => {
        checkConstruction();
        return suppliedFactory({ ...context, options: { invoke } }, checkConstruction);
      },
    }));
    computationSettled = true;
    if (receipt.status !== 'ok') remember('computation', receipt, 'SERVICE_FAILED');
  } catch (error) {
    remember(phase, error);
    receipt = refusal(safeCode(ownValue(error, 'code')), operation);
    computationSettled = true;
  } finally {
    // runServiceCli has awaited the real lifecycle and its cleanup before this
    // point. Finish exactly once; a partial send never gets a replacement.
    try {
      const payload = canonicalServiceReceipt(receipt);
      const finished = bridge.finish(payload);
      if (ownValue(finished, 'protocolSettled') !== true) throw failure('SERVICE_IO_FAILED', true);
      protocolSettled = true;
    } catch (error) {
      remember('finish', error);
    } finally {
      // A throwing close is still one consumed attempt, never retried and
      // never upgraded to explicit-close proof by cancellation or GC.
      bridgeClose = Object.freeze({ attempted: true, explicitlyClosed: false, closeErrno: null });
      try {
        const closed = bridge.close();
        const attempted = ownValue(closed, 'closeAttempted');
        const explicitlyClosed = ownValue(closed, 'explicitlyClosed');
        const closeErrno = ownValue(closed, 'closeErrno');
        if (attempted === true && Number.isSafeInteger(closeErrno) && closeErrno > 0 && closeErrno <= 0x7fffffff) {
          bridgeClose = Object.freeze({ attempted: true, explicitlyClosed: false, closeErrno });
        }
        if (attempted !== true || explicitlyClosed !== true || closeErrno !== 0) {
          throw failure('SERVICE_IO_FAILED', true);
        }
        bridgeClose = Object.freeze({ attempted: true, explicitlyClosed: true, closeErrno: 0 });
      } catch (error) {
        remember('close', error);
        const errno = ownValue(error, 'errno');
        if (Number.isSafeInteger(errno) && errno > 0 && errno <= 0x7fffffff) {
          bridgeClose = Object.freeze({ attempted: true, explicitlyClosed: false, closeErrno: errno });
        }
      }
    }
  }
  return Object.freeze({
    ok: firstFailure === null && receipt?.status === 'ok' && computationSettled && protocolSettled && bridgeClose.explicitlyClosed,
    receipt, computationSettled, protocolSettled, bridgeClose, failure: firstFailure,
  });
}
