#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createServiceNative } from './index.js';
import { createLinuxServiceDriver } from './service-linux.js';
import { createServiceAcquisition } from './service-acquisition.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createServiceStore } from './service-store.js';
import {
  ERROR_MESSAGES,
  REQUEST_LIMITS,
  runServiceCli,
  serviceReceiptBytes,
} from './service-cli.js';
import {
  buildServiceStatusReceipt,
  SERVICE_MUTATION_OPERATIONS,
} from '@gjc-remote/shared/service-lifecycle-envelope';

const EXIT_CODES = Object.freeze({
  ok: 0,
  refused: 1,
  usage: 64,
  interrupted: 130,
  terminated: 143,
});

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try { return import.meta.url === pathToFileURL(process.argv[1]).href; } catch { return false; }
}

function failureReceipt(code = 'SERVICE_IO_FAILED', operation = 'service') {
  return Object.freeze({
    status: 'refused',
    operation: typeof operation === 'string' ? operation : 'service',
    code,
    message: ERROR_MESSAGES[code] ?? ERROR_MESSAGES.SERVICE_FAILED,
    writes: 0,
    ambiguous: false,
  });
}

// The bounded reader releases its listeners on refusal/EOF. Keep this separate
// guard through the sole output path and actual borrowed-input close instead.
// Neither settleOutput nor the enclosing function's return proves retirement.
function createServiceInputGuardInternal(stream) {
  if (!stream || typeof stream.on !== 'function' || typeof stream.removeListener !== 'function') {
    throw new TypeError('invalid service input guard');
  }
  let failed = false;
  let closed = false;
  let outputSettled = false;
  let active = true;
  let queued = false;
  let removalFailed = false;
  let resolveOwnership;
  const ownershipSettled = new Promise((resolve) => { resolveOwnership = resolve; });
  const retire = () => {
    if (!active || queued || !closed || !outputSettled) return;
    queued = true;
    // A close/output callback may queue another terminal error. Keep the
    // guard through that turn, not only until the next microtask.
    setImmediate(() => {
      for (const [event, listener] of [['close', onClose], ['error', onError]]) {
        if (event === 'error' && removalFailed) break;
        try { stream.removeListener(event, listener); } catch { removalFailed = true; }
      }
      if (!removalFailed) {
        active = false;
        resolveOwnership();
      }
    });
  };
  const onError = () => { failed = true; };
  const onClose = () => { closed = true; retire(); };
  try {
    stream.on('error', onError);
    stream.on('close', onClose);
  } catch (error) {
    // Registration failed before reading. Attempt only our own removals and
    // preserve even a falsy/frozen registration failure unchanged.
    let rollbackFailed = false;
    try { stream.removeListener('close', onClose); } catch { rollbackFailed = true; }
    if (!rollbackFailed) {
      try { stream.removeListener('error', onError); } catch {}
    }
    throw error;
  }
  return Object.freeze({
    get failed() { return failed; },
    ownershipSettled,
    get evidence() {
      return Object.freeze({
        inputCloseObserved: closed,
        outputOwnershipSettled: outputSettled,
        listenersRemoved: !active,
        retirement: removalFailed ? 'uncertain' : active ? 'pending' : 'confirmed',
        removalFailed,
      });
    },
    settleOutput() { outputSettled = true; retire(); },
  });
}

async function readBoundedStdin(stream, limit = REQUEST_LIMITS.maxBytes, signal) {
  if (!stream || stream.isTTY === true) return { bytes: null, isTTY: true };
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > REQUEST_LIMITS.maxBytes ||
      typeof stream.read !== 'function' || typeof stream.on !== 'function' ||
      typeof stream.removeListener !== 'function' || stream.readableObjectMode === true ||
      stream.readableEncoding != null) throw new TypeError('invalid service input stream');
  // The caller owns stdin. Async iteration destroys a Readable on early return;
  // use only our own listeners and consume at most the remaining byte limit + 1.
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      stream.removeListener('readable', onReadable);
      stream.removeListener('end', onEnd);
      stream.removeListener('error', onError);
      stream.removeListener('close', onClose);
      signal?.removeEventListener('abort', onAbort);
      chunks.length = 0;
      if (error) reject(error);
      else resolve(value);
    };
    const onError = () => finish(new Error('service input failed'));
    const onClose = () => onError();
    const onAbort = () => {
      const error = new Error('service input aborted');
      error.code = 'SERVICE_ABORTED';
      finish(error);
    };
    const onEnd = () => finish(null, { bytes: Buffer.concat(chunks, size), isTTY: false });
    const onReadable = () => {
      try {
        while (!settled) {
          const remaining = limit - size + 1;
          const available = stream.readableLength;
          const bytes = stream.read(Math.min(remaining, available > 0 ? available : remaining));
          if (settled || bytes === null) return;
          if (!Buffer.isBuffer(bytes) || bytes.length > remaining) {
            onError();
            return;
          }
          size += bytes.length;
          if (size > limit) {
            finish(null, { bytes: null, tooLarge: true, isTTY: false });
            return;
          }
          chunks.push(bytes);
        }
      } catch {
        onError();
      }
    };
    if (signal?.aborted) {
      onAbort();
      return;
    }
    stream.on('readable', onReadable);
    stream.on('end', onEnd);
    stream.on('error', onError);
    stream.on('close', onClose);
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();
    else if (stream.readableEnded) onEnd();
    else if (stream.destroyed || stream.closed) onClose();
    else onReadable();
  });
}

// One write only. A callback proves local acceptance, not downstream receipt;
// backpressure additionally requires drain. No timeout invents settlement.
function beginServiceOutputInternal(stream, bytes) {
  const write = stream?.write;
  if (!stream || typeof write !== 'function' || typeof stream.on !== 'function' ||
      typeof stream.removeListener !== 'function') throw new TypeError('invalid service output stream');
  let resolveCompletion, rejectCompletion, resolveOwnership;
  const completion = new Promise((resolve, reject) => {
    resolveCompletion = resolve;
    rejectCompletion = reject;
  });
  const ownershipSettled = new Promise((resolve) => { resolveOwnership = resolve; });
  let invocationFinished = false;
  let writeInvoked = false;
  let writeThrew = false;
  let callbackDone = false;
  let needsDrain = null;
  let drained = false;
  let failed = false;
  let settled = false;
  let scheduled = false;
  let removalAttempted = false;
  let removalFailed = false;
  let retired = false;
  const owned = [];
  const callbackRetired = () => !writeInvoked || callbackDone;
  const logicalReady = () => failed || (callbackDone && needsDrain !== null && (!needsDrain || drained));
  const check = () => {
    if (!invocationFinished || scheduled || !logicalReady() ||
        (settled && (removalAttempted || !callbackRetired()))) return;
    scheduled = true;
    // Node may emit a nextTick error from a callback that ran in a microtask.
    // Failure can return before the callback, but its guards cannot retire then.
    setImmediate(() => {
      if (!removalAttempted && callbackRetired() && logicalReady()) {
        removalAttempted = true;
        for (let index = owned.length - 1; index >= 0; index -= 1) {
          const [event, listener] = owned[index];
          // Policy A: removal uncertainty is diagnostic, not logical failure.
          // Keep the terminal error guard if any other removal is uncertain.
          if (event === 'error' && removalFailed) break;
          try { stream.removeListener(event, listener); } catch { removalFailed = true; }
        }
        if (!removalFailed) {
          retired = true;
          resolveOwnership();
        }
      }
      if (!settled && logicalReady()) {
        settled = true;
        if (failed) rejectCompletion(new Error('service output failed'));
        else resolveCompletion();
      }
      scheduled = false;
    });
  };
  const onError = () => { failed = true; check(); };
  const onDrain = () => { drained = true; check(); };
  try {
    for (const entry of [['error', onError], ['close', onError], ['drain', onDrain]]) {
      // Record before calling on: a registration can install and then throw.
      owned.push(entry);
      stream.on(...entry);
    }
    if (stream.destroyed || stream.closed || stream.writableEnded) {
      failed = true;
    } else {
      writeInvoked = true;
      try {
        needsDrain = write.call(stream, bytes, (error) => {
          callbackDone = true;
          if (error) failed = true;
          check();
        }) === false;
      } catch {
        writeThrew = true;
        failed = true;
      }
    }
  } catch {
    failed = true;
  }
  invocationFinished = true;
  check();
  return Object.freeze({
    completion,
    ownershipSettled,
    get evidence() {
      return Object.freeze({
        writeInvoked,
        invocationFinished,
        callbackObserved: callbackDone,
        callback: !writeInvoked ? 'not-owed' : callbackDone ? 'observed' : writeThrew ? 'uncertain' : 'pending',
        drain: drained ? 'observed' : !writeInvoked || needsDrain === false ? 'not-required' :
          failed ? 'terminal-unavailable' : 'pending',
        listenersRemoved: retired,
        retirement: removalFailed || (writeThrew && !callbackDone) ? 'uncertain' : retired ? 'confirmed' : 'pending',
        removalFailed,
      });
    },
  });
}

async function deliverServiceReceipt(stdout, receipt, signalName, inputGuard) {
  let lease = null;
  try {
    const encoded = serviceReceiptBytes(receipt);
    const exitCode = exitCodeFor(receipt, signalName);
    try {
      lease = beginServiceOutputInternal(stdout, encoded);
      if (inputGuard) void lease.ownershipSettled.then(() => inputGuard.settleOutput()).catch(() => {});
      await lease.completion;
      return Object.freeze({ receipt, exitCode, delivery: 'accepted' });
    } catch {
      // Preserve the computation receipt; delivery failure is separate evidence.
      // Never attempt a replacement receipt after a potentially partial write.
      return Object.freeze({ receipt, exitCode: EXIT_CODES.refused, delivery: 'failed' });
    }
  } finally {
    if (lease === null) inputGuard?.settleOutput(); // No write callback was acquired.
  }
}

function exitCodeFor(receipt, signalName = null) {
  // A signal is only an interruption when the lifecycle returned a truthful
  // non-committing boundary.  A settled success may already be committed and
  // must not be relabelled after the fact.
  if (receipt?.status !== 'ok' && signalName === 'SIGINT') return EXIT_CODES.interrupted;
  if (receipt?.status !== 'ok' && signalName === 'SIGTERM') return EXIT_CODES.terminated;
  if (receipt?.status === 'ok') return EXIT_CODES.ok;
  if (receipt?.code === 'SERVICE_INVALID') return EXIT_CODES.usage;
  return EXIT_CODES.refused;
}

const MUTATION_SET = new Set(SERVICE_MUTATION_OPERATIONS);

export function productionLifecycle({ options, operation, request, platform, architecture }) {
  const unavailable = (message, code = 'SERVICE_INVALID') => {
    const error = new Error(message);
    error.code = code;
    error.writes = 0;
    throw error;
  };
  if (platform === 'linux' && options === undefined) {
    unavailable('Linux service host is not configured', 'SERVICE_UNSUPPORTED');
  }
  if (platform === 'linux' && operation !== 'status') {
    unavailable('linux lifecycle authority is unavailable for this operation');
  }
  if (options === null || typeof options !== 'object' || Array.isArray(options) ||
      Object.getPrototypeOf(options) !== Object.prototype) {
    unavailable('production service configuration is unavailable');
  }
  // Every production mutation must be composed from an effective, already
  // validated configuration.  Keep this refusal before native/store
  // construction so an omitted preflight can never open protected state.
  // Read-only status is intentionally probe-only and does not require it.
  if (MUTATION_SET.has(operation) && typeof options.effectiveConfigPreflight !== 'function') {
    unavailable('effective service configuration preflight is unavailable');
  }
  // Request identity is already validated by the CLI.  Do not require
  // mutation-only configuration/acquisition/startup authorities for a
  // read-only status or recovery operation.
  const roles = request?.roles ?? options.roles;
  const target = request?.target ?? options.target;
  const mutation = MUTATION_SET.has(operation);
  const recovery = operation === 'recover';
  const needsConfiguration = operation === 'install';
  const configuration = needsConfiguration ? (request?.configuration ?? options.configuration) : undefined;
  if (!roles || !target) {
    unavailable('production service dependencies are unavailable');
  }
  if (needsConfiguration && !configuration) {
    unavailable('service configuration authority is unavailable');
  }
  if ((mutation && operation !== 'uninstall') && typeof options.observeApplication !== 'function') {
    unavailable('production mutation dependencies are unavailable');
  }
  if ((mutation && (operation === 'install' || operation === 'update')) &&
      typeof options.compatibility !== 'function') {
    unavailable('production compatibility authority is unavailable');
  }
  // Resource planning is deliberately an explicit authority.  Acquisition
  // only exposes relative manifest entrypoints until publication, so this
  // boundary cannot safely synthesize a platform descriptor or fingerprint.
  // Requiring the signed/retained planner here guarantees refusal before the
  // store is opened rather than silently planning empty evidence.
  if (mutation && operation !== 'uninstall' && typeof options.planResource !== 'function') {
    unavailable('release resource planner authority is unavailable');
  }
  // Windows drivers are bound to a per-release Launch derived by the host
  // producer (service-windows-host.js); there is no static release/shawl.
  if (platform === 'win32' && typeof options.createWindowsDriver !== 'function') {
    unavailable('windows service driver authority is unavailable');
  }
  // This is the sole production composition boundary.  Each layer receives
  // the concrete authority produced by the preceding layer; no empty facade,
  // store, acquisition, or driver is ever substituted.
  let native;
  try {
    native = options.native ?? createServiceNative({ roles });
  } catch {
    unavailable('native service authority is unavailable');
  }
  let store;
  try {
    store = createServiceStore({ native, roles, target, platform, architecture });
  } catch {
    unavailable('service store authority is unavailable');
  }
  // Recovery may replay the acquisition edges of a prepared transaction.
  // Keep this composition at the executable boundary even though recover is
  // intentionally absent from SERVICE_MUTATION_OPERATIONS; the lifecycle
  // decides whether the authority is actually needed after classification.
  const acquisition = operation === 'install' || operation === 'update' || recovery
    ? ({ session: currentSession, request: currentRequest, native: acquisitionNative }) => {
      // Recovery requests intentionally carry no source.  Resolve the
      // retained source first, then derive the native authority from that
      // source rather than from the request (which would incorrectly make an
      // online recovery look offline).
      const source = currentRequest.source ?? options.recoverySource;
      return createServiceAcquisition({
      session: currentSession,
      // Online transports authenticate their own native bundle. Offline
      // sources require the host native facade; never silently substitute an
      // empty object when the authority is unavailable.
      native: source?.kind === 'github-release' ? null : acquisitionNative,
      source,
      });
    }
    : undefined;
  const createDriver = ({ session, request, release, locks }) => {
    const common = { native, session, locks, roles, configuration: request.configuration ?? configuration };
    if (platform === 'linux') {
      if (typeof options.invoke !== 'function') unavailable('linux service driver authority is unavailable');
      return createLinuxServiceDriver({
        ...common, invoke: options.invoke, clock: options.clock, sleep: options.sleep,
        templates: options.templates ?? undefined,
      });
    }
    return options.createWindowsDriver({ session, request, release, locks });
  };
  const composed = createServiceLifecycle({
    platform, architecture, native, store, acquisition, createDriver,
    ...((mutation || recovery) ? { observeApplication: options.observeApplication, compatibility: options.compatibility, ...(acquisition ? { acquisition } : {}) } : {}),
    ...(mutation && operation !== 'uninstall' ? { planResource: options.planResource } : {}),
    clock: options.clock,
  });
  return composed;
}

/**
 * Host-local service executable boundary. The lifecycle facade is injected so
 * this layer cannot construct a shell command or bypass the native/store
 * authority. Production wiring may supply `lifecycle`; tests use a fake.
 */
export async function runServiceEntrypoint({
  argv = process.argv.slice(2),
  input,
  stdin = process.stdin,
  stdout = process.stdout,
  lifecycle,
  lifecycleOptions,
  platform = process.platform,
  architecture = process.arch,
  signal,
  signalName = null,
} = {}) {
  const currentSignalName = () => signalName ??
    (signal?.aborted && (signal.reason === 'SIGINT' || signal.reason === 'SIGTERM') ? signal.reason : null);
  let inputGuard = null;
  let outputDelegated = false;
  // Delivery owns the physical subscription once entered; logical failure may
  // return with a callback still owed and the borrowed-input guard still live.
  try {
    let bytes = input;
    let stdinIsTTY = false;
    let preflight = null;
    if (bytes === undefined) {
      try {
        if (stdin && typeof stdin.on === 'function' && typeof stdin.removeListener === 'function') {
          inputGuard = createServiceInputGuardInternal(stdin);
        }
        preflight = await readBoundedStdin(stdin, REQUEST_LIMITS.maxBytes, signal);
        if (inputGuard?.failed) throw new Error('service input failed');
      } catch (error) {
        const receipt = failureReceipt(error?.code === 'SERVICE_ABORTED' ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED');
        const deliverySignalName = currentSignalName();
        outputDelegated = true;
        return await deliverServiceReceipt(stdout, receipt, deliverySignalName, inputGuard);
      }
      bytes = preflight.bytes;
      stdinIsTTY = preflight.isTTY === true;
    }
    if (preflight?.tooLarge) {
      const receipt = failureReceipt('SERVICE_INVALID');
      const deliverySignalName = currentSignalName();
      outputDelegated = true;
      return await deliverServiceReceipt(stdout, receipt, deliverySignalName, inputGuard);
    }
    let receipt;
    const mutation = MUTATION_SET.has(argv?.[0]);
    // The real Windows host composes its authorities from one operation-scoped
    // producer. It is loaded only on win32 and only when nothing was injected.
    let host = null;
    if (lifecycle === undefined && lifecycleOptions === undefined && platform === 'win32') {
      const { createWindowsHostOperation } = await import('./service-windows-host.js');
      host = createWindowsHostOperation();
    }
    // Linux production is status-only until the full authority stack is admitted.
    // Even inspecting a refused operation's preflight may acquire authority.
    const hostPreflight = platform === 'linux' ? undefined
      : host !== null ? host.effectiveConfigPreflight : lifecycleOptions?.effectiveConfigPreflight;
    try {
      receipt = await runServiceCli({
        argv,
        input: bytes,
        lifecycle,
        lifecycleFactory: lifecycle === undefined
          ? (context) => productionLifecycle({
            options: host !== null ? host.lifecycleOptions(context) : lifecycleOptions,
            ...context, platform, architecture,
          })
          : undefined,
        effectiveConfigPreflight: lifecycle === undefined && mutation ? hostPreflight : undefined,
        platform,
        architecture,
        stdinIsTTY,
        signal,
      });
    } finally {
      host?.close();
    }
    const deliverySignalName = currentSignalName();
    outputDelegated = true;
    return await deliverServiceReceipt(stdout, receipt, deliverySignalName, inputGuard);
  } finally {
    if (!outputDelegated) inputGuard?.settleOutput();
  }
}

export { EXIT_CODES, beginServiceOutputInternal, createServiceInputGuardInternal, readBoundedStdin };

if (isDirectInvocation()) {
  const abort = new AbortController();
  let signalName = null;
  const onSignal = (name) => {
    if (signalName !== null) return;
    signalName = name;
    abort.abort(name);
  };
  const onInterrupt = () => onSignal('SIGINT');
  const onTerminate = () => onSignal('SIGTERM');
  process.on('SIGINT', onInterrupt);
  process.on('SIGTERM', onTerminate);
  try {
    const result = await runServiceEntrypoint({ signal: abort.signal, signalName });
    process.exitCode = result.exitCode;
  } catch {
    // Delivery may already have started. A top-level replacement can corrupt
    // the single receipt stream, so unexpected failures have no second write.
    process.exitCode = EXIT_CODES.refused;
  } finally {
    process.removeListener('SIGINT', onInterrupt);
    process.removeListener('SIGTERM', onTerminate);
  }
}
