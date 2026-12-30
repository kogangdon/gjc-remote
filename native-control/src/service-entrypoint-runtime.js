import { createServiceNative, createDefaultWindowsHostOperation } from './service-platform-dependencies.js';
import { types } from 'node:util';
import { createHash } from 'node:crypto';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { createLinuxPackageStatusController, createLinuxServiceController } from './service-linux.js';
import { observeLinuxServiceAbsence } from './service-linux-status.js';
import { createServiceAcquisition } from './service-acquisition.js';
import { createServiceLifecycle } from './service-lifecycle.js';
import { createLinuxPackageStatusStoreInternal, createServiceStore } from './service-store.js';
import { beginServiceOutputInternal } from './service-output-lease.js';
import * as statusSlot from './service-linux-status-installation.js';
import { computeQualifiedLinuxStatusInternal } from './service-linux-status-host.js';
import { linuxFirstInstallation } from './service-linux-first-installation.js';
import { linuxSuccessorInstallation } from './service-linux-successor-installation.js';
import { linuxBotInstallation } from './service-linux-bot-installation.js';
import { createLinuxFirstInstallHost } from './service-linux-install-host.js';
import { bindLinuxFirstInstallRequest } from './service-linux-first-install-config.js';
import { snapshotLinuxFirstInstallAdapterBindingInternal } from './service-linux-first-install-adapter.js';
import { snapshotStatusInstallationBindingInternal } from './service-status-thread-operation.js';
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

async function deliverServiceReceipt(stdout, receipt, signalName, inputGuard, computationExitCode) {
  let lease = null;
  try {
    const encoded = serviceReceiptBytes(receipt);
    const exitCode = computationExitCode ?? exitCodeFor(receipt, signalName);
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

// Static package composition only. Shape checks do not authenticate an install;
// the fixed adapter owns admission and may return no authority. A denial never
// selects another loader, profile, path, native clock or lifecycle fallback.
const statusCleanupUnconfirmed = Symbol('status cleanup unconfirmed');
function acquireLinuxStatusInstallationInternal() {
  try {
    const installation = statusSlot.linuxStatusInstallation;
    if (installation === null || typeof installation !== 'object' || types.isProxy(installation) ||
        Object.getPrototypeOf(installation) !== Object.prototype || !Object.isFrozen(installation) ||
        Reflect.ownKeys(installation).length !== 1) return null;
    const acquire = Object.getOwnPropertyDescriptor(installation, 'acquire');
    if (!acquire?.enumerable || !Object.hasOwn(acquire, 'value') ||
        typeof acquire.value !== 'function' || types.isAsyncFunction(acquire.value)) return null;
    const acquired = Reflect.apply(acquire.value, installation, []);
    if (acquired === null || typeof acquired !== 'object' || types.isProxy(acquired) ||
        Object.getPrototypeOf(acquired) !== Object.prototype || Reflect.ownKeys(acquired).length !== 2) return null;
    const bindingField = Object.getOwnPropertyDescriptor(acquired, 'binding');
    const seedField = Object.getOwnPropertyDescriptor(acquired, 'seed');
    if (!bindingField || !Object.hasOwn(bindingField, 'value') ||
        !seedField || !Object.hasOwn(seedField, 'value')) return null;
    const { value: binding } = bindingField;
    const { value: seed } = seedField;
    if (binding === null || typeof binding !== 'object' || types.isProxy(binding) ||
        seed === null || typeof seed !== 'object' || types.isProxy(seed)) return null;
    const generation = Object.getOwnPropertyDescriptor(binding, 'generation');
    if (!generation || !Object.hasOwn(generation, 'value')) return null;
    const fixedBinding = snapshotStatusInstallationBindingInternal(binding, generation.value);
    const clock = Object.getOwnPropertyDescriptor(seed, 'monotonicNs');
    if (!clock || !Object.hasOwn(clock, 'value') || typeof clock.value !== 'function' ||
        types.isAsyncFunction(clock.value)) return null;
    return Object.freeze({ binding: fixedBinding, seed });
  } catch (error) {
    if (error && typeof error === 'object' && !types.isProxy(error) &&
        Object.getOwnPropertyDescriptor(error, 'cleanupUncertain')?.value === true) throw statusCleanupUnconfirmed;
    return null; // Preserve ordinary malformed-input validation without diagnostics.
  }
}

// Independent install-only composition. The adapter never receives request
// data and cannot be selected by flags, environment, status authority or paths.
function acquireLinuxFirstInstallationInternal(request) {
    // Do not open the launch record at module import. Only a validated root
    // install can select this adapter or receive a descriptor retirement error.
    if (typeof linuxFirstInstallation !== 'function' || types.isProxy(linuxFirstInstallation) ||
        types.isAsyncFunction(linuxFirstInstallation) || types.isGeneratorFunction(linuxFirstInstallation)) return null;
    let adapter;
    try { adapter = linuxFirstInstallation(); }
    catch {
      throw Object.assign(new Error('first-install selection failed'), {
        code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true,
      });
    }
    if (adapter === null || typeof adapter !== 'object' || types.isProxy(adapter) ||
        Object.getPrototypeOf(adapter) !== Object.prototype || !Object.isFrozen(adapter) ||
        Reflect.ownKeys(adapter).length !== 2) return null;
    const binding = Object.getOwnPropertyDescriptor(adapter, 'binding');
    const acquire = Object.getOwnPropertyDescriptor(adapter, 'acquire');
    if (!binding?.enumerable || !Object.hasOwn(binding, 'value') ||
        !acquire?.enumerable || !Object.hasOwn(acquire, 'value') ||
        typeof acquire.value !== 'function' || types.isProxy(acquire.value) ||
        types.isAsyncFunction(acquire.value) || types.isGeneratorFunction(acquire.value)) return null;
    try {
      const fixed = snapshotLinuxFirstInstallAdapterBindingInternal(binding.value);
      const roles = Object.getOwnPropertyDescriptor(binding.value, 'roles').value;
      if (!Object.isFrozen(binding.value) || !Object.isFrozen(roles) ||
          Object.keys(fixed.roles).some((role) => !Object.isFrozen(Object.getOwnPropertyDescriptor(roles, role).value))) return null;
      // Canonical syntax alone is insufficient. A valid but differently bound
      // target/source/role/configuration must not load an addon or consume once.
      bindLinuxFirstInstallRequest(fixed, request);
    } catch { return null; }
    let installation;
    try { installation = Reflect.apply(acquire.value, adapter, []); }
    catch (cause) {
      // A null return is a clean denial. An invoked acquisition may already
      // have opened and unsuccessfully closed an image; do not turn it into
      // the indistinguishable clean "unconfigured" result.
      const field = (key) => cause && typeof cause === 'object' && !types.isProxy(cause)
        ? Object.getOwnPropertyDescriptor(cause, key)?.value : undefined;
      const writes = field('writes');
      const known = Number.isSafeInteger(writes) && writes >= 0;
      const code = field('code');
      throw Object.assign(new Error('first-install acquisition failed'), {
        code: ['SERVICE_UNSUPPORTED', 'SERVICE_ACCESS_DENIED', 'SERVICE_IO_FAILED', 'SERVICE_STALE',
          'SERVICE_MANUAL_CLEANUP'].includes(code) ? code : 'SERVICE_IO_FAILED',
        writes: known ? writes : 0,
        ambiguous: !known || field('ambiguous') !== false,
      });
    }
    if (installation === null || typeof installation !== 'object' || types.isProxy(installation) ||
        Object.getPrototypeOf(installation) !== Object.prototype) return null;
    // The fixed host, not a second runtime schema, validates the authority.
    return installation;
}

const SUCCESSOR_OPERATIONS = Object.freeze(['update', 'rollback', 'uninstall', 'recover']);
const BOT_OPERATIONS = Object.freeze(['install', 'status', 'update', 'rollback', 'uninstall', 'recover']);

function plainDataFields(value, names) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) return null;
  const keys = Reflect.ownKeys(value);
  if (keys.length !== names.length) return null;
  const fields = {};
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    fields[name] = descriptor.value;
  }
  return fields;
}

function plainSynchronousFunction(value) {
  return typeof value === 'function' && !types.isProxy(value) &&
    !types.isAsyncFunction(value) && !types.isGeneratorFunction(value);
}

// Composition of the daemon successor slot and of the bot slot, which has the
// same contract with its own operations. A slot is bound to one operation
// and one canonical request; any other request treats it as null so its
// one-shot authority cannot be consumed by a different command. The selector
// runs before that comparison, so it must consume nothing. Once acquire has
// been called, only a strict null is a clean denial: anything else that is not
// a well-formed facade may follow a consumed authority and is ambiguous.
function acquireLinuxSuccessorInstallationInternal(slot, operation, request, operations = SUCCESSOR_OPERATIONS) {
  if (!operations.includes(operation) || !plainSynchronousFunction(slot)) return null;
  let adapter;
  try { adapter = Reflect.apply(slot, undefined, []); }
  catch {
    throw Object.assign(new Error('successor selection failed'), {
      code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true,
    });
  }
  const fields = plainDataFields(adapter, ['binding', 'acquire']);
  if (fields === null || !Object.isFrozen(adapter) || !plainSynchronousFunction(fields.acquire)) return null;
  const binding = plainDataFields(fields.binding, ['operation', 'requestSha256']);
  if (binding === null || !Object.isFrozen(fields.binding) || binding.operation !== operation) return null;
  try {
    // Lower-case hex from the digest itself: any other value, of any type, differs.
    const digest = createHash('sha256').update(canonicalJsonBytes(request, REQUEST_LIMITS)).digest('hex');
    if (digest !== binding.requestSha256) return null;
  } catch { return null; }
  let facade;
  try { facade = Reflect.apply(fields.acquire, adapter, []); }
  catch (cause) {
    const field = (key) => cause && typeof cause === 'object' && !types.isProxy(cause)
      ? Object.getOwnPropertyDescriptor(cause, key)?.value : undefined;
    const writes = field('writes');
    const known = Number.isSafeInteger(writes) && writes >= 0;
    const code = field('code');
    throw Object.assign(new Error('successor acquisition failed'), {
      code: ['SERVICE_UNSUPPORTED', 'SERVICE_ACCESS_DENIED', 'SERVICE_IO_FAILED', 'SERVICE_STALE',
        'SERVICE_MANUAL_CLEANUP'].includes(code) ? code : 'SERVICE_IO_FAILED',
      writes: known ? writes : 0,
      ambiguous: !known || field('ambiguous') !== false,
    });
  }
  if (facade === null) return null;
  const method = plainDataFields(facade, [operation]);
  if (method === null || !Object.isFrozen(facade) || typeof method[operation] !== 'function' ||
      types.isProxy(method[operation])) {
    throw Object.assign(new Error('successor acquisition returned no facade'), {
      code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true,
    });
  }
  return facade;
}

export function productionLifecycle(context) {
  return composeLifecycle(context, createServiceStore);
}

export function linuxPackageStatusLifecycleInternal(context) {
  if (context.operation !== 'status' || context.platform !== 'linux' || context.architecture !== 'x64') {
    throw Object.assign(new Error('unsupported package status'), { code: 'SERVICE_UNSUPPORTED', writes: 0 });
  }
  return composeLifecycle(context, createLinuxPackageStatusStoreInternal);
}

function composeLifecycle({ options, operation, request, platform, architecture }, storeFactory) {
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
  // Windows service controllers are bound to a per-release Launch derived by the host
  // producer (service-windows-host.js); there is no static release/shawl.
  if (platform === 'win32' && typeof options.createWindowsServiceController !== 'function') {
    unavailable('windows service controller authority is unavailable');
  }
  const replacing = platform === 'win32' && (operation === 'update' || operation === 'rollback');
  if (replacing && typeof options.checkReplacement !== 'function') {
    unavailable('windows service replacement authority is unavailable');
  }
  // Without it, recover would replay the journal head, which cannot settle a Windows service.
  if (platform === 'win32' && recovery && typeof options.interruptedResource !== 'function') {
    unavailable('windows service recovery authority is unavailable');
  }
  // This is the sole production composition boundary.  Each layer receives
  // the concrete authority produced by the preceding layer; no empty facade,
  // store, acquisition, or service controller is ever substituted.
  let native;
  try {
    native = options.native ?? createServiceNative({ roles });
  } catch {
    unavailable('native service authority is unavailable');
  }
  let store;
  try {
    store = storeFactory({ native, roles, target, platform, architecture });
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
  const createServiceController = ({ session, request, release, locks }) => {
    const common = { native, session, locks, roles, configuration: request.configuration ?? configuration };
    if (platform === 'linux') {
      if (typeof options.invoke !== 'function') unavailable('linux service controller authority is unavailable');
      const serviceControllerOptions = {
        ...common, invoke: options.invoke, clock: options.clock, sleep: options.sleep,
        templates: options.templates ?? undefined,
      };
      return storeFactory === createLinuxPackageStatusStoreInternal
        ? createLinuxPackageStatusController(serviceControllerOptions, statusSlot.matchesRunningProjection)
        : createLinuxServiceController(serviceControllerOptions);
    }
    return options.createWindowsServiceController({ session, request, release, locks });
  };
  const composed = createServiceLifecycle({
    platform, architecture, native, store, acquisition, createServiceController,
    ...(platform === 'linux' && operation === 'status' ? {
      observeLinuxAbsence: ({ component, serviceKey }) => observeLinuxServiceAbsence({
        invoke: options.invoke, component, serviceKey,
      }),
    } : {}),
    ...((mutation || recovery) ? { observeApplication: options.observeApplication, compatibility: options.compatibility, ...(acquisition ? { acquisition } : {}) } : {}),
    ...(mutation && operation !== 'uninstall' ? { planResource: options.planResource } : {}),
    ...(replacing ? { checkReplacement: options.checkReplacement } : {}),
    ...(platform === 'win32' && recovery ? { interruptedResource: options.interruptedResource } : {}),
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
  processSignal,
  signalName = null,
} = {}) {
  const currentSignalName = () => signalName ??
    (processSignal?.aborted && (processSignal.reason === 'SIGINT' || processSignal.reason === 'SIGTERM') ? processSignal.reason : null) ??
    (signal?.aborted && (signal.reason === 'SIGINT' || signal.reason === 'SIGTERM') ? signal.reason : null);
  const inputSignal = signal ?? processSignal;
  let inputGuard = null;
  let outputDelegated = false;
  // Delivery owns the physical subscription once entered; logical failure may
  // return with a callback still owed and the borrowed-input guard still live.
  try {
    let bytes = input;
    let stdinIsTTY = false;
    let preflight = null;
    if (bytes === undefined) {
      let installation = null;
      try {
        if (stdin && typeof stdin.on === 'function' && typeof stdin.removeListener === 'function') {
          inputGuard = createServiceInputGuardInternal(stdin);
        }
        const eligible = process.platform === 'linux' && platform === 'linux' && architecture === process.arch &&
          ['x64', 'arm64'].includes(architecture) && Array.isArray(argv) && argv.length === 1 && argv[0] === 'status' &&
          lifecycle === undefined && lifecycleOptions === undefined && inputGuard !== null && stdin.isTTY !== true &&
          !signal?.aborted && !processSignal?.aborted;
        installation = eligible ? acquireLinuxStatusInstallationInternal() : null;
        if (installation === null) {
          preflight = await readBoundedStdin(stdin, REQUEST_LIMITS.maxBytes, inputSignal);
          if (inputGuard?.failed) throw new Error('service input failed');
        }
      } catch (error) {
        const receipt = error === statusCleanupUnconfirmed
          ? Object.freeze({ ...failureReceipt('SERVICE_IO_FAILED', 'status'), ambiguous: true })
          : failureReceipt(error?.code === 'SERVICE_ABORTED' ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED');
        const deliverySignalName = currentSignalName();
        outputDelegated = true;
        return await deliverServiceReceipt(stdout, receipt, deliverySignalName, inputGuard);
      }
      if (installation !== null) {
        // Do not put admitted work under the unqualified read-error handler:
        // unexpected computation failure cannot manufacture a clean-zero result
        // or cause a second stdin read. The owner handles admitted failures.
        const result = await computeQualifiedLinuxStatusInternal({ ...installation, stdin, inputGuard, signal, processSignal });
        outputDelegated = true;
        // The winning shared decision already fixed this exit code. A late
        // delivery-time signal cannot relabel a sealed result or first stop.
        return await deliverServiceReceipt(stdout, result.receipt, null, inputGuard, result.exitCode);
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
      host = await createDefaultWindowsHostOperation();
    }
    // Linux first-install admission occurs only after canonical validation in
    // the lifecycle factory. Do not inspect preflight on a refused route.
    const hostPreflight = platform === 'linux' ? undefined
      : host !== null ? host.effectiveConfigPreflight : lifecycleOptions?.effectiveConfigPreflight;
    try {
      receipt = await runServiceCli({
        argv,
        input: bytes,
        lifecycle,
        lifecycleFactory: lifecycle === undefined
          ? (context) => {
            const { request, operation } = context;
            if (input === undefined && lifecycleOptions === undefined && operation === 'install' &&
                process.platform === 'linux' && process.arch === 'x64' && platform === 'linux' && architecture === 'x64' &&
                process.getuid() === 0 && process.geteuid() === 0 && request.target.component === 'daemon' &&
                request.source.kind === 'offline' && request.expected.serviceGeneration === 0 &&
                request.expected.resourceProof === null && request.expected.applicationSequenceFloor === 0) {
              const installation = acquireLinuxFirstInstallationInternal(request);
              if (installation !== null) return createLinuxFirstInstallHost({ installation, context });
            }
            if (input === undefined && lifecycleOptions === undefined && SUCCESSOR_OPERATIONS.includes(operation) &&
                process.platform === 'linux' && process.arch === 'x64' && platform === 'linux' && architecture === 'x64' &&
                process.getuid() === 0 && process.geteuid() === 0 && request.target.component === 'daemon') {
              const successor = acquireLinuxSuccessorInstallationInternal(linuxSuccessorInstallation, operation, request);
              if (successor !== null) return successor;
            }
            if (input === undefined && lifecycleOptions === undefined && BOT_OPERATIONS.includes(operation) &&
                process.platform === 'linux' && process.arch === 'x64' && platform === 'linux' && architecture === 'x64' &&
                process.getuid() === 0 && process.geteuid() === 0 && request.target.component === 'bot') {
              const bot = acquireLinuxSuccessorInstallationInternal(linuxBotInstallation, operation, request, BOT_OPERATIONS);
              if (bot !== null) return bot;
            }
            return productionLifecycle({
              options: host !== null ? host.lifecycleOptions(context) : lifecycleOptions,
              ...context, platform, architecture,
            });
          }
          : undefined,
        effectiveConfigPreflight: lifecycle === undefined && mutation ? hostPreflight : undefined,
        platform,
        architecture,
        stdinIsTTY,
        signal: inputSignal,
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

export { EXIT_CODES, acquireLinuxSuccessorInstallationInternal, beginServiceOutputInternal, createServiceInputGuardInternal, readBoundedStdin };
