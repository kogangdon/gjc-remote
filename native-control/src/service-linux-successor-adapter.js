// Private staged-copy composition only. This layer admits a pre-bound, one-shot
// authority consumer and an externally reviewed execution host; it does not
// construct either authority or implement the transaction controller. The stock
// installation slot remains null. A recovery host must do its read-only boundary
// check first, authenticate the new delegation and confirm predecessor retirement
// before opening a recovery session, then hold exclusive locks through checkpoint
// revalidation and the full journal continuation. A sampled checkpoint alone is
// never a recovery authorization or successful operation.
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { types } from 'node:util';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { REQUEST_LIMITS } from './service-cli.js';

const OPERATIONS = Object.freeze(['update', 'rollback', 'uninstall', 'recover']);
const HASH = /^[a-f0-9]{64}$/;
const NONCE = /^[a-f0-9]{32}$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const INVOCATION_KEYS = Object.freeze([
  'platform', 'architecture', 'argv', 'execArgv', 'execPath', 'executableRealPath',
  'entrypointRealPath', 'cwd', 'env',
]);
const CURRENT_KEYS = Object.freeze([
  ...INVOCATION_KEYS, 'uid', 'euid', 'gid', 'egid', 'groups',
]);
const RECOVERY_NEXT_KEYS = Object.freeze([
  'operation', 'serviceGeneration', 'transactionId', 'transactionNonce', 'ordinal',
  'action', 'substep', 'expected',
]);
const RECOVERY_RESULT_KEYS = Object.freeze([
  'assurance', 'continuation', 'result',
]);

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    !types.isProxy(value) && Object.getPrototypeOf(value) === Object.prototype;
}

function dataFields(value, names, frozen = false) {
  if (!plain(value) || (frozen && !Object.isFrozen(value))) return null;
  const keys = Reflect.ownKeys(value);
  if (keys.length !== names.length) return null;
  const result = {};
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[name] = descriptor.value;
  }
  return result;
}

function stringArray(value, frozen = false) {
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype ||
      (frozen && !Object.isFrozen(value))) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== value.length + 1 ||
      !Object.hasOwn(descriptors, 'length') || descriptors.length.value !== value.length) return null;
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = descriptors[index];
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') return null;
    result.push(descriptor.value);
  }
  return result;
}

function numberArray(value) {
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== value.length + 1 ||
      !Object.hasOwn(descriptors, 'length') || descriptors.length.value !== value.length) return null;
  const result = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = descriptors[index];
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !Number.isSafeInteger(descriptor.value)) return null;
    result.push(descriptor.value);
  }
  return result;
}

function environment(value, frozen = false) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
      (frozen && !Object.isFrozen(value))) return null;
  const result = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') return null;
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') return null;
    result[key] = descriptor.value;
  }
  return result;
}

function frozenFunction(value, synchronous = false) {
  return typeof value === 'function' && !types.isProxy(value) && !types.isGeneratorFunction(value) &&

    (!synchronous || !types.isAsyncFunction(value)) && Object.isFrozen(value);
}

function safeFailure(code, writes = 0, ambiguous = false) {
  return Object.assign(new Error('Linux successor operation refused'), { code, writes, ambiguous });
}

function safeWrites(value) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function') || types.isProxy(value)) return 0;
  const descriptor = Object.getOwnPropertyDescriptor(value, 'writes');
  return descriptor && Object.hasOwn(descriptor, 'value') && Number.isSafeInteger(descriptor.value) && descriptor.value >= 0
    ? descriptor.value : 0;
}

function snapshotInvocation(value, operation) {
  const fields = dataFields(value, INVOCATION_KEYS, true);
  if (fields === null) throw new TypeError('invalid fixed Linux successor invocation');
  const argv = stringArray(fields.argv, true);
  const execArgv = stringArray(fields.execArgv, true);
  const env = environment(fields.env, true);
  if (argv === null || argv.length !== 3 || execArgv === null || execArgv.length !== 0 || env === null ||
      fields.platform !== 'linux' || fields.architecture !== 'x64' ||
      fields.argv[0] !== fields.execPath || fields.argv[2] !== operation ||
      ![fields.execPath, fields.executableRealPath, fields.entrypointRealPath, fields.cwd].every((item) =>
        typeof item === 'string' && item.length > 0 && !item.includes('\0')) ||
      Object.keys(env).some((key) => key.length === 0 || key.includes('\0'))) {
    throw new TypeError('invalid fixed Linux successor invocation');
  }
  return Object.freeze({
    platform: fields.platform,
    architecture: fields.architecture,
    argv: Object.freeze(argv),
    execArgv: Object.freeze(execArgv),
    execPath: fields.execPath,
    executableRealPath: fields.executableRealPath,
    entrypointRealPath: fields.entrypointRealPath,
    cwd: fields.cwd,
    env: Object.freeze(env),
  });
}

function captureCurrentInvocation() {
  try {
    const args = Array.from(process.argv);
    const groups = process.getgroups();
    return {
      platform: process.platform,
      architecture: process.arch,
      argv: args,
      execArgv: Array.from(process.execArgv),
      execPath: process.execPath,
      executableRealPath: realpathSync(process.execPath),
      entrypointRealPath: realpathSync(args[1]),
      cwd: process.cwd(),
      env: Object.fromEntries(Object.entries(process.env)),
      uid: process.getuid(),
      euid: process.geteuid(),
      gid: process.getgid(),
      egid: process.getegid(),
      groups,
    };
  } catch {
    return null;
  }
}
Object.freeze(captureCurrentInvocation);

function invocationMatches(expected, value) {
  const fields = dataFields(value, CURRENT_KEYS);
  const groups = fields === null ? null : numberArray(fields.groups);
  if (fields === null || fields.platform !== 'linux' || fields.architecture !== 'x64' ||
      fields.uid !== 0 || fields.euid !== 0 || fields.gid !== 0 || fields.egid !== 0 ||
      groups === null || groups.some((gid) => gid !== 0) || !Number.isSafeInteger(fields.uid) ||
      !Number.isSafeInteger(fields.euid) || !Number.isSafeInteger(fields.gid) || !Number.isSafeInteger(fields.egid)) return false;
  const argv = stringArray(fields.argv);
  const execArgv = stringArray(fields.execArgv);
  const env = environment(fields.env);
  if (argv === null || execArgv === null || env === null || argv.length !== expected.argv.length ||
      execArgv.length !== expected.execArgv.length || argv.some((item, index) => item !== expected.argv[index]) ||
      execArgv.some((item, index) => item !== expected.execArgv[index]) ||
      fields.execPath !== expected.execPath || fields.executableRealPath !== expected.executableRealPath ||
      fields.entrypointRealPath !== expected.entrypointRealPath || fields.cwd !== expected.cwd ||
      fields.platform !== expected.platform || fields.architecture !== expected.architecture) return false;
  const expectedKeys = Object.keys(expected.env);
  const actualKeys = Object.keys(env);
  return expectedKeys.length === actualKeys.length && expectedKeys.every((key) =>
    Object.hasOwn(env, key) && env[key] === expected.env[key]);
}

function freezeTree(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  if (types.isProxy(value)) throw new TypeError('invalid Linux successor request');
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('invalid Linux successor request');
    freezeTree(descriptor.value, seen);
  }
  return Object.freeze(value);
}

function boundRequest(request) {
  const bytes = canonicalJsonBytes(request, REQUEST_LIMITS);
  const copy = parseCanonicalJsonBytes(bytes, REQUEST_LIMITS);
  return Object.freeze({ sha256: createHash('sha256').update(bytes).digest('hex'), request: freezeTree(copy) });
}

function lifecycleResult(value, operation) {
  const keys = operation === 'recover'
    ? ['operation', 'transactionId', 'transactionFingerprint', 'writes']
    : ['operation', 'transactionId', 'transactionFingerprint', 'serviceGeneration', 'writes'];
  const fields = dataFields(value, keys);
  if (fields === null || fields.operation !== operation || typeof fields.transactionId !== 'string' ||
      !SAFE_ID.test(fields.transactionId) || typeof fields.transactionFingerprint !== 'string' ||
      !HASH.test(fields.transactionFingerprint) || !Number.isSafeInteger(fields.writes) || fields.writes < 0 ||
      (operation !== 'recover' && (!Number.isSafeInteger(fields.serviceGeneration) || fields.serviceGeneration < 1))) {
    throw safeFailure('SERVICE_IO_FAILED', safeWrites(value), true);
  }
  return Object.freeze(fields);
}

function recoveryCheckpoint(value, request) {
  const fields = dataFields(value, ['scope', 'point', 'next', 'headFingerprint', 'writes']);
  if (fields === null) throw safeFailure('SERVICE_PENDING', safeWrites(value), true);
  if (fields.writes !== 0) {
    const writes = Number.isSafeInteger(fields.writes) && fields.writes >= 0 ? fields.writes : 0;
    throw safeFailure('SERVICE_PENDING', writes, true);
  }
  if (fields.scope !== 'checkpoint-only' || !['R1', 'R2'].includes(fields.point) ||
      typeof fields.headFingerprint !== 'string' || !HASH.test(fields.headFingerprint)) {
    throw safeFailure('SERVICE_PENDING', 0, false);
  }
  const next = dataFields(fields.next, RECOVERY_NEXT_KEYS, true);
  const action = fields.point === 'R1' ? 'commit-floor' : 'prove-quiescence';
  if (next === null || next.operation !== 'update' || next.action !== action || next.substep !== 'intent' ||
      next.expected !== null || !Number.isSafeInteger(next.serviceGeneration) || next.serviceGeneration < 1 ||
      !Number.isSafeInteger(next.ordinal) || next.ordinal < 0 || typeof next.transactionId !== 'string' ||
      !SAFE_ID.test(next.transactionId) || typeof next.transactionNonce !== 'string' || !NONCE.test(next.transactionNonce) ||
      next.transactionId !== request.expected.transactionId) {
    throw safeFailure('SERVICE_PENDING', 0, false);
  }
  return Object.freeze({
    scope: fields.scope,
    point: fields.point,
    next: Object.freeze(next),
    headFingerprint: fields.headFingerprint,
  });
}

function recoveryResult(value, request) {
  const fields = dataFields(value, RECOVERY_RESULT_KEYS);
  if (fields === null || fields.assurance !== 'sampled' || fields.continuation !== 'complete') {
    throw safeFailure('SERVICE_PENDING', fields === null ? safeWrites(value) : safeWrites(fields.result), true);
  }
  const result = lifecycleResult(fields.result, 'recover');
  if (result.transactionId !== request.expected.transactionId) {
    throw safeFailure('SERVICE_PENDING', result.writes, true);
  }
  return result;
}

function buildSelector(input, readCurrent) {
  const config = dataFields(input, ['authorizationConsumer', 'executionHost', 'invocation']);
  if (config === null || !frozenFunction(readCurrent, true)) throw new TypeError('invalid Linux successor adapter configuration');
  const consumer = config.authorizationConsumer;
  const consumerFields = dataFields(consumer, ['binding', 'consume'], true);
  const binding = consumerFields === null ? null : dataFields(consumerFields.binding, ['operation', 'requestSha256'], true);
  const consume = consumerFields?.consume;
  if (binding === null || !OPERATIONS.includes(binding.operation) || typeof binding.requestSha256 !== 'string' ||
      !HASH.test(binding.requestSha256) || !frozenFunction(consume, true)) {
    throw new TypeError('invalid Linux successor authority consumer');
  }
  const operation = binding.operation;
  const invocation = snapshotInvocation(config.invocation, operation);
  const host = config.executionHost;
  // Recovery host methods have a fixed sequence: read-only classification,
  // new-delegation authentication, predecessor-retirement confirmation,
  // exclusive recovery session, locked checkpoint revalidation, continuation.
  // withRecoverySession must hold and retire its locks around exactly one callback.
  const hostKeys = operation === 'recover'
    ? ['precheckRecovery', 'authenticateRecoveryDelegation', 'confirmPredecessorRetirement',
      'withRecoverySession', 'revalidateRecoveryCheckpoint', 'resumeRecovery']
    : [operation];
  const hostFields = dataFields(host, hostKeys, true);
  if (hostFields === null || hostKeys.some((key) => !frozenFunction(hostFields[key]))) {
    throw new TypeError('invalid Linux successor execution host');
  }
  const fixedBinding = Object.freeze({ operation, requestSha256: binding.requestSha256 });
  let acquisitionAttempted = false;

  const acquire = function acquire() {
    if (arguments.length !== 0 || acquisitionAttempted) return null;
    acquisitionAttempted = true;
    let current;
    try { current = readCurrent(); } catch { return null; }
    if (!invocationMatches(invocation, current)) return null;
    const authority = Reflect.apply(consume, consumer, []);
    if (authority === null) return null;
    if (authority === undefined || types.isPromise(authority)) throw safeFailure('SERVICE_IO_FAILED', 0, true);

    let operationCalled = false;
    const run = async function run(request) {
      if (arguments.length !== 1 || operationCalled) throw safeFailure('SERVICE_ACCESS_DENIED', 0, true);
      operationCalled = true;
      let bound;
      try { bound = boundRequest(request); }
      catch { throw safeFailure('SERVICE_ACCESS_DENIED', 0, false); }
      if (bound.sha256 !== fixedBinding.requestSha256) throw safeFailure('SERVICE_ACCESS_DENIED', 0, false);
      if (operation !== 'recover') {
        const result = await Reflect.apply(hostFields[operation], host, [bound.request, authority]);
        return lifecycleResult(result, operation);
      }

      const precheck = await Reflect.apply(hostFields.precheckRecovery, host, [bound.request, authority]);
      const checkpoint = recoveryCheckpoint(precheck, bound.request);
      // These two gates are deliberately completed before withRecoverySession.
      const authorization = await Reflect.apply(hostFields.authenticateRecoveryDelegation, host, [{
        request: bound.request, authority, checkpoint,
      }]);
      if (authorization === null || typeof authorization !== 'object' || types.isProxy(authorization) ||
          !Object.isFrozen(authorization)) throw safeFailure('SERVICE_PENDING', 0, true);
      const predecessorRetirement = await Reflect.apply(hostFields.confirmPredecessorRetirement, host, [{
        request: bound.request, authority, checkpoint, authorization,
      }]);
      if (predecessorRetirement === null || typeof predecessorRetirement !== 'object' ||
          types.isProxy(predecessorRetirement) || !Object.isFrozen(predecessorRetirement)) {
        throw safeFailure('SERVICE_PENDING', 0, true);
      }
      let callbackCount = 0;
      let callbackResult;
      const resume = async (session) => {
        callbackCount += 1;
        if (callbackCount !== 1 || session === null || typeof session !== 'object' || types.isProxy(session)) {
          throw safeFailure('SERVICE_PENDING', 0, true);
        }
        // Revalidation runs only after the host has entered the locked recovery session.
        const revalidation = await Reflect.apply(hostFields.revalidateRecoveryCheckpoint, host, [{
          request: bound.request, authority, checkpoint, authorization, predecessorRetirement, session,
        }]);
        if (revalidation === null || typeof revalidation !== 'object' || types.isProxy(revalidation) ||
            !Object.isFrozen(revalidation)) throw safeFailure('SERVICE_PENDING', 0, true);
        const outcome = await Reflect.apply(hostFields.resumeRecovery, host, [{
          request: bound.request, authority, checkpoint, authorization, predecessorRetirement, revalidation, session,
        }]);
        callbackResult = recoveryResult(outcome, bound.request);
        return callbackResult;
      };
      Object.freeze(resume);
      const context = Object.freeze({ request: bound.request, authority, checkpoint, authorization, predecessorRetirement });
      const returned = await Reflect.apply(hostFields.withRecoverySession, host, [context, resume]);
      if (callbackCount !== 1 || returned !== callbackResult) {
        throw safeFailure('SERVICE_PENDING', safeWrites(callbackResult), true);
      }
      return callbackResult;
    };
    Object.freeze(run);
    return Object.freeze({ [operation]: run });
  };
  Object.freeze(acquire);
  const adapter = Object.freeze({ binding: fixedBinding, acquire });
  const selector = function select() {
    if (arguments.length !== 0) return null;
    return adapter;
  };
  return Object.freeze(selector);
}

/** Build the frozen selector embedded by a reviewed staged management copy. */
export function createLinuxSuccessorInstallationSelectorInternal(input) {
  return buildSelector(input, captureCurrentInvocation);
}

/** Controlled process-identity seam for unit tests; never use in a staged copy. */
export function createLinuxSuccessorInstallationSelectorForTestInternal(input, currentInvocation) {
  return buildSelector(input, Object.freeze(function readTestInvocation() { return currentInvocation; }));
}
