import { types } from 'node:util';
import { Readable } from 'node:stream';
import { MessageChannel, Worker } from 'node:worker_threads';
import { serviceKeyForTarget, validateServiceKey, validateServiceRoles } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { canonicalServiceReceipt, ERROR_MESSAGES, parseServiceRequest, REQUEST_LIMITS } from './service-cli.js';
import { STATUS_OPERATION_DURATION_NS } from './service-status-budget.js';
import { createStatusListenerJournalInternal } from './service-status-ownership.js';

// Private, post-admission M/B transport. This module neither qualifies a host
// nor owns native actors, and never samples the operation's final clock.
const TARGET_KEYS = ['component', 'serviceKey', 'platform', 'architecture'];
const CORRELATION_KEYS = ['nonce', 'generation', 'target'];
const TERMINAL_KEYS = [...CORRELATION_KEYS, 'receipt', 'decision', 'writes',
  'cleanupConfirmed', 'retirementConfirmed', 'commands'];
const ROLES = ['management', 'bot', 'recovery', 'daemon', 'system'];
const STOP_REASONS = new Set(['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE',
  'CLOCK_FAILED', 'PROTOCOL', 'PEER_LOSS', 'OUTPUT_LIMIT']);
const ABORT_REASONS = new Set(['SIGINT', 'SIGTERM', 'CALLER_ABORT', 'H_SIGNAL', 'DEADLINE']);
const MAX_TERMINAL_BYTES = REQUEST_LIMITS.maxBytes + 4096;
const threadClaims = new WeakSet();
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferGetter = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const offsetGetter = Object.getOwnPropertyDescriptor(typedArray, 'byteOffset').get;
const lengthGetter = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;

function invalid() { throw new TypeError('invalid private status thread operation'); }
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}
function data(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length) invalid();
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) invalid();
    result[key] = descriptor.value;
  }
  return result;
}
function bytes(value) {
  if (types.isProxy(value) || !types.isUint8Array(value)) invalid();
  try {
    const buffer = bufferGetter.call(value), length = lengthGetter.call(value);
    if (types.isSharedArrayBuffer(buffer) || length === 0 || length > REQUEST_LIMITS.maxBytes) invalid();
    return Buffer.from(new Uint8Array(buffer, offsetGetter.call(value), length));
  } catch { invalid(); }
}
function targetSnapshot(value) {
  const target = data(value, TARGET_KEYS);
  if (target.platform !== 'linux' || !['x64', 'arm64'].includes(target.architecture) ||
      !['bot', 'daemon'].includes(target.component) || typeof target.serviceKey !== 'string' ||
      target.serviceKey.length > 128) invalid();
  try { validateServiceKey(target.serviceKey, target.component); } catch { invalid(); }
  return Object.freeze(target);
}
function correlation(value) {
  const result = data(value, CORRELATION_KEYS);
  if (typeof result.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(result.nonce) ||
      typeof result.generation !== 'string' || !/^[0-9a-f]{64}$/.test(result.generation)) invalid();
  result.target = targetSnapshot(result.target);
  return Object.freeze(result);
}
function matches(left, right) {
  return left.nonce === right.nonce && left.generation === right.generation &&
    TARGET_KEYS.every((key) => left.target[key] === right.target[key]);
}
function correlatedMessage(value, type, expected, extra = []) {
  const message = data(value, ['type', ...CORRELATION_KEYS, ...extra]);
  if (message.type !== type) invalid();
  const actual = correlation({ nonce: message.nonce, generation: message.generation, target: message.target });
  if (!matches(actual, expected)) invalid();
  return message;
}
export function snapshotStatusInstallationBindingInternal(value, generation) {
  const binding = data(value, ['generation', 'inventoryWrapperSha256', 'roles', 'managementGid', 'privatePolicy', 'canonicalPolicy']);
  if (typeof generation !== 'string' || generation.length !== 64 || /[^0-9a-f]/.test(generation) ||
      binding.generation !== generation || typeof binding.inventoryWrapperSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(binding.inventoryWrapperSha256) || !Number.isInteger(binding.managementGid) ||
      binding.managementGid <= 0 || binding.managementGid > 0x7fffffff) invalid();
  const roles = data(binding.roles, ROLES);
  for (const role of ROLES) {
    const principal = data(roles[role], ['kind', 'value']);
    if (principal.kind !== 'uid' || typeof principal.value !== 'string' ||
        !/^uid:(?:0|[1-9][0-9]{0,9})$/.test(principal.value) || Number(principal.value.slice(4)) > 0x7fffffff) invalid();
    roles[role] = Object.freeze(principal);
  }
  try { validateServiceRoles(roles, 'linux'); } catch { invalid(); }
  binding.roles = Object.freeze(roles);
  for (const name of ['privatePolicy', 'canonicalPolicy']) {
    const policy = data(binding[name], ['byteLength', 'sha256']);
    if (!Number.isSafeInteger(policy.byteLength) || policy.byteLength <= 0 ||
        typeof policy.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(policy.sha256)) invalid();
    binding[name] = Object.freeze(policy);
  }
  return Object.freeze(binding);
}
function requestSnapshot(value, expected, binding) {
  const requestBytes = bytes(value);
  let request;
  try { request = parseServiceRequest(requestBytes, 'status', expected.target); } catch { invalid(); }
  if (request.target.component !== expected.target.component || serviceKeyForTarget(request.target) !== expected.target.serviceKey ||
      ROLES.some((role) => request.roles[role].kind !== binding.roles[role].kind ||
        request.roles[role].value !== binding.roles[role].value)) invalid();
  return requestBytes;
}
function sharedSnapshot(value) {
  const shared = data(value, ['control', 't0Ns', 'deadlineNs']);
  if (!types.isSharedArrayBuffer(shared.control) || shared.control.byteLength === 0 || shared.control.byteLength > 128 ||
      typeof shared.t0Ns !== 'bigint' || shared.t0Ns <= 0n ||
      typeof shared.deadlineNs !== 'bigint' || shared.deadlineNs > (1n << 64n) - 1n ||
      shared.deadlineNs !== shared.t0Ns + STATUS_OPERATION_DURATION_NS) invalid();
  return shared;
}
function decisionSnapshot(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) invalid();
  const descriptor = Object.getOwnPropertyDescriptor(value, 'state');
  const state = descriptor?.value;
  const result = data(value, state === 'stopped' ? ['state', 'reason'] : ['state']);
  if (!['open', 'sealed', 'stopped'].includes(state) || (state === 'stopped' && !STOP_REASONS.has(result.reason))) invalid();
  return Object.freeze(result);
}
function writeSnapshot(value) {
  const writes = data(value, ['state', 'count']);
  if (!['confirmed', 'unknown'].includes(writes.state) || !Number.isSafeInteger(writes.count) || writes.count < 0) invalid();
  return Object.freeze(writes);
}
function commandSnapshot(value) {
  const commands = data(value, ['forwarded', 'settled', 'succeeded', 'canceled', 'nativeUnknown']);
  if (['forwarded', 'settled', 'succeeded', 'canceled'].some((key) =>
    !Number.isInteger(commands[key]) || commands[key] < 0 || commands[key] > 2) ||
      typeof commands.nativeUnknown !== 'boolean' || commands.settled > commands.forwarded ||
      commands.succeeded > commands.settled || commands.settled + commands.canceled > commands.forwarded) invalid();
  return Object.freeze(commands);
}
// Inspect only bounded JSON data before calling the existing receipt validator.
// No arbitrary structured-clone object, getter, exception or actor proof escapes.
function jsonSnapshot(value, state = { nodes: 0, bytes: 0 }, depth = 0) {
  if (++state.nodes > REQUEST_LIMITS.maxNodes || depth > REQUEST_LIMITS.maxDepth) invalid();
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') { if (!Number.isSafeInteger(value)) invalid(); return value; }
  if (typeof value === 'string') {
    state.bytes += Buffer.byteLength(value, 'utf8');
    if (state.bytes > REQUEST_LIMITS.maxBytes) invalid();
    return value;
  }
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) invalid();
  const keys = Reflect.ownKeys(value);
  if (keys.length > REQUEST_LIMITS.maxNodes - state.nodes) invalid();
  const result = {};
  for (const key of keys) {
    if (typeof key !== 'string' || key === '__proto__') invalid();
    state.bytes += Buffer.byteLength(key, 'utf8');
    if (state.bytes > REQUEST_LIMITS.maxBytes) invalid();
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) invalid();
    result[key] = jsonSnapshot(descriptor.value, state, depth + 1);
  }
  return Object.freeze(result);
}
function terminalSnapshot(value, expected) {
  const terminal = data(value, TERMINAL_KEYS);
  const actual = correlation({ nonce: terminal.nonce, generation: terminal.generation, target: terminal.target });
  if (!matches(actual, expected)) invalid();
  terminal.target = actual.target;
  terminal.decision = decisionSnapshot(terminal.decision);
  terminal.writes = writeSnapshot(terminal.writes);
  terminal.commands = commandSnapshot(terminal.commands);
  if (typeof terminal.cleanupConfirmed !== 'boolean' || typeof terminal.retirementConfirmed !== 'boolean' ||
      terminal.decision.state === 'open') invalid();
  if (terminal.receipt !== null) {
    terminal.receipt = jsonSnapshot(terminal.receipt);
    try { canonicalServiceReceipt(terminal.receipt); } catch { invalid(); }
    if (terminal.receipt.operation !== 'status' || terminal.writes.count < terminal.receipt.writes ||
        (terminal.writes.state === 'confirmed' && terminal.writes.count !== terminal.receipt.writes) ||
        (terminal.receipt.status === 'ok' && !TARGET_KEYS.every((key) => terminal.receipt.receipt[key] === expected.target[key]))) invalid();
  }
  try {
    if (canonicalJsonBytes(terminal, { ...REQUEST_LIMITS, maxBytes: MAX_TERMINAL_BYTES }).length > MAX_TERMINAL_BYTES) invalid();
  } catch { invalid(); }
  return Object.freeze(terminal);
}
function terminalMessage(value, expected) {
  const message = correlatedMessage(value, 'TERMINAL', expected,
    TERMINAL_KEYS.filter((key) => !CORRELATION_KEYS.includes(key)));
  const candidate = {};
  for (const key of TERMINAL_KEYS) candidate[key] = message[key];
  return terminalSnapshot(candidate, expected);
}
function validateBudget(budget, transfer = false) {
  if (!budget || !(budget.signal instanceof AbortSignal) ||
      ['checkpoint', 'stop', 'decision', ...(transfer ? ['transfer'] : [])].some((key) => typeof budget[key] !== 'function')) invalid();
}

/** Test-only acquisition seam in this private module, not a public launch profile. */
export function createStatusThreadOperationInternal({ createWorker, createChannel }) {
  if (typeof createWorker !== 'function' || typeof createChannel !== 'function' ||
      types.isAsyncFunction(createWorker) || types.isAsyncFunction(createChannel)) invalid();
  return async function run(options) {
    const args = data(options, ['budget', 'requestBytes', 'nonce', 'generation', 'target', 'binding']);
    const expected = correlation({ nonce: args.nonce, generation: args.generation, target: args.target });
    const binding = snapshotStatusInstallationBindingInternal(args.binding, expected.generation);
    const budget = args.budget;
    validateBudget(budget, true);
    const requestBytes = requestSnapshot(args.requestBytes, expected, binding);
    // A repeated/overlapping caller cannot send another START or revoke the
    // first owner's decision. This local claim never consumes the actors gate.
    if (threadClaims.has(budget)) invalid();
    threadClaims.add(budget);
    const listeners = createStatusListenerJournalInternal();
    const ports = [], outputs = [];
    let worker = null, workerExited = false, workerExitCode = null;
    const exit = deferred();
    let committed = false, ready = false, terminal = null, terminalCount = 0;
    let lowerBound = 0, startState = 'not-sent', transportFailed = false;
    let retiringInert = false, terminationAttempted = false, wakeSent = false;
    let setupActive = true;
    let stdout = null, stderr = null;

    const stop = (reason) => { try { budget.stop(reason); } catch { transportFailed = true; } };
    const retireInert = () => {
      if (startState !== 'not-sent') return;
      retiringInert = true;
      // Reentrant setup failure/cancellation cannot retire a Worker before its
      // essential exit/output guards have been installed or recovered.
      if (setupActive) return;
      if (worker !== null && !workerExited && !terminationAttempted) {
        terminationAttempted = true;
        try {
          // The returned Worker remains owned until its actual exit event.
          Promise.resolve(worker.terminate()).catch(() => { transportFailed = true; });
        } catch { transportFailed = true; }
      }
      for (const port of ports) {
        if (!port.transferred && !port.closed && !port.closeAttempted) {
          port.closeAttempted = true;
          try { port.port.close(); } catch { transportFailed = true; }
        }
      }
    };
    const fail = (reason = 'PROTOCOL') => {
      transportFailed = true;
      stop(reason);
      retireInert();
    };
    const onStop = () => {
      if (startState === 'not-sent') { retireInert(); return; }
      const port = ports[0];
      if (!wakeSent && port && !port.closed) {
        wakeSent = true;
        try { port.port.postMessage({ type: 'WAKE', ...expected }); } catch { fail('PEER_LOSS'); }
      }
    };
    const tryStart = () => {
      if (!committed || !ready || transportFailed || workerExited || startState !== 'not-sent') return;
      try {
        const shared = sharedSnapshot(budget.transfer());
        // The shared CAS fence immediately precedes the sole synchronous send.
        if (!budget.checkpoint().admitted || transportFailed || retiringInert) { retireInert(); return; }
        startState = 'possibly-sent'; // postMessage may submit and then throw.
        ports[0].port.postMessage({ type: 'START', ...expected, requestBytes, ...shared });
      } catch { fail(); }
    };
    const onMessage = (event) => {
      try {
        const message = event.data;
        const descriptor = message && !types.isProxy(message) ? Object.getOwnPropertyDescriptor(message, 'type') : null;
        if (descriptor?.value === 'READY') {
          correlatedMessage(message, 'READY', expected);
          if (ready || startState !== 'not-sent' || retiringInert) invalid();
          ready = true;
          tryStart();
        } else {
          const candidate = terminalMessage(message, expected);
          if (startState !== 'possibly-sent') invalid();
          lowerBound = Math.max(lowerBound, candidate.writes.count);
          terminalCount += 1;
          if (terminalCount !== 1) invalid();
          terminal = candidate;
        }
      } catch { fail(); }
    };
    const portRecord = (port, main) => {
      const closed = deferred();
      const record = { port, main, transferred: false, closed: false, closeAttempted: false, settled: closed.promise };
      ports.push(record); // Before any property inspection or registration.
      record.onClose = () => {
        record.closed = true;
        closed.resolve();
        if (main && !retiringInert && (startState !== 'possibly-sent' || terminal === null)) fail('PEER_LOSS');
      };
      record.onError = () => fail('PEER_LOSS');
      record.observe = (intrinsic = false) => {
        listeners.listen(port, 'close', record.onClose, intrinsic);
        listeners.listen(port, 'messageerror', record.onError, intrinsic);
        listeners.listen(port, 'error', record.onError, intrinsic);
        if (main) listeners.listen(port, 'message', onMessage, intrinsic);
      };
      return record;
    };
    const outputRecord = (stream) => {
      const existing = outputs.find((record) => record.stream === stream);
      if (existing) return existing;
      const closed = deferred();
      const record = { stream, ended: false, closed: false, failed: false, bytes: 0, settled: closed.promise };
      outputs.push(record);
      if (stream === null || typeof stream !== 'object' || types.isProxy(stream)) {
        record.failed = true;
        closed.resolve();
        invalid();
      }
      record.onEnd = () => { record.ended = true; };
      record.onClose = () => { record.closed = true; closed.resolve(); if (!record.ended) fail('PEER_LOSS'); };
      record.onError = () => { record.failed = true; fail('PEER_LOSS'); };
      record.onData = (chunk) => {
        // Drain, but never retain or return bootstrap stdout/stderr bytes.
        record.bytes = Math.min(4097, record.bytes + (types.isUint8Array(chunk) ? chunk.byteLength : 4097));
        if (record.bytes !== 0) { record.failed = true; fail(); }
      };
      record.observe = (intrinsic = false) => {
        listeners.listen(stream, 'error', record.onError, intrinsic);
        listeners.listen(stream, 'close', record.onClose, intrinsic);
        listeners.listen(stream, 'end', record.onEnd, intrinsic);
        listeners.listen(stream, 'data', record.onData, intrinsic);
        // EventEmitter's intrinsic bypasses Readable.on's flow side effect.
        // Recovery must still drain the genuine owned stream to observed EOF.
        Readable.prototype.resume.call(stream);
      };
      return record;
    };
    const onWorkerError = () => fail('PEER_LOSS');
    const onWorkerMessage = () => fail(); // Only the owned private port is a protocol channel.
    const onExit = (code) => {
      if (workerExited) { fail(); return; }
      workerExited = true;
      workerExitCode = Number.isInteger(code) && code >= 0 && code <= 0xffffffff ? code : null;
      exit.resolve();
      if (!retiringInert && workerExitCode !== 0) fail('PEER_LOSS');
    };
    const observeWorker = (intrinsic = false) => {
      listeners.listen(worker, 'error', onWorkerError, intrinsic);
      listeners.listen(worker, 'exit', onExit, intrinsic);
      listeners.listen(worker, 'messageerror', onWorkerError, intrinsic);
      listeners.listen(worker, 'message', onWorkerMessage, intrinsic);
      stdout = outputRecord(worker.stdout);
      stdout.observe(intrinsic);
      stderr = outputRecord(worker.stderr);
      if (stderr === stdout) invalid();
      stderr.observe(intrinsic);
    };

    try {
      if (budget.checkpoint().admitted) {
        const channel = createChannel();
        const main = portRecord(channel.port1, true);
        const child = portRecord(channel.port2, false);
        main.observe();
        child.observe();
        main.port.start();
        if (!budget.checkpoint().admitted || retiringInert) retireInert();
        else {
          const returned = createWorker({ protocol: 1, ...expected, binding, port: child.port });
          worker = returned; // Immediate ownership, before .on/stdout/stderr/validation.
          child.transferred = true;
          observeWorker();
          listeners.listen(budget.signal, 'abort', onStop);
          if (budget.decision().state !== 'open' || budget.signal.aborted) onStop();
          committed = true;
          tryStart();
        }
      }
    } catch {
      // Roll back a partial setup without losing install-then-throw guards.
      // Intrinsic recovery is still journalled, and does not authorize START.
      transportFailed = true;
      for (const port of ports) { try { port.observe(true); } catch {} }
      if (worker !== null) { try { observeWorker(true); } catch {} }
      try { listeners.listen(budget.signal, 'abort', onStop, true); } catch {}
      stop('PROTOCOL');
      retireInert();
    }
    setupActive = false;
    if (!committed || retiringInert) retireInert();
    await Promise.all([
      ...(worker !== null ? [exit.promise] : []),
      ...ports.filter((port) => !port.transferred).map((port) => port.settled),
      ...outputs.map((output) => output.settled),
    ]);
    if (startState === 'possibly-sent' && (terminalCount !== 1 || terminal === null || workerExitCode !== 0)) fail('PEER_LOSS');
    await listeners.retire(); // Deferred guard removal follows actual event retirement.
    const terminalValid = startState === 'possibly-sent' && terminalCount === 1 && terminal !== null && !transportFailed;
    const writes = Object.freeze({ state: startState === 'not-sent' ? 'confirmed' :
      terminalValid ? terminal.writes.state : 'unknown', count: lowerBound });
    const retiredOutput = (output) => worker === null || (output !== null && output.ended && output.closed);
    return Object.freeze({ terminal, writes, evidence: Object.freeze({ startState, terminalValid, workerExitCode,
      portClosed: ports.every((port) => port.transferred || port.closed),
      stdoutRetired: retiredOutput(stdout), stderrRetired: retiredOutput(stderr),
      listenersRetired: listeners.evidence.retired, transportFailed }) });
  };
}

const runFixedThread = createStatusThreadOperationInternal({
  createChannel: () => new MessageChannel(),
  createWorker: (workerData) => new Worker(new URL('./service-linux-status-bootstrap.js', import.meta.url), {
    workerData, transferList: [workerData.port], stdout: true, stderr: true, stdin: false, execArgv: [],
  }),
});

export function runServiceStatusThreadOperation(options) { return runFixedThread(options); }

function stoppedBeforeExecution(expected, budget) {
  const decision = decisionSnapshot(budget.decision());
  const code = decision.state === 'stopped' && ABORT_REASONS.has(decision.reason) ? 'SERVICE_ABORTED' : 'SERVICE_IO_FAILED';
  return Object.freeze({ ...expected,
    receipt: Object.freeze({ status: 'refused', operation: 'status', code, message: ERROR_MESSAGES[code], writes: 0, ambiguous: false }),
    decision, writes: Object.freeze({ state: 'confirmed', count: 0 }),
    cleanupConfirmed: true, retirementConfirmed: true,
    commands: Object.freeze({ forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: false }),
  });
}

/** Matched B side. Bootstrap code supplies authority; messages supply only data. */
export async function serveServiceStatusThreadOperation({ port, nonce, generation, target, binding, attachBudget, execute }) {
  const expected = correlation({ nonce, generation, target });
  const fixedBinding = snapshotStatusInstallationBindingInternal(binding, generation);
  if (typeof attachBudget !== 'function' || types.isAsyncFunction(attachBudget) || typeof execute !== 'function') invalid();
  const listeners = createStatusListenerJournalInternal();
  const closed = deferred(), execution = deferred();
  let started = false, portClosed = false, terminalPosted = false, failed = false, budget = null;
  const close = () => { try { port.close(); } catch { failed = true; } };
  const fail = (reason = 'PROTOCOL') => {
    failed = true;
    if (budget !== null) { try { budget.stop(reason); } catch {} }
    if (!started) { execution.resolve(); close(); }
  };
  const onClose = () => {
    portClosed = true;
    closed.resolve();
    if (!terminalPosted) fail('PEER_LOSS');
  };
  const onError = () => fail('PEER_LOSS');
  const finish = async (message) => {
    try {
      const shared = sharedSnapshot({ control: message.control, t0Ns: message.t0Ns, deadlineNs: message.deadlineNs });
      const requestBytes = requestSnapshot(message.requestBytes, expected, fixedBinding);
      budget = attachBudget(shared);
      validateBudget(budget);
      const candidate = budget.checkpoint().admitted ? await execute({ requestBytes, budget, ...expected, binding: fixedBinding }) :
        stoppedBeforeExecution(expected, budget);
      const terminal = terminalSnapshot(candidate, expected);
      const actualDecision = decisionSnapshot(budget.decision());
      if (terminal.decision.state !== actualDecision.state || terminal.decision.reason !== actualDecision.reason) invalid();
      if (!failed && !portClosed) {
        port.postMessage({ type: 'TERMINAL', ...terminal });
        terminalPosted = true;
      }
    } catch { fail(); }
    finally { execution.resolve(); close(); }
  };
  const onMessage = (event) => {
    try {
      const message = event.data;
      const type = message && !types.isProxy(message) ? Object.getOwnPropertyDescriptor(message, 'type')?.value : null;
      if (type === 'WAKE') {
        correlatedMessage(message, 'WAKE', expected);
        if (!started || budget === null) invalid();
        budget.decision(); // Observe shared stop; a queued message never grants work.
        return;
      }
      correlatedMessage(message, 'START', expected, ['requestBytes', 'control', 't0Ns', 'deadlineNs']);
      if (started || failed) invalid();
      started = true;
      void finish(message);
    } catch { fail(); }
  };
  const observe = (intrinsic = false) => {
    listeners.listen(port, 'close', onClose, intrinsic);
    listeners.listen(port, 'messageerror', onError, intrinsic);
    listeners.listen(port, 'error', onError, intrinsic);
    listeners.listen(port, 'message', onMessage, intrinsic);
  };
  try {
    observe();
    port.start();
    if (!failed && !portClosed) port.postMessage({ type: 'READY', ...expected });
  } catch {
    try { observe(true); } catch {}
    fail();
  }
  await Promise.all([closed.promise, execution.promise]);
  await listeners.retire();
  return Object.freeze({ started, terminalPosted, portClosed, listenersRetired: listeners.evidence.retired, failed });
}
