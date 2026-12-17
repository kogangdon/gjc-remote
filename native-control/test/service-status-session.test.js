import assert from 'node:assert/strict';
import { EventEmitter, getEventListeners } from 'node:events';
import { Duplex, PassThrough, Writable } from 'node:stream';
import test from 'node:test';
import { buildServiceStatusReceipt, deriveServiceInstanceKey } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { canonicalServiceReceipt } from '../src/service-cli.js';
import { createStatusOperationBudget } from '../src/service-status-budget.js';
import { STATUS_MESSAGE_TYPE as T, encodeStatusProtocolFrame } from '../src/service-status-protocol.js';
import { prepareStatusActorSessionInternal, runStatusActorSessionInternal } from '../src/service-status-session.js';
import { createStatusTransport } from '../src/service-status-transport.js';

// ASYNCHRONOUS MODEL EVIDENCE ONLY. Real fragmented Duplex streams and the
// actual JS transport/budget/protocol are used, but actors, clock samples and
// native-result/explicit-close assertions are models. No Linux qualification,
// CLOCK_MONOTONIC, NAPI, native descriptor close, exec/reap or service proof.
const NONCE = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const EMPTY = Buffer.alloc(0);
const TARGET = Object.freeze({ serviceKey: 'bot', component: 'bot', platform: 'linux', architecture: 'x64' });
const diagnosticJson = (value) => JSON.stringify(value, (key, item) => typeof item === 'bigint' ? String(item) : item);
const turn = () => new Promise((resolve) => setImmediate(resolve));
const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};
function holdEvents(t, emitter, names) {
  const emit = emitter.emit;
  const held = [];
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    emitter.emit = emit;
    for (const [name, args] of held) emit.call(emitter, name, ...args);
  };
  emitter.emit = function (name, ...args) {
    if (names.includes(name)) { held.push([name, args]); return true; }
    return emit.call(this, name, ...args);
  };
  t.after(release);
  return { release, get count() { return held.length; } };
}
async function until(predicate) {
  for (let count = 0; count < 10000; count += 1) {
    if (predicate()) return;
    await turn();
  }
  assert.fail('model asynchronous condition did not occur');
}
function okReceipt(target = TARGET) {
  return { status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({
    ...target,
    serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
    ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
    startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
    supervisorProvenance: target.platform === 'linux' ? 'not-applicable' : 'unknown', recovery: 'clean', observedAtMs: 1,
  }) };
}
function refusedReceipt(fields = {}) {
  return { status: 'refused', operation: 'status', code: 'SERVICE_ABORTED',
    message: 'service operation aborted', writes: 0, ambiguous: false, ...fields };
}
function assertSettlementRefusal(outcome, code = 'SERVICE_IO_FAILED') {
  assert.equal(outcome.ok, false);
  assert.deepEqual(outcome.receipt, { status: 'refused', operation: 'status', code,
    message: code === 'SERVICE_ABORTED' ? 'service operation aborted' : 'service operation failed',
    writes: 0, ambiguous: true });
  assert.ok(Object.isFrozen(outcome.receipt));
  assert.doesNotThrow(() => canonicalServiceReceipt(outcome.receipt));
}
function report(close = {}, moduleClose = {}, canonicalModuleClose = {}) {
  return { computationSettled: true, protocolSettled: true,
    bridgeClose: { attempted: true, explicitlyClosed: true, closeErrno: 0, ...close },
    moduleClose: { attempted: true, explicitlyClosed: true, closeErrno: 0, ...moduleClose },
    canonicalModuleClose: { attempted: true, explicitlyClosed: true, closeErrno: 0, ...canonicalModuleClose } };
}
function result(fields = {}, stdout = EMPTY, stderr = EMPTY) {
  const values = { version: 1, kind: 1, stage: 0, errno: 0, code: 0, signal: 0,
    flags: 1023, adopted: 0, stdoutBytes: stdout.length, stderrBytes: stderr.length, ...fields };
  const prefix = Buffer.alloc(40);
  Object.values(values).forEach((value, index) => prefix.writeUInt32BE(value, index * 4));
  return Buffer.concat([prefix, stdout, stderr]);
}
function pair(t, options = {}) {
  function make() {
    const stream = new Duplex({
      allowHalfOpen: true, autoDestroy: false, readableHighWaterMark: 65576, writableHighWaterMark: 1,
      read() {},
      write(bytes, encoding, callback) {
        const copy = Buffer.from(bytes);
        let offset = 0;
        const send = () => {
          if (stream.peer.destroyed) { callback(new Error('model peer closed')); return; }
          const end = Math.min(offset + 31, copy.length);
          stream.peer.push(copy.subarray(offset, end));
          offset = end;
          if (offset === copy.length) setImmediate(callback);
          else setImmediate(send);
        };
        setImmediate(send);
      },
      final(callback) {
        const finish = () => setImmediate(() => { if (!stream.peer.destroyed) stream.peer.push(null); callback(); });
        if (options.finalGate) options.finalGate.then(finish);
        else finish();
      },
      destroy(error, callback) {
        setImmediate(() => { if (!stream.peer.destroyed && !stream.peer.readableEnded) stream.peer.push(null); callback(error); });
      },
    });
    stream.on('error', () => {}); // caller-owned guard, must not be removed
    stream.on('end', () => {
      if (!stream.writableEnded && !stream.destroyed) stream.end();
      if (stream.writableFinished) stream.destroy();
    });
    stream.on('finish', () => { if (stream.readableEnded) stream.destroy(); });
    return stream;
  }
  const left = make(), right = make();
  left.peer = right; right.peer = left;
  t.after(() => { left.destroy(); right.destroy(); });
  return { left, right };
}
function actor(t, socket, options = {}) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdio = [null, child.stdout, child.stderr, socket];
  child.kill = () => assert.fail('F must never kill a modeled actor');
  const externalError = () => {};
  child.on('error', externalError);
  let finished = false;
  child.finishModel = async (bytes = EMPTY, code = 0) => {
    if (finished) return;
    finished = true;
    const closeEvent = (stream) => stream.closed ? Promise.resolve() :
      new Promise((resolve) => stream.once('close', resolve));
    const stdoutClosed = closeEvent(child.stdout);
    const stderrClosed = closeEvent(child.stderr);
    const socketClosed = closeEvent(socket);
    if (options.stdoutGate) await options.stdoutGate;
    child.stdout.end(bytes);
    if (options.stderrGate) await options.stderrGate;
    child.stderr.end();
    if (options.exitAfterSocketClose) await socketClosed;
    if (options.exitGate) await options.exitGate;
    child.emit('exit', code, null);
    await Promise.all([stdoutClosed, stderrClosed, socketClosed]);
    if (options.closeGate) await options.closeGate;
    child.emit('close', code, null);
  };
  t.after(() => { child.stdout.destroy(); child.stderr.destroy(); });
  return child;
}
function model(t, options = {}) {
  const wp = pair(t, options.workerPairOptions), hp = pair(t, options.hostPairOptions);
  const worker = actor(t, wp.left, options.workerActorOptions), host = actor(t, hp.left, options.hostActorOptions);
  worker.stdin = options.workerInput ?? null;
  let finalObservations = 0;
  const owner = createStatusOperationBudget({ clock: options.clock ?? (() => 1n) });
  const actualBudget = owner.claim();
  const budget = Object.freeze({ ...actualBudget, seal() {
    options.onSeal?.();
    return actualBudget.seal();
  }, observeFinalClock() {
    finalObservations += 1;
    throw new Error('session must never acquire the main final-observer capability');
  } });
  t.after(() => owner.dispose());
  const workerEvents = [], hostEvents = [], replies = new Map();
  let hostCheck = null, invoke = null;
  let workerPeer, hostPeer;
  workerPeer = createStatusTransport({ stream: wp.right, nonce: NONCE, role: 'requester', ownership: 'owned',
    onEvent(event) {
      workerEvents.push(event);
      if (event.type === T.RESULT) replies.get(event.requestId)?.resolve(event);
    } });
  hostPeer = createStatusTransport({ stream: hp.right, nonce: NONCE, role: 'responder', ownership: 'owned',
    onEvent(event) {
      hostEvents.push(event);
      if (event.type === T.CHECK) {
        hostCheck = event;
        if (!options.holdStartup) hostPeer.respond(event.requestId, EMPTY);
      } else if (event.type === T.INVOKE) {
        invoke = event;
        if (!options.holdInvoke) hostPeer.respond(event.requestId, options.commandResult ?? result());
      } else if (event.type === T.STOP && options.holdStartup && hostCheck) {
        hostPeer.respond(hostCheck.requestId, EMPTY); // actual admitted startup CHECK retirement
        hostCheck = null;
      } else if (event.type === T.DONE && !options.holdHostAck) hostPeer.acknowledge();
    } });
  const workerFinish = deferred();
  if (!options.holdWorkerFinish) workerFinish.resolve();
  workerPeer.delivery.then(async (e) => {
    await workerFinish.promise;
    if (e.ok) wp.right.end(); else wp.right.destroy();
    const privateReport = options.workerReport ?? report();
    await worker.finishModel(options.workerReportBytes ?? Buffer.from(JSON.stringify(privateReport)), options.workerExitCode ?? 0);
  });
  hostPeer.delivery.then(async (e) => {
    if (e.ok) hp.right.end(); else hp.right.destroy();
    await host.finishModel(EMPTY, options.hostExitCode ?? 0);
  });
  let settled = false;
  const outcome = runStatusActorSessionInternal({ worker, host, nonce: NONCE, budget,
    target: Object.hasOwn(options, 'target') ? options.target : TARGET });
  outcome.then(() => { settled = true; }, () => { settled = true; });
  const request = (type, id, payload = EMPTY) => {
    const reply = deferred(); replies.set(id, reply);
    workerPeer.enqueue({ type, requestId: id, payload });
    return reply.promise;
  };
  return { worker, host, budget, workerPeer, hostPeer, wp, hp, workerEvents, hostEvents, outcome,
    request, done(receipt = okReceipt()) { workerPeer.done(canonicalServiceReceipt(receipt)); },
    get invoke() { return invoke; }, get hostCheck() { return hostCheck; }, get settled() { return settled; },
    get finalObservations() { return finalObservations; },
    releaseWorker: workerFinish.resolve };
}

// F is a responder on W's leg and a requester on H's leg. Both legs exercise
// the actual asynchronous byte codec rather than a mocked transport API.
test('model: H startup gates W CHECK; F forwards opaque INVOKEs with independent increasing BigInt ids', async (t) => {
  const m = model(t, { holdStartup: true });
  let granted = false;
  const check = m.request(T.CHECK, 11n, Buffer.from('opaque checkpoint')).then((reply) => { granted = true; return reply; });
  await until(() => m.hostCheck !== null);
  for (let i = 0; i < 12; i += 1) await turn();
  assert.equal(granted, false);
  assert.deepEqual(m.hostEvents.map((event) => event.type), [T.CHECK]);
  m.hostPeer.respond(m.hostCheck.requestId, EMPTY);
  assert.equal((await check).stop, null);
  const opaque = Buffer.from([0, 255, 23, 9]);
  const first = await m.request(T.INVOKE, 50n, opaque);
  assert.equal(first.requestId, 50n);
  assert.deepEqual(first.payload, result());
  assert.deepEqual(m.invoke.payload, opaque);
  await m.request(T.CHECK, 75n);
  await m.request(T.INVOKE, 900n, Buffer.from('another opaque request'));
  m.done();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
  assert.equal(outcome.worker.report.moduleClose.explicitlyClosed, true);
  assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, true);
  assert.deepEqual(Object.keys(outcome.worker.report).sort(),
    ['bridgeClose', 'canonicalModuleClose', 'computationSettled', 'moduleClose', 'protocolSettled']);
  assert.ok(Object.isFrozen(outcome.worker.report));
  for (const key of ['bridgeClose', 'moduleClose', 'canonicalModuleClose']) {
    assert.ok(Object.isFrozen(outcome.worker.report[key]));
  }
  assert.equal(outcome.host.explicitlyClosed, true);
  assert.equal(outcome.host.commandsSettled, 2);
  assert.equal(outcome.host.nativeUnknown, false);
  assert.equal(outcome.host.commandsSucceeded, 2);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(m.finalObservations, 0);
  assert.deepEqual(m.hostEvents.filter((e) => e.type === T.INVOKE).map((e) => e.requestId), [2n, 3n]);
  for (const side of ['worker', 'host']) {
    assert.equal(outcome[side].transport.protocolSettled, true);
    assert.equal(outcome[side].transport.outboundDelivered, true);
    assert.equal(outcome[side].transport.readableEnded, true);
    assert.equal(outcome[side].transport.closeObserved, true);
    assert.deepEqual(outcome[side].close, { code: 0, signaled: false });
  }
  assert.equal(m.worker.listenerCount('error'), 1, 'borrowed caller listener remains');
  assert.equal(m.worker.stdout.listenerCount('data'), 0, 'only F listeners removed');
});

for (const target of [
  { ...TARGET, component: 'daemon', serviceKey: deriveServiceInstanceKey('requested-host') },
  { ...TARGET, architecture: 'arm64' },
  { ...TARGET, platform: 'win32' },
]) {
  test(`model: matching ${target.component}/${target.platform}/${target.architecture} target is accepted independently of F's tuple`, async (t) => {
    const m = model(t, { target });
    await m.request(T.CHECK, 1n);
    const receipt = okReceipt(target);
    m.done(receipt);
    const outcome = await m.outcome;
    assert.equal(outcome.ok, true);
    assert.deepEqual(outcome.receipt, receipt);
    assert.equal(outcome.computationSettled, true);
  });
}

for (const [name, target, reportedTarget] of [
  ['service key', { ...TARGET, component: 'daemon', serviceKey: deriveServiceInstanceKey('requested-host') },
    { ...TARGET, component: 'daemon', serviceKey: deriveServiceInstanceKey('other-host') }],
  ['component', TARGET, { ...TARGET, component: 'daemon', serviceKey: deriveServiceInstanceKey('other-host') }],
  ['platform', TARGET, { ...TARGET, platform: 'win32' }],
  ['architecture', TARGET, { ...TARGET, architecture: 'arm64' }],
]) {
  test(`model: a canonical status receipt for a different ${name} is not computation evidence`, async (t) => {
    const m = model(t, { target });
    await m.request(T.CHECK, 1n);
    m.done(okReceipt(reportedTarget));
    const outcome = await m.outcome;
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt, null);
    assert.equal(outcome.computationSettled, false);
    assert.deepEqual(outcome.failure, { phase: 'worker', code: 'SERVICE_STATUS_PROTOCOL_FAILED' });
    assert.equal(outcome.worker.transport.failed, true);
    assert.equal(m.workerEvents.some((event) => event.type === T.ACK), false);
    assert.equal(outcome.host.commandsForwarded, 0);
  });
}

test('model: later caller mutation cannot change the snapshotted request target', async (t) => {
  const target = { ...TARGET };
  const m = model(t, { target });
  target.component = 'daemon';
  target.serviceKey = deriveServiceInstanceKey('other-host');
  target.architecture = 'arm64';
  await m.request(T.CHECK, 1n);
  m.done(okReceipt(TARGET));
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.deepEqual(outcome.receipt, okReceipt(TARGET));
});

test('model: budget STOP reaches H while W awaits initial CHECK, without waiting for W DONE or ACK', async (t) => {
  const m = model(t, { holdStartup: true });
  const waiting = m.request(T.CHECK, 1n);
  await until(() => m.hostCheck !== null);
  m.budget.stop('SIGINT');
  const reply = await waiting;
  assert.notEqual(reply.stop, null);
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  assert.equal(m.workerEvents.some((event) => event.type === T.ACK), false);
  assert.equal(m.hostEvents.some((event) => event.type === T.INVOKE), false);
  m.done(refusedReceipt());
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.stop, 'SIGINT');
  assert.equal(outcome.host.explicitlyClosed, true);
  assert.equal(outcome.worker.report.protocolSettled, true);
});

test('model: admitted INVOKE is retired with the actual H RESULT after STOP, never fabricated completion', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 10n);
  let retired = false;
  const blocked = m.request(T.INVOKE, 20n, Buffer.from('opaque')).then((event) => { retired = true; return event; });
  await until(() => m.invoke !== null);
  m.budget.stop('DEADLINE');
  await until(() => m.hostEvents.some((event) => event.type === T.STOP));
  assert.equal(retired, false);
  assert.equal(m.settled, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(m.hostEvents.some((event) => event.type === T.DONE), false);
  const actual = result({ kind: 2, code: 0xffffffff, signal: 15 }, Buffer.from('actual-before-stop'));
  m.hostPeer.respond(m.invoke.requestId, actual);
  const response = await blocked;
  assert.deepEqual(response.payload, actual);
  assert.notEqual(response.stop, null);
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  m.done(refusedReceipt());
  const outcome = await m.outcome;
  assert.equal(outcome.host.commandsForwarded, 1);
  assert.equal(outcome.host.commandsSettled, 1);
  assert.equal(outcome.host.lastCommand.signal, 15);
  assert.equal(outcome.host.nativeSettled, true);
  assert.equal(outcome.ok, false);
});

for (const [name, fields] of [
  ['prefork launch refusal does not invent EOF or leader reap', { kind: 3, stage: 1, errno: 13, code: 0xffffffff, flags: 52 }],
  ['postfork refusal records actual reap and all real EOFs', { kind: 3, stage: 6, errno: 2, code: 127, flags: 1023 }],
  ['stopped pre-GO refusal can include actual leader reap', { kind: 3, stage: 8, code: 0xffffffff, signal: 15, flags: 383 }],
]) {
  test(`model: ${name}`, async (t) => {
    const bytes = result(fields);
    const m = model(t, { commandResult: bytes });
    await m.request(T.CHECK, 1n);
    const reply = await m.request(T.INVOKE, 2n);
    assert.deepEqual(reply.payload, bytes);
    m.done(refusedReceipt());
    const outcome = await m.outcome;
    assert.equal(outcome.host.commandsSettled, 1);
    assert.equal(outcome.host.nativeUnknown, false);
    assert.equal(outcome.host.lastCommand.flags, fields.flags);
    assert.equal(outcome.host.nativeSettled, fields.flags === 1023);
    assert.equal(outcome.cleanupConfirmed, fields.flags === 1023);
    assert.equal(m.finalObservations, 0);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(outcome.ok, false, 'command closure and service outcome are separate');
  });
}

for (const [name, bytes] of [
  ['unknown version', result({ version: 2 })],
  ['unknown kind', result({ kind: 4 })],
  ['unknown flags', result({ flags: 2047 })],
  ['missing child-empty', result({ flags: 1019 })],
  ['missing ECHILD', result({ flags: 1007 })],
  ['missing explicit close', result({ flags: 991 })],
  ['reaped without actual stdout EOF', result({ kind: 3, stage: 6, code: 127, flags: 318 })],
  ['reaped without actual stderr EOF', result({ kind: 3, stage: 6, code: 127, flags: 317 })],
  ['reaped without actual setup EOF', result({ kind: 3, stage: 6, code: 127, flags: 63 })],
  ['successful kind lacks full qualification flags', result({ flags: 511 })],
  ['stdout length over 64KiB', result({ stdoutBytes: 65537 })],
  ['inexact output length', result({ stdoutBytes: 1 })],
  ['truncated fixed prefix', Buffer.alloc(39)],
]) {
  test(`model: invalid H evidence (${name}) revokes and never claims native closure`, async (t) => {
    const m = model(t, { commandResult: bytes });
    await m.request(T.CHECK, 1n);
    const reply = await m.request(T.INVOKE, 2n);
    assert.deepEqual(reply.payload, bytes, 'actual H bytes, not synthetic command completion');
    assert.notEqual(reply.stop, null);
    m.done(refusedReceipt());
    const outcome = await m.outcome;
    assert.equal(outcome.ok, false);
    assert.deepEqual(outcome.failure, { phase: 'host-result', code: 'SERVICE_STATUS_NATIVE_UNRESOLVED' });
    assert.equal(outcome.host.nativeUnknown, true);
    assert.equal(outcome.host.nativeSettled, false);
    assert.equal(outcome.host.commandsSettled, 0);
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
  });
}

test('model: complete 64KiB native output bounds are accepted without retaining raw output in evidence', async (t) => {
  const m = model(t, { commandResult: result({}, Buffer.alloc(65536, 1), Buffer.alloc(65536, 2)) });
  await m.request(T.CHECK, 1n);
  await m.request(T.INVOKE, 2n);
  m.done();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.host.lastCommand.stdoutBytes, 65536);
  assert.equal(outcome.host.lastCommand.stderrBytes, 65536);
  assert.equal(Object.hasOwn(outcome.host.lastCommand, 'stdout'), false);
});

function rawDone(sequence, payload) {
  const chunk = Buffer.alloc(8 + payload.length);
  chunk.writeUInt32BE(payload.length, 0); payload.copy(chunk, 8);
  return encodeStatusProtocolFrame({ version: 1, type: T.DONE, flags: 0, nonce: NONCE,
    sequence, requestId: 0n, payload: chunk });
}

test('model: early W DONE cannot bypass the outstanding real H command', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 1n);
  m.request(T.INVOKE, 2n);
  await until(() => m.invoke !== null);
  m.wp.right.write(rawDone(3n, canonicalServiceReceipt(okReceipt())));
  await until(() => m.hostEvents.some((event) => event.type === T.STOP));
  assert.equal(m.hostEvents.some((event) => event.type === T.DONE), false);
  assert.equal(m.settled, false);
  m.hostPeer.respond(m.invoke.requestId, result());
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt, null);
  assert.equal(outcome.computationSettled, false);
  assert.equal(outcome.host.commandsSettled, 1);
  assert.equal(outcome.host.explicitlyClosed, true);
});

for (const [name, bytes] of [
  ['partial header EOF', Buffer.alloc(17)],
  ['malformed header', Buffer.alloc(40)],
  ['partial application EOF', rawDone(1n, canonicalServiceReceipt(okReceipt())).subarray(0, 53)],
]) {
  test(`model: W ${name} is a bounded protocol failure, not a receipt`, async (t) => {
    const m = model(t);
    await until(() => m.hostCheck !== null);
    m.wp.right.write(bytes);
    m.wp.right.end();
    const outcome = await m.outcome;
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt, null);
    assert.equal(outcome.worker.transport.failed, true);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_PROTOCOL_FAILED');
  });
}

test('model: H death with outstanding INVOKE returns uncertainty and never invents a W RESULT', async (t) => {
  const m = model(t, { holdInvoke: true, hostExitCode: 2 });
  await m.request(T.CHECK, 1n);
  m.request(T.INVOKE, 2n);
  await until(() => m.invoke !== null);
  m.hp.right.destroy();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.host.nativeUnknown, true);
  assert.equal(outcome.host.nativeSettled, false);
  assert.equal(outcome.host.transport.readableEnded, true);
  assert.equal(outcome.host.explicitlyClosed, false,
    'a nonzero H exit cannot establish its checked native close contract');
  assert.equal(outcome.host.commandsSettled, 0);
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(m.workerEvents.some((event) => event.type === T.RESULT && event.requestId === 2n), false);
  assert.equal(outcome.worker.transport.failed, true);
});

test('model: valid DONE seals computation; late signal cannot STOP or relabel success while report/child close are pending', async (t) => {
  const m = model(t, { holdWorkerFinish: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await m.workerPeer.delivery;
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  assert.equal(m.settled, false, 'DONE/ACK alone never completes the session');
  assert.equal(m.budget.stop('SIGTERM'), null, 'sealed budget ignores a late signal');
  assert.equal(m.budget.signal.aborted, false);
  for (let i = 0; i < 8; i += 1) await turn();
  assert.equal(m.hostEvents.some((event) => event.type === T.STOP), false);
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.stop, null);
  assert.equal(outcome.receipt.status, 'ok');
});

test('model: explicit W bridge close refusal replaces inner success despite clean DONE/ACK and actor exit0', async (t) => {
  const m = model(t, { workerReport: report({ explicitlyClosed: false, closeErrno: 4 }) });
  await m.request(T.CHECK, 1n);
  m.done();
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome);
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.worker.transport.protocolSettled, true);
  assert.equal(outcome.worker.close.code, 0);
  assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, false);
  assert.equal(outcome.worker.report.bridgeClose.closeErrno, 4);
  assert.equal(outcome.worker.report.moduleClose.explicitlyClosed, true);
  assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, true);
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(outcome.host.explicitlyClosed, true);
  assert.deepEqual(outcome.failure, { phase: 'worker-report', code: 'SERVICE_STATUS_BRIDGE_UNRESOLVED' });
});

test('model: extra receipt in W private report is refused independently of canonical DONE receipt', async (t) => {
  const m = model(t, { workerReport: { ...report(), receipt: okReceipt() } });
  await m.request(T.CHECK, 1n); m.done();
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome);
  assert.equal(outcome.worker.report, null);
  assert.equal(outcome.failure.code, 'SERVICE_STATUS_REPORT_INVALID');
});

for (const [name, moduleClose] of [
  ['unattempted', { attempted: false, explicitlyClosed: false, closeErrno: null }],
  ['uncertain', { attempted: true, explicitlyClosed: false, closeErrno: null }],
  ['known error', { attempted: true, explicitlyClosed: false, closeErrno: 4 }],
]) {
  test(`model: ${name} module close overrides clean bridge/DONE/ACK and actor exit0 independently of H`, async (t) => {
    const m = model(t, { workerReport: report({}, moduleClose) });
    await m.request(T.CHECK, 1n);
    m.done();
    const outcome = await m.outcome;
    assertSettlementRefusal(outcome);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.worker.transport.protocolSettled, true);
    assert.equal(outcome.worker.transport.outboundDelivered, true);
    assert.equal(outcome.worker.close.code, 0);
    assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
    assert.deepEqual(outcome.worker.report.moduleClose, moduleClose);
    assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, true);
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(outcome.host.nativeSettled, true, 'W module evidence must not relabel H settlement');
    assert.deepEqual(outcome.failure, { phase: 'worker-report', code: 'SERVICE_STATUS_MODULE_UNRESOLVED' });
  });
}

for (const [name, moduleClose] of [
  ['missing', undefined],
  ['null', null],
  ['array', []],
  ['attempted type', { attempted: 1, explicitlyClosed: true, closeErrno: 0 }],
  ['explicit type', { attempted: true, explicitlyClosed: 'true', closeErrno: 0 }],
  ['errno type', { attempted: true, explicitlyClosed: false, closeErrno: '4' }],
  ['negative errno', { attempted: true, explicitlyClosed: false, closeErrno: -4 }],
  ['fractional errno', { attempted: true, explicitlyClosed: false, closeErrno: 4.5 }],
  ['oversized errno', { attempted: true, explicitlyClosed: false, closeErrno: 0x80000000 }],
  ['unknown errno', { attempted: true, explicitlyClosed: false, closeErrno: 0x7fffffff }],
  ['unattempted explicit', { attempted: false, explicitlyClosed: true, closeErrno: 0 }],
  ['unattempted error', { attempted: false, explicitlyClosed: false, closeErrno: 4 }],
  ['explicit unknown', { attempted: true, explicitlyClosed: true, closeErrno: null }],
  ['explicit error', { attempted: true, explicitlyClosed: true, closeErrno: 4 }],
  ['uncertain zero', { attempted: true, explicitlyClosed: false, closeErrno: 0 }],
  ['extra field', { attempted: true, explicitlyClosed: true, closeErrno: 0, fd: 5 }],
  ['missing field', { attempted: true, explicitlyClosed: true }],
]) {
  test(`model: ${name} module close report is invalid with no legacy bridge-only fallback`, async (t) => {
    const privateReport = { ...report(), moduleClose };
    if (moduleClose === undefined) delete privateReport.moduleClose;
    const m = model(t, { workerReport: privateReport });
    await m.request(T.CHECK, 1n);
    m.done();
    const outcome = await m.outcome;
    assertSettlementRefusal(outcome);
    assert.equal(outcome.worker.close.code, 0);
    assert.equal(outcome.worker.report, null);
    assert.equal(outcome.host.nativeSettled, true);
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_REPORT_INVALID');
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
  });
}

for (const [name, canonicalModuleClose] of [
  ['unattempted', { attempted: false, explicitlyClosed: false, closeErrno: null }],
  ['uncertain', { attempted: true, explicitlyClosed: false, closeErrno: null }],
  ['known error', { attempted: true, explicitlyClosed: false, closeErrno: 4 }],
]) {
  for (const refused of [false, true]) {
    test(`model: ${name} canonical close denies final observation despite bridge/fd5/H closure (refused=${refused})`, async (t) => {
      const bytes = result({}, Buffer.from('opaque native stdout'), Buffer.from('opaque native stderr'));
      const m = model(t, { workerReport: report({}, {}, canonicalModuleClose), commandResult: bytes });
      await m.request(T.CHECK, 1n);
      assert.deepEqual((await m.request(T.INVOKE, 2n)).payload, bytes);
      const receipt = refused ? refusedReceipt() : okReceipt();
      m.done(receipt);
      const outcome = await m.outcome;
      assert.equal(outcome.ok, false);
      if (refused) assert.deepEqual(outcome.receipt, { ...receipt, ambiguous: true });
      else assertSettlementRefusal(outcome);
      assert.equal(outcome.receipt.writes, 0);
      assert.equal(outcome.computationSettled, true);
      assert.equal(outcome.worker.report.computationSettled, true);
      assert.equal(outcome.worker.report.protocolSettled, true);
      assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
      assert.equal(outcome.worker.report.moduleClose.explicitlyClosed, true);
      assert.deepEqual(outcome.worker.report.canonicalModuleClose, canonicalModuleClose);
      assert.ok(Object.isFrozen(outcome.worker.report.canonicalModuleClose));
      for (const side of ['worker', 'host']) {
        assert.equal(outcome[side].transport.protocolSettled, true);
        assert.equal(outcome[side].transport.outboundDelivered, true);
        assert.equal(outcome[side].transport.readableEnded, true);
        assert.equal(outcome[side].transport.closeObserved, true);
        assert.equal(outcome[side].stdoutEof, true);
        assert.equal(outcome[side].stderrEof, true);
        assert.deepEqual(outcome[side].exit, { code: 0, signal: null });
        assert.deepEqual(outcome[side].close, { code: 0, signaled: false });
      }
      assert.equal(outcome.host.explicitlyClosed, true);
      assert.equal(outcome.host.nativeSettled, true, 'canonical closure cannot relabel actual H evidence');
      assert.equal(outcome.host.nativeUnknown, false);
      assert.equal(outcome.host.commandsForwarded, 1);
      assert.equal(outcome.host.commandsSettled, 1);
      assert.equal(outcome.host.commandsCanceled, 0);
      assert.deepEqual(outcome.host.lastCommand, { kind: 1, stage: 0, errno: 0, code: 0, signal: 0,
        flags: 1023, adopted: 0, stdoutBytes: 20, stderrBytes: 20 });
      assert.deepEqual(outcome.failure, refused ? { phase: 'computation', code: 'SERVICE_ABORTED' } :
        { phase: 'worker-report', code: 'SERVICE_STATUS_CANONICAL_MODULE_UNRESOLVED' });
      assert.equal(outcome.cleanupConfirmed, false);
      assert.equal(m.finalObservations, 0);
    });
  }
}

for (const [name, canonicalModuleClose] of [
  ['missing', undefined],
  ['null', null],
  ['array', []],
  ['attempted type', { attempted: 1, explicitlyClosed: true, closeErrno: 0 }],
  ['explicit type', { attempted: true, explicitlyClosed: 'true', closeErrno: 0 }],
  ['errno type', { attempted: true, explicitlyClosed: false, closeErrno: '4' }],
  ['negative errno', { attempted: true, explicitlyClosed: false, closeErrno: -4 }],
  ['fractional errno', { attempted: true, explicitlyClosed: false, closeErrno: 4.5 }],
  ['oversized errno', { attempted: true, explicitlyClosed: false, closeErrno: 0x80000000 }],
  ['unknown positive errno', { attempted: true, explicitlyClosed: false, closeErrno: 0x7fffffff }],
  ['unattempted explicit', { attempted: false, explicitlyClosed: true, closeErrno: 0 }],
  ['unattempted error', { attempted: false, explicitlyClosed: false, closeErrno: 4 }],
  ['explicit unknown', { attempted: true, explicitlyClosed: true, closeErrno: null }],
  ['explicit error', { attempted: true, explicitlyClosed: true, closeErrno: 4 }],
  ['uncertain zero', { attempted: true, explicitlyClosed: false, closeErrno: 0 }],
  ['extra field', { attempted: true, explicitlyClosed: true, closeErrno: 0, fd: 6 }],
  ['missing field', { attempted: true, explicitlyClosed: true }],
  ['accessor-shaped data', { attempted: { get: true }, explicitlyClosed: true, closeErrno: 0 }],
]) {
  test(`model: ${name} canonical close is invalid with no four-field report fallback`, async (t) => {
    const privateReport = { ...report(), canonicalModuleClose };
    if (canonicalModuleClose === undefined) delete privateReport.canonicalModuleClose;
    const m = model(t, { workerReport: privateReport });
    await m.request(T.CHECK, 1n);
    await m.request(T.INVOKE, 2n);
    m.done();
    const outcome = await m.outcome;
    assertSettlementRefusal(outcome);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.worker.report, null);
    assert.equal(outcome.worker.close.code, 0);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(outcome.host.nativeSettled, true);
    assert.equal(outcome.host.nativeUnknown, false);
    assert.equal(outcome.host.commandsSettled, 1);
    assert.deepEqual(outcome.failure, { phase: 'worker-report', code: 'SERVICE_STATUS_REPORT_INVALID' });
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
  });
}

// F receives bytes, never JS descriptors. Test accessor syntax and other
// non-JSON encodings directly, rather than stringify a getter into valid data.
for (const [name, bytes] of [
  ['accessor syntax', Buffer.from(JSON.stringify(report()).replace('"canonicalModuleClose":{"attempted":true',
    '"canonicalModuleClose":{get attempted(){return true}'))],
  ['duplicate canonical close', Buffer.from(JSON.stringify(report()).replace('"canonicalModuleClose":',
    '"canonicalModuleClose":null,"canonicalModuleClose":'))],
  ['non-JSON errno', Buffer.from(JSON.stringify(report({}, {}, { explicitlyClosed: false, closeErrno: 4 })).replace(
    '"canonicalModuleClose":{"attempted":true,"explicitlyClosed":false,"closeErrno":4}',
    '"canonicalModuleClose":{"attempted":true,"explicitlyClosed":false,"closeErrno":undefined}'))],
  ['trailing data', Buffer.from(`${JSON.stringify(report())}{}`)],
  ['invalid UTF-8', Buffer.concat([Buffer.from(JSON.stringify(report())), Buffer.from([0xff])])],
]) {
  test(`model: raw ${name} report bytes fail the actual strict parser`, async (t) => {
    const m = model(t, { workerReportBytes: bytes });
    await m.request(T.CHECK, 1n);
    m.done();
    const outcome = await m.outcome;
    assertSettlementRefusal(outcome);
    assert.equal(outcome.worker.report, null);
    assert.equal(outcome.host.nativeSettled, true);
    assert.deepEqual(outcome.failure, { phase: 'worker-report', code: 'SERVICE_STATUS_REPORT_INVALID' });
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
  });
}

for (const side of ['worker', 'host']) {
  for (const output of ['stdout', 'stderr']) {
    test(`model: bounded ${side} ${output} overflow revokes H, preserves first failure and emits no logs`, async (t) => {
      const m = model(t);
      await m.request(T.CHECK, 1n);
      const limit = side === 'worker' && output === 'stdout' ? 4096 : 65536;
      m[side][output].write(Buffer.alloc(limit + 1, 0x78));
      await until(() => m.hostEvents.some((event) => event.type === T.STOP));
      m.budget.stop('SIGTERM');
      m.done(refusedReceipt());
      const outcome = await m.outcome;
      assert.equal(outcome.ok, false);
      assert.deepEqual(outcome.failure, { phase: `${side}-${output}`, code: 'SERVICE_STATUS_OUTPUT_LIMIT' });
      assert.equal(outcome[side][`${output}Bytes`], limit + 1);
      assert.equal(diagnosticJson(outcome).includes('xxxxxxxx'), false);
    });
  }
}

test('model: ACK receipt without the local write callback cannot finish owned transport or child settlement', async (t) => {
  const m = model(t, { holdWorkerFinish: true });
  await m.request(T.CHECK, 1n);
  const stream = m.wp.left;
  const originalWrite = stream.write.bind(stream);
  let heldCallback = null;
  stream.write = (bytes, callback) => originalWrite(bytes, (error) => {
    if (bytes[5] === T.ACK) heldCallback = () => callback(error);
    else callback(error);
  });
  m.done();
  await m.workerPeer.delivery;
  await until(() => heldCallback !== null);
  for (let i = 0; i < 12; i += 1) await turn();
  assert.equal(m.settled, false);
  assert.equal(m.finalObservations, 0);
  heldCallback();
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
});

test('model: child error never leaks raw errors and preserves external listeners', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  m.worker.emit('error', new Error('secret raw actor diagnostic'));
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(diagnosticJson(outcome).includes('secret'), false);
  assert.equal(m.worker.listenerCount('error'), 1);
});

test('model: H canceled-before-admission RESULT is correlation retirement, not native closure proof', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 1n);
  const stream = m.hp.right;
  const read = stream.read;
  stream.read = () => null; // retain the bytes before H application admission
  const pending = m.request(T.INVOKE, 2n, Buffer.from('must not execute'));
  await until(() => stream.readableLength > 0);
  m.hostPeer.stop(Buffer.from('DEADLINE'));
  await until(() => m.workerEvents.some((event) => event.type === T.STOP));
  stream.read = read;
  stream.emit('readable');
  const reply = await pending;
  assert.equal(reply.payload.length, 0);
  assert.notEqual(reply.stop, null);
  assert.equal(m.hostEvents.some((event) => event.type === T.INVOKE), false);
  m.done(refusedReceipt());
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.host.commandsForwarded, 1);
  assert.equal(outcome.host.commandsCanceled, 1);
  assert.equal(outcome.host.commandsSettled, 0);
  assert.equal(outcome.host.nativeSettled, false);
  assert.equal(outcome.host.nativeUnknown, false, 'canceled correlation is not malformed native evidence');
  assert.equal(outcome.host.lastCommand, null);
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(outcome.host.explicitlyClosed, true, 'H actor descriptor close is separate');
});

test('model: wrong H RESULT correlation is protocol failure, not an actual command result', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 1n);
  m.request(T.INVOKE, 2n);
  await until(() => m.invoke !== null);
  const actual = result();
  const chunk = Buffer.alloc(13 + actual.length);
  chunk.writeUInt32BE(actual.length); actual.copy(chunk, 13);
  m.hp.right.write(encodeStatusProtocolFrame({ version: 1, type: T.RESULT, flags: 0,
    nonce: NONCE, sequence: 2n, requestId: 999n, payload: chunk }));
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.host.commandsSettled, 0);
  assert.equal(outcome.host.nativeUnknown, true);
  assert.equal(outcome.host.transport.failed, true);
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(m.workerEvents.some((event) => event.type === T.RESULT && event.requestId === 2n), false);
});

test('model: ACK callback without required drain cannot finish the owned transport', async (t) => {
  const m = model(t, { holdWorkerFinish: true });
  t.after(() => m.releaseWorker());
  await m.request(T.CHECK, 1n);
  const stream = m.wp.left;
  // Receipt of CHECK's RESULT precedes its local callback/drain. Let that
  // actual write finish, including transport's deferred frame bookkeeping,
  // before installing a gate intended exclusively for the subsequent ACK.
  await until(() => !stream.writableNeedDrain && stream.writableLength === 0);
  await turn();
  await turn();
  assert.equal(stream.writableNeedDrain, false);
  assert.equal(stream.writableLength, 0);
  const emit = stream.emit;
  let heldDrains = 0;
  const releaseDrain = () => {
    stream.emit = emit;
    if (heldDrains > 0) {
      heldDrains = 0;
      emit.call(stream, 'drain');
    }
  };
  t.after(releaseDrain);
  stream.emit = function (name, ...args) {
    if (name === 'drain') { heldDrains += 1; return true; }
    return emit.call(this, name, ...args);
  };
  m.done();
  await m.workerPeer.delivery;
  await until(() => heldDrains > 0);
  for (let i = 0; i < 12; i += 1) await turn();
  assert.equal(stream.writableLength, 0, 'ACK write callback has completed');
  assert.equal(heldDrains, 1, 'only the ACK drain was intercepted');
  assert.equal(m.settled, false);
  assert.equal(m.finalObservations, 0);
  releaseDrain();
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
});

test('model: successful early DONE without the initial CHECK grant is not accepted', async (t) => {
  const m = model(t, { holdStartup: true });
  m.done();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt, null);
  assert.equal(outcome.computationSettled, false);
  assert.equal(outcome.failure.code, 'SERVICE_STATUS_PROTOCOL_FAILED');
});

test('model: clean exit0 with a refused service receipt preserves independent protocol/close evidence', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  m.done(refusedReceipt());
  const outcome = await m.outcome;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt.status, 'refused');
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.worker.transport.failed, false);
  assert.equal(outcome.worker.close.code, 0);
  assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
  assert.equal(outcome.host.explicitlyClosed, true);
  assert.equal(outcome.cleanupConfirmed, true);
});

for (const writes of [0, 3, Number.MAX_SAFE_INTEGER]) {
  for (const ambiguous of [false, true]) {
    for (const confirmed of [false, true]) {
      test(`model: refusal writes=${writes}, ambiguous=${ambiguous} survive settlement confirmed=${confirmed}`, async (t) => {
        const m = model(t, confirmed ? {} : { workerReport: report({}, {},
          { attempted: true, explicitlyClosed: false, closeErrno: null }) });
        await m.request(T.CHECK, 1n);
        const receipt = refusedReceipt({ code: 'SERVICE_ACCESS_DENIED', message: 'service access denied', writes, ambiguous });
        m.done(receipt);
        const outcome = await m.outcome;
        assert.equal(outcome.ok, false);
        assert.equal(outcome.computationSettled, true);
        assert.deepEqual(outcome.receipt, { ...receipt, ambiguous: ambiguous || writes > 0 || !confirmed });
        assert.deepEqual(outcome.failure, { phase: 'computation', code: 'SERVICE_ACCESS_DENIED' });
        assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, confirmed);
        assert.equal(outcome.host.nativeSettled, true);
        assert.equal(outcome.cleanupConfirmed, confirmed && !ambiguous,
          'actor/module closure cannot prove store cleanup for an originally ambiguous DONE');
        assert.deepEqual(outcome.writes, { state: ambiguous ? 'unknown' : 'confirmed', count: writes },
          'only original worker ambiguity demotes the cumulative count, not outer-only settlement failure');
        assert.equal(outcome.retirementConfirmed, true);
        assert.equal(m.finalObservations, 0);
        assert.doesNotThrow(() => canonicalServiceReceipt(outcome.receipt));
      });
    }
  }
}

test('model: an actual abort cannot be overwritten by a later inner success with clean physical settlement', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  m.budget.stop('SIGINT');
  m.done();
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome, 'SERVICE_ABORTED');
  assert.equal(outcome.stop, 'SIGINT');
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
  assert.equal(outcome.host.nativeSettled, true);
  assert.equal(outcome.cleanupConfirmed, true);
});

test('model: a coalesced H STOP plus actual RESULT never becomes synthetic empty cancellation', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 1n);
  const pending = m.request(T.INVOKE, 2n);
  await until(() => m.invoke !== null);
  const stream = m.hp.left; // retain a whole event batch before F decodes it
  const read = stream.read;
  stream.read = () => null;
  const actual = result({ code: 7 }, Buffer.from('actual command output'));
  m.hostPeer.stop(Buffer.from('DEADLINE'));
  m.hostPeer.respond(m.invoke.requestId, actual);
  await until(() => stream.readableLength >= 40 + 8 + 40 + 13 + 8 + actual.length);
  stream.read = read;
  stream.emit('readable');
  const reply = await pending;
  assert.deepEqual(reply.payload, actual);
  assert.notEqual(reply.stop, null);
  const original = refusedReceipt({ code: 'SERVICE_ACCESS_DENIED', message: 'service access denied' });
  m.done(original);
  const outcome = await m.outcome;
  assert.equal(outcome.host.commandsSettled, 1);
  assert.equal(outcome.host.commandsCanceled, 0);
  assert.equal(outcome.host.lastCommand.code, 7);
  assert.equal(outcome.host.nativeSettled, true);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.deepEqual(outcome.receipt, original, 'orderly STOP is not failed physical settlement');
  assert.equal(outcome.stop, 'DEADLINE');
  assert.equal(outcome.host.commandsSucceeded, 0, 'a settled nonzero command is not a successful query');
});

for (const refused of [false, true]) {
  test(`model: legal H SIGNAL after sealed ${refused ? 'refusal' : 'success'} preserves its outcome and still owes ACK`, async (t) => {
    const m = model(t, { holdHostAck: true, holdWorkerFinish: true });
    await m.request(T.CHECK, 1n);
    const original = refused ? refusedReceipt({ code: 'SERVICE_ACCESS_DENIED', message: 'service access denied' }) : okReceipt();
    m.done(original);
    await until(() => m.hostEvents.some((event) => event.type === T.DONE));
    assert.equal(m.budget.decision().state, 'sealed');
    m.hostPeer.stop(Buffer.from('SIGNAL'));
    for (let count = 0; count < 8; count += 1) await turn();
    assert.equal(m.settled, false, 'legal STOP never substitutes for ACK/actor retirement');
    assert.equal(m.budget.decision().state, 'sealed');
    m.hostPeer.acknowledge();
    m.releaseWorker();
    const outcome = await m.outcome;
    assert.equal(outcome.ok, !refused);
    assert.deepEqual(outcome.receipt, original);
    assert.equal(outcome.stop, null);
    assert.equal(outcome.cleanupConfirmed, true);
  });
}

test('model: pre-seal H SIGNAL is orderly H_SIGNAL, never main SIGTERM or peer loss', async (t) => {
  const m = model(t, { holdInvoke: true });
  await m.request(T.CHECK, 1n);
  const pending = m.request(T.INVOKE, 2n);
  await until(() => m.invoke !== null);
  m.hostPeer.stop(Buffer.from('SIGNAL'));
  m.hostPeer.respond(m.invoke.requestId, result({ kind: 2, code: 0xffffffff, signal: 15 }));
  await pending;
  const original = refusedReceipt();
  m.done(original);
  const outcome = await m.outcome;
  assert.equal(outcome.stop, 'H_SIGNAL');
  assert.deepEqual(outcome.decision, { state: 'stopped', reason: 'H_SIGNAL' });
  assert.deepEqual(outcome.receipt, original);
  assert.equal(outcome.cleanupConfirmed, true);
});

test('model: a true H error after sealed DONE still refuses despite legal late STOP', async (t) => {
  const m = model(t, { holdHostAck: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  m.hostPeer.stop(Buffer.from('SIGNAL'));
  m.host.emit('error', new Error('late physical host failure'));
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome);
  assert.equal(outcome.decision.state, 'sealed');
  assert.equal(outcome.host.explicitlyClosed, false);
  assert.equal(outcome.cleanupConfirmed, false);
});

for (const coalesced of [false, true]) {
  test(`model: exact native OUTPUT_LIMIT STOP ${coalesced ? 'coalesced with' : 'preceding'} actual RESULT preserves correlation and cleanup evidence`, async (t) => {
    const m = model(t, { holdInvoke: true });
    await m.request(T.CHECK, 1n);
    const pending = m.request(T.INVOKE, 2n);
    await until(() => m.invoke !== null);
    const stream = m.hp.left;
    const read = stream.read;
    if (coalesced) stream.read = () => null;
    const stop = Buffer.from('OUTPUT_LIMIT'); // Exact bytes emitted by native H.
    const actual = result({ kind: 2, code: 0xffffffff, signal: 15 }, Buffer.from('actual bounded output'));
    m.hostPeer.stop(stop);
    if (!coalesced) {
      await until(() => m.budget.decision().reason === 'OUTPUT_LIMIT');
      assert.equal(stream.destroyed, false, 'operational STOP keeps fd3 for the admitted RESULT');
      assert.equal(m.settled, false);
    }
    m.hostPeer.respond(m.invoke.requestId, actual);
    if (coalesced) {
      await until(() => stream.readableLength >= 40 + stop.length + 40 + 13 + stop.length + actual.length);
      stream.read = read;
      stream.emit('readable');
    }
    const reply = await pending;
    assert.deepEqual(reply.payload, actual);
    assert.notEqual(reply.stop, null);
    const original = refusedReceipt({ code: 'SERVICE_IO_FAILED', message: 'service operation failed' });
    m.done(original);
    const outcome = await m.outcome;
    assert.deepEqual(outcome.failure, { phase: 'host-output', code: 'SERVICE_STATUS_OUTPUT_LIMIT' });
    assert.deepEqual(outcome.decision, { state: 'stopped', reason: 'OUTPUT_LIMIT' });
    assert.deepEqual(outcome.receipt, { ...original, ambiguous: true });
    assert.equal(outcome.host.commandsForwarded, 1);
    assert.equal(outcome.host.commandsSettled, 1);
    assert.equal(outcome.host.commandsSucceeded, 0);
    assert.equal(outcome.host.commandsCanceled, 0);
    assert.equal(outcome.host.nativeUnknown, false);
    assert.equal(outcome.host.nativeSettled, true);
    assert.equal(outcome.host.transport.failed, false);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(outcome.cleanupConfirmed, true);
    assert.equal(outcome.ok, false);
  });
}

test('model: native OUTPUT_LIMIT after sealed DONE is still an operational settlement failure', async (t) => {
  const m = model(t, { holdHostAck: true, holdWorkerFinish: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  m.hostPeer.stop(Buffer.from('OUTPUT_LIMIT'));
  m.hostPeer.acknowledge();
  m.releaseWorker();
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome);
  assert.equal(outcome.decision.state, 'sealed');
  assert.equal(outcome.stop, null);
  assert.deepEqual(outcome.failure, { phase: 'host-output', code: 'SERVICE_STATUS_OUTPUT_LIMIT' });
  assert.equal(outcome.host.transport.failed, false);
});

test('model: unknown H STOP after sealed DONE is not mistaken for a legal late stop', async (t) => {
  const m = model(t, { holdHostAck: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await until(() => m.hostEvents.some((event) => event.type === T.DONE));
  m.hostPeer.stop(Buffer.from('NOT_A_NATIVE_HOST_REASON'));
  const outcome = await m.outcome;
  assertSettlementRefusal(outcome);
  assert.equal(outcome.decision.state, 'sealed');
  assert.deepEqual(outcome.failure, { phase: 'host', code: 'SERVICE_STATUS_PROTOCOL_FAILED' });
  assert.equal(outcome.host.transport.failed, true);
});

test('model: unsolicited W STOP in the same INVOKE batch is protocol failure, never caller authority or an H forward grant', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  const stream = m.wp.left;
  const read = stream.read;
  stream.read = () => null;
  const opaque = Buffer.from('not admitted to H');
  void m.request(T.INVOKE, 2n, opaque);
  await until(() => stream.readableLength >= 40 + 8 + opaque.length);
  m.workerPeer.stop(Buffer.from('SIGINT'));
  await until(() => stream.readableLength >= 40 + 8 + opaque.length + 40 + 6);
  stream.read = read;
  stream.emit('readable');
  const outcome = await m.outcome;
  assert.equal(m.workerEvents.some((event) => event.type === T.RESULT && event.requestId === 2n), false);
  assert.equal(m.hostEvents.some((event) => event.type === T.INVOKE), false);
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt, null);
  assert.deepEqual(outcome.decision, { state: 'stopped', reason: 'PROTOCOL' });
  assert.deepEqual(outcome.failure, { phase: 'worker', code: 'SERVICE_STATUS_PROTOCOL_FAILED' });
  assert.equal(outcome.host.commandsForwarded, 0);
  assert.equal(outcome.host.lastCommand, null);
  assert.equal(outcome.host.explicitlyClosed, true);
});

for (const reason of ['SIGINT', 'SIGTERM', 'DEADLINE', 'CALLER_ABORT', 'H_SIGNAL', 'OUTPUT_LIMIT', 'untrusted']) {
  test(`model: unsolicited W STOP ${reason} cannot fabricate a main signal, deadline or operational reason`, async (t) => {
    const m = model(t);
    await m.request(T.CHECK, 1n);
    m.workerPeer.stop(Buffer.from(reason));
    const outcome = await m.outcome;
    assert.equal(outcome.receipt, null);
    assert.deepEqual(outcome.decision, { state: 'stopped', reason: 'PROTOCOL' });
    assert.deepEqual(outcome.failure, { phase: 'worker', code: 'SERVICE_STATUS_PROTOCOL_FAILED' });
    assert.equal(outcome.host.commandsForwarded, 0);
    assert.equal(outcome.worker.transport.failed, true);
  });
}

test('model: W echo of a preceding actual main stop cannot replace its reason or dirty clean cancellation', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  m.budget.stop('SIGINT'); // Main authority wins BEFORE the peer sends its echo.
  m.workerPeer.stop(Buffer.from('SIGINT'));
  const original = refusedReceipt();
  m.done(original);
  const outcome = await m.outcome;
  assert.deepEqual(outcome.decision, { state: 'stopped', reason: 'SIGINT' });
  assert.deepEqual(outcome.receipt, original);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(outcome.worker.transport.failed, false);
});

for (const [name, payload] of [
  ['malformed JSON', Buffer.from('{')],
  ['noncanonical bytes', Buffer.from(JSON.stringify(refusedReceipt()))],
  ['nonstatus receipt', canonicalServiceReceipt({ ...refusedReceipt(), operation: 'install' })],
  ['nonzero success writes', canonicalJsonBytes({ ...okReceipt(), writes: 1 })],
  ['negative refusal writes', canonicalJsonBytes(refusedReceipt({ writes: -1 }))],
  ['fractional refusal writes', Buffer.from(canonicalServiceReceipt(refusedReceipt()).toString('utf8')
    .replace('"writes":0', '"writes":0.5'))],
  ['unsafe refusal writes', Buffer.from(canonicalServiceReceipt(refusedReceipt()).toString('utf8')
    .replace('"writes":0', '"writes":9007199254740992'))],
  ['nonboolean refusal ambiguity', canonicalJsonBytes(refusedReceipt({ ambiguous: null }))],
]) {
  test(`model: W DONE with ${name} is not accepted as computation evidence`, async (t) => {
    const m = model(t);
    await m.request(T.CHECK, 1n);
    m.workerPeer.done(payload);
    const outcome = await m.outcome;
    assert.equal(outcome.ok, false);
    assert.equal(outcome.computationSettled, false);
    assert.equal(outcome.receipt, null);
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_PROTOCOL_FAILED');
    assert.equal(outcome.host.explicitlyClosed, true);
  });
}

for (const partial of [false, true]) {
  test(`model: STOP releases owned ${partial ? 'partial' : 'silent'} W bootstrap input before any W ACK`, async (t) => {
    const input = pair(t);
    let destroyCalls = 0;
    const destroy = input.left.destroy.bind(input.left);
    input.left.destroy = (...args) => { destroyCalls += 1; return destroy(...args); };
    const callerErrors = [];
    const callerGuard = (error) => callerErrors.push(error);
    input.left.on('error', callerGuard);
    let inputBytes = 0;
    let inputEof = false;
    input.right.on('data', (bytes) => { inputBytes += bytes.length; });
    input.right.on('end', () => { inputEof = true; });
    const m = model(t, { workerInput: input.left });
    if (partial) {
      input.left.write(Buffer.from('{"s'));
      await until(() => inputBytes === 3);
    }
    await until(() => m.hostCheck !== null);
    m.budget.stop('SIGINT');
    await until(() => inputEof && m.hostEvents.some((event) => event.type === T.DONE));
    assert.equal(m.workerEvents.some((event) => event.type === T.ACK), false);
    assert.equal(destroyCalls, 1);
    assert.equal(inputBytes, partial ? 3 : 0);
    assert.equal(m.settled, false, 'input EOF alone is never actor/native cleanup evidence');
    m.budget.stop('SIGTERM');
    m.done(refusedReceipt()); // modeled readBoundedStdin refusal after real input EOF
    const outcome = await m.outcome;
    assert.equal(outcome.ok, false);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.worker.input.releaseAttempted, true);
    assert.equal(outcome.worker.input.closeObserved, true);
    assert.equal(outcome.host.explicitlyClosed, true);
    assert.equal(destroyCalls, 1);
    assert.equal(callerErrors.length, 0);
    assert.ok(input.left.listeners('error').includes(callerGuard));
  });
}

test('model: actual private stdin write error revokes H, releases input once, and retains callback/error guards until close', async (t) => {
  const input = new Writable({ write(bytes, encoding, callback) {
    setImmediate(() => callback(new Error('private producer write diagnostic')));
  } });
  const inputClose = holdEvents(t, input, ['close']);
  let destroyCalls = 0;
  const destroy = input.destroy.bind(input);
  input.destroy = (...args) => { destroyCalls += 1; return destroy(...args); };
  const externalGuard = () => {};
  input.on('error', externalGuard);
  const m = model(t, { workerInput: input });
  await until(() => m.hostCheck !== null);
  let callbackObserved = false;
  input.write(Buffer.from('{'), (error) => { assert.ok(error); callbackObserved = true; });
  await until(() => callbackObserved && m.hostEvents.some((event) => event.type === T.DONE));
  assert.equal(m.workerEvents.some((event) => event.type === T.ACK), false);
  m.done(refusedReceipt());
  await until(() => m.worker.listenerCount('close') === 0 || m.workerPeer.evidence.closeObserved);
  for (let i = 0; i < 12; i += 1) await turn();
  assert.equal(m.settled, false, 'actor shutdown cannot invent input close');
  assert.equal(m.finalObservations, 0);
  assert.equal(destroyCalls, 1);
  assert.equal(input.listenerCount('error'), 2, 'F guard retained until actual pipe close');
  input.emit('error', new Error('late producer callback error'));
  await until(() => inputClose.count === 1);
  inputClose.release(); // Deliver the stream's real close, never a synthetic cleanup event.
  assert.equal(m.settled, false, 'close callback does not retire the guard synchronously');
  assert.equal(input.listenerCount('error'), 2);
  process.nextTick(() => input.emit('error', new Error('queued private producer diagnostic')));
  const outcome = await m.outcome;
  assert.deepEqual(outcome.failure, { phase: 'worker-input', code: 'SERVICE_STATUS_IO_FAILED' });
  assert.equal(outcome.worker.input.failed, true);
  assert.equal(outcome.worker.input.closeObserved, true);
  assert.equal(outcome.host.explicitlyClosed, true);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(diagnosticJson(outcome).includes('diagnostic'), false);
  assert.deepEqual(input.listeners('error'), [externalGuard]);
});

test('model: late post-seal STOP never destroys private worker stdin', async (t) => {
  const input = new PassThrough();
  input.resume();
  t.after(() => input.destroy());
  const m = model(t, { workerInput: input, holdWorkerFinish: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await m.workerPeer.delivery;
  assert.equal(m.budget.stop('SIGTERM'), null);
  assert.equal(input.destroyed, false);
  m.releaseWorker();
  for (let i = 0; i < 12; i += 1) await turn();
  assert.equal(m.settled, false);
  assert.equal(m.finalObservations, 0);
  assert.equal(input.listenerCount('error'), 1, 'open owned input retains F guard after work seal');
  input.end();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.worker.input.releaseAttempted, false);
  assert.equal(outcome.worker.input.closeObserved, true);
  assert.equal(input.listenerCount('error'), 0);
});

for (const flags of [52, 383]) {
  test(`model: a later full result cannot erase earlier parsed partial native flags ${flags}`, async (t) => {
    const partial = result({ kind: 3, stage: 8, code: 0xffffffff, signal: flags === 383 ? 15 : 0, flags });
    const m = model(t, { holdInvoke: true });
    await m.request(T.CHECK, 1n);
    const first = m.request(T.INVOKE, 2n);
    await until(() => m.invoke?.requestId === 2n);
    m.hostPeer.respond(m.invoke.requestId, partial);
    assert.deepEqual((await first).payload, partial);
    const second = m.request(T.INVOKE, 3n);
    await until(() => m.invoke?.requestId === 3n);
    m.hostPeer.respond(m.invoke.requestId, result());
    await second;
    m.done();
    const outcome = await m.outcome;
    assert.equal(outcome.host.commandsSettled, 2);
    assert.equal(outcome.host.lastCommand.flags, 1023);
    assert.equal(outcome.host.nativeUnknown, false);
    assert.equal(outcome.host.nativeSettled, false);
    assert.equal(outcome.host.explicitlyClosed, true);
    assertSettlementRefusal(outcome);
    assert.deepEqual(outcome.failure, { phase: 'native', code: 'SERVICE_STATUS_NATIVE_UNRESOLVED' });
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
    assert.equal(outcome.ok, false);
  });
}

for (const side of ['worker', 'host']) {
  for (const gateName of ['stdoutGate', 'stderrGate', 'exitGate', 'closeGate']) {
    test(`model: withheld ${side} ${gateName} retains the session without a final read`, async (t) => {
      const gate = deferred();
      t.after(gate.resolve);
      const m = model(t, { [`${side}ActorOptions`]: { [gateName]: gate.promise } });
      await m.request(T.CHECK, 1n);
      m.done();
      await Promise.all([m.workerPeer.delivery, m.hostPeer.delivery]);
      for (let i = 0; i < 16; i += 1) await turn();
      assert.equal(m.settled, false);
      assert.equal(m.finalObservations, 0);
      assert.ok(m[side].listenerCount('close') > 0, 'F retains the direct actor watcher');
      gate.resolve();
      const outcome = await m.outcome;
      assert.equal(outcome.ok, true);
      assert.equal(outcome.cleanupConfirmed, true);
      assert.equal(m.finalObservations, 0);
    });
  }

  test(`model: withheld ${side} fd3 EOF cannot be replaced by delivery`, async (t) => {
    const gate = deferred();
    t.after(gate.resolve);
    const m = model(t, { [`${side}PairOptions`]: { finalGate: gate.promise } });
    await m.request(T.CHECK, 1n);
    m.done();
    await Promise.all([m.workerPeer.delivery, m.hostPeer.delivery]);
    for (let i = 0; i < 16; i += 1) await turn();
    assert.equal(m.settled, false);
    assert.equal(m.finalObservations, 0);
    const stream = side === 'worker' ? m.wp.left : m.hp.left;
    assert.equal(stream.readableEnded, false);
    gate.resolve();
    assert.equal((await m.outcome).cleanupConfirmed, true);
  });

  test(`model: withheld ${side} actual fd3 close retains its own guards`, async (t) => {
    const m = model(t);
    await m.request(T.CHECK, 1n);
    const stream = side === 'worker' ? m.wp.left : m.hp.left;
    const errors = stream.listeners('error');
    const close = holdEvents(t, stream, ['close']);
    m.done();
    await until(() => close.count === 1);
    for (let i = 0; i < 16; i += 1) await turn();
    assert.equal(stream.readableEnded, true);
    assert.equal(m.settled, false);
    assert.equal(m.finalObservations, 0);
    assert.deepEqual(stream.listeners('error'), errors);
    close.release();
    assert.equal((await m.outcome).cleanupConfirmed, true);
    assert.equal(stream.listeners('error').length, errors.length - 1, 'only F transport guard retired');
  });

  test(`model: actual nonzero ${side} exit cannot masquerade as H checked-close success`, async (t) => {
    const m = model(t, { [`${side}ExitCode`]: 7,
      [`${side}ActorOptions`]: { exitAfterSocketClose: true } });
    await m.request(T.CHECK, 1n);
    await m.request(T.INVOKE, 2n);
    m.done();
    const outcome = await m.outcome;
    assert.equal(outcome[side].exit.code, 7);
    assert.equal(outcome[side].close.code, 7);
    assert.equal(outcome[side].stdoutEof, true);
    assert.equal(outcome[side].stderrEof, true);
    assert.equal(outcome.host.nativeSettled, true);
    assert.equal(outcome.host.explicitlyClosed, side !== 'host');
    assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
    assert.equal(outcome.worker.report.moduleClose.explicitlyClosed, true);
    assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, true);
    assert.equal(outcome.cleanupConfirmed, side !== 'host');
    assertSettlementRefusal(outcome);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.ok, false);
  });
}

for (const [side, completeNative] of [['worker', true], ['worker', false], ['host', true], ['host', false]]) {
  for (const callbackError of [false, true]) {
    test(`model: failed ${side} delivery/actual close awaits invoked callback and guard retirement (native=${completeNative}, error=${callbackError})`, async (t) => {
      const m = model(t, { commandResult: completeNative ? result() :
        result({ kind: 3, stage: 1, errno: 13, code: 0xffffffff, flags: 52 }) });
      await m.request(T.CHECK, 1n);
      await m.request(T.INVOKE, 2n);
      const stream = side === 'worker' ? m.wp.left : m.hp.left;
      await until(() => !stream.writableNeedDrain && stream.writableLength === 0);
      await turn(); await turn();
      const originalWrite = stream.write;
      let callback = null;
      stream.write = function (bytes, done) {
        return originalWrite.call(this, bytes, (error) => {
          if (bytes[5] === (side === 'worker' ? T.ACK : T.DONE)) {
            callback = () => done(callbackError ? new Error('private transport diagnostic') : error);
          }
          else done(error);
        });
      };
      t.after(() => { stream.write = originalWrite; callback?.(); });
      const drain = holdEvents(t, stream, ['drain']);
      const close = holdEvents(t, stream, ['close']);
      const ownGuard = stream.listeners('error').at(-1);
      m.done();
      await until(() => callback !== null && close.count === 1 && drain.count > 0);
      await until(() => m.wp.left.closed && m.hp.left.closed);
      await until(() => m.worker.stdout.readableEnded && m.host.stdout.readableEnded);
      close.release();
      for (let i = 0; i < 16; i += 1) await turn();
      assert.equal(m.workerPeer.evidence.protocolSettled, true, 'peer received the actual ACK');
      assert.equal(m.hostPeer.evidence.protocolSettled, true);
      assert.equal(m.settled, false, 'failure delivery and real close cannot substitute for the invoked callback');
      assert.equal(m.finalObservations, 0);
      assert.ok(stream.listeners('error').includes(ownGuard));
      const release = callback;
      callback = null;
      release();
      process.nextTick(() => {
        assert.ok(stream.listeners('error').includes(ownGuard), 'guard survives the final callback nextTick');
        stream.emit('error', new Error('private queued transport diagnostic'));
        assert.equal(m.finalObservations, 0);
      });
      assert.equal(m.settled, false);
      const outcome = await m.outcome;
      assert.equal(stream.listeners('error').includes(ownGuard), false);
      assert.equal(outcome[side].transport.outboundDelivered, false, 'missing required drain is never acknowledged output');
      assert.equal(outcome[side].transport.failed, true);
      assert.equal(outcome[side].transport.readableEnded, true);
      assert.equal(outcome[side].transport.closeObserved, true);
      assert.equal(outcome.host.nativeSettled, completeNative);
      assert.equal(outcome.cleanupConfirmed, completeNative && side !== 'host');
      assert.equal(m.finalObservations, 0);
      assertSettlementRefusal(outcome);
      assert.equal(outcome.computationSettled, true);
      assert.equal(outcome.ok, false);
      assert.equal(diagnosticJson(outcome).includes('diagnostic'), false);
      drain.release(); // A later drain cannot repair the already terminal failed delivery.
      assert.equal(outcome[side].transport.outboundDelivered, false);
    });
  }
}

test('model: candidate follows owned input/transport guards and local teardown without sampling a final clock', async (t) => {
  const input = new PassThrough();
  input.resume();
  const externalError = () => {};
  input.on('error', externalError);
  t.after(() => input.destroy());
  const signals = ['SIGINT', 'SIGTERM'].map((name) => process.listenerCount(name));
  let observed = false;
  const m = model(t, { workerInput: input });
  void m.outcome.then(() => {
    observed = true;
    assert.deepEqual(input.listeners('error'), [externalError]);
    assert.equal(input.listenerCount('close'), 0);
    assert.equal(m.worker.listenerCount('close'), 0);
    assert.equal(m.host.listenerCount('exit'), 0);
    assert.equal(m.worker.stdout.listenerCount('data'), 0);
    assert.equal(m.wp.left.listenerCount('error'), 1, 'only pair caller guard remains');
    assert.equal(m.hp.left.listenerCount('error'), 1);
    assert.equal(getEventListeners(m.budget.signal, 'abort').length, 0);
    assert.deepEqual(['SIGINT', 'SIGTERM'].map((name) => process.listenerCount(name)), signals);
  });
  await m.request(T.CHECK, 1n);
  m.done();
  await m.workerPeer.delivery;
  for (let i = 0; i < 16; i += 1) await turn();
  assert.equal(m.settled, false);
  assert.equal(observed, false);
  input.once('close', () => {
    assert.equal(observed, false);
    assert.equal(input.listenerCount('error'), 2);
    process.nextTick(() => {
      input.emit('error', new Error('private input nextTick diagnostic'));
      assert.equal(observed, false);
      assert.equal(input.listenerCount('error'), 2);
    });
  });
  input.end();
  const outcome = await m.outcome;
  assert.equal(observed, true);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(m.finalObservations, 0);
  assert.equal(outcome.worker.input.failed, true);
  assert.equal(outcome.ok, false);
  assertSettlementRefusal(outcome);
  assert.deepEqual(outcome.failure, { phase: 'worker-input', code: 'SERVICE_STATUS_IO_FAILED' });
  assert.equal(diagnosticJson(outcome).includes('diagnostic'), false);
});

test('model: an already actually closed owned input retires only F listeners before observation', async (t) => {
  const input = new PassThrough();
  const closed = new Promise((resolve) => input.once('close', resolve));
  input.destroy();
  await closed;
  const externalError = () => {};
  input.on('error', externalError);
  const m = model(t, { workerInput: input });
  await m.request(T.CHECK, 1n);
  m.done();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.worker.input.closeObserved, true);
  assert.equal(outcome.worker.input.releaseAttempted, false);
  assert.deepEqual(input.listeners('error'), [externalError]);
  assert.equal(outcome.cleanupConfirmed, true);
});

for (const bridgeClose of [
  { attempted: false, explicitlyClosed: false, closeErrno: null },
  { attempted: true, explicitlyClosed: false, closeErrno: null },
]) {
  test(`model: terminal unconfirmed W bridge close (${bridgeClose.attempted}) never calls the final clock`, async (t) => {
    const m = model(t, { workerReport: report(bridgeClose) });
    await m.request(T.CHECK, 1n);
    m.done();
    const outcome = await m.outcome;
    assertSettlementRefusal(outcome);
    assert.equal(outcome.host.nativeSettled, true);
    assert.deepEqual(outcome.worker.report.bridgeClose, bridgeClose);
    assert.deepEqual(outcome.failure, { phase: 'worker-report', code: 'SERVICE_STATUS_BRIDGE_UNRESOLVED' });
    assert.equal(outcome.cleanupConfirmed, false);
    assert.equal(m.finalObservations, 0);
    assert.equal(outcome.ok, false);
  });
}

for (const field of ['computationSettled', 'protocolSettled']) {
  test(`model: W report ${field}=false does not erase independently explicit physical closures`, async (t) => {
    const m = model(t, { workerReport: { ...report(), [field]: false } });
    await m.request(T.CHECK, 1n);
    m.done();
    const outcome = await m.outcome;
    assert.equal(outcome.worker.report[field], false);
    assert.equal(outcome.worker.report.bridgeClose.explicitlyClosed, true);
    assert.equal(outcome.worker.report.moduleClose.explicitlyClosed, true);
    assert.equal(outcome.worker.report.canonicalModuleClose.explicitlyClosed, true);
    assert.equal(outcome.cleanupConfirmed, true);
    assertSettlementRefusal(outcome);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_BRIDGE_UNRESOLVED');
    assert.equal(outcome.ok, false);
  });
}

test('model: terminal output close without EOF cannot substitute for required report/EOF evidence', async (t) => {
  const m = model(t, { holdWorkerFinish: true });
  await m.request(T.CHECK, 1n);
  m.done();
  await m.workerPeer.delivery;
  const closed = new Promise((resolve) => m.worker.stdout.once('close', resolve));
  m.worker.stdout.destroy();
  await closed;
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(outcome.worker.stdoutEof, false);
  assert.equal(outcome.worker.report, null);
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(m.finalObservations, 0);
  assertSettlementRefusal(outcome);
});

test('model: retiring a stopped session never performs a final measurement or replaces its first reason', async (t) => {
  let now = 10n;
  let reads = 0;
  const m = model(t, { holdWorkerFinish: true, clock: () => { reads += 1; return now; } });
  await m.request(T.CHECK, 1n);
  m.budget.stop('SIGINT');
  const first = m.budget.signal.reason;
  m.done(refusedReceipt());
  await m.workerPeer.delivery;
  const sealed = m.budget.checkpoint();
  const before = reads;
  now = 20_000_000_011n;
  assert.equal(m.finalObservations, 0);
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(reads, before);
  assert.strictEqual(m.budget.signal.reason, first);
  assert.deepEqual(m.budget.checkpoint(), sealed);
  assert.equal(outcome.stop, 'SIGINT');
  assert.equal(outcome.failure.code, 'SERVICE_ABORTED');
  assert.deepEqual(outcome.receipt, refusedReceipt());
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.ok, false);
});

test('model: cleanup beyond the same absolute deadline cannot relabel a sealed candidate or sample a final clock', async (t) => {
  let now = 10n;
  let reads = 0;
  const m = model(t, { holdWorkerFinish: true, clock: () => { reads += 1; return now; } });
  await m.request(T.CHECK, 1n);
  m.done();
  await m.workerPeer.delivery;
  const sealed = m.budget.checkpoint();
  const before = reads;
  now = 20_000_000_011n;
  m.releaseWorker();
  const outcome = await m.outcome;
  assert.equal(outcome.ok, true);
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(outcome.cleanupConfirmed, true);
  assert.equal(reads, before);
  assert.equal(outcome.stop, null);
  assert.equal(m.budget.signal.aborted, false);
  assert.deepEqual(m.budget.checkpoint(), sealed);
});

test('model: request target is required and validated before clock access or owned input listener acquisition', async (t) => {
  const wp = pair(t), hp = pair(t);
  const worker = actor(t, wp.left), host = actor(t, hp.left);
  const input = new PassThrough();
  t.after(() => input.destroy());
  worker.stdin = input;
  let calls = 0;
  const budget = { checkpoint() { calls += 1; }, stop() { calls += 1; }, seal() { calls += 1; },
    decision() { calls += 1; }, signal: new AbortController().signal };
  const accessor = { ...TARGET };
  Object.defineProperty(accessor, 'component', { enumerable: true, get() { calls += 1; return 'bot'; } });
  const hidden = { ...TARGET };
  Object.defineProperty(hidden, 'component', { enumerable: false, value: 'bot' });
  for (const target of [undefined, null, [], {},
    { ...TARGET, serviceKey: 'other' }, { ...TARGET, component: 'daemon' },
    { ...TARGET, platform: 'darwin' }, { ...TARGET, architecture: 'other' },
    { ...TARGET, platform: 'win32', architecture: 'arm64' },
    { ...TARGET, extra: true }, { ...TARGET, [Symbol('extra')]: true },
    Object.create(TARGET), accessor, hidden, new Proxy(TARGET, {}),
  ]) {
    await assert.rejects(runStatusActorSessionInternal({ worker, host, nonce: NONCE, budget, target }), TypeError);
  }
  assert.equal(calls, 0);
  assert.equal(input.listenerCount('error'), 0);
  assert.equal(worker.listenerCount('exit'), 0);
  assert.equal(host.listenerCount('exit'), 0);
  assert.equal(wp.left.listenerCount('readable'), 0);
  assert.equal(hp.left.listenerCount('readable'), 0);
});

test('model: shared decision method is required before clock access or owned input listener acquisition', async (t) => {
  const wp = pair(t), hp = pair(t);
  const worker = actor(t, wp.left), host = actor(t, hp.left);
  const input = new PassThrough();
  t.after(() => input.destroy());
  worker.stdin = input;
  let calls = 0;
  const budget = { checkpoint() { calls += 1; }, stop() { calls += 1; }, seal() { calls += 1; },
    signal: new AbortController().signal };
  await assert.rejects(runStatusActorSessionInternal({ worker, host, nonce: NONCE, budget, target: TARGET }), TypeError);
  assert.equal(calls, 0);
  assert.equal(input.listenerCount('error'), 0);
  assert.equal(wp.left.listenerCount('readable'), 0);
});

test('model: public stdin/stdout/stderr cannot be acquired as private input or control pipes', (t) => {
  const wp = pair(t), hp = pair(t);
  const worker = actor(t, wp.left), host = actor(t, hp.left);
  const owner = createStatusOperationBudget({ clock: () => 1n });
  t.after(() => owner.dispose());
  const budget = owner.claim();
  for (const stream of [process.stdin, process.stdout, process.stderr]) {
    const guards = stream.listeners('error');
    worker.stdin = stream;
    assert.throws(() => prepareStatusActorSessionInternal({ worker, host, nonce: NONCE, budget, target: TARGET }), TypeError);
    worker.stdin = null;
    worker.stdio[3] = stream;
    assert.throws(() => prepareStatusActorSessionInternal({ worker, host, nonce: NONCE, budget, target: TARGET }), TypeError);
    worker.stdio[3] = wp.left;
    assert.deepEqual(stream.listeners('error'), guards);
  }
});

test('model: synchronous failed prepare rolls back only new subscriptions, never input or actors', async (t) => {
  const wp = pair(t), hp = pair(t);
  const worker = actor(t, wp.left), host = actor(t, hp.left);
  const input = new PassThrough();
  input.resume();
  t.after(() => input.destroy());
  worker.stdin = input;
  const owner = createStatusOperationBudget({ clock: () => 1n });
  t.after(() => owner.dispose());
  const before = hp.left.listeners('error');
  const originalOn = hp.left.on;
  hp.left.on = function (event, listener) {
    originalOn.call(this, event, listener);
    if (event === 'close') throw new Error('install then throw');
    return this;
  };
  const prepared = prepareStatusActorSessionInternal({ worker, host, nonce: NONCE, budget: owner.claim(), target: TARGET });
  assert.equal(prepared.prepared, false);
  assert.throws(() => prepared.commit(), TypeError);
  hp.left.on = originalOn;
  await prepared.rollback();
  assert.equal(input.destroyed, false);
  assert.equal(wp.left.destroyed, false);
  assert.equal(hp.left.destroyed, false);
  assert.equal(input.listenerCount('error'), 0);
  assert.deepEqual(hp.left.listeners('error'), before);
  assert.equal(wp.left.writableLength, 0);
  assert.equal(hp.left.writableLength, 0);
});

test('model: observer-removal uncertainty retains error guards and prevents a terminal candidate', async (t) => {
  const m = model(t);
  await m.request(T.CHECK, 1n);
  const remove = m.worker.removeListener;
  m.worker.removeListener = function (event, listener) {
    if (event === 'close') throw new Error('uncertain removal');
    return remove.call(this, event, listener);
  };
  t.after(() => { m.worker.removeListener = remove; });
  m.done();
  await Promise.all([m.workerPeer.delivery, m.hostPeer.delivery]);
  for (let count = 0; count < 20; count += 1) await turn();
  assert.equal(m.settled, false);
  assert.equal(m.finalObservations, 0);
  assert.ok(m.worker.listenerCount('error') > 1);
  assert.ok(m.worker.listenerCount('close') > 0);
});
