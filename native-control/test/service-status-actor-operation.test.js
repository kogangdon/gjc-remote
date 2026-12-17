import assert from 'node:assert/strict';
import { ChildProcess, spawn } from 'node:child_process';
import { getEventListeners } from 'node:events';
import { mkdtemp, rmdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex, PassThrough, Writable } from 'node:stream';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { buildServiceStatusReceipt, serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { REQUEST_LIMITS } from '../src/service-cli.js';
import { runStatusActorOperationInternal } from '../src/service-status-actor-operation.js';
import { createStatusOperationBudget } from '../src/service-status-budget.js';
import { STATUS_MESSAGE_TYPE as T } from '../src/service-status-protocol.js';
import { createStatusTransport } from '../src/service-status-transport.js';

// Acquisition/session model evidence only, except the explicitly labeled real
// missing-executable cases. No deployed images, native CLOCK_MONOTONIC, native
// close/reap, systemd, service installation, or production admission is proved.
const NONCE = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const TARGET = Object.freeze({ serviceKey: 'bot', component: 'bot', platform: 'linux', architecture: 'x64' });
const ROLES = {
  management: { kind: 'uid', value: 'uid:1000' }, bot: { kind: 'uid', value: 'uid:1001' },
  recovery: { kind: 'uid', value: 'uid:1002' }, daemon: { kind: 'uid', value: 'uid:1003' },
  system: { kind: 'uid', value: 'uid:0' },
};
const requestBytes = (target = { component: 'bot' }) => canonicalJsonBytes({ schemaVersion: 1, target, roles: ROLES });
const turn = () => new Promise((resolve) => setImmediate(resolve));
async function until(predicate) {
  for (let count = 0; count < 10000; count += 1) {
    if (predicate()) return;
    await turn();
  }
  assert.fail('acquisition model condition did not occur');
}
const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};
function budgetFor(t, clock = () => 1n) {
  const owner = createStatusOperationBudget({ clock });
  t.after(() => owner.dispose());
  return owner.claim();
}
function options(t, extra = {}) {
  return { input: requestBytes(), target: TARGET, nonce: NONCE, budget: extra.budget ?? budgetFor(t),
    spawnHost: () => assert.fail('host must not start'),
    spawnWorker: () => assert.fail('worker must not start'),
    closePreparation: () => Object.freeze({ cleanupConfirmed: true, retirementConfirmed: true }), ...extra };
}
function modelActor(t, side, { autoExit = true, socket = new PassThrough(), input } = {}) {
  const child = new ChildProcess();
  child.pid = side === 'host' ? 41001 : 41002;
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = side === 'worker' ? input ?? new PassThrough() : null;
  child.stdio = [child.stdin, child.stdout, child.stderr, socket];
  const signals = [];
  child.kill = (signal) => {
    signals.push(signal);
    if (autoExit) setImmediate(() => {
      child.emit('exit', null, signal);
      child.emit('close', null, signal);
    });
    return true;
  };
  const externalError = () => {};
  child.on('error', externalError);
  t.after(() => { for (const stream of child.stdio) stream?.destroy(); });
  return { child, signals, externalError };
}
function assertPartial(outcome, sides) {
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt.writes, 0, 'no request or session grant was sent');
  assert.equal(outcome.receipt.ambiguous, true, 'child/stdio close is not native cleanup');
  assert.equal(outcome.computationSettled, false);
  assert.deepEqual(outcome.acquisition, {
    sessionStarted: false, requestSubmitted: false, preparationAttempted: true,
    retirementConfirmed: true, cleanupConfirmed: false,
  });
  assert.equal(outcome.cleanupConfirmed, false);
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
  for (const side of sides) {
    assert.ok(outcome[side].close);
    assert.ok(outcome[side].stdio.every((stream) => stream.closeObserved));
  }
}

test('canonical status bytes and exact target identity are checked before either spawn', async (t) => {
  const daemon = { component: 'daemon', hostId: 'operation-test' };
  let targetReads = 0;
  const proxy = new Proxy(TARGET, {
    get(object, key) { targetReads += 1; return Reflect.get(object, key); },
    getPrototypeOf(object) { targetReads += 1; return Reflect.getPrototypeOf(object); },
  });
  const invalid = [
    { input: Buffer.concat([requestBytes(), Buffer.from('\n')]) },
    { input: Buffer.from([0xff]) },
    { input: Buffer.alloc(REQUEST_LIMITS.maxBytes + 1) },
    { input: requestBytes(daemon) },
    { target: { ...TARGET, serviceKey: serviceKeyForTarget(daemon) } },
    { target: { ...TARGET, component: 'daemon' } },
    { target: { ...TARGET, platform: 'win32' } },
    { target: { ...TARGET, architecture: 'ia32' } },
    { target: { ...TARGET, extra: 'not admitted' } },
    { target: Object.assign(Object.create(null), TARGET) },
    { target: proxy },
    { target: Object.defineProperty({ ...TARGET }, 'serviceKey', { enumerable: true,
      get() { targetReads += 1; return 'bot'; } }) },
    { nonce: Buffer.alloc(15) },
    { input: 'not request bytes' },
    { spawnHost: undefined },
    { spawnWorker: null },
    { closePreparation: undefined },
    { signal: { aborted: false } },
    { spawnHost: async () => assert.fail('async producer must not run') },
    { spawnWorker: async () => assert.fail('async producer must not run') },
    { closePreparation: async () => assert.fail('async close must not run') },
  ];
  for (const fields of invalid) await assert.rejects(runStatusActorOperationInternal(options(t, fields)));
  assert.equal(targetReads, 0, 'accessors and proxy traps are never invoked');
});

test('malformed calls preserve the same budget and preparation for a subsequent valid operation', { timeout: 10000 }, async (t) => {
  let clockReads = 0;
  const actual = budgetFor(t, () => { clockReads += 1; return 1n; });
  let claims = 0;
  let stops = 0;
  const budget = Object.freeze({ ...actual,
    claimActors() { claims += 1; return actual.claimActors(); },
    stop(reason) { stops += 1; return actual.stop(reason); },
  });
  const controller = new AbortController();
  let launches = 0;
  let preparationCloses = 0;
  const model = sessionModel(t);
  const valid = options(t, { budget, signal: controller.signal,
    spawnHost() { launches += 1; return model.host; },
    spawnWorker() { launches += 1; return model.worker; },
    closePreparation() {
      preparationCloses += 1;
      return Object.freeze({ cleanupConfirmed: true, retirementConfirmed: true });
    },
  });
  const initialReads = clockReads;
  const originalDecision = actual.decision();
  const budgetListeners = getEventListeners(actual.signal, 'abort');
  const callerListeners = getEventListeners(controller.signal, 'abort');
  for (const malformed of [
    { input: Buffer.concat([requestBytes(), Buffer.from('\n')]) },
    { target: { ...TARGET, architecture: 'unsupported' } },
    { nonce: Buffer.alloc(15) },
    { spawnHost: undefined },
    { spawnWorker: async () => { launches += 1; } },
    { closePreparation: async () => { preparationCloses += 1; } },
  ]) {
    await assert.rejects(runStatusActorOperationInternal({ ...valid, ...malformed }));
    assert.equal(claims, 0, 'validation must precede the exclusive actors-stage claim');
    assert.equal(stops, 0, 'a malformed caller does not own the work decision');
    assert.equal(clockReads, initialReads, 'no admission checkpoint occurs for malformed calls');
    assert.equal(launches, 0);
    assert.equal(preparationCloses, 0, 'malformed calls never close the legitimate preparation owner');
    assert.deepEqual(actual.decision(), originalDecision);
    assert.deepEqual(getEventListeners(actual.signal, 'abort'), budgetListeners);
    assert.deepEqual(getEventListeners(controller.signal, 'abort'), callerListeners);
  }
  const outcome = await runStatusActorOperationInternal(valid);
  await model.finished;
  assert.equal(outcome.ok, true);
  assert.equal(claims, 1);
  assert.equal(stops, 0);
  assert.equal(launches, 2);
  assert.equal(preparationCloses, 1);
  assert.deepEqual(Buffer.concat(model.received), requestBytes());
});

test('already canceled caller starts neither actor and can establish zero writes without ambiguity', async (t) => {
  const controller = new AbortController();
  controller.abort('SIGINT');
  const before = getEventListeners(controller.signal, 'abort').length;
  let launches = 0;
  const outcome = await runStatusActorOperationInternal(options(t, { signal: controller.signal,
    spawnHost() { launches += 1; }, spawnWorker() { launches += 1; } }));
  assert.equal(launches, 0);
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(outcome.receipt.writes, 0);
  assert.equal(outcome.receipt.ambiguous, false);
  assert.equal(outcome.stop, 'CALLER_ABORT', 'caller reason text is not main-observed SIGINT');
  assert.equal(outcome.worker, null);
  assert.equal(outcome.host, null);
  assert.equal(outcome.acquisition.cleanupConfirmed, true);
  assert.equal(getEventListeners(controller.signal, 'abort').length, before);
});

test('expired native budget starts neither actor and is not replaced with a per-stage clock', async (t) => {
  let now = 10n;
  const budget = budgetFor(t, () => now);
  now += 20_000_000_000n;
  let launches = 0;
  const outcome = await runStatusActorOperationInternal(options(t, { budget,
    spawnHost() { launches += 1; }, spawnWorker() { launches += 1; } }));
  assert.equal(launches, 0);
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(outcome.stop, 'DEADLINE');
  assert.equal(outcome.acquisition.sessionStarted, false);
  assert.equal(outcome.receipt.writes, 0);
});

test('a synchronous first-spawn failure is sanitized and never invokes the worker closure', async (t) => {
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost() {
    throw new Error('private image path, caller data, and loader diagnostics');
  } }));
  assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
  assert.deepEqual(outcome.failure, { phase: 'host-spawn', code: 'SERVICE_STATUS_SPAWN_FAILED' });
  assert.equal(outcome.acquisition.cleanupConfirmed, true);
  assert.equal(outcome.receipt.ambiguous, false);
  assert.equal(JSON.stringify(outcome).includes('private image'), false);
});

test('the one-shot actors claim rejects reuse without affecting its first owner', async (t) => {
  let launches = 0;
  const budget = budgetFor(t);
  const launch = options(t, { budget, spawnHost() { launches += 1; throw new Error('host unavailable'); } });
  await runStatusActorOperationInternal(launch);
  const decision = budget.decision();
  await assert.rejects(runStatusActorOperationInternal(launch), TypeError);
  assert.equal(launches, 1);
  assert.deepEqual(budget.decision(), decision);
});

test('second-spawn throw retires H explicitly but neither termination acceptance nor exit substitutes for close', async (t) => {
  const { child: host, signals, externalError } = modelActor(t, 'host', { autoExit: false });
  let settled = false;
  let controlBytes = 0;
  let observedAtSecondSpawn = false;
  let inertAtSecondSpawn = false;
  host.stdio[3].on('data', (bytes) => { controlBytes += bytes.length; });
  const pending = runStatusActorOperationInternal(options(t, {
    spawnHost: () => host,
    spawnWorker() {
      observedAtSecondSpawn = host.listenerCount('error') > 1 &&
        host.stdio.slice(1).every((stream) => stream.listenerCount('error') > 0);
      inertAtSecondSpawn = controlBytes === 0;
      throw new Error('private worker spawn failure');
    },
  }));
  pending.then(() => { settled = true; });
  assert.deepEqual(signals, ['SIGTERM']);
  await turn();
  assert.equal(settled, false, 'kill(true) and real stream closes do not settle the child');
  host.emit('exit', null, 'SIGTERM');
  await turn();
  assert.equal(settled, false, 'observed exit still owes actual close');
  host.emit('close', null, 'SIGTERM');
  const outcome = await pending;
  assertPartial(outcome, ['host']);
  assert.equal(outcome.worker, null);
  assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
  assert.equal(observedAtSecondSpawn, true, 'H and stdio observers precede second spawn');
  assert.equal(inertAtSecondSpawn, true, 'H remains inert before both actors are acquired');
  assert.equal(controlBytes, 0);
  assert.equal(outcome.host.terminationAccepted, true);
  assert.deepEqual(host.listeners('error'), [externalError], 'only operation guards retire');
});

test('caller cancellation at the between-launch checkpoint retires H without starting W', async (t) => {
  const controller = new AbortController();
  const { child: host, signals } = modelActor(t, 'host');
  let acquired = false;
  let observedAtCancellation = false;
  let workerLaunches = 0;
  const budget = budgetFor(t, () => {
    if (acquired) {
      observedAtCancellation = host.listenerCount('error') > 1;
      controller.abort('SIGINT');
    }
    return 1n;
  });
  const outcome = await runStatusActorOperationInternal(options(t, { budget, signal: controller.signal,
    spawnHost() { acquired = true; return host; }, spawnWorker() { workerLaunches += 1; } }));
  assertPartial(outcome, ['host']);
  assert.equal(observedAtCancellation, true, 'H is observed before the cancellation checkpoint');
  assert.equal(workerLaunches, 0);
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(outcome.stop, 'CALLER_ABORT');
  assert.equal(outcome.worker, null);
  assert.deepEqual(signals, ['SIGTERM']);
});

test('cancellation reentered from second spawn retires both returned handles and sends no input', async (t) => {
  const controller = new AbortController();
  let inputWrites = 0;
  let observedAtSecondSpawn = false;
  const input = new Writable({ write(bytes, encoding, callback) { inputWrites += 1; callback(); } });
  const h = modelActor(t, 'host'), w = modelActor(t, 'worker', { input });
  const outcome = await runStatusActorOperationInternal(options(t, {
    signal: controller.signal, spawnHost: () => h.child,
    spawnWorker() {
      observedAtSecondSpawn = h.child.listenerCount('error') > 1;
      controller.abort();
      return w.child;
    },
  }));
  assertPartial(outcome, ['worker', 'host']);
  assert.equal(observedAtSecondSpawn, true);
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(inputWrites, 0);
  assert.deepEqual(h.signals, ['SIGTERM']);
  assert.deepEqual(w.signals, ['SIGTERM']);
});

test('a synchronous H error during second spawn is observed before handoff and retires both actors', async (t) => {
  const h = modelActor(t, 'host'), w = modelActor(t, 'worker');
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child,
    spawnWorker() {
      h.child.emit('error', new Error('private error during worker acquisition'));
      return w.child;
    } }));
  assertPartial(outcome, ['worker', 'host']);
  assert.deepEqual(outcome.failure, { phase: 'host-spawn', code: 'SERVICE_STATUS_PEER_LOSS' });
  assert.equal(outcome.host.neverStarted, false, 'a positive-PID child error is not a failed spawn');
  assert.deepEqual(h.signals, ['SIGTERM']);
  assert.deepEqual(w.signals, ['SIGTERM']);
});

for (const termination of ['throw', 'false']) {
  test(`termination ${termination} retains ownership until actual child/stdio closure`, async (t) => {
    const { child: host } = modelActor(t, 'host', { autoExit: false });
    host.kill = () => {
      if (termination === 'throw') throw new Error('private kill diagnostic');
      return false;
    };
    let settled = false;
    const pending = runStatusActorOperationInternal(options(t, { spawnHost: () => host,
      spawnWorker() { throw new Error('worker unavailable'); } }));
    pending.then(() => { settled = true; });
    await turn();
    assert.equal(settled, false);
    host.emit('exit', 17, null);
    host.emit('close', 17, null);
    const outcome = await pending;
    assertPartial(outcome, ['host']);
    assert.equal(outcome.host.terminationFailed, termination === 'throw');
    assert.equal(outcome.host.terminationAccepted, termination === 'throw' ? null : false);
  });
}

test('real no-PID asynchronous H spawn failure after second-spawn throw does not wait for impossible exit', { timeout: 10000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'gjc-status-operation-'));
  t.after(() => rmdir(dir));
  let host;
  const outcome = await runStatusActorOperationInternal(options(t, {
    spawnHost() {
      host = spawn(join(dir, 'absent'), [], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
      host.kill = () => assert.fail('a no-PID failed spawn must not be killed');
      return host;
    },
    spawnWorker() { throw new Error('worker failed synchronously'); },
  }));
  assertPartial(outcome, ['host']);
  assert.equal(host.pid, undefined);
  assert.equal(outcome.host.error, true);
  assert.equal(outcome.host.neverStarted, true);
  assert.equal(outcome.host.exit, null, 'error/close never invent exit evidence');
  assert.equal(outcome.host.terminationAttempted, false);
});

for (const side of ['host', 'worker']) {
  test(`recorded ${side} survives install-then-throw lifecycle registration and is retired exactly once`, async (t) => {
    const h = modelActor(t, 'host'), w = modelActor(t, 'worker');
    const subject = side === 'host' ? h.child : w.child;
    const originalOn = subject.on;
    let failed = false;
    subject.on = function (event, listener) {
      originalOn.call(this, event, listener);
      if (!failed && event === 'error') { failed = true; throw new Error('registration installed then threw'); }
      return this;
    };
    let workerStarts = 0;
    let preparationCloses = 0;
    const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child,
      spawnWorker() { workerStarts += 1; return w.child; }, closePreparation() {
        preparationCloses += 1;
        return Object.freeze({ cleanupConfirmed: true, retirementConfirmed: true });
      } }));
    subject.on = originalOn;
    assertPartial(outcome, side === 'host' ? ['host'] : ['host', 'worker']);
    assert.equal(failed, true);
    assert.equal(workerStarts, side === 'host' ? 0 : 1);
    assert.equal(preparationCloses, 1);
    assert.equal(outcome[side].registrationFailed, true);
    assert.deepEqual(h.signals, ['SIGTERM']);
    assert.deepEqual(w.signals, side === 'host' ? [] : ['SIGTERM']);
    assert.deepEqual(subject.listeners('error'), [side === 'host' ? h.externalError : w.externalError]);
  });
}

test('a throwing private-pipe closed getter cannot escape the already-recorded retirement ledger', async (t) => {
  const socket = new PassThrough();
  let prototype = Object.getPrototypeOf(socket);
  let descriptor;
  while (prototype && !descriptor) {
    descriptor = Object.getOwnPropertyDescriptor(prototype, 'closed');
    prototype = Object.getPrototypeOf(prototype);
  }
  assert.equal(typeof descriptor?.get, 'function');
  let reads = 0;
  Object.defineProperty(socket, 'closed', { configurable: true, get() {
    reads += 1;
    if (reads === 1) throw new Error('private closed getter failed after a real pipe was returned');
    return descriptor.get.call(this);
  } });
  t.after(() => { delete socket.closed; });
  const h = modelActor(t, 'host', { socket });
  let workerStarts = 0;
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child,
    spawnWorker() { workerStarts += 1; } }));
  assertPartial(outcome, ['host']);
  assert.equal(workerStarts, 0);
  assert.equal(outcome.host.stdio.length, 3, 'stdout, stderr and fd3 all retain an actual pipe record');
  assert.equal(socket.destroyed, true);
  assert.equal(socket.closed, true);
  assert.equal(outcome.host.registrationFailed, true);
  assert.deepEqual(h.signals, ['SIGTERM']);
});

test('failed fd3 session preparation rolls back only subscriptions and leaves acquisition to retire both actors', async (t) => {
  let inputWrites = 0;
  const input = new Writable({ write(bytes, encoding, callback) { inputWrites += 1; callback(); } });
  const h = modelActor(t, 'host'), w = modelActor(t, 'worker', { input });
  const control = h.child.stdio[3];
  const originalOn = control.on;
  control.on = function (event, listener) {
    originalOn.call(this, event, listener);
    if (event === 'readable') throw new Error('session fd3 installed then threw');
    return this;
  };
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child, spawnWorker: () => w.child }));
  control.on = originalOn;
  assertPartial(outcome, ['host', 'worker']);
  assert.equal(inputWrites, 0, 'a rejected synchronous prepare never submits input');
  assert.equal(outcome.failure.phase, 'session-prepare');
  assert.deepEqual(h.signals, ['SIGTERM']);
  assert.deepEqual(w.signals, ['SIGTERM']);
  assert.equal(control.listenerCount('readable'), 0);
});

test('a lifecycle event reentered during session observer installation stays with acquisition, never an impossible second exit wait', async (t) => {
  const h = modelActor(t, 'host'), w = modelActor(t, 'worker');
  const on = w.child.stdout.on;
  let injected = false;
  w.child.stdout.on = function (event, listener) {
    on.call(this, event, listener);
    if (!injected && event === 'data') {
      injected = true;
      h.child.emit('exit', 0, null);
      h.child.emit('close', 0, null);
    }
    return this;
  };
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child, spawnWorker: () => w.child }));
  w.child.stdout.on = on;
  assertPartial(outcome, ['host', 'worker']);
  assert.equal(injected, true);
  assert.equal(outcome.host.exit.code, 0);
  assert.equal(outcome.host.close.code, 0);
  assert.equal(outcome.acquisition.sessionStarted, false);
  assert.deepEqual(h.signals, [], 'already observed exited child is not killed');
  assert.deepEqual(w.signals, ['SIGTERM']);
});

for (const evidence of [null, {}, { cleanupConfirmed: true, retirementConfirmed: true },
  Object.freeze({ cleanupConfirmed: false, retirementConfirmed: true }),
  Object.freeze({ cleanupConfirmed: true, retirementConfirmed: false })]) {
  test(`preparation close fence ${JSON.stringify(evidence)} cannot be promoted to successful image retirement`, async (t) => {
    const h = modelActor(t, 'host'), w = modelActor(t, 'worker');
    let calls = 0;
    const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child, spawnWorker: () => w.child,
      closePreparation() { calls += 1; return evidence; } }));
    assert.equal(calls, 1);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.acquisition.sessionStarted, false);
    assert.equal(outcome.acquisition.requestSubmitted, false);
    assert.equal(outcome.receipt.ambiguous, true);
    assert.equal(outcome.receipt.writes, 0);
    assert.equal(outcome.failure.code, 'SERVICE_STATUS_PREPARATION_UNRESOLVED');
    assert.deepEqual(h.signals, ['SIGTERM']);
    assert.deepEqual(w.signals, ['SIGTERM']);
  });
}

test('omitted preparation-close capability rejects before claiming or launching actors', async (t) => {
  let launches = 0;
  let claims = 0;
  const actual = budgetFor(t);
  const budget = { ...actual, claimActors() { claims += 1; return actual.claimActors(); } };
  await assert.rejects(runStatusActorOperationInternal(options(t, { budget, closePreparation: undefined,
    spawnHost() { launches += 1; } })), TypeError);
  assert.equal(launches, 0);
  assert.equal(claims, 0);
  assert.deepEqual(actual.decision(), { state: 'open' });
});

test('a repeated returned child retains one handle owner rather than awaiting a fictional second child', async (t) => {
  const h = modelActor(t, 'host');
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => h.child, spawnWorker: () => h.child }));
  assertPartial(outcome, ['host']);
  assert.equal(outcome.worker, null);
  assert.deepEqual(h.signals, ['SIGTERM']);
});

test('an invalid non-child return is uncertain without arbitrary kill or impossible child events', async (t) => {
  let kills = 0;
  const returned = { pid: 81000, kill() { kills += 1; } };
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => returned }));
  assert.equal(kills, 0);
  assert.equal(outcome.host.invalidHandle, true);
  assert.equal(outcome.host.close, null);
  assert.equal(outcome.retirementConfirmed, false);
  assert.equal(outcome.receipt.ambiguous, true);
});

test('a concurrent actors-stage claimant cannot disturb an in-flight first acquisition owner', async (t) => {
  const h = modelActor(t, 'host', { autoExit: false });
  const budget = budgetFor(t);
  const first = runStatusActorOperationInternal(options(t, { budget, spawnHost: () => h.child,
    spawnWorker() { throw new Error('hold first retirement'); } }));
  const decision = budget.decision();
  const signals = h.signals.length;
  await assert.rejects(runStatusActorOperationInternal(options(t, { budget })), TypeError);
  assert.deepEqual(budget.decision(), decision);
  assert.equal(h.signals.length, signals);
  h.child.emit('exit', 0, null);
  h.child.emit('close', 0, null);
  assertPartial(await first, ['host']);
});

function pair(t) {
  const make = () => {
    const stream = new Duplex({
      allowHalfOpen: true, autoDestroy: false,
      read() {},
      write(bytes, encoding, callback) {
        const copy = Buffer.from(bytes);
        setImmediate(() => {
          if (stream.peer.destroyed) { callback(new Error('model peer closed')); return; }
          stream.peer.push(copy);
          callback();
        });
      },
      final(callback) { setImmediate(() => { if (!stream.peer.destroyed) stream.peer.push(null); callback(); }); },
      destroy(error, callback) {
        setImmediate(() => { if (!stream.peer.destroyed && !stream.peer.readableEnded) stream.peer.push(null); callback(error); });
      },
    });
    stream.on('error', () => {});
    stream.on('end', () => {
      if (!stream.writableEnded && !stream.destroyed) stream.end();
      if (stream.writableFinished) stream.destroy();
    });
    stream.on('finish', () => { if (stream.readableEnded) stream.destroy(); });
    return stream;
  };
  const left = make(), right = make();
  left.peer = right;
  right.peer = left;
  t.after(() => { left.destroy(); right.destroy(); });
  return { left, right };
}
function sessionModel(t, { target = TARGET, hostExitCode = 0, earlyInput = false, refuseOnStop = false,
  workerReceipt = null } = {}) {
  const wp = pair(t), hp = pair(t);
  const received = [];
  const inputDone = deferred();
  const input = new Writable({
    highWaterMark: 1,
    write(bytes, encoding, callback) {
      received.push(Buffer.from(bytes));
      if (earlyInput) inputDone.resolve();
      // A synchronously emptied Writable may return true even at HWM=1;
      // retain this actual I/O completion to exercise real backpressure.
      setImmediate(callback);
    },
    final(callback) { inputDone.resolve(); callback(); },
  });
  const w = modelActor(t, 'worker', { socket: wp.left, input }), h = modelActor(t, 'host', { socket: hp.left });
  for (const child of [w.child, h.child]) child.kill = () => assert.fail('operation must not kill after session handoff');
  const receipt = { status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({
    ...target, serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
    ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
    startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
    supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
  }) };
  const close = { attempted: true, explicitlyClosed: true, closeErrno: 0 };
  const report = Buffer.from(JSON.stringify({ computationSettled: true, protocolSettled: true,
    bridgeClose: close, moduleClose: close, canonicalModuleClose: close }));
  const finish = async (child, code, bytes) => {
    const closed = (stream) => stream.closed ? Promise.resolve() : new Promise((resolve) => stream.once('close', resolve));
    const closure = Promise.all(child.stdio.filter(Boolean).map(closed));
    if (earlyInput) child.stdin?.destroy();
    child.stdout.end(bytes);
    child.stderr.end();
    child.emit('exit', code, null);
    await closure;
    child.emit('close', code, null);
  };
  let workerPeer;
  let done = false;
  workerPeer = createStatusTransport({ stream: wp.right, nonce: NONCE, role: 'requester', ownership: 'owned',
    onEvent(event) {
      if (!done && (event.type === T.RESULT || (refuseOnStop && event.type === T.STOP))) {
        done = true;
        workerPeer.done(canonicalJsonBytes(workerReceipt ?? (event.type === T.STOP ? {
          status: 'refused', operation: 'status', code: 'SERVICE_ABORTED', message: 'service operation aborted',
          writes: 0, ambiguous: false,
        } : receipt)));
      }
    } });
  const hostPeer = createStatusTransport({ stream: hp.right, nonce: NONCE, role: 'responder', ownership: 'owned',
    onEvent(event) {
      if (event.type === T.CHECK) hostPeer.respond(event.requestId, Buffer.alloc(0));
      else if (event.type === T.DONE) hostPeer.acknowledge();
    } });
  const workerFinish = workerPeer.delivery.then(async () => { wp.right.end(); await finish(w.child, 0, report); });
  const hostFinish = hostPeer.delivery.then(async () => { hp.right.end(); await finish(h.child, hostExitCode, Buffer.alloc(0)); });
  t.after(() => { workerPeer.dispose(); hostPeer.dispose(); });
  void inputDone.promise.then(() => workerPeer.enqueue({ type: T.CHECK, requestId: 1n, payload: Buffer.alloc(0) }));
  return { worker: w.child, host: h.child, received, wp, hp, startWorker: inputDone.resolve,
    finished: Promise.all([workerFinish, hostFinish]) };
}

for (const hostExitCode of [0, 7]) {
  test(`both actors hand off synchronously, receive snapshotted canonical daemon input, and retain settlement failure ${hostExitCode}`, { timeout: 10000 }, async (t) => {
    const requestTarget = { component: 'daemon', hostId: 'exact operation target' };
    const target = { ...TARGET, component: 'daemon', serviceKey: serviceKeyForTarget(requestTarget) };
    const model = sessionModel(t, { target, hostExitCode });
    const input = requestBytes(requestTarget);
    const expectedBytes = Buffer.from(input);
    const nonce = Buffer.from(NONCE);
    let bothAcquired = false;
    let hostObserved = false;
    let hostInert = false;
    const outcome = await runStatusActorOperationInternal(options(t, { input, target, nonce,
      spawnHost() {
        input.fill(0);
        nonce.fill(0);
        target.serviceKey = 'bot';
        return model.host;
      },
      spawnWorker() {
        hostObserved = model.host.listenerCount('error') > 1;
        hostInert = model.host.stdio[3].writableLength === 0;
        bothAcquired = true;
        return model.worker;
      },
    }));
    await model.finished;
    assert.equal(bothAcquired, true);
    assert.equal(hostObserved, true);
    assert.equal(hostInert, true, 'no H control bytes before W acquisition');
    assert.deepEqual(Buffer.concat(model.received), expectedBytes);
    assert.equal(outcome.acquisition.sessionStarted, true);
    assert.equal(outcome.acquisition.requestSubmitted, true);
    assert.equal(outcome.acquisition.input.callbackObserved, true);
    assert.equal(outcome.acquisition.input.listenersRemoved, true);
    assert.equal(outcome.worker.input.endAttempted, true);
    assert.equal(outcome.host.commandsForwarded, 0);
    if (hostExitCode === 0) {
      assert.equal(outcome.ok, true);
      assert.equal(outcome.receipt.receipt.serviceKey, serviceKeyForTarget(requestTarget));
    } else {
      assert.equal(outcome.ok, false);
      assert.equal(outcome.receipt.status, 'refused', 'inner successful DONE cannot escape failed settlement');
      assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
      assert.equal(outcome.receipt.ambiguous, true);
    }
  });
}

test('request callback withheld after both actors and pipes close retains the linked lease and forbids terminal success', { timeout: 10000 }, async (t) => {
  // Adversarial actor model: it emits DONE without waiting for producer EOF.
  // Real W requires EOF; this exercises the independent owner barrier anyway.
  const model = sessionModel(t, { earlyInput: true });
  const stream = model.worker.stdin;
  const write = stream.write;
  let release = null;
  stream.write = function (bytes, callback) {
    return write.call(this, bytes, (error) => { release = () => callback(error); });
  };
  t.after(() => { stream.write = write; release?.(); });
  let settled = false;
  const pending = runStatusActorOperationInternal(options(t, { spawnHost: () => model.host, spawnWorker: () => model.worker }));
  pending.then(() => { settled = true; });
  await model.finished;
  await until(() => release !== null);
  for (let count = 0; count < 12; count += 1) await turn();
  assert.equal(stream.closed, true);
  assert.equal(model.wp.left.closed, true);
  assert.equal(model.hp.left.closed, true);
  assert.equal(settled, false, 'actor/pipe closure does not retire an invoked request callback');
  const guard = stream.listeners('error').at(-1);
  assert.ok(guard);
  const callback = release;
  release = null;
  callback();
  process.nextTick(() => {
    assert.ok(stream.listeners('error').includes(guard), 'guard survives final callback nextTick');
    stream.emit('error', new Error('private queued input diagnostic'));
  });
  const outcome = await pending;
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt.status, 'refused');
  assert.equal(outcome.receipt.ambiguous, true);
  assert.equal(outcome.acquisition.input.callbackObserved, true);
  assert.equal(outcome.acquisition.input.listenersRemoved, true);
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(stream.listeners('error').includes(guard), false);
});

test('the sole request-write lease waits for real backpressure drain before supplying EOF', { timeout: 10000 }, async (t) => {
  const model = sessionModel(t);
  const stream = model.worker.stdin;
  const emit = stream.emit;
  let drains = 0;
  stream.emit = function (event, ...args) {
    if (event === 'drain') { drains += 1; return true; }
    return emit.call(this, event, ...args);
  };
  t.after(() => { stream.emit = emit; if (drains > 0) emit.call(stream, 'drain'); });
  let settled = false;
  const pending = runStatusActorOperationInternal(options(t, { spawnHost: () => model.host, spawnWorker: () => model.worker }));
  pending.then(() => { settled = true; });
  await until(() => drains > 0);
  assert.equal(stream.writableFinished, false);
  assert.equal(settled, false);
  assert.equal(stream.listenerCount('drain'), 1);
  stream.emit = emit;
  drains = 0;
  emit.call(stream, 'drain'); // Release the withheld real stream event.
  const outcome = await pending;
  await model.finished;
  assert.equal(outcome.ok, true);
  assert.equal(outcome.acquisition.input.drain, 'observed');
  assert.equal(outcome.worker.input.endAttempted, true);
  assert.deepEqual(Buffer.concat(model.received), requestBytes());
});

test('cancellation from request guard registration wins its immediate write fence without submitting bytes', { timeout: 10000 }, async (t) => {
  const model = sessionModel(t, { refuseOnStop: true });
  const controller = new AbortController();
  const stream = model.worker.stdin;
  const on = stream.on;
  stream.on = function (event, listener) {
    on.call(this, event, listener);
    if (event === 'drain') controller.abort('SIGTERM');
    return this;
  };
  const outcome = await runStatusActorOperationInternal(options(t, { signal: controller.signal,
    spawnHost: () => model.host, spawnWorker: () => model.worker }));
  await model.finished;
  stream.on = on;
  assert.equal(model.received.length, 0);
  assert.equal(outcome.acquisition.sessionStarted, true);
  assert.equal(outcome.acquisition.requestSubmitted, false);
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
  assert.equal(outcome.stop, 'CALLER_ABORT');
  assert.equal(outcome.acquisition.input.callback, 'not-owed');
  assert.equal(outcome.acquisition.input.listenersRemoved, true);
});

test('a request-write throw without its invoked callback retains ownership indefinitely rather than fabricating retirement', { timeout: 10000 }, async (t) => {
  const model = sessionModel(t, { earlyInput: true, refuseOnStop: true });
  const stream = model.worker.stdin;
  stream.write = () => { throw new Error('write threw after callback ownership became uncertain'); };
  let settled = false;
  const pending = runStatusActorOperationInternal(options(t, { spawnHost: () => model.host, spawnWorker: () => model.worker }));
  pending.then(() => { settled = true; });
  await model.finished;
  for (let count = 0; count < 12; count += 1) await turn();
  assert.equal(stream.closed, true);
  assert.equal(settled, false);
  assert.ok(stream.listenerCount('error') > 0);
});

test('a request callback error preserves a trustworthy positive cumulative DONE count and first refusal', { timeout: 10000 }, async (t) => {
  const original = { status: 'refused', operation: 'status', code: 'SERVICE_ACCESS_DENIED',
    message: 'service access denied', writes: 3, ambiguous: false };
  const model = sessionModel(t, { refuseOnStop: true, workerReceipt: original });
  const stream = model.worker.stdin;
  const write = stream.write;
  stream.write = function (bytes, callback) {
    return write.call(this, bytes, () => callback(new Error('private failed input callback')));
  };
  const outcome = await runStatusActorOperationInternal(options(t, { spawnHost: () => model.host, spawnWorker: () => model.worker }));
  await model.finished;
  assert.equal(outcome.ok, false);
  assert.deepEqual(outcome.receipt, { ...original, ambiguous: true });
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 3 });
  assert.equal(outcome.acquisition.input.callbackObserved, true);
  assert.equal(outcome.acquisition.input.listenersRemoved, true);
});

test('request-lease listener-removal uncertainty retains its error guard after every actor/pipe closes', { timeout: 10000 }, async (t) => {
  const model = sessionModel(t);
  const stream = model.worker.stdin;
  const external = () => {};
  stream.on('error', external);
  const remove = stream.removeListener;
  stream.removeListener = function (event, listener) {
    if (event === 'drain') throw new Error('uncertain input guard removal');
    return remove.call(this, event, listener);
  };
  t.after(() => { stream.removeListener = remove; });
  let settled = false;
  const pending = runStatusActorOperationInternal(options(t, { spawnHost: () => model.host, spawnWorker: () => model.worker }));
  pending.then(() => { settled = true; });
  await model.finished;
  for (let count = 0; count < 12; count += 1) await turn();
  assert.equal(stream.closed, true);
  assert.equal(settled, false);
  assert.ok(stream.listeners('error').includes(external));
  assert.ok(stream.listenerCount('error') > 1, 'uncertain lease retains its own guard');
});

test('real asynchronous no-PID error after both acquisitions is settled by the session, not operation kills', { timeout: 10000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'gjc-status-operation-session-'));
  t.after(() => rmdir(dir));
  let host, worker;
  const outcome = await runStatusActorOperationInternal(options(t, {
    spawnHost() {
      host = spawn(join(dir, 'absent'), [], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
      host.kill = () => assert.fail('session-owned no-PID actor is never killed');
      return host;
    },
    spawnWorker() {
      worker = spawn(process.execPath, ['-e', 'process.stdin.resume()'], { stdio: ['pipe', 'pipe', 'pipe', 'pipe'] });
      t.after(() => {
        if (worker.pid && worker.exitCode === null && worker.signalCode === null) ChildProcess.prototype.kill.call(worker);
      });
      worker.kill = () => assert.fail('operation cannot reacquire session-owned child cleanup');
      return worker;
    },
  }));
  assert.equal(outcome.acquisition.sessionStarted, true);
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt, null, 'no DONE means no manufactured successful or zero-write receipt');
  assert.equal(outcome.host.error, true);
  assert.equal(outcome.host.exit, null);
  assert.ok(outcome.host.close);
  assert.equal(outcome.worker.input.closeObserved, true);
});
