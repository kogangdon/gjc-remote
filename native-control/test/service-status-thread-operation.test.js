import assert from 'node:assert/strict';
import { EventEmitter, getEventListeners, once } from 'node:events';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { MessageChannel, Worker } from 'node:worker_threads';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { adoptStatusOperationBudget, createStatusOperationBudget } from '../src/service-status-budget.js';
import { ERROR_MESSAGES } from '../src/service-cli.js';
import { createStatusThreadOperationInternal, serveServiceStatusThreadOperation } from '../src/service-status-thread-operation.js';

// Private Worker/port and inert acquisition evidence only. These fixtures never
// load native policy/images, spawn actors, qualify P0, or prove native cleanup.
const NONCE = '00112233445566778899aabbccddeeff';
const GENERATION = 'a'.repeat(64);
const TARGET = Object.freeze({ component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64' });
const ROLES = {
  management: { kind: 'uid', value: 'uid:1000' }, bot: { kind: 'uid', value: 'uid:1001' },
  recovery: { kind: 'uid', value: 'uid:1002' }, daemon: { kind: 'uid', value: 'uid:1003' },
  system: { kind: 'uid', value: 'uid:0' },
};
const BINDING = { generation: GENERATION, inventoryWrapperSha256: 'b'.repeat(64), roles: ROLES, managementGid: 1000,
  privatePolicy: { byteLength: 1, sha256: 'c'.repeat(64) }, canonicalPolicy: { byteLength: 1, sha256: 'd'.repeat(64) } };
const CORRELATION = { nonce: NONCE, generation: GENERATION, target: TARGET };
const request = () => canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles: ROLES });
const turn = () => new Promise((resolve) => setImmediate(resolve));
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}
function operation(t, clock = () => 1n) {
  const owner = createStatusOperationBudget({ clock });
  const budget = owner.claim();
  t.after(() => owner.dispose());
  return { owner, budget, args: { budget, requestBytes: request(), ...CORRELATION, binding: BINDING } };
}
function candidate(budget, { count = 0, unknown = false } = {}) {
  budget.stop('PROTOCOL');
  return { ...CORRELATION,
    receipt: { status: 'refused', operation: 'status', code: 'SERVICE_IO_FAILED',
      message: ERROR_MESSAGES.SERVICE_IO_FAILED, writes: count, ambiguous: count > 0 || unknown },
    writes: { state: unknown ? 'unknown' : 'confirmed', count }, decision: budget.decision(),
    cleanupConfirmed: !unknown && count === 0, retirementConfirmed: true,
    commands: { forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: unknown || count > 0 },
  };
}
function realThread(scenario) {
  let worker, terminations = 0;
  const run = createStatusThreadOperationInternal({ createChannel: () => new MessageChannel(),
    createWorker(workerData) {
      worker = new Worker(new URL('../test-fixtures/service-status-thread-peer.mjs', import.meta.url), {
        workerData: { ...workerData, scenario }, transferList: [workerData.port], stdout: true, stderr: true, execArgv: [],
      });
      const terminate = worker.terminate.bind(worker);
      worker.terminate = () => { terminations += 1; return terminate(); };
      return worker;
    },
  });
  return { run, get worker() { return worker; }, get terminations() { return terminations; } };
}
function modelThread(t, { onStart, autoTerminate = true, decorate, channelSetup, ready = true } = {}) {
  let model = null, channel = null, data = null;
  const messages = [], started = deferred();
  const run = createStatusThreadOperationInternal({
    createChannel() {
      channel = new MessageChannel();
      channelSetup?.(channel);
      return channel;
    },
    createWorker(workerData) {
      data = workerData;
      model = new EventEmitter();
      model.stdout = new PassThrough();
      model.stderr = new PassThrough();
      model.terminations = 0;
      model.terminate = () => {
        model.terminations += 1;
        if (autoTerminate) setImmediate(() => model.retire(1));
        return Promise.resolve(1); // Acceptance is deliberately not an exit event.
      };
      model.endOutputs = () => { model.stdout.end(); model.stderr.end(); };
      model.retire = (code = 0) => { workerData.port.close(); model.endOutputs(); model.emit('exit', code); };
      workerData.port.on('message', (message) => {
        messages.push(message);
        if (message.type === 'START') { started.resolve(message); onStart?.({ model, workerData, message }); }
      });
      decorate?.({ model, workerData, channel, messages });
      if (ready) workerData.port.postMessage({ type: 'READY', ...CORRELATION });
      return model;
    },
  });
  t.after(() => { channel?.port1.close(); channel?.port2.close(); model?.stdout.destroy(); model?.stderr.destroy(); });
  return { run, messages, started: started.promise, get model() { return model; }, get channel() { return channel; },
    get workerData() { return data; } };
}

test('real inert peer returns typed candidate only after Worker, port, output and listener retirement', async (t) => {
  const { args, budget } = operation(t);
  const thread = realThread('normal');
  const outcome = await thread.run(args);
  assert.deepEqual(outcome.evidence, { startState: 'possibly-sent', terminalValid: true, workerExitCode: 0,
    portClosed: true, stdoutRetired: true, stderrRetired: true, listenersRetired: true, transportFailed: false });
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
  assert.equal(outcome.terminal.nonce, NONCE);
  assert.equal(outcome.terminal.generation, GENERATION);
  assert.deepEqual(outcome.terminal.target, TARGET);
  assert.deepEqual(outcome.terminal.decision, budget.decision());
  assert.equal(outcome.terminal.receipt.status, 'refused', 'inert fixture is not a successful production status');
  assert.equal(Object.hasOwn(outcome, 'finalClock'), false);
  assert.equal(Object.hasOwn(outcome.terminal, 'ok'), false);
  assert.equal(thread.terminations, 0);
});

for (const scenario of ['lost-after-start', 'throw-after-start', 'malformed-terminal', 'duplicate-terminal',
  'nonzero-after-terminal', 'output-after-start', 'stderr-after-start']) {
  test(`possible START plus ${scenario} is unknown, not inferred actor cleanup`, async (t) => {
    const { args } = operation(t);
    const thread = realThread(scenario);
    const outcome = await thread.run(args);
    assert.equal(outcome.evidence.startState, 'possibly-sent');
    assert.equal(outcome.evidence.terminalValid, false);
    assert.equal(outcome.evidence.transportFailed, true);
    assert.equal(outcome.evidence.portClosed, true);
    assert.equal(outcome.evidence.listenersRetired, true);
    assert.deepEqual(outcome.writes, { state: 'unknown', count: 0 });
    assert.equal(thread.terminations, 0, 'no Worker.terminate after possible START');
    assert.equal(JSON.stringify(outcome).includes('/never/publish'), false);
  });
}

test('a later malformed terminal cannot erase a confirmed positive write lower bound', async (t) => {
  const { args } = operation(t);
  const thread = realThread('positive-then-malformed');
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.terminalValid, false);
  assert.deepEqual(outcome.writes, { state: 'unknown', count: 7 });
  assert.equal(outcome.terminal.receipt.writes, 7);
  assert.equal(JSON.stringify(outcome).includes('/never/publish'), false);
  assert.equal(thread.terminations, 0);
});

test('loss before READY proves no START, but does not invent actor or successful Worker exit facts', async (t) => {
  const { args } = operation(t);
  const thread = realThread('lost-before-ready');
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.startState, 'not-sent');
  assert.equal(outcome.evidence.terminalValid, false);
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
  assert.equal(outcome.terminal, null);
  assert.equal(outcome.evidence.portClosed, true);
  assert.equal(outcome.evidence.listenersRetired, true);
});

test('returned Worker is observed transactionally; reentrant READY cannot send before commit', async (t) => {
  const { args, budget } = operation(t);
  let sends = 0, observationComplete = false;
  const thread = modelThread(t, {
    ready: false,
    channelSetup(channel) {
      const post = channel.port1.postMessage.bind(channel.port1);
      channel.port1.postMessage = (message) => {
        if (message.type === 'START') { sends += 1; assert.equal(observationComplete, true); }
        return post(message);
      };
    },
    decorate({ model, channel }) {
      channel.port1.dispatchEvent(new MessageEvent('message', { data: { type: 'READY', ...CORRELATION } }));
      assert.equal(sends, 0, 'READY observed during constructor return boundary remains inert');
      const on = model.stderr.on;
      model.stderr.on = function (event, listener) {
        const result = on.call(this, event, listener);
        if (event === 'data') {
          assert.ok(model.listenerCount('error') > 0);
          assert.ok(model.listenerCount('exit') > 0);
          assert.ok(model.stdout.listenerCount('error') > 0);
          assert.ok(getEventListeners(channel.port1, 'messageerror').length > 0);
          observationComplete = true;
        }
        return result;
      };
    },
    onStart({ model, workerData }) {
      workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget) });
      model.retire();
    },
  });
  const outcome = await thread.run(args);
  assert.equal(sends, 1);
  assert.equal(thread.messages.filter((message) => message.type === 'START').length, 1);
  assert.equal(outcome.evidence.terminalValid, true);
});

test('overlapping and repeated M ownership cannot send a second START or stop the original owner', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t);
  const pending = thread.run(args);
  const original = thread.model;
  await assert.rejects(thread.run(args), TypeError);
  assert.equal(thread.model, original);
  assert.equal(budget.decision().state, 'open');
  assert.equal(original.terminations, 0);
  await thread.started;
  thread.workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget) });
  original.retire();
  const outcome = await pending;
  assert.equal(outcome.evidence.terminalValid, true);
  assert.equal(thread.messages.filter((message) => message.type === 'START').length, 1);
  const decision = budget.decision();
  await assert.rejects(thread.run(args), TypeError);
  assert.deepEqual(budget.decision(), decision);
});

for (const event of ['error', 'exit', 'messageerror', 'message']) {
  test(`install-then-throw Worker ${event} registration rolls back with no START and waits for actual exit`, async (t) => {
    const { args } = operation(t);
    let thrown = false;
    const externalError = () => {};
    const thread = modelThread(t, { autoTerminate: false, decorate({ model }) {
      model.on('error', externalError);
      const on = model.on;
      model.on = function (name, listener) {
        const result = on.call(this, name, listener);
        if (name === event && !thrown) { thrown = true; throw new Error('private registration detail'); }
        return result;
      };
    } });
    let settled = false;
    const pending = thread.run(args).then((outcome) => { settled = true; return outcome; });
    assert.equal(thread.model.terminations, 1);
    await turn();
    assert.equal(settled, false, 'terminate promise resolution is not actual Worker exit');
    assert.equal(thread.messages.some((message) => message.type === 'START'), false);
    thread.model.retire(1);
    const outcome = await pending;
    assert.equal(outcome.evidence.startState, 'not-sent');
    assert.equal(outcome.evidence.workerExitCode, 1);
    assert.equal(outcome.evidence.listenersRetired, true);
    assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
    assert.deepEqual(thread.model.listeners('error'), [externalError]);
    assert.equal(JSON.stringify(outcome).includes('registration detail'), false);
  });
}

for (const streamName of ['stdout', 'stderr']) {
  test(`install-then-throw ${streamName} listener recovers guards, retires inert B, and sends no START`, async (t) => {
    const { args } = operation(t);
    const thread = modelThread(t, { decorate({ model }) {
      const stream = model[streamName], on = stream.on;
      let thrown = false;
      stream.on = function (event, listener) {
        const result = on.call(this, event, listener);
        if (event === 'close' && !thrown) { thrown = true; throw new Error('private stream setup detail'); }
        return result;
      };
    } });
    const outcome = await thread.run(args);
    assert.equal(thread.model.terminations, 1);
    assert.equal(thread.messages.some((message) => message.type === 'START'), false);
    assert.equal(outcome.evidence.startState, 'not-sent');
    assert.equal(outcome.evidence.listenersRetired, true);
    assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
  });
}

test('port install-then-throw is journalled before invoking setup; both local ports close without a Worker', async (t) => {
  const { args } = operation(t);
  let created = 0;
  const channel = new MessageChannel(), add = channel.port1.addEventListener;
  let thrown = false;
  channel.port1.addEventListener = function (event, listener) {
    const result = add.call(this, event, listener);
    if (event === 'messageerror' && !thrown) { thrown = true; throw new Error('private port setup detail'); }
    return result;
  };
  const run = createStatusThreadOperationInternal({ createChannel: () => channel,
    createWorker() { created += 1; assert.fail('port setup must commit first'); } });
  const outcome = await run(args);
  assert.equal(created, 0);
  assert.equal(outcome.evidence.startState, 'not-sent');
  assert.equal(outcome.evidence.workerExitCode, null);
  assert.equal(outcome.evidence.portClosed, true);
  assert.equal(outcome.evidence.listenersRetired, true);
  assert.equal(getEventListeners(channel.port1, 'messageerror').length, 0);
});

test('START submitted-then-throw is possibly sent: shared stop wakes B, never terminates it', async (t) => {
  const { args, budget } = operation(t);
  const sends = [];
  const thread = modelThread(t, {
    channelSetup(channel) {
      const post = channel.port1.postMessage.bind(channel.port1);
      channel.port1.postMessage = (message) => {
        sends.push(message.type);
        post(message);
        if (message.type === 'START') throw new Error('submission may have happened');
      };
    },
    onStart({ model, workerData }) {
      workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget, { count: 3 }) });
      model.retire();
    },
  });
  const outcome = await thread.run(args);
  assert.equal(thread.model.terminations, 0);
  assert.equal(outcome.evidence.startState, 'possibly-sent');
  assert.equal(outcome.evidence.terminalValid, false);
  assert.deepEqual(outcome.writes, { state: 'unknown', count: 3 });
  assert.equal(thread.messages.filter((message) => message.type === 'START').length, 1);
  assert.equal(sends.includes('WAKE'), true);
});

test('the main shared-clock fence can cancel after READY without sending START', async (t) => {
  let now = 1n;
  const { args, budget } = operation(t, () => now);
  const thread = modelThread(t, { decorate() { now = 20_000_000_001n; } });
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.startState, 'not-sent');
  assert.equal(thread.model.terminations, 1);
  assert.equal(thread.messages.some((message) => message.type === 'START'), false);
  assert.equal(budget.decision().reason, 'DEADLINE');
  assert.deepEqual(outcome.writes, { state: 'confirmed', count: 0 });
});

test('reentrant cancellation cannot terminate B before its exit/output observers are installed', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t, { decorate({ model }) {
    const on = model.on;
    let canceled = false;
    model.on = function (event, listener) {
      const result = on.call(this, event, listener);
      if (event === 'error' && !canceled) { canceled = true; budget.stop('CALLER_ABORT'); }
      return result;
    };
    model.terminate = () => {
      model.terminations += 1;
      assert.ok(model.listenerCount('exit') > 0);
      assert.ok(model.stdout.listenerCount('error') > 0);
      assert.ok(model.stderr.listenerCount('close') > 0);
      model.retire(1);
      return Promise.resolve(1);
    };
  } });
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.startState, 'not-sent');
  assert.equal(outcome.evidence.workerExitCode, 1);
  assert.equal(outcome.evidence.listenersRetired, true);
  assert.equal(thread.model.terminations, 1);
  assert.equal(thread.messages.some((message) => message.type === 'START'), false);
});

test('terminal and port/EOF cannot replace actual B exit; queued guards retire only afterward', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t, { onStart({ model, workerData }) {
    workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget) });
    workerData.port.close();
    model.endOutputs();
  } });
  let settled = false;
  const pending = thread.run(args).then((outcome) => { settled = true; return outcome; });
  await thread.started;
  await once(thread.channel.port1, 'close');
  await turn();
  assert.equal(settled, false);
  assert.ok(thread.model.listenerCount('error') > 0);
  thread.model.emit('exit', 0);
  const outcome = await pending;
  assert.equal(outcome.evidence.workerExitCode, 0);
  assert.equal(outcome.evidence.terminalValid, true);
  assert.equal(thread.model.listenerCount('error'), 0);
});

test('actual B exit and port closure cannot replace withheld output retirement', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t, { onStart({ model, workerData }) {
    workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget) });
    workerData.port.close();
    model.emit('exit', 0);
    model.stdout.end();
  } });
  let settled = false;
  const pending = thread.run(args).then((outcome) => { settled = true; return outcome; });
  await thread.started;
  await once(thread.channel.port1, 'close');
  await turn();
  assert.equal(settled, false);
  assert.ok(thread.model.stderr.listenerCount('error') > 0);
  thread.model.stderr.end();
  const outcome = await pending;
  assert.equal(outcome.evidence.stderrRetired, true);
  assert.equal(outcome.evidence.terminalValid, true);
});

test('listener removal uncertainty retains the ownership promise and error guards', async (t) => {
  const { args, budget } = operation(t);
  const removal = deferred();
  const thread = modelThread(t, {
    decorate({ model }) {
      const remove = model.removeListener;
      model.removeListener = function (event, listener) {
        if (event === 'message') { removal.resolve(); throw new Error('private removal diagnostic'); }
        return remove.call(this, event, listener);
      };
    },
    onStart({ model, workerData }) {
      workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget) });
      model.retire();
    },
  });
  let settled = false;
  thread.run(args).then(() => { settled = true; });
  await removal.promise;
  await turn();
  assert.equal(settled, false, 'failed removal is not a successful retirement');
  assert.ok(thread.model.listenerCount('error') > 0);
});

test('messageerror after possible START poisons the terminal but preserves a known write lower bound', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t, { onStart({ model, workerData }) {
    thread.channel.port1.dispatchEvent(new MessageEvent('messageerror'));
    workerData.port.postMessage({ type: 'TERMINAL', ...candidate(budget, { count: 4 }) });
    model.retire();
  } });
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.startState, 'possibly-sent');
  assert.equal(outcome.evidence.transportFailed, true);
  assert.equal(outcome.evidence.terminalValid, false);
  assert.deepEqual(outcome.writes, { state: 'unknown', count: 4 });
  assert.equal(thread.model.terminations, 0);
});

test('a canceled correlation is not a native RESULT and does not erase the first refusal', async (t) => {
  const { args, budget } = operation(t);
  const thread = modelThread(t, { onStart({ model, workerData }) {
    budget.stop('H_SIGNAL');
    const terminal = candidate(budget);
    terminal.commands = { forwarded: 1, settled: 0, succeeded: 0, canceled: 1, nativeUnknown: false };
    workerData.port.postMessage({ type: 'TERMINAL', ...terminal });
    model.retire();
  } });
  const outcome = await thread.run(args);
  assert.equal(outcome.evidence.terminalValid, true);
  assert.equal(outcome.terminal.receipt.code, 'SERVICE_IO_FAILED');
  assert.equal(outcome.terminal.decision.reason, 'H_SIGNAL');
  assert.deepEqual(outcome.terminal.commands, { forwarded: 1, settled: 0, succeeded: 0, canceled: 1, nativeUnknown: false });
});

for (const mutate of [
  (terminal) => { terminal.nonce = 'f'.repeat(32); },
  (terminal) => { terminal.generation = 'f'.repeat(64); },
  (terminal) => { terminal.target = { ...TARGET, architecture: 'arm64' }; },
  (terminal) => { terminal.target = { ...TARGET, platform: 'win32' }; },
  (terminal) => { terminal.target = { ...TARGET, component: 'daemon', serviceKey: `fixture-${'1'.repeat(64)}` }; },
  (terminal) => { terminal.target = { ...TARGET, extra: 'not fixed' }; },
  (terminal) => { terminal.decision = { state: 'open' }; },
  (terminal) => { terminal.decision = { state: 'stopped', reason: 'raw error' }; },
  (terminal) => { terminal.commands.forwarded = 3; },
  (terminal) => { terminal.commands.succeeded = 1; },
  (terminal) => { terminal.writes.count = -1; },
  (terminal) => { terminal.writes.count = Number.MAX_SAFE_INTEGER + 1; },
  (terminal) => { terminal.receipt.message = '/never/publish'; },
  (terminal) => { terminal.receipt.message = 'x'.repeat(1024 * 1024 + 1); },
  (terminal) => { terminal.actor = { pid: 123, cleanupConfirmed: true }; },
]) {
  test(`terminal strict data/correlation/counter validation (${mutate.toString().slice(14, 90)})`, async (t) => {
    const { args, budget } = operation(t);
    const thread = modelThread(t, { onStart({ model, workerData }) {
      const terminal = candidate(budget);
      mutate(terminal);
      workerData.port.postMessage({ type: 'TERMINAL', ...terminal });
      model.retire();
    } });
    const outcome = await thread.run(args);
    assert.equal(outcome.evidence.terminalValid, false);
    assert.equal(outcome.evidence.transportFailed, true);
    assert.deepEqual(outcome.writes, { state: 'unknown', count: 0 });
    assert.equal(JSON.stringify(outcome).includes('/never/publish'), false);
  });
}

test('request authority and non-data binding are rejected without invoking accessors or acquiring a Worker', async (t) => {
  const { args } = operation(t);
  let launches = 0, reads = 0;
  const run = createStatusThreadOperationInternal({ createChannel: () => assert.fail('invalid input cannot acquire ports'),
    createWorker() { launches += 1; } });
  const proxy = new Proxy(BINDING, { getPrototypeOf() { reads += 1; return Object.prototype; } });
  for (const fields of [{ nonce: 'f'.repeat(31) }, { generation: 'F'.repeat(64) },
    { binding: { ...BINDING, path: '/request-selected' } }, { binding: { ...BINDING, generation: 'f'.repeat(64) } },
    { binding: proxy }, { binding: { ...BINDING, get roles() { reads += 1; return ROLES; } } },
    { requestBytes: canonicalJsonBytes({ schemaVersion: 1, target: { component: 'bot' }, roles: ROLES, path: '/request-selected' }) },
    { target: { ...TARGET, serviceKey: 'other' } }, { requestBytes: new Uint8Array(new SharedArrayBuffer(1)) }]) {
    await assert.rejects(run({ ...args, ...fields }), TypeError);
  }
  assert.equal(launches, 0);
  assert.equal(reads, 0);
});

async function directPeer(t, { attach, execute }) {
  const { budget, args } = operation(t);
  const { port1, port2 } = new MessageChannel();
  t.after(() => { port1.close(); port2.close(); });
  const ready = once(port1, 'message');
  const done = serveServiceStatusThreadOperation({ port: port2, ...CORRELATION, binding: BINDING,
    attachBudget: (shared) => attach ? attach(shared) : adoptStatusOperationBudget({ ...shared, clock: () => shared.t0Ns }), execute });
  assert.deepEqual((await ready)[0], { type: 'READY', ...CORRELATION });
  return { port: port1, budget, done, start: () => port1.postMessage({ type: 'START', ...CORRELATION,
    requestBytes: args.requestBytes, ...budget.transfer() }) };
}

test('B setup install-then-throw cannot emit READY or load any execution authority', async (t) => {
  const { port1, port2 } = new MessageChannel();
  t.after(() => { port1.close(); port2.close(); });
  const add = port2.addEventListener;
  let thrown = false, attached = 0, executions = 0, messages = 0;
  port1.on('message', () => { messages += 1; });
  port2.addEventListener = function (event, listener) {
    const result = add.call(this, event, listener);
    if (event === 'message' && !thrown) { thrown = true; throw new Error('private peer setup diagnostic'); }
    return result;
  };
  const result = await serveServiceStatusThreadOperation({ port: port2, ...CORRELATION, binding: BINDING,
    attachBudget() { attached += 1; assert.fail('failed setup cannot load the clock'); },
    execute() { executions += 1; assert.fail('failed setup is inert'); } });
  assert.deepEqual(result, { started: false, terminalPosted: false, portClosed: true, listenersRetired: true, failed: true });
  assert.equal(attached, 0);
  assert.equal(executions, 0);
  assert.equal(messages, 0);
  assert.equal(getEventListeners(port2, 'message').length, 0);
});

test('matched B handler stays inert through READY and executes at most once after valid START', async (t) => {
  let attached = 0, executions = 0;
  const peer = await directPeer(t, {
    attach(shared) { attached += 1; return adoptStatusOperationBudget({ ...shared, clock: () => shared.t0Ns }); },
    execute({ budget, requestBytes, binding, target }) {
      executions += 1;
      assert.deepEqual(requestBytes, request());
      assert.deepEqual(binding, BINDING);
      assert.deepEqual(target, TARGET);
      return candidate(budget);
    },
  });
  assert.equal(attached, 0);
  assert.equal(executions, 0);
  const terminal = once(peer.port, 'message');
  peer.start();
  const message = (await terminal)[0];
  const result = await peer.done;
  assert.equal(message.type, 'TERMINAL');
  assert.equal(attached, 1);
  assert.equal(executions, 1);
  assert.deepEqual(result, { started: true, terminalPosted: true, portClosed: true, listenersRetired: true, failed: false });
});

test('START cannot supply a path/function or add authority-bearing fields to the fixed bootstrap', async (t) => {
  let attached = 0, executions = 0;
  const peer = await directPeer(t, { attach() { attached += 1; assert.fail('malformed START cannot attach'); },
    execute() { executions += 1; assert.fail('malformed START cannot execute'); } });
  peer.port.postMessage({ type: 'START', ...CORRELATION, requestBytes: request(), ...peer.budget.transfer(),
    imagePath: '/request-selected/image' });
  const result = await peer.done;
  assert.equal(attached, 0);
  assert.equal(executions, 0);
  assert.equal(result.started, false);
  assert.equal(result.terminalPosted, false);
  assert.equal(result.failed, true);
});

test('stopped shared decision at B START fence emits truthful pre-action refusal and never executes', async (t) => {
  let executions = 0;
  const peer = await directPeer(t, { execute() { executions += 1; assert.fail('stopped B cannot act'); } });
  peer.budget.stop('SIGTERM');
  const terminal = once(peer.port, 'message');
  peer.start();
  const message = (await terminal)[0];
  await peer.done;
  assert.equal(executions, 0);
  assert.equal(message.receipt.code, 'SERVICE_ABORTED');
  assert.equal(message.receipt.ambiguous, false);
  assert.deepEqual(message.decision, { state: 'stopped', reason: 'SIGTERM' });
  assert.deepEqual(message.writes, { state: 'confirmed', count: 0 });
  assert.deepEqual(message.commands, { forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: false });
});

test('correlated WAKE observes shared stop during an actor wait without granting another action', async (t) => {
  const started = deferred(), aborted = deferred();
  let adopted, executions = 0;
  const peer = await directPeer(t, { execute: async ({ budget }) => {
    adopted = budget;
    executions += 1;
    budget.signal.addEventListener('abort', () => aborted.resolve(), { once: true });
    started.resolve();
    await aborted.promise;
    return candidate(budget);
  } });
  const terminal = once(peer.port, 'message');
  peer.start();
  await started.promise;
  peer.budget.stop('SIGINT');
  assert.equal(adopted.signal.aborted, false, 'atomic publication alone cannot dispatch B callbacks');
  peer.port.postMessage({ type: 'WAKE', ...CORRELATION });
  await aborted.promise;
  const message = (await terminal)[0];
  await peer.done;
  assert.equal(executions, 1);
  assert.deepEqual(message.decision, { state: 'stopped', reason: 'SIGINT' });
});

test('duplicate START cannot execute twice and keeps B cleanup pending until the existing body settles', async (t) => {
  const started = deferred(), release = deferred(), revoked = deferred();
  let executions = 0;
  const peer = await directPeer(t, { execute: async ({ budget }) => {
    executions += 1;
    budget.signal.addEventListener('abort', () => revoked.resolve(), { once: true });
    started.resolve();
    await release.promise;
    return candidate(budget);
  } });
  let settled = false;
  peer.done.then(() => { settled = true; });
  peer.start();
  await started.promise;
  peer.start();
  await revoked.promise;
  assert.equal(settled, false);
  assert.equal(executions, 1);
  release.resolve();
  const result = await peer.done;
  assert.equal(result.failed, true);
  assert.equal(result.terminalPosted, false);
  assert.equal(executions, 1);
});

test('B port loss revokes work but does not complete a still-owned execution body', async (t) => {
  const started = deferred(), release = deferred(), aborted = deferred();
  const peer = await directPeer(t, { execute: async ({ budget }) => {
    budget.signal.addEventListener('abort', () => aborted.resolve(), { once: true });
    started.resolve();
    await release.promise;
    return candidate(budget);
  } });
  let settled = false;
  peer.done.then(() => { settled = true; });
  peer.start();
  await started.promise;
  peer.port.close();
  await aborted.promise;
  assert.equal(settled, false);
  release.resolve();
  const result = await peer.done;
  assert.equal(result.failed, true);
  assert.equal(result.terminalPosted, false);
  assert.equal(peer.budget.decision().reason, 'PEER_LOSS');
});
