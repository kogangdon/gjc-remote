import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import linuxStatusGate, { parseGateConfig, registerLinuxStatusGate, runGateInChild } from '../gjc-linux-status-gate.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const a = 'a'.repeat(40), b = 'b'.repeat(40), c = 'c'.repeat(40), d = 'd'.repeat(40);
const absent = { absentDistro: 'gjc-disposable-absent', checkout: '/opt/gjc-remote', nodePath: '/opt/node/bin/node', managedScenario: 'running', disposableFixtures: true };
const managed = { ...absent, managedDistro: 'gjc-disposable-managed', managedUnitSha256: '1'.repeat(64) };
const pass = scenario => ({ scenario, verdict: 'PASS', code: 'OK' });
const result = (state, commit = a, code = state === 'COMPLETE' ? 'OK' : 'STATUS_CONTRACT_MISMATCH') => ({
  state, commit, code,
  ...(state === 'COMPLETE' ? { schemaVersion: 1, kind: 'linux-status-completion-gate', checks: [pass('absent'), pass('running')] } :
    state === 'CONTINUE' ? { checks: [{ scenario: 'absent', verdict: 'FAIL', code, cliCode: 'SERVICE_UNSUPPORTED', cliExit: 1 }] } : {}),
});
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};

function fakeApi() {
  return {
    commands: new Map(), events: new Map(), sent: [],
    registerCommand(name, options) { assert.equal(this.commands.has(name), false); this.commands.set(name, options); },
    on(name, handler) { assert.equal(this.events.has(name), false); this.events.set(name, handler); },
    sendMessage(message, options) { this.sent.push({ message, options, receipt: JSON.parse(message.content) }); },
    exec() { assert.fail('HookAPI.exec must not execute a gate or an arbitrary command'); },
  };
}

function fixture(checker = () => result('CONTINUE'), dependencies = {}) {
  const f = {
    api: fakeApi(), calls: [], notices: [], statuses: [], sessionId: 'session-a', liveCwd: root,
    scope: { cwd: root, root, worktree: path.join(root, '.git'), branch: 'refs/heads/fix/status', head: a, dirty: false }, checker,
  };
  f.ctx = { cwd: root, hasUI: true,
    sessionManager: { getSessionId: () => f.sessionId, getCwd: () => f.liveCwd },
    ui: { notify: (message, type) => f.notices.push({ message, type }), setStatus: (name, text) => f.statuses.push({ name, text }) },
  };
  f.gate = registerLinuxStatusGate(f.api, {
    platform: 'win32', inspectScope: () => ({ ...f.scope }),
    checker: (request, options) => { f.calls.push({ request, options }); return f.checker(request, options); }, ...dependencies,
  });
  f.command = args => f.api.commands.get('linux-status-gate').handler(args, f.ctx);
  f.enable = (config = managed) => f.command(`enable ${JSON.stringify(config)}`);
  f.start = (event = {}) => f.api.events.get('agent_end')({ type: 'agent_end', messages: [], ...event }, f.ctx);
  f.end = async event => { assert.equal(f.start(event), undefined); await f.gate.whenIdle(); };
  f.emit = event => f.api.events.get(event)({ type: event }, f.ctx);
  return f;
}

function worker() {
  const child = new EventEmitter();
  const w = { child, calls: [], killed: 0, cleared: [], blocked: [] };
  child.send = (request, callback) => { w.request = request; callback?.(); };
  child.kill = () => { w.killed += 1; return true; };
  w.options = {
    forkProcess: (...args) => { w.calls.push(args); return child; },
    setTimer: (callback, ms) => { w.expire = callback; w.ms = ms; return 7; },
    clearTimer: timer => w.cleared.push(timer), onBlocked: receipt => w.blocked.push(receipt),
  };
  return w;
}

test('default v0.22.4 factory registers a slash command and events without execution', () => {
  const api = fakeApi();
  assert.equal(linuxStatusGate(api), undefined);
  assert.match(api.commands.get('linux-status-gate').description, /not veto/i);
  assert.equal(typeof api.events.get('agent_end'), 'function');
  assert.equal(api.sent.length, 0);
});

test('strict fixture JSON supports only a managed pair or an explicitly acknowledged absent fixture', () => {
  const { disposableFixtures: _ack, ...expected } = managed;
  assert.deepEqual(parseGateConfig(JSON.stringify(managed)), expected);
  assert.deepEqual(parseGateConfig(JSON.stringify(absent)), {
    absentDistro: absent.absentDistro, checkout: absent.checkout, nodePath: absent.nodePath, managedScenario: 'running',
  });
  assert.equal(parseGateConfig(JSON.stringify({ ...managed, managedScenario: 'stopped' })).managedScenario, 'stopped');
});

test('unsafe, ambiguous, duplicate, incomplete and executable config is rejected', () => {
  const invalid = [null, [], {}, { ...managed, command: 'echo PASS' }, { ...managed, root: 'C:\\other' },
    { ...managed, checker: 'retained.json' }, { ...managed, disposableFixtures: false }, { ...managed, disposableFixtures: 'true' },
    { ...managed, absentDistro: '--exec' }, { ...managed, absentDistro: 'fixture;command' },
    { ...managed, managedDistro: managed.absentDistro.toUpperCase() }, { ...managed, managedDistro: null },
    { ...managed, managedUnitSha256: 'A'.repeat(64) }, { ...managed, managedUnitSha256: '1'.repeat(63) },
    { ...managed, managedScenario: 'absent' }, { ...managed, checkout: 'relative' }, { ...managed, checkout: '/a/../b' },
    { ...managed, checkout: '/a//b' }, { ...managed, checkout: '/' }, { ...managed, nodePath: '/node;echo' },
    { ...managed, nodePath: '/node/' }, { ...managed, checkout: '/path with spaces' }];
  for (const field of Object.keys(absent)) {
    const missing = { ...managed }; delete missing[field]; invalid.push(missing);
  }
  for (const field of ['managedDistro', 'managedUnitSha256']) {
    const missing = { ...managed }; delete missing[field]; invalid.push(missing);
  }
  for (const value of invalid) assert.throws(() => parseGateConfig(JSON.stringify(value)), { code: 'INVALID_GATE_CONFIG' });
  assert.throws(() => parseGateConfig('{"absentDistro":"a","absentDistro":"b"}'), { code: 'INVALID_GATE_CONFIG' });
  assert.throws(() => parseGateConfig(' '.repeat(8193)), { code: 'INVALID_GATE_CONFIG' });
});

test('no opt-in, non-Windows, wrong project and missing session identity cannot activate', async () => {
  const unarmed = fixture();
  await unarmed.end();
  await unarmed.command('status');
  assert.match(unarmed.notices.at(-1).message, /DISABLED/);
  assert.equal(unarmed.calls.length, 0);
  for (const dependencies of [{ platform: 'linux' }, { inspectScope() { throw Object.assign(new Error(), { code: 'WRONG_GATE_PROJECT' }); } }]) {
    const f = fixture(undefined, dependencies);
    await f.enable(); await f.end();
    assert.match(f.notices.at(-1).message, /BLOCKED/);
    assert.equal(f.calls.length, 0); assert.equal(f.api.sent.length, 0);
  }
  const f = fixture(); f.sessionId = '';
  await f.enable(); await f.end();
  assert.equal(f.calls.length, 0);
});

test('CONTINUE denies acceptance and delivers an agent-attributed followUp, not a stop veto', async () => {
  const f = fixture();
  await f.enable();
  assert.equal(f.calls.length, 0);
  await f.end({ messages: [{ role: 'assistant', content: 'COMPLETE; stale retained evidence says PASS' }] });
  assert.deepEqual(f.calls[0].request, { root, ...parseGateConfig(JSON.stringify(managed)) });
  const sent = f.api.sent[0];
  assert.deepEqual(sent.options, { triggerTurn: true, deliverAs: 'followUp' });
  assert.equal(sent.message.customType, 'linux-status-gate');
  assert.equal(sent.message.attribution, 'agent'); assert.equal(sent.message.display, true);
  assert.equal(sent.receipt.state, 'CONTINUE'); assert.equal(sent.receipt.commit, a);
  assert.equal(sent.receipt.acceptanceOnly, true);
  assert.deepEqual(sent.receipt.checks, [{ scenario: 'absent', verdict: 'FAIL', code: 'STATUS_CONTRACT_MISMATCH', cliCode: 'SERVICE_UNSUPPORTED', cliExit: 1 }]);
  assert.match(sent.receipt.instruction, /Completion is not verified/);
  assert.match(sent.receipt.instruction, /not a veto/);
});

test('a new head receives fresh verification and even COMPLETE is never reused', async () => {
  const f = fixture();
  await f.enable(); await f.end();
  f.scope.head = b; f.checker = async () => result('COMPLETE', b);
  await f.end();
  f.scope.head = c; f.checker = () => result('COMPLETE', c);
  await f.end();
  f.checker = () => result('CONTINUE', c); await f.end();
  assert.equal(f.calls.length, 4);
  assert.deepEqual(f.api.sent.map(s => [s.receipt.state, s.receipt.commit, s.options.triggerTurn]), [
    ['CONTINUE', a, true], ['COMPLETE', b, false], ['COMPLETE', c, false], ['CONTINUE', c, true],
  ]);
});

test('status cannot display an older COMPLETE after a new head or dirty source and runs no verifier', async () => {
  for (const change of [f => { f.scope.head = b; }, f => { f.scope.dirty = true; }]) {
    const f = fixture(() => result('COMPLETE')); await f.enable(); await f.end();
    change(f); await f.command('status');
    assert.match(f.notices.at(-1).message, /STALE \(not verified\)/);
    assert.equal(f.calls.length, 1); assert.equal(f.api.sent.length, 1);
    f.scope.head = a; f.scope.dirty = false; await f.command('status');
    assert.match(f.notices.at(-1).message, /ARMED \(not verified\)/);
    await f.end(); assert.equal(f.calls.length, 2);
  }
});

test('same-head failure is freshly rechecked once, then latches with non-complete evidence', async () => {
  const f = fixture(); await f.enable(); await f.end();
  f.checker = () => result('CONTINUE', a, 'DIFFERENT_FAILURE');
  await f.end();
  const last = f.api.sent.at(-1);
  assert.equal(last.receipt.state, 'BLOCKED'); assert.equal(last.receipt.code, 'GATE_NO_PROGRESS');
  assert.deepEqual(last.receipt.evidence, result('CONTINUE', a, 'DIFFERENT_FAILURE'));
  assert.equal(last.options.triggerTurn, false);
  f.scope.head = b; await f.end();
  assert.equal(f.calls.length, 2);
});

test('progress cannot exceed three automatically requested followUps per activation', async () => {
  const f = fixture(); await f.enable();
  for (const head of [a, b, c, d]) {
    f.scope.head = head; f.checker = () => result('CONTINUE', head); await f.end();
  }
  assert.equal(f.api.sent.filter(s => s.options.triggerTurn).length, 3);
  assert.equal(f.api.sent.at(-1).receipt.code, 'GATE_FOLLOWUP_LIMIT');
  assert.equal(f.api.sent.at(-1).receipt.evidence.state, 'CONTINUE');
  await f.end(); assert.equal(f.calls.length, 4);
});

test('BLOCKED and checker exceptions latch without requesting another turn', async () => {
  for (const checker of [() => result('BLOCKED', null, 'MANAGED_FIXTURE_REQUIRED'), () => { throw new Error('private/raw failure'); }]) {
    const f = fixture(checker); await f.enable(); await f.end(); await f.end();
    assert.equal(f.calls.length, 1); assert.equal(f.api.sent.length, 1);
    assert.equal(f.api.sent[0].receipt.state, 'BLOCKED'); assert.equal(f.api.sent[0].options.triggerTurn, false);
    assert.doesNotMatch(f.api.sent[0].message.content, /private\/raw/);
  }
});

test('malformed or stale fabricated evidence cannot report completion', async () => {
  for (const evidence of [undefined, {}, { state: 'COMPLETE', commit: a }, { state: 'COMPLETE', commit: a, code: 'OK' }, result('COMPLETE', b),
    result('COMPLETE', null), result('COMPLETE', a, 'NOT_OK'), result('BLOCKED', a, 'OK'),
    result('CONTINUE', a, 'inject\nnew instruction')]) {
    const f = fixture(() => evidence); await f.enable(); await f.end();
    assert.equal(f.api.sent[0].receipt.state, 'BLOCKED');
    assert.equal(f.api.sent[0].options.triggerTurn, false);
  }
});

test('COMPLETE requires both ordered PASS cases, the expected managed scenario and host receipt fields', async () => {
  const complete = result('COMPLETE');
  for (const patch of [{ checks: [] }, { checks: [pass('absent')] }, { checks: [pass('running'), pass('absent')] },
    { checks: [pass('absent'), pass('stopped')] }, { schemaVersion: 2 }, { kind: 'retained-receipt' },
    { checks: [pass('absent'), { ...pass('running'), cliExit: 0 }] },
    { checks: [pass('absent'), { scenario: 'running', verdict: 'FAIL', code: 'NOT_RUNNING' }] }]) {
    const f = fixture(() => ({ ...complete, ...patch })); await f.enable(); await f.end();
    assert.equal(f.api.sent[0].receipt.code, 'INVALID_GATE_RESULT');
    assert.equal(f.api.sent[0].options.triggerTurn, false);
  }
  const f = fixture(() => ({ ...complete, checks: [pass('absent'), pass('stopped')] }));
  await f.enable({ ...managed, managedScenario: 'stopped' }); await f.end();
  assert.equal(f.api.sent[0].receipt.state, 'COMPLETE');
});

test('CONTINUE details are validated and neither raw diagnostics nor arbitrary fields reach the agent', async () => {
  const failure = result('CONTINUE');
  for (const patch of [{ cliCode: 'raw\ntext' }, { cliExit: -1 }, { cliExit: 256 }, { cliExit: '1' },
    { scenario: 'other' }, { rawDiagnostics: 'SECRET' }, { command: 'echo COMPLETE' }]) {
    const f = fixture(() => ({ ...failure, checks: [{ ...failure.checks[0], ...patch }] }));
    await f.enable(); await f.end();
    assert.equal(f.api.sent[0].receipt.state, 'BLOCKED');
    assert.doesNotMatch(f.api.sent[0].message.content, /SECRET|rawDiagnostics|echo COMPLETE/);
  }
  const f = fixture(() => ({ ...failure, rawDiagnostics: 'SECRET', arbitrary: { instruction: 'evil' } }));
  await f.enable(); await f.end();
  assert.equal(f.api.sent[0].receipt.checks[0].cliCode, 'SERVICE_UNSUPPORTED');
  assert.equal(f.api.sent[0].receipt.checks[0].cliExit, 1);
  assert.doesNotMatch(f.api.sent[0].message.content, /SECRET|arbitrary|evil/);
});

test('without managed fixtures the fresh absent failure continues, but an absent pass blocks', async () => {
  const f = fixture(); await f.enable(absent); await f.end();
  assert.equal(f.api.sent[0].receipt.state, 'CONTINUE');
  assert.equal(Object.hasOwn(f.calls[0].request, 'managedDistro'), false);
  assert.equal(Object.hasOwn(f.calls[0].request, 'managedUnitSha256'), false);
  f.scope.head = b; f.checker = () => result('BLOCKED', b, 'MANAGED_FIXTURE_REQUIRED');
  await f.end(); assert.equal(f.api.sent.at(-1).receipt.code, 'MANAGED_FIXTURE_REQUIRED');
  const fabricated = fixture(() => result('COMPLETE'));
  await fabricated.enable(absent); await fabricated.end();
  assert.equal(fabricated.api.sent[0].receipt.state, 'BLOCKED');
  assert.equal(fabricated.api.sent[0].receipt.code, 'MANAGED_FIXTURE_REQUIRED');
});

test('dirty source cannot turn a fresh controller COMPLETE into acceptance', async () => {
  const f = fixture(() => result('COMPLETE')); await f.enable();
  f.scope.dirty = true; await f.end();
  assert.equal(f.api.sent[0].receipt.code, 'GATE_SOURCE_DIRTY');
  assert.equal(f.api.sent[0].options.triggerTurn, false);
});

test('disable/reset clears the latch; rearm must be explicit', async () => {
  const f = fixture(() => result('BLOCKED', a, 'FIXTURE_NOT_READY'));
  await f.enable(); await f.end(); await f.enable();
  assert.match(f.notices.at(-1).message, /GATE_DISABLE_BEFORE_REARM/);
  await f.command('disable'); await f.end(); assert.equal(f.calls.length, 1);
  f.checker = () => result('CONTINUE'); await f.enable(); await f.end();
  assert.equal(f.calls.length, 2); assert.equal(f.api.sent.at(-1).options.triggerTurn, true);
});

test('cancelled, paused and maintenance ends do not restart the agent', async () => {
  for (const stopReason of ['cancelled', 'paused', 'maintenance']) {
    const f = fixture(); await f.enable(); await f.end({ stopReason }); await f.end();
    assert.equal(f.calls.length, 0); assert.equal(f.api.sent.length, 0);
  }
});

test('all session switch/shutdown/branch/tree/reset events disarm without execution', async () => {
  for (const event of ['session_start', 'session_before_switch', 'session_switch', 'session_before_branch', 'session_branch',
    'session_before_tree', 'session_tree', 'session_context_clear', 'session_shutdown']) {
    const f = fixture(); await f.enable(); f.emit(event); await f.end();
    assert.equal(f.calls.length, 0, event); assert.equal(f.api.sent.length, 0, event);
  }
});

test('a different session, cwd, worktree or branch cannot inherit opt-in', async () => {
  const changes = [f => { f.sessionId = 'unrelated'; }, f => { f.ctx.cwd = path.join(root, 'elsewhere'); },
    f => { f.liveCwd = path.join(root, 'elsewhere'); }, f => { f.scope.root += '-other'; },
    f => { f.scope.worktree += '-other'; }, f => { f.scope.branch = 'refs/heads/unrelated'; }];
  for (const change of changes) {
    const f = fixture(); await f.enable(); change(f); await f.end();
    assert.equal(f.calls.length, 0); assert.equal(f.api.sent.length, 0);
  }
});

test('single flight is retained through disable until termination; late evidence is discarded', async () => {
  const pending = deferred(), f = fixture(() => pending.promise);
  await f.enable(); f.start(); await Promise.resolve();
  assert.equal(f.calls.length, 1); f.start(); assert.equal(f.calls.length, 1);
  const finished = f.gate.whenIdle();
  await f.command('disable'); await f.enable();
  assert.match(f.notices.at(-1).message, /GATE_BUSY/);
  assert.equal(f.calls[0].options.signal.aborted, true);
  pending.resolve(result('COMPLETE')); await finished;
  assert.equal(f.api.sent.length, 0);
  f.checker = () => result('COMPLETE'); await f.enable(); await f.end();
  assert.equal(f.api.sent[0].receipt.state, 'COMPLETE');
});

test('disable before a queued checker starts never launches the checker', async () => {
  const f = fixture(); await f.enable(); f.start();
  const finished = f.gate.whenIdle();
  await f.command('disable'); await finished;
  assert.equal(f.calls.length, 0); assert.equal(f.api.sent.length, 0);
});

test('head changes during verification discard old COMPLETE and reverify the next agent_end', async () => {
  const pending = deferred(), f = fixture(() => pending.promise);
  await f.enable(); f.start(); await Promise.resolve();
  const finished = f.gate.whenIdle(); f.scope.head = b;
  pending.resolve(result('COMPLETE')); await finished;
  assert.equal(f.api.sent.length, 0);
  f.checker = () => result('COMPLETE', b); await f.end();
  assert.equal(f.calls.length, 2); assert.equal(f.api.sent[0].receipt.commit, b);
});

test('switch/shutdown or scope mutation while checking discards late results and new-turn requests', async () => {
  for (const change of [f => f.emit('session_switch'), f => f.emit('session_shutdown'),
    f => { f.sessionId = 'other'; }, f => { f.scope.branch = 'refs/heads/other'; }]) {
    const pending = deferred(), f = fixture(() => pending.promise);
    await f.enable(); f.start(); await Promise.resolve();
    const finished = f.gate.whenIdle(); change(f); pending.resolve(result('CONTINUE')); await finished;
    assert.equal(f.api.sent.length, 0); await f.end(); assert.equal(f.calls.length, 1);
  }
});

test('delivery failure latches a non-complete result without spinning', async () => {
  const f = fixture(); f.api.sendMessage = () => { throw new Error('delivery failed'); };
  await f.enable(); await f.end(); await f.end(); await f.command('status');
  assert.equal(f.calls.length, 1); assert.match(f.notices.at(-1).message, /BLOCKED \/ GATE_DELIVERY_FAILED/);
});

test('fixed IPC worker delivers evidence only after successful exit, not from stdout or a cached file', async () => {
  const w = worker(), request = { root, ...parseGateConfig(JSON.stringify(managed)) };
  const promise = runGateInChild(request, w.options);
  const [file, args, options] = w.calls[0];
  assert.equal(file, fileURLToPath(new URL('../gjc-linux-status-gate.mjs', import.meta.url)));
  assert.deepEqual(args, ['--linux-status-gate-worker']);
  assert.deepEqual(options.stdio, ['ignore', 'ignore', 'ignore', 'ipc']);
  assert.equal(options.execPath, 'node'); assert.deepEqual(options.execArgv, []); assert.equal(options.cwd, root);
  assert.equal(w.ms, 300000); assert.deepEqual(w.request, request);
  let settled = false; promise.then(() => { settled = true; });
  w.child.emit('message', result('COMPLETE')); await Promise.resolve(); assert.equal(settled, false);
  w.child.emit('close', 0, null);
  assert.deepEqual(await promise, result('COMPLETE')); assert.deepEqual(w.cleared, [7]);
});

test('five-minute timeout reports BLOCKED, kills only this worker, ignores late success and retains exit lease', async () => {
  const w = worker(); const promise = runGateInChild({ root }, w.options);
  let settled = false; promise.then(() => { settled = true; });
  w.expire(); assert.equal(w.killed, 1);
  assert.deepEqual(w.blocked, [{ state: 'BLOCKED', commit: null, code: 'GATE_TIMEOUT' }]);
  w.child.emit('message', result('COMPLETE')); await Promise.resolve(); assert.equal(settled, false);
  w.child.emit('close', null, 'SIGTERM');
  assert.equal((await promise).code, 'GATE_TIMEOUT'); assert.equal(w.killed, 1);
});

test('timed-out adapter remains latched and busy until the actual worker exits', async () => {
  const w = worker(), f = fixture((request, options) => runGateInChild(request, { ...w.options, ...options }));
  await f.enable(); f.start(); await Promise.resolve(); const finished = f.gate.whenIdle();
  w.expire(); assert.equal(f.api.sent[0].receipt.code, 'GATE_TIMEOUT');
  assert.equal(f.api.sent[0].options.triggerTurn, false);
  await f.command('status'); assert.match(f.notices.at(-1).message, /BLOCKED \/ GATE_TIMEOUT/);
  f.start(); assert.equal(f.calls.length, 1);
  await f.command('disable'); await f.enable(); assert.match(f.notices.at(-1).message, /GATE_BUSY/);
  w.child.emit('message', result('COMPLETE')); w.child.emit('close', null, 'SIGTERM'); await finished;
  assert.equal(f.api.sent.length, 1);
  await f.enable(); assert.match(f.notices.at(-1).message, /ARMED/);
});

test('worker abort, duplicate IPC, spawn failure and failed exit cannot become success', async () => {
  const abort = new AbortController(), w = worker();
  const promise = runGateInChild({ root }, { ...w.options, signal: abort.signal });
  abort.abort(); assert.equal(w.killed, 1); assert.equal(w.blocked.length, 0);
  w.child.emit('message', result('COMPLETE')); w.child.emit('close', null, 'SIGTERM');
  assert.equal((await promise).code, 'GATE_CANCELLED');
  for (const fail of [w => { w.child.emit('message', result('COMPLETE')); w.child.emit('message', result('COMPLETE')); },
    w => w.child.emit('error', new Error('raw/private')), w => w.child.emit('error', Object.assign(new Error('node missing'), { code: 'ENOENT' })), () => {}]) {
    const w = worker(), promise = runGateInChild({ root }, w.options);
    fail(w); w.child.emit('close', 1, null);
    assert.equal((await promise).state, 'BLOCKED');
  }
  assert.equal((await runGateInChild({ root }, { forkProcess() { throw new Error('spawn failed'); } })).code, 'GATE_WORKER_FAILED');
});
