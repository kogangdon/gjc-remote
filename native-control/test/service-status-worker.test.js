import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { buildServiceStatusReceipt, serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalServiceReceipt } from '../src/service-cli.js';
import { createServiceLifecycle } from '../src/service-lifecycle.js';
import { observeLinuxServiceAbsence } from '../src/service-linux-status.js';
import { createServiceStore, createServiceControllerCallsInternal } from '../src/service-store.js';
import { runServiceStatusWorkerInternal } from '../src/service-status-worker.js';

// In-memory W/bridge model proof ONLY: no real NAPI, CLOCK_MONOTONIC, Linux
// fd/exec/reap/close, host qualification, service, or protected-state evidence.
const roles = {
  management: { kind: 'uid', value: 'uid:1000' },
  bot: { kind: 'uid', value: 'uid:1001' },
  recovery: { kind: 'uid', value: 'uid:1002' },
  daemon: { kind: 'uid', value: 'uid:1003' },
  system: { kind: 'uid', value: 'uid:0' },
};
const request = { schemaVersion: 1, target: { component: 'bot' }, roles };
const input = canonicalJsonBytes(request);
const EMPTY = Buffer.alloc(0);
const MAX_ID = (1n << 64n) - 1n;
const COMMAND = ['/usr/bin/systemctl', 'show', 'gjc-remote-bot.service', '--property=LoadState'];
const ABSENCE_PROPERTIES = '--property=LoadState,ActiveState,SubState,MainPID';
const ABSENT_MANAGER = Buffer.from('LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n');

function absentStatus() {
  return {
    ...buildServiceStatusReceipt({
      component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
      serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
      ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
      startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
      supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
    }),
    writes: 0,
  };
}

function commandResult({ fields = {}, stdout = EMPTY, stderr = EMPTY, trailer = EMPTY } = {}) {
  const values = {
    version: 1, kind: 1, stage: 0, errno: 0, code: 0, signal: 0, flags: 1023, adopted: 0,
    outLength: stdout.length, errLength: stderr.length, ...fields,
  };
  const prefix = Buffer.alloc(40);
  Object.values(values).forEach((value, index) => prefix.writeUInt32BE(value, index * 4));
  return Buffer.concat([prefix, stdout, stderr, trailer]);
}

function decodeArgv(bytes) {
  const count = bytes.readUInt32BE(0);
  const args = [];
  let offset = 4;
  for (let index = 0; index < count; ++index) {
    const length = bytes.readUInt32BE(offset);
    offset += 4;
    const argument = bytes.subarray(offset, offset + length);
    assert.equal(argument.length, length);
    assert.ok(argument.every((byte) => byte >= 0x20 && byte <= 0x7e));
    args.push(argument.toString('ascii'));
    offset += length;
  }
  assert.equal(offset, bytes.length, 'no terminators, padding or trailer');
  return args;
}

function modelBridge({ onRequest, onFinish, onClose } = {}) {
  const events = [];
  let finishes = 0;
  let closes = 0;
  return {
    events,
    get finishes() { return finishes; },
    get closes() { return closes; },
    request(type, requestId, payload) {
      assert.ok([1, 2].includes(type));
      assert.equal(typeof requestId, 'bigint');
      assert.ok(requestId >= 1n && requestId <= MAX_ID);
      const prior = events.filter((event) => event.type === 1 || event.type === 2).at(-1);
      assert.equal(requestId, prior ? prior.requestId + 1n : 1n);
      events.push({ type, requestId, payload: Buffer.from(payload) });
      const reply = { requestId, canceled: false, stop: null, payload: type === 1 ? EMPTY : commandResult() };
      return onRequest ? onRequest({ type, requestId, payload, reply }) : reply;
    },
    finish(payload) {
      finishes += 1;
      assert.equal(finishes, 1, 'one terminal attempt, never a replacement');
      events.push({ type: 'finish', payload: Buffer.from(payload) });
      return onFinish ? onFinish(payload) : { protocolSettled: true };
    },
    close() {
      closes += 1;
      assert.equal(closes, 1, 'one explicit close attempt, including on failure');
      events.push({ type: 'close' });
      return onClose ? onClose() : { closeAttempted: true, explicitlyClosed: true, closeErrno: 0 };
    },
  };
}

function run(bridge, lifecycleFactory = () => ({ status: () => absentStatus() }), extra = {}) {
  return runServiceStatusWorkerInternal({ bridge, argv: ['status'], input, architecture: 'x64', lifecycleFactory, ...extra });
}

function storeNative(open, close = () => {}) {
  // Only the two expected model primitives are implemented. Any additional
  // authority use is an immediate test failure, not a success fallback.
  const native = Object.fromEntries([
    'open_service_directory', 'acquire_service_lock', 'read_service_file',
    'publish_service_file_atomic', 'remove_service_object_exact', 'list_service_directory',
    'publish_service_directory_no_replace', 'begin_service_artifact_write',
    'write_service_artifact_chunk', 'finish_service_artifact_write', 'open_service_artifact_reader',
    'read_service_artifact_chunk', 'remove_service_artifact_file_exact', 'seal_service_directory',
    'open_service_artifact_source', 'plan_service_artifact_location', 'resolve_service_artifact_location',
  ].map((name) => [name, () => assert.fail(`unexpected native model call ${name}`)]));
  return { ...native, open_service_root: open, close_service_handle: close };
}

function actualAbsentLifecycle(context, open, close) {
  const native = storeNative(open, close);
  const store = createServiceStore({
    native, roles: context.request.roles, target: context.request.target,
    platform: context.platform, architecture: context.architecture,
  });
  return createServiceLifecycle({
    native, store, platform: context.platform, architecture: context.architecture, clock: () => 1,
    observeLinuxAbsence: (binding) => observeLinuxServiceAbsence({ ...binding, invoke: context.options.invoke }),
    createServiceController: () => assert.fail('absent status cannot construct any Linux service controller'),
  });
}

test('model: validated status enters factory only after INITIAL and CONSTRUCT and finishes canonical bytes', async () => {
  const bridge = modelBridge();
  let called = 0;
  const outcome = await run(bridge, function (context, checkConstruction) {
    called += 1;
    assert.equal(arguments.length, 2);
    assert.equal(bridge.events.length, 2);
    assert.deepEqual(JSON.parse(bridge.events[0].payload), { operation: 'status', phase: 'INITIAL' });
    assert.deepEqual(JSON.parse(bridge.events[1].payload), { operation: 'status', phase: 'CONSTRUCT' });
    assert.equal(typeof checkConstruction, 'function');
    assert.equal(checkConstruction.length, 0);
    assert.equal(context.platform, 'linux');
    assert.equal(context.architecture, 'x64');
    assert.equal(context.operation, 'status');
    assert.deepEqual(context.request, request);
    assert.deepEqual(Object.keys(context.options), ['invoke']);
    assert.equal(typeof context.options.invoke, 'function');
    return { status: () => absentStatus() };
  });
  assert.equal(called, 1);
  assert.equal(outcome.ok, true);
  assert.equal(outcome.receipt.status, 'ok');
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.protocolSettled, true);
  assert.deepEqual(outcome.bridgeClose, { attempted: true, explicitlyClosed: true, closeErrno: 0 });
  assert.equal(outcome.failure, null);
  assert.deepEqual(bridge.events.at(-2).payload, canonicalServiceReceipt(outcome.receipt));
  assert.deepEqual(bridge.events.map((event) => event.type), [1, 1, 'finish', 'close']);
});

for (const component of ['bot', 'daemon']) {
  for (const architecture of ['x64', 'arm64']) {
    test(`model with real CLI/lifecycle/store: absent ${component} ${architecture} queries only its exact target twice`, async () => {
      const target = component === 'bot' ? { component } : { component, hostId: 'Private Host/Identity' };
      const serviceKey = serviceKeyForTarget(target);
      const unit = component === 'bot' ? 'gjc-remote-bot.service' : `gjc-remote-daemon@${serviceKey}.service`;
      const expected = ['/usr/bin/systemctl', 'show', unit, ABSENCE_PROPERTIES];
      const bridge = modelBridge({ onRequest({ type, payload, reply }) {
        if (type === 1) return reply;
        assert.deepEqual(decodeArgv(payload), expected);
        return { ...reply, payload: commandResult({ stdout: ABSENT_MANAGER }) };
      } });
      let opened = 0;
      const outcome = await run(bridge, (context) => actualAbsentLifecycle(context, (kind, access) => {
        opened += 1;
        assert.deepEqual([kind, access], ['control', 'read-existing']);
        return null;
      }), { input: canonicalJsonBytes({ ...request, target }), architecture });
      assert.equal(opened, 1);
      assert.equal(outcome.ok, true);
      assert.equal(outcome.receipt.receipt.ownership, 'absent');
      assert.equal(outcome.receipt.receipt.service, 'missing');
      assert.equal(outcome.receipt.receipt.serviceKey, serviceKey);
      assert.equal(outcome.receipt.receipt.architecture, architecture);
      assert.equal(outcome.receipt.writes, 0);
      assert.deepEqual(bridge.events.filter((event) => event.type === 1).map((event) => JSON.parse(event.payload)), [
        { operation: 'status', phase: 'INITIAL' },
        { operation: 'status', phase: 'CONSTRUCT' },
        { operation: 'open_service_root', phase: 'BEFORE' },
        { operation: 'open_service_root', phase: 'AFTER' },
      ]);
      assert.deepEqual(bridge.events.filter((event) => event.type === 2).map((event) => decodeArgv(event.payload)), [expected, expected]);
      assert.deepEqual(bridge.events.at(-2).payload, canonicalServiceReceipt(outcome.receipt));
      assert.equal(bridge.finishes, 1);
      assert.equal(bridge.closes, 1);
    });
  }
}

for (const [name, payload, code] of [
  ['foreign stopped unit', commandResult({ stdout: Buffer.from('LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n') }), 'SERVICE_PENDING'],
  ['active unit', commandResult({ stdout: Buffer.from('LoadState=not-found\nActiveState=active\nSubState=running\nMainPID=71\n') }), 'SERVICE_PENDING'],
  ['unknown manager state', commandResult({ stdout: Buffer.from('LoadState=future-state\nActiveState=inactive\nSubState=dead\nMainPID=0\n') }), 'SERVICE_PENDING'],
  ['contradictory pid', commandResult({ stdout: Buffer.from('LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=71\n') }), 'SERVICE_PENDING'],
  ['partial properties', commandResult({ stdout: Buffer.from('LoadState=not-found\nActiveState=inactive\nSubState=dead\n') }), 'SERVICE_IO_FAILED'],
  ['extra property', commandResult({ stdout: Buffer.concat([ABSENT_MANAGER, Buffer.from('UnknownState=missing\n')]) }), 'SERVICE_IO_FAILED'],
  ['empty properties', commandResult(), 'SERVICE_IO_FAILED'],
  ['not-found exit without properties', commandResult({ fields: { code: 4 } }), 'SERVICE_IO_FAILED'],
  ['nonzero exit with properties', commandResult({ fields: { code: 4 }, stdout: ABSENT_MANAGER }), 'SERVICE_IO_FAILED'],
]) {
  for (const failedObservation of [1, 2]) {
    test(`model with real absence observer: ${name} on observation ${failedObservation} never becomes missing`, async () => {
      let commands = 0;
      const expected = ['/usr/bin/systemctl', 'show', 'gjc-remote-bot.service', ABSENCE_PROPERTIES];
      const bridge = modelBridge({ onRequest({ type, payload: argv, reply }) {
        if (type === 1) return reply;
        commands += 1;
        assert.deepEqual(decodeArgv(argv), expected);
        return { ...reply, payload: commands === failedObservation ? payload : commandResult({ stdout: ABSENT_MANAGER }) };
      } });
      const outcome = await run(bridge, (context) => actualAbsentLifecycle(context, () => null));
      assert.equal(outcome.ok, false);
      assert.equal(outcome.receipt.status, 'refused');
      assert.equal(outcome.receipt.code, code);
      assert.equal(outcome.receipt.writes, 0);
      assert.equal(outcome.receipt.ambiguous, false);
      assert.equal(commands, failedObservation);
      assert.equal(outcome.computationSettled, true);
      assert.equal(outcome.protocolSettled, true);
      assert.equal(outcome.bridgeClose.explicitlyClosed, true);
      assert.deepEqual(bridge.events.at(-2).payload, canonicalServiceReceipt(outcome.receipt));
      assert.equal(bridge.finishes, 1);
      assert.equal(bridge.closes, 1);
    });
  }
}

test('model with real absence observer: STOP on the second manager observation cannot reuse the first absence', async () => {
  let commands = 0;
  const bridge = modelBridge({ onRequest({ type, reply }) {
    if (type === 1) return reply;
    commands += 1;
    return { ...reply, stop: commands === 2 ? Buffer.from('DEADLINE') : null, payload: commandResult({ stdout: ABSENT_MANAGER }) };
  } });
  const outcome = await run(bridge, (context) => actualAbsentLifecycle(context, () => null));
  assert.equal(commands, 2);
  assert.equal(outcome.ok, false);
  assert.equal(outcome.receipt.status, 'refused');
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.deepEqual(outcome.failure, { phase: 'invoke', code: 'SERVICE_ABORTED' });
  assert.equal(outcome.protocolSettled, true);
  assert.equal(outcome.bridgeClose.explicitlyClosed, true);
  assert.equal(bridge.finishes, 1);
  assert.equal(bridge.closes, 1);
});

for (const argv of [['install'], ['update'], ['rollback'], ['uninstall'], ['recover'], ['shell'], [], ['status', '--json']]) {
  test(`model: ${JSON.stringify(argv)} is refused before dependency getters or forward CHECK`, async () => {
    const bridge = modelBridge();
    const options = { bridge, argv };
    for (const key of ['input', 'architecture', 'lifecycleFactory']) {
      Object.defineProperty(options, key, { get() { assert.fail(`nonstatus read ${key}`); } });
    }
    const outcome = await runServiceStatusWorkerInternal(options);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt.code, 'SERVICE_INVALID');
    assert.equal(outcome.protocolSettled, true);
    assert.deepEqual(bridge.events.map((event) => event.type), ['finish', 'close']);
  });
}

for (const badInput of [Buffer.from('{}'), Buffer.from('not-json'), canonicalJsonBytes({ ...request, extra: true })]) {
  test(`model: malformed status request (${badInput.length} bytes) cannot construct authority`, async () => {
    const bridge = modelBridge();
    const outcome = await run(bridge, () => assert.fail('invalid request factory'), { input: badInput });
    assert.equal(outcome.receipt.code, 'SERVICE_INVALID');
    assert.deepEqual(bridge.events.map((event) => event.type), ['finish', 'close']);
  });
}

test('model: invalid architecture is rejected before CHECK', async () => {
  const bridge = modelBridge();
  const outcome = await run(bridge, () => assert.fail('invalid architecture factory'), { architecture: 'ia32' });
  assert.equal(outcome.receipt.code, 'SERVICE_INVALID');
  assert.deepEqual(bridge.events.map((event) => event.type), ['finish', 'close']);
});

for (const canceled of [false, true]) {
  test(`model: initial ${canceled ? 'canceled' : 'STOP'} prevents even the factory getter`, async () => {
    const bridge = modelBridge({ onRequest: ({ reply }) => ({ ...reply, canceled, stop: Buffer.from('SIGINT') }) });
    const options = { bridge, argv: ['status'], input, architecture: 'x64' };
    Object.defineProperty(options, 'lifecycleFactory', { get() { assert.fail('factory getter after STOP'); } });
    const outcome = await runServiceStatusWorkerInternal(options);
    assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
    assert.equal(outcome.failure.code, 'SERVICE_ABORTED');
    assert.equal(outcome.protocolSettled, true, 'protocol settlement is not successful computation');
    assert.equal(outcome.ok, false);
    assert.doesNotMatch(JSON.stringify(outcome), /private STOP bytes/);
  });
}

for (const factory of [undefined, null, false, 0, 'factory', {}, Promise.resolve({})]) {
  test(`model: absent or invalid factory ${String(factory)} refuses without a pathname fallback`, async () => {
    const bridge = modelBridge();
    const options = { bridge, argv: ['status'], input, architecture: 'x64' };
    if (factory !== undefined) options.lifecycleFactory = factory;
    const outcome = await runServiceStatusWorkerInternal(options);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.receipt.code, 'SERVICE_INVALID');
    assert.equal(outcome.receipt.writes, 0);
    assert.equal(outcome.receipt.ambiguous, false);
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.protocolSettled, true);
    assert.deepEqual(outcome.bridgeClose, { attempted: true, explicitlyClosed: true, closeErrno: 0 });
    assert.deepEqual(bridge.events.map((event) => event.type), [1, 'finish', 'close']);
    assert.deepEqual(JSON.parse(bridge.events[0].payload), { operation: 'status', phase: 'INITIAL' });
  });
}

test('model: factory dependency is accessed only after INITIAL and before CONSTRUCT', async () => {
  const bridge = modelBridge();
  const options = { bridge, argv: ['status'], input, architecture: 'x64' };
  let accesses = 0;
  Object.defineProperty(options, 'lifecycleFactory', { get() {
    accesses += 1;
    assert.deepEqual(bridge.events.map((event) => JSON.parse(event.payload)), [
      { operation: 'status', phase: 'INITIAL' },
    ]);
    return () => ({ status: () => absentStatus() });
  } });
  const outcome = await runServiceStatusWorkerInternal(options);
  assert.equal(outcome.ok, true);
  assert.equal(accesses, 1);
  assert.deepEqual(bridge.events.map((event) => event.type), [1, 1, 'finish', 'close']);
});

for (const canceled of [false, true]) {
  test(`model: CONSTRUCT ${canceled ? 'canceled' : 'STOP'} prevents the actual factory invocation`, async () => {
    const bridge = modelBridge({ onRequest({ payload, reply }) {
      return JSON.parse(payload).phase === 'CONSTRUCT'
        ? { ...reply, canceled, stop: canceled ? null : Buffer.from('CALLER_ABORT') } : reply;
    } });
    const outcome = await run(bridge, () => assert.fail('denied construction cannot call factory'));
    assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
    assert.equal(outcome.receipt.writes, 0);
    assert.equal(outcome.receipt.ambiguous, false);
    assert.deepEqual(outcome.failure, { phase: 'checkpoint', code: 'SERVICE_ABORTED' });
    assert.deepEqual(bridge.events.map((event) => event.type), [1, 1, 'finish', 'close']);
    assert.equal(bridge.finishes, 1);
    assert.equal(bridge.closes, 1);
    assert.doesNotMatch(JSON.stringify(outcome), /private construction STOP/);
  });
}

test('model: supplied no-argument construction rechecks share the CHECK/INVOKE counter synchronously', async () => {
  const bridge = modelBridge();
  const outcome = await run(bridge, (context, checkConstruction) => {
    assert.equal(checkConstruction.length, 0);
    assert.equal(checkConstruction(), true);
    assert.deepEqual(JSON.parse(bridge.events.at(-1).payload), { operation: 'status', phase: 'CONSTRUCT' });
    context.options.invoke(COMMAND);
    assert.equal(checkConstruction(), true);
    return { status: () => absentStatus() };
  });
  assert.equal(outcome.ok, true);
  const requests = bridge.events.filter((event) => typeof event.type === 'number');
  assert.deepEqual(requests.map((event) => event.type), [1, 1, 1, 2, 1]);
  assert.deepEqual(requests.map((event) => event.requestId), [1n, 2n, 3n, 4n, 5n]);
  assert.deepEqual(requests.filter((event) => event.type === 1).map((event) => JSON.parse(event.payload)), [
    { operation: 'status', phase: 'INITIAL' },
    ...Array(3).fill({ operation: 'status', phase: 'CONSTRUCT' }),
  ]);
});

test('model: STOP on post-load construction recheck remains primary and latches without another request', async () => {
  const history = [];
  const bridge = modelBridge({ onRequest({ requestId, reply }) {
    return requestId === 3n ? { ...reply, stop: Buffer.from('SIGTERM') } : reply;
  } });
  let primary;
  const outcome = await run(bridge, (context, checkConstruction) => {
    history.push('model-load-complete');
    try { checkConstruction(); }
    catch (error) {
      primary = error;
      assert.equal(error.code, 'SERVICE_ABORTED');
      assert.equal(error.writes, 0);
      assert.equal(error.ambiguous, false);
      assert.throws(() => checkConstruction(), (latched) => latched === primary);
      assert.throws(() => context.options.invoke(COMMAND), (latched) => latched === primary);
      throw error;
    }
    assert.fail('post-recheck authority construction is denied');
  });
  assert.deepEqual(history, ['model-load-complete']);
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(outcome.receipt.ambiguous, false);
  assert.deepEqual(outcome.failure, { phase: 'checkpoint', code: 'SERVICE_ABORTED' });
  assert.deepEqual(bridge.events.map((event) => event.type), [1, 1, 1, 'finish', 'close']);
  assert.equal(bridge.finishes, 1);
  assert.equal(bridge.closes, 1);
  assert.doesNotMatch(JSON.stringify(outcome), /private recheck STOP/);
});

for (const boundary of ['BEFORE', 'AFTER']) {
  test(`model with real store ledger: STOP ${boundary} root acquisition blocks work but permits cleanup`, async () => {
    const history = [];
    const handle = Object.freeze({ privateNativeHandle: 'not serializable authority' });
    const bridge = modelBridge({
      onRequest({ payload, reply }) {
        const metadata = JSON.parse(payload);
        if (metadata.operation === 'open_service_root' && metadata.phase === boundary) {
          return { ...reply, stop: Buffer.from('H_SIGNAL') };
        }
        return reply;
      },
      onFinish() {
        assert.deepEqual(history, boundary === 'AFTER' ? ['acquire', 'close'] : []);
        return { protocolSettled: true };
      },
    });
    const outcome = await run(bridge, (context) => actualAbsentLifecycle(context, () => {
      history.push('acquire');
      // AFTER stops before this deliberately incomplete root binding can be
      // validated: the actual Calls ledger, not the caller, owns this handle.
      return { handle, writes: 0 };
    }, (owned) => {
      assert.equal(owned, handle);
      history.push('close');
    }));
    assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
    assert.equal(outcome.receipt.ambiguous, false);
    assert.equal(outcome.ok, false);
    assert.deepEqual(history, boundary === 'AFTER' ? ['acquire', 'close'] : []);
    assert.equal(bridge.closes, 1);
    assert.doesNotMatch(JSON.stringify(outcome), /privateNativeHandle|not serializable/);
  });
}

test('model: asynchronous lifecycle cleanup settles before finish and bridge close', async () => {
  const history = [];
  const bridge = modelBridge({ onFinish() {
    assert.deepEqual(history, ['status', 'cleanup']);
    return { protocolSettled: true };
  } });
  const outcome = await run(bridge, () => ({ async status() {
    try { history.push('status'); return absentStatus(); }
    finally { await Promise.resolve(); history.push('cleanup'); }
  } }));
  assert.equal(outcome.ok, true);
});

test('model with real store ledger: STOP retains an uncertain native-handle close separately from bridge close', async () => {
  let closes = 0;
  const bridge = modelBridge({ onRequest({ payload, reply }) {
    const metadata = JSON.parse(payload);
    return metadata.operation === 'open_service_root' && metadata.phase === 'AFTER'
      ? { ...reply, stop: Buffer.from('DEADLINE') } : reply;
  } });
  const outcome = await run(bridge, (context) => actualAbsentLifecycle(context,
    () => ({ handle: {}, writes: 0 }),
    () => {
      closes += 1;
      throw Object.assign(new Error('private native close failure'), { code: 'SERVICE_IO_FAILED', writes: 0 });
    }));
  assert.equal(closes, 1, 'a consumed uncertain native close is not retried');
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.equal(outcome.receipt.ambiguous, true);
  assert.equal(outcome.bridgeClose.explicitlyClosed, true, 'bridge close does not prove store handle closure');
  assert.equal(outcome.ok, false);
  assert.doesNotMatch(JSON.stringify(outcome), /private native close failure/);
});

for (const [fields, expected] of [
  [{ code: 0 }, 0], [{ code: 7, adopted: 3 }, 7], [{ code: 255 }, 255],
  [{ kind: 2, code: 0xffffffff, signal: 10 }, 138],
  [{ kind: 2, code: 0xffffffff, signal: 64 }, 192],
]) {
  test(`model: synchronous INVOKE decodes settled H exit ${expected} into exact Linux service controller shape`, async () => {
    const bridge = modelBridge({ onRequest({ type, payload, reply }) {
      if (type === 1) return reply;
      assert.deepEqual(decodeArgv(payload), COMMAND);
      return { ...reply, payload: commandResult({ fields, stdout: Buffer.from('out\n'), stderr: Buffer.from('err\n') }) };
    } });
    const outcome = await run(bridge, ({ options }) => {
      const command = options.invoke(COMMAND);
      assert.deepEqual(command, { code: expected, stdout: 'out\n', stderr: 'err\n', writes: 0 });
      assert.equal(typeof command?.then, 'undefined');
      return { status: () => absentStatus() };
    });
    assert.equal(outcome.ok, true);
    assert.deepEqual(bridge.events.filter((event) => typeof event.type === 'number').map((event) => event.type), [1, 1, 2]);
  });
}

const malformedResults = [
  EMPTY, Buffer.alloc(39), commandResult({ fields: { version: 2 } }),
  ...Array.from({ length: 10 }, (_, bit) => commandResult({ fields: { flags: 1023 ^ (1 << bit) } })),
  commandResult({ fields: { flags: 2047 } }),
  commandResult({ fields: { stage: 12 } }), commandResult({ fields: { errno: 5 } }),
  commandResult({ fields: { kind: 3, code: 0xffffffff } }), commandResult({ fields: { kind: 4 } }),
  commandResult({ fields: { code: 256 } }), commandResult({ fields: { signal: 1 } }),
  commandResult({ fields: { kind: 2, code: 0, signal: 10 } }),
  commandResult({ fields: { kind: 2, code: 0xffffffff, signal: 0 } }),
  commandResult({ fields: { kind: 2, code: 0xffffffff, signal: 65 } }),
  commandResult({ fields: { outLength: 1 } }), commandResult({ fields: { errLength: 0xffffffff } }),
  commandResult({ trailer: Buffer.from('x') }), commandResult({ stdout: Buffer.alloc(65537) }),
  commandResult({ stdout: Buffer.alloc(65536, 0xff) }),
];
for (const [index, payload] of malformedResults.entries()) {
  test(`model: malformed or uncertain H result ${index} never becomes a successful command`, async () => {
    const bridge = modelBridge({ onRequest: ({ type, reply }) => type === 1 ? reply : { ...reply, payload } });
    const outcome = await run(bridge, ({ options }) => {
      options.invoke(COMMAND);
      assert.fail('uncertain command cannot return');
    });
    assert.equal(outcome.ok, false);
    assert.equal(outcome.failure.phase, 'invoke');
    assert.equal(outcome.failure.code, 'SERVICE_IO_FAILED');
    assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
    assert.equal(outcome.receipt.ambiguous, true);
    assert.equal(bridge.finishes, 1);
    assert.equal(bridge.closes, 1);
  });
}

for (const argv of [[], ['x\0y'], ['é'], ['x'.repeat(4097)], Array(65).fill('a'), Array(64).fill('x'.repeat(4096))]) {
  test(`model: invalid H argv (${argv.length} entries) never reaches INVOKE`, async () => {
    const bridge = modelBridge();
    let observed;
    const outcome = await run(bridge, ({ options }) => {
      try { options.invoke(argv); }
      catch (error) { observed = error; throw error; }
      return { status: () => absentStatus() };
    });
    assert.equal(observed?.code, 'SERVICE_INVALID');
    assert.equal(outcome.receipt.code, 'SERVICE_INVALID');
    assert.equal(bridge.events.some((event) => event.type === 2), false);
  });
}

test('model: exact 64KiB stdout/stderr cap and argv element cap are accepted', async () => {
  const args = ['/usr/bin/systemctl', 'x'.repeat(4096), ''];
  const bridge = modelBridge({ onRequest({ type, payload, reply }) {
    if (type === 1) return reply;
    assert.deepEqual(decodeArgv(payload), args);
    return { ...reply, payload: commandResult({ stdout: Buffer.alloc(65536, 0x61), stderr: Buffer.alloc(65536, 0x62) }) };
  } });
  const outcome = await run(bridge, ({ options }) => {
    const result = options.invoke(args);
    assert.equal(result.stdout.length, 65536);
    assert.equal(result.stderr.length, 65536);
    return { status: () => absentStatus() };
  });
  assert.equal(outcome.ok, true);
});

const invalidUtf8 = [
  ['isolated continuation 80', Buffer.from([0x80])],
  ['isolated continuation 81', Buffer.from([0x81])],
  ['invalid leading byte', Buffer.from([0xff])],
  ['truncated two-byte sequence', Buffer.from([0xc2])],
  ['truncated three-byte sequence', Buffer.from([0xe2, 0x82])],
  ['truncated four-byte sequence', Buffer.from([0xf0, 0x90, 0x80])],
  ['overlong encoding', Buffer.from([0xc0, 0xaf])],
  ['encoded high surrogate', Buffer.from([0xed, 0xa0, 0x80])],
  ['encoded low surrogate', Buffer.from([0xed, 0xbf, 0xbf])],
  ['out-of-range codepoint', Buffer.from([0xf4, 0x90, 0x80, 0x80])],
  ['truncated at byte cap', Buffer.concat([Buffer.alloc(65535, 0x61), Buffer.from([0xe2])])],
];
for (const stream of ['stdout', 'stderr']) {
  for (const [name, bytes] of invalidUtf8) {
    test(`model: ${stream} ${name} refuses without UTF-8 replacement`, async () => {
      const bridge = modelBridge({ onRequest: ({ type, reply }) => type === 1 ? reply
        : { ...reply, payload: commandResult({ [stream]: bytes }) } });
      let observed;
      const outcome = await run(bridge, ({ options }) => {
        try { options.invoke(COMMAND); }
        catch (error) { observed = error; throw error; }
        return { status: () => absentStatus() };
      });
      assert.equal(observed?.code, 'SERVICE_IO_FAILED');
      assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
      assert.equal(outcome.receipt.ambiguous, true);
      assert.deepEqual(outcome.failure, { phase: 'invoke', code: 'SERVICE_IO_FAILED' });
      assert.equal(outcome.ok, false);
      assert.equal(bridge.finishes, 1);
      assert.equal(bridge.closes, 1);
    });
  }
}

for (const [name, text] of [
  ['mixed multibyte', 'é한𐀀'],
  ['literal replacement character', '�'],
  ['leading BOM', String.fromCodePoint(0xfeff) + 'LoadState=loaded\n'],
  ['two-byte boundary', 'é'.repeat(32768)],
  ['three-byte boundary', '한'.repeat(21845) + 'a'],
  ['four-byte boundary', '𐀀'.repeat(16384)],
]) {
  test(`model: valid UTF-8 ${name} preserves exact stdout/stderr bytes`, async () => {
    const bytes = Buffer.from(text, 'utf8');
    assert.ok(bytes.length <= 65536);
    const bridge = modelBridge({ onRequest: ({ type, reply }) => type === 1 ? reply
      : { ...reply, payload: commandResult({ stdout: bytes, stderr: bytes }) } });
    let result;
    const outcome = await run(bridge, ({ options }) => {
      result = options.invoke(COMMAND);
      return { status: () => absentStatus() };
    });
    assert.equal(outcome.ok, true);
    for (const stream of ['stdout', 'stderr']) {
      assert.equal(result[stream], text);
      assert.deepEqual(Buffer.from(result[stream], 'utf8'), bytes);
    }
  });
}

test('model: STOP with a fully settled-looking INVOKE payload still aborts and cannot fake bridge close', async () => {
  const bridge = modelBridge({
    onRequest: ({ type, reply }) => type === 1 ? reply : { ...reply, stop: Buffer.from('H_SIGNAL'), payload: commandResult() },
    onClose() { throw Object.assign(new Error('secret native path'), { code: 'SERVICE_STATUS_PROTOCOL_IO_CLOSE', errno: 9 }); },
  });
  const outcome = await run(bridge, ({ options }) => {
    options.invoke(COMMAND);
    assert.fail('stopped command cannot return');
  });
  assert.equal(outcome.receipt.code, 'SERVICE_ABORTED');
  assert.deepEqual(outcome.failure, { phase: 'invoke', code: 'SERVICE_ABORTED' });
  assert.equal(outcome.protocolSettled, true);
  assert.deepEqual(outcome.bridgeClose, { attempted: true, explicitlyClosed: false, closeErrno: 9 });
  assert.equal(outcome.ok, false);
  assert.doesNotMatch(JSON.stringify(outcome), /secret native path/);
});

for (const [reason, code] of [
  ['OUTPUT_LIMIT', 'SERVICE_OUTPUT_LIMIT'], ['CLOCK_FAILED', 'SERVICE_IO_FAILED'],
  ['PEER_LOSS', 'SERVICE_IO_FAILED'], ['PROTOCOL', 'SERVICE_IO_FAILED'], ['private unknown', 'SERVICE_IO_FAILED'],
]) {
  test(`an operational STOP ${reason} is not an orderly caller cancellation`, async () => {
    const bridge = modelBridge({ onRequest: ({ type, reply }) => type === 1 ? reply :
      { ...reply, stop: Buffer.from(reason), payload: commandResult() } });
    const result = await run(bridge, ({ options }) => { options.invoke(COMMAND); });
    assert.equal(result.receipt.code, code);
    assert.equal(result.receipt.status, 'refused');
    assert.equal(result.receipt.writes, 0);
    assert.equal(bridge.closes, 1);
  });
}

test('model: canceled INVOKE without STOP aborts, latches, and cannot issue another command', async () => {
  const bridge = modelBridge({ onRequest: ({ type, reply }) => type === 1 ? reply : { ...reply, canceled: true } });
  const outcome = await run(bridge, ({ options }) => {
    assert.throws(() => options.invoke(COMMAND), { code: 'SERVICE_ABORTED' });
    assert.throws(() => options.invoke(COMMAND), { code: 'SERVICE_ABORTED' });
    return { status: () => { throw Object.assign(new Error('aborted'), { code: 'SERVICE_ABORTED', writes: 0 }); } };
  });
  assert.equal(outcome.failure.code, 'SERVICE_ABORTED');
  assert.equal(bridge.events.filter((event) => event.type === 2).length, 1);
});

test('model with real Calls: all CHECK and INVOKE IDs share one strictly increasing bigint sequence', async () => {
  const bridge = modelBridge();
  const outcome = await run(bridge, ({ options }) => {
    const calls = createServiceControllerCallsInternal({ read_linux_service_object: () => ({ writes: 0 }) }, {});
    return { status() {
      for (let index = 0; index < 130; ++index) calls.invoke('read_linux_service_object');
      options.invoke(COMMAND);
      calls.invoke('read_linux_service_object');
      return absentStatus();
    } };
  });
  assert.equal(outcome.ok, true);
  const requests = bridge.events.filter((event) => typeof event.type === 'number');
  assert.equal(requests.length, 265);
  requests.forEach((event, index) => assert.equal(event.requestId, BigInt(index + 1)));
});

for (const replacement of [0n, MAX_ID, MAX_ID + 1n, 1, '1', null]) {
  test(`model: uncorrelated requestId ${String(replacement)} cannot jump, replay or wrap the W sequence`, async () => {
    const bridge = modelBridge({ onRequest: ({ reply }) => ({ ...reply, requestId: replacement }) });
    const outcome = await run(bridge, () => assert.fail('bad correlation factory'));
    assert.equal(outcome.failure.phase, 'checkpoint');
    assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
    assert.equal(bridge.events.filter((event) => event.type === 1).length, 1);
    assert.equal(bridge.closes, 1);
  });
}

for (const reply of [Promise.resolve({}), { requestId: 1n, canceled: false, stop: null, payload: 'not bytes' },
  { requestId: 1n, canceled: false, stop: null, payload: Buffer.alloc(262145) }]) {
  test('model: asynchronous or malformed bridge reply fails closed', async () => {
    const bridge = modelBridge({ onRequest: () => reply });
    const outcome = await run(bridge, () => assert.fail('malformed reply factory'));
    assert.equal(outcome.receipt.code, 'SERVICE_IO_FAILED');
    assert.equal(outcome.ok, false);
    assert.equal(bridge.closes, 1);
  });
}

test('model: bridge request exceptions are sanitized and close is still attempted exactly once', async () => {
  const secret = Object.assign(new Error('/protected/secret'), { code: 'SERVICE_STATUS_PROTOCOL_PREMATURE_EOF', handle: {} });
  const bridge = modelBridge({ onRequest() { throw secret; } });
  const outcome = await run(bridge, () => assert.fail('failed CHECK factory'));
  assert.equal(outcome.failure.code, secret.code);
  assert.equal(outcome.receipt.code, secret.code);
  assert.equal(bridge.closes, 1);
  assert.doesNotMatch(JSON.stringify(outcome), /protected|handle/);
});

for (const finishFailure of ['throw', 'unsettled', 'async']) {
  test(`model: finish ${finishFailure} preserves successful computation but never claims protocol success`, async () => {
    const bridge = modelBridge({ onFinish() {
      if (finishFailure === 'throw') throw new Error('private finish details');
      if (finishFailure === 'async') return Promise.resolve({ protocolSettled: true });
      return { protocolSettled: false };
    } });
    const outcome = await run(bridge);
    assert.equal(outcome.receipt.status, 'ok');
    assert.equal(outcome.computationSettled, true);
    assert.equal(outcome.protocolSettled, false);
    assert.equal(outcome.bridgeClose.explicitlyClosed, true);
    assert.equal(outcome.failure.phase, 'finish');
    assert.equal(outcome.ok, false);
    assert.equal(bridge.finishes, 1);
    assert.equal(bridge.closes, 1);
    assert.doesNotMatch(JSON.stringify(outcome), /private finish details/);
  });
}

for (const closeFailure of ['throw', 'unconfirmed', 'async']) {
  test(`model: close ${closeFailure} cannot masquerade as successful delivery or erase the receipt`, async () => {
    const bridge = modelBridge({ onClose() {
      if (closeFailure === 'throw') throw Object.assign(new Error('private close details'), { errno: 5 });
      if (closeFailure === 'async') return Promise.resolve({ closeAttempted: true, explicitlyClosed: true, closeErrno: 0 });
      return { closeAttempted: true, explicitlyClosed: false, closeErrno: 5 };
    } });
    const outcome = await run(bridge);
    assert.equal(outcome.receipt.status, 'ok');
    assert.equal(outcome.protocolSettled, true);
    assert.equal(outcome.bridgeClose.attempted, true);
    assert.equal(outcome.bridgeClose.explicitlyClosed, false);
    assert.equal(outcome.bridgeClose.closeErrno, closeFailure === 'async' ? null : 5);
    assert.equal(outcome.failure.phase, 'close');
    assert.equal(outcome.ok, false);
    assert.equal(bridge.closes, 1);
    assert.doesNotMatch(JSON.stringify(outcome), /private close details/);
  });
}

test('model: first computation failure survives both terminal and explicit-close failures', async () => {
  const bridge = modelBridge({
    onFinish() { throw Object.assign(new Error('terminal secret'), { code: 'SERVICE_STATUS_PROTOCOL_IO_SEND' }); },
    onClose() { throw Object.assign(new Error('close secret'), { code: 'SERVICE_STATUS_PROTOCOL_IO_CLOSE', errno: 9 }); },
  });
  const outcome = await run(bridge, () => ({ status() {
    throw Object.assign(new Error('primary secret'), { code: 'SERVICE_STALE', writes: 0 });
  } }));
  assert.equal(outcome.receipt.code, 'SERVICE_STALE');
  assert.deepEqual(outcome.failure, { phase: 'computation', code: 'SERVICE_STALE' });
  assert.equal(outcome.computationSettled, true);
  assert.equal(outcome.protocolSettled, false);
  assert.equal(outcome.bridgeClose.explicitlyClosed, false);
  assert.equal(bridge.finishes, 1);
  assert.equal(bridge.closes, 1);
  assert.doesNotMatch(JSON.stringify(outcome), /secret/);
});

test('model: finish failure remains primary when explicit close also fails', async () => {
  const bridge = modelBridge({
    onFinish() { throw Object.assign(new Error('send'), { code: 'SERVICE_STATUS_PROTOCOL_IO_SEND' }); },
    onClose() { throw Object.assign(new Error('close'), { code: 'SERVICE_STATUS_PROTOCOL_IO_CLOSE' }); },
  });
  const outcome = await run(bridge);
  assert.deepEqual(outcome.failure, { phase: 'finish', code: 'SERVICE_STATUS_PROTOCOL_IO_SEND' });
  assert.equal(outcome.receipt.status, 'ok');
  assert.equal(outcome.ok, false);
  assert.equal(bridge.closes, 1);
});
