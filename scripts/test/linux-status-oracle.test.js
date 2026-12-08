import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { buildServiceStatusReceipt, serviceKeyForTarget } from '../../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import { REQUEST_LIMITS, serviceReceiptBytes } from '../../native-control/src/service-cli.js';
import { observeBotUnit, verifyBotStatus } from '../linux-status-oracle.mjs';

const fragment = '/etc/systemd/system/gjc-remote-bot.service';
const absent = { load: 'not-found', active: 'inactive', sub: 'dead', fragment: '', pid: 0, unitFileState: '' };
const running = { load: 'loaded', active: 'active', sub: 'running', fragment, pid: 4321, unitFileState: 'enabled' };
const stopped = { ...running, active: 'inactive', sub: 'dead', pid: 0 };
const absentFields = {
  component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
  serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
  ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
  startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
  supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
};
function receipt(patch = {}) {
  return { status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({ ...absentFields, ...patch }) };
}
function owned(service = 'running', patch = {}) {
  return receipt({
    serviceGeneration: 7, manifestFingerprint: 'a'.repeat(64), resourceProof: 'b'.repeat(64),
    ownership: 'owned', service, activation: 'enabled', tree: 'unknown', startupEvidence: 'unavailable', ...patch,
  });
}
function uncheckedBytes(value) {
  return Buffer.concat([canonicalJsonBytes(value), Buffer.from('\n')]);
}
function hasCode(code) {
  return (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.code, code);
    assert.equal(error.message, code);
    assert.equal(Object.hasOwn(error, 'cause'), false);
    assert.deepEqual(Object.keys(error), ['code']);
    return true;
  };
}
function show(observation) {
  return `LoadState=${observation.load}\nActiveState=${observation.active}\nSubState=${observation.sub}\n` +
    `FragmentPath=${observation.fragment}\nMainPID=${observation.pid}\nUnitFileState=${observation.unitFileState}\nDropInPaths=\nNeedDaemonReload=no\n`;
}
function mockSystemctl(t, respond) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  const kills = [];
  child.kill = (signal) => { kills.push(signal); return true; };
  t.after(() => { child.stdout.destroy(); child.stderr.destroy(); });
  const spawn = t.mock.method(childProcess, 'spawn', () => {
    queueMicrotask(() => respond(child));
    return child;
  });
  return { child, spawn, kills };
}
function emitReply(child, stdout, code = 0, signal = null) {
  child.stdout.write(stdout);
  child.emit('close', code, signal);
}

for (const [state, observation] of [['absent', absent], ['running', running], ['stopped', stopped]]) {
  test(`independent systemctl ${state} observation has only the six normalized fields`, async (t) => {
    const fixture = mockSystemctl(t, (child) => {
      const bytes = Buffer.from(show(observation));
      child.stdout.write(bytes.subarray(0, 19));
      emitReply(child, bytes.subarray(19));
    });
    const result = await observeBotUnit();
    assert.deepEqual(result, observation);
    assert.strictEqual(Object.getPrototypeOf(result), Object.prototype);
    assert.equal(fixture.spawn.mock.callCount(), 1);
    const [executable, argv, options] = fixture.spawn.mock.calls[0].arguments;
    assert.equal(executable, '/usr/bin/systemctl');
    assert.deepEqual(argv, [
      'show', 'gjc-remote-bot.service', '--all', '--no-pager',
      '--property=LoadState,ActiveState,SubState,FragmentPath,MainPID,UnitFileState,DropInPaths,NeedDaemonReload',
    ]);
    assert.deepEqual(options, {
      cwd: '/', env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', SYSTEMD_COLORS: '0' },
      shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
    assert.deepEqual(fixture.kills, []);
  });
}

test('property order is irrelevant, but all exact keys must occur once', async (t) => {
  mockSystemctl(t, (child) => emitReply(child, show(running).trimEnd().split('\n').reverse().join('\n') + '\n'));
  assert.deepEqual(await observeBotUnit(), running);
});

for (const [name, stdout] of [
  ['empty output', ''],
  ['missing property', show(absent).replace('FragmentPath=\n', '')],
  ['duplicate property', show(absent).replace('UnitFileState=\n', 'LoadState=not-found\n')],
  ['loaded view is stale', show(running).replace('NeedDaemonReload=no', 'NeedDaemonReload=yes')],
  ['effective config has a drop-in', show(running).replace('DropInPaths=\n', 'DropInPaths=/etc/override.conf\n')],
  ['additional property', show(absent) + 'Description=secret\n'],
  ['wrong property spelling', show(absent).replace('MainPID=', 'mainPID=')],
  ['missing final LF', show(absent).slice(0, -1)],
  ['extra final LF', show(absent) + '\n'],
  ['CRLF', show(absent).replaceAll('\n', '\r\n')],
  ['noncanonical PID', show(running).replace('MainPID=4321', 'MainPID=04321')],
  ['negative PID', show(running).replace('MainPID=4321', 'MainPID=-1')],
  ['overflow PID', show(running).replace('MainPID=4321', 'MainPID=2147483648')],
  ['invalid UTF-8', Buffer.concat([Buffer.from(show(absent)), Buffer.from([0xff])])],
  ['BOM', Buffer.concat([Buffer.from('efbbbf', 'hex'), Buffer.from(show(absent))])],
]) {
  test(`systemctl output fails closed for ${name}`, async (t) => {
    mockSystemctl(t, (child) => emitReply(child, stdout));
    await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_INVALID'));
  });
}

for (const code of [1, 3, 4]) {
  test(`systemctl exit ${code} is not explicit absence evidence`, async (t) => {
    mockSystemctl(t, (child) => emitReply(child, show(absent), code));
    await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_FAILED'));
  });
}

test('systemctl signal and stderr cannot become receipts or expose diagnostics', async (t) => {
  await t.test('signal', async (t) => {
    mockSystemctl(t, (child) => emitReply(child, show(absent), null, 'SIGTERM'));
    await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_FAILED'));
  });
  await t.test('stderr', async (t) => {
    const fixture = mockSystemctl(t, (child) => {
      child.stderr.write('secret diagnostic /foreign/path');
      emitReply(child, show(absent));
    });
    await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_FAILED'));
    assert.deepEqual(fixture.kills, ['SIGKILL']);
  });
});

for (const surface of ['spawn', 'child', 'stdout', 'stderr']) {
  test(`${surface} errors are sanitized`, async (t) => {
    if (surface === 'spawn') {
      t.mock.method(childProcess, 'spawn', () => { throw new Error('secret command error'); });
    } else {
      mockSystemctl(t, (child) => {
        (surface === 'child' ? child : child[surface]).emit('error', new Error('secret I/O error'));
      });
    }
    await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_FAILED'));
  });
}

test('systemctl output is bounded across chunks and force-killed without waiting for close', async (t) => {
  const fixture = mockSystemctl(t, (child) => {
    child.stdout.write(Buffer.alloc(4_096, 0x61));
    child.stdout.write(Buffer.alloc(4_097, 0x61));
  });
  await assert.rejects(observeBotUnit(), hasCode('LINUX_STATUS_OBSERVATION_LIMIT'));
  assert.deepEqual(fixture.kills, ['SIGKILL']);
});

test('systemctl deadline force-kills and rejects even when the child never closes', async (t) => {
  let expire;
  t.mock.method(globalThis, 'setTimeout', (callback, milliseconds) => {
    assert.equal(milliseconds, 5_000);
    expire = callback;
    return 1;
  });
  t.mock.method(globalThis, 'clearTimeout', () => {});
  const fixture = mockSystemctl(t, () => {});
  const pending = observeBotUnit();
  expire();
  await assert.rejects(pending, hasCode('LINUX_STATUS_OBSERVATION_LIMIT'));
  assert.deepEqual(fixture.kills, ['SIGKILL']);
});

for (const architecture of ['x64', 'arm64']) {
  test(`canonical absent receipt agrees with explicit absence on Linux ${architecture}`, () => {
    const bytes = serviceReceiptBytes(receipt({ architecture }));
    for (const stdout of [bytes, bytes.toString('utf8'), new Uint8Array(bytes)]) {
      assert.equal(verifyBotStatus(stdout, absent, 'absent', architecture), undefined);
    }
  });
  test(`owned running receipt requires matching runtime and identity on Linux ${architecture}`, () => {
    assert.equal(verifyBotStatus(serviceReceiptBytes(owned('running', { architecture })), running, 'running', architecture), undefined);
  });
}

test('enabled does not imply running: an owned enabled unit can be stopped', () => {
  assert.equal(verifyBotStatus(serviceReceiptBytes(owned('stopped')), stopped, 'stopped', 'x64'), undefined);
  assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), stopped, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
});

test('disabled managed units must agree with controller-startable activation', () => {
  const observation = { ...running, unitFileState: 'disabled' };
  assert.equal(verifyBotStatus(serviceReceiptBytes(owned('running', { activation: 'suppressed-controller-startable' })), observation, 'running', 'x64'), undefined);
  assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), observation, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
});

test('running PID bounds and the existing quiet failed/dead stopped branch are explicit', () => {
  for (const pid of [1, 2147483647]) {
    assert.equal(verifyBotStatus(serviceReceiptBytes(owned()), { ...running, pid }, 'running', 'x64'), undefined);
  }
  assert.equal(verifyBotStatus(serviceReceiptBytes(owned('stopped')), { ...stopped, active: 'failed' }, 'stopped', 'x64'), undefined);
});

test('constant absent output cannot pass for an installed running bot', () => {
  for (const expected of ['absent', 'running']) {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(receipt()), running, expected, 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
  }
});

test('stale runtime receipts fail against current observations in either direction', () => {
  assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), stopped, 'stopped', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
  assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned('stopped')), running, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
  assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), absent, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
});

for (const [name, patch] of [
  ['architecture', { architecture: 'arm64' }],
  ['platform', { platform: 'win32', supervisorProvenance: 'unknown' }],
  ['component/service key', { component: 'daemon', serviceKey: serviceKeyForTarget({ component: 'daemon', hostId: 'other-host' }) }],
]) {
  test(`a canonical receipt for the wrong ${name} is not bot evidence`, () => {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(receipt(patch)), absent, 'absent', 'x64'), hasCode('LINUX_STATUS_TARGET_MISMATCH'));
  });
}

for (const ownership of ['foreign', 'ambiguous']) {
  test(`an installed unit does not prove project ownership (${ownership})`, () => {
    const bytes = serviceReceiptBytes(receipt({
      ownership, service: 'running', activation: 'enabled', tree: 'unknown', startupEvidence: 'unavailable', recovery: 'manual-cleanup',
    }));
    assert.throws(() => verifyBotStatus(bytes, running, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
  });
}

for (const patch of [{ service: 'unknown' }, { service: 'missing' }, { activation: 'unknown' }, { activation: 'drifted' }]) {
  test(`owned but contradictory/unknown status is not accepted: ${JSON.stringify(patch)}`, () => {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned('running', patch)), running, 'running', 'x64'), hasCode('LINUX_STATUS_MISMATCH'));
  });
}

for (const patch of [
  { load: 'unknown' }, { load: 'masked' }, { active: 'activating' }, { sub: 'unknown' },
  { fragment: '/usr/lib/systemd/system/gjc-remote-bot.service' }, { fragment: '/etc/systemd/system/other.service' },
  { fragment: '/etc/systemd/system/./gjc-remote-bot.service' }, { pid: 0 }, { pid: '4321' },
  { pid: -1 }, { pid: -0 }, { pid: 0.5 }, { pid: 2147483648 },
  { active: 'inactive', sub: 'dead' }, { active: 'active', sub: 'dead' },
  { unitFileState: '' }, { unitFileState: 'unknown' }, { unitFileState: 'enabled-runtime' },
]) {
  test(`incomplete/incoherent managed observation fails closed: ${JSON.stringify(patch)}`, () => {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), { ...running, ...patch }, 'running', 'x64'), hasCode('LINUX_STATUS_OBSERVATION_INVALID'));
  });
}

for (const patch of [{ unitFileState: 'disabled' }, { fragment }, { pid: 1 }, { active: 'failed' }]) {
  test(`absence cannot be inferred from an incoherent not-found tuple: ${JSON.stringify(patch)}`, () => {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(receipt()), { ...absent, ...patch }, 'absent', 'x64'), hasCode('LINUX_STATUS_OBSERVATION_INVALID'));
  });
}

test('observations must be plain, exact data; accessors are never evaluated', () => {
  let reads = 0;
  const accessor = { ...running };
  Object.defineProperty(accessor, 'pid', { enumerable: true, get() { reads += 1; return 4321; } });
  const { pid: _pid, ...partial } = running;
  const symbol = { ...running, [Symbol('raw')]: 'secret' };
  for (const observation of [null, [], partial, { ...running, raw: 'secret' }, Object.assign(Object.create(running), {}), accessor, symbol]) {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(owned()), observation, 'running', 'x64'), hasCode('LINUX_STATUS_OBSERVATION_INVALID'));
  }
  assert.equal(reads, 0);
});

test('only one complete, valid, canonical JSON receipt plus LF is accepted', () => {
  const good = receipt();
  const bytes = serviceReceiptBytes(good);
  const partial = structuredClone(good);
  delete partial.receipt.resourceProof;
  const staleFingerprint = structuredClone(good);
  staleFingerprint.receipt.observedAtMs += 1;
  const wrongKey = structuredClone(good);
  wrongKey.receipt.serviceKey = 'other';
  const invalidUtf8 = Buffer.concat([bytes.subarray(0, 8), Buffer.from([0xff]), bytes.subarray(8)]);
  const refused = { status: 'refused', operation: 'status', code: 'SERVICE_PENDING', message: 'service recovery is pending', writes: 0, ambiguous: false };
  const mutation = {
    status: 'ok', operation: 'install', writes: 0,
    receipt: { operation: 'install', transactionId: 'tx-1', transactionFingerprint: 'c'.repeat(64), serviceGeneration: 1, writes: 0 },
  };
  for (const stdout of [
    undefined, {}, '', Buffer.alloc(0), '{}\n', '{"status":"ok",\n',
    bytes.subarray(0, -1), Buffer.concat([bytes, bytes]), Buffer.concat([bytes, Buffer.from('\n')]),
    Buffer.concat([Buffer.from(' '), bytes]), Buffer.from(bytes.toString().replace(/\n$/, '\r\n')),
    JSON.stringify(good) + '\n', Buffer.from('{"writes":0,' + bytes.toString().slice(1)),
    Buffer.concat([Buffer.from('efbbbf', 'hex'), bytes]), invalidUtf8,
    uncheckedBytes(partial), uncheckedBytes(staleFingerprint), uncheckedBytes(wrongKey),
    uncheckedBytes({ ...good, extra: 'secret' }), uncheckedBytes({ ...good, writes: 1 }),
    serviceReceiptBytes(refused), serviceReceiptBytes(mutation), Buffer.alloc(REQUEST_LIMITS.maxBytes + 2, 0x20),
  ]) {
    assert.throws(() => verifyBotStatus(stdout, absent, 'absent', 'x64'), hasCode('LINUX_STATUS_RECEIPT_INVALID'));
  }
});

test('unknown scenario and architecture are rejected rather than defaulted', () => {
  for (const [expected, architecture] of [['unknown', 'x64'], ['running', 'ia32'], ['absent', undefined]]) {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(receipt()), absent, expected, architecture), hasCode('LINUX_STATUS_EXPECTATION_INVALID'));
  }
});
