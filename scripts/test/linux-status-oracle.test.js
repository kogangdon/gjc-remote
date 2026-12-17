import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { buildServiceStatusReceipt, SERVICE_LIFECYCLE_LIMITS, serviceKeyForTarget } from '../../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import {
  checkInstalledInvocation, checkInstalledObservation, installedManagerArgv, INSTALLED_MANAGER_PROPERTIES,
  INSTALLED_STATUS_CELLS, observeBotUnit, parseStatusReceipt, validateInstalledStatusCase, verifyBotStatus, verifyInstalledStatus,
} from '../linux-status-oracle.mjs';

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
const serviceReceiptBytes = uncheckedBytes;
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
    serviceReceiptBytes(refused), serviceReceiptBytes(mutation), Buffer.alloc(SERVICE_LIFECYCLE_LIMITS.requestBytes + 2, 0x20),
  ]) {
    assert.throws(() => verifyBotStatus(stdout, absent, 'absent', 'x64'), hasCode('LINUX_STATUS_RECEIPT_INVALID'));
  }
});

test('unknown scenario and architecture are rejected rather than defaulted', () => {
  for (const [expected, architecture] of [['unknown', 'x64'], ['running', 'ia32'], ['absent', undefined]]) {
    assert.throws(() => verifyBotStatus(serviceReceiptBytes(receipt()), absent, expected, architecture), hasCode('LINUX_STATUS_EXPECTATION_INVALID'));
  }
});

// Synthetic adapter data exercises comparisons only; it is not an issued
// deployment, an actual manager transcript or installed/root execution evidence.
function matrixCase(cellName = 'M02', architecture = 'x64') {
  const cell = INSTALLED_STATUS_CELLS.find((value) => value.cell === cellName);
  const target = cell.component === 'bot' ? { component: 'bot' } : { component: 'daemon', hostId: 'matrix-host' };
  const serviceKey = serviceKeyForTarget(target);
  const missing = cell.scenario === 'absent';
  return {
    cell: cellName,
    qualification: { commit: 'a'.repeat(40), profile: 'test-profile', generation: 'test-generation', architecture,
      executionDomain: 'test-domain', ...Object.fromEntries(['immutableScope', 'firstExec', 'inventory', 'runtimeClosure',
        'seed', 'addonPolicy', 'hostPolicy', 'systemctlClosure'].map((key) => [`${key}Sha256`, 'e'.repeat(64)])) },
    caller: cell.caller === 'root' ? { kind: 'root', name: 'root', uid: 0, gid: 0, groups: [0] } :
      { kind: 'management', name: 'gjc-status-test', uid: 1000, gid: 1000, groups: [1000] },
    roles: { bot: 1, daemon: 2, management: 1000, recovery: 3, system: 0 },
    hostCredentials: { uid: 1000, gid: 1000, groups: [] }, target, serviceKey,
    unit: cell.component === 'bot' ? 'gjc-remote-bot.service' : `gjc-remote-daemon@${serviceKey}.service`,
    scenario: cell.scenario, activation: missing ? 'disabled-not-startable' : 'enabled',
    proof: { serviceGeneration: missing ? 0 : 7, manifestFingerprint: missing ? null : 'a'.repeat(64),
      resourceProof: missing ? null : 'b'.repeat(64), applicationManifestFingerprint: missing ? null : 'c'.repeat(64),
      applicationExecutableSha256: missing ? null : 'd'.repeat(64) },
    objects: { store: '1'.repeat(64), unit: missing ? null : '2'.repeat(64),
      template: cell.component === 'bot' ? null : '3'.repeat(64),
      dropIn: cell.component === 'bot' || missing ? null : '4'.repeat(64), protectedProof: missing ? null : '5'.repeat(64) },
  };
}

function matrixReceipt(expected, patch = {}) {
  return serviceReceiptBytes(receipt({ component: expected.target.component, serviceKey: expected.serviceKey,
    architecture: expected.qualification.architecture,
    ...Object.fromEntries(['serviceGeneration', 'manifestFingerprint', 'resourceProof'].map((key) => [key, expected.proof[key]])),
    ownership: expected.scenario === 'absent' ? 'absent' : 'owned', service: expected.scenario === 'absent' ? 'missing' : expected.scenario,
    activation: expected.activation, tree: expected.scenario === 'absent' ? 'empty' : 'unknown',
    startupEvidence: expected.scenario === 'absent' ? 'none' : 'unavailable', ...patch }));
}

function matrixObservation(expected, phase = 'before') {
  const isRunning = expected.scenario === 'running';
  const isAbsent = expected.scenario === 'absent';
  const manager = isAbsent ? { ...absent } : { ...(isRunning ? running : stopped),
    fragment: expected.target.component === 'bot' ? fragment : '/etc/systemd/system/gjc-remote-daemon@.service' };
  const properties = Object.fromEntries((isAbsent ? ['LoadState', 'ActiveState', 'SubState', 'MainPID'] : INSTALLED_MANAGER_PROPERTIES).map((key) => [key, '']));
  Object.assign(properties, { LoadState: manager.load, ActiveState: manager.active, SubState: manager.sub, MainPID: String(manager.pid) });
  if (!isAbsent) Object.assign(properties, { UnitFileState: manager.unitFileState, FragmentPath: manager.fragment,
    DropInPaths: expected.target.component === 'bot' ? '' : `/etc/systemd/system/${expected.unit}.d/50-gjc-release.conf`,
    NeedDaemonReload: 'no', UID: String(expected.roles[expected.target.component]), InvocationID: isRunning ? 'f'.repeat(32) : '',
    ControlGroup: isRunning ? `/system.slice/${expected.unit}` : '' });
  return { collectionId: 'test-collection', phase, qualification: structuredClone(expected.qualification), target: structuredClone(expected.target),
    serviceKey: expected.serviceKey, unit: expected.unit, manager,
    managerOutput: Object.entries(properties).map(([key, value]) => `${key}=${value}\n`).join(''),
    proof: structuredClone(expected.proof), objects: structuredClone(expected.objects),
    runtime: { bootId: '01234567-89ab-cdef-0123-456789abcdef', invocationId: isRunning ? 'f'.repeat(32) : null,
      pid: manager.pid, startTicks: isRunning ? '1234' : null, cgroup: isRunning ? `/system.slice/${expected.unit}` : null,
      executableSha256: isRunning ? expected.proof.applicationExecutableSha256 : null, quiescent: !isRunning } };
}

test('independent comparisons cover all twelve cells and both claimed architectures without widening receipt fields', () => {
  for (const architecture of ['x64', 'arm64']) for (const { cell } of INSTALLED_STATUS_CELLS) {
    const expected = validateInstalledStatusCase(matrixCase(cell, architecture));
    const observation = matrixObservation(expected);
    assert.doesNotThrow(() => checkInstalledObservation(observation, expected, 'test-collection', 'before'));
    const checked = verifyInstalledStatus(matrixReceipt(expected), expected);
    assert.equal(checked.serviceKey, expected.serviceKey);
    assert.equal(checked.tree, expected.scenario === 'absent' ? 'empty' : 'unknown');
    assert.equal(checked.startupEvidence, expected.scenario === 'absent' ? 'none' : 'unavailable');
  }
});

test('canonical fingerprints do not excuse wrong exact daemon, current generation or service proofs', () => {
  const expected = validateInstalledStatusCase(matrixCase('M05'));
  for (const [patch, code] of [
    [{ serviceKey: serviceKeyForTarget({ component: 'daemon', hostId: 'neighbor' }) }, 'LINUX_STATUS_TARGET_MISMATCH'],
    [{ serviceGeneration: 8 }, 'LINUX_STATUS_PROOF_MISMATCH'],
    [{ manifestFingerprint: 'c'.repeat(64) }, 'LINUX_STATUS_PROOF_MISMATCH'],
    [{ resourceProof: 'a'.repeat(64) }, 'LINUX_STATUS_PROOF_MISMATCH'],
    [{ service: 'stopped' }, 'LINUX_STATUS_MISMATCH'],
  ]) assert.throws(() => verifyInstalledStatus(matrixReceipt(expected, patch), expected), hasCode(code));
  assert.doesNotThrow(() => parseStatusReceipt(matrixReceipt(expected)));
});

test('fixture observations require complete manager, exact template/drop-in, protected proof and runtime lineage/quiescence', () => {
  const expected = validateInstalledStatusCase(matrixCase('M05'));
  for (const mutate of [
    (value) => { value.managerOutput = value.managerOutput.replace('Conditions=\n', ''); },
    (value) => { value.managerOutput += 'LoadState=loaded\n'; },
    (value) => { value.managerOutput = value.managerOutput.replace(/DropInPaths=.*\n/, 'DropInPaths=/etc/neighbor.conf\n'); },
    (value) => { value.proof.applicationManifestFingerprint = expected.proof.manifestFingerprint; },
    (value) => { value.objects.template = '0'.repeat(64); },
    (value) => { value.runtime.executableSha256 = '0'.repeat(64); },
    (value) => { value.runtime.startTicks = null; },
    (value) => { value.qualification.generation = 'old-generation'; },
    (value) => { value.collectionId = 'replayed-collection'; },
  ]) {
    const value = matrixObservation(expected);
    mutate(value);
    assert.throws(() => checkInstalledObservation(value, expected, 'test-collection', 'before'));
  }
  const stoppedCase = validateInstalledStatusCase(matrixCase('M06'));
  const nonquiescent = matrixObservation(stoppedCase);
  nonquiescent.runtime.quiescent = false;
  assert.throws(() => checkInstalledObservation(nonquiescent, stoppedCase, 'test-collection', 'before'), hasCode('LINUX_STATUS_FIXTURE_MISMATCH'));
});

test('management and H groups may be empty or repeat their nonzero primary GID, never unrelated groups', () => {
  for (const gid of [1, 2000, 0x7fffffff]) for (const callerGroups of [[], [gid], [gid, gid]]) for (const hostGroups of [[], [gid], [gid, gid]]) {
    const expected = matrixCase('M07');
    expected.caller.gid = gid;
    expected.caller.groups = callerGroups;
    expected.hostCredentials.gid = gid;
    expected.hostCredentials.groups = hostGroups;
    const qualified = validateInstalledStatusCase(expected);
    assert.deepEqual(qualified.caller.groups, callerGroups.length ? [gid] : []);
    assert.deepEqual(qualified.hostCredentials.groups, hostGroups.length ? [gid] : []);
  }
  const root = matrixCase('M01');
  root.hostCredentials.groups = [1000];
  assert.doesNotThrow(() => validateInstalledStatusCase(root));
  for (const mutate of [
    (value) => { value.caller.groups = [0]; },
    (value) => { value.caller.groups = [1000, 1001]; },
    (value) => { value.caller.groups = [1000, 1000, 1001]; },
    (value) => { value.caller.gid = 1001; },
    (value) => { value.hostCredentials.gid = 0; value.caller.gid = 0; value.caller.groups = []; },
    (value) => { value.hostCredentials.gid = 0x80000000; value.caller.gid = 0x80000000; value.caller.groups = []; },
    (value) => { value.hostCredentials.uid = 0x80000000; value.roles.management = 0x80000000; value.caller.uid = 0x80000000; },
    (value) => { value.hostCredentials.groups = [0]; },
    (value) => { value.hostCredentials.groups = [1000, 1001]; },
    (value) => { value.hostCredentials.groups = [1000, 1000, 1001]; },
  ]) {
    const expected = matrixCase('M07');
    mutate(expected);
    assert.throws(() => validateInstalledStatusCase(expected), hasCode('LINUX_STATUS_EXPECTATION_INVALID'));
  }
});

test('invocation comparison requires observed caller/G/H credentials, two real target results and zero-write settlement', () => {
  const expected = validateInstalledStatusCase(matrixCase('M11'));
  const before = matrixObservation(expected);
  const command = { executable: 'gjc-remote-service', args: ['status'], cwd: '/', shell: false };
  const invocation = { collectionId: 'test-collection', qualification: expected.qualification,
    caller: { uid: 1000, euid: 1000, gid: 1000, egid: 1000, groups: [1000] }, roles: expected.roles,
    hostCredentials: expected.hostCredentials, target: expected.target, serviceKey: expected.serviceKey, unit: expected.unit,
    command, requestSha256: '6'.repeat(64), resultSha256: '7'.repeat(64),
    commands: Array.from({ length: 2 }, () => ({ argv: installedManagerArgv(expected), status: 0, signal: null,
      stdout: before.managerOutput, stderr: '', writes: 0 })),
    settlement: { evidenceSha256: '8'.repeat(64), writes: 0, elapsedNs: '20000000001' } };
  const check = (value) => checkInstalledInvocation(value, expected, 'test-collection', command, '6'.repeat(64), '7'.repeat(64), before);
  assert.doesNotThrow(() => check(invocation));
  for (const [mutate, code] of [
    [(value) => { value.caller.euid = 0; }, 'LINUX_STATUS_PROVENANCE_MISMATCH'],
    [(value) => { value.hostCredentials.groups = [1000]; }, 'LINUX_STATUS_PROVENANCE_MISMATCH'],
    [(value) => { value.qualification.firstExecSha256 = '0'.repeat(64); }, 'LINUX_STATUS_PROVENANCE_MISMATCH'],
    [(value) => { value.resultSha256 = '0'.repeat(64); }, 'LINUX_STATUS_PROVENANCE_MISMATCH'],
    [(value) => { value.commands = []; }, 'LINUX_STATUS_COMMAND_EVIDENCE'],
    [(value) => { value.commands[1].argv[2] = 'gjc-remote-bot.service'; }, 'LINUX_STATUS_COMMAND_EVIDENCE'],
    [(value) => { value.commands[1].stdout = ''; }, 'LINUX_STATUS_COMMAND_EVIDENCE'],
    [(value) => { value.settlement.writes = 1; }, 'LINUX_STATUS_WRITES_OBSERVED'],
  ]) {
    const value = structuredClone(invocation);
    mutate(value);
    assert.throws(() => check(value), (error) => { assert.equal(error.code, code); return true; });
  }
});

test('case input cannot admit itself, select neighboring keys or execute accessors', () => {
  for (const mutate of [
    (value) => { value.admitted = true; },
    (value) => { value.serviceKey = serviceKeyForTarget({ component: 'daemon', hostId: 'neighbor' }); },
    (value) => { value.roles.daemon = value.roles.bot; },
    (value) => { value.qualification.inventorySha256 = null; },
    (value) => { value.proof.applicationManifestFingerprint = null; },
  ]) {
    const value = matrixCase('M05');
    mutate(value);
    assert.throws(() => validateInstalledStatusCase(value));
  }
  const value = matrixCase();
  let reads = 0;
  Object.defineProperty(value.qualification, 'generation', { enumerable: true, get() { reads += 1; return 'test-generation'; } });
  assert.throws(() => validateInstalledStatusCase(value), hasCode('LINUX_STATUS_INDEPENDENT_INVALID'));
  assert.equal(reads, 0);
});
