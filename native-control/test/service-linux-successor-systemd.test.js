import assert from 'node:assert/strict';
import test from 'node:test';
import { createLinuxSuccessorController } from '../src/service-linux-successor-systemd.js';
import { openLinuxSuccessorSession } from '../src/service-linux-successor-session.js';
import { LINUX_SUCCESSOR_SERVICE_KEY, createLinuxSuccessorInvokeForTest } from '../src/service-linux-successor-command.js';
import {
  linuxServiceResourceFingerprint, linuxServiceShowArgv, linuxServiceUnitName, renderLinuxDaemonDropin,
} from '../src/service-linux.js';
import { SUCCESSOR_SYSTEMD_NATIVE_NAMES, createSuccessorSystemdNative } from '../test-fixtures/successor-systemd-native.mjs';
import { createSuccessorStoreNative } from '../test-fixtures/successor-store-native.mjs';

// Deterministic doubles ONLY: an in-memory fake of the seven native calls and a
// fake spawn behind the real command allow list. Nothing here needs, and the
// build-only guest cannot provide, root, systemd, /opt/gjc-remote or
// /var/lib/gjc-remote; the real addon and the real manager are not exercised.
const CODE = 'SERVICE_LINUX_SUCCESSOR_SYSTEMD_REFUSED';
const KEY = LINUX_SUCCESSOR_SERVICE_KEY;
const UNIT = linuxServiceUnitName('daemon', KEY);
const SYSTEMCTL = '/usr/bin/systemctl';
const CGROUP = `/sys/fs/cgroup/system.slice/${UNIT}`;
const ROLES = Object.freeze({
  management: { kind: 'uid', value: 'uid:1000' }, system: { kind: 'uid', value: 'uid:0' },
});
const CONFIGURATION = Object.freeze({
  runtimePath: '/opt/gjc-first-install/runtime/bin/bun',
  workingDirectory: '/var/lib/gjc-first-install/work',
  homeDirectory: '/var/lib/gjc-first-install/home',
  logDirectory: '/var/log/gjc-first-install',
});
const RELEASE = Object.freeze({
  entrypointPath: `/opt/gjc-remote/releases/${'a'.repeat(64)}/bin/daemon.js`,
  applicationManifestFingerprint: 'c'.repeat(64),
});
const PROPERTIES = linuxServiceShowArgv(UNIT)[3].slice('--property='.length).split(',');

const LOADED = {
  LoadState: 'loaded', ActiveState: 'active', SubState: 'running', InvocationID: 'd'.repeat(32),
  MainPID: '4321', ExecMainStartTimestamp: 'Sat 2026-12-19 08:00:00 UTC', UnitFileState: 'enabled',
  Restart: 'on-failure', ControlGroup: `/system.slice/${UNIT}`, NeedDaemonReload: 'no', TimeoutStopUSec: '35s',
};
// Measured on systemd 255.4 (probe-unit-unload.log): after the enablement is
// unlinked and the unit stops, it is unloaded and looks like it never ran.
const UNLOADED = {
  LoadState: 'loaded', ActiveState: 'inactive', SubState: 'dead', InvocationID: '', MainPID: '0',
  ExecMainStartTimestamp: '', UnitFileState: 'disabled', Restart: 'no', ControlGroup: '',
  NeedDaemonReload: 'no', TimeoutStopUSec: '35s',
};

function showText(values) {
  return PROPERTIES.map((name) => `${name}=${values[name] ?? ''}`).join('\n') + '\n';
}

function rig({ show = LOADED, exits = {}, drift = false } = {}) {
  return configuredRig({ show, exits, drift });
}

function configuredRig({ show = LOADED, exits = {}, native = {}, invoke: invokeOverride, drift = false } = {}) {
  const store = createSuccessorStoreNative();
  const input = store.openInput();
  const fake = createSuccessorSystemdNative({ serviceKey: KEY, roles: input.roles, locks: {}, cgroupPath: CGROUP });
  const spawned = [];
  const state = { show };
  const defaultInvoke = createLinuxSuccessorInvokeForTest({ unit: UNIT }, (program, argv) => {
    spawned.push({ program, argv: [...argv] });
    const verb = argv[0];
    const status = exits[verb] ?? 0;
    const text = verb === 'show' ? showText(state.show) : '';
    return { pid: 99, status, signal: null, stdout: Buffer.from(text), stderr: Buffer.alloc(0) };
  });
  const invoke = invokeOverride ?? defaultInvoke;
  const systemdMethods = { ...Object.fromEntries(SUCCESSOR_SYSTEMD_NATIVE_NAMES.map((name) => [name, fake.native[name]])), ...native };
  const combinedNative = {
    ...store.native,
    ...systemdMethods,
    close_service_handle(handle) {
      return store.ownsHandle(handle) ? store.native.close_service_handle(handle) : fake.closeScope(handle);
    },
  };
  const session = openLinuxSuccessorSession({ native: combinedNative, ...input });
  fake.setContext({ roles: session.roles, locks: session.locks });
  const serviceController = createLinuxSuccessorController({ session, invoke, configuration: CONFIGURATION, serviceKey: KEY });
  return { serviceController, fake, store, session, spawned, locks: session.locks, state, invoke };
}

function names(fake) {
  return fake.calls.map((call) => call.name);
}

async function refused(promise, fields = {}) {
  await assert.rejects(promise, (error) => {
    assert.equal(error.code, CODE);
    assert.equal(typeof error.writes, 'number');
    assert.equal(typeof error.ambiguous, 'boolean');
    for (const [key, value] of Object.entries(fields)) assert.equal(error[key], value, key);
    return true;
  });
}

function sync(fn, fields = {}) {
  assert.throws(fn, (error) => {
    assert.equal(error.code, CODE);
    for (const [key, value] of Object.entries(fields)) assert.equal(error[key], value, key);
    return true;
  });
}

test('the serviceController is frozen and exposes exactly the nine operations, none of them a signal or retry', async () => {
  const { serviceController } = rig();
  assert.ok(Object.isFrozen(serviceController));
  assert.deepEqual(Object.keys(serviceController).sort(), [
    'enable', 'observe', 'publishDropin', 'reload', 'removeDropin', 'removeDropinDirectory', 'start', 'stop', 'unlinkEnablement',
  ]);
});

test('construction requires a session and refuses duplicate raw authority inputs or a bad invoke', async () => {
  const base = () => {
    const r = rig();
    return { session: r.session, invoke: r.invoke, configuration: CONFIGURATION, serviceKey: KEY };
  };
  const good = base();
  const withOverride = (patch) => ({ ...good, ...patch });
  sync(() => createLinuxSuccessorController(withOverride({ serviceKey: 'b'.repeat(64) })));
  sync(() => createLinuxSuccessorController(withOverride({ serviceKey: null })));
  sync(() => createLinuxSuccessorController(withOverride({ invoke: null })));
  sync(() => createLinuxSuccessorController(withOverride({ session: null })), { reason: 'session' });
  sync(() => createLinuxSuccessorController({ ...good, native: {} }));
  sync(() => createLinuxSuccessorController({ ...good, roles: ROLES }));
  sync(() => createLinuxSuccessorController({ ...good, locks: {} }));
  sync(() => createLinuxSuccessorController({ ...good, extra: 1 }));
  sync(() => createLinuxSuccessorController(null));
});

test('observe reads the five objects through the read scopes, one show, the cgroup of this unit only, and writes nothing', async () => {
  const { serviceController, fake, spawned, session } = rig();
  const view = await serviceController.observe();
  assert.deepEqual(fake.calls.filter((call) => call.name === 'open_linux_service_scope').map((call) => [call.args[1], call.args[2]]), [
    [null, 'read-existing'], [KEY, 'read-existing'], [null, 'read-existing'],
  ]);
  assert.ok(fake.calls.filter((call) => call.name === 'open_linux_service_scope').every((call) => call.args[0] === session.roles));
  const reads = fake.calls.filter((call) => call.name === 'read_linux_service_object').map((call) => call.args[1]);
  assert.deepEqual(reads.sort(), ['daemon-dropin', 'daemon-dropin-directory', 'daemon-template', 'enablement-directory', 'enablement-link']);
  assert.deepEqual(fake.calls.filter((call) => call.name === 'read_linux_service_cgroup').map((call) => call.args), [[CGROUP]]);
  assert.ok(!names(fake).some((name) => name === 'publish_linux_service_object' || name === 'remove_linux_service_object'));
  assert.deepEqual(spawned.map((call) => [call.program, ...call.argv]), [linuxServiceShowArgv(UNIT)]);
  assert.deepEqual(Object.keys(view).sort(), ['cgroup', 'manager', 'objects', 'resourceFingerprint']);
  assert.equal(view.cgroup, null);
  assert.equal(view.manager.ActiveState, 'active');
  assert.equal(view.objects.dropin.state, 'absent');
  assert.equal(view.objects.template.state, 'file');
});

test('observe fingerprint equals linuxServiceResourceFingerprint over the stock descriptor, for each object state', async () => {
  const { serviceController, fake } = rig();
  const sha = (bytes) => fake.snapshot('daemon-template').facts.sha256 && bytes;
  const templateSha = fake.snapshot('daemon-template').facts.sha256;
  const expected = (dropinSha256, enablementLink) => linuxServiceResourceFingerprint({
    kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: KEY, botUnitSha256: null,
    templateSha256: templateSha, dropinSha256, enablementLink,
  });
  assert.equal((await serviceController.observe()).resourceFingerprint, expected(null, 'absent'));
  const bytes = Buffer.from('# dropin\n');
  fake.set('daemon-dropin', { state: 'file', bytes });
  const { createHash } = await import('node:crypto');
  const dropinSha = createHash('sha256').update(bytes).digest('hex');
  assert.equal((await serviceController.observe()).resourceFingerprint, expected(dropinSha, 'absent'));
  fake.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  assert.equal((await serviceController.observe()).resourceFingerprint, expected(dropinSha, 'owned'));
  assert.notEqual(expected(dropinSha, 'owned'), expected(dropinSha, 'absent'));
  void sha;
});

test('observe returns the unloaded-unit projection unchanged and does not treat it as an error', async () => {
  const { serviceController, state } = rig();
  state.show = UNLOADED;
  const view = await serviceController.observe();
  assert.equal(view.manager.InvocationID, '');
  assert.equal(view.manager.MainPID, '0');
  assert.equal(view.manager.ExecMainStartTimestamp, '');
  assert.equal(view.manager.ControlGroup, '');
  assert.equal(view.manager.ActiveState, 'inactive');
  assert.equal(view.manager.SubState, 'dead');
  assert.equal(view.manager.UnitFileState, 'disabled');
  assert.equal(view.manager.LoadState, 'loaded');
  assert.deepEqual({ ...view.manager }, Object.fromEntries(PROPERTIES.map((name) => [name, UNLOADED[name] ?? ''])));
  // The serviceController adds no verdict: nothing in the view says the stop was clean.
  assert.deepEqual(Object.keys(view).sort(), ['cgroup', 'manager', 'objects', 'resourceFingerprint']);
});

test('observe reports a live cgroup as read and refuses a malformed one', async () => {
  const { serviceController, fake } = rig();
  const group = {
    identity: { device: '1', inode: '2' }, processes: [{ pid: 4321 }], treeFingerprint: 'e'.repeat(64), processCount: 1,
  };
  fake.setCgroup(group);
  assert.deepEqual((await serviceController.observe()).cgroup, group);
  fake.setCgroup({ ...group, processCount: 2 });
  await refused(serviceController.observe(), { reason: 'cgroup' });
  fake.setCgroup({ ...group, extra: 1 });
  await refused(serviceController.observe(), { reason: 'cgroup' });
});

test('observe refuses a partial, duplicated or unknown show property and a failed show', async () => {
  const base = showText(LOADED).split('\n').filter(Boolean);
  for (const text of [
    `${base.slice(1).join('\n')}\n`,
    `${[...base, 'Unknown=1'].join('\n')}\n`,
    `${[...base.slice(1), base[1]].join('\n')}\n`,
    `${base.join('\n')}\nLoadState=loaded\n`,
    '',
  ]) {
    const bad = configuredRig({
      invoke: async () => ({ code: 0, stdout: text, stderr: '', writes: 0 }),
    }).serviceController;
    await refused(bad.observe(), { reason: 'show' });
  }
  const failing = configuredRig({
    invoke: async () => ({ code: 1, stdout: '', stderr: 'x', writes: 0 }),
  }).serviceController;
  await refused(failing.observe(), { reason: 'show' });
});

test('observe refuses a foreign enablement target and leaves nothing written', async () => {
  const { serviceController, fake } = rig();
  fake.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/other.service' });
  await refused(serviceController.observe(), { reason: 'activation-drift', ambiguous: true });
  assert.ok(!names(fake).includes('publish_linux_service_object') && !names(fake).includes('remove_linux_service_object'));
});

for (const restart of ['no', 'on-failure']) {
  test(`publishDropin (${restart}): one publish call, exact operand, service-key lock, bytes equal the stock render`, async () => {
    const { serviceController, fake, locks } = rig();
    const before = (await serviceController.observe()).objects.dropin;
    fake.calls.length = 0;
    const result = await serviceController.publishDropin({ restart, release: RELEASE, expected: null });
    const bytes = renderLinuxDaemonDropin({
      configuration: CONFIGURATION, entrypointPath: RELEASE.entrypointPath, restart,
      releaseFingerprint: RELEASE.applicationManifestFingerprint,
    });
    const publishes = fake.calls.filter((call) => call.name === 'publish_linux_service_object');
    assert.equal(fake.calls.length, 2);
    assert.deepEqual(names(fake), ['open_linux_service_scope', 'publish_linux_service_object']);
    assert.equal(publishes.length, 1);
    const [scope, kind, sent, expected, lock] = publishes[0].args;
    assert.equal(scope.access, 'mutate');
    assert.equal(scope.key, KEY);
    assert.equal(kind, 'daemon-dropin');
    assert.ok(Buffer.isBuffer(sent) && sent.equals(bytes));
    assert.equal(expected, null);
    assert.equal(lock, locks.serviceKey);
    assert.equal(before.state, 'absent');
    assert.equal(result.writes, 2);
    assert.ok(result.snapshot.bytes.equals(bytes));
    assert.ok(Buffer.from(fake.snapshot('daemon-dropin').bytes).equals(bytes));
  });
}

test('publishDropin replaces a present drop-in with the caller exact snapshot as the operand', async () => {
  const { serviceController, fake } = rig();
  await serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null });
  const current = (await serviceController.observe()).objects.dropin;
  fake.calls.length = 0;
  await serviceController.publishDropin({ restart: 'on-failure', release: RELEASE, expected: current });
  const [publish] = fake.calls.filter((call) => call.name === 'publish_linux_service_object');
  assert.equal(publish.args[3], current);
  assert.equal(fake.calls.filter((call) => call.name === 'publish_linux_service_object').length, 1);
  assert.match(fake.snapshot('daemon-dropin').bytes.toString(), /Restart=on-failure/);
});

test('publishDropin with a stale operand surfaces the native refusal and writes nothing else', async () => {
  const { serviceController, fake } = rig();
  await serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null });
  const stale = (await serviceController.observe()).objects.dropin;
  fake.set('daemon-dropin', { bytes: Buffer.from('# changed by another process\n') });
  const bytesBefore = Buffer.from(fake.snapshot('daemon-dropin').bytes);
  fake.calls.length = 0;
  await refused(serviceController.publishDropin({ restart: 'on-failure', release: RELEASE, expected: stale }), {
    nativeCode: 'SERVICE_STALE', writes: 0,
  });
  assert.deepEqual(names(fake), ['publish_linux_service_object']);
  assert.ok(fake.snapshot('daemon-dropin').bytes.equals(bytesBefore));
  // create-only against an existing file is also surfaced, not retried.
  fake.calls.length = 0;
  await refused(serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null }), { nativeCode: 'SERVICE_ALREADY_EXISTS' });
  assert.equal(fake.calls.filter((call) => call.name === 'publish_linux_service_object').length, 1);
});

test('publishDropin refuses a bad input or an operand of another object before any native call', async () => {
  const { serviceController, fake } = rig();
  const dropin = fake.snapshot('daemon-dropin');
  const link = { ...fake.snapshot('enablement-link') };
  for (const input of [
    { restart: 'always', release: RELEASE, expected: null },
    { restart: 'no', release: { entrypointPath: 'relative/path', applicationManifestFingerprint: 'c'.repeat(64) }, expected: null },
    { restart: 'no', release: { ...RELEASE, applicationManifestFingerprint: 'xyz' }, expected: null },
    { restart: 'no', release: { ...RELEASE, extra: 1 }, expected: null },
    { restart: 'no', release: RELEASE },
    { restart: 'no', release: RELEASE, expected: null, extra: 1 },
    { restart: 'no', release: RELEASE, expected: { ...dropin, state: 'absent' } },
    { restart: 'no', release: RELEASE, expected: link },
    null,
  ]) {
    await rejectsPublish(serviceController, input);
  }
  assert.equal(fake.calls.length, 0);
});

async function rejectsPublish(serviceController, input) {
  let threw = null;
  let outcome;
  try { outcome = await serviceController.publishDropin(input); } catch (error) { threw = error; }
  assert.ok(threw !== null && outcome === undefined, 'must reject');
  assert.equal(threw?.code, CODE);
}

test('unlinkEnablement: one remove call, enablement-link kind, exact operand, service-key lock', async () => {
  const { serviceController, fake, locks } = rig();
  fake.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  const link = (await serviceController.observe()).objects.enablementLink;
  fake.calls.length = 0;
  const result = await serviceController.unlinkEnablement(link);
  assert.deepEqual(names(fake), ['open_linux_service_scope', 'remove_linux_service_object']);
  const [scope, kind, expected, lock] = fake.calls[1].args;
  assert.equal(scope.access, 'mutate');
  assert.equal(kind, 'enablement-link');
  assert.equal(expected, link);
  assert.equal(lock, locks.serviceKey);
  assert.equal(result.snapshot.state, 'absent');
  assert.equal(result.writes, 1);
  assert.equal(fake.snapshot('enablement-link').state, 'absent');
});

test('unlinkEnablement with a stale operand surfaces it, writes nothing and leaves the link', async () => {
  const { serviceController, fake } = rig();
  fake.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  const stale = (await serviceController.observe()).objects.enablementLink;
  fake.set('enablement-link', {});
  fake.calls.length = 0;
  await refused(serviceController.unlinkEnablement(stale), { nativeCode: 'SERVICE_STALE', writes: 0 });
  assert.deepEqual(names(fake), ['open_linux_service_scope', 'remove_linux_service_object']);
  assert.equal(fake.snapshot('enablement-link').state, 'symlink');
});

test('removals refuse a missing operand or one of another object before any native call', async () => {
  const { serviceController, fake } = rig();
  fake.set('daemon-dropin', { state: 'file', bytes: Buffer.from('x\n') });
  const dropin = fake.snapshot('daemon-dropin');
  const directory = fake.snapshot('daemon-dropin-directory');
  const link = fake.snapshot('enablement-link');
  await refused(serviceController.unlinkEnablement(null));
  await refused(serviceController.unlinkEnablement(dropin));
  await refused(serviceController.removeDropin(null));
  await refused(serviceController.removeDropin(directory));
  await refused(serviceController.removeDropinDirectory(null));
  await refused(serviceController.removeDropinDirectory(dropin));
  await refused(serviceController.removeDropin(link));
  assert.equal(fake.calls.length, 0);
});

test('removeDropin and removeDropinDirectory: one call each, right kind, exact operand, service-key lock', async () => {
  const { serviceController, fake, locks } = rig();
  await serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null });
  const view = await serviceController.observe();
  fake.calls.length = 0;
  await serviceController.removeDropin(view.objects.dropin);
  assert.deepEqual(names(fake), ['remove_linux_service_object']);
  assert.equal(fake.calls[0].args[1], 'daemon-dropin');
  assert.equal(fake.calls[0].args[2], view.objects.dropin);
  assert.equal(fake.calls[0].args[3], locks.serviceKey);
  fake.calls.length = 0;
  await serviceController.removeDropinDirectory(view.objects.dropinDirectory);
  // the mutate scope opened by the earlier publish is reused
  assert.deepEqual(names(fake), ['remove_linux_service_object']);
  assert.equal(fake.calls[0].args[1], 'daemon-dropin-directory');
  assert.equal(fake.calls[0].args[2], view.objects.dropinDirectory);
  assert.equal(fake.calls[0].args[3], locks.serviceKey);
  assert.equal(fake.snapshot('daemon-dropin-directory').state, 'absent');
});

test('removeDropinDirectory with the drop-in still present is refused natively with nothing removed', async () => {
  const { serviceController, fake } = rig();
  await serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null });
  const view = await serviceController.observe();
  fake.calls.length = 0;
  await refused(serviceController.removeDropinDirectory(view.objects.dropinDirectory), { nativeCode: 'SERVICE_STALE', writes: 0 });
  assert.equal(fake.snapshot('daemon-dropin-directory').state, 'directory');
  assert.equal(fake.snapshot('daemon-dropin').state, 'file');
});

test('enable: one create-only publish of enablement-link with null bytes and null operand, service-key lock', async () => {
  const { serviceController, fake, locks } = rig();
  const result = await serviceController.enable();
  assert.deepEqual(names(fake), ['open_linux_service_scope', 'publish_linux_service_object']);
  const [scope, kind, bytes, expected, lock] = fake.calls[1].args;
  assert.equal(scope.access, 'mutate');
  assert.equal(kind, 'enablement-link');
  assert.equal(bytes, null);
  assert.equal(expected, null);
  assert.equal(lock, locks.serviceKey);
  assert.equal(result.snapshot.state, 'symlink');
  assert.equal(result.snapshot.target, '/etc/systemd/system/gjc-remote-daemon@.service');
  fake.calls.length = 0;
  await refused(serviceController.enable(), { nativeCode: 'SERVICE_ALREADY_EXISTS' });
  assert.deepEqual(names(fake), ['publish_linux_service_object']);
});

test('a native failure surfaces as the module error with the native code and no native text', async () => {
  const failing = configuredRig({
    native: {
      publish_linux_service_object: () => {
        throw Object.assign(new Error('/private/path'), { code: 'SERVICE_IO_FAILED', writes: 1, ambiguous: true });
      },
    },
  });
  try { await failing.serviceController.enable(); assert.fail("must throw"); } catch (error) {
    assert.equal(error.code, CODE);
    assert.equal(error.nativeCode, 'SERVICE_IO_FAILED');
    assert.equal(error.writes, 1);
    assert.equal(error.ambiguous, true);
    assert.ok(!error.message.includes('private'));
  }
});

test('reload and start each spawn exactly their one command', async () => {
  const { serviceController, fake, spawned } = rig();
  assert.equal((await serviceController.reload()).writes, 1);
  assert.equal((await serviceController.start()).writes, 1);
  assert.deepEqual(spawned.map((call) => [call.program, ...call.argv]), [
    [SYSTEMCTL, 'daemon-reload'], [SYSTEMCTL, 'start', UNIT],
  ]);
  assert.deepEqual(names(fake), [
    'open_linux_service_scope', 'close_service_handle', 'open_linux_service_scope', 'close_service_handle',
  ]);
});

test('the native gate scope is retired immediately before each manager invocation', async () => {
  let fake;
  const callsAtInvoke = [];
  const { serviceController, fake: capturedFake } = configuredRig({ invoke: async () => {
    callsAtInvoke.push(names(fake));
    return { code: 0, stdout: '', stderr: '', writes: 1 };
  } });
  fake = capturedFake;
  await serviceController.reload();
  await serviceController.start();
  assert.deepEqual(callsAtInvoke, [
    ['open_linux_service_scope', 'close_service_handle'],
    ['open_linux_service_scope', 'close_service_handle', 'open_linux_service_scope', 'close_service_handle'],
  ]);
});

test('every manager command checks the native gate immediately before spawn and a latched gate blocks spawn', async () => {
  for (const method of ['reload', 'start', 'stop']) {
    const { serviceController, fake, spawned } = rig();
    fake.latchNativeGate();
    await refused(serviceController[method](), {
      nativeCode: 'SERVICE_MANUAL_CLEANUP', reason: 'gate', writes: 0, ambiguous: true,
    });
    assert.deepEqual(names(fake), ['open_linux_service_scope']);
    assert.equal(spawned.length, 0);
  }
});

test('an uncertain manager result is terminal for later mutation commands in the same session', async () => {
  let invocations = 0;
  const { serviceController, fake, session, invoke } = configuredRig({ invoke: async () => {
    invocations += 1;
    throw Object.assign(new Error('uncertain'), {
      code: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED', reason: 'deadline', writes: 1, ambiguous: true,
    });
  } });
  await refused(serviceController.reload(), { nativeCode: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED', reason: 'deadline', writes: 1, ambiguous: true });
  const secondController = createLinuxSuccessorController({ session, invoke, configuration: CONFIGURATION, serviceKey: KEY });
  await refused(secondController.start(), { reason: 'manager-uncertain', writes: 0, ambiguous: true });
  assert.equal(invocations, 1);
  assert.deepEqual(names(fake), ['open_linux_service_scope', 'close_service_handle']);
});

test('a returned nonzero mutation status also latches later manager mutations', async () => {
  let invocations = 0;
  const { serviceController, fake, session, invoke } = configuredRig({ invoke: async () => {
    invocations += 1;
    return { code: 1, stdout: '', stderr: 'failed', writes: 1 };
  } });
  await refused(serviceController.reload(), { reason: 'exit', writes: 1, ambiguous: true });
  const secondController = createLinuxSuccessorController({ session, invoke, configuration: CONFIGURATION, serviceKey: KEY });
  await refused(secondController.start(), { reason: 'manager-uncertain', writes: 0, ambiguous: true });
  assert.equal(invocations, 1);
  assert.deepEqual(names(fake), ['open_linux_service_scope', 'close_service_handle']);
});

test('stop spawns once; a second stop spawns nothing and refuses', async () => {
  const { serviceController, spawned } = rig();
  const result = await serviceController.stop();
  assert.equal(result.writes, 1);
  assert.deepEqual(spawned.map((call) => [call.program, ...call.argv]), [[SYSTEMCTL, 'stop', UNIT]]);
  await refused(serviceController.stop(), { reason: 'stop-repeated' });
  await refused(serviceController.stop(), { reason: 'stop-repeated' });
  assert.equal(spawned.length, 1);
});

test('a failed or slow stop is reported, never retried, and a second stop still spawns nothing', async () => {
  for (const exits of [{ stop: 1 }]) {
    const { serviceController, spawned } = rig({ exits });
    await refused(serviceController.stop(), { writes: 1, ambiguous: true, reason: 'exit' });
    assert.equal(spawned.length, 1);
    await refused(serviceController.stop(), { reason: 'stop-repeated' });
    assert.equal(spawned.length, 1);
  }
  const timedOut = configuredRig({
    invoke: async () => { throw Object.assign(new Error('deadline'), { code: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED', reason: 'deadline', writes: 1, ambiguous: true }); },
  }).serviceController;
  await refused(timedOut.stop(), { reason: 'deadline', writes: 1, ambiguous: true });
  await refused(timedOut.stop(), { reason: 'stop-repeated' });
});

test('stop is per serviceController instance: a second serviceController may stop once', async () => {
  const a = rig();
  const b = rig();
  await a.serviceController.stop();
  await b.serviceController.stop();
  assert.equal(a.spawned.length, 1);
  assert.equal(b.spawned.length, 1);
});

test('a full successor sequence uses only the seven native names and the four verbs', async () => {
  const { serviceController, fake, spawned } = rig();
  fake.set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  let view = await serviceController.observe();
  await serviceController.unlinkEnablement(view.objects.enablementLink);
  await serviceController.reload();
  await serviceController.stop();
  view = await serviceController.observe();
  await serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: view.objects.dropin.state === 'file' ? view.objects.dropin : null });
  await serviceController.reload();
  await serviceController.start();
  await serviceController.enable();
  view = await serviceController.observe();
  await serviceController.removeDropin(view.objects.dropin);
  await serviceController.removeDropinDirectory((await serviceController.observe()).objects.dropinDirectory);
  assert.ok(fake.calls.length > 0);
  assert.ok(fake.calls.every((call) => !call.outside));
  assert.equal(names(fake).filter(name => name === 'close_service_handle').length, spawned.length);
  const verbs = new Set(spawned.map((call) => call.argv[0]));
  assert.deepEqual([...verbs].sort(), ['daemon-reload', 'show', 'start', 'stop']);
  assert.equal(spawned.filter((call) => call.argv[0] === 'stop').length, 1);
  assert.ok(fake.calls.every((call) => call.name === 'close_service_handle' || SUCCESSOR_SYSTEMD_NATIVE_NAMES.includes(call.name)));
  for (const name of ['terminate_linux_service_cgroup', 'enumerate_process_tree']) {
    assert.ok(!names(fake).includes(name));
  }
});

// A service controller whose native layer or invoke misbehaves in one chosen way.
function odd({ native = {}, invoke } = {}) {
  return configuredRig({ native, invoke });
}

const okShow = async () => ({ code: 0, stdout: showText(LOADED), stderr: '', writes: 0 });

test('drop-in directory teardown requires two writes and absence, preserving ambiguous failures', async () => {
  const directory = (await rig().serviceController.observe()).objects.dropinDirectory;
  for (const [state, writes] of [['parent-absent', 2], ['absent', 1], ['absent', 3]]) {
    const snapshot = { ...directory, state, facts: null };
    const { serviceController } = odd({ native: { remove_linux_service_object: () => ({ snapshot, writes }) } });
    await refused(serviceController.removeDropinDirectory(directory), { reason: 'remove', writes, ambiguous: true });
  }
  for (const writes of [0, 1, 2]) {
    const { serviceController } = odd({ native: { remove_linux_service_object() {
      throw Object.assign(new Error(), { code: 'SERVICE_MANUAL_CLEANUP', writes, ambiguous: true });
    } } });
    await refused(serviceController.removeDropinDirectory(directory), { nativeCode: 'SERVICE_MANUAL_CLEANUP', writes, ambiguous: true });
  }
});

test('construction accepts only the lease-bound session surface and type-checks the invoke and configuration', () => {
  const r = rig();
  const base = { session: r.session, invoke: r.invoke, configuration: CONFIGURATION, serviceKey: KEY };
  assert.ok(createLinuxSuccessorController(base));
  sync(() => createLinuxSuccessorController({ ...base, invoke: {} }), { reason: 'invoke' });
  sync(() => createLinuxSuccessorController({ ...base, invoke: new Proxy(r.invoke, {}) }), { reason: 'invoke' });
  sync(() => createLinuxSuccessorController({ ...base, configuration: null }), { reason: 'options' });
  sync(() => createLinuxSuccessorController({ ...base, session: { ...r.session, systemd: null } }), { reason: 'session' });
});

test('observe refuses a malformed scope result or object read, whatever the shape error', async () => {
  const scopeOk = (...a) => rig().fake.native.open_linux_service_scope(...a);
  const handle = { kind: 'scope' };
  for (const result of [
    { handle: null, parentIdentity: {}, writes: 0 }, { handle: 'h', parentIdentity: {}, writes: 0 },
    { handle, parentIdentity: {}, writes: 1 }, { handle, writes: 0 }, { handle, parentIdentity: {}, writes: 0, extra: 1 },
  ]) {
    const { serviceController } = odd({ native: { open_linux_service_scope: () => result } });
    await refused(serviceController.observe(), { reason: 'scope' });
  }
  void scopeOk;
  for (const wrap of [(v) => ({ ...v, writes: 1 }), (v) => ({ ...v, extra: 1 }), (v) => ({ snapshot: v.snapshot })]) {
    const r = rig();
    const { serviceController } = odd({ native: { read_linux_service_object: (...a) => wrap(r.fake.native.read_linux_service_object(...a)) } });
    await refused(serviceController.observe(), { reason: 'read' });
  }
});

test('observe refuses every malformed object snapshot', async () => {
  const bad = {
    'other object kind': (s) => ({ ...s, objectKind: 'enablement-link' }),
    'unknown state': (s) => ({ ...s, state: 'weird' }),
    'file without bytes': (s) => ({ ...s, state: 'file', bytes: null }),
    'bytes on a non-file': (s) => ({ ...s, state: 'directory', bytes: Buffer.from('x') }),
    'symlink without target': (s) => ({ ...s, state: 'symlink', bytes: null, target: null }),
    'target on a non-symlink': (s) => ({ ...s, state: 'absent', bytes: null, target: '/x' }),
    'missing parent identity': (s) => ({ ...s, parentIdentity: null }),
    'extra key': (s) => ({ ...s, extra: 1 }),
    'missing key': (s) => { const { facts, ...rest } = s; return rest; },
  };
  for (const [name, mutate] of Object.entries(bad)) {
    const r = rig();
    const { serviceController } = odd({ native: { read_linux_service_object: (scope, kind) => {
      const result = r.fake.native.read_linux_service_object(scope, kind);
      return kind === 'daemon-template' ? { snapshot: mutate(result.snapshot), writes: 0 } : result;
    } } });
    await refused(serviceController.observe(), { reason: 'snapshot' });
    void name;
  }
});

test('observe refuses a show with an oversize body, a key-less line, a failed exit or a write count', async () => {
  const lines = showText(LOADED).split('\n');
  const keyless = [...lines.slice(0, 1).map(() => 'LoadStatex'), ...lines.slice(1)].join('\n');
  for (const result of [
    { code: 0, stdout: keyless, stderr: '', writes: 0 },
    { code: 0, stdout: showText({ ...LOADED, Description: 'x'.repeat(64 * 1024) }), stderr: '', writes: 0 },
    { code: 1, stdout: showText(LOADED), stderr: '', writes: 0 },
    { code: 0, stdout: showText(LOADED), stderr: '', writes: 1 },
  ]) {
    const { serviceController } = odd({ invoke: async () => result });
    await refused(serviceController.observe(), { reason: 'show' });
  }
  const { serviceController } = odd({ invoke: okShow });
  assert.equal((await serviceController.observe()).manager.LoadState, 'loaded');
});

test('observe refuses an unknown object state even when bytes and target are consistent with it', async () => {
  const r = rig();
  const { serviceController } = odd({ native: { read_linux_service_object: (scope, kind) => {
    const result = r.fake.native.read_linux_service_object(scope, kind);
    return kind === 'daemon-dropin' ? { snapshot: { ...result.snapshot, state: 'weird' }, writes: 0 } : result;
  } } });
  await refused(serviceController.observe(), { reason: 'snapshot' });
});

test('observe refuses a malformed cgroup read', async () => {
  const group = { identity: { device: '1', inode: '2' }, processes: [{ pid: 1 }], treeFingerprint: 'e'.repeat(64), processCount: 1 };
  for (const patch of [
    { processes: 'a' , processCount: 1 }, { identity: null }, { identity: 'x' }, { treeFingerprint: 5 }, { processCount: 1.5 },
  ]) {
    const { serviceController } = odd({ native: { read_linux_service_cgroup: () => ({ ...group, ...patch }) } });
    await refused(serviceController.observe(), { reason: 'cgroup' });
  }
  const { serviceController } = odd({ native: { read_linux_service_cgroup: () => group } });
  assert.deepEqual((await serviceController.observe()).cgroup, group);
});

test('a malformed invoke result is refused as ambiguous with zero writes', async () => {
  for (const result of [
    null, 'x', { code: 0, stdout: '', stderr: '' }, { code: 0, stdout: '', stderr: '', writes: 1, extra: 1 },
    { code: '0', stdout: '', stderr: '', writes: 1 }, { code: 0, stdout: 5, stderr: '', writes: 1 },
    { code: 0, stdout: '', stderr: null, writes: 1 }, { code: 0, stdout: '', stderr: '', writes: -1 },
    { code: 0, stdout: '', stderr: '', writes: 1.5 }, { code: 0.5, stdout: '', stderr: '', writes: 1 },
  ]) {
    const { serviceController } = odd({ invoke: async () => result });
    await refused(serviceController.reload(), { reason: 'result', writes: 0, ambiguous: true });
  }
});

test('a malformed publish or remove result is refused as ambiguous and a write count is kept', async () => {
  const r = rig();
  const real = r.fake.native;
  const link = '/etc/systemd/system/gjc-remote-daemon@.service';
  const symlink = (patch = {}) => ({ ...real.read_linux_service_object(real.open_linux_service_scope(r.session.roles, KEY, 'read-existing').handle, 'enablement-link').snapshot,
    state: 'symlink', target: link, ...patch });
  for (const [result, fields] of [
    [{ snapshot: symlink(), writes: 0 }, { reason: 'publish', writes: 0, ambiguous: true }],
    [{ snapshot: symlink() }, { reason: 'publish', writes: 0, ambiguous: true }],
    [{ snapshot: symlink(), writes: 2, extra: 1 }, { reason: 'publish', writes: 0, ambiguous: true }],
    [{ snapshot: symlink({ objectKind: 'daemon-dropin' }), writes: 2 }, { reason: 'snapshot', writes: 2, ambiguous: true }],
    [{ snapshot: symlink({ state: 'absent', target: null }), writes: 2 }, { reason: 'publish', writes: 2, ambiguous: true }],
  ]) {
    const { serviceController } = odd({ native: { publish_linux_service_object: () => result } });
    await refused(serviceController.enable(), fields);
  }
  const present = symlink();
  const absent = (state) => ({ ...present, state, target: null });
  for (const [result, fields] of [
    [{ snapshot: absent('absent'), writes: 0 }, { reason: 'remove', writes: 0, ambiguous: true }],
    [{ snapshot: absent('absent') }, { reason: 'remove', writes: 0, ambiguous: true }],
    [{ snapshot: absent('absent'), writes: 1, extra: 1 }, { reason: 'remove', writes: 0, ambiguous: true }],
    [{ snapshot: present, writes: 1 }, { reason: 'remove', writes: 1, ambiguous: true }],
    [{ snapshot: absent('directory'), writes: 1 }, { reason: 'remove', writes: 1, ambiguous: true }],
  ]) {
    const { serviceController } = odd({ native: { remove_linux_service_object: () => result } });
    await refused(serviceController.unlinkEnablement(present), fields);
  }
  const { serviceController } = odd({ native: { remove_linux_service_object: () => ({ snapshot: absent('parent-absent'), writes: 1 }) } });
  assert.equal((await serviceController.unlinkEnablement(present)).snapshot.state, 'parent-absent');
});

test('a drop-in publish whose result bytes differ from the rendered bytes is refused as ambiguous', async () => {
  const { serviceController } = odd({ native: { publish_linux_service_object: (scope, kind, bytes) => ({
    snapshot: { ...rig().fake.snapshot('daemon-dropin'), state: 'file', bytes: Buffer.from(`${bytes}x`) }, writes: 2,
  }) } });
  await refused(serviceController.publishDropin({ restart: 'no', release: RELEASE, expected: null }), { reason: 'publish', writes: 2, ambiguous: true });
});

test('a failed native call keeps its write count and ambiguity, and an unknown field is not copied', async () => {
  for (const [fields, expected] of [
    [{ writes: 3, ambiguous: false }, { writes: 3, ambiguous: false }],
    [{ writes: 0, ambiguous: true }, { writes: 0, ambiguous: true }],
    [{ writes: 'many' }, { writes: 0, ambiguous: false }],
    [{ writes: -4 }, { writes: 0, ambiguous: false }],
    [{ writes: 1, reason: 'native-reason' }, { writes: 1, reason: 'native-reason' }],
  ]) {
    const { serviceController } = odd({ native: { publish_linux_service_object: () => {
      throw Object.assign(new Error('x'), { code: 'SERVICE_IO_FAILED', ...fields });
    } } });
    await refused(serviceController.enable(), { nativeCode: 'SERVICE_IO_FAILED', ...expected });
  }
  const { serviceController } = odd({ native: { publish_linux_service_object: () => { throw new Error('plain'); } } });
  await refused(serviceController.enable(), { nativeCode: null, writes: 0, ambiguous: false, reason: 'publish' });
});

test('a failed invoke keeps its write count and ambiguity', async () => {
  const { serviceController } = odd({ invoke: async () => { throw Object.assign(new Error('x'), { code: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED', writes: 1, ambiguous: false, reason: 'exit' }); } });
  await refused(serviceController.start(), { writes: 1, ambiguous: false, reason: 'exit', nativeCode: 'SERVICE_LINUX_SUCCESSOR_COMMAND_REFUSED' });
  const { serviceController: other } = odd({ invoke: async () => { throw new Error('plain'); } });
  await refused(other.start(), { writes: 0, ambiguous: false, reason: 'start' });
});

test('the serviceController reaches only its five native calls even when the others exist', async () => {
  const { serviceController, fake } = rig();
  await serviceController.observe();
  assert.ok(!names(fake).includes('read_process_facts') && !names(fake).includes('read_boot_id'));
  // Reading any other native name on the fake is logged and throws.
  assert.throws(() => fake.native.terminate_linux_service_cgroup, /outside the seven/);
  assert.equal(fake.calls.at(-1).outside, true);
});

test('serviceController leases span async commands and stale session systemd methods refuse before native invocation', async () => {
  let enter;
  let release;
  const entered = new Promise((resolve) => { enter = resolve; });
  const wait = new Promise((resolve) => { release = resolve; });
  const r = configuredRig({ invoke: async () => {
    enter();
    await wait;
    return { code: 0, stdout: '', stderr: '', writes: 1 };
  } });
  const pending = r.serviceController.reload();
  await entered;
  const beforeHandles = r.store.openHandles();
  const beforeCloseCalls = r.store.calls.filter((call) => call.method === 'close_service_handle').length;
  assert.throws(() => r.session.close(), (error) => {
    assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED');
    assert.equal(error.ambiguous, false);
    return true;
  });
  assert.equal(r.store.openHandles(), beforeHandles);
  assert.equal(r.store.calls.filter((call) => call.method === 'close_service_handle').length, beforeCloseCalls);
  release();
  assert.equal((await pending).writes, 1);

  const beforeNative = r.fake.calls.length;
  assert.throws(() => r.session.systemd.readCgroup(CGROUP), (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED');
  assert.throws(() => r.session.systemd.assertNativeGate(), (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED');
  assert.equal(r.fake.calls.length, beforeNative, 'a method captured from the session cannot outlive its lease');
  assert.deepEqual(r.session.close(), { released: true });
  assert.equal(r.store.openHandles(), 0);
});

test('systemd scopes are registered by the session and released in reverse order at session close', async () => {
  const { serviceController, fake, session, store } = rig();
  await serviceController.observe();
  const opened = fake.calls.filter((call) => call.name === 'open_linux_service_scope').map((call) => call.opened);
  assert.equal(opened.length, 3);
  assert.deepEqual(session.close(), { released: true });
  const closed = fake.calls.filter((call) => call.name === 'close_service_handle').map((call) => call.args[0]);
  assert.deepEqual(closed, [...opened].reverse());
  assert.equal(store.openHandles(), 0);
});

test('a delayed observe show excludes start, stop and direct session operations until cgroup is read', async () => {
  let enterShow;
  let releaseShow;
  const entered = new Promise((resolve) => { enterShow = resolve; });
  const delayed = new Promise((resolve) => { releaseShow = resolve; });
  const invoked = [];
  const r = configuredRig({ invoke: async (argv) => {
    invoked.push(argv[1]);
    if (argv[1] === 'show') {
      enterShow();
      await delayed;
      return { code: 0, stdout: showText(LOADED), stderr: '', writes: 0 };
    }
    return { code: 0, stdout: '', stderr: '', writes: 1 };
  } });
  const observing = r.serviceController.observe();
  await entered;
  const nativeCalls = r.fake.calls.length;
  const storeCalls = r.store.calls.length;
  const rejectedByActiveLease = (error) => {
    assert.equal(error.code, 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED');
    assert.equal(error.writes, 0);
    assert.equal(error.ambiguous, false);
    return true;
  };
  await assert.rejects(r.serviceController.start(), rejectedByActiveLease);
  await assert.rejects(r.serviceController.stop(), rejectedByActiveLease);
  assert.throws(() => r.session.readRecord('startup'), rejectedByActiveLease);
  assert.equal(r.fake.calls.length, nativeCalls, 'direct session calls cannot race systemd observation');
  assert.equal(r.store.calls.length, storeCalls, 'direct session calls cannot reach store native exports');
  assert.deepEqual(invoked, ['show'], 'competing public operations do not invoke systemctl');

  releaseShow();
  const view = await observing;
  assert.equal(view.manager.ActiveState, 'active');
  assert.equal(r.fake.calls.filter((call) => call.name === 'read_linux_service_cgroup').length, 1);
  assert.deepEqual(invoked, ['show']);
  assert.deepEqual(r.session.close(), { released: true });
});
