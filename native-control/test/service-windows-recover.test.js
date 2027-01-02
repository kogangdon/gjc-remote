import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { buildServiceTransaction } from '@gjc-remote/shared/service-lifecycle-envelope';
import { windowsRoles as roles } from '../test-fixtures/service-store-model.mjs';
import {
  base, build, createHost, fingerprint, install, installation, load, next, records, recover, refusal, release as one, rollback, run, save,
  SCM_WRITES, serviceSteps, sha256, slots, status, three, two, uninstall, update,
} from '../test-fixtures/service-windows-joined-harness.mjs';

// The real host, composition, lifecycle, store, controller and recovery code over one
// in-memory host. Its service manager is a model, so this is not Windows host evidence.
after(() => installation.dispose());

const installed = createHost('bot');
await install(installed);
const first = save(installed);
const updated = load(first, two);
await update(updated, two);
const second = save(updated);
const FIRST = { current: one, previous: null, generation: 1 };
const SECOND = { current: two, previous: one, generation: 2 };
// The usual failed update: the new service runs, but it does not become ready.
async function failedUpdate(state = first, item = two) {
  const host = load(state, item);
  host.scm.readyMode = 'none';
  assert.equal((await refusal(update(host, item))).code, 'SERVICE_STARTUP_TIMEOUT');
  assert.notEqual(host.scm.process, null);
  return save(host);
}
// Everything that is awaited here comes before the first test. Otherwise the installation is
// removed too early when only some of the tests are selected.
const failed = await failedUpdate();

// One release is installed and runs, and every record names it.
async function assertInstalled(host, { current, previous, generation }, head, name) {
  const left = records(host);
  assert.deepEqual([left.head, left.manifest.value.serviceGeneration, left.manual.present, left.tombstone.present],
    [head, generation, false, false], name);
  if (head === 'withdrawn/observed') assert.deepEqual([left.startup.present, left.boundary.present], [false, false], name);
  assert.deepEqual(slots(left), [fingerprint(current), previous === null ? null : fingerprint(previous), null], name);
  const { service, process } = host.scm;
  assert.deepEqual([service.description, service.startType, service.failurePolicy],
    [`gjc-remote:v1:${fingerprint(current)}`, 'auto', 'restart-3x-10s'], name);
  // The process was started with this command line, not with the one of the other release.
  assert.ok(service.binaryPath.includes(sha256(current.archiveBytes)), name);
  assert.equal(process.binaryPath, service.binaryPath, name);
  const live = await status(next(host));
  assert.deepEqual([live.ownership, live.service, live.recovery, live.serviceGeneration], ['owned', 'running', 'clean', generation], name);
}
function assertRemoved(host, head, tombstone, name) {
  const left = records(host);
  assert.deepEqual([left.head, left.manifest.present, left.startup.present, left.boundary.present, left.manual.present, left.tombstone.present],
    [head, false, false, false, false, tombstone], name);
  assert.deepEqual(slots(left), [null, null, null], name);
  assert.deepEqual([host.scm.service, host.scm.process], [null, null], name);
}
// What the store and the service manager have written since this call.
function counter(host) {
  const total = () => host.store.totalWrites + host.scm.writes;
  const before = total();
  return () => total() - before;
}
// A refusal leaves the records and the service as they were.
async function assertRefused(host, code, change, name = code) {
  const before = records(host);
  const service = JSON.stringify(host.scm.service);
  host.steps.length = 0;
  const error = await refusal(recover(host, change));
  assert.deepEqual([error.code, error.writes, error.ambiguous === true, host.steps], [code, 0, false, []], name);
  assert.deepEqual([records(host).entries.length, records(host).manual.present, JSON.stringify(host.scm.service)],
    [before.entries.length, before.manual.present, service], name);
}
// What a process leaves that ends before each of its calls.
async function trace(host, act) {
  const states = [];
  host.refuse = (step) => { states.push({ step, state: save(host) }); return false; };
  await act(host);
  return states;
}
// Recovers, if necessary after a restart of the computer. Returns how it ended.
async function settle(host, name) {
  if (host.scm.process === null && host.scm.service !== null) {
    const attempt = next(host);
    try { await recover(attempt); } catch (error) {
      assert.equal(error.code, 'SERVICE_PROCESS_AMBIGUOUS', name);
      await assertRefused(host, 'SERVICE_PROCESS_AMBIGUOUS', {}, name);
      const restarted = next(host);
      restarted.scm.reboot();
      await recover(restarted);
      return { host: restarted, restarted: true };
    }
    return { host: attempt, restarted: false };
  }
  await recover(host);
  return { host, restarted: false };
}

const OPERATIONS = {
  install: [null, one, (host) => install(host), 12],
  update: [first, two, (host) => update(host, two), 12],
  rollback: [second, one, (host) => rollback(host), 12],
  uninstall: [first, one, (host) => uninstall(host), 6],
};
// One complete run of each operation serves all tests.
const traces = new Map();
function traced(operation) {
  const [state, item, act] = OPERATIONS[operation];
  if (!traces.has(operation)) traces.set(operation, trace(state === null ? createHost('bot') : load(state, item), act));
  return traces.get(operation);
}
// The host of a process that ended before its first call of this name.
const endedBefore = async (operation, call) =>
  load((await traced(operation)).find(({ step }) => step === call).state, OPERATIONS[operation][1]);

for (const [operation, [, item, , every]] of Object.entries(OPERATIONS)) {
  test(`recover settles a Windows ${operation} that ended before any service call or record`, async () => {
    const states = await traced(operation);
    const seen = { finished: 0, given: 0, restarted: 0, rebooted: 0 };
    const last = states.length - 1;
    for (const [index, { step, state: left }] of states.entries()) {
      const service = SCM_WRITES.includes(step);
      if (!service && index % every !== 0 && index !== last) continue;
      const name = `${operation} before ${index} ${step}`;
      let host = load(left, item);
      let before;
      // The store itself is being created, or the operation has not been recorded yet.
      try { before = records(host); } catch { assert.equal(operation, 'install', name); continue; }
      if (before.entries.at(-1)?.operation !== operation) continue;
      if (host.scm.service?.description === '') {
        // The service has no marker yet, so nothing shows that it is ours.
        await assertRefused(host, 'SERVICE_STALE', {}, name);
        host.scm.service = null;
      }
      // A restart in between starts an automatic service again.
      if (service && index % 2 === 0) { host.scm.reboot(); seen.rebooted += 1; }
      const result = await settle(host, name);
      host = result.host;
      if (result.restarted) seen.restarted += 1;
      const { head } = records(host);
      const finished = head === 'committed/observed';
      seen[finished ? 'finished' : 'given'] += 1;
      if (operation === 'uninstall') assertRemoved(host, 'committed/observed', true, name);
      else if (operation === 'install' && !finished) assertRemoved(host, 'withdrawn/observed', false, name);
      else {
        await assertInstalled(host, finished ? { install: FIRST, update: SECOND, rollback: { current: one, previous: two, generation: 3 } }[operation]
          : { update: FIRST, rollback: SECOND }[operation], head, name);
      }
    }
    assert.ok(seen.finished > 0 && seen.rebooted > 0 && (operation === 'uninstall' || seen.given > 0), JSON.stringify(seen));
    if (operation !== 'install') assert.ok(seen.restarted > 0, JSON.stringify(seen));
  });
}

const RESTORED = ['stop_win32_service', 'set_win32_service_marker', 'configure_win32_service_launch', 'start_win32_service',
  'set_win32_service_start_type', 'set_win32_service_failure_actions'];

test('recover brings the old Windows service back after a failed update, and the update can be repeated', async () => {
  const directories = (host) => ['releases', 'shawl'].map((kind) => [...host.store.roots.get(kind).node.entries.values()].map(({ identity }) => identity.fileId));
  let host = load(failed);
  const published = directories(host);
  await recover(host);
  assert.deepEqual(serviceSteps(host), RESTORED);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
  host = next(host, two);
  await update(host, two);
  assert.deepEqual(directories(host), published);
  await assertInstalled(host, SECOND, 'committed/observed');

  // The same from the second generation, with another Shawl manifest.
  host = load(await failedUpdate(second, three));
  await recover(host);
  await assertInstalled(host, SECOND, 'withdrawn/observed');
  host = next(host, one);
  await rollback(host);
  await assertInstalled(host, { current: one, previous: two, generation: 3 }, 'committed/observed');
});

test('recover terminates a Windows service that does not stop', async () => {
  const host = load(failed);
  host.scm.lateStop = Number.POSITIVE_INFINITY;
  await recover(host);
  assert.deepEqual(serviceSteps(host), ['stop_win32_service', 'terminate_win32_service_tree', ...RESTORED.slice(1)]);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('a recover of a Windows update or install that ended before any call is finished by the next one', async () => {
  const host = createHost('bot');
  host.scm.readyMode = 'none';
  assert.equal((await refusal(install(host))).code, 'SERVICE_STARTUP_TIMEOUT');
  for (const [start, check] of [
    [failed, (left, name) => assertInstalled(left, FIRST, 'withdrawn/observed', name)],
    [save(host), (left, name) => assertRemoved(left, 'withdrawn/observed', false, name)],
  ]) {
    const states = await trace(load(start), (left) => recover(left));
    for (const [index, { step, state }] of states.entries()) {
      if (!SCM_WRITES.includes(step) && index % 5 !== 0 && index !== states.length - 1) continue;
      const name = `before ${index} ${step}`;
      const result = await settle(load(state), name);
      // The end of the processes was recorded, so the next recover needs no restart.
      if (['set_win32_service_marker', 'delete_win32_service'].includes(step)) assert.equal(result.restarted, false, name);
      await check(result.host, name);
    }
  }
});

test('recover completes a half-written number of the release or of the supervisor', async () => {
  for (const [operation, check] of [
    ['install', (host, name) => assertRemoved(host, 'withdrawn/observed', false, name)],
    ['update', (host, name) => assertInstalled(host, FIRST, 'withdrawn/observed', name)],
  ]) {
    const states = await traced(operation);
    const floors = states.map(({ step }) => /(application|shawl)-win32-x64/.test(step));
    // The numbers that are written before the first journal entry belong to the new store itself.
    const begun = states.findIndex(({ step }) => step === 'publish_service_file_atomic:head.json');
    for (let index = begun; index <= floors.lastIndexOf(true) + 1; index += 1) {
      const name = `${operation} before ${index} ${states[index].step}`;
      const host = load(states[index].state, OPERATIONS[operation][1]);
      await recover(host);
      await check(host, name);
      const session = installation.store.createServiceStore({ native: host.store.facade, roles, target: host.target,
        platform: 'win32', architecture: 'x64' }).openReadOnly();
      try {
        for (const { floor, pending } of [session.readApplicationFloor(), session.readShawlFloor()]) {
          assert.deepEqual([pending, floor.activeReservation], [false, null], name);
        }
      } finally { session.close(); }
    }
  }
});

test('the store does not record a withdrawn Windows install while its trial boundary is left', async () => {
  const host = createHost('bot');
  host.scm.readyMode = 'none';
  await refusal(install(host));
  const boundary = host.store.recordBytes('manifest', 'bot', 'trial-boundary.json');
  const states = await trace(next(host), (left) => recover(left));
  // Only the withdrawal itself is missing.
  const { state } = states.findLast(({ step }) => /entry-\d+\.json$/.test(step));
  for (const left of [true, false]) {
    const { store, target } = load(state);
    if (left) store.putRaw('manifest', 'bot', 'trial-boundary.json', boundary);
    const session = installation.store.createServiceStore({ native: store.facade, roles, target, platform: 'win32', architecture: 'x64' }).openRecovery();
    try {
      const entry = session.readJournal().entries.at(-1);
      const withdrawal = buildServiceTransaction({ ...entry, phase: 'withdrawn', substep: 'observed', previousJournalFingerprint: entry.transactionFingerprint });
      if (left) assert.throws(() => session.appendJournal(withdrawal), { code: 'SERVICE_PENDING' });
      else session.appendJournal(withdrawal);
    } finally { session.close(); }
  }
});

test('recover touches a stopped Windows service only with a proof that its processes have ended', async () => {
  for (const [operation, call] of [
    // Windows can start an automatic service at any moment, also after a recorded stop.
    ['update', 'set_win32_service_start_type'], ['uninstall', 'delete_win32_service'],
    // The same for a service that still has its restart actions.
    ['update', 'set_win32_service_failure_actions'],
    // The start was requested, so the service may have run.
    ['update', 'start_win32_service'], ['install', 'start_win32_service'],
  ]) {
    const host = await endedBefore(operation, call);
    assert.equal(host.scm.process, null);
    await assertRefused(host, 'SERVICE_PROCESS_AMBIGUOUS', {}, `${operation} ${call}`);
  }
  // The stop was recorded after every process had ended.
  let host = await endedBefore('update', 'configure_win32_service_launch');
  await recover(host);
  await assertInstalled(host, FIRST, 'withdrawn/observed', 'recorded stop');
  // An install that has not reached its start.
  host = await endedBefore('install', 'set_win32_service_failure_actions');
  await recover(host);
  assertRemoved(host, 'withdrawn/observed', false, 'not started');
  // The trial belongs to another boot, whatever the exit code says.
  host = await endedBefore('install', 'start_win32_service');
  host.scm.reboot();
  host.scm.service.runtime.win32ExitCode = 0;
  await recover(host);
  assertRemoved(host, 'withdrawn/observed', false, 'another boot');
  // A recover that ended after its stop and before the record: only the exit code is left.
  const states = await trace(await endedBefore('update', 'stop_win32_service'), (left) => recover(left));
  host = load(states[states.findIndex(({ step }) => step === 'stop_win32_service') + 1].state);
  assert.deepEqual([host.scm.process, host.scm.service.startType, records(host).boundary.present], [null, 'demand', false]);
  await assertRefused(host, 'SERVICE_PROCESS_AMBIGUOUS', {}, 'before the record');
  host.scm.reboot();
  assert.equal(host.scm.service.runtime.win32ExitCode, 1077);
  await recover(host);
  await assertInstalled(host, FIRST, 'withdrawn/observed', 'never started');
});

test('a proof of the end does not count for a Windows service that was started again after it', async () => {
  // Windows restarts the old service after its forced stop, which was recorded.
  const forced = load(first, two);
  forced.scm.lateStop = Number.POSITIVE_INFINITY;
  assert.equal((await refusal(update(forced, two))).code, 'SERVICE_PENDING');
  assert.equal(records(forced).head, 'quiescent/observed');
  const restarted = next(forced);
  restarted.scm.restartAfterFailure();
  // The new service starts by itself in another boot than its trial.
  const booted = load((await traced('update')).findLast(({ step }) => step === 'set_win32_service_failure_actions').state);
  booted.scm.reboot();
  for (const [name, host] of [['restarted', restarted], ['booted', booted]]) {
    assert.notEqual(host.scm.process, null, name);
    // Its application stays after the wrapper has ended.
    Object.assign(host.scm.child, { trees: 0, lingers: Number.POSITIVE_INFINITY });
    assert.equal((await refusal(recover(host))).code, 'SERVICE_TREE_SURVIVOR', name);
    const later = next(host);
    assert.notEqual(later.scm.childProcess, null, name);
    await assertRefused(later, 'SERVICE_PROCESS_AMBIGUOUS', {}, name);
    later.scm.reboot();
    await recover(later);
    await assertInstalled(later, FIRST, 'withdrawn/observed', name);
  }
});

test('a proof of the end does not count after recover itself has started the old Windows service', async () => {
  // The recover ends after the start, then the wrapper ends and leaves its application.
  const states = await trace(load(failed), (host) => recover(host));
  const host = load(states.find(({ step }) => step === 'set_win32_service_start_type').state);
  assert.notEqual(host.scm.childProcess, null);
  host.scm.child.lingers = Number.POSITIVE_INFINITY;
  host.scm.process = null;
  host.scm.service.runtime = { ...host.scm.service.runtime, state: 'stopped', processId: 0, win32ExitCode: 1067 };
  await assertRefused(host, 'SERVICE_PROCESS_AMBIGUOUS');
  host.scm.reboot();
  await recover(host);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('recover finds the application of a Windows service whose configured path has another case', async () => {
  const host = load(failed);
  host.scm.child.executable = host.configuration.runtimePath.toUpperCase();
  assert.notEqual(host.scm.child.executable, host.configuration.runtimePath);
  await recover(host);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('recover waits while a Windows service starts or ends without a process ID', async () => {
  const host = load(failed);
  // Long enough that a stop that is taken for complete too early reaches the next setters.
  Object.assign(host.scm, { startPending: 5, stopTail: 10 });
  await recover(host);
  assert.deepEqual(serviceSteps(host), RESTORED);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('recover waits until a deleted Windows service is gone, and can be repeated', async () => {
  const start = await endedBefore('install', 'set_win32_service_failure_actions');
  const late = next(start);
  late.scm.deleteLingers = 5;
  await recover(late);
  assertRemoved(late, 'withdrawn/observed', false);
  const held = next(start);
  held.scm.deleteLingers = Number.POSITIVE_INFINITY;
  const error = await refusal(recover(held));
  assert.deepEqual([error.code, error.ambiguous], ['SERVICE_PENDING', true]);
  const later = next(held);
  later.scm.service = null;
  await recover(later);
  assertRemoved(later, 'withdrawn/observed', false);
});

test('recover brings the old Windows daemon back', async () => {
  const daemon = createHost('daemon');
  await install(daemon);
  const host = load(await failedUpdate(save(daemon)));
  await recover(host);
  assert.deepEqual(serviceSteps(host), RESTORED);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('a given up Windows daemon leaves the bot of the same host alone and can be installed again', async () => {
  const bot = load(first, three);
  const daemon = createHost('daemon', bot.store);
  daemon.release = three;
  daemon.scm.readyMode = 'none';
  assert.equal((await refusal(install(daemon, records(bot).floors, three))).code, 'SERVICE_STARTUP_TIMEOUT');
  daemon.scm.child.trees = 2;
  await recover(daemon);
  assertRemoved(daemon, 'withdrawn/observed', false);
  assert.deepEqual(records(bot).floors, { applicationSequenceFloor: 3, shawlSequenceFloor: 2 });
  await assertInstalled(bot, FIRST, 'committed/observed');
  // Only the daemon may use its published release again. The bot can use it after that.
  const refused = await refusal(update(next(bot), three));
  assert.deepEqual([refused.code, refused.writes], ['SERVICE_PENDING', 0]);
  const again = createHost('daemon', bot.store);
  again.release = three;
  await install(again, records(bot).floors, three);
  assert.equal(records(again).head, 'committed/observed');
  await update(bot, three);
  await assertInstalled(bot, { current: three, previous: one, generation: 2 }, 'committed/observed');
});

test('a recover that ended while it settled both numbers is finished by the next one', async () => {
  const states = await traced('install');
  const begun = states.findIndex(({ step }) => step === 'publish_service_file_atomic:head.json');
  // The number of the supervisor is half-written, and the one of the release is reserved.
  const start = states.slice(begun).find(({ step }) => step === 'publish_service_file_atomic:shawl-win32-x64.json').state;
  for (const [index, { step, state }] of (await trace(load(start), (host) => recover(host))).entries()) {
    const host = load(state);
    // The half-written one is completed first, so there are never two of them.
    const session = installation.store.createServiceStore({ native: host.store.facade, roles, target: host.target,
      platform: 'win32', architecture: 'x64' }).openReadOnly();
    try {
      assert.ok(!(session.readApplicationFloor().pending && session.readShawlFloor().pending), `before ${index} ${step}`);
    } finally { session.close(); }
    await recover(host);
    assertRemoved(host, 'withdrawn/observed', false, `before ${index} ${step}`);
  }
});

test('recover restarts the old Windows service once its stop was recorded, also if it still runs', async () => {
  const host = await endedBefore('update', 'stop_win32_service');
  assert.notEqual(host.scm.process, null);
  const written = counter(host);
  const { writes } = await recover(host);
  assert.ok(writes > 0);
  assert.equal(writes, written());
  assert.deepEqual(serviceSteps(host), ['set_win32_service_start_type', 'set_win32_service_failure_actions', 'stop_win32_service',
    'start_win32_service', 'set_win32_service_start_type', 'set_win32_service_failure_actions']);
  await assertInstalled(host, FIRST, 'withdrawn/observed');
});

test('recover finishes the last records of a Windows update without the service', async () => {
  const host = load((await traced('update')).at(-1).state, two);
  host.scm.process = null;
  host.scm.service.runtime = { ...host.scm.service.runtime, state: 'stopped', processId: 0 };
  await recover(host);
  assert.deepEqual([serviceSteps(host), records(host).head, slots(records(host))],
    [[], 'committed/observed', [fingerprint(two), fingerprint(one), null]]);
});

test('a finished Windows recover whose store could not be closed is not reported as a success', async () => {
  const host = load(failed);
  const { transactionId, transactionFingerprint } = records(host).entries.at(-1);
  host.store.closeFailure = { name: 'control', remaining: 1 };
  const error = await refusal(run(host, 'recover', { ...base(host), acceptServiceDisruption: true,
    expected: { transactionId, journalFingerprint: transactionFingerprint } }));
  assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP');
  await assertInstalled(next(host), FIRST, 'withdrawn/observed');
});

test('recover does not report an old Windows service that has not ended or not started, and can be repeated', async () => {
  for (const [child, code, steps] of [
    [{ lingers: Number.POSITIVE_INFINITY }, 'SERVICE_TREE_SURVIVOR', ['stop_win32_service']],
    [{ trees: Number.POSITIVE_INFINITY }, 'SERVICE_STARTUP_TIMEOUT', RESTORED.slice(0, 4)],
  ]) {
    const host = load(failed);
    Object.assign(host.scm.child, child);
    const written = counter(host);
    const error = await refusal(recover(host));
    assert.deepEqual([error.code, error.ambiguous, serviceSteps(host)], [code, true, steps]);
    assert.ok(error.writes > 0);
    assert.equal(error.writes, written());
    const { host: later } = await settle(next(host), code);
    await assertInstalled(later, FIRST, 'withdrawn/observed', code);
  }
});

for (const [name, arrange, change, code] of [
  ['a changed setting', ({ scm }) => { scm.service.preshutdownTimeout = 1; }],
  ['a fingerprint that does not belong to the settings', ({ scm }) => { scm.configDrift = '1'.repeat(64); }],
  ['another command line', ({ scm }) => { scm.service.binaryPath += ' "--extra"'; }],
  ['the marker of another release', ({ scm }) => { scm.service.description = `gjc-remote:v1:${'0'.repeat(64)}`; }],
  ['other restart actions', ({ scm }) => { Object.assign(scm.service, { failurePolicy: 'other', failureResetPeriod: 1 }); }],
  ['an unknown restart action', ({ scm }) => {
    Object.assign(scm.service, { failurePolicy: 'other', failureActions: [{ type: 'unknown', delayMs: 1 }] });
    scm.configDrift = '1'.repeat(64); // The model cannot calculate it.
  }],
  ['a missing service', ({ scm }) => { scm.service = null; scm.process = null; }],
  ['a changed .env', (host) => { host.env = 'DISCORD_TOKEN=changed\n'; }],
  ['a process of another program', ({ scm }) => { scm.launch = { ...scm.launch, supervisorPath: 'C:\\other.exe' }; }],
  ['a journal that has moved on', () => {}, { expected: { transactionId: 'other', journalFingerprint: '0'.repeat(64) } }],
  ['no accepted disruption', () => {}, { acceptServiceDisruption: false }, 'SERVICE_PENDING'],
].map(([name, arrange, change = {}, code = 'SERVICE_STALE']) => [name, arrange, change, code])) {
  test(`recover of a Windows update refuses ${name} and changes nothing`, async () => {
    const host = load(failed);
    arrange(host);
    await assertRefused(host, code, change);
  });
}

test('a Windows update that ended before the stop is given up without the host configuration', async () => {
  const host = load(first, two);
  // The new release is published and protected, and the old service still runs.
  host.refuse = (step) => step === 'publish_service_file_atomic:bot.json';
  await refusal(update(host, two));
  const { pid } = host.scm.process;
  const later = next(host);
  later.env = 'DISCORD_TOKEN=changed\n';
  await recover(later);
  assert.deepEqual([serviceSteps(later), later.scm.process.pid], [[], pid]);
  await assertInstalled(later, FIRST, 'withdrawn/observed');
});

test('a withdrawn Windows install can be repeated with the next release and the same supervisor', async () => {
  const host = createHost('bot');
  host.refuse = (step) => step === 'start_win32_service';
  await refusal(install(host));
  const later = next(host);
  later.scm.reboot();
  await recover(later);
  assertRemoved(later, 'withdrawn/observed', false);
  const supervisor = () => [...later.store.roots.get('shawl').node.entries.values()].map(({ identity }) => identity.fileId);
  const before = supervisor();
  const item = build({ applicationSequence: 2, shawlSequence: 2, additionalPayloadEntries: 1 });
  const again = next(later, item);
  await install(again, records(later).floors, item);
  assert.deepEqual(supervisor(), before);
  await assertInstalled(again, { current: item, previous: null, generation: 1 }, 'committed/observed');
});
