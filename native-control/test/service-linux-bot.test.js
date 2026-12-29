import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { serialize } from 'node:v8';
import {
  buildServiceArtifactBinding, buildServiceReferenceRecord, buildServiceReferenceSlot,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { managedHostSetFingerprint } from '@gjc-remote/shared/mapping-envelope';
import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { REQUEST_LIMITS } from '../src/service-cli.js';
import { linuxBotInstallation } from '../src/service-linux-bot-installation.js';
import { checkLinuxBotEnvironment } from '../src/service-linux-bot-preflight.js';
import { createLinuxBotReadinessObserver } from '../src/service-linux-bot-readiness.js';
import { baseClock, bootId, roles } from '../test-fixtures/service-linux-model.mjs';
import {
  BOT_ENVIRONMENT, botConfiguration, botEvent, botInstallationSlot, botInstallRequest, botRecoverRequest, botRollbackRequest,
  botStatusRequest, botUninstallRequest, botUpdateRequest, createBotModel, environmentText, Systemd255Bot,
} from '../test-fixtures/service-linux-bot-model.mjs';
import { createPinnedDeploymentInstallation } from '../test-fixtures/pinned-deployment-installation.mjs';
import { buildSignedRelease } from '../test-fixtures/service-release-model.mjs';

// The real bot host, lifecycle, store, acquisition and controller over one
// in-memory host. This is not evidence for systemd, a filesystem or Discord.
const installation = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'], includeBotHost: true });
after(() => installation.dispose());
const { createLinuxBotHost } = installation.botHost;
const release = buildSignedRelease(installation, { applicationSequence: 1 });

function records(model) {
  const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
    platform: 'linux', architecture: 'x64' }).openReadOnly();
  try {
    const { entries } = session.readJournal();
    return {
      entries, head: `${entries.at(-1)?.phase}/${entries.at(-1)?.substep}`,
      manifest: session.readManifest('current'), resource: session.readResourceProof('current'),
      references: session.readReferences(), startup: session.readStartupProof(), tombstone: session.readTombstone(),
      manual: session.readManualCleanup(), floor: session.readApplicationFloor().floor.committedSequence,
    };
  } finally { session.close(); }
}

const run = (model, operation, request) => createLinuxBotHost({ operation, ...model.authorities() })[operation](request);
const install = (model) => run(model, 'install', botInstallRequest(release));

let installedState = null;
let uninstallRequest = null;
async function installedBot() {
  if (installedState === null) {
    const model = createBotModel(release);
    await install(model);
    installedState = model.save();
    const { manifest, floor } = records(model);
    uninstallRequest = botUninstallRequest(manifest.value, floor);
  }
  return createBotModel(release, installedState);
}
const uninstall = (model) => run(model, 'uninstall', uninstallRequest);

async function refusal(promise) {
  try { await promise; } catch (error) { return error; }
  return assert.fail('expected a refusal');
}

test('the shipped bot slot is empty', () => assert.equal(linuxBotInstallation, null));

test('bot install and uninstall commit through the real lifecycle, store and controller', async () => {
  const model = createBotModel(release);
  const { invoke } = model;
  let atStart = null;
  model.invoke = (argv) => {
    if (argv[1] === 'start') atStart = structuredClone(model.store.roots.get('control').node.entries.get('reference')
      .entries.get('bot.json').bytes);
    return invoke(argv);
  };
  const receipt = await install(model);
  assert.equal(receipt.serviceGeneration, 1);
  assert.equal(receipt.writes, model.writes());
  assert.equal(model.observed, 1);
  assert.deepEqual(model.systemd.commands, ['daemon-reload', 'start', 'daemon-reload', 'daemon-reload']);
  assert.equal(model.systemd.phase(), 'final');
  const committed = records(model);
  assert.equal(committed.head, 'committed/observed');
  // The release was protected before the start, and exactly that slot became current.
  const provisional = JSON.parse(Buffer.from(atStart).toString('utf8'));
  assert.equal(provisional.current, null);
  assert.deepEqual(committed.references.value.current, provisional.provisional);
  assert.deepEqual(committed.references.value.current.artifacts.map((item) => item.artifactKind), ['application']);
  assert.equal(committed.references.value.provisional, null);

  const next = createBotModel(release, model.save());
  const removed = await run(next, 'uninstall', botUninstallRequest(committed.manifest.value, committed.floor));
  assert.equal(removed.serviceGeneration, 2);
  assert.equal(removed.writes, next.writes());
  assert.deepEqual(next.systemd.commands, ['stop', 'daemon-reload']);
  assert.equal(next.systemd.phase(), 'absent');
  assert.equal(next.systemd.mapFor().has('enablement-link'), false);
  const absent = records(next);
  for (const record of ['manifest', 'resource', 'startup', 'manual']) assert.equal(absent[record].present, false, record);
  assert.equal(absent.tombstone.present, true);
  assert.equal(absent.references.value.current, null);
  const steps = absent.entries.slice(committed.entries.length).map((entry) => `${entry.phase}/${entry.substep}`);
  assert.deepEqual(steps.filter((step, index) => step !== steps[index - 3]), [
    'prepared/none', 'transition-marker-intent/intent', 'transition-marker-intent/observed',
    'stopping/intent', 'stopping/action', 'stopping/observed', 'quiescent/intent', 'quiescent/observed',
    'tombstoned/intent', 'tombstoned/observed',
    'resource-removed/intent', 'resource-removed/action', 'resource-removed/observed',
    'references-released/observed', 'committed/observed',
  ]);

  // ADR 0006: a tombstone is not removable, so this host refuses a new bot.
  const again = createBotModel(release, next.save());
  const request = botInstallRequest(release);
  request.expected.applicationSequenceFloor = absent.floor;
  const refused = await refusal(run(again, 'install', request));
  assert.deepEqual([refused.code, refused.writes, refused.ambiguous, again.writes()], ['SERVICE_TOMBSTONED', 0, false, 0]);
});

for (const [name, arrange, code] of [
  ['a stopped bot', ({ systemd }) => { systemd.stopped = systemd.process.invocation; systemd.process = null; }, 'SERVICE_STALE'],
  ['a failed bot', ({ systemd }) => {
    systemd.stopped = systemd.process.invocation; systemd.process = null; systemd.stopState = 'failed';
  }, 'SERVICE_STALE'],
  ['changed unit bytes', ({ systemd }) => {
    const unit = systemd.mapFor().get('bot-unit');
    unit.bytes = Buffer.from(unit.bytes.toString('utf8').replace('gjc-remote bot', 'another bot'));
  }, 'SERVICE_STALE'],
  ['a missing enablement link', ({ systemd }) => { systemd.mapFor().delete('enablement-link'); }, 'SERVICE_STALE'],
  ...Object.entries({
    UID: '1003', User: 'gjc-daemon', ControlGroup: '/system.slice/other.service', KillMode: 'process',
    Environment: 'HOME=/private', DropInPaths: '/etc/systemd/system/gjc-remote-bot.service.d/x.conf',
    Requires: 'sysinit.target system.slice foreign.service', TriggeredBy: 'foreign.timer', ConditionResult: 'no',
    NeedDaemonReload: 'yes',
  }).map(([key, value]) => [`${key}=${value}`, ({ systemd }) => { systemd.change = (manager) => { manager[key] = value; }; }, 'SERVICE_STALE']),
]) {
  test(`bot uninstall refuses ${name} before any write`, async () => {
    const model = await installedBot();
    arrange(model);
    const before = records(model).entries.length;
    const error = await refusal(uninstall(model));
    assert.deepEqual([error.code, error.writes, model.writes(), model.systemd.commands], [code, 0, 0, []]);
    const left = records(model);
    assert.equal(left.entries.length, before);
    assert.equal(left.manual.present, false);
  });
}

const foreignProcess = () => ({ pid: 4999, invocation: '9'.repeat(32), startTime: 'foreign', treeFingerprint: '9'.repeat(64) });
// `substep` shows where it was refused: `action` is the first read after the reload.
for (const [name, arrange, substep] of [
  ...Object.entries({ NRestarts: '1', InvocationID: '9'.repeat(32), UID: '1001', ConditionResult: 'yes',
    ConditionTimestampMonotonic: '5', ExecMainStartTimestampMonotonic: '5', Requires: 'sysinit.target system.slice foreign.service',
  }).map(([key, value]) => [`${key}=${value}`, ({ systemd }) => {
    systemd.change = (manager) => { if (systemd.unit() !== null) manager[key] = value; };
  }, key === 'Requires' ? 'observed' : 'action']),
  ['a bot that something else started', (model) => {
    model.refuse = (step) => { if (step === 'daemon-reload') model.systemd.process = foreignProcess(); return false; };
  }, 'action'],
  ['a process left in the control group', (model) => {
    const { read_linux_service_cgroup: read } = model.native;
    model.native = { ...model.native, read_linux_service_cgroup: (...args) => {
      if (model.systemd.unit() === null || model.systemd.process !== null) return read(...args);
      model.systemd.process = foreignProcess();
      try { return read(...args); } finally { model.systemd.process = null; }
    } };
  }, 'action'],
  ['a replaced unit file', (model) => {
    model.refuse = (step) => {
      if (step === 'publish_service_file_atomic:bot.json') model.systemd.mapFor().get('bot-unit').identity.inode = '77';
      return false;
    };
  }, 'observed'],
]) {
  test(`bot install does not start a bot with ${name}`, async () => {
    const model = createBotModel(release);
    arrange(model);
    const error = await refusal(install(model));
    assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
    assert.equal(model.systemd.commands.includes('start'), false);
    assert.equal(records(model).head, `transition-marker-intent/${substep}`);
  });
}

for (const [key, value] of Object.entries({ NRestarts: '1', UID: '1003', ControlGroup: '/system.slice/other.service',
  InvocationID: '0'.repeat(32), AssertResult: 'no', ConditionTimestampMonotonic: '1600001' })) {
  test(`bot install refuses a started bot with ${key}=${value}`, async () => {
    const model = createBotModel(release);
    model.systemd.change = (manager) => { if (model.systemd.process !== null) manager[key] = value; };
    const error = await refusal(install(model));
    assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
    assert.deepEqual(model.systemd.commands, ['daemon-reload', 'start']);
    assert.equal(records(model).head, 'trial-start-intent/action');
    assert.equal(model.observed, 0);
  });
}

test('bot uninstall refuses a host that also has a daemon before any write', async () => {
  const model = await installedBot();
  const references = model.store.roots.get('control').node.entries.get('reference');
  const key = `daemon-host-${'2'.repeat(64)}`;
  const [application] = records(model).references.value.current.artifacts;
  const template = buildServiceArtifactBinding({ artifactKind: 'shared-template', rootKind: null,
    artifactFingerprint: 'a'.repeat(64), manifestFingerprint: null, treeFingerprint: null, directoryIdentity: null,
    directoryIdentityFingerprint: null }, 'linux');
  references.entries.set(`${key}.json`, model.store.file(canonicalJsonBytes(buildServiceReferenceRecord({
    serviceKey: key, component: 'daemon', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    current: buildServiceReferenceSlot({ serviceGeneration: 1, transactionId: 'tx-daemon', transactionNonce: '3'.repeat(32),
      artifacts: [application, template] }, { platform: 'linux', component: 'daemon' }),
    previous: null, provisional: null,
  }))));
  const error = await refusal(uninstall(model));
  assert.deepEqual([error.code, error.writes, error.ambiguous, model.writes()], ['SERVICE_UNSUPPORTED', 0, false, 0]);
  assert.notEqual(model.systemd.process, null);
});

test('bot uninstall removes a bot that systemd restarted', async () => {
  const model = await installedBot();
  model.systemd.restarts = 1;
  await uninstall(model);
  assert.equal(records(model).head, 'committed/observed');
  assert.equal(model.systemd.phase(), 'absent');
});

test('bot uninstall waits for a bot that is still stopping', async () => {
  const model = await installedBot();
  model.systemd.stopAnswers = 3;
  await uninstall(model);
  assert.equal(records(model).head, 'committed/observed');
  assert.deepEqual(model.systemd.commands, ['stop', 'daemon-reload']);
});

test('bot uninstall keeps the unit of a bot that had to be killed', async () => {
  const model = await installedBot();
  model.systemd.stopAnswers = Infinity;
  const error = await refusal(uninstall(model));
  assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
  assert.equal(model.steps.filter((step) => step.startsWith('terminate_linux_service_cgroup')).length, 1);
  assert.deepEqual(model.systemd.commands, ['stop']);
  assert.equal(model.systemd.process, null);
  assert.equal(model.systemd.phase(), 'final');
  assert.equal(records(model).tombstone.present, false);
});

test('bot uninstall does not stop a bot that changed after the first check', async () => {
  const model = await installedBot();
  model.refuse = (step) => {
    if (step === 'publish_service_file_atomic:head.json') model.systemd.change = (manager) => { manager.UID = '1003'; };
    return false;
  };
  const error = await refusal(uninstall(model));
  assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
  assert.deepEqual(model.systemd.commands, []);
  assert.equal(records(model).head, 'prepared/none');
});

test('bot uninstall keeps the unit of a bot that failed while stopping', async () => {
  const model = await installedBot();
  model.systemd.stopState = 'failed';
  const error = await refusal(uninstall(model));
  assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
  const left = records(model);
  assert.equal(left.tombstone.present, false);
  assert.equal(left.manual.present, true);
  assert.equal(model.systemd.phase(), 'final');
  assert.deepEqual(model.systemd.commands, ['stop']);
});

test('bot uninstall refuses a unit that systemd still knows after the removal', async () => {
  const model = await installedBot();
  model.systemd.change = (manager) => {
    if (model.systemd.unit() === null) Object.assign(manager, { LoadState: 'loaded' });
  };
  const error = await refusal(uninstall(model));
  assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_MANUAL_CLEANUP', true, model.writes()]);
  const left = records(model);
  assert.equal(left.head, 'resource-removed/action');
  // The probe for the manual record meets the same answer, so none is written.
  assert.equal(left.manual.present, false);
  assert.equal(model.systemd.phase(), 'absent');
});

// What one refused call leaves behind. There is no supported repair yet, so
// these states are what an operator will find.
for (const [operation, step, code, ambiguous, head, left] of [
  ['install', 'publish_linux_service_object:bot-unit', 'SERVICE_IO_FAILED', false, 'transition-marker-intent/action', 'absent stopped'],
  ['install', 'publish_service_file_atomic:bot.json', 'SERVICE_IO_FAILED', false, 'transition-marker-intent/observed', 'trial stopped'],
  ['install', 'publish_service_file_atomic:startup.json', 'SERVICE_IO_FAILED', false, 'starting/intent', 'trial running'],
  ['install', 'publish_linux_service_object:enablement-link', 'SERVICE_IO_FAILED', false, 'activation-observed/action', 'final-restart-armed running'],
  ['uninstall', 'stop', 'SERVICE_IO_FAILED', true, 'stopping/action', 'final running'],
  ['uninstall', 'publish_service_file_atomic:current.json', 'SERVICE_IO_FAILED', false, 'tombstoned/intent', 'final stopped'],
  ['uninstall', 'remove_linux_service_object:bot-unit', 'SERVICE_IO_FAILED', false, 'resource-removed/action', 'final-restart-armed stopped'],
  ['uninstall', 'remove_service_object_exact:startup.json', 'SERVICE_IO_FAILED', false, 'resource-removed/observed', 'absent stopped'],
]) {
  test(`bot ${operation} reports a refused ${step} and what it left`, async () => {
    const model = operation === 'install' ? createBotModel(release) : await installedBot();
    let refused = false;
    model.refuse = (name) => {
      if (refused || name !== step) return false;
      refused = true;
      return true;
    };
    const error = await refusal(operation === 'install' ? install(model) : uninstall(model));
    assert.equal(refused, true);
    assert.deepEqual([error.code, error.ambiguous, error.writes], [code, ambiguous, model.writes()]);
    const after = records(model);
    assert.equal(after.head, head);
    assert.equal(after.manual.present, ambiguous);
    assert.equal(`${model.systemd.phase()} ${model.systemd.process === null ? 'stopped' : 'running'}`, left);
    if (left === 'trial stopped') assert.equal(model.systemd.commands.includes('start'), false);
  });
}

test('bot install gives the publication 30 minutes', async (t) => {
  const model = createBotModel(release);
  const realNow = Date.now;
  let late = 0;
  t.mock.method(Date, 'now', () => realNow() + late);
  // The first file is written 29 minutes after the acquisition started.
  model.refuse = (step) => { if (step === 'begin_service_artifact_write') late = 29 * 60_000; return false; };
  await install(model);
  assert.equal(records(model).head, 'committed/observed');

  // The archive and the inventory are finished first; the third file is the first one
  // of the release. Between files and after the publication the limit is a plain
  // refusal. Inside a file it leaves an unfinished file for manual cleanup.
  for (const [at, finished, code, manual] of [
    ['finish_service_artifact_write', 3, 'SERVICE_ACQUISITION_DEADLINE_EXCEEDED', false],
    ['write_service_artifact_chunk', 2, 'SERVICE_MANUAL_CLEANUP', true],
    ['publish_service_directory_no_replace', 3, 'SERVICE_ACQUISITION_DEADLINE_EXCEEDED', false],
  ]) {
    const slow = createBotModel(release);
    late = 0;
    let count = 0;
    slow.refuse = (step) => {
      if (step === 'finish_service_artifact_write') count += 1;
      if (step === at && count >= finished) late = 30 * 60_000;
      return false;
    };
    const error = await refusal(install(slow));
    assert.equal(error.code, code, at);
    if (at !== 'publish_service_directory_no_replace') assert.equal(count, finished, at);
    const left = records(slow);
    assert.deepEqual([left.head, left.floor, left.manual.present], ['sequence-reserved/observed', 0, manual], at);
    assert.equal(slow.systemd.phase(), 'absent');
  }
});

test('bot install refused at its first unit access leaves a published release and no unit', async () => {
  const model = createBotModel(release);
  const { native } = model;
  const accesses = [];
  model.native = Object.freeze({ ...native, open_linux_service_scope(...args) {
    accesses.push(args[1]);
    if (args[1] === 'mutate') {
      throw Object.assign(new Error('stopped on purpose'), { code: 'SERVICE_IO_FAILED', operation: 'open_linux_service_scope', writes: 0, ambiguous: false });
    }
    return native.open_linux_service_scope(...args);
  } });
  const error = await refusal(install(model));
  assert.deepEqual([error.code, error.ambiguous], ['SERVICE_IO_FAILED', false]);
  assert.equal(accesses.filter((access) => access === 'mutate').length, 1);
  const left = records(model);
  assert.deepEqual([left.head, left.floor, left.manual.present], ['transition-marker-intent/intent', 1, false]);
  assert.ok(model.steps.includes('publish_service_directory_no_replace'));
  assert.equal(model.steps.some((step) => step.startsWith('publish_linux_service_object')), false);
  assert.deepEqual([model.systemd.commands, model.systemd.phase()], [[], 'absent']);
});

test('bot install reports an unconfirmed handle close in its receipt', async () => {
  const model = createBotModel(release);
  model.store.closeFailure = { name: 'control', remaining: 1 };
  const error = await refusal(install(model));
  assert.equal(error.ambiguous, true);
  assert.equal(error.writes, model.writes());
});

async function status(model) {
  const { writes, ...receipt } = await run(model, 'status', botStatusRequest());
  assert.deepEqual([writes, model.writes(), model.systemd.commands], [0, 0, []]);
  return Object.fromEntries(['ownership', 'service', 'activation', 'recovery', 'serviceGeneration'].map((key) => [key, receipt[key]]));
}
const ABSENT = { ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', recovery: 'clean', serviceGeneration: 0 };

test('bot status follows a host from empty over installed to removed without a write', async () => {
  assert.deepEqual(await status(createBotModel(release)), ABSENT);
  assert.deepEqual(await status(await installedBot()),
    { ownership: 'owned', service: 'running', activation: 'enabled', recovery: 'clean', serviceGeneration: 1 });
  const removing = await installedBot();
  await uninstall(removing);
  assert.deepEqual(await status(createBotModel(release, removing.save())), ABSENT);
});

test('bot status does not report absence while systemd still knows the unit', async () => {
  const removing = await installedBot();
  await uninstall(removing);
  for (const model of [createBotModel(release), createBotModel(release, removing.save())]) {
    model.systemd.change = (manager) => { manager.LoadState = 'loaded'; };
    const error = await refusal(run(model, 'status', botStatusRequest()));
    assert.deepEqual([error.writes, model.writes()], [0, 0]);
  }
});

test('bot status after a failed install names the open recovery, not an invalid request', async () => {
  for (const [arrange, code] of [
    [({ systemd }) => { systemd.log = () => []; }, 'SERVICE_PENDING'],
    [({ systemd }) => { systemd.change = (manager) => { if (systemd.process !== null) manager.UID = '1003'; }; }, 'SERVICE_PENDING'],
    [({ systemd }) => { systemd.states = () => 'D'; }, 'SERVICE_MANUAL_CLEANUP'],
  ]) {
    const failed = createBotModel(release);
    arrange(failed);
    await refusal(install(failed));
    assert.equal(records(failed).manual.present, code === 'SERVICE_MANUAL_CLEANUP');
    const model = createBotModel(release, failed.save());
    const error = await refusal(run(model, 'status', botStatusRequest()));
    assert.deepEqual([error.code, error.writes, model.writes(), model.systemd.commands], [code, 0, 0, []]);
  }
});

test('bot install works on a host whose journal has no record of the bot', async () => {
  const model = createBotModel(release);
  model.systemd.emptyJournal = true;
  await install(model);
  assert.equal(records(model).head, 'committed/observed');
});

test('the readiness observer reads all pages in one round and trusts no unread rest', async () => {
  const observe = (messages, invoke = null) => {
    const systemd = new Systemd255Bot();
    systemd.process = { pid: 4001, invocation: '1'.repeat(32) };
    for (const message of messages(systemd.process)) systemd.appendRuntimeJournal({ MESSAGE: message });
    const observer = createLinuxBotReadinessObserver({ invoke: invoke ?? ((argv) => systemd.invoke(argv)),
      configuration: botConfiguration, clock: () => baseClock });
    const trial = { bootId, unitName: 'gjc-remote-bot.service', invocationId: systemd.process.invocation, mainPid: 4001,
      boundaryMs: baseClock, preStartCursor: '' };
    return { systemd, next: () => observer(trial) };
  };
  const several = observe((process) => [...Array(100).fill('text'), botEvent(process, 1)]);
  assert.equal((await several.next()).connectivityObservation, 'last-observed-connected');
  assert.equal(several.systemd.messageQueries, 4);

  const full = observe((process) => [botEvent(process, 1), ...Array(2047).fill('text')]);
  assert.equal(await full.next(), null);
  assert.notEqual(await full.next(), null);

  for (const result of [{ code: 1 }, { stderr: 'warning' }, { stdout: 'no JSON\n' }]) {
    const failed = observe(() => [], () => ({ code: 0, stdout: '', stderr: '', writes: 0, ...result }));
    await assert.rejects(failed.next(), { code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: false });
  }
});

test('the configuration check has the limits of the bot', () => {
  const checked = (count, extra = {}) => {
    const hosts = Array.from({ length: count }, (_, index) => `host-${index}`);
    return checkLinuxBotEnvironment(
      Buffer.from(environmentText({ ...BOT_ENVIRONMENT, HOST_TOKENS: hosts.map((host) => `${host}:token-${host}`).join(','), ...extra })),
      { ...botConfiguration, expectedHostCount: count, expectedHostSetFingerprint: managedHostSetFingerprint(new Map(hosts.map((host) => [host, '']))) });
  };
  assert.equal(checked(16).hostIds.size, 16);
  assert.throws(() => checked(17), { code: 'SERVICE_BOT_CONFIG_HOST_TOKENS' });
  checked(1, { GJC_INVOKE_IDLE_TIMEOUT_MS: '86400000', GJC_INVOKE_HARD_CAP_MS: '86390000' });
  for (const extra of [{ GJC_INVOKE_IDLE_TIMEOUT_MS: '86400001' }, { GJC_INVOKE_HARD_CAP_MS: '86390001' }]) {
    assert.throws(() => checked(1, extra), { code: 'SERVICE_BOT_CONFIG_TIMEOUT' });
  }
});

// [milliseconds after the start, message, changed journal fields]
const CLOSED = { listener: 'closed', discord: 'disconnected', hosts: [] };
const readyAt = (ms) => (process) => [[0, botEvent(process, 1, CLOSED)], [ms, botEvent(process, 2)]];
const plain = (count) => Array.from({ length: count }, (_, index) => [0, `HostRegistry: refused connection ${index}`]);

for (const [name, log] of [
  ['at the last moment', readyAt(50_000)],
  ['after a Discord reconnect', (process) => [[0, botEvent(process, 1)], [0, botEvent(process, 2, { discord: 'disconnected' })],
    [2_000, botEvent(process, 3)]]],
  ['between hundreds of other log lines', (process) => [...plain(300), [0, null], [0, [...Buffer.from('control \u0001')]],
    [0, Array(4096).fill(255)], [0, 'warning:\tretry\u2028later\u2029'], [0, '{"level":"warn","event":"other"}'], [0, '{ no JSON'], [0, botEvent(process, 1)]]],
]) {
  test(`bot install accepts a bot that is ready ${name}`, async () => {
    const model = createBotModel(release);
    model.systemd.log = log;
    await install(model);
    assert.equal(records(model).head, 'committed/observed');
  });
}

const forged = (process) => `HostRegistry: host 'desk' connected (${botEvent(process, 1)}, protocol 3)`;
for (const [name, log, code] of [
  ['is ready too late', readyAt(50_001), 'SERVICE_STARTUP_TIMEOUT'],
  ['misses one host', (process) => [[0, botEvent(process, 1, { hosts: ['desk'] })]], 'SERVICE_STARTUP_TIMEOUT'],
  ['has no Discord session', (process) => [[0, botEvent(process, 1, { discord: 'disconnected' })]], 'SERVICE_STARTUP_TIMEOUT'],
  ['has no listener', (process) => [[0, botEvent(process, 1, { listener: 'closed' })]], 'SERVICE_STARTUP_TIMEOUT'],
  ['writes no event', () => plain(3), 'SERVICE_STARTUP_TIMEOUT'],
  ['only quotes an event in a log line', (process) => [[0, forged(process)]], 'SERVICE_STARTUP_TIMEOUT'],
  ['lost a host again on the next journal page', (process) => [...plain(30), [0, botEvent(process, 1)],
    [0, botEvent(process, 2, { hosts: ['desk'] })]], 'SERVICE_STARTUP_TIMEOUT'],
  ['has its event from another process', (process) => [[0, botEvent(process, 1), { _PID: '4999' }]], 'SERVICE_STARTUP_TIMEOUT'],
  ['has its event from another invocation', (process) => [[0, botEvent(process, 1), { _SYSTEMD_INVOCATION_ID: '9'.repeat(32) }]],
    'SERVICE_STARTUP_TIMEOUT'],
  ['skips an event', (process) => [[0, botEvent(process, 1, CLOSED)], [0, botEvent(process, 3)]], 'SERVICE_TRIAL_NOT_OBSERVED'],
  ['repeats the event of another start', (process) => [[0, botEvent({ ...process, pid: 4999 }, 1)]], 'SERVICE_TRIAL_NOT_OBSERVED'],
  ['writes a cut event', (process) => [[0, botEvent(process, 1).slice(0, 300)]], 'SERVICE_TRIAL_NOT_OBSERVED'],
]) {
  test(`bot install refuses a bot that ${name}`, async () => {
    const model = createBotModel(release);
    model.systemd.log = log;
    const error = await refusal(install(model));
    assert.deepEqual([error.code, error.ambiguous, error.writes], [code, false, model.writes()]);
    const left = records(model);
    assert.deepEqual([left.head, left.startup.present, left.manual.present], ['starting/intent', false, false]);
    assert.deepEqual([model.systemd.commands, model.systemd.phase()], [['daemon-reload', 'start'], 'trial']);
  });
}

for (const [name, states] of [
  ['the process', (left) => (read) => read === 'facts' && left.count-- > 0],
  ['the process tree', (left) => (read) => read === 'tree' && left.count-- > 0],
  ['the control group', (left) => (read) => read === 'cgroup' && left.count-- > 0],
]) {
  test(`bot install repeats a first sample in which ${name} waits for the disk`, async () => {
    const model = createBotModel(release);
    const left = { count: 5 };
    const waits = states(left);
    model.systemd.states = (read) => (waits(read) ? 'D' : undefined);
    await install(model);
    assert.ok(left.count < 0);
    assert.equal(records(model).head, 'committed/observed');
  });
}

test('bot install waits until systemd has executed the runtime', async () => {
  const model = createBotModel(release);
  const { read_process_facts: read } = model.native;
  let left = 3;
  model.native = Object.freeze({ ...model.native, read_process_facts: (pid) => {
    const facts = read(pid);
    return facts !== null && left-- > 0 ? { ...facts, executable: '/usr/lib/systemd/systemd-executor', owner: 'uid:0' } : facts;
  } });
  await install(model);
  assert.equal(records(model).head, 'committed/observed');
});

test('bot install gives up a start that stays in disk wait or becomes another process', async () => {
  for (const arrange of [
    ({ systemd }) => { systemd.states = () => 'D'; },
    ({ systemd }) => {
      let reads = 0;
      systemd.states = () => {
        reads += 1;
        if (reads === 1) return 'D';
        systemd.process.startTime = 'other';
        return undefined;
      };
    },
  ]) {
    const model = createBotModel(release);
    arrange(model);
    const started = model.now;
    const error = await refusal(install(model));
    assert.deepEqual([error.ambiguous, error.writes, model.observed], [true, model.writes(), 0]);
    assert.ok(model.now - started <= 3_000);
    assert.equal(records(model).head, 'trial-start-intent/action');
  }
});

test('a disk wait during the trial is no evidence and ends no healthy bot', async () => {
  const model = createBotModel(release);
  model.systemd.log = readyAt(1_000);
  let left = 4;
  model.systemd.states = () => (model.observed === 1 && left-- > 0 ? 'D' : undefined);
  await install(model);
  assert.ok(left < 0);
  assert.equal(records(model).head, 'committed/observed');

  for (const [change, code] of [
    [() => {}, 'SERVICE_STARTUP_TIMEOUT'],
    [(process) => { process.startTime = 'other'; }, 'SERVICE_TRIAL_NOT_OBSERVED'],
  ]) {
    const stuck = createBotModel(release);
    stuck.systemd.log = readyAt(1_000);
    stuck.systemd.states = () => {
      if (stuck.observed === 0) return undefined;
      change(stuck.systemd.process);
      return 'D';
    };
    const error = await refusal(install(stuck));
    assert.equal(error.code, code);
    assert.equal(stuck.observed, 1);
    assert.equal(records(stuck).startup.present, false);
  }
});

test('a short disk wait of a ready bot does not end its install, a lasting one or another process does', async () => {
  for (const every of [2, 3, 5]) {
    const model = createBotModel(release);
    let reads = 0;
    model.systemd.states = () => (model.observed > 0 && ++reads % every === 0 ? 'D' : undefined);
    await install(model);
    assert.ok(reads > 32, `${reads} reads`);
    assert.equal(records(model).head, 'committed/observed');
  }
  // From each of these reads on, so that every later check meets it once.
  for (const from of [1, 9, 12, 21, 24]) {
    for (const lasting of [true, false]) {
      const model = createBotModel(release);
      let reads = 0;
      model.systemd.states = () => {
        if (model.observed === 0 || ++reads < from) return undefined;
        if (lasting || reads === from) return 'D';
        // The repeated read finds a process that is awake, but not the trial process.
        model.systemd.process.startTime = 'other';
        return undefined;
      };
      const error = await refusal(install(model));
      const left = records(model);
      assert.equal(error.writes, model.writes());
      assert.notEqual(left.head, 'committed/observed');
      assert.ok(reads < from + 40, `${reads} reads`);
      if (lasting) assert.ok(reads >= from + 9, `${reads} reads`);
      else {
        // After the startup receipt, a stale epoch also leaves a manual cleanup record.
        assert.deepEqual([error.code, error.ambiguous, left.manual.present],
          from === 1 ? ['SERVICE_TRIAL_NOT_OBSERVED', false, false] : ['SERVICE_STALE', false, true], `read ${from}`);
      }
    }
  }
});

test('an install does not commit when its receipt expires during the last repeated reads', async () => {
  const attempt = (expireAt) => {
    const model = createBotModel(release);
    let reads = 0;
    model.systemd.states = () => {
      if (model.observed === 0) return undefined;
      reads += 1;
      if (reads === expireAt) model.now = baseClock + 60_001;
      return undefined;
    };
    return { model, reads: () => reads };
  };
  const complete = attempt(null);
  await install(complete.model);
  const total = complete.reads();
  // The last read of all belongs to the check after the final expiry comparison.
  const late = attempt(total);
  const error = await refusal(install(late.model));
  assert.deepEqual([error.code, late.reads()], ['SERVICE_STALE', total]);
  const left = records(late.model);
  assert.equal(left.manual.present, true);
  assert.notEqual(left.head, 'committed/observed');
});

test('a running bot with two different manager reads is refused, also when the next read is steady', async () => {
  const model = createBotModel(release);
  let changed = false;
  const { invoke } = model;
  model.invoke = (argv) => {
    const result = invoke(argv);
    if (argv[0] !== '/usr/bin/busctl' || model.observed === 0 || changed) return result;
    changed = true;
    return { ...result, stdout: result.stdout.replace('"running"', '"exited"') };
  };
  const error = await refusal(install(model));
  assert.equal(changed, true);
  const left = records(model);
  assert.deepEqual([error.code, left.manual.present, left.head], ['SERVICE_STALE', true, 'starting/intent']);
  assert.notEqual(model.systemd.process, null);
});

test('a short disk wait before the stop does not end an uninstall, a lasting one does', async () => {
  for (const at of [1, 2, 3]) {
    const model = await installedBot();
    let reads = 0;
    model.systemd.states = () => (++reads === at ? 'D' : undefined);
    await uninstall(model);
    assert.ok(reads > 3, `${reads} reads`);
    assert.equal(records(model).head, 'committed/observed');
    assert.equal(model.systemd.phase(), 'absent');
  }
  const stuck = await installedBot();
  stuck.systemd.states = () => 'D';
  const error = await refusal(uninstall(stuck));
  assert.deepEqual([error.ambiguous, error.writes], [true, stuck.writes()]);
  assert.deepEqual(stuck.systemd.commands, []);
  assert.notEqual(stuck.systemd.process, null);
});

test('a bot that ends between two reads of the manager is a failed trial', async () => {
  const model = createBotModel(release);
  model.systemd.log = readyAt(5_000);
  const { invoke } = model;
  model.invoke = (argv) => {
    const result = invoke(argv);
    // The typed read is the second of the three reads.
    if (argv[0] === '/usr/bin/busctl' && model.observed > 0 && model.systemd.process !== null) {
      Object.assign(model.systemd, { stopState: 'failed' }).endProcess();
    }
    return result;
  };
  const error = await refusal(install(model));
  assert.deepEqual([error.code, error.ambiguous], ['SERVICE_TRIAL_NOT_OBSERVED', false]);
  assert.deepEqual([records(model).head, records(model).manual.present], ['starting/intent', false]);
});

for (const [name, when, head] of [
  ['directly after the start', () => true, 'trial-start-intent/action'],
  ['during the trial', (model) => model.observed > 0, 'starting/intent'],
]) {
  test(`a bot that ends by itself ${name} is a failed trial without manual cleanup`, async () => {
    const model = createBotModel(release);
    model.systemd.log = readyAt(5_000);
    const { invoke } = model;
    model.invoke = (argv) => {
      if (model.systemd.process !== null && when(model)) Object.assign(model.systemd, { stopState: 'failed' }).endProcess();
      return invoke(argv);
    };
    const error = await refusal(install(model));
    assert.deepEqual([error.code, error.ambiguous, error.writes], ['SERVICE_TRIAL_NOT_OBSERVED', false, model.writes()]);
    const left = records(model);
    assert.deepEqual([left.head, left.manual.present], [head, false]);
  });
}

// A process that is just ending is missing, or the native reader cannot read it.
for (const [read, code] of [['read_process_facts', null], ['read_process_facts', 'SERVICE_PROCESS_AMBIGUOUS'],
  ['enumerate_process_tree', 'SERVICE_TREE_AMBIGUOUS'], ['read_linux_service_cgroup', 'SERVICE_TREE_AMBIGUOUS'],
  ['read_linux_service_cgroup', null], ['read_linux_service_cgroup', 'empty']]) {
  test(`a bot that ends during ${read} (${code ?? 'missing'}) is a failed trial, and a running one is not`, async () => {
    for (const [rounds, head] of [[0, 'trial-start-intent/action'], [1, 'starting/intent']]) {
      for (const ends of [true, false]) {
        const model = createBotModel(release);
        model.systemd.log = readyAt(5_000);
        const { [read]: original } = model.native;
        let done = false;
        model.native = Object.freeze({ ...model.native, [read](...args) {
          if (model.systemd.process === null || model.observed < rounds || done) return original(...args);
          const value = original(...args);
          if (ends) Object.assign(model.systemd, { stopState: 'failed' }).endProcess();
          if (code === null) return null;
          if (code === 'empty') return { ...value, processes: [], processCount: 0 };
          done = true;
          throw Object.assign(new Error('unreadable'), { code, operation: read, writes: 0, ambiguous: true });
        } });
        const error = await refusal(install(model));
        const left = records(model);
        assert.equal(left.head, head);
        assert.equal(error.writes, model.writes());
        if (ends) assert.deepEqual([error.code, error.ambiguous, left.manual.present], ['SERVICE_TRIAL_NOT_OBSERVED', false, false]);
        else if (code === null || code === 'empty') assert.equal(error.ambiguous, rounds === 0);
        else assert.deepEqual([error.code, error.ambiguous], [code, true]);
      }
    }
  });
}

const environment = (change) => ({ files }) => {
  files.files.get('/etc/gjc-remote/bot.env').bytes = Buffer.from(typeof change === 'string' ? change
    : environmentText(Object.fromEntries(Object.entries({ ...BOT_ENVIRONMENT, ...change }).filter(([, value]) => value !== undefined))));
};
const text = environmentText(BOT_ENVIRONMENT);
const file = (path, change) => ({ files }) => Object.assign(files.files.get(path), change);
const directory = (path, change) => ({ files }) => Object.assign(files.directories.get(path), change);
const channels = (value) => ({ files }) => { files.channels.bytes = Buffer.from(value); };
for (const [code, cases] of Object.entries({
  FILE: { 'a readable bot.env': file('/etc/gjc-remote/bot.env', { mode: 0o644 }),
    'no bot.env': ({ files }) => files.files.delete('/etc/gjc-remote/bot.env') },
  FORMAT: Object.fromEntries(Object.entries({ 'a comment': `# note\n${text}`, 'an export': `export ${text}`, 'a duplicate': `${text}DISCORD_TOKEN=x\n`,
    'a quoted value': `${text}HOST_WS_PORT="7711"\n`, 'a backslash': `${text}HOST_WS_PORT=77\\\n11\n`, 'an outer space': `${text}HOST_WS_PORT= 7711\n`,
    'a Windows line end': text.replaceAll('\n', '\r\n'), 'a line without a value': `${text}HOST_WS_PORT\n` })
    .map(([name, value]) => [name, environment(value)])),
  KEY: Object.fromEntries(['DISCORD_TOKEN_FILE', 'HOST_TOKENS_FILE', 'HOME', 'PATH', 'NODE_OPTIONS', 'DOTENV_CONFIG_PATH', 'INVOCATION_ID',
    'GJC_REMOTE_SYSTEMD_SERVICE', 'GJC_MANAGEMENT_ROLE_BINDINGS', 'GJC_NATIVE_WORKSPACE_SERVING']
    .map((key) => [key, environment({ [key]: '' })]).concat([['debug output', environment({ GJC_REMOTE_DEBUG: '1' })],
      ['another channel file', environment({ CHANNELS_CONFIG: '/etc/other.json' })]])),
  DISCORD_TOKEN: { 'no token': environment({ DISCORD_TOKEN: undefined }), 'an empty token': environment({ DISCORD_TOKEN: '' }) },
  HOST_TOKENS: { 'no host': environment({ HOST_TOKENS: undefined }), 'a missing host': environment({ HOST_TOKENS: 'desk:a' }),
    'another host': environment({ HOST_TOKENS: 'desk:a,other:b' }), 'an empty host token': environment({ HOST_TOKENS: 'desk:a,lab:' }) },
  ALLOWED_USERS: { 'an empty required list': environment({ GJC_BOT_ALLOWED_USERS: '' }),
    'a name instead of an ID': environment({ GJC_BOT_ALLOWED_USERS: '123,somebody' }), 'an unknown switch': environment({ GJC_REMOTE_REQUIRE_ALLOWLIST: 'yes' }) },
  TIMEOUT: { 'a time that is no number': environment({ GJC_INVOKE_IDLE_TIMEOUT_MS: '5m' }), 'a zero time': environment({ GJC_INVOKE_HARD_CAP_MS: '0' }) },
  PORT: { 'a reserved port': environment({ HOST_WS_PORT: '80' }), 'a large port': environment({ HOST_WS_PORT: '65536' }) },
  ACCOUNT: { 'another UID': file('/etc/passwd', { bytes: Buffer.from('gjc-bot:x:1002:989::/:/bin/false\n') }),
    'no account': file('/etc/passwd', { bytes: Buffer.from('root:x:0:0::/root:/bin/sh\n') }) },
  RUNTIME: { 'another executable': file(botConfiguration.runtimePath, { bytes: Buffer.from('other') }),
    'a writable folder above it': directory('/usr/bin', { mode: 0o775 }), 'a folder that the bot cannot pass': directory('/usr/bin', { mode: 0o750 }) },
  WORKING_DIRECTORY: { 'a folder of the bot': directory(botConfiguration.workingDirectory, { uid: 1001 }),
    'a folder that the bot cannot pass': directory(botConfiguration.workingDirectory, { mode: 0o700 }),
    'a .env file': ({ files }) => files.files.set(`${botConfiguration.workingDirectory}/.env`, files.file('', 0o600)) },
  HOME: { 'no home': ({ files }) => files.directories.delete(botConfiguration.homeDirectory) },
  CHANNELS: { 'no channel file': ({ files }) => { files.channels = null; }, 'broken JSON': channels('{'),
    'an unknown host': channels('{"1":{"hostId":"other","workDir":"/srv/work"}}'),
    ...Object.fromEntries(['.gjc-remote-control', '.channels.json.managed-history.json', '.channels.json.genesis-bootstrap-blocker']
      .map((name) => [name, ({ files }) => files.traces.add(name)])) },
  PORT_IN_USE: { 'a used default port': ({ files }) => files.usedPorts.add(7711),
    'a used configured port': (model) => { environment({ HOST_WS_PORT: '7800' })(model); model.files.usedPorts.add(7800); } },
})) {
  test(`bot install refuses with SERVICE_BOT_CONFIG_${code} before any write and without a value`, async () => {
    for (const [name, arrange] of Object.entries(cases)) {
      const model = createBotModel(release);
      arrange(model);
      const error = await refusal(install(model));
      assert.deepEqual([error.code, error.writes, error.ambiguous], [`SERVICE_BOT_CONFIG_${code}`, 0, false], name);
      assert.deepEqual([model.steps, model.systemd.commands], [[], []], name);
      assert.doesNotMatch(`${error.stack}${JSON.stringify(error)}${error.cause}`, /secret-discord-token|token-of/, name);
    }
  });
}

test('bot install accepts every optional setting', async () => {
  const model = createBotModel(release);
  environment({ HOST_WS_PORT: '7800', GJC_REMOTE_DEBUG: '0', CHANNELS_CONFIG: botConfiguration.channelsConfig,
    GJC_INVOKE_IDLE_TIMEOUT_MS: '600000', GJC_INVOKE_HARD_CAP_MS: '3600000', GJC_REMOTE_REQUIRE_ALLOWLIST: '0', GJC_BOT_ALLOWED_USERS: undefined })(model);
  model.files.usedPorts.add(7711);
  await install(model);
  assert.equal(records(model).head, 'committed/observed');
  assert.equal(model.files.closed, 3);
});

test('bot install does not start a bot whose configuration changed after the first check', async () => {
  for (const change of [
    ({ files }) => { files.files.get('/etc/gjc-remote/bot.env').inode += 100; },
    environment({ GJC_BOT_ALLOWED_USERS: '987654321098765432' }),
    ({ files }) => { files.channels.inode = '70'; },
  ]) {
    const model = createBotModel(release);
    model.refuse = (step) => { if (step === 'publish_linux_service_object:bot-unit') change(model); return false; };
    const error = await refusal(install(model));
    assert.deepEqual([error.code, error.writes], ['SERVICE_BOT_CONFIG_CHANGED', model.writes()]);
    assert.equal(model.systemd.commands.includes('start'), false);
    assert.equal(model.systemd.process, null);
  }
});

test('the bot host runs once and refuses an online release', async () => {
  const model = await installedBot();
  const host = createLinuxBotHost({ operation: 'uninstall', ...model.authorities() });
  await host.uninstall(uninstallRequest);
  const steps = model.steps.length;
  await assert.rejects(host.uninstall(uninstallRequest), { code: 'SERVICE_INVALID', writes: 0, ambiguous: false });
  assert.equal(model.steps.length, steps);

  const fresh = createBotModel(release);
  const online = { ...botInstallRequest(release), source: { kind: 'github-release', tag: 'v1.2.3' } };
  await assert.rejects(run(fresh, 'install', online), { code: 'SERVICE_UNSUPPORTED', writes: 0, ambiguous: false });
  assert.equal(fresh.steps.length, 0);
});

test('the bot host needs every authority and a bot target', async () => {
  const model = createBotModel(release);
  for (const [operation, missing] of [['install', 'native'], ['install', 'invoke'], ['install', 'preflight'],
    ['status', 'native'], ['status', 'invoke'], ['uninstall', 'native'], ['uninstall', 'invoke'],
    ['recover', 'native'], ['recover', 'invoke'],
    ...['update', 'rollback'].flatMap((operation) => ['native', 'invoke', 'preflight'].map((name) => [operation, name]))]) {
    assert.throws(() => createLinuxBotHost({ operation, ...model.authorities(), [missing]: undefined }),
      { code: 'SERVICE_UNSUPPORTED', writes: 0, ambiguous: false }, `${operation} ${missing}`);
  }
  for (const operation of ['restart', undefined]) {
    assert.throws(() => createLinuxBotHost({ operation, ...model.authorities() }), { code: 'SERVICE_UNSUPPORTED' });
  }
  const host = createLinuxBotHost({ operation: 'install', ...model.authorities() });
  assert.deepEqual(Object.keys(host), ['install']);
  const daemon = { ...botInstallRequest(release), target: { component: 'daemon', hostId: 'host' } };
  await assert.rejects(host.install(daemon), { code: 'SERVICE_INVALID', writes: 0 });
  assert.equal(model.steps.length, 0);
});

test('the real service command installs, updates, rolls back, uninstalls and recovers a bot from a filled slot', {
  skip: process.platform !== 'linux' || process.arch !== 'x64' ? 'the entrypoint offers the slot only on Linux x64' : false,
}, async () => {
  const lastEntry = (model) => {
    const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
      platform: 'linux', architecture: 'x64' }).openReadOnly();
    try { return session.readJournal().entries.at(-1); } finally { session.close(); }
  };
  const slot = join(installation.packageRoot, 'src/service-linux-bot-installation.js');
  const shipped = readFileSync(slot);
  const directory = mkdtempSync(join(tmpdir(), 'gjc-bot-command-'));
  const releasePath = join(directory, 'release');
  const statePath = join(directory, 'state');
  writeFileSync(releasePath, serialize(release));
  // CI has no root. The model stands in for everything root would touch, so only
  // the entrypoint's UID gate is modelled there.
  const uid = process.getuid() === 0 ? []
    : ['--import', 'data:text/javascript,process.getuid=()=>0;process.geteuid=()=>0;'];
  const command = (operation, request, bound = request, boundOperation = operation) => {
    writeFileSync(slot, botInstallationSlot({ operation: boundOperation, statePath, releasePath,
      requestSha256: createHash('sha256').update(canonicalJsonBytes(bound, REQUEST_LIMITS)).digest('hex') }));
    const child = spawnSync(process.execPath, [...uid, join(installation.packageRoot, 'src/service-entrypoint.js'), operation],
      { input: canonicalJsonBytes(request), encoding: 'utf8', timeout: 120_000 });
    assert.equal(child.stderr, '');
    const receipt = JSON.parse(child.stdout);
    assert.equal(child.stdout, `${canonicalJson(receipt)}\n`);
    return { status: child.status, receipt };
  };
  try {
    const request = botInstallRequest(release);
    for (const [bound, boundOperation] of [[{ ...request, roles: { ...request.roles, bot: roles.recovery } }, 'install'], [request, 'uninstall']]) {
      const { status, receipt } = command('install', request, bound, boundOperation);
      assert.deepEqual([status, receipt.code, receipt.writes], [1, 'SERVICE_UNSUPPORTED', 0]);
    }
    const observed = () => {
      const { status: exit, receipt } = command('status', botStatusRequest());
      assert.deepEqual([exit, receipt.status, receipt.writes], [0, 'ok', 0]);
      return [receipt.receipt.ownership, receipt.receipt.service];
    };
    assert.deepEqual(observed(), ['absent', 'missing']);

    // An install that ended in its trial is withdrawn by the recover command and can be repeated.
    const failed = createBotModel(release);
    let failing = false;
    failed.refuse = (name) => { failing ||= name === 'publish_service_file_atomic:startup.json'; return failing; };
    await assert.rejects(run(failed, 'install', request));
    assert.equal(failing, true);
    writeFileSync(statePath, failed.save());
    const trial = lastEntry(createBotModel(release, readFileSync(statePath)));
    const withdrawn = command('recover', botRecoverRequest(trial));
    assert.deepEqual([withdrawn.status, withdrawn.receipt.status, withdrawn.receipt.receipt.transactionId],
      [0, 'ok', trial.transactionId]);
    assert.deepEqual(observed(), ['absent', 'missing']);
    const repeated = command('install', { ...request, expected: { ...request.expected, applicationSequenceFloor: 1 } });
    assert.deepEqual([repeated.status, repeated.receipt.status], [0, 'ok']);
    assert.deepEqual(observed(), ['owned', 'running']);
    rmSync(statePath);

    const installed = command('install', request);
    assert.deepEqual([installed.status, installed.receipt.status, installed.receipt.receipt.serviceGeneration], [0, 'ok', 1]);
    const model = createBotModel(release, readFileSync(statePath));
    assert.equal(model.systemd.phase(), 'final');
    const { manifest, floor } = records(model);
    assert.deepEqual(observed(), ['owned', 'running']);

    // The same uninstall, ended before its stop, is finished by the recover command.
    const complete = readFileSync(statePath);
    const interrupted = createBotModel(release, complete);
    const stop = (name) => name === 'stop';
    let ended = false;
    interrupted.refuse = (name) => { ended ||= stop(name); return ended; };
    await assert.rejects(run(interrupted, 'uninstall', botUninstallRequest(manifest.value, floor)));
    assert.equal(ended, true);
    writeFileSync(statePath, interrupted.save());
    const entry = lastEntry(createBotModel(release, readFileSync(statePath)));
    const denied = command('recover', botRecoverRequest(entry, false));
    assert.deepEqual([denied.status, denied.receipt.code, denied.receipt.writes], [1, 'SERVICE_PENDING', 0]);
    const recovered = command('recover', botRecoverRequest(entry));
    assert.deepEqual([recovered.status, recovered.receipt.status, recovered.receipt.receipt.transactionId],
      [0, 'ok', entry.transactionId]);
    assert.equal(createBotModel(release, readFileSync(statePath)).systemd.phase(), 'absent');
    assert.deepEqual(observed(), ['absent', 'missing']);
    writeFileSync(statePath, complete);

    // An update that failed in its trial is given up by the recover command. Then it succeeds,
    // and the rollback brings the first release back.
    const newer = buildSignedRelease(installation, { applicationSequence: 2, additionalPayloadEntries: 1 });
    writeFileSync(releasePath, serialize(newer));
    const current = () => records(createBotModel(release, readFileSync(statePath)));
    const waiting = createBotModel(newer, complete);
    waiting.systemd.log = () => [];
    await assert.rejects(run(waiting, 'update', botUpdateRequest(manifest.value, floor, newer)), { code: 'SERVICE_STARTUP_TIMEOUT' });
    writeFileSync(statePath, waiting.save());
    const given = command('recover', botRecoverRequest(lastEntry(createBotModel(release, readFileSync(statePath)))));
    assert.deepEqual([given.status, given.receipt.status], [0, 'ok']);
    assert.deepEqual([current().manifest.value.manifestFingerprint, current().floor], [manifest.value.manifestFingerprint, 2]);
    assert.deepEqual(observed(), ['owned', 'running']);
    const updated = command('update', botUpdateRequest(manifest.value, 2, newer));
    assert.deepEqual([updated.status, updated.receipt.status, updated.receipt.receipt.serviceGeneration], [0, 'ok', 2]);
    assert.deepEqual(observed(), ['owned', 'running']);
    const back = command('rollback', botRollbackRequest(current().manifest.value, manifest.value.applicationManifestFingerprint));
    assert.deepEqual([back.status, back.receipt.status, back.receipt.receipt.serviceGeneration], [0, 'ok', 3]);
    assert.equal(current().manifest.value.applicationManifestFingerprint, manifest.value.applicationManifestFingerprint);
    assert.deepEqual(observed(), ['owned', 'running']);
    writeFileSync(releasePath, serialize(release));
    writeFileSync(statePath, complete);

    const removed = command('uninstall', botUninstallRequest(manifest.value, floor));
    assert.deepEqual([removed.status, removed.receipt.status, removed.receipt.receipt.serviceGeneration], [0, 'ok', 2]);
    assert.equal(createBotModel(release, readFileSync(statePath)).systemd.phase(), 'absent');
    assert.deepEqual(observed(), ['absent', 'missing']);
  } finally {
    writeFileSync(slot, shipped);
    rmSync(directory, { recursive: true, force: true });
  }
});
