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
import { canonicalJson, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { REQUEST_LIMITS } from '../src/service-cli.js';
import { linuxBotInstallation } from '../src/service-linux-bot-installation.js';
import { roles } from '../test-fixtures/service-linux-model.mjs';
import {
  botInstallationSlot, botInstallRequest, botUninstallRequest, createBotModel,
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
  for (const missing of ['native', 'invoke', 'compatibility', 'observeApplication']) {
    assert.throws(() => createLinuxBotHost({ operation: 'install', ...model.authorities(), [missing]: undefined }),
      { code: 'SERVICE_UNSUPPORTED', writes: 0, ambiguous: false }, missing);
  }
  for (const operation of ['status', 'update', 'rollback', 'recover', undefined]) {
    assert.throws(() => createLinuxBotHost({ operation, ...model.authorities() }), { code: 'SERVICE_UNSUPPORTED' });
  }
  const host = createLinuxBotHost({ operation: 'install', ...model.authorities() });
  assert.deepEqual(Object.keys(host), ['install']);
  const daemon = { ...botInstallRequest(release), target: { component: 'daemon', hostId: 'host' } };
  await assert.rejects(host.install(daemon), { code: 'SERVICE_INVALID', writes: 0 });
  assert.equal(model.steps.length, 0);
});

test('the real service command installs and uninstalls a bot from a filled slot', {
  skip: process.platform !== 'linux' || process.arch !== 'x64' ? 'the entrypoint offers the slot only on Linux x64' : false,
}, () => {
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
    const installed = command('install', request);
    assert.deepEqual([installed.status, installed.receipt.status, installed.receipt.receipt.serviceGeneration], [0, 'ok', 1]);
    const model = createBotModel(release, readFileSync(statePath));
    assert.equal(model.systemd.phase(), 'final');
    const { manifest, floor } = records(model);
    const removed = command('uninstall', botUninstallRequest(manifest.value, floor));
    assert.deepEqual([removed.status, removed.receipt.status, removed.receipt.receipt.serviceGeneration], [0, 'ok', 2]);
    assert.equal(createBotModel(release, readFileSync(statePath)).systemd.phase(), 'absent');
  } finally {
    writeFileSync(slot, shipped);
    rmSync(directory, { recursive: true, force: true });
  }
});
