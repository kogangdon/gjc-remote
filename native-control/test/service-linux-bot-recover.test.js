import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import {
  buildServiceArtifactBinding, buildServiceReferenceRecord, buildServiceReferenceSlot,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { FakeLinuxNative, roles } from '../test-fixtures/service-linux-model.mjs';
import {
  botInstallRequest, botRecoverRequest, botStatusRequest, botUninstallRequest, createBotModel,
} from '../test-fixtures/service-linux-bot-model.mjs';
import { createPinnedDeploymentInstallation } from '../test-fixtures/pinned-deployment-installation.mjs';
import { buildSignedRelease } from '../test-fixtures/service-release-model.mjs';
import { nativeError } from '../test-fixtures/service-store-model.mjs';

// The real host, lifecycle, store and recovery code over one in-memory host. Its systemd
// states were measured on systemd 255 with a stand-in bot. This is not host evidence.
const installation = await createPinnedDeploymentInstallation({ keyIds: ['deployment-test'], includeBotHost: true });
after(() => installation.dispose());
const { createLinuxBotHost } = installation.botHost;
const release = buildSignedRelease(installation, { applicationSequence: 1 });
const run = (model, operation, request) => createLinuxBotHost({ operation, ...model.authorities() })[operation](request);

function records(model) {
  const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
    platform: 'linux', architecture: 'x64' }).openReadOnly();
  try {
    const { entries, pending } = session.readJournal();
    return { entry: entries.at(-1), pending: pending !== null, manifest: session.readManifest('current'),
      resource: session.readResourceProof('current').present, startup: session.readStartupProof().present,
      references: session.readReferences().value, tombstone: session.readTombstone().present,
      manual: session.readManualCleanup().present, floor: session.readApplicationFloor().floor.committedSequence };
  } finally { session.close(); }
}
const recover = (model) => run(model, 'recover', botRecoverRequest(records(model).entry));

function outcome(model) {
  const { entry, manifest, references, ...left } = records(model);
  return { ...left, head: `${entry.phase}/${entry.substep}`, manifest: manifest.present,
    references: [references.serviceGeneration, references.current, references.previous, references.provisional],
    unit: model.systemd.phase(), link: model.systemd.mapFor().has('enablement-link'), running: model.systemd.process !== null };
}
const FINISHED = { head: 'committed/observed', pending: false, manifest: false, resource: false, startup: false, references: [2, null, null, null],
  tombstone: true, manual: false, floor: 1, unit: 'absent', link: false, running: false };

const base = createBotModel(release);
await run(base, 'install', botInstallRequest(release));
const installed = base.save();
const uninstallRequest = botUninstallRequest(records(base).manifest.value, records(base).floor);

// The state that a controller leaves when `refuse` keeps its mutating calls from having an effect.
async function interrupt(state, operation, request, refuse) {
  const model = createBotModel(release, state);
  model.refuse = refuse;
  let ended = false;
  try { await run(model, operation, request ?? botRecoverRequest(records(model).entry)); } catch { ended = true; }
  return { ended, state: model.save() };
}
// One complete run with the state before each mutating call: what a process that ends there leaves.
async function trace(state, operation, request) {
  const model = createBotModel(release, state);
  const states = [];
  model.refuse = () => { states.push(model.save()); return false; };
  await run(model, operation, request ?? botRecoverRequest(records(model).entry));
  return { steps: model.steps, states, state: model.save() };
}
const refuseOnly = (index) => (_, position) => position === index;
const HOST_CALL = /^(stop|reset-failed|daemon-reload|remove_linux_service_object:.*)$/;
// The controller ends before any of its calls, or it lives on after one refused change of the
// host. A state that is byte for byte the one before it is left out.
async function leftovers(traced, state, operation, request) {
  const all = traced.states.map((left, index) => ({ name: `before ${index} ${traced.steps[index]}`, state: left }))
    .filter((_, index) => index === 0 || !traced.states[index].equals(traced.states[index - 1]));
  for (const [index, step] of traced.steps.entries()) {
    if (!HOST_CALL.test(step)) continue;
    const refused = await interrupt(state, operation, request, refuseOnly(index));
    assert.equal(refused.ended, true);
    all.push({ name: `refused ${index} ${step}`, state: refused.state });
  }
  return all;
}
const clean = await trace(installed, 'uninstall', uninstallRequest);
const at = (name, arrange = () => {}) => {
  const model = createBotModel(release, clean.states[clean.steps.indexOf(name)]);
  arrange(model);
  return model;
};
// A refused stop also leaves a manual record.
const withManual = (await interrupt(installed, 'uninstall', uninstallRequest, refuseOnly(clean.steps.indexOf('stop')))).state;

test('an uninstall that ended at any call is finished by recover', async () => {
  assert.deepEqual(outcome(createBotModel(release, clean.state)), FINISHED);
  const seen = { manual: 0, pending: 0, untouched: 0 };
  for (const { name, state } of await leftovers(clean, installed, 'uninstall', uninstallRequest)) {
    const model = createBotModel(release, state);
    const left = records(model);
    if (left.manual) seen.manual += 1;
    if (left.pending) seen.pending += 1;
    if (left.entry.operation === 'install') {
      // Nothing was recorded, so the uninstall itself can be repeated.
      seen.untouched += 1;
      await assert.rejects(recover(model), { code: 'SERVICE_NOT_PENDING', writes: 0, ambiguous: false });
      await run(model, 'uninstall', uninstallRequest);
    } else {
      const result = await recover(model);
      assert.deepEqual([result.operation, result.transactionId, result.transactionFingerprint, result.writes],
        ['recover', left.entry.transactionId, records(model).entry.transactionFingerprint, model.writes()], name);
    }
    assert.deepEqual(outcome(model), FINISHED, name);
    assert.equal(model.systemd.commands.includes('start'), false);
    const { ownership, service } = await run(createBotModel(release, model.save()), 'status', botStatusRequest());
    assert.deepEqual([ownership, service], ['absent', 'missing'], name);
  }
  assert.ok(Object.values(seen).every((count) => count > 0), JSON.stringify(seen));
});

test('a recover that ended at any call is finished by the next one', async () => {
  // From the manual record on, recover takes every one of its steps.
  assert.equal(records(createBotModel(release, withManual)).manual, true);
  const traced = await trace(withManual, 'recover', null);
  assert.deepEqual(outcome(createBotModel(release, traced.state)), FINISHED);
  for (const { name, state } of await leftovers(traced, withManual, 'recover', null)) {
    const model = createBotModel(release, state);
    await recover(model);
    assert.deepEqual(outcome(model), FINISHED, name);
  }
});

const TOMBSTONE = 'publish_service_file_atomic:current.json';
for (const [name, step, arrange, commands] of [
  ['that still runs', 'stop', () => {}, ['stop', 'daemon-reload']],
  ['that systemd restarted', 'stop', ({ systemd }) => { systemd.restarts = 3; }, ['stop', 'daemon-reload']],
  ['that crashed and waits for its restart', 'stop', ({ systemd }) => systemd.crash(), ['stop', 'daemon-reload']],
  ['that failed', 'stop', ({ systemd }) => Object.assign(systemd, { stopState: 'failed' }).endProcess(), ['stop', 'reset-failed', 'daemon-reload']],
  ['that has to be killed', 'stop', ({ systemd }) => { systemd.stopState = 'failed'; }, ['stop', 'reset-failed', 'daemon-reload']],
  ['that stops slowly', 'stop', ({ systemd }) => { systemd.stopAnswers = 5; }, ['stop', 'daemon-reload']],
  ['that a reboot started again', TOMBSTONE, ({ systemd }) => systemd.reboot(), ['stop', 'daemon-reload']],
  ['whose link was gone at a reboot', 'remove_linux_service_object:bot-unit', ({ systemd }) => systemd.reboot(), ['stop', 'daemon-reload']],
  ['whose failed unit has no file', 'daemon-reload', ({ systemd }) => Object.assign(systemd, { stopState: 'failed' }), ['reset-failed', 'daemon-reload']],
  ['whose failed unit has no file after a reload', 'daemon-reload', ({ systemd }) => Object.assign(systemd, { stopState: 'failed', loaded: null }),
    ['reset-failed', 'daemon-reload']],
  ['that root removed by hand', 'stop', ({ systemd }) => {
    systemd.endProcess(); systemd.mapFor().delete('enablement-link'); systemd.mapFor().delete('bot-unit'); systemd.loaded = null;
  }, []],
]) {
  test(`recover finishes the uninstall of a bot ${name}`, async () => {
    const model = at(step, arrange);
    await recover(model);
    assert.deepEqual(model.systemd.commands, commands);
    assert.deepEqual(outcome(model), FINISHED);
  });
}

test('recover cancels a start that still waits after a reboot', async () => {
  const model = at(TOMBSTONE, ({ systemd }) => systemd.reboot({ startWaits: true }));
  assert.deepEqual([model.systemd.startWaits, model.systemd.process], [true, null]);
  // The network is up while the unit is being removed.
  model.refuse = (step) => { if (step.startsWith('remove_linux_service_object')) model.systemd.runWaitingStart(); return false; };
  await recover(model);
  assert.deepEqual(model.systemd.commands, ['stop', 'daemon-reload']);
  assert.deepEqual(outcome(model), FINISHED);
});

test('a finished uninstall is not pending, and a manual record left by its last check is cleared', async () => {
  const finished = createBotModel(release, clean.state);
  await assert.rejects(recover(finished), { code: 'SERVICE_NOT_PENDING', writes: 0, ambiguous: false });

  const model = createBotModel(release, installed);
  let failing = false;
  model.refuse = (_, position) => { failing ||= position === clean.steps.length - 1; return false; };
  const { list_service_directory: list } = model.native;
  model.native = Object.freeze({ ...model.native, list_service_directory: (...args) => {
    if (failing) { failing = false; throw nativeError('SERVICE_STALE', 'list_service_directory', 0, true); }
    return list(...args);
  } });
  await assert.rejects(run(model, 'uninstall', uninstallRequest));
  const left = createBotModel(release, model.save());
  assert.deepEqual([records(left).entry.phase, records(left).pending, records(left).manual], ['committed', false, true]);
  await recover(left);
  assert.deepEqual([outcome(left), left.systemd.commands], [FINISHED, []]);
});

test('recover waits when a process ends during a read, and a stop that timed out can be repeated', async () => {
  for (const [failures, code] of [[1, null], [Infinity, 'SERVICE_TREE_SURVIVOR']]) {
    const model = at('stop');
    let left = failures;
    const { read_linux_service_cgroup: read } = model.native;
    model.native = Object.freeze({ ...model.native, read_linux_service_cgroup: (...args) => {
      if (!model.systemd.commands.includes('stop') || left-- <= 0) return read(...args);
      throw nativeError('SERVICE_TREE_AMBIGUOUS', 'read_linux_service_cgroup', 0, true);
    } });
    if (code === null) { await recover(model); assert.deepEqual(outcome(model), FINISHED); }
    else await assert.rejects(recover(model), { code, ambiguous: true });
  }
  const late = at('stop');
  const { invoke } = late;
  late.invoke = (argv) => {
    const result = invoke(argv);
    if (argv[1] === 'stop') throw nativeError('SERVICE_IO_FAILED', 'invoke_linux_service_command', 0, true);
    return result;
  };
  await assert.rejects(recover(late), { code: 'SERVICE_IO_FAILED', ambiguous: true });
  const next = createBotModel(release, late.save());
  await recover(next);
  assert.deepEqual(outcome(next), FINISHED);
});

test('a refused opening whose handle could not be closed is ambiguous', async () => {
  const model = createBotModel(release, installed);
  const request = botRecoverRequest(records(model).entry);
  model.store.closeFailure = { name: 'control', remaining: 1 };
  await assert.rejects(run(model, 'recover', request), { code: 'SERVICE_NOT_PENDING', ambiguous: true });

  // The same for a unit scope, when the comparison itself is refused before any change.
  const refused = at('stop', ({ systemd }) => { systemd.mapFor().set('bot-dropin-directory', { state: 'directory' }); });
  const { close_service_handle: close } = refused.native;
  refused.native = Object.freeze({ ...refused.native, close_service_handle: (handle) => {
    if (handle?.key === 'bot') throw nativeError('SERVICE_IO_FAILED', 'close_service_handle', 0, true);
    return close(handle);
  } });
  await assert.rejects(recover(refused), { code: 'SERVICE_STALE', writes: 0, ambiguous: true });
  assert.deepEqual(refused.systemd.commands, []);
});

const manager = (key, value) => ({ systemd }) => { systemd.change = (answer) => { answer[key] = value; }; };
const processes = (change) => (model) => {
  const { read_linux_service_cgroup: read } = model.native;
  model.native = Object.freeze({ ...model.native, read_linux_service_cgroup: (...args) => {
    const group = read(...args);
    return { ...group, processes: group.processes.map((process) => ({ ...process, ...change })) };
  } });
};
function addDaemon(model) {
  const key = `daemon-host-${'2'.repeat(64)}`;
  const [application] = records(model).references.current.artifacts;
  const template = buildServiceArtifactBinding({ artifactKind: 'shared-template', rootKind: null, artifactFingerprint: 'a'.repeat(64),
    manifestFingerprint: null, treeFingerprint: null, directoryIdentity: null, directoryIdentityFingerprint: null }, 'linux');
  model.store.roots.get('control').node.entries.get('reference').entries.set(`${key}.json`, model.store.file(canonicalJsonBytes(
    buildServiceReferenceRecord({ serviceKey: key, component: 'daemon', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
      current: buildServiceReferenceSlot({ serviceGeneration: 1, transactionId: 'tx-daemon', transactionNonce: '3'.repeat(32),
        artifacts: [application, template] }, { platform: 'linux', component: 'daemon' }), previous: null, provisional: null }))));
}
const unitFile = ({ systemd }) => systemd.mapFor().get('bot-unit');
for (const [name, arrange, code = 'SERVICE_STALE', request = {}] of [
  ['a changed unit file', (model) => { unitFile(model).bytes = Buffer.from(`${unitFile(model).bytes}\n# edited\n`); }],
  ['a unit file with another mode', (model) => { unitFile(model).identity.mode = 0o100600; }],
  ['a drop-in folder', ({ systemd }) => systemd.mapFor().set('bot-dropin-directory', { state: 'directory' })],
  ['a link to another unit', ({ systemd }) => { systemd.mapFor().get('enablement-link').target = '/etc/systemd/system/other.service'; }],
  ['a link without the unit file', ({ systemd }) => { systemd.endProcess(); systemd.mapFor().delete('bot-unit'); }],
  ['a bot that runs without its unit file', ({ systemd }) => {
    systemd.mapFor().delete('enablement-link'); systemd.mapFor().delete('bot-unit'); systemd.loaded = null;
  }],
  ['a masked unit', manager('LoadState', 'masked')],
  ['another unit file in systemd', manager('FragmentPath', '/run/systemd/system/gjc-remote-bot.service')],
  ['a drop-in in systemd', manager('DropInPaths', '/run/systemd/system/gjc-remote-bot.service.d/x.conf')],
  ['another account in systemd', manager('User', 'root')],
  ['another program in systemd', manager('ExecStart', '{ path=/usr/bin/other ; argv[]=/usr/bin/other /srv/x.js ; ignore_errors=no ; }')],
  ['a process of another account', processes({ owner: 'uid:0' })],
  ['another program as the main process', processes({ executable: '/usr/bin/other' })],
  ['a main process outside of its group', manager('MainPID', '4999')],
  ['another transaction', () => {}, 'SERVICE_STALE', { expected: { transactionId: 'tx-other', journalFingerprint: '0'.repeat(64) } }],
  ['no accepted disruption', () => {}, 'SERVICE_PENDING', { acceptServiceDisruption: false }],
  ['a daemon on the host', addDaemon, 'SERVICE_UNSUPPORTED'],
]) {
  test(`recover refuses ${name} and changes nothing, not even a manual record`, async () => {
    const model = createBotModel(release, withManual);
    assert.equal(records(model).manual, true);
    arrange(model);
    const saved = model.save();
    await assert.rejects(run(model, 'recover', { ...botRecoverRequest(records(model).entry), ...request }), { code, writes: 0, ambiguous: false });
    assert.deepEqual([model.steps.filter((step) => !/^(open|acquire)/.test(step)), model.systemd.commands, model.writes()], [[], [], 0]);
    assert.deepEqual(model.save(), saved);
  });
}

test('recover compares the link itself, also when the native reader describes a wrong one', async () => {
  for (const arrange of [
    ({ systemd }) => { systemd.mapFor().get('enablement-link').target = '/etc/systemd/system/other.service'; },
    ({ systemd }) => { systemd.endProcess(); systemd.loaded = null; systemd.mapFor().delete('bot-unit'); },
  ]) {
    const model = at('stop', arrange);
    model.native = Object.freeze({ ...model.native,
      read_linux_service_object: (...args) => FakeLinuxNative.prototype.read_linux_service_object.apply(model.systemd, args) });
    await assert.rejects(recover(model), { code: 'SERVICE_STALE', writes: 0, ambiguous: false });
    assert.deepEqual(model.systemd.commands, []);
  }
});

test('recover removes nothing before systemd has finished the stop, also without a process', async () => {
  const model = at('stop');
  let answers = 3;
  model.systemd.change = (answer) => {
    if (!model.systemd.commands.includes('stop') || answers === 0) return;
    answers -= 1;
    Object.assign(answer, { ActiveState: 'deactivating', SubState: 'stop-post' });
  };
  const left = [];
  model.refuse = (step) => { if (step.startsWith('remove_linux_service_object')) left.push(answers); return false; };
  await recover(model);
  assert.deepEqual(left, [0, 0]);
  assert.deepEqual(outcome(model), FINISHED);
});

test('recover refuses a unit that came back after the removal was recorded', async () => {
  const model = at('remove_service_object_exact:current.json', ({ systemd }) => {
    systemd.mapFor().set('bot-unit', createBotModel(release, installed).systemd.mapFor().get('bot-unit'));
  });
  await assert.rejects(recover(model), { code: 'SERVICE_STALE', writes: 0 });
  assert.equal(model.systemd.phase(), 'final-restart-armed');
});

test('recover keeps a unit that was replaced after the stop, or whose bot does not end', async () => {
  const replaced = at('stop');
  replaced.refuse = (step) => { if (step === 'stop') unitFile(replaced).identity.inode = '77'; return false; };
  await assert.rejects(recover(replaced), { code: 'SERVICE_STALE' });
  assert.deepEqual([replaced.systemd.phase(), replaced.systemd.commands], ['final', ['stop']]);

  // Replaced between the last comparison and the removal of the unit file.
  const late = at('stop');
  late.refuse = (step) => { if (step === 'remove_linux_service_object:enablement-link') unitFile(late).identity.inode = '77'; return false; };
  await assert.rejects(recover(late), { code: 'SERVICE_STALE' });
  assert.equal(late.systemd.phase(), 'final-restart-armed');

  const survivor = at('stop', ({ systemd }) => { systemd.stopAnswers = Infinity; });
  const started = survivor.now;
  await assert.rejects(recover(survivor), { code: 'SERVICE_TREE_SURVIVOR', ambiguous: true });
  assert.equal(survivor.now - started, 35_000);
  assert.deepEqual([survivor.systemd.phase(), survivor.systemd.commands], ['final', ['stop']]);
  assert.equal(records(survivor).manual, false);
});

test('recover does not record a removal that systemd does not confirm', async () => {
  const model = at('stop', ({ systemd }) => {
    systemd.change = (answer) => { if (systemd.unit() === null) Object.assign(answer, { ActiveState: 'failed', SubState: 'failed' }); };
  });
  await assert.rejects(recover(model), { code: 'SERVICE_STALE' });
  const { entry, tombstone, manifest } = records(model);
  assert.deepEqual([entry.phase, entry.substep, tombstone, manifest.present], ['resource-removed', 'intent', true, true]);
});

test('recover does not handle an interrupted install yet and leaves it as it is', async () => {
  const failed = await interrupt(null, 'install', botInstallRequest(release), (step) => step === 'start');
  const model = createBotModel(release, failed.state);
  const saved = model.save();
  await assert.rejects(recover(model), { code: 'SERVICE_PENDING', writes: 0, ambiguous: false });
  assert.deepEqual(model.save(), saved);
});
