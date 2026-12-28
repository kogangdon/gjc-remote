import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { roles } from '../test-fixtures/service-linux-model.mjs';
import {
  BOT_ENVIRONMENT, botInstallRequest, botRollbackRequest, botStatusRequest, botUninstallRequest, botUpdateRequest, createBotModel,
  environmentText,
} from '../test-fixtures/service-linux-bot-model.mjs';
import {
  installation, outcome, records, recover, release as one, run, trace,
} from '../test-fixtures/service-linux-bot-recovery-harness.mjs';
import { buildSignedRelease } from '../test-fixtures/service-release-model.mjs';
import { nativeError } from '../test-fixtures/service-store-model.mjs';

after(() => installation.dispose());
const two = buildSignedRelease(installation, { applicationSequence: 2, additionalPayloadEntries: 1 });
const three = buildSignedRelease(installation, { applicationSequence: 3, additionalPayloadEntries: 2 });
const fingerprint = (release) => installation.verifyManifest(release.application).manifestFingerprint;
const REPLACED = ['stop', 'daemon-reload', 'start', 'daemon-reload', 'daemon-reload'];

const requests = {
  install: (_, release) => botInstallRequest(release),
  update: ({ manifest, floor }, release) => botUpdateRequest(manifest.value, floor, release),
  rollback: ({ manifest, references }) => botRollbackRequest(manifest.value, references.previous.artifacts[0].manifestFingerprint),
  uninstall: ({ manifest, floor }) => botUninstallRequest(manifest.value, floor),
};
// The next operation in a new process.
async function apply(state, operation, release = one) {
  const model = createBotModel(release, state);
  await run(model, operation, requests[operation](records(model), release));
  return model;
}
function pairs(model) {
  const session = installation.store.createServiceStore({ native: model.store.facade, roles, target: { component: 'bot' },
    platform: 'linux', architecture: 'x64' }).openReadOnly();
  try {
    return ['current', 'previous'].map((slot) => {
      const { value } = session.readManifest(slot);
      assert.equal(session.readResourceProof(slot).value?.resourceProof, value?.resourceProof, slot);
      return value?.applicationManifestFingerprint ?? null;
    });
  } finally { session.close(); }
}
async function assertInstalled(model, { current, previous, generation, floor }) {
  const expected = [current, previous].map((release) => (release === null ? null : fingerprint(release)));
  const { references: [number, ...slots], ...left } = outcome(model);
  assert.deepEqual(left, { head: 'committed/observed', pending: false, manifest: true, resource: true, startup: true, tombstone: false,
    manual: false, floor, unit: 'final', link: true, running: true });
  assert.deepEqual([number, ...slots.map((slot) => slot?.artifacts[0].manifestFingerprint ?? null)], [generation, ...expected, null]);
  assert.deepEqual(pairs(model), expected);
  assert.ok(model.systemd.unit().includes(fingerprint(current)));
  const status = await run(createBotModel(one, model.save()), 'status', botStatusRequest());
  assert.deepEqual([status.ownership, status.service, status.recovery, status.serviceGeneration], ['owned', 'running', 'clean', generation]);
}

test('a bot is updated twice, rolled back, updated again and removed', async () => {
  let model = await apply(null, 'install');
  for (const [operation, release, expected] of [
    ['update', two, { current: two, previous: one, generation: 2, floor: 2 }],
    ['update', three, { current: three, previous: two, generation: 3, floor: 3 }],
    ['rollback', two, { current: two, previous: three, generation: 4, floor: 3 }],
    ['update', three, { current: three, previous: two, generation: 5, floor: 3 }],
    ['rollback', two, { current: two, previous: three, generation: 6, floor: 3 }],
    ['rollback', three, { current: three, previous: two, generation: 7, floor: 3 }],
  ]) {
    model = await apply(model.save(), operation, release);
    assert.deepEqual(model.systemd.commands, REPLACED, operation);
    await assertInstalled(model, expected);
  }
  model = await apply(model.save(), 'uninstall');
  assert.deepEqual([outcome(model).unit, outcome(model).tombstone, pairs(model)], ['absent', true, [null, null]]);
});

const installed = (await apply(null, 'install')).save();
const updated = (await apply(installed, 'update', two)).save();
// Release 1 runs, and the number 3 was used before.
const returned = (await apply((await apply(installed, 'update', three)).save(), 'rollback')).save();
const otherThree = buildSignedRelease(installation, { applicationSequence: 3, additionalPayloadEntries: 3 });

const WRONG_HOST = [
  ['a stopped bot', ({ systemd }) => systemd.endProcess(), 'SERVICE_STALE'],
  ['a failed bot', ({ systemd }) => Object.assign(systemd, { stopState: 'failed' }).endProcess(), 'SERVICE_STALE'],
  ['a wrong bot configuration', ({ files }) => { files.channels = null; }, 'SERVICE_BOT_CONFIG_CHANNELS'],
  ['a port that another account also uses', ({ files }) => files.usedPorts.add(7711), 'SERVICE_BOT_CONFIG_PORT_IN_USE'],
  ['a new port that another account uses', ({ files }) => {
    files.files.set('/etc/gjc-remote/bot.env', files.file(environmentText({ ...BOT_ENVIRONMENT, HOST_WS_PORT: '7800' }), 0o600));
    files.usedPorts.add(7800);
  }, 'SERVICE_BOT_CONFIG_PORT_IN_USE'],
];
for (const [operation, state, release, name, arrange, code] of [
  ...WRONG_HOST.map((item) => ['update', installed, two, ...item]),
  ...WRONG_HOST.map((item) => ['rollback', updated, one, ...item]),
  ['update', installed, one, 'the installed release', () => {}, 'RELEASE_SEQUENCE_NOT_ADVANCING'],
  ['update', returned, two, 'a release below a used number', () => {}, 'RELEASE_SEQUENCE_DOWNGRADE'],
  ['update', returned, otherThree, 'another release with a used number', () => {}, 'RELEASE_SEQUENCE_CONFLICT'],
]) {
  test(`${operation} refuses ${name} before it writes anything`, async () => {
    const model = createBotModel(release, state);
    arrange(model);
    const saved = model.save();
    await assert.rejects(run(model, operation, requests[operation](records(model), release)), { code, writes: 0 });
    assert.deepEqual(model.systemd.commands, []);
    assert.deepEqual(model.save(), saved);
  });
}

test('a bot that systemd has restarted can be updated', async () => {
  const model = createBotModel(two, installed);
  model.systemd.restarts = 1;
  await run(model, 'update', requests.update(records(model), two));
  await assertInstalled(model, { current: two, previous: one, generation: 2, floor: 2 });
});

test('a handle that stays open after reading the configuration makes the refusal ambiguous', async () => {
  const model = createBotModel(two, installed);
  const request = requests.update(records(model), two);
  const { close_service_handle: close } = model.native;
  let failed = false;
  model.native = Object.freeze({ ...model.native, close_service_handle: (handle) => {
    if (!failed && (handle?.name ?? handle?.node?.name) === 'control') {
      failed = true;
      throw nativeError('SERVICE_IO_FAILED', 'close_service_handle'); // As the addon reports it: not ambiguous.
    }
    return close(handle);
  } });
  await assert.rejects(run(model, 'update', request), { writes: 0, ambiguous: true });
  assert.deepEqual([failed, model.systemd.commands], [true, []]);
});

test('update and rollback refuse a bot whose unit was made from another template', async () => {
  const path = join(installation.packageRoot, 'src/systemd/gjc-remote-bot.service');
  const shipped = readFileSync(path);
  let state;
  let second;
  try {
    writeFileSync(path, shipped.toString('utf8').replace('# gjc-remote bot unit render template', '# an earlier bot unit render template'));
    state = (await apply(null, 'install')).save();
    second = (await apply(state, 'update', two)).save();
  } finally { writeFileSync(path, shipped); }
  for (const [operation, from, release] of [['update', state, two], ['rollback', second, one]]) {
    const model = createBotModel(release, from);
    const saved = model.save();
    await assert.rejects(run(model, operation, requests[operation](records(model), release)), { code: 'SERVICE_UNSUPPORTED', writes: 0 });
    assert.deepEqual([model.systemd.commands, model.save()], [[], saved]);
  }
});

test('an uninstall of an updated bot that ended while its records were removed is finished by recover', async () => {
  let model = createBotModel(one, installed);
  for (const release of [two, three]) {
    model = await apply(model.save(), 'update', release);
    const traced = await trace(model.save(), 'uninstall', requests.uninstall(records(model)));
    const first = traced.steps.indexOf('remove_service_object_exact:startup.json');
    assert.ok(first > 0);
    for (let index = first; index < traced.steps.length; index += 1) {
      const left = createBotModel(one, traced.states[index]);
      await recover(left);
      const { head, tombstone, manual, unit } = outcome(left);
      assert.deepEqual([head, tombstone, manual, unit, pairs(left)], ['committed/observed', true, false, 'absent', [null, null]], traced.steps[index]);
    }
  }
});

test('recover does not commit an uninstall whose older records are still there', async () => {
  const before = createBotModel(one, updated);
  const traced = await trace(updated, 'uninstall', requests.uninstall(records(before)));
  const left = createBotModel(one, traced.states[traced.steps.indexOf('remove_service_object_exact:current.json')]);
  assert.equal(records(left).entry.phase, 'references-released');
  // An uninstall of an earlier version released the references first.
  const files = (model) => model.store.roots.get('control').node.entries.get('manifest').entries.get('bot').entries;
  for (const name of ['previous.json', 'previous-resource.json']) {
    assert.equal(files(left).has(name), false);
    files(left).set(name, files(before).get(name));
  }
  await assert.rejects(recover(left), { code: 'SERVICE_PENDING' });
  assert.equal(records(left).entry.phase, 'references-released');
});

test('a configuration that changes during the publication does not stop the old bot', async () => {
  const model = createBotModel(two, installed);
  model.refuse = (step) => {
    if (step === 'publish_service_directory_no_replace') model.files.channels = { ...model.files.channels, inode: '99' };
    return false;
  };
  await assert.rejects(run(model, 'update', requests.update(records(model), two)), { code: 'SERVICE_BOT_CONFIG_CHANGED' });
  assert.deepEqual([model.systemd.commands, model.systemd.phase(), model.systemd.process !== null], [[], 'final', true]);
});

test('a new bot that ends in its trial, or that waits for a host, is a failed update', async () => {
  const ended = createBotModel(two, installed);
  ended.systemd.log = () => [];
  const { sleep } = ended.authorities();
  ended.authorities = ((original) => () => ({ ...original(), sleep: async (ms) => {
    if (ended.systemd.commands.includes('start') && ended.systemd.process !== null) {
      Object.assign(ended.systemd, { stopState: 'failed' }).endProcess();
    }
    return sleep(ms);
  } }))(ended.authorities);
  await assert.rejects(run(ended, 'update', requests.update(records(ended), two)), { code: 'SERVICE_TRIAL_NOT_OBSERVED' });
  assert.equal(records(ended).manual, false);

  // The same when it ends between two reads of the manager.
  const between = createBotModel(two, installed);
  between.systemd.log = () => [];
  const { invoke } = between;
  between.invoke = (argv) => {
    const result = invoke(argv);
    if (argv[0] === '/usr/bin/busctl' && between.observed > 0 && between.systemd.process !== null) {
      Object.assign(between.systemd, { stopState: 'failed' }).endProcess();
    }
    return result;
  };
  await assert.rejects(run(between, 'update', requests.update(records(between), two)), { code: 'SERVICE_TRIAL_NOT_OBSERVED' });
  assert.equal(records(between).manual, false);

  const waiting = createBotModel(two, installed);
  waiting.systemd.log = () => [];
  await assert.rejects(run(waiting, 'update', requests.update(records(waiting), two)), { code: 'SERVICE_STARTUP_TIMEOUT' });
  assert.deepEqual([waiting.systemd.phase(), pairs(waiting)], ['trial', [fingerprint(one), null]]);
  // What the recovery of a failed update will find.
  const { head, references: [generation, ...slots], link, running, floor, manual } = outcome(waiting);
  assert.deepEqual({ head, generation, link, running, floor, manual }, { head: 'starting/intent', generation: 1, link: false, running: true, floor: 2, manual: false });
  assert.deepEqual(slots.map((slot) => slot?.artifacts[0].manifestFingerprint ?? null), [fingerprint(one), null, fingerprint(two)]);
});
