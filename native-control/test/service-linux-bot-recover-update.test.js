import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, test } from 'node:test';
import {
  buildServiceReferenceRecord, buildServiceReferenceSlot, buildServiceTransaction,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { roles } from '../test-fixtures/service-linux-model.mjs';
import { botRecoverRequest, createBotModel } from '../test-fixtures/service-linux-bot-model.mjs';
import {
  apply, assertInstalled, fingerprint, installation, leftovers, outcome, pairs, records, recover, release as one, requests, run, trace,
} from '../test-fixtures/service-linux-bot-recovery-harness.mjs';
import { buildSignedRelease } from '../test-fixtures/service-release-model.mjs';

after(() => installation.dispose());
const two = buildSignedRelease(installation, { applicationSequence: 2, additionalPayloadEntries: 1 });
const three = buildSignedRelease(installation, { applicationSequence: 3, additionalPayloadEntries: 2 });
const PUBLISH = 'publish_service_directory_no_replace';
const WITHDRAWN = { head: 'withdrawn/observed', startup: false };
const RESTORED = ['stop', 'daemon-reload', 'start'];

const first = (await apply(null, 'install')).save();
const second = (await apply(first, 'update', two)).save();
const FIRST = { current: one, previous: null, generation: 1 };
const SECOND = { current: two, previous: one, generation: 2 };
const THIRD = { current: three, previous: two, generation: 3 };

// An update whose new bot waits for a host: the usual failed update.
async function failedUpdate(state = first, release = two) {
  const model = createBotModel(release, state);
  model.systemd.log = () => [];
  await assert.rejects(run(model, 'update', requests.update(records(model), release)), { code: 'SERVICE_STARTUP_TIMEOUT' });
  return model.save();
}
const failed = await failedUpdate();
const next = (model, release = one) => createBotModel(release, model.save());
const launchOf = (state) => createBotModel(one, state).systemd.unit().match(/^ExecStart=(.*)$/m)[1];
const execStart = (launch) => `{ path=${launch.split(' ')[0]} ; argv[]=${launch} ; ignore_errors=no ; }`;

test('an update or rollback that ended at any call leaves exactly one of the two releases', async () => {
  const seen = { unrecorded: 0, untouched: 0, restored: 0, finished: 0, manual: 0, pending: 0, abandoned: 0 };
  // The update starts from a first installation, the rollback with an older release retained.
  for (const [operation, state, release, before, done, floors] of [
    ['update', first, two, FIRST, { ...SECOND, floor: 2 }, [1, 2]],
    ['rollback', second, one, SECOND, { current: one, previous: two, generation: 3, floor: 2 }, [2]],
  ]) {
    const request = requests[operation](records(createBotModel(release, state)), release);
    const traced = await trace(state, operation, request, release);
    const published = operation === 'update' ? traced.steps.lastIndexOf(PUBLISH) : 0;
    // A controller that lives on after a refused call is tried with the rollback only: an
    // update would stage its release again for each of them.
    const left = operation === 'rollback' ? await leftovers(traced, state, operation, request, release)
      : traced.states.map((item, index) => ({ name: `before ${index} ${traced.steps[index]}`, state: item }));
    const all = left.filter(({ name }) => {
      // The staging of a release takes hundreds of similar calls, and the journal dozens.
      const index = Number(name.split(' ')[1]);
      return index < published ? index % 60 === 0 : !/:(entry-\d+|head)\.json$/.test(name) || index % 5 === 0;
    });
    for (const [position, { name, state: interrupted }] of all.entries()) {
      // A reboot in between can start the bot again, or leave it off.
      for (const reboot of position % 4 === 0 ? [false, true] : [false]) {
        const label = `${operation} ${name}${reboot ? ' and a reboot' : ''}`;
        const model = createBotModel(release, interrupted);
        if (reboot) model.systemd.reboot();
        const { entry, pending, manual } = records(model);
        if (entry.phase === 'committed' && !pending) { seen.unrecorded += 1; continue; }
        if (pending) seen.pending += 1;
        if (manual) seen.manual += 1;
        const result = await recover(model);
        assert.deepEqual([result.transactionId, result.transactionFingerprint, result.writes],
          [entry.transactionId, records(model).entry.transactionFingerprint, model.writes()], label);
        if (records(model).entry.phase === 'committed') {
          seen.finished += 1;
          assert.deepEqual(model.systemd.commands, [], label);
          await assertInstalled(model, done, label);
          continue;
        }
        const { floor } = records(model);
        assert.ok(floors.includes(floor), label);
        if (floor === 1) seen.abandoned += 1;
        seen[model.systemd.commands.length === 0 ? 'untouched' : 'restored'] += 1;
        await assertInstalled(model, { ...before, ...WITHDRAWN, floor }, label);
      }
    }
  }
  assert.ok(Object.values(seen).every((count) => count > 0), JSON.stringify(seen));
});

test('a recover of an update that ended at any call is finished by the next one', async () => {
  const model = createBotModel(three, second);
  const traced = await trace(second, 'update', requests.update(records(model), three), three);
  for (const [start, expected] of [
    [failed, { ...FIRST, ...WITHDRAWN, floor: 2 }],
    // The rotation of the records has started, so the new release stays.
    [traced.states[traced.steps.indexOf('remove_service_object_exact:previous-resource.json')], { ...THIRD, floor: 3 }],
  ]) {
    const whole = await trace(start, 'recover', null);
    await assertInstalled(createBotModel(one, whole.state), expected);
    for (const { name, state } of await leftovers(whole, start, 'recover', null)) {
      const left = createBotModel(one, state);
      const { entry, pending } = records(left);
      if (!['committed', 'withdrawn'].includes(entry.phase) || pending) await recover(left);
      await assertInstalled(left, expected, name);
    }
  }
});

for (const [name, arrange, commands] of [
  ['that waits for a host', () => {}, RESTORED],
  ['that ended by itself', ({ systemd }) => systemd.crash(), ['stop', 'daemon-reload', 'reset-failed', 'start']],
  ['that has to be killed', ({ systemd }) => { systemd.stopState = 'failed'; }, ['stop', 'daemon-reload', 'reset-failed', 'start']],
  ['that a reboot has stopped', ({ systemd }) => systemd.reboot(), RESTORED],
]) {
  test(`recover brings the old bot back after the trial of a bot ${name}`, async () => {
    const model = createBotModel(one, failed);
    arrange(model);
    await recover(model);
    assert.deepEqual(model.systemd.commands, commands);
    await assertInstalled(model, { ...FIRST, ...WITHDRAWN, floor: 2 });
  });
}

test('after a restored update every operation works, also after a second failure', async () => {
  let model = createBotModel(one, failed);
  await recover(model);
  model = createBotModel(one, await failedUpdate(model.save()));
  await recover(model);
  await assertInstalled(model, { ...FIRST, ...WITHDRAWN, floor: 2 });
  // The new release was published before, so its directory is used again.
  model = await apply(model.save(), 'update', two);
  assert.equal(model.steps.includes(PUBLISH), false);
  await assertInstalled(model, { ...SECOND, floor: 2 });

  // The same from the second generation, where an older release is retained.
  model = createBotModel(one, await failedUpdate(second, three));
  await recover(model);
  await assertInstalled(model, { ...SECOND, ...WITHDRAWN, floor: 3 });
  const back = await apply(model.save(), 'rollback', one);
  await assertInstalled(back, { current: one, previous: two, generation: 3, floor: 3 });
  const removed = await apply(model.save(), 'uninstall');
  assert.deepEqual([outcome(removed).unit, outcome(removed).tombstone, pairs(removed)], ['absent', true, [null, null]]);
});

const unitFile = ({ systemd }) => systemd.mapFor().get('bot-unit');
const directory = (model, release) => model.store.roots.get('releases').node.entries
  .get(installation.verifyManifest(release.application).archive.sha256);
for (const [name, arrange, code = 'SERVICE_STALE', change = {}] of [
  ['a changed unit', (model) => { unitFile(model).bytes = Buffer.from(`${unitFile(model).bytes}\n# edited\n`); }],
  ['a trial unit with a boot link', ({ systemd }) => {
    systemd.mapFor().set('enablement-link', createBotModel(one, first).systemd.mapFor().get('enablement-link'));
  }],
  ['a drop-in folder', ({ systemd }) => systemd.mapFor().set('bot-dropin-directory', { state: 'directory' })],
  ['a missing unit', ({ systemd }) => { systemd.endProcess(); systemd.mapFor().delete('bot-unit'); systemd.loaded = null; systemd.stopped = null; }],
  ['another program in systemd', ({ systemd }) => {
    systemd.change = (answer) => { answer.ExecStart = '{ path=/usr/bin/other ; argv[]=/usr/bin/other /srv/x.js ; ignore_errors=no ; }'; };
  }],
  ['another program that waits for a reload', ({ systemd }) => {
    systemd.change = (answer) => Object.assign(answer, { NeedDaemonReload: 'yes',
      ExecStart: '{ path=/usr/bin/other ; argv[]=/usr/bin/other /srv/x.js ; ignore_errors=no ; }' });
  }],
  ['the other release in systemd without a need to reload', ({ systemd }) => {
    systemd.change = (answer) => { answer.ExecStart = execStart(launchOf(first)); };
  }],
  ['a missing folder for the boot link', (model) => {
    const { read_linux_service_object: read } = model.native;
    model.native = Object.freeze({ ...model.native, read_linux_service_object: (handle, kind) => {
      const result = read(handle, kind);
      return kind === 'enablement-link'
        ? { ...result, snapshot: { ...result.snapshot, state: 'parent-absent', containerIdentity: null } } : result;
    } });
  }],
  ['a replaced directory of the old release', (model) => {
    const entry = directory(model, one);
    entry.identity = { ...entry.identity, inode: '987654' };
  }],
  ['a reference to another transaction', (model) => {
    const { schemaVersion, kind, referenceRecordFingerprint, ...fields } = records(model).references;
    const { slotFingerprint, ...slot } = fields.current;
    const current = buildServiceReferenceSlot({ ...slot, transactionId: 'tx-other' }, { platform: 'linux', component: 'bot' });
    model.store.roots.get('control').node.entries.get('reference').entries.set('bot.json',
      model.store.file(canonicalJsonBytes(buildServiceReferenceRecord({ ...fields, current }))));
  }],
  ['no accepted disruption', () => {}, 'SERVICE_PENDING', { acceptServiceDisruption: false }],
]) {
  test(`recover of an update refuses ${name} and changes nothing`, async () => {
    const model = createBotModel(one, failed);
    arrange(model);
    const saved = model.save();
    await assert.rejects(run(model, 'recover', { ...botRecoverRequest(records(model).entry), ...change }),
      { code, writes: 0 });
    assert.deepEqual([model.systemd.commands, model.writes()], [[], 0]);
    assert.deepEqual(model.save(), saved);
  });
}

// The new bot is active, and none of its records is written yet.
async function activated() {
  const traced = await trace(first, 'update', requests.update(records(createBotModel(two, first)), two), two);
  return traced.states[traced.steps.indexOf('publish_service_file_atomic:previous-resource.json')];
}

test('recover does not take the new bot for the old one after its unit was replaced', async () => {
  const model = createBotModel(one, await activated());
  model.refuse = (step) => step === 'daemon-reload';
  await assert.rejects(recover(model), { code: 'SERVICE_IO_FAILED' });
  // An operator starts the stopped bot. systemd still has the new release, and the reload
  // only afterwards shows the old one.
  const left = next(model);
  for (const command of [['start', 'gjc-remote-bot.service'], ['daemon-reload']]) left.systemd.invoke(['/usr/bin/systemctl', ...command]);
  assert.notEqual(left.systemd.process.launch, launchOf(first));
  assert.equal(left.systemd.unit(), createBotModel(one, first).systemd.unit());
  const again = next(left);
  await recover(again);
  assert.deepEqual(again.systemd.commands, RESTORED);
  await assertInstalled(again, { ...FIRST, ...WITHDRAWN, floor: 2 });
});

test('recover does not write over a unit or link that was changed while it runs', async () => {
  const onFirstChange = (model, change) => {
    const { open_linux_service_scope: open } = model.native;
    let changed = false;
    model.native = Object.freeze({ ...model.native, open_linux_service_scope: (key, access) => {
      if (access === 'mutate' && !changed) { changed = true; change(); }
      return open(key, access);
    } });
  };
  const linked = await activated();
  for (const [state, arrange] of [
    [failed, (model) => { model.refuse = (step) => { if (step === 'stop') unitFile(model).identity.inode = '77'; return false; }; }],
    [failed, (model) => onFirstChange(model, () => { unitFile(model).identity.inode = '77'; })],
    [linked, (model) => { model.refuse = (step) => { if (step === 'stop') model.systemd.mapFor().delete('enablement-link'); return false; }; }],
  ]) {
    const model = createBotModel(one, state);
    arrange(model);
    await assert.rejects(recover(model), { code: 'SERVICE_STALE' });
    assert.equal(model.systemd.commands.includes('start'), false);
    assert.equal(records(model).entry.phase, 'stopping');
    const again = next(model);
    await recover(again);
    await assertInstalled(again, { ...FIRST, ...WITHDRAWN, floor: 2 });
  }
});

test('a rotation of the records with an older release is finished at every step', async () => {
  const third = (await apply(second, 'update', three)).save();
  const returned = (await apply(second, 'rollback', one)).save();
  for (const [state, operation, from, before, done] of [
    [third, 'rollback', two, { ...THIRD, floor: 3 }, { current: two, previous: three, generation: 4, floor: 3 }],
    // The new release is the one in the `previous` slot, so it has no provisional reference.
    [returned, 'update', two, { current: one, previous: two, generation: 3, floor: 2 }, { current: two, previous: one, generation: 4, floor: 2 }],
  ]) {
    const traced = await trace(state, operation, requests[operation](records(createBotModel(from, state)), from), from);
    const start = traced.steps.indexOf('remove_service_object_exact:previous.json');
    assert.ok(start > 0);
    for (let index = start; index < traced.steps.length; index += 1) {
      const model = createBotModel(from, traced.states[index]);
      await recover(model);
      await assertInstalled(model, index === start ? { ...before, ...WITHDRAWN } : done, `${operation} ${traced.steps[index]}`);
    }
  }
});

test('recover settles only what the host still shows', async () => {
  const updating = await trace(first, 'update', requests.update(records(createBotModel(two, first)), two), two);
  // The records of the new release are being written: only its final, linked unit may be kept.
  const rotating = updating.states[updating.steps.indexOf('publish_service_file_atomic:previous.json')];
  // The withdrawal is recorded, but its head is not: only the old, linked unit may be there.
  const withdrawing = (await trace(failed, 'recover', null)).states.at(-1);
  assert.deepEqual([records(createBotModel(one, withdrawing)).entry.phase, records(createBotModel(one, withdrawing)).pending], ['withdrawn', true]);
  for (const [state, expected] of [[rotating, { ...SECOND, floor: 2 }], [withdrawing, { ...FIRST, ...WITHDRAWN, floor: 2 }]]) {
    for (const arrange of [
      ({ systemd }) => systemd.mapFor().delete('enablement-link'),
      (model) => { unitFile(model).bytes = Buffer.from(`${unitFile(model).bytes}\n# edited\n`); },
    ]) {
      const model = createBotModel(one, state);
      arrange(model);
      const saved = model.save();
      await assert.rejects(recover(model), { code: 'SERVICE_STALE', writes: 0, ambiguous: false });
      assert.deepEqual(model.save(), saved);
    }
    const model = createBotModel(one, state);
    await recover(model);
    assert.deepEqual(model.systemd.commands, []);
    await assertInstalled(model, expected);
  }
});

test('an update to a release that was used before can be given up while its number is reserved', async () => {
  // Release 1 runs after a rollback, so the number of the host is higher than its own.
  const returned = (await apply(second, 'rollback', one)).save();
  const traced = await trace(returned, 'update', requests.update(records(createBotModel(two, returned)), two), two);
  let tried = 0;
  for (let index = traced.steps.findIndex((step) => step.includes(':entry-')) + 1; ; index += 1) {
    const model = createBotModel(two, traced.states[index]);
    if (records(model).entry.phase !== 'prepared') break;
    await recover(model);
    await assertInstalled(model, { current: one, previous: two, generation: 3, ...WITHDRAWN, floor: 2 }, traced.steps[index]);
    tried += 1;
  }
  assert.ok(tried > 3, String(tried));
});

test('a restored bot does not keep another service from proving that the new release is unused', async () => {
  const model = createBotModel(one, failed);
  const [binding] = records(model).references.provisional.artifacts;
  await recover(model);
  const session = installation.store.createServiceStore({ native: model.store.facade, roles,
    target: { component: 'daemon', hostId: 'another-service' }, platform: 'linux', architecture: 'x64' }).openMutation();
  try { assert.equal(session.observeZeroReferences(binding).artifactBindingFingerprint, binding.bindingFingerprint); } finally { session.close(); }
});

test('recover changes nothing if it could not make the old unit again', async () => {
  const path = join(installation.packageRoot, 'src/systemd/gjc-remote-bot.service');
  const shipped = readFileSync(path);
  const model = createBotModel(one, failed);
  const saved = model.save();
  try {
    writeFileSync(path, shipped.toString('utf8').replace('# gjc-remote bot unit render template', '# a later bot unit render template'));
    await assert.rejects(recover(model), { code: 'SERVICE_UNSUPPORTED', writes: 0, ambiguous: false });
  } finally { writeFileSync(path, shipped); }
  assert.deepEqual([model.systemd.commands, model.save()], [[], saved]);
  await recover(model);
  await assertInstalled(model, { ...FIRST, ...WITHDRAWN, floor: 2 });
});

test('recover does not report an old bot that does not start, and can be repeated', async () => {
  for (const [arrange, code, commands] of [
    [(model) => { model.refuse = (step) => step === 'start'; }, 'SERVICE_IO_FAILED'],
    [(model) => {
      const { invoke } = model;
      model.invoke = (argv) => { const result = invoke(argv); if (argv[1] === 'start') model.systemd.crash(); return result; };
    }, 'SERVICE_STARTUP_TIMEOUT'],
    // The start limit: systemd refuses the start and the unit has failed.
    [(model) => {
      const { invoke } = model;
      model.invoke = (argv) => {
        if (argv[1] !== 'start') return invoke(argv);
        model.commandWrites += 1;
        model.systemd.stopState = 'failed';
        return { code: 1, stdout: '', stderr: 'refused\n', writes: 1 };
      };
    }, 'SERVICE_IO_FAILED', ['stop', 'daemon-reload', 'reset-failed', 'start']],
  ]) {
    const model = createBotModel(one, failed);
    arrange(model);
    await assert.rejects(recover(model), (error) => {
      assert.deepEqual([error.code, error.ambiguous, error.writes], [code, true, model.writes()]);
      return error.writes > 0;
    });
    assert.equal(records(model).entry.phase, 'stopping');
    const again = next(model);
    await recover(again);
    if (commands !== undefined) assert.deepEqual(again.systemd.commands, commands);
    await assertInstalled(again, { ...FIRST, ...WITHDRAWN, floor: 2 });
  }
});

test('the store records a withdrawn update only from recovery and only over the old installation', async () => {
  const open = (model, mode) => installation.store.createServiceStore({ native: model.store.facade, roles,
    target: { component: 'bot' }, platform: 'linux', architecture: 'x64' })[mode]();
  const withdrawal = (entry) => buildServiceTransaction({ ...entry, phase: 'withdrawn', substep: 'observed',
    previousJournalFingerprint: entry.transactionFingerprint });
  // A session that is still updating cannot give its own update up.
  const reader = open(createBotModel(one, failed), 'openReadOnly');
  const prepared = reader.readJournal().entries.findLast(({ phase }) => phase === 'prepared');
  reader.close();
  const updating = open(createBotModel(one, first), 'openMutation');
  try {
    updating.appendJournal(prepared);
    assert.throws(() => updating.appendJournal(withdrawal(prepared)), { code: 'SERVICE_ACCESS_DENIED' });
  } finally { updating.close(); }

  // Only the withdrawal is missing here, and the older pair has to be there for it.
  const traced = await trace(await failedUpdate(second, three), 'recover', null);
  const last = traced.states[traced.steps.findLastIndex((step) => step.includes(':entry-'))];
  for (const complete of [true, false]) {
    const settled = open(createBotModel(one, last), 'openRecovery');
    try {
      const entry = settled.readJournal().entries.at(-1);
      if (complete) settled.appendJournal(withdrawal(entry));
      else {
        settled.removeManifest('previous', settled.readManifest('previous'));
        assert.throws(() => settled.appendJournal(withdrawal(entry)), { code: 'SERVICE_PENDING' });
      }
    } finally { settled.close(); }
  }

  const model = createBotModel(one, failed);
  const { entry } = records(model);
  const session = open(model, 'openRecovery');
  try {
    // Without the old startup proof, only the provisional reference of the new release is left.
    session.removeStartupProof(session.readStartupProof());
    assert.throws(() => session.appendJournal(withdrawal(entry)), { code: 'SERVICE_PENDING' });
  } finally { session.close(); }
  assert.equal(records(model).entry.phase, entry.phase);
  assert.deepEqual(pairs(model), [fingerprint(one), null]);
});
