import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { buildServiceTransaction, serviceJournalHeadFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  botInstallRequest, botRecoverRequest, botStatusRequest, botUninstallRequest, createBotModel,
} from '../test-fixtures/service-linux-bot-model.mjs';
import {
  installation, interrupt, leftovers, outcome, records, recover, refuseOnly, release, run, trace,
} from '../test-fixtures/service-linux-bot-recovery-harness.mjs';
import { buildSignedRelease } from '../test-fixtures/service-release-model.mjs';

after(() => installation.dispose());
const WITHDRAWN = { head: 'withdrawn/observed', pending: false, manifest: false, resource: false, startup: false,
  tombstone: false, manual: false, unit: 'absent', link: false, running: false };
const INSTALLED = { ...WITHDRAWN, head: 'committed/observed', manifest: true, resource: true, startup: true, floor: 1,
  unit: 'final', link: true, running: true };
const request = botInstallRequest(release);
const requestAt = (floor, from = release) => {
  const value = botInstallRequest(from);
  return { ...value, expected: { ...value.expected, applicationSequenceFloor: floor } };
};
const clean = await trace(null, 'install', request);
const at = (name, arrange = () => {}, last = false) => {
  const model = createBotModel(release, clean.states[last ? clean.steps.lastIndexOf(name) : clean.steps.indexOf(name)]);
  arrange(model);
  return model;
};
const next = (model, from = release) => createBotModel(from, model.save());
const PUBLISH = 'publish_service_directory_no_replace';
const published = (model) => model.steps.filter((step) => step === PUBLISH).length;

function assertWithdrawn(model, name) {
  const { references, floor, ...left } = outcome(model);
  assert.deepEqual(left, WITHDRAWN, name);
  assert.ok(references === null || references.slice(1).every((slot) => slot === null), name);
  return floor;
}
async function assertInstallable(model, floor, name) {
  const again = next(model);
  await run(again, 'install', requestAt(floor));
  const { references, ...left } = outcome(again);
  assert.deepEqual(left, INSTALLED, name);
  assert.equal(references[0], 1, name);
  return again;
}

test('an install that ended at any step is withdrawn or finished, and the host can be installed', async () => {
  // Staging the release takes hundreds of similar calls, so only every 40th of them is tried.
  const staging = /artifact|seal_service_directory|open_service_directory/;
  const all = (await leftovers(clean, null, 'install', request)).filter(({ name }) => {
    const [, index, step] = name.match(/^\S+ (\d+) (.*)$/);
    return !staging.test(step) || Number(index) % 40 === 0;
  });
  const seen = { unrecorded: 0, halfCreated: 0, pending: 0, manual: 0, finished: 0, abandoned: 0, kept: 0 };
  const installedAfter = new Set();
  for (const { name, state } of all) {
    const model = createBotModel(release, state);
    let left;
    try { left = records(model); } catch (error) {
      // A store that was only half created has no transaction to recover.
      assert.equal(error.code, 'SERVICE_MANUAL_CLEANUP', name);
      seen.halfCreated += 1;
      continue;
    }
    if (left === null || left.entry === undefined) { seen.unrecorded += 1; continue; }
    if (left.pending) seen.pending += 1;
    if (left.manual) seen.manual += 1;
    const result = await recover(model);
    assert.deepEqual([result.transactionId, result.transactionFingerprint, result.writes],
      [left.entry.transactionId, records(model).entry.transactionFingerprint, model.writes()], name);
    assert.equal(model.systemd.commands.includes('start'), false, name);
    const { ownership } = await run(next(model), 'status', botStatusRequest());
    if (records(model).entry.phase === 'committed') {
      seen.finished += 1;
      const { references, ...finished } = outcome(model);
      assert.deepEqual([finished, references[0], ownership], [INSTALLED, 1, 'owned'], name);
    } else {
      const floor = assertWithdrawn(model, name);
      seen[floor === 0 ? 'abandoned' : 'kept'] += 1;
      assert.equal(ownership, 'absent', name);
      // A complete install is slow, so it runs once for each phase that was interrupted.
      const phase = `${left.entry.phase} ${floor}`;
      if (installedAfter.has(phase)) continue;
      installedAfter.add(phase);
      const again = await assertInstallable(model, floor, name);
      // A kept release is used again instead of being published a second time.
      if (floor === 1) assert.equal(published(again), 0, name);
    }
  }
  assert.ok(Object.values(seen).every((count) => count > 0), JSON.stringify(seen));
});

const RESERVED = clean.states[clean.steps.lastIndexOf(PUBLISH)];
const UNCOMMITTED = clean.states[clean.steps.lastIndexOf(PUBLISH) + 1];

test('a recover of an install that ended at any call is finished by the next one', async () => {
  for (const [start, floor] of [
    // Everything exists except the final records, and a manual record is left.
    [(await interrupt(null, 'install', request, refuseOnly(clean.steps.lastIndexOf('daemon-reload')))).state, 1],
    // The release was published, but its number was only reserved. The number has to be kept.
    [UNCOMMITTED, 1],
    // The number was reserved, but nothing was published. The number has to be given up.
    [RESERVED, 0],
  ]) {
    const traced = await trace(start, 'recover', null);
    const complete = createBotModel(release, traced.state);
    assert.equal(assertWithdrawn(complete), floor);
    assert.equal(published(await assertInstallable(complete, floor)), 1 - floor);
    for (const { name, state } of await leftovers(traced, start, 'recover', null)) {
      const model = createBotModel(release, state);
      if (records(model).entry.phase === 'withdrawn' && !records(model).pending) continue;
      await recover(model);
      assert.equal(assertWithdrawn(model, name), floor, name);
    }
  }
});

for (const [name, arrange, commands] of [
  ['that waits for a host', () => {}, ['stop', 'daemon-reload']],
  ['that ended by itself', ({ systemd }) => systemd.crash(), ['stop', 'reset-failed', 'daemon-reload']],
  ['that has to be killed', ({ systemd }) => { systemd.stopState = 'failed'; }, ['stop', 'reset-failed', 'daemon-reload']],
  ['that a reboot has stopped', ({ systemd }) => systemd.reboot(), ['stop', 'daemon-reload']],
]) {
  test(`recover withdraws the trial of a bot ${name}`, async () => {
    const model = at('publish_service_file_atomic:startup.json', arrange);
    await recover(model);
    assert.deepEqual(model.systemd.commands, commands);
    await assertInstallable(model, assertWithdrawn(model));
  });
}

test('recover withdraws an installed bot that a reboot started before its records were written', async () => {
  const model = at('publish_service_file_atomic:current-resource.json', ({ systemd }) => systemd.reboot());
  assert.notEqual(model.systemd.process, null);
  await recover(model);
  await assertInstallable(model, assertWithdrawn(model));
});

test('an install can be interrupted and withdrawn again, and the result can be uninstalled', async () => {
  let model = at('start');
  await recover(model);
  for (const step of ['start', 'publish_service_file_atomic:startup.json']) {
    const again = next(model);
    let ended = false;
    again.refuse = (name) => { ended ||= name === step; return ended; };
    await assert.rejects(run(again, 'install', requestAt(1)));
    model = next(again);
    await recover(model);
    assert.equal(assertWithdrawn(model, step), 1);
  }
  const final = next(await assertInstallable(model, 1));
  const { manifest, floor } = records(final);
  await run(final, 'uninstall', botUninstallRequest(manifest.value, floor));
  assert.deepEqual([outcome(final).unit, records(final).tombstone], ['absent', true]);
});

test('after a withdrawal a newer release installs, an older or a different one is refused and can be withdrawn', async () => {
  const newer = buildSignedRelease(installation, { applicationSequence: 2, additionalPayloadEntries: 1 });
  const different = buildSignedRelease(installation, { applicationSequence: 1, additionalPayloadEntries: 2 });
  const unpublished = buildSignedRelease(installation, { applicationSequence: 1, additionalPayloadEntries: 3 });
  const kept = at('start');
  await recover(kept);
  const upgraded = next(kept, newer);
  await run(upgraded, 'install', requestAt(1, newer));
  assert.deepEqual([outcome(upgraded).head, outcome(upgraded).floor], ['committed/observed', 2]);

  const conflict = next(kept, different);
  await assert.rejects(run(conflict, 'install', requestAt(1, different)), { code: 'RELEASE_SEQUENCE_CONFLICT' });
  const newest = next(kept, newer);
  newest.refuse = (step) => step === 'start';
  await assert.rejects(run(newest, 'install', requestAt(1, newer)));
  const settled = next(newest, newer);
  await recover(settled);
  assert.equal(assertWithdrawn(settled), 2);
  // The directory of the first release is still there, but no longer the committed one.
  const replaced = next(settled);
  await assert.rejects(run(replaced, 'install', requestAt(2)), { code: 'SERVICE_PENDING', writes: 0, ambiguous: true });
  assert.equal(records(replaced).entry.phase, 'withdrawn');
  const older = next(settled, unpublished);
  await assert.rejects(run(older, 'install', requestAt(2, unpublished)), { code: 'RELEASE_SEQUENCE_DOWNGRADE' });
  for (const [model, floor] of [[conflict, 1], [older, 2]]) {
    const left = next(model);
    await recover(left);
    assert.equal(assertWithdrawn(left), floor);
  }
});

test('a release that was only reserved also blocks the older kept one', async () => {
  const newer = buildSignedRelease(installation, { applicationSequence: 2, additionalPayloadEntries: 1 });
  const kept = at('start');
  await recover(kept);
  const reserved = next(kept, newer);
  let ended = false;
  reserved.refuse = (step) => { ended ||= step === PUBLISH; return ended; };
  await assert.rejects(run(reserved, 'install', requestAt(1, newer)));
  const settled = next(reserved, newer);
  await recover(settled);
  assert.equal(assertWithdrawn(settled), 1);
  const older = next(settled);
  await assert.rejects(run(older, 'install', requestAt(1)), { code: 'RELEASE_SEQUENCE_DOWNGRADE' });
  const again = next(settled, newer);
  await run(again, 'install', requestAt(1, newer));
  assert.equal(outcome(again).floor, 2);
});

test('a published release that was changed before its number was committed is not kept', async () => {
  const model = createBotModel(release, UNCOMMITTED);
  const [directory] = model.store.roots.get('releases').node.entries.values();
  const file = directory.entries.get('bundle-files.json');
  file.bytes = Buffer.from('changed');
  file.facts = model.store.facts(file.identity, file.bytes);
  await assert.rejects(recover(model), { code: 'SERVICE_MANUAL_CLEANUP' });
  assert.deepEqual([records(model).entry.phase, records(model).floor, model.systemd.phase()], ['sequence-reserved', 0, 'absent']);
});

test('the kept release of a withdrawn bot is not given to a daemon', async () => {
  const kept = at('start');
  await recover(kept);
  const { roles } = request;
  const session = installation.store.createServiceStore({ native: kept.store.facade, roles,
    target: { component: 'daemon', hostId: 'another-service' }, platform: 'linux', architecture: 'x64' }).openMutation();
  try {
    const manifest = installation.verifyManifest(release.application);
    const writes = kept.store.totalWrites;
    assert.equal(session.readApplicationPublication({ manifest }), null);
    assert.throws(() => session.planArtifactLocation({ purpose: 'application', manifest, relativePath: manifest.entrypoints.daemon }),
      { code: 'SERVICE_PENDING' });
    assert.equal(kept.store.totalWrites, writes);
  } finally { session.close(); }
});

test('a withdrawn bot does not keep another service from proving that a release is unused', async () => {
  const kept = at('start');
  await recover(kept);
  const open = (target, model = kept) => installation.store.createServiceStore({ native: model.store.facade, roles: request.roles, target,
    platform: 'linux', architecture: 'x64' }).openMutation();
  const bot = open({ component: 'bot' });
  let binding;
  try { ({ binding } = bot.readApplicationPublication({ manifest: installation.verifyManifest(release.application) })); } finally { bot.close(); }
  const observe = (model = kept) => {
    const session = open({ component: 'daemon', hostId: 'another-service' }, model);
    try { return session.observeZeroReferences(binding); } finally { session.close(); }
  };
  assert.equal(observe().artifactBindingFingerprint, binding.bindingFingerprint);

  // Once that release is gone, the next install of the bot publishes it again.
  const removed = next(kept);
  removed.store.roots.get('releases').node.entries.clear();
  assert.equal(published(await assertInstallable(removed, 1)), 1);

  // A withdrawal whose head was not written yet is unfinished, not damaged.
  const traced = await trace(clean.states[clean.steps.indexOf('start')], 'recover', null);
  const unfinished = createBotModel(release, traced.states.at(-1));
  assert.deepEqual([records(unfinished).entry.phase, records(unfinished).pending], ['withdrawn', true]);
  assert.throws(() => observe(unfinished), { code: 'SERVICE_PENDING', ambiguous: false });

  // A head with the right number that names something else is damage.
  const journal = unfinished.store.roots.get('control').node.entries.get('transaction').entries.get('bot').entries;
  const head = { ...JSON.parse(journal.get('head.json').bytes.toString('utf8')), transactionId: 'tx-other', headFingerprint: null };
  head.headFingerprint = serviceJournalHeadFingerprint(head);
  journal.set('head.json', unfinished.store.file(canonicalJsonBytes(head)));
  assert.throws(() => observe(unfinished), { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true });

  // A reference that is left behind is not taken for an absent service.
  const references = (from) => from.store.roots.get('control').node.entries.get('reference').entries;
  references(kept).set('bot.json', references(at(TRIAL)).get('bot.json'));
  assert.throws(observe, { code: 'SERVICE_MANUAL_CLEANUP' });
});

test('a newer release with the same archive as a kept one is refused without a write', async () => {
  const kept = at('start');
  await recover(kept);
  const renumbered = buildSignedRelease(installation, { applicationSequence: 2 });
  assert.deepEqual(renumbered.archiveBytes, release.archiveBytes);
  const model = next(kept, renumbered);
  await assert.rejects(run(model, 'install', requestAt(1, renumbered)), { code: 'SERVICE_PENDING', writes: 0, ambiguous: true });
  assert.equal(records(model).entry.phase, 'withdrawn');
  await assertInstallable(kept, 1);
});

test('a kept release is used again only when it is the directory that was committed', async () => {
  const kept = at('start');
  await recover(kept);
  const changed = next(kept);
  const releases = changed.store.roots.get('releases').node;
  const [entry] = releases.entries.values();
  entry.identity = { ...entry.identity, inode: '987654' };
  await assert.rejects(run(changed, 'install', requestAt(1)), { code: 'SERVICE_MANUAL_CLEANUP' });
  assert.equal(records(changed).entry.phase, 'withdrawn');
  assert.equal(changed.systemd.phase(), 'absent');
});

const unitFile = ({ systemd }) => systemd.mapFor().get('bot-unit');
const TRIAL = 'publish_service_file_atomic:startup.json';
const RECORDED = 'publish_service_file_atomic:bot.json';
for (const [name, step, arrange, code = 'SERVICE_STALE', change = {}] of [
  ['a changed trial unit', TRIAL, (model) => { unitFile(model).bytes = Buffer.from(`${unitFile(model).bytes}\n# edited\n`); }],
  ['a trial unit with a boot link', TRIAL, ({ systemd }) => {
    systemd.mapFor().set('enablement-link', createBotModel(release, clean.state).systemd.mapFor().get('enablement-link'));
  }],
  ['an installed bot with a changed unit', RECORDED, (model) => { unitFile(model).bytes = Buffer.from(`${unitFile(model).bytes}\n# edited\n`); }],
  ['an installed bot without its boot link', RECORDED, ({ systemd }) => { systemd.mapFor().delete('enablement-link'); }],
  ['an installed bot without its unit', RECORDED, ({ systemd }) => {
    systemd.endProcess(); systemd.loaded = null; systemd.stopped = null;
    systemd.mapFor().delete('enablement-link'); systemd.mapFor().delete('bot-unit');
  }],
  ['no accepted disruption', TRIAL, () => {}, 'SERVICE_PENDING', { acceptServiceDisruption: false }],
]) {
  test(`recover of an install refuses ${name} and changes nothing`, async () => {
    const model = at(step, arrange, step === RECORDED);
    const saved = model.save();
    await assert.rejects(run(model, 'recover', { ...botRecoverRequest(records(model).entry), ...change }), { code, writes: 0, ambiguous: false });
    assert.deepEqual([model.systemd.commands, model.writes()], [[], 0]);
    assert.deepEqual(model.save(), saved);
  });
}

test('a withdrawn install is not pending', async () => {
  const model = at('start');
  await recover(model);
  const saved = next(model);
  await assert.rejects(recover(saved), { code: 'SERVICE_NOT_PENDING', writes: 0, ambiguous: false });
});

test('a withdrawn install with a reference left behind is not accepted', async () => {
  const model = at('start');
  await recover(model);
  const references = (from) => from.store.roots.get('control').node.entries.get('reference').entries;
  references(model).set('bot.json', references(at(TRIAL)).get('bot.json'));
  await assert.rejects(run(next(model), 'install', requestAt(1)), { code: 'SERVICE_MANUAL_CLEANUP', writes: 0 });
});

test('the store records a withdrawal only from recovery and only when nothing is left', () => {
  const open = (model, mode) => installation.store.createServiceStore({ native: model.store.facade, roles: request.roles,
    target: { component: 'bot' }, platform: 'linux', architecture: 'x64' })[mode]();
  const withdrawal = (entry) => buildServiceTransaction({
    ...entry, phase: 'withdrawn', substep: 'observed', previousJournalFingerprint: entry.transactionFingerprint,
  });
  for (const step of [TRIAL, 'publish_service_file_atomic:current-resource.json', RECORDED]) {
    const model = at(step, undefined, step === RECORDED);
    const { entry, pending } = records(model);
    assert.equal(pending, false, step);
    const session = open(model, 'openRecovery');
    try {
      assert.throws(() => session.appendJournal(withdrawal(entry)), { code: 'SERVICE_PENDING' }, step);
    } finally { session.close(); }
    assert.equal(records(model).entry.phase, entry.phase);
  }

  // A session that is still installing cannot give its own install up.
  const reader = open(at(TRIAL), 'openReadOnly');
  const [prepared] = reader.readJournal().entries;
  reader.close();
  const session = open(createBotModel(release), 'bootstrap');
  try {
    session.appendJournal(prepared);
    assert.throws(() => session.appendJournal(withdrawal(prepared)), { code: 'SERVICE_ACCESS_DENIED' });
  } finally { session.close(); }
});
