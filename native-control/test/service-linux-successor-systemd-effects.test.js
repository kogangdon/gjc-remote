import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJsonBytes, canonicalJsonHash } from '../../shared/strict-json.js';
import { buildServicePlatformState, buildServiceStartupProof } from '../../shared/service-lifecycle-envelope.js';
import { createLinuxSuccessorSystemdEffects } from '../src/service-linux-successor-systemd-effects.js';
import { LINUX_SUCCESSOR_SERVICE_KEY } from '../src/service-linux-successor-command.js';
import { linuxServiceUnitName } from '../src/service-linux.js';
import { successorManager } from '../test-fixtures/successor-systemd-native.mjs';

const hash = (digit) => digit.toString(16).padStart(2, '0').repeat(32);
const nonce = 'a'.repeat(32);
const operation = 'update';
const transactionId = 'effects-test';
const serviceGeneration = 2;
const unitName = linuxServiceUnitName('daemon', LINUX_SUCCESSOR_SERVICE_KEY);
const cgroupPath = `/system.slice/${unitName}`;
const plan = Object.freeze({
  old: Object.freeze({ applicationManifestFingerprint: hash(1) }),
  candidate: Object.freeze({ applicationManifestFingerprint: hash(2) }),
  final: Object.freeze({ resourceProof: hash(3), applicationManifestFingerprint: hash(2) }),
  beforeResource: hash(4),
  suppressedOld: hash(5),
  suppressedCandidate: hash(6),
  afterResource: hash(7),
  authorityFingerprint: hash(8),
});
const transactionFingerprint = hash(9);
const releaseOld = Object.freeze({ entrypointPath: '/opt/gjc/old/daemon.js', applicationManifestFingerprint: hash(1) });
const releaseCandidate = Object.freeze({ entrypointPath: '/opt/gjc/new/daemon.js', applicationManifestFingerprint: hash(2) });
const dropinBytes = (release, restart) => Buffer.from([
  '# gjc-remote proof-owned instance release pin; managed only by gjc-remote-service.',
  `# gjc-remote-release: ${release.applicationManifestFingerprint}`,
  '[Service]',
  'ExecStart=',
  `ExecStart=/usr/bin/node ${release.entrypointPath}`,
  'WorkingDirectory=/opt/gjc',
  'Environment=HOME=/root',
  `Restart=${restart}`,
  '',
].join('\n'));

function snapshot(objectKind, state, extra = {}) {
  return {
    objectKind,
    state,
    parentIdentity: { device: '1', inode: '2' },
    containerIdentity: objectKind === 'daemon-dropin' && state !== 'parent-absent' ? { device: '1', inode: '3' } : null,
    bytes: state === 'file' ? Buffer.from(extra.bytes ?? 'old') : null,
    facts: {},
    target: state === 'symlink' ? extra.target : null,
  };
}

const mainProcess = Object.freeze({ pid: 77, parentPid: 1, startTime: '12', executable: '/usr/bin/node', owner: 'uid:0',
  state: 'S', depth: 0 });
const epochOf = ({ pid, startTime, executable, owner }) =>
  canonicalJsonHash({ kind: 'linux-process-epoch/v1', pid, startTime, executable, owner });
const epoch = epochOf(mainProcess);

function cgroup(tree = hash(4)) {
  return { identity: { device: '1', inode: '12' }, processes: [{ ...mainProcess }], treeFingerprint: tree, processCount: 1 };
}

function validTrial(state) {
  return {
    unitName,
    bootId: '11111111-1111-1111-1111-111111111111',
    boundaryMs: 100,
    preStartCursor: null,
    invocationId: state.manager.InvocationID,
    mainPid: Number(state.manager.MainPID),
    mainStartTime: '12',
    executable: '/usr/bin/node',
    owner: 'uid:0',
    cgroupPath: `/sys/fs/cgroup${cgroupPath}`,
    cgroupIdentity: { device: '1', inode: '12' },
    treeFingerprint: hash(4),
    cgroupTreeFingerprint: hash(4),
    cgroupMemberFingerprint: hash(5),
    transactionFingerprint,
    resourceFingerprint: hash(6),
    releaseFingerprint: hash(7),
    daemonImage: { device: '1', inode: '13', size: '50', mode: 0o100755, uid: 0, gid: 0, sha256: hash(8) },
  };
}

function makeRig({ operation: configuredOperation = operation, active = false, link = false, trial = false,
  restart = active ? 'on-failure' : 'no' } = {}) {
  const state = {
    calls: [], queries: 0, reloads: 0, foreign: [],
    process: active ? { reported: true } : null,
    get manager() { return successorManager(state); },
    resourceFingerprint: trial ? plan.suppressedCandidate : hash(4),
    cgroup: active ? cgroup() : null,
    objects: {
      template: snapshot('daemon-template', 'file', { bytes: 'template' }),
      dropinDirectory: snapshot('daemon-dropin-directory', 'directory'),
      dropin: snapshot('daemon-dropin', 'file', { bytes: dropinBytes(trial ? releaseCandidate : releaseOld, restart) }),
      enablementLink: link ? snapshot('enablement-link', 'symlink', {
        target: '/etc/systemd/system/gjc-remote-daemon@.service',
      }) : snapshot('enablement-link', 'absent'),
      enablementDirectory: snapshot('enablement-directory', 'directory'),
    },
  };
  const load = () => {
    state.loaded = { dropin: state.objects.dropin.state === 'file' ? state.objects.dropin.bytes.toString('utf8') : null,
      linked: state.objects.enablementLink.state === 'symlink', foreign: [...state.foreign] };
  };
  load();
  // The daemon's threads are seen running or sleeping at random.
  const observe = () => ({ objects: { ...state.objects }, manager: state.manager, resourceFingerprint: state.resourceFingerprint,
    cgroup: state.cgroup === null ? null : { ...state.cgroup, processes: state.cgroup.processes.map((process) =>
      ({ ...process, state: (state.queries += 1) % 2 === 0 ? 'S' : 'R' })) } });
  const controller = Object.freeze({
    async observe() { state.calls.push('observe'); return observe(); },
    async unlinkEnablement(expected) {
      state.calls.push('unlink-enable');
      assert.equal(expected, state.objects.enablementLink);
      state.objects.enablementLink = snapshot('enablement-link', 'absent');
      state.resourceFingerprint = hash(10);
      return { snapshot: state.objects.enablementLink, writes: 1 };
    },
    async publishDropin(input) {
      state.calls.push(`publish:${input.restart}`);
      assert.equal(input.expected, state.objects.dropin);
      const content = dropinBytes(input.release, input.restart);
      state.objects.dropin = snapshot('daemon-dropin', 'file', { bytes: content });
      state.resourceFingerprint = input.restart === 'on-failure' ? hash(11)
        : input.release.applicationManifestFingerprint === hash(1) ? plan.suppressedOld : plan.suppressedCandidate;
      return { snapshot: state.objects.dropin, writes: 1 };
    },
    async reload() {
      state.calls.push('reload');
      state.reloads += 1;
      load();
      if (state.process !== null) state.process = { reported: false };
      return { code: 0, stdout: '', stderr: '', writes: 1 };
    },
    async stop() {
      state.calls.push('stop');
      state.process = null;
      state.cgroup = null;
      return { code: 0, stdout: '', stderr: '', writes: 1 };
    },
    async start() {
      state.calls.push('start');
      load();
      state.process = { reported: true };
      state.cgroup = cgroup();
      return { code: 0, stdout: '', stderr: '', writes: 1 };
    },
    async enable() {
      state.calls.push('enable');
      state.objects.enablementLink = snapshot('enablement-link', 'symlink', {
        target: '/etc/systemd/system/gjc-remote-daemon@.service',
      });
      state.resourceFingerprint = plan.afterResource;
      return { snapshot: state.objects.enablementLink, writes: 1 };
    },
    async removeDropin(expected) {
      state.calls.push('remove-dropin');
      assert.equal(expected, state.objects.dropin);
      state.objects.dropin = snapshot('daemon-dropin', 'absent');
      state.resourceFingerprint = hash(12);
      return { snapshot: state.objects.dropin, writes: 1 };
    },
    async removeDropinDirectory(expected) {
      state.calls.push('remove-directory');
      assert.equal(expected, state.objects.dropinDirectory);
      state.objects.dropinDirectory = snapshot('daemon-dropin-directory', 'absent');
      state.objects.dropin = snapshot('daemon-dropin', 'parent-absent');
      return { snapshot: state.objects.dropinDirectory, writes: 2 };
    },
  });
  const witnessState = { stop: 0, retire: 0, arm: 0, observe: 0 };
  const witness = Object.freeze({
    async stop(input) {
      witnessState.stop += 1;
      await input.invokeStop(Object.freeze({ stopCommitment: hash(13) }));
      return { stopCommitment: hash(13), dispatchAtNs: '100' };
    },
    async retire() {
      witnessState.retire += 1;
      return { retirementCommitment: hash(14), closedAtNs: '200', headSha256: hash(15) };
    },
    async arm() { witnessState.arm += 1; return { trial: serviceGeneration, armedAtNs: '250' }; },
    async observe() {
      witnessState.observe += 1;
      return { applicationEvidenceFingerprint: hash(16), connectivityObservation: 'startup-only' };
    },
    receipt() { return null; },
    close() {},
  });
  const resolveTrial = Object.freeze(async () => validTrial(state));
  const resolveRelease = Object.freeze(async (context) =>
    context.step.action === 'suppress-old' ? releaseOld : releaseCandidate);
  const resolveStartEvidence = Object.freeze(async () => ({ startBoundaryMs: 100, processEpochFingerprint: epoch }));
  const resolveStartupEvidence = Object.freeze(async (_context, transaction, observed) => buildServiceStartupProof({
    component: 'daemon', serviceKey: LINUX_SUCCESSOR_SERVICE_KEY, platform: 'linux', architecture: 'x64',
    serviceGeneration, transactionId,
    resourceProof: transaction.plan.final.resourceProof,
    applicationManifestFingerprint: transaction.plan.final.applicationManifestFingerprint,
    bootFingerprint: hash(18), processEpochFingerprint: observed.startEvidence.processEpochFingerprint,
    platformEvidenceFingerprint: hash(19), applicationEvidenceFingerprint: observed.witness.applicationEvidenceFingerprint,
    platformState: buildServicePlatformState('linux', 'trial'), startupEvidence: 'fresh-current-epoch',
    connectivityObservation: 'startup-only', startBoundaryMs: observed.startEvidence.startBoundaryMs,
    observedAtMs: 120, expiresAtMs: 150,
  }));
  const dependencies = { operation: configuredOperation, controller, witness, resolveTrial, resolveRelease };
  if (configuredOperation !== 'uninstall') {
    dependencies.captureStartBoundary = Object.freeze(async () => ({ startBoundaryMs: 100 }));
    dependencies.resolveStartEvidence = resolveStartEvidence;
    dependencies.resolveStartupEvidence = resolveStartupEvidence;
  }
  const effects = createLinuxSuccessorSystemdEffects(dependencies);
  return { effects, state, witnessState, controller, witness, dependencies };
}

function makeContext(action, { expected = null, contextOperation = operation, handoverCommit = null,
  extraEntries = [] } = {}) {
  const base = { operation: contextOperation, serviceGeneration, transactionId, transactionNonce: nonce,
    transactionFingerprint, plan, action: 'prepared', substep: 'none', evidence: null };
  const entries = [base, ...extraEntries];
  return Object.freeze({
    request: Object.freeze({ operation: contextOperation }),
    authority: Object.freeze({ kind: 'test-authority' }),
    session: Object.freeze({ scoped: true }),
    operation: contextOperation,
    step: Object.freeze({ operation: contextOperation, serviceGeneration, transactionId, transactionNonce: nonce,
      ordinal: action === 'stop-old' ? 4 : 20, action, substep: 'observed', expected }),
    document: canonicalJsonBytes({ entries }),
    retained: canonicalJsonBytes({}),
    publicationRevalidation: null,
    handoverCommit,
  });
}

function makeStartupContext() {
  const startEvidence = { startBoundaryMs: 100, processEpochFingerprint: epoch };
  return makeContext('observe-startup', { extraEntries: [{
    operation, serviceGeneration, transactionId, transactionNonce: nonce, transactionFingerprint: hash(10), plan,
    action: 'start-trial', substep: 'observed', evidence: startEvidence,
  }] });
}

const rejectEffect = (promise, { ambiguous = false, writes = 0 } = {}) => assert.rejects(promise, (error) =>
  error.code === 'SERVICE_LINUX_SUCCESSOR_SYSTEMD_EFFECTS_REFUSED' && error.ambiguous === ambiguous && error.writes === writes);

const systemdOptions = () => ({
  resolveTrial: Object.freeze(async () => ({})),
  resolveRelease: Object.freeze(async () => ({})),
  resolveStartEvidence: Object.freeze(async () => ({})),
  resolveStartupEvidence: Object.freeze(async () => ({})),
});

test('factory returns only operation-scoped, frozen systemd effects and rejects missing dependencies', () => {
  const update = makeRig().effects;
  assert.ok(Object.isFrozen(update));
  assert.ok(Object.values(update).every((effect) => Object.isFrozen(effect)));
  assert.deepEqual(Object.keys(update).sort(), [
    'arm-restart', 'enable', 'observe-startup', 'prove-quiescence', 'publish-trial', 'reload-enabled', 'reload-old', 'reload-restart',
    'reload-trial', 'start-trial', 'stop-old', 'suppress-old', 'unlink-enable',
  ].sort());
  const uninstall = createLinuxSuccessorSystemdEffects({ ...makeRig({ operation: 'uninstall' }).dependencies });
  assert.deepEqual(Object.keys(uninstall).sort(), [
    'prove-quiescence', 'reload-old', 'reload-removed', 'remove-directory', 'remove-dropin',
    'stop-old', 'suppress-old', 'unlink-enable', 'verify-instance-absent',
  ].sort());
  assert.throws(() => createLinuxSuccessorSystemdEffects({ operation: 'update', ...systemdOptions() }),
    (error) => error.code === 'SERVICE_LINUX_SUCCESSOR_SYSTEMD_EFFECTS_REFUSED');
});

test('unlink-enable and suppress-old CAS against the observed object and verify the exact post-state', async () => {
  const rig = makeRig({ active: true, link: true });
  const unlink = await rig.effects['unlink-enable'](makeContext('unlink-enable'));
  assert.match(unlink.evidence, /^[0-9a-f]{64}$/);
  assert.equal(unlink.writes, 1);
  assert.equal(unlink.ambiguous, false);
  const suppress = await rig.effects['suppress-old'](makeContext('suppress-old', { expected: plan.suppressedOld }));
  assert.deepEqual(suppress, { evidence: plan.suppressedOld, writes: 1, ambiguous: false });
  assert.deepEqual(rig.state.calls.filter((name) => name === 'unlink-enable' || name.startsWith('publish:')),
    ['unlink-enable', 'publish:no']);
});

test('reload-old is a real manager command and an in-instance retry only observes its completed state', async () => {
  const rig = makeRig({ active: true, link: true });
  await rig.effects['unlink-enable'](makeContext('unlink-enable'));
  await rig.effects['suppress-old'](makeContext('suppress-old', { expected: plan.suppressedOld }));
  const context = makeContext('reload-old');
  const first = await rig.effects['reload-old'](context);
  const retry = await rig.effects['reload-old'](context);
  assert.equal(first.writes, 1);
  assert.equal(first.ambiguous, false);
  assert.equal(retry.writes, 0);
  assert.equal(rig.state.calls.filter((name) => name === 'reload').length, 1);
});

test('stop-old delegates exactly one stop to the witness and R2 recovery never replays it', async () => {
  const rig = makeRig({ active: true, restart: 'no' });
  const stopped = await rig.effects['stop-old'](makeContext('stop-old'));
  assert.match(stopped.evidence, /^[0-9a-f]{64}$/);
  assert.equal(stopped.writes, 1);
  assert.equal(rig.witnessState.stop, 1);
  assert.equal(rig.state.calls.filter((name) => name === 'stop').length, 1);

  const recovery = makeRig({ operation: 'recover', active: true, restart: 'no' });
  await rejectEffect(recovery.effects['stop-old'](makeContext('stop-old', {
    contextOperation: 'update', handoverCommit: Object.freeze({ point: 'R2' }),
  })));
  assert.equal(recovery.state.calls.includes('stop'), false);
  assert.equal(recovery.witnessState.stop, 0);
  const retirement = await recovery.effects['prove-quiescence'](makeContext('prove-quiescence', {
    contextOperation: 'update', handoverCommit: Object.freeze({ point: 'R2' }),
  }));
  assert.match(retirement.evidence, /^[0-9a-f]{64}$/);
  assert.equal(recovery.witnessState.retire, 1);
});

test('start-trial fixes its boundary before the sole start and identifies the process after it', async () => {
  const rig = makeRig({ trial: true });
  const order = [];
  const effects = createLinuxSuccessorSystemdEffects({ ...rig.dependencies,
    captureStartBoundary: Object.freeze(async (_context, _transaction, before) => {
      order.push(`boundary:${before.manager.MainPID !== '0'}`);
      return { startBoundaryMs: 100 };
    }),
    resolveStartEvidence: Object.freeze(async () => {
      order.push(`process:${rig.state.manager.MainPID !== '0'}`);
      return { startBoundaryMs: 100, processEpochFingerprint: epoch };
    }) });
  const result = await effects['start-trial'](makeContext('start-trial'));
  assert.deepEqual(order, ['boundary:false', 'process:true']);
  assert.deepEqual(result.evidence, { startBoundaryMs: 100, processEpochFingerprint: epoch });
  assert.equal(result.writes, 1);
  assert.equal(rig.witnessState.arm, 1);
  assert.equal(rig.state.calls.filter((name) => name === 'start').length, 1);

  const bad = makeRig({ trial: true });
  const broken = createLinuxSuccessorSystemdEffects({ ...bad.dependencies,
    captureStartBoundary: Object.freeze(async () => ({ startBoundaryMs: -1 })) });
  await rejectEffect(broken['start-trial'](makeContext('start-trial')));
  assert.equal(bad.witnessState.arm, 0);
  assert.equal(bad.state.calls.includes('start'), false);

  // After the start a missing or shifted identity is an unknown outcome.
  // So is a well-formed fingerprint of any process but the observed main one.
  for (const evidence of [null, { startBoundaryMs: 101, processEpochFingerprint: epoch },
    { startBoundaryMs: 100, processEpochFingerprint: hash(17) },
    { startBoundaryMs: 100, processEpochFingerprint: epochOf({ ...mainProcess, pid: 78 }) },
    { startBoundaryMs: 100, processEpochFingerprint: epochOf({ ...mainProcess, executable: '/usr/lib/systemd/systemd-executor' }) }]) {
    const late = makeRig({ trial: true });
    const unknown = createLinuxSuccessorSystemdEffects({ ...late.dependencies,
      resolveStartEvidence: Object.freeze(async () => evidence) });
    await assert.rejects(unknown['start-trial'](makeContext('start-trial')), (error) =>
      error.reason === 'start-evidence' && error.writes === 1 && error.ambiguous === true);
    await assert.rejects(unknown['start-trial'](makeContext('start-trial')), (error) =>
      error.reason === 'start-repeated' && error.writes === 1 && error.ambiguous === true);
    assert.equal(late.state.calls.filter((name) => name === 'start').length, 1);
  }

  // A dependency that calls its own failure clean cannot undo the start.
  const clean = () => { throw Object.assign(new Error('clean'), { writes: 0, ambiguous: false }); };
  const lost = makeRig({ trial: true });
  await assert.rejects(createLinuxSuccessorSystemdEffects({ ...lost.dependencies,
    resolveStartEvidence: Object.freeze(async () => clean()) })['start-trial'](makeContext('start-trial')),
  (error) => error.reason === 'start-evidence-dependency' && error.writes === 1 && error.ambiguous === true);
  const unseen = makeRig({ trial: true });
  const controller = Object.freeze({ ...unseen.controller,
    async observe() { return unseen.state.calls.includes('start') ? clean() : unseen.controller.observe(); } });
  await assert.rejects(createLinuxSuccessorSystemdEffects({ ...unseen.dependencies, controller })['start-trial'](
    makeContext('start-trial')), (error) => error.reason === 'start-observation' && error.writes === 1 && error.ambiguous === true);

  const alreadyRunning = makeRig({ active: true, restart: 'no' });
  await rejectEffect(alreadyRunning.effects['start-trial'](makeContext('start-trial')));
  assert.equal(alreadyRunning.state.calls.includes('start'), false);
});

test('observe-startup binds witness evidence, start evidence, transaction identity, and the service proof', async () => {
  const rig = makeRig({ active: true, restart: 'no' });
  const result = await rig.effects['observe-startup'](makeStartupContext());
  assert.equal(result.evidence.kind, 'service-startup-proof');
  assert.equal(result.evidence.applicationEvidenceFingerprint, hash(16));
  assert.equal(result.evidence.processEpochFingerprint, epoch);
  assert.equal(result.writes, 0);
  assert.equal(rig.witnessState.observe, 1);

  // A trial of another process or boundary never reaches the witness.
  for (const change of [{ mainStartTime: '13' }, { executable: '/usr/bin/other' }, { boundaryMs: 101 }]) {
    const other = makeRig({ active: true, restart: 'no' });
    const effects = createLinuxSuccessorSystemdEffects({ ...other.dependencies,
      resolveTrial: Object.freeze(async () => ({ ...validTrial(other.state), ...change })) });
    await rejectEffect(effects['observe-startup'](makeStartupContext()));
    assert.equal(other.witnessState.observe, 0);
  }
});

test('trial activation, restart arming, enablement, and final reload stay bound to planned resource fingerprints', async () => {
  const rig = makeRig({ restart: 'no' });
  const trial = await rig.effects['publish-trial'](makeContext('publish-trial', { expected: plan.suppressedCandidate }));
  assert.equal(trial.evidence, plan.suppressedCandidate);
  assert.equal(trial.writes, 1);
  const trialReload = await rig.effects['reload-trial'](makeContext('reload-trial'));
  assert.match(trialReload.evidence, /^[0-9a-f]{64}$/);
  assert.equal(trialReload.writes, 1);
  const start = await rig.effects['start-trial'](makeContext('start-trial'));
  assert.equal(start.evidence.processEpochFingerprint, epoch);
  const startup = await rig.effects['observe-startup'](makeStartupContext());
  assert.equal(startup.evidence.applicationEvidenceFingerprint, hash(16));

  const armed = await rig.effects['arm-restart'](makeContext('arm-restart'));
  assert.match(armed.evidence, /^[0-9a-f]{64}$/);
  assert.equal(armed.writes, 1);
  const restartReload = await rig.effects['reload-restart'](makeContext('reload-restart'));
  assert.match(restartReload.evidence, /^[0-9a-f]{64}$/);
  assert.equal(restartReload.writes, 1);
  const enabled = await rig.effects.enable(makeContext('enable'));
  assert.match(enabled.evidence, /^[0-9a-f]{64}$/);
  assert.equal(enabled.writes, 1);
  const finalReload = await rig.effects['reload-enabled'](makeContext('reload-enabled', { expected: plan.afterResource }));
  assert.equal(finalReload.evidence, plan.afterResource);
  assert.equal(finalReload.writes, 1);
});

test('uninstall removes only the observed drop-in and directory, reloads, then verifies absence', async () => {
  const rig = makeRig({ operation: 'uninstall', restart: 'no' });
  const remove = await rig.effects['remove-dropin'](makeContext('remove-dropin', { contextOperation: 'uninstall' }));
  assert.match(remove.evidence, /^[0-9a-f]{64}$/);
  assert.equal(remove.writes, 1);
  const directory = await rig.effects['remove-directory'](makeContext('remove-directory', { contextOperation: 'uninstall' }));
  assert.equal(directory.writes, 2);
  const reload = await rig.effects['reload-removed'](makeContext('reload-removed', { contextOperation: 'uninstall' }));
  assert.match(reload.evidence, /^[0-9a-f]{64}$/);
  assert.equal(reload.writes, 1);
  const absent = await rig.effects['verify-instance-absent'](makeContext('verify-instance-absent', {
    contextOperation: 'uninstall',
  }));
  assert.match(absent.evidence, /^[0-9a-f]{64}$/);
  assert.equal(absent.writes, 0);
});

test('a change by another party between two steps is refused before the next mutation', async () => {
  const publish = makeContext('publish-trial', { expected: plan.suppressedCandidate });
  for (const [action, context, options, change] of [
    // NeedDaemonReload shows none of these while the unit is stopped.
    ['publish-trial', publish, {}, (state) => { state.foreign = ['/etc/systemd/system/other.conf']; }],
    ['reload-trial', makeContext('reload-trial'), { trial: true }, (state) => { state.foreign = ['/run/other.conf']; }],
    ['start-trial', makeContext('start-trial'), { trial: true }, (state) => { state.foreign = ['/run/other.conf']; }],
    // Another template or drop-in content changes the measured resource.
    ['reload-trial', makeContext('reload-trial'), { trial: true }, (state) => { state.resourceFingerprint = hash(20); }],
    ['start-trial', makeContext('start-trial'), { trial: true }, (state) => { state.resourceFingerprint = hash(20); }],
    // A pending reload means that something still holds the old unit in memory.
    ['publish-trial', publish, {}, (state) => { state.held = 'yes'; }],
    ['start-trial', makeContext('start-trial'), { trial: true }, (state) => { state.held = 'yes'; }],
    // So does an invocation that is still remembered after the stop.
    ['publish-trial', publish, {}, (state) => { state.retained = true; }],
    ['start-trial', makeContext('start-trial'), { trial: true }, (state) => { state.retained = true; }],
    // A running unit shows a foreign drop-in only as a pending reload.
    ['unlink-enable', makeContext('unlink-enable'), { active: true, link: true }, (state) => { state.foreign = ['/run/other.conf']; }],
    ['enable', makeContext('enable'), { active: true }, (state) => { state.foreign = ['/run/other.conf']; }],
    // A foreign reload after the link was removed already shows it as disabled.
    ['suppress-old', makeContext('suppress-old', { expected: plan.suppressedOld }), { active: true }, () => {}],
  ]) {
    const rig = makeRig(options);
    change(rig.state);
    await rejectEffect(rig.effects[action](context));
    assert.deepEqual(rig.state.calls.filter((name) => name !== 'observe'), [], action);
    assert.equal(rig.witnessState.arm, 0);
  }

  // Configuration that changes together with our own reload is refused as well.
  const rig = makeRig({ trial: true });
  const controller = Object.freeze({ ...rig.controller,
    async reload() { rig.state.ignoreErrors = 'yes'; return rig.controller.reload(); } });
  const effects = createLinuxSuccessorSystemdEffects({ ...rig.dependencies, controller });
  await rejectEffect(effects['reload-trial'](makeContext('reload-trial')), { ambiguous: true, writes: 1 });

  // A foreign drop-in that our own reload applies is seen only afterwards. The
  // reload happened, so this is an unknown outcome and never a clean refusal.
  const armed = makeRig({ active: true, restart: 'no' });
  await armed.effects['arm-restart'](makeContext('arm-restart'));
  armed.state.foreign = ['/run/other.conf'];
  await assert.rejects(armed.effects['reload-restart'](makeContext('reload-restart')), (error) =>
    error.reason === 'loaded-files' && error.writes === 1 && error.ambiguous === true);
  assert.equal(armed.state.calls.filter((name) => name === 'reload').length, 1);
});

test('a reload without a visible effect is never repeated or taken as done after an unknown outcome', async () => {
  const uninstalled = makeRig({ operation: 'uninstall', restart: 'no' });
  const uninstall = (action) => makeContext(action, { contextOperation: 'uninstall' });
  await uninstalled.effects['remove-dropin'](uninstall('remove-dropin'));
  await uninstalled.effects['remove-directory'](uninstall('remove-directory'));
  for (const [rig, context] of [[makeRig({ trial: true }), makeContext('reload-trial')],
    [uninstalled, uninstall('reload-removed')]]) {
    const { action } = context.step;
    let reloads = 0;
    const controller = Object.freeze({ ...rig.controller,
      async reload() { reloads += 1; throw Object.assign(new Error('uncertain'), { writes: 1, ambiguous: true }); } });
    const effects = createLinuxSuccessorSystemdEffects({ ...rig.dependencies, controller });
    await rejectEffect(effects[action](context), { ambiguous: true, writes: 1 });
    await assert.rejects(effects[action](context), (error) =>
      error.reason === 'retry-observation-mismatch' && error.ambiguous === true);
    assert.equal(reloads, 1);
  }
});

test('ambiguous native results fail closed and never issue a second CAS', async () => {
  const rig = makeRig({ active: true, link: true });
  const original = rig.controller.unlinkEnablement;
  const controller = Object.freeze({ ...rig.controller,
    async unlinkEnablement(expected) {
      await original(expected);
      throw Object.assign(new Error('uncertain'), { writes: 1, ambiguous: true });
    },
  });
  const effects = createLinuxSuccessorSystemdEffects({ ...rig.dependencies, controller });
  await rejectEffect(effects['unlink-enable'](makeContext('unlink-enable')), { ambiguous: true, writes: 1 });
  const retry = await effects['unlink-enable'](makeContext('unlink-enable'));
  assert.equal(retry.writes, 0);
  assert.equal(rig.state.calls.filter((name) => name === 'unlink-enable').length, 1);
});
