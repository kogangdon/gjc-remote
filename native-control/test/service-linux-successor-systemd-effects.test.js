import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import { buildServicePlatformState, buildServiceStartupProof } from '../../shared/service-lifecycle-envelope.js';
import { createLinuxSuccessorSystemdEffects } from '../src/service-linux-successor-systemd-effects.js';
import { LINUX_SUCCESSOR_SERVICE_KEY } from '../src/service-linux-successor-command.js';
import { linuxServiceUnitName } from '../src/service-linux.js';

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
    containerIdentity: null,
    bytes: state === 'file' ? Buffer.from(extra.bytes ?? 'old') : null,
    facts: {},
    target: state === 'symlink' ? extra.target : null,
  };
}

function cgroup(tree = hash(4)) {
  return { identity: { device: '1', inode: '12' }, processes: [{ pid: 77 }], treeFingerprint: tree, processCount: 1 };
}

function runningManager(overrides = {}) {
  return {
    LoadState: 'loaded', UnitFileState: 'disabled', ActiveState: 'active', SubState: 'running',
    InvocationID: '1'.repeat(32), MainPID: '77', Restart: 'on-failure', NeedDaemonReload: 'no',
    ControlGroup: cgroupPath, ...overrides,
  };
}

function stoppedManager(overrides = {}) {
  return {
    LoadState: 'loaded', UnitFileState: 'disabled', ActiveState: 'inactive', SubState: 'dead',
    InvocationID: '', MainPID: '0', Restart: 'on-failure', NeedDaemonReload: 'no', ControlGroup: '', ...overrides,
  };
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

function makeRig({ operation: configuredOperation = operation, active = false, link = false,
  restart = active ? 'on-failure' : 'no', needReload = 'no' } = {}) {
  const state = {
    calls: [],
    resourceFingerprint: hash(4),
    cgroup: active ? cgroup() : null,
    manager: active ? runningManager({ Restart: restart, NeedDaemonReload: needReload })
      : stoppedManager({ Restart: restart, NeedDaemonReload: needReload }),
    objects: {
      template: snapshot('daemon-template', 'file', { bytes: 'template' }),
      dropinDirectory: snapshot('daemon-dropin-directory', 'directory'),
      dropin: snapshot('daemon-dropin', 'file', { bytes: dropinBytes(releaseOld, restart) }),
      enablementLink: link ? snapshot('enablement-link', 'symlink', {
        target: '/etc/systemd/system/gjc-remote-daemon@.service',
      }) : snapshot('enablement-link', 'absent'),
      enablementDirectory: snapshot('enablement-directory', 'directory'),
    },
  };
  const observe = () => ({ objects: state.objects, manager: state.manager, cgroup: state.cgroup,
    resourceFingerprint: state.resourceFingerprint });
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
      state.manager = { ...state.manager, NeedDaemonReload: 'yes' };
      state.resourceFingerprint = input.restart === 'on-failure' ? hash(11)
        : input.release.applicationManifestFingerprint === hash(1) ? plan.suppressedOld : plan.suppressedCandidate;
      return { snapshot: state.objects.dropin, writes: 1 };
    },
    async reload() {
      state.calls.push('reload');
      if (state.objects.dropin.state === 'file') {
        const text = state.objects.dropin.bytes.toString('utf8');
        state.manager = { ...state.manager,
          Restart: text.includes('Restart=on-failure\n') ? 'on-failure' : 'no', NeedDaemonReload: 'no' };
      } else {
        state.manager = { ...state.manager, LoadState: 'not-found', UnitFileState: '', ActiveState: 'inactive',
          SubState: 'dead', InvocationID: '', MainPID: '0', Restart: 'no', NeedDaemonReload: 'no', ControlGroup: '' };
      }
      return { code: 0, stdout: '', stderr: '', writes: 1 };
    },
    async stop() {
      state.calls.push('stop');
      state.manager = stoppedManager({ Restart: state.manager.Restart, NeedDaemonReload: state.manager.NeedDaemonReload });
      state.cgroup = null;
      return { code: 0, stdout: '', stderr: '', writes: 1 };
    },
    async start() {
      state.calls.push('start');
      state.manager = runningManager({ Restart: state.manager.Restart, NeedDaemonReload: state.manager.NeedDaemonReload });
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
      state.manager = { ...state.manager, NeedDaemonReload: 'yes' };
      state.resourceFingerprint = hash(12);
      return { snapshot: state.objects.dropin, writes: 1 };
    },
    async removeDropinDirectory(expected) {
      state.calls.push('remove-directory');
      assert.equal(expected, state.objects.dropinDirectory);
      state.objects.dropinDirectory = snapshot('daemon-dropin-directory', 'absent');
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
  const resolveStartEvidence = Object.freeze(async () => ({ startBoundaryMs: 100, processEpochFingerprint: hash(17) }));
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
  const startEvidence = { startBoundaryMs: 100, processEpochFingerprint: hash(17) };
  return makeContext('observe-startup', { extraEntries: [{
    operation, serviceGeneration, transactionId, transactionNonce: nonce, transactionFingerprint, plan,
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
  const rig = makeRig({ link: true, restart: 'on-failure' });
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
  const rig = makeRig({ active: true, restart: 'on-failure', needReload: 'yes' });
  rig.state.objects.dropin = snapshot('daemon-dropin', 'file', { bytes: dropinBytes(releaseOld, 'no') });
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

test('start-trial validates the fixed start evidence before its sole manager start', async () => {
  const rig = makeRig({ restart: 'no' });
  const result = await rig.effects['start-trial'](makeContext('start-trial'));
  assert.deepEqual(result.evidence, { startBoundaryMs: 100, processEpochFingerprint: hash(17) });
  assert.equal(result.writes, 1);
  assert.equal(rig.witnessState.arm, 1);
  assert.equal(rig.state.calls.filter((name) => name === 'start').length, 1);

  const bad = makeRig({ restart: 'no' });
  const broken = createLinuxSuccessorSystemdEffects({ ...bad.dependencies,
    resolveStartEvidence: Object.freeze(async () => ({ startBoundaryMs: -1, processEpochFingerprint: 'invalid' })) });
  await rejectEffect(broken['start-trial'](makeContext('start-trial')));
  assert.equal(bad.witnessState.arm, 0);
  assert.equal(bad.state.calls.includes('start'), false);
});

test('observe-startup binds witness evidence, start evidence, transaction identity, and the service proof', async () => {
  const rig = makeRig({ active: true, restart: 'no' });
  const result = await rig.effects['observe-startup'](makeStartupContext());
  assert.equal(result.evidence.kind, 'service-startup-proof');
  assert.equal(result.evidence.applicationEvidenceFingerprint, hash(16));
  assert.equal(result.evidence.processEpochFingerprint, hash(17));
  assert.equal(result.writes, 0);
  assert.equal(rig.witnessState.observe, 1);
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
  assert.equal(start.evidence.processEpochFingerprint, hash(17));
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

test('ambiguous native results fail closed and never issue a second CAS', async () => {
  const rig = makeRig({ link: true });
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
