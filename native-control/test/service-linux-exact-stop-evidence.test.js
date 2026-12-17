import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  buildServiceManifest, buildServicePlatformState, buildServiceResourceProof, buildServiceStatusReceipt,
} from '../../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes, canonicalJsonHash } from '../../shared/strict-json.js';
import {
  EXACT_STOP_SCOPE, exactStopRunningManager, validateExactStopPreparation, verifyExactStopEvidence,
  validateDwaitExactStopPreparation, verifyDwaitExactStopEvidence,
} from '../scripts/linux-first-install-exact-stop-evidence.mjs';

// Controlled offline evidence only. No guest, processes, service actions,
// sockets, wall clocks, credentials or signal APIs are used in this test file.
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const bytes = (value) => canonicalJsonBytes(value, { maxDepth: 32, maxNodes: 10_000 });
const line = (value) => Buffer.concat([bytes(value), Buffer.from('\n')]);
const ns = (seconds) => String(BigInt(seconds) * 1_000_000_000n);
const invalid = (error) => error?.code === 'EXACT_STOP_EVIDENCE_INVALID' && error.message === error.code && !Object.hasOwn(error, 'cause');

function fixture(dwait = false, overrides = {}) {
  const identity = dwait ? {
    invocationId: '9d655aa08cfd45f393e5ae3b7a0bbb33', pid: 27131, startTicks: '14881821',
    owner: { uid: 997, gid: 988, groups: [988] }, ...overrides,
  } : { invocationId: 'e'.repeat(32), pid: 42001, startTicks: '123456', owner: { uid: 1003, gid: 1003, groups: [1003] }, ...overrides };
  const trusted = { commitmentSha256: dwait ? hash('dwait candidate') : '3'.repeat(64),
    helperSha256: dwait ? hash('dwait helper') : '6'.repeat(64), originalCollectorSha256: '4'.repeat(64),
    managementCollectorSha256: '7'.repeat(64), daemonCollectorSha256: '8'.repeat(64) };
  const serviceKey = `g004-${'a'.repeat(64)}`;
  const roles = Object.fromEntries(Object.entries({ system: 0, management: 1000, bot: 1001, recovery: 1002, daemon: identity.owner.uid })
    .map(([key, uid]) => [key, { kind: 'uid', value: `uid:${uid}` }]));
  const configuration = { runtimePath: `${EXACT_STOP_SCOPE.generationRoot}/controller/runtime/bin/bun`, workingDirectory: '/var/lib/gjc-first-install/work',
    homeDirectory: '/var/lib/gjc-first-install/home', logDirectory: '/var/log/gjc-first-install/daemon' };
  const resource = buildServiceResourceProof({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', operation: 'install',
    serviceGeneration: 1, applicationManifestFingerprint: 'd'.repeat(64), shawlManifestFingerprint: null,
    configurationFingerprint: canonicalJsonHash(configuration), rolesFingerprint: canonicalJsonHash(roles),
    transactionId: 'txn-g004', transactionNonce: 'a'.repeat(32), predecessorResourceProof: null, platformResourceFingerprint: '1'.repeat(64),
    platformState: buildServicePlatformState('linux', 'final') });
  const manifest = buildServiceManifest({ serviceKey, component: 'daemon', platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    applicationManifestFingerprint: resource.applicationManifestFingerprint, shawlManifestFingerprint: null, predecessorManifestFingerprint: null,
    configuration, configurationFingerprint: resource.configurationFingerprint, roles, rolesFingerprint: resource.rolesFingerprint,
    resourceProof: resource.resourceProof, platformState: buildServicePlatformState('linux', 'final') });
  const original = { serviceKey, serviceGeneration: 1, manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: resource.applicationManifestFingerprint, bootId: '01234567-89ab-cdef-0123-456789abcdef',
    ...identity,
    executable: { path: configuration.runtimePath, device: '1', inode: '30', sha256: 'f'.repeat(64) },
    cgroup: `/system.slice/gjc-remote-daemon@${serviceKey}.service`, networkNamespace: { device: '4', inode: '100' },
    pidNamespace: { device: '4', inode: '101' }, mountNamespace: { device: '4', inode: '102' }, trialSocketInode: '123456789' };
  const status = (service) => ({ status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({
    component: 'daemon', serviceKey, platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    manifestFingerprint: manifest.manifestFingerprint, resourceProof: resource.resourceProof, transactionFingerprint: null,
    ownership: 'owned', service, activation: 'enabled', tree: 'unknown', startupEvidence: 'unavailable', connectivityObservation: 'unknown',
    providerHealth: 'unknown', workspaceHealth: 'unknown', supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: 1,
  }) });
  const manager = exactStopRunningManager(original);
  const directories = ['/', '/etc', '/etc/systemd', '/etc/systemd/system',
    `/etc/systemd/system/gjc-remote-daemon@${serviceKey}.service.d`, '/etc/systemd/system/multi-user.target.wants'].sort();
  const policy = {
    template: { path: manager.FragmentPath, device: '1', inode: '10', sha256: '2'.repeat(64), uid: 0, mode: 0o644, accessAcl: null },
    dropIn: { path: manager.DropInPaths, device: '1', inode: '11', sha256: '2'.repeat(64), uid: 0, mode: 0o644, accessAcl: null },
    enablement: { path: `/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@${serviceKey}.service`, device: '1', inode: '12',
      target: manager.FragmentPath, uid: 0, mode: 0o777 },
    directories: directories.map((path, index) => ({ path, device: '1', inode: String(index + 40), uid: 0, mode: 0o755, accessAcl: null, defaultAcl: null })),
  };
  const evidence = { schema: 'exact-stop-original/v1', commitmentSha256: trusted.commitmentSha256, collectorSha256: trusted.originalCollectorSha256,
    observedAtBootNs: ns(99), installerRetiredAtBootNs: ns(98), installerRetirementSha256: '5'.repeat(64), original,
    runningStatus: status('running'), statusExitCode: 0, statusCallerUid: 1000, manifest, resource, policy, manager };
  const permit = { schema: 'exact-stop/v1', guest: dwait ? 'gjc-issue240-dwait' : EXACT_STOP_SCOPE.guest, generationRoot: EXACT_STOP_SCOPE.generationRoot,
    commitmentSha256: trusted.commitmentSha256, helperSha256: trusted.helperSha256, originalEvidenceSha256: null,
    issuedAtBootNs: ns(100), expiresAtBootNs: ns(130), original };
  const dispatch = { schema: 'exact-stop-dispatch/v1', commitmentSha256: trusted.commitmentSha256, permitSha256: null,
    consumed: true, attempt: 1, consumedAtBootNs: ns(101), actor: { bootId: original.bootId, pid: 42002, startTicks: '123999', owner: original.owner } };
  const admin = { schema: 'exact-stop-admin/v1', scope: 'ADMIN', outcome: 'delivered', code: 'ORIGINAL_SIGTERM_DELIVERED', permitSha256: null,
    dispatchSha256: null, permitConsumed: true, signalAttempts: 1, dispatchAtBootNs: ns(102), completedAtBootNs: '102050000000',
    before: 'matched', after: 'alive', pidfdClosed: true, managerReaderRetired: true, storeWrites: 0, policyWrites: 0, stoppedAccepted: false };
  const proof = Object.fromEntries(['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof', 'applicationManifestFingerprint']
    .map((key) => [key, original[key]]));
  const samples = [{ atBootNs: '101990000000', proof: structuredClone(proof), policy: structuredClone(policy), manager: structuredClone(manager),
    originalExited: false, exitEvidence: 'not-exited', cgroupPids: [original.pid], descendants: [], trialSocketRetired: false, retiredSocketInode: null }];
  for (let second = 0; second <= 31; second += 1) {
    samples.push({ atBootNs: ns(103 + second), proof: structuredClone(proof), policy: structuredClone(policy),
      manager: { ...manager, ActiveState: 'inactive', SubState: 'dead', MainPID: '0', ControlGroup: '', ExecMainCode: '1', ExecMainStatus: '0',
        ExecMainPID: String(original.pid), UID: '[not set]' },
      originalExited: true, exitEvidence: 'original-pidfd-readable', cgroupPids: [], descendants: [], trialSocketRetired: true,
      retiredSocketInode: original.trialSocketInode });
  }
  const observation = { schema: 'exact-stop-observation/v1', commitmentSha256: trusted.commitmentSha256, permitSha256: null, bootId: original.bootId,
    actors: { management: { uid: 1000, codeSha256: trusted.managementCollectorSha256, capabilities: 'none', tracing: false },
      daemon: { uid: original.owner.uid, codeSha256: trusted.daemonCollectorSha256, capabilities: 'none', tracing: false } },
    coverage: { source: 'manager-and-cgroup-events', fromBootNs: '101900000000', toBootNs: ns(134), lostEvents: 0,
      originalPidfdHeld: true, invocationIds: [original.invocationId], replacementObserved: false, pendingRestartObserved: false }, samples,
    stoppedStatus: { exitCode: 0, callerUid: 1000, startedAtBootNs: '133100000000', endedAtBootNs: '133200000000',
      beforeSample: 31, afterSample: 32, stdoutSha256: null } };
  return { trusted, original, evidence, permit, dispatch, admin, observation, stopped: status('stopped'),
    inputs() {
      const originalBytes = bytes(this.evidence);
      this.permit.originalEvidenceSha256 = hash(originalBytes);
      const permitBytes = bytes(this.permit);
      this.dispatch.permitSha256 = hash(permitBytes);
      const dispatchBytes = bytes(this.dispatch);
      this.admin.permitSha256 = hash(permitBytes); this.admin.dispatchSha256 = hash(dispatchBytes);
      this.observation.permitSha256 = hash(permitBytes);
      const stoppedStdout = line(this.stopped);
      this.observation.stoppedStatus.stdoutSha256 = hash(stoppedStdout);
      return { permitBytes, originalBytes, dispatchBytes, adminBytes: line(this.admin), observationBytes: bytes(this.observation), stoppedStdout };
    },
  };
}

function preparation({ permitBytes, originalBytes, dispatchBytes }) {
  return { permitBytes, originalBytes, dispatchBytes };
}

function denseObservation(count, tamper = false) {
  const value = fixture();
  const input = value.inputs();
  const { samples, stoppedStatus } = value.observation;
  // Subdivide the first 30 seconds. Retain the original final bracket.
  const dense = Array.from({ length: count - 3 }, (_, index) => ({
    ...samples[1], atBootNs: String(103_000_000_000n + 30_000_000_000n * BigInt(index) / BigInt(count - 3)),
  }));
  if (tamper) dense[50].manager = { ...dense[50].manager, NRestarts: '1' };
  value.observation.samples = [samples[0], ...dense, ...samples.slice(-2)];
  stoppedStatus.beforeSample = count - 2;
  stoppedStatus.afterSample = count - 1;
  input.observationBytes = canonicalJsonBytes(value.observation, { maxDepth: 32, maxNodes: 50_000 });
  assert.ok(input.observationBytes.length < 1024 * 1024);
  return { input, trusted: value.trusted };
}

test('dense stop observations validate every sample without relaxing the observation cap', () => {
  for (const count of [106, 344]) {
    const { input, trusted } = denseObservation(count);
    assert.equal(verifyExactStopEvidence(input, trusted).observedQuiescenceNs, ns(31));
  }
  // 35 fixed nodes plus 116 per sample: 344 fits, 345 exceeds 40,000.
  for (const { input, trusted } of [denseObservation(106, true), denseObservation(345)]) {
    assert.throws(() => verifyExactStopEvidence(input, trusted), invalid);
  }
});

function refuseDwait(value) {
  const input = value.inputs();
  assert.throws(() => validateDwaitExactStopPreparation(preparation(input), value.trusted, ns(102)), invalid);
  assert.throws(() => verifyDwaitExactStopEvidence(input, value.trusted), invalid);
}

test('dwait is an explicit offline join, not a profile selected by the permit', () => {
  const value = fixture(true);
  const input = value.inputs();
  assert.deepEqual(validateDwaitExactStopPreparation(preparation(input), value.trusted, ns(102)),
    { scope: 'offline-validation', consistent: true, dispatchPerformed: false });
  assert.deepEqual(verifyDwaitExactStopEvidence(input, value.trusted), {
    scope: 'offline-validation', consistent: true, dispatchPerformed: false, reportedSignalAttempts: 1,
    evidenceIndicates: 'original-exited-and-owned-stopped', observedQuiescenceNs: ns(31),
    guest: 'gjc-issue240-dwait', generationRoot: '/opt/gjc-first-install/g003-first-install-v1', serviceGeneration: 1,
  });
  assert.throws(() => validateExactStopPreparation(preparation(input), value.trusted, ns(102)), invalid);
  assert.throws(() => verifyExactStopEvidence(input, value.trusted), invalid);
  refuseDwait(fixture());
  value.permit.guest = EXACT_STOP_SCOPE.guest;
  assert.throws(() => verifyExactStopEvidence({ ...input, permitBytes: bytes(value.permit) }, value.trusted), invalid);
  refuseDwait(value);
  const firstInstall = fixture();
  // Recompute every dependent digest after relabeling the guest. Neither
  // independent first-install pin can authorize the old observation.
  const rebound = value.inputs();
  for (const key of ['commitmentSha256', 'helperSha256']) {
    const pins = { ...value.trusted, [key]: firstInstall.trusted[key] };
    assert.throws(() => validateExactStopPreparation(preparation(rebound), pins, ns(102)), invalid);
    assert.throws(() => verifyExactStopEvidence(rebound, pins), invalid);
  }
  firstInstall.permit.guest = 'gjc-issue240-dwait';
  refuseDwait(firstInstall);
});

for (const [name, overrides] of [
  ['PID', { pid: 27132 }],
  ['start ticks', { startTicks: '14881822' }],
  ['invocation', { invocationId: 'e'.repeat(32) }],
  ['UID', { owner: { uid: 998, gid: 988, groups: [988] } }],
  ['GID', { owner: { uid: 997, gid: 989, groups: [988] } }],
  ['missing group', { owner: { uid: 997, gid: 988, groups: [] } }],
  ['extra group', { owner: { uid: 997, gid: 988, groups: [988, 989] } }],
]) {
  test(`dwait refuses internally consistent original drift: ${name}`, () => {
    refuseDwait(fixture(true, overrides));
  });
}

test('dwait running manager must retain its exact original shape in preparation and sample zero', () => {
  const value = fixture(true);
  value.evidence.manager.ExecMainPID = '27131';
  refuseDwait(value);
  delete value.evidence.manager.ExecMainPID;
  value.observation.samples[0].manager.ExecMainPID = '27131';
  assert.throws(() => verifyDwaitExactStopEvidence(value.inputs(), value.trusted), invalid);
});

for (const [name, mutate] of [
  ['former first-install shape', (manager, original) => {
    delete manager.ExecMainPID;
    manager.UID = String(original.owner.uid);
    manager.InvocationID = '';
  }],
  ['missing previous PID', (manager) => { delete manager.ExecMainPID; }],
  ['changed previous PID', (manager, original) => { manager.ExecMainPID = String(original.pid + 1); }],
  ['numeric previous PID', (manager, original) => { manager.ExecMainPID = original.pid; }],
  ['numeric UID', (manager, original) => { manager.UID = String(original.owner.uid); }],
  ['empty UID', (manager) => { manager.UID = ''; }],
  ['missing invocation', (manager) => { delete manager.InvocationID; }],
  ['empty invocation', (manager) => { manager.InvocationID = ''; }],
  ['new invocation', (manager) => { manager.InvocationID = 'f'.repeat(32); }],
  ['retained cgroup', (manager, original) => { manager.ControlGroup = original.cgroup; }],
  ['nonzero main PID', (manager, original) => { manager.MainPID = String(original.pid); }],
  ['active state', (manager) => { manager.ActiveState = 'active'; }],
  ['running substate', (manager) => { manager.SubState = 'running'; }],
  ['never-started exit code', (manager) => { manager.ExecMainCode = '0'; }],
  ['extra property', (manager) => { manager.profile = 'dwait'; }],
]) {
  test(`both scopes refuse stopped manager drift: ${name}`, () => {
    for (const [dwait, verify] of [[false, verifyExactStopEvidence], [true, verifyDwaitExactStopEvidence]]) {
      const value = fixture(dwait);
      mutate(value.observation.samples.at(-1).manager, value.original);
      assert.throws(() => verify(value.inputs(), value.trusted), invalid);
    }
  });
}

test('offline joins preserve conservative Linux schema and report no action performed by parser', () => {
  const value = fixture();
  assert.deepEqual(verifyExactStopEvidence(value.inputs(), value.trusted), {
    scope: 'offline-validation', consistent: true, dispatchPerformed: false, reportedSignalAttempts: 1,
    evidenceIndicates: 'original-exited-and-owned-stopped', observedQuiescenceNs: ns(31),
    guest: EXACT_STOP_SCOPE.guest, generationRoot: EXACT_STOP_SCOPE.generationRoot, serviceGeneration: 1,
  });
});

test('preparation validates bytes only, never creates a permit or executes its PID', () => {
  const value = fixture();
  const { permitBytes, originalBytes, dispatchBytes } = value.inputs();
  assert.deepEqual(validateExactStopPreparation({ permitBytes, originalBytes, dispatchBytes }, value.trusted, ns(102)),
    { scope: 'offline-validation', consistent: true, dispatchPerformed: false });
});

for (const [name, mutate] of [
  ['unapproved guest', (value) => { value.permit.guest = 'other-guest'; }],
  ['other generation root', (value) => { value.permit.generationRoot = '/tmp/untrusted'; }],
  ['other executable in generation', (value) => { value.permit.original.executable.path = `${EXACT_STOP_SCOPE.generationRoot}/runtime/bun`; }],
  ['self-declared trust', (value) => { value.trusted.commitmentSha256 = '0'.repeat(64); }],
  ['unconsumed permit', (value) => { value.dispatch.consumed = false; }],
  ['second launch', (value) => { value.dispatch.attempt = 2; }],
  ['actor is target', (value) => { value.dispatch.actor.pid = value.original.pid; }],
  ['root management status', (value) => { value.evidence.statusCallerUid = 0; }],
  ['installer not retired', (value) => { value.evidence.installerRetiredAtBootNs = ns(110); }],
  ['permit predates running', (value) => { value.evidence.observedAtBootNs = ns(101); }],
  ['expired action', (value) => { value.admin.dispatchAtBootNs = ns(131); }],
  ['wrong service generation', (value) => { value.original.serviceGeneration = 2; }],
  ['force restart policy', (value) => { value.evidence.manager.RestartForceExitStatus = 'SIGTERM'; }],
  ['extra signal', (value) => { value.admin.signalAttempts = 2; }],
  ['ESRCH is not stopped success', (value) => { value.admin.outcome = 'esrch'; value.admin.code = 'ORIGINAL_EXITED_AT_SEND'; }],
  ['delivery failed', (value) => { value.admin.outcome = 'failed'; }],
  ['descriptor retirement unknown', (value) => { value.admin.pidfdClosed = false; }],
  ['reader timeout', (value) => { value.admin.managerReaderRetired = false; }],
  ['admin claims stopped itself', (value) => { value.admin.stoppedAccepted = true; }],
  ['new invocation monitor', (value) => { value.observation.coverage.invocationIds.push('0'.repeat(32)); }],
  ['replacement before/after signal', (value) => { value.observation.coverage.replacementObserved = true; }],
  ['pending restart', (value) => { value.observation.coverage.pendingRestartObserved = true; }],
  ['lost monitor evidence', (value) => { value.observation.coverage.lostEvents = 1; }],
  ['poll-only coverage', (value) => { value.observation.coverage.source = 'polling-only'; }],
  ['numeric PID disappearance only', (value) => { value.observation.samples[1].exitEvidence = 'pid-missing'; }],
  ['original pidfd not retained', (value) => { value.observation.coverage.originalPidfdHeld = false; }],
  ['wrong observed boot', (value) => { value.observation.bootId = 'ffffffff-ffff-ffff-ffff-ffffffffffff'; }],
  ['privileged collector', (value) => { value.observation.actors.daemon.uid = 0; }],
  ['tracing collector', (value) => { value.observation.actors.daemon.tracing = true; }],
  ['wrong collector code', (value) => { value.observation.actors.daemon.codeSha256 = value.trusted.helperSha256; }],
  ['generation drift after stop', (value) => { value.observation.samples[1].proof.serviceGeneration = 2; }],
  ['same bytes different policy inode', (value) => { value.observation.samples[1].policy.dropIn.inode = '999'; }],
  ['nonroot-writable policy', (value) => { value.observation.samples[1].policy.template.mode = 0o664; }],
  ['default parent ACL', (value) => { value.observation.samples[1].policy.directories[0].defaultAcl = 'nonroot-write'; }],
  ['surviving child', (value) => { value.observation.samples[1].descendants.push(42003); }],
  ['replacement in cgroup', (value) => { value.observation.samples[1].cgroupPids.push(42003); }],
  ['trial socket remains', (value) => { value.observation.samples[1].trialSocketRetired = false; }],
  ['wrong retired socket', (value) => { value.observation.samples[1].retiredSocketInode = '999'; }],
  ['failed daemon exit', (value) => { value.observation.samples[1].manager.ExecMainStatus = '1'; }],
  ['daemon ended by signal', (value) => { value.observation.samples[1].manager.ExecMainCode = '2'; }],
  ['manager failure', (value) => { value.observation.samples[1].manager.Result = 'exit-code'; }],
  ['restart occurred', (value) => { value.observation.samples[1].manager.NRestarts = '1'; }],
  ['restart only in an intermediate sample', (value) => { value.observation.samples[16].manager.NRestarts = '1'; }],
  ['late snapshot misses restart interval', (value) => { value.observation.samples[2].atBootNs = '104000000001'; }],
  ['stopped status too early', (value) => { value.observation.stoppedStatus.beforeSample = 30; }],
  ['status not bracketed', (value) => { value.observation.stoppedStatus.endedAtBootNs = ns(135); }],
  ['stopped status under root', (value) => { value.observation.stoppedStatus.callerUid = 0; }],
  ['nonzero status writes', (value) => { value.stopped.writes = 1; }],
  ['invented public application fingerprint', (value) => { value.stopped.receipt.applicationManifestFingerprint = value.original.applicationManifestFingerprint; }],
  ['invented public live invocation', (value) => { value.stopped.receipt.invocationId = value.original.invocationId; }],
]) {
  test(`bounded evidence refuses ${name} without any action API`, () => {
    const value = fixture(); mutate(value);
    assert.throws(() => verifyExactStopEvidence(value.inputs(), value.trusted), invalid);
    const dwait = fixture(true); mutate(dwait);
    assert.throws(() => verifyDwaitExactStopEvidence(dwait.inputs(), dwait.trusted), invalid);
  });
}

test('first install binds stopped samples to an independently supplied original PID and invocation', () => {
  const value = fixture(false, { pid: 53007, invocationId: 'b'.repeat(32) });
  assert.equal(verifyExactStopEvidence(value.inputs(), value.trusted).consistent, true);
  value.observation.samples[16].manager.ExecMainPID = '27131';
  assert.throws(() => verifyExactStopEvidence(value.inputs(), value.trusted), invalid);
});

test('exit later than 35 seconds or quiescence shorter than 30 seconds cannot pass', () => {
  const late = fixture();
  for (const sample of late.observation.samples.slice(1)) sample.atBootNs = String(BigInt(sample.atBootNs) + 35_000_000_000n);
  late.observation.coverage.toBootNs = ns(169);
  assert.throws(() => verifyExactStopEvidence(late.inputs(), late.trusted), invalid);
  const short = fixture();
  short.observation.samples.splice(30);
  short.observation.coverage.toBootNs = short.observation.samples.at(-1).atBootNs;
  short.observation.stoppedStatus.beforeSample = 28; short.observation.stoppedStatus.afterSample = 29;
  assert.throws(() => verifyExactStopEvidence(short.inputs(), short.trusted), invalid);
});

test('canonical bytes, exact shape and externally supplied digests are mandatory', () => {
  const value = fixture();
  for (const change of [
    (input) => { input.permitBytes = Buffer.from('{}\n'); },
    (input) => { input.permitBytes = Buffer.from('{"schema":"exact-stop/v1","schema":"exact-stop/v1"}'); },
    (input) => { input.adminBytes = input.adminBytes.subarray(0, -1); },
    (input) => { input.stoppedStdout = Buffer.concat([input.stoppedStdout, Buffer.from('\n')]); },
    (input) => { input.observationBytes = Buffer.alloc(1024 * 1024 + 1); },
    (input) => { input.pid = 42001; },
  ]) {
    const input = value.inputs(); change(input);
    assert.throws(() => verifyExactStopEvidence(input, value.trusted), invalid);
  }
});

test('accessors and proxy inputs are refused without evaluating caller hooks', () => {
  const value = fixture();
  const input = value.inputs(); let touched = 0;
  Object.defineProperty(input, 'permitBytes', { enumerable: true, get() { touched += 1; throw new Error('must not evaluate'); } });
  assert.throws(() => verifyExactStopEvidence(input, value.trusted), invalid);
  assert.equal(touched, 0);
  const proxy = new Proxy(value.inputs(), { ownKeys() { touched += 1; throw new Error('must not enumerate'); } });
  assert.throws(() => verifyExactStopEvidence(proxy, value.trusted), invalid);
  assert.equal(touched, 0);
});
