// Private, parsing-only G004 verifier. It has no process/WSL/service dispatch,
// filesystem writes, privilege selector, clock or process-control dependency.
// `trusted` digests MUST come from the independent OS provisioner's admission,
// never from the documents being checked. Byte consistency does not authenticate
// a collector, provision privileged execution, or itself demonstrate an effect.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import {
  validateServiceKey, validateServiceManifest, validateServiceResourceProof, validateServiceStatusReceipt,
} from '../../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes, parseStrictJsonBytes } from '../../shared/strict-json.js';

export const EXACT_STOP_SCOPE = Object.freeze({
  schema: 'exact-stop/v1', guest: 'gjc-issue240-first-install',
  generationRoot: '/opt/gjc-first-install/g003-first-install-v1',
  helperPath: '/opt/gjc-first-install/g003-first-install-v1/controller/native-control/scripts/linux-first-install-exact-stop.py',
  permitPath: '/etc/gjc-first-install/g003-first-install-v1/exact-stop.json',
  originalPath: '/etc/gjc-first-install/g003-first-install-v1/exact-stop-original.json',
  dispatchPath: '/etc/gjc-first-install/g003-first-install-v1/exact-stop-dispatch.json',
});
// Selected only by the dwait entrypoints. Paths describe the provisioned
// layout; the byte-only verifier never opens them or authenticates their origin.
const DWAIT_SCOPE = Object.freeze({
  schema: EXACT_STOP_SCOPE.schema, guest: 'gjc-issue240-dwait',
  generationRoot: EXACT_STOP_SCOPE.generationRoot,
  helperPath: '/opt/gjc-stopped-dwait-v1/admin/linux-first-install-exact-stop.py',
  permitPath: '/etc/gjc-stop-dwait-v1/exact-stop.json',
  originalPath: '/etc/gjc-stop-dwait-v1/exact-stop-original.json',
  dispatchPath: '/etc/gjc-stop-dwait-v1/exact-stop-dispatch.json',
});
const LIMITS = Object.freeze({ maxBytes: 1024 * 1024, maxDepth: 32, maxNodes: 10_000 });
const MAX_AGE = 30_000_000_000n;
const EXIT_BOUND = 35_000_000_000n;
const QUIET_BOUND = 30_000_000_000n;
const RESTART_INTERVAL = 10_000_000_000n;
const SAMPLE_GAP = 1_000_000_000n;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const same = (left, right) => canonicalJsonBytes(left, LIMITS).equals(canonicalJsonBytes(right, LIMITS));

function fail() {
  throw Object.assign(new Error('EXACT_STOP_EVIDENCE_INVALID'), { code: 'EXACT_STOP_EVIDENCE_INVALID' });
}
function require(value) { if (!value) fail(); }
function exact(value, keys) {
  require(value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor?.enumerable && Object.hasOwn(descriptor, 'value');
    }));
  return value;
}
function digest(value) { require(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)); return value; }
function integer(value, min = 0, max = 0x7fffffff) {
  require(Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max);
  return value;
}
function decimal(value) {
  require(typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value));
  return BigInt(value);
}
function parse(bytes, line = false) {
  require(!types.isProxy(bytes) && (Buffer.isBuffer(bytes) || bytes instanceof Uint8Array) &&
    bytes.byteLength > 0 && bytes.byteLength <= LIMITS.maxBytes + (line ? 1 : 0));
  const input = Buffer.from(bytes);
  if (line) require(input.at(-1) === 0x0a);
  const body = line ? input.subarray(0, -1) : input;
  const value = parseStrictJsonBytes(body, LIMITS);
  require(canonicalJsonBytes(value, LIMITS).equals(body));
  return value;
}
function file(value, policy = false) {
  exact(value, ['path', 'device', 'inode', 'sha256', ...(policy ? ['uid', 'mode', 'accessAcl'] : [])]);
  require(typeof value.path === 'string' && value.path.startsWith('/') &&
    value.path.slice(1).split('/').every((part) => part !== '' && part !== '.' && part !== '..'));
  decimal(value.device); require(decimal(value.inode) > 0n); digest(value.sha256);
  if (policy) require(value.uid === 0 && value.mode === 0o644 && value.accessAcl === null);
}
function namespace(value) {
  exact(value, ['device', 'inode']); decimal(value.device); require(decimal(value.inode) > 0n);
}
function owner(value) {
  exact(value, ['uid', 'gid', 'groups']); integer(value.uid, 1, 0xfffffffe); integer(value.gid, 1, 0xfffffffe);
  require(Array.isArray(value.groups) && value.groups.length <= 256);
  let last = -1;
  for (const group of value.groups) { integer(group, 0, 0xfffffffe); require(group > last); last = group; }
}
function original(value) {
  exact(value, ['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof',
    'applicationManifestFingerprint', 'bootId', 'invocationId', 'pid', 'startTicks', 'owner',
    'executable', 'cgroup', 'networkNamespace', 'pidNamespace', 'mountNamespace', 'trialSocketInode']);
  validateServiceKey(value.serviceKey, 'daemon'); require(value.serviceGeneration === 1);
  for (const key of ['manifestFingerprint', 'resourceProof', 'applicationManifestFingerprint']) digest(value[key]);
  require(typeof value.bootId === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value.bootId));
  require(typeof value.invocationId === 'string' && /^[0-9a-f]{32}$/.test(value.invocationId));
  integer(value.pid, 1); require(decimal(value.startTicks) > 0n && decimal(value.trialSocketInode) > 0n);
  owner(value.owner); file(value.executable);
  require(value.executable.path === `${EXACT_STOP_SCOPE.generationRoot}/controller/runtime/bin/bun`);
  for (const key of ['networkNamespace', 'pidNamespace', 'mountNamespace']) namespace(value[key]);
  require(value.cgroup === `/system.slice/gjc-remote-daemon@${value.serviceKey}.service`);
}
export function exactStopRunningManager(value) {
  original(value);
  const unit = `gjc-remote-daemon@${value.serviceKey}.service`;
  return {
    LoadState: 'loaded', UnitFileState: 'enabled', Type: 'simple', User: 'gjc-daemon', UID: String(value.owner.uid),
    ActiveState: 'active', SubState: 'running', InvocationID: value.invocationId, MainPID: String(value.pid), ControlPID: '0',
    ControlGroup: value.cgroup, Restart: 'on-failure', RestartUSec: '10s', RestartForceExitStatus: '',
    RestartPreventExitStatus: '', SuccessExitStatus: '', NeedDaemonReload: 'no', Job: '', NRestarts: '0', Result: 'success',
    ExecMainCode: '0', ExecMainStatus: '0', FragmentPath: '/etc/systemd/system/gjc-remote-daemon@.service',
    DropInPaths: `/etc/systemd/system/${unit}.d/50-gjc-release.conf`, KillSignal: '15', KillMode: 'control-group', TimeoutStopUSec: '35s',
  };
}
function policy(value, target) {
  exact(value, ['template', 'dropIn', 'enablement', 'directories']);
  file(value.template, true); file(value.dropIn, true);
  const manager = exactStopRunningManager(target);
  require(value.template.path === manager.FragmentPath && value.dropIn.path === manager.DropInPaths);
  const link = exact(value.enablement, ['path', 'device', 'inode', 'target', 'uid', 'mode']);
  decimal(link.device); require(decimal(link.inode) > 0n);
  require(link.path === `/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@${target.serviceKey}.service` &&
    link.target === manager.FragmentPath && link.uid === 0 && link.mode === 0o777);
  const directories = ['/', '/etc', '/etc/systemd', '/etc/systemd/system',
    `/etc/systemd/system/gjc-remote-daemon@${target.serviceKey}.service.d`,
    '/etc/systemd/system/multi-user.target.wants'].sort();
  require(Array.isArray(value.directories) && value.directories.length === directories.length);
  value.directories.forEach((item, index) => {
    exact(item, ['path', 'device', 'inode', 'uid', 'mode', 'accessAcl', 'defaultAcl']);
    decimal(item.device); require(decimal(item.inode) > 0n);
    require(item.path === directories[index] && item.uid === 0 && item.mode === 0o755 &&
      item.accessAcl === null && item.defaultAcl === null);
  });
}
function publicStatus(value, target, expected) {
  exact(value, ['status', 'operation', 'writes', 'receipt']);
  require(value.status === 'ok' && value.operation === 'status' && value.writes === 0);
  validateServiceStatusReceipt(value.receipt);
  const receipt = value.receipt;
  require(receipt.component === 'daemon' && receipt.platform === 'linux' && receipt.architecture === 'x64' &&
    receipt.ownership === 'owned' && receipt.service === expected && receipt.activation === 'enabled' &&
    receipt.recovery === 'clean' && receipt.tree === 'unknown');
  for (const key of ['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof']) require(receipt[key] === target[key]);
  // Application F, invocation and live process facts do NOT become public wire fields.
}
function proof(value, target) {
  const keys = ['serviceKey', 'serviceGeneration', 'manifestFingerprint', 'resourceProof', 'applicationManifestFingerprint'];
  exact(value, keys);
  for (const key of keys) require(value[key] === target[key]);
}
function documents(inputs, trusted, at, scope) {
  exact(trusted, ['commitmentSha256', 'helperSha256', 'originalCollectorSha256', 'managementCollectorSha256', 'daemonCollectorSha256']);
  for (const value of Object.values(trusted)) digest(value);
  require(trusted.helperSha256 !== trusted.originalCollectorSha256 && trusted.helperSha256 !== trusted.daemonCollectorSha256 &&
    trusted.helperSha256 !== trusted.managementCollectorSha256);
  const permit = parse(inputs.permitBytes);
  exact(permit, ['schema', 'guest', 'generationRoot', 'commitmentSha256', 'helperSha256', 'originalEvidenceSha256',
    'issuedAtBootNs', 'expiresAtBootNs', 'original']);
  require(permit.schema === scope.schema && permit.guest === scope.guest &&
    permit.generationRoot === scope.generationRoot && permit.commitmentSha256 === trusted.commitmentSha256 &&
    permit.helperSha256 === trusted.helperSha256);
  original(permit.original); digest(permit.originalEvidenceSha256);
  const target = permit.original;
  if (scope === DWAIT_SCOPE) {
    require(target.pid === 27131 && target.startTicks === '14881821' &&
      target.invocationId === '9d655aa08cfd45f393e5ae3b7a0bbb33' &&
      same(target.owner, { uid: 997, gid: 988, groups: [988] }));
  }
  const issued = decimal(permit.issuedAtBootNs), expires = decimal(permit.expiresAtBootNs);
  require(expires > issued && expires - issued <= MAX_AGE && at >= issued && at <= expires);
  require(hash(inputs.originalBytes) === permit.originalEvidenceSha256);
  const evidence = parse(inputs.originalBytes);
  exact(evidence, ['schema', 'commitmentSha256', 'collectorSha256', 'observedAtBootNs', 'installerRetiredAtBootNs',
    'installerRetirementSha256', 'original', 'runningStatus', 'statusExitCode', 'statusCallerUid', 'manifest', 'resource', 'policy', 'manager']);
  require(evidence.schema === 'exact-stop-original/v1' && evidence.commitmentSha256 === trusted.commitmentSha256 &&
    evidence.collectorSha256 === trusted.originalCollectorSha256 && same(evidence.original, permit.original));
  digest(evidence.installerRetirementSha256);
  const retired = decimal(evidence.installerRetiredAtBootNs), observed = decimal(evidence.observedAtBootNs);
  require(retired < observed && observed <= issued && at - observed <= MAX_AGE);
  validateServiceManifest(evidence.manifest); validateServiceResourceProof(evidence.resource);
  for (const record of [evidence.manifest, evidence.resource]) {
    require(record.component === 'daemon' && record.platform === 'linux' && record.architecture === 'x64' && record.platformState.phase === 'final');
    for (const key of ['serviceKey', 'serviceGeneration', 'resourceProof', 'applicationManifestFingerprint']) require(record[key] === target[key]);
  }
  require(evidence.manifest.manifestFingerprint === target.manifestFingerprint && evidence.resource.operation === 'install' &&
    evidence.manifest.configuration.runtimePath === target.executable.path &&
    evidence.resource.rolesFingerprint === evidence.manifest.rolesFingerprint &&
    evidence.resource.configurationFingerprint === evidence.manifest.configurationFingerprint &&
    evidence.manifest.roles.daemon.value === `uid:${target.owner.uid}`);
  const managementUid = Number(evidence.manifest.roles.management.value.slice(4));
  integer(managementUid, 1, 0xfffffffe);
  require(evidence.statusExitCode === 0 && evidence.statusCallerUid === managementUid);
  publicStatus(evidence.runningStatus, target, 'running'); policy(evidence.policy, target);
  require(same(evidence.manager, exactStopRunningManager(target)));
  const dispatch = parse(inputs.dispatchBytes);
  exact(dispatch, ['schema', 'commitmentSha256', 'permitSha256', 'consumed', 'attempt', 'consumedAtBootNs', 'actor']);
  require(dispatch.schema === 'exact-stop-dispatch/v1' && dispatch.commitmentSha256 === trusted.commitmentSha256 &&
    dispatch.permitSha256 === hash(inputs.permitBytes) && dispatch.consumed === true && dispatch.attempt === 1 &&
    decimal(dispatch.consumedAtBootNs) >= issued && decimal(dispatch.consumedAtBootNs) <= at);
  const actor = exact(dispatch.actor, ['bootId', 'pid', 'startTicks', 'owner']);
  integer(actor.pid, 1); require(decimal(actor.startTicks) > 0n); owner(actor.owner);
  require(actor.bootId === target.bootId && actor.pid !== target.pid && same(actor.owner, target.owner));
  return { permit, evidence, dispatch, managementUid };
}

/** Validate original/permit/consumption bytes only; never admits a live action. */
export function validateExactStopPreparation(inputs, trusted, atBootNs) {
  return preparation(inputs, trusted, atBootNs, EXACT_STOP_SCOPE);
}
export function validateDwaitExactStopPreparation(inputs, trusted, atBootNs) {
  return preparation(inputs, trusted, atBootNs, DWAIT_SCOPE);
}
function preparation(inputs, trusted, atBootNs, scope) {
  try {
    exact(inputs, ['permitBytes', 'originalBytes', 'dispatchBytes']);
    documents(inputs, trusted, decimal(atBootNs), scope);
    return Object.freeze({ scope: 'offline-validation', consistent: true, dispatchPerformed: false });
  } catch { fail(); }
}

/** External collector must authenticate continuous coverage, not infer it from
 * sparse snapshots. Lost events, unsupported exit fields, PID-only disappearance,
 * sampling gaps after quiescence, a new invocation, pending restart, or any drift
 * fail; they never cause another signal or a manager action. */
export function verifyExactStopEvidence(inputs, trusted) {
  return verify(inputs, trusted, EXACT_STOP_SCOPE);
}
export function verifyDwaitExactStopEvidence(inputs, trusted) {
  return verify(inputs, trusted, DWAIT_SCOPE);
}
function verify(inputs, trusted, scope) {
  try {
    exact(inputs, ['permitBytes', 'originalBytes', 'dispatchBytes', 'adminBytes', 'observationBytes', 'stoppedStdout']);
    const admin = parse(inputs.adminBytes, true);
    exact(admin, ['schema', 'scope', 'outcome', 'code', 'permitSha256', 'dispatchSha256', 'permitConsumed', 'signalAttempts',
      'dispatchAtBootNs', 'completedAtBootNs', 'before', 'after', 'pidfdClosed', 'managerReaderRetired', 'storeWrites', 'policyWrites', 'stoppedAccepted']);
    const at = decimal(admin.dispatchAtBootNs), completed = decimal(admin.completedAtBootNs);
    require(admin.schema === 'exact-stop-admin/v1' && admin.scope === 'ADMIN' && admin.outcome === 'delivered' &&
      admin.code === 'ORIGINAL_SIGTERM_DELIVERED' && admin.permitSha256 === hash(inputs.permitBytes) &&
      admin.dispatchSha256 === hash(inputs.dispatchBytes) && admin.permitConsumed === true && admin.signalAttempts === 1 &&
      admin.before === 'matched' && ['alive', 'exited'].includes(admin.after) && admin.pidfdClosed === true &&
      admin.managerReaderRetired === true && admin.storeWrites === 0 && admin.policyWrites === 0 &&
      admin.stoppedAccepted === false && completed >= at);
    const { permit, evidence, managementUid } = documents(inputs, trusted, at, scope);
    const target = permit.original;
    const observation = parse(inputs.observationBytes);
    exact(observation, ['schema', 'commitmentSha256', 'permitSha256', 'bootId', 'actors', 'coverage', 'samples', 'stoppedStatus']);
    require(observation.schema === 'exact-stop-observation/v1' && observation.commitmentSha256 === trusted.commitmentSha256 &&
      observation.permitSha256 === admin.permitSha256 && observation.bootId === target.bootId);
    exact(observation.actors, ['management', 'daemon']);
    for (const [role, uid, code] of [['management', managementUid, trusted.managementCollectorSha256],
      ['daemon', target.owner.uid, trusted.daemonCollectorSha256]]) {
      const actor = exact(observation.actors[role], ['uid', 'codeSha256', 'capabilities', 'tracing']);
      require(actor.uid === uid && actor.codeSha256 === code && actor.capabilities === 'none' && actor.tracing === false);
    }
    const coverage = exact(observation.coverage, ['source', 'fromBootNs', 'toBootNs', 'lostEvents', 'originalPidfdHeld',
      'invocationIds', 'replacementObserved', 'pendingRestartObserved']);
    const from = decimal(coverage.fromBootNs), to = decimal(coverage.toBootNs);
    require(coverage.source === 'manager-and-cgroup-events' && from <= at && to > completed && coverage.lostEvents === 0 &&
      coverage.originalPidfdHeld === true && same(coverage.invocationIds, [target.invocationId]) &&
      coverage.replacementObserved === false && coverage.pendingRestartObserved === false);
    require(Array.isArray(observation.samples) && observation.samples.length >= 3 && observation.samples.length <= 1024);
    let quietStart;
    let previous;
    observation.samples.forEach((sample, index) => {
      exact(sample, ['atBootNs', 'proof', 'policy', 'manager', 'originalExited', 'exitEvidence',
        'cgroupPids', 'descendants', 'trialSocketRetired', 'retiredSocketInode']);
      const moment = decimal(sample.atBootNs);
      require(moment >= from && moment <= to && (previous === undefined || moment > previous));
      proof(sample.proof, target); policy(sample.policy, target); require(same(sample.policy, evidence.policy));
      if (index === 0) {
        require(moment <= at && same(sample.manager, evidence.manager) && sample.originalExited === false &&
          sample.exitEvidence === 'not-exited' && same(sample.cgroupPids, [target.pid]) && same(sample.descendants, []) &&
          sample.trialSocketRetired === false && sample.retiredSocketInode === null);
      } else {
        if (index === 1) { quietStart = moment; require(moment >= at && moment - at <= EXIT_BOUND); }
        else require(moment - previous <= SAMPLE_GAP);
        const expected = { ...evidence.manager, ActiveState: 'inactive', SubState: 'dead', MainPID: '0',
          ExecMainCode: '1', ExecMainStatus: '0' };
        if (scope === DWAIT_SCOPE) {
          expected.ExecMainPID = String(target.pid);
          expected.UID = '[not set]';
          expected.ControlGroup = '';
        } else {
          require(sample.manager.InvocationID === '' || sample.manager.InvocationID === target.invocationId);
          require(sample.manager.ControlGroup === '' || sample.manager.ControlGroup === target.cgroup);
          expected.InvocationID = sample.manager.InvocationID;
          expected.ControlGroup = sample.manager.ControlGroup;
        }
        require(same(sample.manager, expected) && sample.originalExited === true && sample.exitEvidence === 'original-pidfd-readable' &&
          same(sample.cgroupPids, []) && same(sample.descendants, []) && sample.trialSocketRetired === true &&
          sample.retiredSocketInode === target.trialSocketInode);
      }
      previous = moment;
    });
    require(previous === to && previous - quietStart >= QUIET_BOUND && previous - quietStart > RESTART_INTERVAL);
    const stopped = exact(observation.stoppedStatus, ['exitCode', 'callerUid', 'startedAtBootNs', 'endedAtBootNs',
      'beforeSample', 'afterSample', 'stdoutSha256']);
    require(stopped.exitCode === 0 && stopped.callerUid === managementUid && stopped.stdoutSha256 === hash(inputs.stoppedStdout));
    const before = integer(stopped.beforeSample, 1, observation.samples.length - 1);
    const after = integer(stopped.afterSample, before + 1, observation.samples.length - 1);
    require(decimal(observation.samples[before].atBootNs) >= quietStart + QUIET_BOUND &&
      decimal(observation.samples[before].atBootNs) <= decimal(stopped.startedAtBootNs) &&
      decimal(stopped.startedAtBootNs) <= decimal(stopped.endedAtBootNs) &&
      decimal(stopped.endedAtBootNs) <= decimal(observation.samples[after].atBootNs));
    publicStatus(parse(inputs.stoppedStdout, true), target, 'stopped');
    return Object.freeze({ scope: 'offline-validation', consistent: true, dispatchPerformed: false,
      reportedSignalAttempts: 1, evidenceIndicates: 'original-exited-and-owned-stopped',
      observedQuiescenceNs: (previous - quietStart).toString(), guest: scope.guest,
      generationRoot: scope.generationRoot, serviceGeneration: 1 });
  } catch { fail(); }
}
