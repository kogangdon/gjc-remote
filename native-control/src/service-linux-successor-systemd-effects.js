import { createHash } from 'node:crypto';
import { types } from 'node:util';
import {
  canonicalJsonBytes,
  canonicalJsonHash,
  isHex64,
  parseCanonicalJsonBytes,
} from '../../shared/strict-json.js';
import { validateServiceStartupProof } from '../../shared/service-lifecycle-envelope.js';
import { linuxServiceUnitName } from './service-linux.js';
import { LINUX_SUCCESSOR_SERVICE_KEY } from './service-linux-successor-command.js';

const LIMITS = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 });
const OPERATION_SET = new Set(['update', 'rollback', 'uninstall', 'recover']);
const EFFECT_CONTEXT_KEYS = Object.freeze(['request', 'authority', 'session', 'operation', 'step', 'document',
  'retained', 'publicationRevalidation']);
const STEP_KEYS = Object.freeze(['operation', 'serviceGeneration', 'transactionId', 'transactionNonce', 'ordinal',
  'action', 'substep', 'expected']);
const PLAN_KEYS = Object.freeze(['old', 'candidate', 'final', 'beforeResource', 'suppressedOld',
  'suppressedCandidate', 'afterResource', 'authorityFingerprint']);
const SNAPSHOT_KEYS = Object.freeze(['objectKind', 'state', 'parentIdentity', 'containerIdentity', 'bytes', 'facts', 'target']);
const OBJECTS = Object.freeze(['template', 'dropinDirectory', 'dropin', 'enablementLink', 'enablementDirectory']);
const OBJECT_KINDS = Object.freeze({
  template: 'daemon-template',
  dropinDirectory: 'daemon-dropin-directory',
  dropin: 'daemon-dropin',
  enablementLink: 'enablement-link',
  enablementDirectory: 'enablement-directory',
});
const MANAGER_REQUIRED = Object.freeze(['LoadState', 'UnitFileState', 'ActiveState', 'SubState', 'InvocationID',
  'MainPID', 'Restart', 'NeedDaemonReload', 'ControlGroup', 'FragmentPath', 'DropInPaths', 'ExecStart']);
// systemd prints these dependency lists in no fixed order.
const MANAGER_LISTS = new Set(['After', 'Before', 'Requires', 'Wants', 'WantedBy', 'RequiredBy', 'Requisite', 'BindsTo',
  'PartOf', 'Conflicts', 'TriggeredBy']);
// Path, argv and ignore_errors are configuration. The rest describes the last run.
const EXEC_START = /^\{ path=(\S+) ; argv\[\]=([^;{}]+) ; ignore_errors=(yes|no) ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=[0-9]+ ; code=[^ ;]+ ; status=[^ ;]+ \}$/;
const CONTROLLER_KEYS = Object.freeze(['enable', 'observe', 'publishDropin', 'reload', 'removeDropin',
  'removeDropinDirectory', 'start', 'stop', 'unlinkEnablement']);
const WITNESS_KEYS = Object.freeze(['arm', 'close', 'observe', 'receipt', 'retire', 'stop']);
const COMMON = Object.freeze(['unlink-enable', 'suppress-old', 'reload-old', 'stop-old', 'prove-quiescence']);
const ACTIVATION = Object.freeze(['publish-trial', 'reload-trial', 'start-trial', 'observe-startup',
  'arm-restart', 'reload-restart', 'enable', 'reload-enabled']);
const REMOVAL = Object.freeze(['remove-dropin', 'remove-directory', 'reload-removed', 'verify-instance-absent']);
const HEX = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const INVOCATION = /^[0-9a-f]{32}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const CURSOR = /^[A-Za-z0-9_.:,;+/=-]{1,2048}$/;
const TEMPLATE_LINK_TARGET = '/etc/systemd/system/gjc-remote-daemon@.service';
const DROPIN_PATH = `/etc/systemd/system/${linuxServiceUnitName('daemon', LINUX_SUCCESSOR_SERVICE_KEY)}.d/50-gjc-release.conf`;
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BUFFER_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const BYTE_LENGTH_OF = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;

function refuse(action, reason, writes = 0, ambiguous = false, nativeCode = null) {
  throw Object.assign(new Error('Linux successor systemd effect refused'), {
    name: 'ServiceLinuxSuccessorSystemdEffectsError',
    code: 'SERVICE_LINUX_SUCCESSOR_SYSTEMD_EFFECTS_REFUSED',
    action,
    reason,
    writes: Number.isSafeInteger(writes) && writes >= 0 ? writes : 0,
    ambiguous: ambiguous === true,
    nativeCode: typeof nativeCode === 'string' ? nativeCode : null,
  });
}

function record(value, keys, frozen = false) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
      (frozen && !Object.isFrozen(value))) return null;
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some((key) => typeof key !== 'string')) return null;
  const result = Object.create(null);
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function descriptorValue(value, key) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function methodSurface(value, keys, action) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || !Object.isFrozen(value)) {
    refuse(action, 'dependency');
  }
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some((key) => typeof key !== 'string')) refuse(action, 'dependency');
  const methods = Object.create(null);
  for (const key of keys) {
    const method = descriptorValue(value, key);
    if (typeof method !== 'function' || types.isProxy(method)) refuse(action, 'dependency');
    methods[key] = method;
  }
  return methods;
}

function frozenDependency(value) {
  return typeof value === 'function' && !types.isProxy(value) && Object.isFrozen(value);
}

function safeWrites(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function callFailure(action, error, fallbackReason, knownWrites = 0, unknownIsAmbiguous = true) {
  const code = descriptorValue(error, 'code');
  const reason = descriptorValue(error, 'reason');
  const writes = Math.max(knownWrites, safeWrites(descriptorValue(error, 'writes')));
  const ambiguous = typeof descriptorValue(error, 'ambiguous') === 'boolean'
    ? descriptorValue(error, 'ambiguous') : unknownIsAmbiguous;
  refuse(action, typeof reason === 'string' ? reason : fallbackReason, writes, ambiguous, code);
}

function safePath(value) {
  return typeof value === 'string' && value.startsWith('/') && value.length <= 4096 &&
    !/[\x00-\x1f\x7f]/.test(value) && !value.includes('//') &&
    !value.split('/').some((part) => part === '.' || part === '..') && !value.endsWith(' (deleted)');
}

function decimal(value, nonzero = false) {
  return typeof value === 'string' && UINT.test(value) && BigInt(value) <= 0xffffffffffffffffn &&
    (!nonzero || value !== '0');
}

function image(value) {
  const fields = record(value, ['device', 'inode', 'size', 'mode', 'uid', 'gid', 'sha256']);
  return fields !== null && decimal(fields.device) && decimal(fields.inode, true) && decimal(fields.size, true) &&
    Number.isInteger(fields.mode) && (fields.mode & 0o170000) === 0o100000 &&
    Number.isSafeInteger(fields.uid) && fields.uid >= 0 && fields.uid <= 0xffffffff &&
    Number.isSafeInteger(fields.gid) && fields.gid >= 0 && fields.gid <= 0xffffffff && isHex64(fields.sha256);
}

function validateTrial(value, action) {
  const trial = record(value, ['unitName', 'bootId', 'boundaryMs', 'preStartCursor', 'invocationId', 'mainPid',
    'mainStartTime', 'executable', 'owner', 'cgroupPath', 'cgroupIdentity', 'treeFingerprint',
    'cgroupTreeFingerprint', 'cgroupMemberFingerprint', 'transactionFingerprint', 'resourceFingerprint',
    'releaseFingerprint', 'daemonImage']);
  if (trial === null || trial.unitName !== linuxServiceUnitName('daemon', LINUX_SUCCESSOR_SERVICE_KEY) ||
      typeof trial.bootId !== 'string' || !UUID.test(trial.bootId) || typeof trial.invocationId !== 'string' ||
      !INVOCATION.test(trial.invocationId) || !Number.isSafeInteger(trial.boundaryMs) || trial.boundaryMs < 0 ||
      !(trial.preStartCursor === null || trial.preStartCursor === '' ||
        (typeof trial.preStartCursor === 'string' && CURSOR.test(trial.preStartCursor))) ||
      !Number.isSafeInteger(trial.mainPid) || trial.mainPid < 1 || trial.mainPid > 0x7fffffff ||
      !decimal(trial.mainStartTime, true) || !safePath(trial.executable) ||
      typeof trial.owner !== 'string' || !/^uid:(?:0|[1-9][0-9]*)$/.test(trial.owner) ||
      !safePath(trial.cgroupPath) || !(trial.cgroupPath === '/sys/fs/cgroup' || trial.cgroupPath.startsWith('/sys/fs/cgroup/')) ||
      ![trial.treeFingerprint, trial.cgroupTreeFingerprint, trial.cgroupMemberFingerprint,
        trial.transactionFingerprint, trial.resourceFingerprint, trial.releaseFingerprint].every(isHex64) ||
      !image(trial.daemonImage)) refuse(action, 'trial');
  const identity = record(trial.cgroupIdentity, ['device', 'inode']);
  if (identity === null || !decimal(identity.device) || !decimal(identity.inode, true)) refuse(action, 'trial');
  return freezeTree({ ...trial, cgroupIdentity: { ...identity } });
}

function freezeTree(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  if (types.isProxy(value)) throw new TypeError('proxy evidence');
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('accessor evidence');
    freezeTree(descriptor.value, seen);
  }
  return Object.freeze(value);
}

function jsonCloneFrozen(value, action) {
  try {
    return freezeTree(parseCanonicalJsonBytes(canonicalJsonBytes(value, LIMITS), LIMITS));
  } catch {
    refuse(action, 'evidence');
  }
}

function normalized(value, seen = new WeakSet()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isSafeInteger(value))) return value;
  if (Buffer.isBuffer(value) && !types.isProxy(value) && !types.isSharedArrayBuffer(BUFFER_OF.call(value))) {
    const bytes = Buffer.from(value);
    return { kind: 'bytes', length: BYTE_LENGTH_OF.call(value),
      sha256: createHash('sha256').update(bytes).digest('hex') };
  }
  if (Array.isArray(value) && !types.isProxy(value)) {
    if (seen.has(value)) throw new TypeError('cyclic evidence');
    seen.add(value);
    const result = Array.from({ length: value.length }, (_, index) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('sparse evidence');
      return normalized(descriptor.value, seen);
    });
    seen.delete(value);
    return result;
  }
  if (value !== null && typeof value === 'object' && !types.isProxy(value) &&
      (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    if (seen.has(value)) throw new TypeError('cyclic evidence');
    seen.add(value);
    const result = {};
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') throw new TypeError('symbol evidence');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('accessor evidence');
      result[key] = normalized(descriptor.value, seen);
    }
    seen.delete(value);
    return result;
  }
  throw new TypeError('non-json evidence');
}

function same(left, right) {
  try { return canonicalJsonHash(normalized(left), LIMITS) === canonicalJsonHash(normalized(right), LIMITS); }
  catch { return false; }
}

function sameExcept(left, right, excluded) {
  if (left === null || right === null || typeof left !== 'object' || typeof right !== 'object') return false;
  const pick = (value) => {
    const result = {};
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string' || excluded.includes(key)) continue;
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
      result[key] = descriptor.value;
    }
    return result;
  };
  const a = pick(left);
  const b = pick(right);
  return a !== null && b !== null && same(a, b);
}

function managerView(manager) {
  const view = {};
  for (const key of Reflect.ownKeys(manager)) {
    const value = descriptorValue(manager, key);
    if (typeof key !== 'string' || typeof value !== 'string') return null;
    if (key === 'ExecStart') view[key] = EXEC_START.exec(value)?.slice(1) ?? null;
    else view[key] = MANAGER_LISTS.has(key) ? value.split(' ').filter(Boolean).sort() : value;
  }
  return view;
}

function sameManager(before, after, changed) {
  return sameExcept(managerView(before.manager), managerView(after.manager), changed);
}

// A process moves between running and sleeping at any time; that is no change.
function sameCgroup(before, after) {
  if (before.cgroup === null || after.cgroup === null) return before.cgroup === after.cgroup;
  return ['identity', 'treeFingerprint', 'processCount'].every((key) => same(before.cgroup[key], after.cgroup[key]));
}

function onlyObjectChanges(before, after, allowed) {
  return OBJECTS.every((key) => allowed.includes(key) || same(before.objects[key], after.objects[key]));
}

function validSnapshot(value, key, action) {
  const snapshot = record(value, SNAPSHOT_KEYS);
  if (snapshot === null || snapshot.objectKind !== OBJECT_KINDS[key] ||
      !['file', 'directory', 'symlink', 'absent', 'parent-absent'].includes(snapshot.state) ||
      (snapshot.state === 'file') !== Buffer.isBuffer(snapshot.bytes) ||
      (snapshot.state === 'symlink') !== (typeof snapshot.target === 'string') ||
      snapshot.parentIdentity === null || typeof snapshot.parentIdentity !== 'object' || types.isProxy(snapshot.parentIdentity)) {
    refuse(action, 'observation');
  }
  return snapshot;
}

function validateObservation(value, action) {
  const observation = record(value, ['objects', 'manager', 'cgroup', 'resourceFingerprint']);
  if (observation === null || !isHex64(observation.resourceFingerprint)) refuse(action, 'observation');
  const objects = record(observation.objects, OBJECTS);
  const manager = observation.manager;
  if (objects === null || manager === null || typeof manager !== 'object' || types.isProxy(manager) ||
      Array.isArray(manager) || (Object.getPrototypeOf(manager) !== Object.prototype && Object.getPrototypeOf(manager) !== null)) {
    refuse(action, 'observation');
  }
  for (const key of OBJECTS) validSnapshot(objects[key], key, action);
  for (const key of MANAGER_REQUIRED) {
    if (typeof descriptorValue(manager, key) !== 'string') refuse(action, 'observation');
  }
  // A stopped unit is unloaded, so NeedDaemonReload never reveals a foreign
  // drop-in there. The exact loaded files are therefore checked every time.
  if (manager.FragmentPath !== TEMPLATE_LINK_TARGET ||
      manager.DropInPaths !== (objects.dropin.state === 'file' ? DROPIN_PATH : '') ||
      (managerView(manager)?.ExecStart ?? null) === null) refuse(action, 'loaded-files');
  if (observation.cgroup !== null) {
    const cgroup = record(observation.cgroup, ['identity', 'processes', 'treeFingerprint', 'processCount']);
    if (cgroup === null || !Array.isArray(cgroup.processes) || !Number.isSafeInteger(cgroup.processCount) ||
        cgroup.processCount !== cgroup.processes.length || !isHex64(cgroup.treeFingerprint)) refuse(action, 'observation');
  }
  return observation;
}

function absent(snapshot) {
  return snapshot.state === 'absent' || snapshot.state === 'parent-absent';
}

function running(observation) {
  return observation.manager.ActiveState === 'active' && observation.manager.SubState === 'running' &&
    /^[1-9][0-9]*$/.test(observation.manager.MainPID) && observation.cgroup !== null;
}

function stopped(observation) {
  return observation.manager.LoadState === 'loaded' &&
    observation.manager.MainPID === '0' && ['inactive', 'failed'].includes(observation.manager.ActiveState) &&
    ['dead', 'failed'].includes(observation.manager.SubState) && observation.cgroup === null;
}

// Measured on systemd 255.4: after a clean stop nothing references the unit, so
// every `show` loads it from disk again and no reload can be pending.
function unloaded(observation) {
  return stopped(observation) && observation.manager.InvocationID === '' &&
    observation.manager.UnitFileState === 'disabled' && observation.manager.NeedDaemonReload === 'no';
}

function validateTrialAtObservation(trial, observation, action) {
  const managerPid = Number(observation.manager.MainPID);
  if (!running(observation) || trial.mainPid !== managerPid || trial.invocationId !== observation.manager.InvocationID ||
      observation.manager.ControlGroup !== `/system.slice/${trial.unitName}` ||
      trial.cgroupPath !== `/sys/fs/cgroup${observation.manager.ControlGroup}` ||
      !same(trial.cgroupIdentity, observation.cgroup.identity) ||
      trial.cgroupTreeFingerprint !== observation.cgroup.treeFingerprint) refuse(action, 'trial-mismatch');
}

function observationProjection(observation) {
  return normalized({ objects: observation.objects, manager: observation.manager, cgroup: observation.cgroup,
    resourceFingerprint: observation.resourceFingerprint });
}

function effectDigest(action, context, before, after, receipt = null) {
  try {
    return canonicalJsonHash({ kind: 'linux-successor-systemd-effect/v1', action,
      operation: context.operation, serviceGeneration: context.step.serviceGeneration,
      transactionId: context.step.transactionId, transactionNonce: context.step.transactionNonce,
      ordinal: context.step.ordinal, before: observationProjection(before), after: observationProjection(after),
      receipt: normalized(receipt) }, LIMITS);
  } catch {
    refuse(action, 'evidence');
  }
}

function success(evidence, writes = 0) {
  return Object.freeze({ evidence, writes: safeWrites(writes), ambiguous: false });
}

function pending(writes = 0) {
  return Object.freeze({ evidence: null, writes: safeWrites(writes), ambiguous: true });
}

function contextFor(value, action, configuredOperation) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || !Object.isFrozen(value)) {
    refuse(action, 'context');
  }
  const own = Reflect.ownKeys(value);
  const hasHandover = own.includes('handoverCommit');
  const keys = hasHandover ? [...EFFECT_CONTEXT_KEYS, 'handoverCommit'] : EFFECT_CONTEXT_KEYS;
  const context = record(value, keys, true);
  if (context === null || !Object.isFrozen(context.step) ||
      (configuredOperation === 'recover' ? context.operation !== 'update' : context.operation !== configuredOperation) ||
      !OPERATION_SET.has(context.operation) || !Buffer.isBuffer(context.document) || !Buffer.isBuffer(context.retained) ||
      types.isProxy(context.document) || types.isProxy(context.retained) ||
      types.isSharedArrayBuffer(BUFFER_OF.call(context.document)) || types.isSharedArrayBuffer(BUFFER_OF.call(context.retained)) ||
      context.session === null || typeof context.session !== 'object' || types.isProxy(context.session) ||
      !Object.isFrozen(context.session) || !record(context.step, STEP_KEYS, true) ||
      context.step.action !== action || context.step.substep !== 'observed' ||
      context.step.operation !== context.operation || !Number.isSafeInteger(context.step.serviceGeneration) ||
      context.step.serviceGeneration < 1 || !Number.isSafeInteger(context.step.ordinal) || context.step.ordinal < 0 ||
      typeof context.step.transactionId !== 'string' || typeof context.step.transactionNonce !== 'string' ||
      !/^[0-9a-f]{32}$/.test(context.step.transactionNonce) ||
      (['suppress-old', 'publish-trial', 'reload-enabled'].includes(action)
        ? !isHex64(context.step.expected) : context.step.expected !== null)) {
    refuse(action, 'context');
  }
  if (hasHandover && context.handoverCommit !== null &&
      (typeof context.handoverCommit !== 'object' || types.isProxy(context.handoverCommit))) refuse(action, 'context');
  return context;
}

function transactionFor(context, action) {
  let parsed;
  try { parsed = parseCanonicalJsonBytes(context.document, LIMITS); }
  catch { refuse(action, 'journal'); }
  if (parsed === null || typeof parsed !== 'object' || !Array.isArray(parsed.entries)) refuse(action, 'journal');
  const step = context.step;
  const rows = parsed.entries.filter((entry) => entry !== null && typeof entry === 'object' &&
    entry.operation === step.operation && entry.serviceGeneration === step.serviceGeneration &&
    entry.transactionId === step.transactionId && entry.transactionNonce === step.transactionNonce &&
    typeof entry.transactionFingerprint === 'string' && HEX.test(entry.transactionFingerprint) &&
    record(entry.plan, PLAN_KEYS) !== null);
  // Every entry has its own fingerprint. The transaction is named by its one
  // prepared entry, and every later entry must carry that entry's plan.
  const first = rows[0];
  if (first?.action !== 'prepared' || first.substep !== 'none' ||
      rows.some((entry, index) => index > 0 && (entry.action === 'prepared' || !same(entry.plan, first.plan)))) {
    refuse(action, 'journal');
  }
  return freezeTree({ operation: first.operation, serviceGeneration: first.serviceGeneration,
    transactionId: first.transactionId, transactionNonce: first.transactionNonce,
    transactionFingerprint: first.transactionFingerprint, plan: first.plan });
}

function startEvidenceFor(context, action) {
  let parsed;
  try { parsed = parseCanonicalJsonBytes(context.document, LIMITS); }
  catch { refuse(action, 'journal'); }
  const matches = parsed.entries.filter((entry) => entry !== null && typeof entry === 'object' &&
    entry.operation === context.step.operation && entry.serviceGeneration === context.step.serviceGeneration &&
    entry.transactionId === context.step.transactionId && entry.transactionNonce === context.step.transactionNonce &&
    entry.action === 'start-trial' && entry.substep === 'observed');
  if (matches.length !== 1) refuse(action, 'start-evidence');
  const evidence = record(matches[0].evidence, ['startBoundaryMs', 'processEpochFingerprint']);
  if (evidence === null || !Number.isSafeInteger(evidence.startBoundaryMs) || evidence.startBoundaryMs < 0 ||
      !isHex64(evidence.processEpochFingerprint)) {
    refuse(action, 'start-evidence');
  }
  return freezeTree({ startBoundaryMs: evidence.startBoundaryMs, processEpochFingerprint: evidence.processEpochFingerprint });
}

// The same digest as a startup proof's processEpochFingerprint.
function processEpoch(pid, startTime, executable, owner) {
  return canonicalJsonHash({ kind: 'linux-process-epoch/v1', pid, startTime, executable, owner }, LIMITS);
}

function mainProcessEpoch(observation) {
  const mainPid = Number(observation.manager.MainPID);
  const main = observation.cgroup.processes.find((process) => descriptorValue(process, 'pid') === mainPid);
  const facts = record(main ?? null, ['pid', 'parentPid', 'startTime', 'executable', 'owner', 'state', 'depth']);
  if (facts === null || !decimal(facts.startTime, true) || !safePath(facts.executable) ||
      typeof facts.owner !== 'string') return null;
  return processEpoch(mainPid, facts.startTime, facts.executable, facts.owner);
}

function validateRelease(value, expectedFingerprint, action) {
  const release = record(value, ['entrypointPath', 'applicationManifestFingerprint']);
  if (release === null || !safePath(release.entrypointPath) ||
      !isHex64(release.applicationManifestFingerprint) || release.applicationManifestFingerprint !== expectedFingerprint) {
    refuse(action, 'release');
  }
  return freezeTree({ entrypointPath: release.entrypointPath,
    applicationManifestFingerprint: release.applicationManifestFingerprint });
}

function validateMutationResult(value, action) {
  const result = record(value, ['snapshot', 'writes']);
  if (result === null || !Number.isSafeInteger(result.writes) || result.writes < 1) refuse(action, 'write-result', 0, true);
  return result;
}

function validateCommandResult(value, action) {
  const result = record(value, ['code', 'stdout', 'stderr', 'writes']);
  if (result === null || result.code !== 0 || typeof result.stdout !== 'string' || typeof result.stderr !== 'string' ||
      !Number.isSafeInteger(result.writes) || result.writes < 1) refuse(action, 'command-result', 0, true);
  return result;
}

function absentManagerValid(observation) {
  // Only the shared template is left, with its own restart policy.
  return unloaded(observation) && observation.manager.Restart === 'on-failure' && absent(observation.objects.dropin) &&
    absent(observation.objects.dropinDirectory) && absent(observation.objects.enablementLink);
}

/**
 * Bind the journal host's effect callbacks to the real Linux successor
 * controller and witness. Dependencies are trusted, frozen callbacks from the
 * management copy: resolveTrial(context, transaction, observation),
 * resolveRelease(context, transaction), captureStartBoundary(context, transaction, before),
 * resolveStartEvidence(context, transaction), called after the start, and
 * resolveStartupEvidence(context, transaction, { trial, observation, witness, startEvidence }).
 * resolveTrial and resolveRelease are required for every operation because
 * suppress-old runs in every journal operation. The start-evidence callbacks
 * are required only for update/rollback/recover. The returned map contains only systemd-backed
 * action names, leaving all other transaction actions to their owning modules.
 */
export function createLinuxSuccessorSystemdEffects(options) {
  const baseKeys = ['operation', 'controller', 'witness', 'resolveTrial', 'resolveRelease'];
  if (options === null || typeof options !== 'object' || types.isProxy(options) || Array.isArray(options) ||
      Object.getPrototypeOf(options) !== Object.prototype) refuse('create', 'options');
  const operation = descriptorValue(options, 'operation');
  const needsActivation = operation === 'update' || operation === 'rollback' || operation === 'recover';
  const keys = needsActivation
    ? [...baseKeys, 'captureStartBoundary', 'resolveStartEvidence', 'resolveStartupEvidence'] : baseKeys;
  const fields = record(options, keys);
  if (fields === null || !OPERATION_SET.has(operation) ||
      !frozenDependency(fields.resolveTrial) || !frozenDependency(fields.resolveRelease) ||
      (needsActivation && (!frozenDependency(fields.captureStartBoundary) || !frozenDependency(fields.resolveStartEvidence) ||
        !frozenDependency(fields.resolveStartupEvidence)))) refuse('create', 'options');
  const controller = methodSurface(fields.controller, CONTROLLER_KEYS, 'create');
  const witness = methodSurface(fields.witness, WITNESS_KEYS, 'create');
  const resolveTrial = fields.resolveTrial;
  const resolveRelease = fields.resolveRelease;
  const captureStartBoundary = fields.captureStartBoundary;
  const resolveStartEvidence = fields.resolveStartEvidence;
  const resolveStartupEvidence = fields.resolveStartupEvidence;
  const attempts = new Map();
  const actions = {};

  function attemptKey(action, context) {
    const step = context.step;
    return `${step.operation}/${step.serviceGeneration}/${step.transactionId}/${step.transactionNonce}/${action}`;
  }

  async function observe(context, action) {
    let result;
    try { result = await controller.observe(); }
    catch (error) { callFailure(action, error, 'observe', 0, false); }
    return validateObservation(result, action);
  }

  // The change has been made: a failure to see its result is never a clean refusal.
  async function observeAfter(context, action, writes) {
    try { return await observe(context, action); }
    catch (error) {
      refuse(action, descriptorValue(error, 'reason') ?? 'observe',
        Math.max(writes, safeWrites(descriptorValue(error, 'writes'))), true, descriptorValue(error, 'nativeCode'));
    }
  }

  async function resolveTrialFor(context, transaction, observation, action) {
    let value;
    try { value = await resolveTrial(context, transaction, observation); }
    catch (error) { callFailure(action, error, 'trial-dependency', 0, false); }
    const trial = validateTrial(value, action);
    validateTrialAtObservation(trial, observation, action);
    return trial;
  }

  function addEffect(name, callback) {
    actions[name] = Object.freeze(async (input) => {
      const context = contextFor(input, name, operation);
      return callback(context);
    });
  }

  addEffect('unlink-enable', async (context) => {
    const action = 'unlink-enable';
    const before = await observe(context, action);
    const link = before.objects.enablementLink;
    const key = attemptKey(action, context);
    if (absent(before.objects.enablementLink)) {
      if (!attempts.has(key)) refuse(action, 'precondition');
      return success(effectDigest(action, context, before, before), 0);
    }
    if (link.state !== 'symlink' || link.target !== TEMPLATE_LINK_TARGET) refuse(action, 'activation-drift');
    if (attempts.has(key)) refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
    if (!running(before) || !settings(before, 'on-failure', 'no', 'enabled')) refuse(action, 'precondition');
    attempts.set(key, 0);
    let result;
    try { result = validateMutationResult(await controller.unlinkEnablement(link), action); }
    catch (error) { callFailure(action, error, 'unlink', attempts.get(key), true); }
    attempts.set(key, result.writes);
    const after = await observeAfter(context, action, result.writes);
    if (!absent(after.objects.enablementLink) || !same(result.snapshot, after.objects.enablementLink) ||
        !onlyObjectChanges(before, after, ['enablementLink']) || !sameManager(before, after, []) ||
        !sameCgroup(before, after) || before.resourceFingerprint === after.resourceFingerprint) {
      refuse(action, 'postcondition', result.writes, true);
    }
    return success(effectDigest(action, context, before, after, { snapshot: result.snapshot }), result.writes);
  });

  async function publishDropin(context, restart) {
    const action = context.step.action;
    const transaction = transactionFor(context, action);
    let expectedFingerprint = null;
    let manifestFingerprint;
    if (action === 'suppress-old') {
      expectedFingerprint = transaction.plan.suppressedOld;
      manifestFingerprint = transaction.plan.old.applicationManifestFingerprint;
    } else {
      if (action === 'publish-trial') expectedFingerprint = transaction.plan.suppressedCandidate;
      manifestFingerprint = transaction.plan.candidate.applicationManifestFingerprint;
    }
    if (!isHex64(manifestFingerprint)) refuse(action, 'plan');
    if (expectedFingerprint !== null && (context.step.expected !== expectedFingerprint || !isHex64(expectedFingerprint))) {
      refuse(action, 'expected');
    }
    const releaseValue = await resolveRelease(context, transaction);
    const release = validateRelease(releaseValue, manifestFingerprint, action);
    const before = await observe(context, action);
    const beforeDropin = before.objects.dropin;
    if (beforeDropin.state !== 'file') refuse(action, 'precondition');
    const key = attemptKey(action, context);
    const beforeRestart = action === 'suppress-old' ? 'on-failure' : 'no';
    // A running unit keeps its old settings until a reload; an unloaded one does not.
    const reloadPending = action === 'publish-trial' ? 'no' : 'yes';
    const alreadyTarget = expectedFingerprint !== null && before.resourceFingerprint === expectedFingerprint &&
      before.manager.Restart === beforeRestart && before.manager.NeedDaemonReload === reloadPending &&
      beforeDropin.bytes.toString('utf8').includes(`# gjc-remote-release: ${release.applicationManifestFingerprint}\n`);
    if (alreadyTarget) {
      if (!attempts.has(key)) refuse(action, 'unexpected-target');
      return success(expectedFingerprint, 0);
    }
    const alreadyArmed = action === 'arm-restart' && before.manager.Restart === 'no' &&
      before.manager.NeedDaemonReload === reloadPending &&
      beforeDropin.bytes.toString('utf8').includes(`# gjc-remote-release: ${release.applicationManifestFingerprint}\n`) &&
      beforeDropin.bytes.toString('utf8').includes('Restart=on-failure\n');
    if (alreadyArmed) {
      if (!attempts.has(key)) refuse(action, 'unexpected-target');
      return success(effectDigest(action, context, before, before, { release, restart }), 0);
    }
    // PID 1 still shows the unlinked unit as enabled until our own reload-old.
    if (before.manager.Restart !== beforeRestart || before.manager.NeedDaemonReload !== 'no' ||
        before.manager.UnitFileState !== (action === 'suppress-old' ? 'enabled' : 'disabled') ||
        (action === 'publish-trial' ? !unloaded(before) : !running(before))) refuse(action, 'precondition');
    if (attempts.has(key)) refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
    attempts.set(key, 0);
    let result;
    try {
      result = validateMutationResult(await controller.publishDropin({ restart, release, expected: beforeDropin }), action);
    } catch (error) { callFailure(action, error, 'publish', attempts.get(key), true); }
    attempts.set(key, result.writes);
    const after = await observeAfter(context, action, result.writes);
    if (after.objects.dropin.state !== 'file' || !same(result.snapshot, after.objects.dropin) ||
        !onlyObjectChanges(before, after, ['dropin']) ||
        !sameManager(before, after, [action === 'publish-trial' ? 'ExecStart' : 'NeedDaemonReload']) ||
        after.manager.Restart !== beforeRestart || after.manager.NeedDaemonReload !== reloadPending ||
        !sameCgroup(before, after) || same(beforeDropin, after.objects.dropin) ||
        !after.objects.dropin.bytes.toString('utf8').includes(`# gjc-remote-release: ${release.applicationManifestFingerprint}\n`) ||
        !after.objects.dropin.bytes.toString('utf8').includes(`Restart=${restart}\n`) ||
        (expectedFingerprint !== null && after.resourceFingerprint !== expectedFingerprint)) {
      refuse(action, 'postcondition', result.writes, true);
    }
    return success(expectedFingerprint ?? effectDigest(action, context, before, after,
      { release, restart, snapshot: result.snapshot }), result.writes);
  }

  addEffect('suppress-old', (context) => publishDropin(context, 'no'));
  if (needsActivation) {
    addEffect('publish-trial', (context) => publishDropin(context, 'no'));
    addEffect('arm-restart', (context) => publishDropin(context, 'on-failure'));
  }

  async function reload(context, target) {
    const action = context.step.action;
    const before = await observe(context, action);
    const key = attemptKey(action, context);
    if (attempts.has(key)) {
      if (target.observable && target.test(before)) return success(action === 'reload-enabled' ? context.step.expected :
        effectDigest(action, context, before, before), 0);
      refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
    }
    if (target.observable && target.test(before)) refuse(action, 'unexpected-target');
    if (!target.before(before)) refuse(action, 'precondition');
    attempts.set(key, 0);
    let command;
    try { command = validateCommandResult(await controller.reload(), action); }
    catch (error) { callFailure(action, error, 'reload', attempts.get(key), true); }
    attempts.set(key, command.writes);
    const after = await observeAfter(context, action, command.writes);
    if (!target.test(after) || !onlyObjectChanges(before, after, []) || !sameCgroup(before, after) ||
        !sameManager(before, after, target.changes)) {
      refuse(action, 'postcondition', command.writes, true);
    }
    return success(action === 'reload-enabled' ? context.step.expected :
      effectDigest(action, context, before, after, { command: { code: command.code, writes: command.writes } }), command.writes);
  }

  const settings = (view, restart, reloadPending, unitFileState) => view.manager.Restart === restart &&
    view.manager.NeedDaemonReload === reloadPending && view.manager.UnitFileState === unitFileState;
  const trialPublished = (view, expected) => unloaded(view) && view.manager.Restart === 'no' &&
    view.resourceFingerprint === expected;
  const enabled = (view, expected) => view.objects.enablementLink.state === 'symlink' && view.resourceFingerprint === expected;
  // `changes` lists what the manager may show differently afterwards. A reload
  // of an unloaded unit changes nothing visible: its evidence is only that the
  // command ended normally, and an unknown outcome is never taken as success.
  const reloadTargets = {
    'reload-old': { observable: true, changes: ['Restart', 'NeedDaemonReload', 'UnitFileState', 'Before', 'WantedBy'],
      before: (view) => settings(view, 'on-failure', 'yes', 'enabled'),
      test: (view) => settings(view, 'no', 'no', 'disabled') },
    'reload-trial': { observable: false, changes: [], before: trialPublished, test: trialPublished },
    'reload-restart': { observable: true, changes: ['Restart', 'NeedDaemonReload'],
      before: (view) => settings(view, 'no', 'yes', 'disabled'),
      test: (view) => settings(view, 'on-failure', 'no', 'disabled') },
    'reload-enabled': { observable: true, changes: ['UnitFileState', 'Before', 'WantedBy'],
      before: (view, expected) => settings(view, 'on-failure', 'no', 'disabled') && enabled(view, expected),
      test: (view, expected) => settings(view, 'on-failure', 'no', 'enabled') && enabled(view, expected) },
    'reload-removed': { observable: false, changes: [], before: absentManagerValid, test: absentManagerValid },
  };

  for (const action of ['reload-old', 'reload-trial', 'reload-restart', 'reload-enabled', 'reload-removed']) {
    if ((action === 'reload-trial' || action === 'reload-restart' || action === 'reload-enabled') && !needsActivation) continue;
    addEffect(action, (context) => {
      const target = reloadTargets[action];
      const expected = action === 'reload-enabled' ? context.step.expected
        : action === 'reload-trial' ? transactionFor(context, action).plan.suppressedCandidate : null;
      if (['reload-enabled', 'reload-trial'].includes(action) && !isHex64(expected)) refuse(action, 'expected');
      return reload(context, { ...target,
        before: (view) => target.before(view, expected),
        test: (view) => target.test(view, expected),
      });
    });
  }

  addEffect('stop-old', async (context) => {
    const action = 'stop-old';
    if (context.handoverCommit !== undefined && context.handoverCommit !== null && context.handoverCommit.point === 'R2') {
      refuse(action, 'r2-stop-repeated');
    }
    const transaction = transactionFor(context, action);
    const before = await observe(context, action);
    if (!running(before)) refuse(action, 'precondition');
    const trial = await resolveTrialFor(context, transaction, before, action);
    const key = attemptKey(action, context);
    if (attempts.has(key)) refuse(action, 'stop-repeated', attempts.get(key), true);
    attempts.set(key, 0);
    let stopCalls = 0;
    let stopCommand = null;
    let witnessResult;
    try {
      witnessResult = await witness.stop(Object.freeze({ trial, ordinal: context.step.ordinal,
        invokeStop: async () => {
          stopCalls += 1;
          if (stopCalls !== 1) refuse(action, 'stop-repeated', safeWrites(stopCommand?.writes), true);
          try { stopCommand = validateCommandResult(await controller.stop(), action); }
          catch (error) {
            // The witness hides this error's fields; the refusal below reports the count.
            attempts.set(key, safeWrites(descriptorValue(error, 'writes')));
            callFailure(action, error, 'stop', attempts.get(key), true);
          }
          attempts.set(key, stopCommand.writes);
        } }));
    } catch (error) { callFailure(action, error, 'witness-stop', attempts.get(key), true); }
    if (stopCalls !== 1 || stopCommand === null ||
        record(witnessResult, ['stopCommitment', 'dispatchAtNs']) === null ||
        !isHex64(witnessResult.stopCommitment) || !decimal(witnessResult.dispatchAtNs, true)) {
      refuse(action, 'stop-result', safeWrites(stopCommand?.writes), true);
    }
    const after = await observeAfter(context, action, stopCommand.writes);
    if (!stopped(after) || !onlyObjectChanges(before, after, []) || !same(before.resourceFingerprint, after.resourceFingerprint)) {
      refuse(action, 'postcondition', stopCommand.writes, true);
    }
    return success(effectDigest(action, context, before, after, witnessResult), stopCommand.writes);
  });

  addEffect('prove-quiescence', async (context) => {
    let result;
    try { result = await witness.retire(); }
    catch (error) { callFailure('prove-quiescence', error, 'witness-retire', 0, true); }
    if (result !== null && typeof result === 'object' && !types.isProxy(result) && descriptorValue(result, 'pending') === true) {
      const pendingResult = record(result, ['pending', 'retryable', 'phase']);
      if (pendingResult === null || pendingResult.retryable !== true || pendingResult.phase !== 'waiting-for-quiet') {
        return pending(0);
      }
      return pending(0);
    }
    const acknowledgement = record(result, ['retirementCommitment', 'closedAtNs', 'headSha256']);
    if (acknowledgement === null || !isHex64(acknowledgement.retirementCommitment) ||
        !decimal(acknowledgement.closedAtNs, true) || !isHex64(acknowledgement.headSha256)) {
      refuse('prove-quiescence', 'retirement-result', 0, true);
    }
    return success(canonicalJsonHash({ kind: 'linux-successor-retirement/v1', operation: context.operation,
      serviceGeneration: context.step.serviceGeneration, transactionId: context.step.transactionId,
      transactionNonce: context.step.transactionNonce, acknowledgement: { ...acknowledgement } }, LIMITS), 0);
  });

  if (needsActivation) {
    addEffect('start-trial', async (context) => {
      const action = 'start-trial';
      const transaction = transactionFor(context, action);
      const key = attemptKey(action, context);
      if (attempts.has(key)) refuse(action, 'start-repeated', attempts.get(key), true);
      const before = await observe(context, action);
      // Exactly the published trial files, also if something changed them since.
      if (!trialPublished(before, transaction.plan.suppressedCandidate)) refuse(action, 'precondition');
      // The boundary must precede the start. The process it starts can only be
      // identified afterwards.
      let boundaryValue;
      try { boundaryValue = await captureStartBoundary(context, transaction, before); }
      catch (error) { callFailure(action, error, 'start-boundary-dependency', 0, false); }
      const boundary = record(boundaryValue, ['startBoundaryMs']);
      if (boundary === null || !Number.isSafeInteger(boundary.startBoundaryMs) || boundary.startBoundaryMs < 0) {
        refuse(action, 'start-boundary');
      }
      attempts.set(key, 0);
      let armed;
      try { armed = await witness.arm(); }
      catch (error) { callFailure(action, error, 'witness-arm', 0, true); }
      const armedFields = record(armed, ['trial', 'armedAtNs']);
      if (armedFields === null || armedFields.trial !== context.step.serviceGeneration ||
          !Number.isSafeInteger(armedFields.trial) || !decimal(armedFields.armedAtNs, true)) {
        refuse(action, 'witness-arm-result', 0, true);
      }
      let command;
      try { command = validateCommandResult(await controller.start(), action); }
      catch (error) { callFailure(action, error, 'start', 0, true); }
      attempts.set(key, command.writes);
      // The service has started: a failure from here on is never a clean refusal.
      const afterStart = async (reason, call) => {
        try { return await call(); }
        catch (error) {
          refuse(action, reason, Math.max(command.writes, safeWrites(descriptorValue(error, 'writes'))), true,
            descriptorValue(error, 'code'));
        }
      };
      // The dependency waits until the new process has executed the runtime.
      // Only then is the cgroup read and compared with what it identified.
      const evidence = record(await afterStart('start-evidence-dependency',
        () => resolveStartEvidence(context, transaction)), ['startBoundaryMs', 'processEpochFingerprint']);
      const after = await afterStart('start-observation', () => observe(context, action));
      if (!running(after) || after.manager.Restart !== 'no' || after.manager.NeedDaemonReload !== 'no' ||
          !onlyObjectChanges(before, after, []) || !same(before.resourceFingerprint, after.resourceFingerprint)) {
        refuse(action, 'postcondition', command.writes, true);
      }
      if (evidence === null || evidence.startBoundaryMs !== boundary.startBoundaryMs ||
          !isHex64(evidence.processEpochFingerprint) ||
          evidence.processEpochFingerprint !== mainProcessEpoch(after)) refuse(action, 'start-evidence', command.writes, true);
      return success(freezeTree({ startBoundaryMs: evidence.startBoundaryMs,
        processEpochFingerprint: evidence.processEpochFingerprint }), command.writes);
    });

    addEffect('observe-startup', async (context) => {
      const action = 'observe-startup';
      const transaction = transactionFor(context, action);
      const startEvidence = startEvidenceFor(context, action);
      const observation = await observe(context, action);
      const trial = await resolveTrialFor(context, transaction, observation, action);
      if (trial.boundaryMs !== startEvidence.startBoundaryMs || startEvidence.processEpochFingerprint !==
          processEpoch(trial.mainPid, trial.mainStartTime, trial.executable, trial.owner)) refuse(action, 'start-evidence');
      let witnessObservation;
      try { witnessObservation = await witness.observe(trial); }
      catch (error) { callFailure(action, error, 'witness-observe', 0, true); }
      if (witnessObservation === null) return pending(0);
      const observedFields = record(witnessObservation, ['applicationEvidenceFingerprint', 'connectivityObservation']);
      if (observedFields === null || !isHex64(observedFields.applicationEvidenceFingerprint) ||
          observedFields.connectivityObservation !== 'startup-only') refuse(action, 'witness-observation');
      let proofValue;
      try {
        proofValue = await resolveStartupEvidence(context, transaction,
          Object.freeze({ trial, observation, witness: freezeTree({ ...observedFields }), startEvidence }));
      } catch (error) { callFailure(action, error, 'startup-proof-dependency', 0, false); }
      const proof = jsonCloneFrozen(proofValue, action);
      try { validateServiceStartupProof(proof); }
      catch { refuse(action, 'startup-proof'); }
      if (proof.platform !== 'linux' || proof.architecture !== 'x64' || proof.component !== 'daemon' ||
          proof.serviceKey !== LINUX_SUCCESSOR_SERVICE_KEY || proof.serviceGeneration !== context.step.serviceGeneration ||
          proof.transactionId !== context.step.transactionId || proof.resourceProof !== transaction.plan.final.resourceProof ||
          proof.applicationManifestFingerprint !== transaction.plan.final.applicationManifestFingerprint ||
          proof.applicationEvidenceFingerprint !== observedFields.applicationEvidenceFingerprint ||
          proof.connectivityObservation !== observedFields.connectivityObservation ||
          proof.processEpochFingerprint !== startEvidence.processEpochFingerprint ||
          proof.startBoundaryMs !== startEvidence.startBoundaryMs) refuse(action, 'startup-proof-mismatch');
      return success(proof, 0);
    });

    addEffect('enable', async (context) => {
      const action = 'enable';
      const before = await observe(context, action);
      const key = attemptKey(action, context);
      if (absent(before.objects.enablementLink) === false) {
        const link = before.objects.enablementLink;
        if (link.state === 'symlink' && link.target === TEMPLATE_LINK_TARGET) {
          if (!attempts.has(key)) refuse(action, 'unexpected-target');
          return success(effectDigest(action, context, before, before), 0);
        }
        refuse(action, 'activation-drift');
      }
      if (attempts.has(key)) refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
      if (!running(before) || !settings(before, 'on-failure', 'no', 'disabled')) refuse(action, 'precondition');
      attempts.set(key, 0);
      let result;
      try { result = validateMutationResult(await controller.enable(), action); }
      catch (error) { callFailure(action, error, 'enable', attempts.get(key), true); }
      attempts.set(key, result.writes);
      const after = await observeAfter(context, action, result.writes);
      if (after.objects.enablementLink.state !== 'symlink' || after.objects.enablementLink.target !== TEMPLATE_LINK_TARGET ||
          !same(result.snapshot, after.objects.enablementLink) || !onlyObjectChanges(before, after, ['enablementLink']) ||
          !sameManager(before, after, []) || !sameCgroup(before, after) ||
          before.resourceFingerprint === after.resourceFingerprint) {
        refuse(action, 'postcondition', result.writes, true);
      }
      return success(effectDigest(action, context, before, after, { snapshot: result.snapshot }), result.writes);
    });
  }

  addEffect('remove-dropin', async (context) => {
    const action = 'remove-dropin';
    const before = await observe(context, action);
    const key = attemptKey(action, context);
    if (absent(before.objects.dropin)) {
      if (!attempts.has(key)) refuse(action, 'precondition');
      return success(effectDigest(action, context, before, before), 0);
    }
    if (attempts.has(key)) refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
    if (before.objects.dropin.state !== 'file' || !unloaded(before) || before.manager.Restart !== 'no') {
      refuse(action, 'precondition');
    }
    attempts.set(key, 0);
    let result;
    try { result = validateMutationResult(await controller.removeDropin(before.objects.dropin), action); }
    catch (error) { callFailure(action, error, 'remove', attempts.get(key), true); }
    attempts.set(key, result.writes);
    const after = await observeAfter(context, action, result.writes);
    if (!absent(after.objects.dropin) || !same(result.snapshot, after.objects.dropin) ||
        !onlyObjectChanges(before, after, ['dropin']) || !unloaded(after) || after.manager.Restart !== 'on-failure' ||
        !sameManager(before, after, ['Restart', 'ExecStart', 'WorkingDirectory', 'Environment', 'DropInPaths', 'After']) ||
        before.resourceFingerprint === after.resourceFingerprint) {
      refuse(action, 'postcondition', result.writes, true);
    }
    return success(effectDigest(action, context, before, after, { snapshot: result.snapshot }), result.writes);
  });

  addEffect('remove-directory', async (context) => {
    const action = 'remove-directory';
    const before = await observe(context, action);
    const key = attemptKey(action, context);
    if (absent(before.objects.dropinDirectory)) {
      if (!attempts.has(key)) refuse(action, 'precondition');
      return success(effectDigest(action, context, before, before), 0);
    }
    if (before.objects.dropinDirectory.state !== 'directory' || !absent(before.objects.dropin)) refuse(action, 'precondition');
    if (attempts.has(key)) refuse(action, 'retry-observation-mismatch', attempts.get(key), true);
    attempts.set(key, 0);
    let result;
    try { result = validateMutationResult(await controller.removeDropinDirectory(before.objects.dropinDirectory), action); }
    catch (error) { callFailure(action, error, 'remove-directory', attempts.get(key), true); }
    if (result.writes !== 2) refuse(action, 'write-count', result.writes, true);
    attempts.set(key, result.writes);
    const after = await observeAfter(context, action, result.writes);
    if (!absent(after.objects.dropinDirectory) || result.snapshot.state !== 'absent' ||
        result.snapshot.objectKind !== OBJECT_KINDS.dropinDirectory ||
        !sameExcept(result.snapshot, after.objects.dropinDirectory, ['state']) ||
        // The absent drop-in now also lacks its container.
        after.objects.dropin.state !== 'parent-absent' || after.objects.dropin.containerIdentity !== null ||
        !sameExcept(before.objects.dropin, after.objects.dropin, ['state', 'containerIdentity']) ||
        !onlyObjectChanges(before, after, ['dropinDirectory', 'dropin']) || !sameManager(before, after, []) ||
        !sameCgroup(before, after)) {
      refuse(action, 'postcondition', result.writes, true);
    }
    return success(effectDigest(action, context, before, after, { snapshot: result.snapshot }), result.writes);
  });

  addEffect('verify-instance-absent', async (context) => {
    const observation = await observe(context, 'verify-instance-absent');
    if (!absentManagerValid(observation)) refuse('verify-instance-absent', 'instance-present');
    return success(effectDigest('verify-instance-absent', context, observation, observation), 0);
  });

  const requested = operation === 'uninstall' ? [...COMMON, ...REMOVAL] : [...COMMON, ...ACTIVATION];
  for (const action of requested) {
    if (!Object.hasOwn(actions, action)) refuse('create', 'operation-surface');
  }
  return Object.freeze(Object.fromEntries(requested.map(action => [action, actions[action]])));
}
