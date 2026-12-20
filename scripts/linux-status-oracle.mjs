import childProcess from 'node:child_process';
import { isDeepStrictEqual, types } from 'node:util';
import {
  SERVICE_LIFECYCLE_LIMITS, serviceKeyForTarget, validateServiceRoles, validateServiceStatusReceipt,
} from '../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes, parseStrictJsonBytes } from '../shared/strict-json.js';

const UNIT = 'gjc-remote-bot.service';
const FRAGMENT = `/etc/systemd/system/${UNIT}`;
const PROPERTIES = ['LoadState', 'ActiveState', 'SubState', 'FragmentPath', 'MainPID', 'UnitFileState', 'DropInPaths', 'NeedDaemonReload'];
const OBSERVATION_KEYS = ['load', 'active', 'sub', 'fragment', 'pid', 'unitFileState'];
const OBSERVATION_BYTES = 8_192;
const OBSERVATION_TIMEOUT_MS = 5_000;
const RECEIPT_LIMITS = Object.freeze({ maxBytes: SERVICE_LIFECYCLE_LIMITS.requestBytes, maxDepth: 64, maxNodes: 100_000 });

function failure(code) {
  return Object.assign(new Error(code), { code });
}

function observationSnapshot(value) {
  try {
    if (value === null || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype ||
        Reflect.ownKeys(value).length !== OBSERVATION_KEYS.length) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const snapshot = {};
    for (const key of OBSERVATION_KEYS) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
      snapshot[key] = descriptor.value;
    }
    if (!['load', 'active', 'sub', 'fragment', 'unitFileState'].every((key) => typeof snapshot[key] === 'string') ||
        !Number.isSafeInteger(snapshot.pid) || Object.is(snapshot.pid, -0) || snapshot.pid < 0 || snapshot.pid > 0x7fffffff) {
      throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    }
    return snapshot;
  } catch {
    throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  }
}

export function classifyBotObservation(observation) {
  const { load, active, sub, fragment, pid, unitFileState } = observationSnapshot(observation);
  // With --all, systemd show explicitly emits both empty properties for a
  // not-found unit. Neither a failed command nor a partial reply proves absence.
  if (load === 'not-found' && active === 'inactive' && sub === 'dead' &&
      fragment === '' && pid === 0 && unitFileState === '') return 'absent';
  if (load === 'loaded' && fragment === FRAGMENT && ['enabled', 'disabled'].includes(unitFileState)) {
    if (active === 'active' && sub === 'running' && pid > 0) return 'running';
    if (['inactive', 'failed'].includes(active) && sub === 'dead' && pid === 0) return 'stopped';
  }
  throw failure('LINUX_STATUS_OBSERVATION_INVALID');
}

function parseObservation(bytes) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (!text.endsWith('\n')) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const lines = text.slice(0, -1).split('\n');
    if (lines.length !== PROPERTIES.length) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const properties = {};
    for (const line of lines) {
      const separator = line.indexOf('=');
      const key = line.slice(0, separator);
      const value = line.slice(separator + 1);
      if (separator < 0 || !PROPERTIES.includes(key) || Object.hasOwn(properties, key) || /[\x00-\x1f\x7f-\x9f]/.test(value)) {
        throw failure('LINUX_STATUS_OBSERVATION_INVALID');
      }
      properties[key] = value;
    }
    if (!PROPERTIES.every((key) => Object.hasOwn(properties, key)) ||
        properties.DropInPaths !== '' || properties.NeedDaemonReload !== 'no' ||
        !/^(?:0|[1-9][0-9]{0,9})$/.test(properties.MainPID)) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    const observation = {
      load: properties.LoadState,
      active: properties.ActiveState,
      sub: properties.SubState,
      fragment: properties.FragmentPath,
      pid: Number(properties.MainPID),
      unitFileState: properties.UnitFileState,
    };
    classifyBotObservation(observation);
    return observation;
  } catch {
    throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  }
}

/** Independently observe only the fixed bot unit; never run a service action. */
export function observeBotUnit() {
  return new Promise((resolve, reject) => {
    let child;
    let timer;
    let settled = false;
    let bytes = 0;
    const chunks = [];
    const refuse = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child?.kill('SIGKILL'); } catch { /* The observation already failed closed. */ }
      reject(failure(code));
    };
    try {
      child = childProcess.spawn('/usr/bin/systemctl', [
        'show', UNIT, '--all', '--no-pager', `--property=${PROPERTIES.join(',')}`,
      ], {
        cwd: '/',
        env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', SYSTEMD_COLORS: '0' },
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      refuse('LINUX_STATUS_OBSERVATION_FAILED');
      return;
    }
    child.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    child.stdout.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    child.stderr.on('error', () => refuse('LINUX_STATUS_OBSERVATION_FAILED'));
    timer = setTimeout(() => refuse('LINUX_STATUS_OBSERVATION_LIMIT'), OBSERVATION_TIMEOUT_MS);
    child.stdout.on('data', (chunk) => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > OBSERVATION_BYTES) {
        refuse('LINUX_STATUS_OBSERVATION_LIMIT');
        return;
      }
      chunks.push(chunk);
    });
    child.stderr.on('data', (chunk) => {
      if (chunk.length > 0) refuse('LINUX_STATUS_OBSERVATION_FAILED');
    });
    child.once('close', (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Unlike status, show returns zero for an explicit not-found/inactive
      // unit. Nonzero exits (including 3/4) are never absence evidence.
      if (code !== 0 || signal !== null) {
        reject(failure('LINUX_STATUS_OBSERVATION_FAILED'));
        return;
      }
      try { resolve(parseObservation(Buffer.concat(chunks, bytes))); }
      catch { reject(failure('LINUX_STATUS_OBSERVATION_INVALID')); }
    });
  });
}

/** Validate the public wire schema, without importing the controller or its serializers. */
export function parseStatusReceipt(stdout) {
  let envelope;
  try {
    if (typeof stdout !== 'string' && !(stdout instanceof Uint8Array)) throw failure('LINUX_STATUS_RECEIPT_INVALID');
    if ((typeof stdout === 'string' ? Buffer.byteLength(stdout, 'utf8') : stdout.byteLength) > RECEIPT_LIMITS.maxBytes + 1) {
      throw failure('LINUX_STATUS_RECEIPT_INVALID');
    }
    const bytes = Buffer.from(stdout);
    if (bytes.length < 2 || bytes.at(-1) !== 0x0a ||
        (typeof stdout === 'string' && bytes.toString('utf8') !== stdout)) throw failure('LINUX_STATUS_RECEIPT_INVALID');
    envelope = parseStrictJsonBytes(bytes.subarray(0, -1), RECEIPT_LIMITS);
    exactData(envelope, ['status', 'operation', 'writes', 'receipt'], 'LINUX_STATUS_RECEIPT_INVALID');
    validateServiceStatusReceipt(envelope.receipt);
    if (!Buffer.concat([canonicalJsonBytes(envelope, RECEIPT_LIMITS), Buffer.from('\n')]).equals(bytes) || envelope.status !== 'ok' ||
        envelope.operation !== 'status' || envelope.writes !== 0) throw failure('LINUX_STATUS_RECEIPT_INVALID');
  } catch {
    throw failure('LINUX_STATUS_RECEIPT_INVALID');
  }
  return envelope;
}

/** Narrow development oracle: this alone does not qualify an installed matrix row. */
export function verifyBotStatus(stdout, observation, expected, architecture) {
  if (!['absent', 'running', 'stopped'].includes(expected) || !['x64', 'arm64'].includes(architecture)) {
    throw failure('LINUX_STATUS_EXPECTATION_INVALID');
  }
  const envelope = parseStatusReceipt(stdout);
  const receipt = envelope.receipt;
  if (receipt.platform !== 'linux' || receipt.architecture !== architecture ||
      receipt.component !== 'bot' || receipt.serviceKey !== 'bot') throw failure('LINUX_STATUS_TARGET_MISMATCH');
  const snapshot = observationSnapshot(observation);
  const state = classifyBotObservation(snapshot);
  if (state !== expected || receipt.ownership !== (expected === 'absent' ? 'absent' : 'owned') ||
      receipt.service !== (expected === 'absent' ? 'missing' : expected) ||
      receipt.activation !== (expected === 'absent' ? 'disabled-not-startable' :
        snapshot.unitFileState === 'enabled' ? 'enabled' : 'suppressed-controller-startable')) {
    throw failure('LINUX_STATUS_MISMATCH');
  }
}

export const INSTALLED_STATUS_CELLS = Object.freeze(['root', 'management'].flatMap((caller, callerIndex) =>
  ['bot', 'daemon'].flatMap((component, componentIndex) => ['absent', 'running', 'stopped'].map((scenario, stateIndex) =>
    Object.freeze({ cell: `M${String(callerIndex * 6 + componentIndex * 3 + stateIndex + 1).padStart(2, '0')}`, caller, component, scenario })))));

// The public manager projection is checked independently, not imported from a
// service controller or actor. Missing managed properties are never given default values.
export const INSTALLED_MANAGER_PROPERTIES = Object.freeze([
  'LoadState', 'UnitFileState', 'Type', 'User', 'UID', 'Description', 'SyslogIdentifier',
  'ActiveState', 'SubState', 'InvocationID', 'MainPID', 'ExecMainStartTimestamp', 'Restart',
  'ConditionResult', 'AssertResult', 'Conditions', 'Asserts', 'RefuseManualStart', 'TriggeredBy',
  'WantedBy', 'RequiredBy', 'Before', 'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Conflicts',
  'Slice', 'EnvironmentFiles', 'WorkingDirectory', 'ControlGroup', 'FragmentPath', 'DropInPaths',
  'Environment', 'ExecStart', 'RestartUSec', 'KillSignal', 'KillMode', 'TimeoutStopUSec', 'UMask',
  'After', 'Wants', 'StartLimitIntervalUSec', 'StartLimitBurst', 'NeedDaemonReload',
]);
const ABSENT_PROPERTIES = Object.freeze(['LoadState', 'ActiveState', 'SubState', 'MainPID']);
const QUALIFICATION_KEYS = Object.freeze([
  'commit', 'profile', 'generation', 'architecture', 'executionDomain', 'immutableScopeSha256',
  'firstExecSha256', 'inventorySha256', 'runtimeClosureSha256', 'seedSha256',
  'addonPolicySha256', 'hostPolicySha256', 'systemctlClosureSha256',
]);
const PROOF_KEYS = Object.freeze([
  'serviceGeneration', 'manifestFingerprint', 'resourceProof', 'applicationManifestFingerprint', 'applicationExecutableSha256',
]);
const OBJECT_KEYS = Object.freeze(['store', 'unit', 'template', 'dropIn', 'protectedProof']);
const ROLE_KEYS = Object.freeze(['bot', 'daemon', 'management', 'recovery', 'system']);
const hash = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const id = (value) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const uid = (value) => Number.isSafeInteger(value) && value >= 0 && value <= 0xfffffffe && !Object.is(value, -0);
const hostId = (value) => Number.isSafeInteger(value) && value >= 1 && value <= 0x7fffffff;
const groups = (value) => Array.isArray(value) && value.length <= 256 && value.every(uid);
const comparisonGroups = (value) => Object.freeze([...new Set(value)].sort((left, right) => left - right));

function exactData(value, keys, code) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== keys.length ||
      keys.some((key) => {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        return !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value');
      })) throw failure(code);
  return value;
}

/** Snapshot adapter data without executing getters, proxies or toJSON hooks. */
export function snapshotStatusData(value, depth = 0, budget = { nodes: 0 }) {
  if (depth > 32 || ++budget.nodes > 10_000) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
  if (value === null || typeof value === 'boolean' || typeof value === 'string' ||
      (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0))) {
    if (typeof value === 'string' && Buffer.byteLength(value, 'utf8') > 65_536) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
    return value;
  }
  if (typeof value !== 'object' || types.isProxy(value)) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
  const array = Array.isArray(value);
  if (!array && Object.getPrototypeOf(value) !== Object.prototype) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
  const keys = Reflect.ownKeys(value).filter((key) => !(array && key === 'length'));
  if (keys.length > 256 || (array && (keys.length !== value.length || keys.some((key, index) => key !== String(index))))) {
    throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
  }
  const copy = array ? [] : {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== 'string' || !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
    }
    Object.defineProperty(copy, key, { value: snapshotStatusData(descriptor.value, depth + 1, budget), enumerable: true });
  }
  return Object.freeze(copy);
}

/**
 * These are normalized comparison fields for existing trusted adapters, NOT an
 * issuer format or admission mechanism. Expected values must be independently
 * supplied, never copied from the candidate. An OS execution-domain/issuer
 * handoff and protected observation routes remain external prerequisites.
 * Object fingerprints commit physical identity, content and protection; the
 * application proof is separate from the current service manifest/resource.
 */
export function validateInstalledStatusCase(input) {
  const code = 'LINUX_STATUS_EXPECTATION_INVALID';
  const value = snapshotStatusData(input);
  exactData(value, ['cell', 'qualification', 'caller', 'roles', 'hostCredentials', 'target', 'serviceKey', 'unit',
    'scenario', 'activation', 'proof', 'objects'], code);
  const cell = INSTALLED_STATUS_CELLS.find((entry) => entry.cell === value.cell);
  const q = exactData(value.qualification, QUALIFICATION_KEYS, code);
  if (!cell || !/^[0-9a-f]{40}$/.test(q.commit) || !['x64', 'arm64'].includes(q.architecture) ||
      !['profile', 'generation', 'executionDomain'].every((key) => id(q[key])) ||
      !QUALIFICATION_KEYS.filter((key) => key.endsWith('Sha256')).every((key) => hash(q[key]))) throw failure(code);
  const caller = exactData(value.caller, ['kind', 'name', 'uid', 'gid', 'groups'], code);
  const roles = exactData(value.roles, ROLE_KEYS, code);
  const credentials = exactData(value.hostCredentials, ['uid', 'gid', 'groups'], code);
  if (!ROLE_KEYS.every((key) => uid(roles[key])) || !uid(caller.uid) || !uid(caller.gid) || !groups(caller.groups) ||
      !hostId(credentials.uid) || !hostId(credentials.gid) || !groups(credentials.groups) ||
      credentials.groups.some((group) => group !== credentials.gid) ||
      credentials.uid !== roles.management || caller.kind !== cell.caller ||
      !/^[a-z_][a-z0-9_-]{0,31}$/.test(caller.name) ||
      (caller.kind === 'root' ? caller.name !== 'root' || caller.uid !== 0 :
        caller.name === 'root' || caller.uid !== roles.management || caller.gid !== credentials.gid ||
        caller.groups.some((group) => group !== caller.gid))) throw failure(code);
  try {
    validateServiceRoles(Object.fromEntries(ROLE_KEYS.map((key) => [key, { kind: 'uid', value: `uid:${roles[key]}` }])), 'linux');
    if (serviceKeyForTarget(value.target) !== value.serviceKey) throw failure(code);
  } catch { throw failure(code); }
  if (value.target.component !== cell.component || value.scenario !== cell.scenario ||
      value.unit !== (cell.component === 'bot' ? UNIT : `gjc-remote-daemon@${value.serviceKey}.service`) ||
      !['enabled', 'suppressed-controller-startable', 'disabled-not-startable'].includes(value.activation) ||
      (cell.scenario === 'absent') !== (value.activation === 'disabled-not-startable')) throw failure(code);
  const proof = exactData(value.proof, PROOF_KEYS, code);
  const objects = exactData(value.objects, OBJECT_KEYS, code);
  if (!hash(objects.store) || !OBJECT_KEYS.every((key) => objects[key] === null || hash(objects[key]))) throw failure(code);
  if (cell.scenario === 'absent') {
    if (proof.serviceGeneration !== 0 || !PROOF_KEYS.slice(1).every((key) => proof[key] === null) ||
        ['unit', 'dropIn', 'protectedProof'].some((key) => objects[key] !== null)) throw failure(code);
  } else if (!Number.isSafeInteger(proof.serviceGeneration) || proof.serviceGeneration < 1 ||
      !PROOF_KEYS.slice(1).every((key) => hash(proof[key])) || !hash(objects.unit) || !hash(objects.protectedProof) ||
      (cell.component === 'daemon' && (!hash(objects.template) || !hash(objects.dropIn)))) throw failure(code);
  if (cell.component === 'bot' && (objects.template !== null || objects.dropIn !== null)) throw failure(code);
  // Validate every original group above before normalizing comparison data.
  return Object.freeze({ ...value, caller: Object.freeze({ ...caller, groups: comparisonGroups(caller.groups) }),
    hostCredentials: Object.freeze({ ...credentials, groups: comparisonGroups(credentials.groups) }) });
}

export function installedManagerArgv(expected) {
  return ['/usr/bin/systemctl', 'show', expected.unit,
    `--property=${(expected.scenario === 'absent' ? ABSENT_PROPERTIES : INSTALLED_MANAGER_PROPERTIES).join(',')}`];
}

export function installedStatusRequest(expected) {
  return canonicalJsonBytes({ schemaVersion: 1, target: expected.target,
    roles: Object.fromEntries(ROLE_KEYS.map((key) => [key, { kind: 'uid', value: `uid:${expected.roles[key]}` }])) });
}

function managerProperties(stdout, expected) {
  if (typeof stdout !== 'string' || Buffer.byteLength(stdout, 'utf8') > 65_536) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  const keys = expected.scenario === 'absent' ? ABSENT_PROPERTIES : INSTALLED_MANAGER_PROPERTIES;
  const properties = {};
  const lines = (stdout.endsWith('\n') ? stdout.slice(0, -1) : stdout).split('\n');
  if (lines.length !== keys.length) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  for (const line of lines) {
    const separator = line.indexOf('=');
    const key = line.slice(0, separator);
    const value = line.slice(separator + 1);
    if (separator < 1 || !keys.includes(key) || Object.hasOwn(properties, key) || /[\x00-\x1f\x7f-\x9f]/.test(value)) {
      throw failure('LINUX_STATUS_OBSERVATION_INVALID');
    }
    properties[key] = value;
  }
  return properties;
}

/** Compare independent pre/post fixture observations, never a candidate's own status. */
export function checkInstalledObservation(input, expected, collectionId, phase) {
  const value = snapshotStatusData(input);
  exactData(value, ['collectionId', 'phase', 'qualification', 'target', 'serviceKey', 'unit', 'manager',
    'managerOutput', 'proof', 'objects', 'runtime'], 'LINUX_STATUS_INDEPENDENT_INVALID');
  if (value.collectionId !== collectionId || value.phase !== phase ||
      !isDeepStrictEqual(value.qualification, expected.qualification)) throw failure('LINUX_STATUS_PROVENANCE_MISMATCH');
  if (!isDeepStrictEqual(value.target, expected.target) || value.serviceKey !== expected.serviceKey || value.unit !== expected.unit) {
    throw failure('LINUX_STATUS_PROVENANCE_MISMATCH');
  }
  const manager = observationSnapshot(value.manager);
  const properties = managerProperties(value.managerOutput, expected);
  const proof = exactData(value.proof, PROOF_KEYS, 'LINUX_STATUS_INDEPENDENT_INVALID');
  const objects = exactData(value.objects, OBJECT_KEYS, 'LINUX_STATUS_INDEPENDENT_INVALID');
  const runtime = exactData(value.runtime, ['bootId', 'invocationId', 'pid', 'startTicks', 'cgroup', 'executableSha256', 'quiescent'],
    'LINUX_STATUS_INDEPENDENT_INVALID');
  if (!Number.isSafeInteger(proof.serviceGeneration) || proof.serviceGeneration < 0 ||
      !PROOF_KEYS.slice(1).every((key) => proof[key] === null || hash(proof[key])) || !hash(objects.store) ||
      !OBJECT_KEYS.every((key) => objects[key] === null || hash(objects[key])) ||
      typeof runtime.bootId !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(runtime.bootId) ||
      typeof runtime.quiescent !== 'boolean' || !uid(runtime.pid) ||
      (runtime.invocationId !== null && (typeof runtime.invocationId !== 'string' || !/^[0-9a-f]{32}$/.test(runtime.invocationId))) ||
      (runtime.startTicks !== null && (typeof runtime.startTicks !== 'string' || !/^[1-9][0-9]{0,19}$/.test(runtime.startTicks))) ||
      (runtime.cgroup !== null && typeof runtime.cgroup !== 'string') ||
      (runtime.executableSha256 !== null && !hash(runtime.executableSha256)) ||
      (manager.pid > 0 && ['invocationId', 'startTicks', 'cgroup', 'executableSha256'].some((key) => runtime[key] === null))) {
    throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
  }
  if (properties.LoadState !== manager.load || properties.ActiveState !== manager.active || properties.SubState !== manager.sub ||
      properties.MainPID !== String(manager.pid) || runtime.pid !== manager.pid) throw failure('LINUX_STATUS_OBSERVATION_INVALID');
  if (!isDeepStrictEqual(proof, expected.proof) || !isDeepStrictEqual(objects, expected.objects)) throw failure('LINUX_STATUS_FIXTURE_MISMATCH');
  const absent = expected.scenario === 'absent';
  const fragment = expected.target.component === 'bot' ? FRAGMENT : '/etc/systemd/system/gjc-remote-daemon@.service';
  const dropIn = `/etc/systemd/system/${expected.unit}.d/50-gjc-release.conf`;
  const state = absent ? manager.load === 'not-found' && manager.active === 'inactive' && manager.sub === 'dead' &&
    manager.pid === 0 && manager.fragment === '' && manager.unitFileState === '' :
    manager.load === 'loaded' && manager.fragment === fragment &&
    manager.unitFileState === (expected.activation === 'enabled' ? 'enabled' : 'disabled') &&
    (expected.scenario === 'running' ? manager.active === 'active' && manager.sub === 'running' && manager.pid > 0 :
      ['inactive', 'failed'].includes(manager.active) && manager.sub === 'dead' && manager.pid === 0);
  if (!state || (!absent && (properties.FragmentPath !== fragment || properties.UnitFileState !== manager.unitFileState ||
        properties.DropInPaths !== (expected.target.component === 'bot' ? '' : dropIn) || properties.NeedDaemonReload !== 'no' ||
        properties.UID !== String(expected.roles[expected.target.component])))) throw failure('LINUX_STATUS_FIXTURE_MISMATCH');
  const cgroup = `/system.slice/${expected.unit}`;
  if (expected.scenario === 'running' ?
      runtime.cgroup !== cgroup || runtime.executableSha256 !== expected.proof.applicationExecutableSha256 || runtime.quiescent !== false ||
      properties.InvocationID !== runtime.invocationId || properties.ControlGroup !== cgroup :
      runtime.invocationId !== null || runtime.startTicks !== null || runtime.executableSha256 !== null || runtime.quiescent !== true ||
      (runtime.cgroup !== null && runtime.cgroup !== cgroup)) throw failure('LINUX_STATUS_FIXTURE_MISMATCH');
  return value;
}

/** External invocation evidence must refer to this actual result, not a requested WSL UID. */
export function checkInstalledInvocation(input, expected, collectionId, command, requestSha256, resultSha256, before) {
  const value = snapshotStatusData(input);
  exactData(value, ['collectionId', 'qualification', 'caller', 'roles', 'hostCredentials', 'target', 'serviceKey', 'unit',
    'command', 'requestSha256', 'resultSha256', 'commands', 'settlement'], 'LINUX_STATUS_INDEPENDENT_INVALID');
  const caller = expected.caller;
  const actualCaller = exactData(value.caller, ['uid', 'euid', 'gid', 'egid', 'groups'], 'LINUX_STATUS_INDEPENDENT_INVALID');
  const credentials = exactData(value.hostCredentials, ['uid', 'gid', 'groups'], 'LINUX_STATUS_INDEPENDENT_INVALID');
  if (!groups(actualCaller.groups) || !groups(credentials.groups) || !hostId(credentials.uid) || !hostId(credentials.gid) ||
      credentials.groups.some((group) => group !== credentials.gid) ||
      (caller.kind === 'management' && actualCaller.groups.some((group) => group !== actualCaller.gid))) {
    throw failure('LINUX_STATUS_PROVENANCE_MISMATCH');
  }
  if (value.collectionId !== collectionId || !isDeepStrictEqual(value.qualification, expected.qualification) ||
      !isDeepStrictEqual({ ...actualCaller, groups: comparisonGroups(actualCaller.groups) },
        { uid: caller.uid, euid: caller.uid, gid: caller.gid, egid: caller.gid, groups: caller.groups }) ||
      !isDeepStrictEqual(value.roles, expected.roles) ||
      !isDeepStrictEqual({ ...credentials, groups: comparisonGroups(credentials.groups) }, expected.hostCredentials) ||
      !isDeepStrictEqual(value.target, expected.target) || value.serviceKey !== expected.serviceKey || value.unit !== expected.unit ||
      !isDeepStrictEqual(value.command, command) || value.requestSha256 !== requestSha256 ||
      value.resultSha256 !== resultSha256) throw failure('LINUX_STATUS_PROVENANCE_MISMATCH');
  const failures = [];
  const missing = [];
  const check = (inspect) => {
    try { inspect(); }
    catch (error) {
      (['LINUX_STATUS_COMMAND_EVIDENCE', 'LINUX_STATUS_WRITES_OBSERVED'].includes(error.code) ? failures : missing).push(error.code);
    }
  };
  check(() => {
    if (!Array.isArray(value.commands)) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
    if (value.commands.length !== 2) throw failure('LINUX_STATUS_COMMAND_EVIDENCE');
  });
  if (Array.isArray(value.commands)) {
    const observed = managerProperties(before.managerOutput, expected);
    for (const result of value.commands) check(() => {
      exactData(result, ['argv', 'status', 'signal', 'stdout', 'stderr', 'writes'], 'LINUX_STATUS_INDEPENDENT_INVALID');
      if (!isDeepStrictEqual(result.argv, installedManagerArgv(expected)) || result.status !== 0 || result.signal !== null ||
          result.stderr !== '' || result.writes !== 0) throw failure('LINUX_STATUS_COMMAND_EVIDENCE');
      let properties;
      try { properties = managerProperties(result.stdout, expected); }
      catch { throw failure('LINUX_STATUS_COMMAND_EVIDENCE'); }
      if (!isDeepStrictEqual(properties, observed)) throw failure('LINUX_STATUS_COMMAND_EVIDENCE');
    });
  }
  check(() => {
    const settlement = exactData(value.settlement, ['evidenceSha256', 'writes', 'elapsedNs'], 'LINUX_STATUS_INDEPENDENT_INVALID');
    if (!hash(settlement.evidenceSha256) || !Number.isSafeInteger(settlement.writes) || settlement.writes < 0 ||
        typeof settlement.elapsedNs !== 'string' || !/^(?:0|[1-9][0-9]{0,19})$/.test(settlement.elapsedNs) ||
        BigInt(settlement.elapsedNs) > 0xffffffffffffffffn) throw failure('LINUX_STATUS_INDEPENDENT_INVALID');
    if (settlement.writes !== 0) throw failure('LINUX_STATUS_WRITES_OBSERVED');
  });
  if (missing.length || failures.length) throw Object.assign(failure(missing[0] ?? failures[0]), { failures, missing });
  return value;
}

export function verifyInstalledStatus(stdout, expected) {
  const receipt = parseStatusReceipt(stdout).receipt;
  if (receipt.platform !== 'linux' || receipt.architecture !== expected.qualification.architecture ||
      receipt.component !== expected.target.component || receipt.serviceKey !== expected.serviceKey) throw failure('LINUX_STATUS_TARGET_MISMATCH');
  if (!['serviceGeneration', 'manifestFingerprint', 'resourceProof'].every((key) => receipt[key] === expected.proof[key])) {
    throw failure('LINUX_STATUS_PROOF_MISMATCH');
  }
  if (receipt.ownership !== (expected.scenario === 'absent' ? 'absent' : 'owned') ||
      receipt.service !== (expected.scenario === 'absent' ? 'missing' : expected.scenario) ||
      receipt.activation !== expected.activation || receipt.recovery !== 'clean') throw failure('LINUX_STATUS_MISMATCH');
  // Running lineage / stopped quiescence are externally observed. They do not
  // manufacture exact-current tree or fresh startup claims in the public schema.
  return receipt;
}
