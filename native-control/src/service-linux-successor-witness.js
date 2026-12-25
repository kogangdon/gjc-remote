import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { validateServiceKey } from '@gjc-remote/shared/service-lifecycle-envelope';
import { types } from 'node:util';
import { LINUX_SUCCESSOR_EVIDENCE_PROFILE, linuxSuccessorEvidenceDigest } from '../../scripts/linux-successor-evidence.mjs';
import {
  LINUX_INSTALL_WITNESS_LIMITS,
  readLinuxInstallSocketEvidence,
} from './service-linux-install-witness.js';

export const LINUX_SUCCESSOR_WITNESS_REFUSED = 'SERVICE_LINUX_SUCCESSOR_WITNESS_REFUSED';

const HEX = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const INVOCATION = /^[0-9a-f]{32}$/;
const CURSOR = /^[A-Za-z0-9_.:,;+/=-]{1,2048}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const PROCESS_KEYS = ['pid', 'parentPid', 'startTime', 'uid', 'gid', 'groups', 'executable',
  'image', 'bootId', 'netns', 'cgroup', 'socket', 'observedAtNs', 'collectorUid'];
const IMAGE_KEYS = ['device', 'inode', 'size', 'mode', 'uid', 'gid', 'sha256'];
const SOCKET_TUPLE_KEYS = ['localAddress', 'localPort', 'remoteAddress', 'remotePort'];
const SOCKET_KEYS = [...SOCKET_TUPLE_KEYS, 'inode', 'fds'];
const STOP_REQUEST_KEYS = ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'socket', 'ordinal', 'challenge'];
const RETIRE_REQUEST_KEYS = ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'stopCommitment',
  'dispatchAtNs', 'exitedAtNs', 'quietUntilNs', 'maxSampleGapNs', 'forced', 'evidenceSha256', 'challenge'];
const MANAGER_KEYS = ['ActiveState', 'ControlGroup', 'ExecMainCode', 'ExecMainPID',
  'ExecMainStartTimestampMonotonic', 'ExecMainStatus', 'InvocationID', 'LoadState', 'MainPID', 'NRestarts',
  'NeedDaemonReload', 'Restart', 'Result', 'SubState', 'UnitFileState'];
const TRIAL_KEYS = ['unitName', 'bootId', 'boundaryMs', 'preStartCursor', 'invocationId', 'mainPid',
  'mainStartTime', 'executable', 'owner', 'cgroupPath', 'cgroupIdentity', 'treeFingerprint',
  'cgroupTreeFingerprint', 'cgroupMemberFingerprint', 'transactionFingerprint', 'resourceFingerprint',
  'releaseFingerprint', 'daemonImage'];
const PLAN = ['update', 'rollback', 'uninstall'];
const MAX_TREE_MEMBERS = 1024;
// These values are the fixed transition-peer protocol limits. Keep the
// production source independent of the test-only peer owner implementation.
const TRIALS = 3;
const STOP_NS = 35_000_000_000n;
const QUIET_NS = 30_000_000_000n;
const SAMPLE_GAP_NS = 1_000_000_000n;
const MAX_CLOCK_READ_NS = 10_000n;

function refuse() {
  throw Object.assign(new Error(LINUX_SUCCESSOR_WITNESS_REFUSED), { code: LINUX_SUCCESSOR_WITNESS_REFUSED });
}

function data(value, names) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== names.length) refuse();
  const result = {};
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
    result[name] = descriptor.value;
  }
  return result;
}

function method(value, name) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) refuse();
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  if (!descriptor || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function' ||
      types.isProxy(descriptor.value)) refuse();
  return descriptor.value;
}

function decimal(value, nonzero = false) {
  if (typeof value !== 'string' || !UINT.test(value) || BigInt(value) > 0xffffffffffffffffn ||
      (nonzero && value === '0')) refuse();
  return BigInt(value);
}

function positiveId(value, maximum) {
  return Number.isSafeInteger(value) && value > 0 && value <= maximum;
}

function path(value) {
  return typeof value === 'string' && value.startsWith('/') && value.length <= 4096 &&
    !/[\x00-\x1f\x7f]/.test(value) && !value.includes('//') &&
    !value.split('/').some((part) => part === '.' || part === '..') && !value.endsWith(' (deleted)');
}

function same(left, right) {
  return canonicalJsonHash(left) === canonicalJsonHash(right);
}

function snapshotJson(value) {
  try { return JSON.parse(canonicalJsonBytes(value).toString('utf8')); }
  catch { refuse(); }
}

function freeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function array(value, maximum) {
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype ||
      value.length > maximum || Reflect.ownKeys(value).length !== value.length + 1) refuse();
  return Array.from({ length: value.length }, (_, index) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
    return descriptor.value;
  });
}

function validateImage(value) {
  const image = data(value, IMAGE_KEYS);
  decimal(image.device);
  decimal(image.inode, true);
  decimal(image.size, true);
  if (BigInt(image.size) > BigInt(LINUX_INSTALL_WITNESS_LIMITS.imageBytes) ||
      !Number.isInteger(image.mode) || (image.mode & 0o170000) !== 0o100000 ||
      !Number.isSafeInteger(image.uid) || image.uid < 0 || image.uid > 0xffffffff ||
      !Number.isSafeInteger(image.gid) || image.gid < 0 || image.gid > 0xffffffff ||
      typeof image.sha256 !== 'string' || !HEX.test(image.sha256)) refuse();
  return image;
}

function validateSocket(value) {
  const captured = data(value, SOCKET_KEYS);
  const socket = { ...captured, fds: array(captured.fds, 16) };
  if (socket.localAddress !== '127.0.0.1' || socket.remoteAddress !== '127.0.0.1' ||
      !positiveId(socket.localPort, 65535) || !positiveId(socket.remotePort, 65535)) refuse();
  decimal(socket.inode, true);
  if (socket.fds.length < 1 ||
      socket.fds.some((fd, index) => !Number.isSafeInteger(fd) || fd < 0 ||
        (index > 0 && socket.fds[index - 1] >= fd))) refuse();
  return socket;
}

function reverse(socket) {
  return { localAddress: socket.remoteAddress, localPort: socket.remotePort,
    remoteAddress: socket.localAddress, remotePort: socket.localPort };
}

function socketTuple(socket) {
  return Object.fromEntries(SOCKET_TUPLE_KEYS.map((name) => [name, socket[name]]));
}

function processIdentity(processEvidence) {
  const { socket, observedAtNs, collectorUid, ...identity } = processEvidence;
  return identity;
}

function validateProcess(value) {
  const result = data(value, PROCESS_KEYS);
  const groups = array(result.groups, 256);
  if (!positiveId(result.pid, 0x7fffffff) || !Number.isSafeInteger(result.parentPid) || result.parentPid < 0 ||
      !decimal(result.startTime, true) || !positiveId(result.uid, 0xfffffffe) ||
      !Number.isSafeInteger(result.gid) || result.gid < 0 || result.gid > 0xfffffffe ||
      groups.some((group) => !Number.isSafeInteger(group) || group < 0 || group > 0xfffffffe) ||
      new Set(groups).size !== groups.length || !path(result.executable) ||
      typeof result.bootId !== 'string' || !result.bootId.startsWith('linux:') ||
      !UUID.test(result.bootId.slice('linux:'.length)) || !decimal(result.observedAtNs, true) ||
      result.collectorUid !== result.uid) refuse();
  const image = validateImage(result.image);
  const netns = data(result.netns, ['device', 'inode']);
  decimal(netns.device);
  decimal(netns.inode, true);
  const cgroup = data(result.cgroup, ['path', 'identity']);
  if (!path(cgroup.path) || !(cgroup.path === '/sys/fs/cgroup' || cgroup.path.startsWith('/sys/fs/cgroup/'))) refuse();
  const cgroupIdentity = data(cgroup.identity, ['device', 'inode']);
  decimal(cgroupIdentity.device);
  decimal(cgroupIdentity.inode, true);
  const socket = result.socket === null ? null : validateSocket(result.socket);
  return { ...result, groups, image, netns, cgroup: { path: cgroup.path, identity: cgroupIdentity }, socket };
}

function validateTrial(value, binding) {
  const trial = data(value, TRIAL_KEYS);
  if (trial.unitName !== binding.unitName || !UUID.test(trial.bootId) || !INVOCATION.test(trial.invocationId) ||
      !Number.isSafeInteger(trial.boundaryMs) || trial.boundaryMs < 0 ||
      !(trial.preStartCursor === null || trial.preStartCursor === '' ||
        (typeof trial.preStartCursor === 'string' && CURSOR.test(trial.preStartCursor))) ||
      !positiveId(trial.mainPid, 0x7fffffff) || !decimal(trial.mainStartTime, true) || !path(trial.executable) ||
      trial.owner !== `uid:${binding.daemonUid}` || !path(trial.cgroupPath) ||
      !(trial.cgroupPath === '/sys/fs/cgroup' || trial.cgroupPath.startsWith('/sys/fs/cgroup/')) ||
      ![trial.treeFingerprint, trial.cgroupTreeFingerprint, trial.cgroupMemberFingerprint,
        trial.transactionFingerprint, trial.resourceFingerprint, trial.releaseFingerprint].every((item) =>
        typeof item === 'string' && HEX.test(item))) refuse();
  const identity = data(trial.cgroupIdentity, ['device', 'inode']);
  decimal(identity.device);
  decimal(identity.inode, true);
  const daemonImage = validateImage(trial.daemonImage);
  return freeze({ ...trial, cgroupIdentity: { ...identity }, daemonImage: { ...daemonImage } });
}

function transactionPlan(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > TRIALS ||
      Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) refuse();
  const entries = array(value, TRIALS);
  const transactions = entries.map((item, index) => {
    const transaction = data(item, ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce']);
    if (transaction.serviceGeneration !== index + 2 || typeof transaction.transactionId !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(transaction.transactionId) ||
        typeof transaction.transactionNonce !== 'string' || !/^[0-9a-f]{32}$/.test(transaction.transactionNonce)) refuse();
    return freeze(transaction);
  });
  const directUninstall = transactions.length === 1 && transactions[0].operation === 'uninstall';
  if ((!directUninstall && transactions.some(({ operation }, index) => operation !== PLAN[index])) ||
      new Set(transactions.map(({ transactionId }) => transactionId)).size !== transactions.length ||
      new Set(transactions.map(({ transactionNonce }) => transactionNonce)).size !== transactions.length) refuse();
  return Object.freeze(transactions);
}

function validateTreeEvidence(value, trial, daemon) {
  const evidence = data(value, ['cgroup', 'tree']);
  const rawCgroup = data(evidence.cgroup, ['identity', 'processes', 'treeFingerprint', 'processCount']);
  const rawTree = data(evidence.tree, ['processes', 'treeFingerprint', 'processCount']);
  const identity = data(rawCgroup.identity, ['device', 'inode']);
  const cgroupProcesses = array(rawCgroup.processes, MAX_TREE_MEMBERS);
  const treeProcesses = array(rawTree.processes, MAX_TREE_MEMBERS);
  const cgroup = { ...rawCgroup, identity, processes: cgroupProcesses };
  const tree = { ...rawTree, processes: treeProcesses };
  if (!same(identity, trial.cgroupIdentity) || cgroup.treeFingerprint !== trial.cgroupTreeFingerprint ||
      tree.treeFingerprint !== trial.treeFingerprint || tree.treeFingerprint !== cgroup.treeFingerprint ||
      cgroup.processes.length < 1 || cgroup.processes.length > MAX_TREE_MEMBERS ||
      tree.processes.length !== cgroup.processes.length || cgroup.processCount !== cgroup.processes.length ||
      tree.processCount !== tree.processes.length) refuse();

  function members(values, kind) {
    const pids = new Set();
    const records = values.map((item) => {
      const process = data(item, ['pid', 'parentPid', 'startTime', 'executable', 'owner', 'state', 'depth']);
      if (!positiveId(process.pid, 0x7fffffff) || pids.has(process.pid) ||
          !Number.isSafeInteger(process.parentPid) || process.parentPid < 0 || !decimal(process.startTime, true) ||
          !path(process.executable) || typeof process.owner !== 'string' || !/^uid:[1-9][0-9]*$/.test(process.owner) ||
          !['R', 'S'].includes(process.state) || !Number.isSafeInteger(process.depth) ||
          process.depth < 0 || process.depth > 64) refuse();
      pids.add(process.pid);
      return process;
    }).sort((left, right) => left.pid - right.pid);
    const normalized = records.map(({ state, ...member }) => member);
    return { pids, members: normalized,
      records, fingerprint: canonicalJsonHash({ kind, members: normalized }) };
  }
  const cgroupMembers = members(cgroup.processes, 'linux-cgroup-members/v3');
  const treeMembers = members(tree.processes, 'linux-process-members/v3');
  const cgroupProcessFingerprint = canonicalJsonHash({ kind: 'linux-process-members/v3', members: cgroupMembers.members });
  const root = cgroupMembers.records.find((process) => process.pid === trial.mainPid);
  if (cgroupMembers.fingerprint !== trial.cgroupMemberFingerprint ||
      cgroupProcessFingerprint !== treeMembers.fingerprint ||
      !same([...cgroupMembers.pids].sort((a, b) => a - b), [...treeMembers.pids].sort((a, b) => a - b)) ||
      cgroupMembers.records.filter((process) => process.depth === 0).length !== 1 || root === undefined ||
      root.depth !== 0 || root.pid !== daemon.pid || root.parentPid !== daemon.parentPid ||
      root.startTime !== daemon.startTime || root.executable !== daemon.executable || root.owner !== `uid:${daemon.uid}`) refuse();
  return { cgroup: { ...cgroup, processes: cgroupMembers.records },
    tree: { ...tree, processes: treeMembers.records } };
}

function clockRange(record, previous = null) {
  const before = decimal(record.monotonicNs);
  const boottime = decimal(record.boottimeNs);
  const after = decimal(record.monotonicAfterNs);
  if (after < before || after - before > MAX_CLOCK_READ_NS ||
      (previous !== null && before < previous.after)) refuse();
  let lower = previous?.lower ?? 0n;
  const observedLower = boottime - after;
  if (observedLower > lower) lower = observedLower;
  if (lower < 0n) lower = 0n;
  if (lower > boottime - before) refuse();
  return { before, after, lower };
}

function observerFence(value) {
  const fence = data(value, ['sample', 'excerpt', 'headSha256']);
  const sample = data(fence.sample, ['schemaVersion', 'profile', 'index', 'previous', 'kind', 'bootId', 'sampler',
    'monotonicNs', 'boottimeNs', 'monotonicAfterNs', 'manager', 'managerLogLevel', 'unitLogLevelMax', 'process',
    'cgroupExists', 'objects']);
  const excerpt = data(fence.excerpt, ['schemaVersion', 'profile', 'index', 'previous', 'kind', 'bootId', 'sampler',
    'monotonicNs', 'boottimeNs', 'monotonicAfterNs', 'fromCursor', 'toCursor', 'range', 'records']);
  const sampleClock = clockRange(sample);
  clockRange(excerpt, sampleClock);
  const indexOk = Number.isSafeInteger(sample.index) && sample.index >= 0 &&
    Number.isSafeInteger(excerpt.index) && excerpt.index === sample.index + 1;
  if (sample.schemaVersion !== 1 || sample.profile !== LINUX_SUCCESSOR_EVIDENCE_PROFILE || sample.kind !== 'sample' ||
      excerpt.schemaVersion !== 1 || excerpt.profile !== LINUX_SUCCESSOR_EVIDENCE_PROFILE || excerpt.kind !== 'excerpt' ||
      !indexOk || excerpt.previous !== linuxSuccessorEvidenceDigest(sample) ||
      fence.headSha256 !== linuxSuccessorEvidenceDigest(excerpt) || !HEX.test(fence.headSha256) ||
      sample.bootId !== excerpt.bootId || !UUID.test(sample.bootId) || !same(sample.sampler, excerpt.sampler)) refuse();
  const sampler = data(sample.sampler, ['pid', 'startTicks']);
  if (!positiveId(sampler.pid, 0xffffffff)) refuse();
  decimal(sampler.startTicks, true);
  const manager = data(sample.manager, MANAGER_KEYS);
  if (sample.managerLogLevel !== 'info' || sample.unitLogLevelMax !== '-1' || typeof sample.cgroupExists !== 'boolean' ||
      sample.process === undefined) refuse();
  let process = null;
  if (sample.process !== null && sample.process !== undefined) {
    process = data(sample.process, ['pid', 'startTicks']);
    if (!positiveId(process.pid, 0xffffffff)) refuse();
    decimal(process.startTicks, true);
  }
  if (sample.cgroupExists !== (process !== null) || manager.Result !== 'success') refuse();
  return { fence, sample, excerpt, manager, process };
}

function checkActiveFence({ sample, manager, process }, trial) {
  const managerCgroup = trial.cgroupPath === '/sys/fs/cgroup' || trial.cgroupPath.startsWith('/sys/fs/cgroup/')
    ? trial.cgroupPath.slice('/sys/fs/cgroup'.length) || '/' : null;
  if (sample.bootId !== trial.bootId || managerCgroup === null || manager.ActiveState !== 'active' ||
      manager.SubState !== 'running' || manager.LoadState !== 'loaded' || manager.MainPID !== String(trial.mainPid) ||
      manager.ExecMainPID !== String(trial.mainPid) || manager.InvocationID !== trial.invocationId ||
      manager.ControlGroup !== managerCgroup || process === null || process.pid !== trial.mainPid ||
      process.startTicks !== trial.mainStartTime || sample.cgroupExists !== true) refuse();
}

function validatePeerProcess(value, expected, lower, upper) {
  const peer = validateProcess(value);
  if (!same(processIdentity(peer), processIdentity(expected)) ||
      decimal(peer.observedAtNs) < lower || decimal(peer.observedAtNs) > upper) refuse();
  return peer;
}

function validatePeerObservation(value, trialNumber, armedAtNs, previousTick = 0n) {
  const evidence = data(value, ['armedAtNs', 'snapshotAtNs', 'state', 'socketGeneration', 'events', 'peer', 'trial']);
  const armedAt = decimal(evidence.armedAtNs, true);
  const snapshotAt = decimal(evidence.snapshotAtNs, true);
  if (evidence.trial !== trialNumber || armedAt !== armedAtNs || snapshotAt < armedAt || snapshotAt <= previousTick ||
      snapshotAt - armedAt >= BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs) * 1_000_000n ||
      !['armed', 'registered', 'pong'].includes(evidence.state)) refuse();
  const peer = validateProcess(evidence.peer);
  if (decimal(peer.observedAtNs) < armedAt || decimal(peer.observedAtNs) > snapshotAt) refuse();
  if (evidence.state === 'armed') {
    if (evidence.socketGeneration !== null || evidence.events !== null || peer.socket !== null) refuse();
    return { ...evidence, armedAt, snapshotAt, peer, events: null };
  }
  if (evidence.socketGeneration !== trialNumber || peer.socket === null) refuse();
  const socket = validateSocket(peer.socket);
  const events = data(evidence.events, ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']);
  let last = armedAt;
  let missing = false;
  for (const name of ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']) {
    const value = events[name];
    if (value === null) { missing = true; continue; }
    const tick = decimal(value, true);
    if (missing || tick <= last || tick > snapshotAt) refuse();
    last = tick;
  }
  if (events.registeredAtNs === null || (evidence.state === 'pong') !== (events.pongAtNs !== null)) refuse();
  return { ...evidence, armedAt, snapshotAt, peer: { ...peer, socket }, events };
}

function validatePair(peer, daemon) {
  if (peer.socket === null || daemon.socket === null || peer.socket.inode === daemon.socket.inode ||
      !same(socketTuple(peer.socket), reverse(daemon.socket)) || !same(socketTuple(daemon.socket), reverse(peer.socket)) ||
      !same(peer.netns, daemon.netns)) refuse();
}

function validatePeerPlan(options) {
  const fields = data(options, ['transitionClient', 'observerLink', 'observer', 'transactions', 'binding',
    'captureTreeEvidence', ...(Object.hasOwn(options, 'captureSocketEvidence') ? ['captureSocketEvidence'] : []),
    ...(Object.hasOwn(options, 'trial') ? ['trial'] : []),
    ...(Object.hasOwn(options, 'resume') ? ['resume'] : [])]);
  const { transitionClient, observerLink, observer, binding, captureTreeEvidence } = fields;
  const transition = { seal: method(transitionClient, 'seal'), send: method(transitionClient, 'send'),
    request: method(transitionClient, 'request') };
  if (types.isProxy(observerLink) || !Object.isFrozen(observerLink)) refuse();
  const link = data(observerLink, ['recordStop', 'retire']);
  if (typeof link.recordStop !== 'function' || types.isProxy(link.recordStop) ||
      typeof link.retire !== 'function' || types.isProxy(link.retire)) refuse();
  const sampler = data(observer, ['sampleFence']);
  if (typeof sampler.sampleFence !== 'function' || types.isProxy(sampler.sampleFence)) refuse();
  const captured = data(binding, ['unitName', 'daemonUid', 'peerIdentity']);
  if (typeof captured.unitName !== 'string' || !captured.unitName.startsWith('gjc-remote-daemon@') ||
      !captured.unitName.endsWith('.service') || !positiveId(captured.daemonUid, 0xfffffffe) ||
      typeof captureTreeEvidence !== 'function' || types.isProxy(captureTreeEvidence)) refuse();
  try { validateServiceKey(captured.unitName.slice('gjc-remote-daemon@'.length, -'.service'.length), 'daemon'); }
  catch { refuse(); }
  const peerIdentity = validateProcess(captured.peerIdentity);
  if (peerIdentity.uid === 0 || peerIdentity.socket !== null) refuse();
  const captureSocketEvidence = fields.captureSocketEvidence ?? readLinuxInstallSocketEvidence;
  if (typeof captureSocketEvidence !== 'function' || types.isProxy(captureSocketEvidence)) refuse();
  const transactions = transactionPlan(fields.transactions);
  // Each transaction has its own controller process. It begins at the epoch its
  // transaction stops, which is the first one only for the first transaction.
  const trial = Object.hasOwn(fields, 'trial') ? fields.trial : 1;
  if (!Number.isSafeInteger(trial) || trial < 1 || trial > transactions.length ||
      (trial !== 1 && Object.hasOwn(fields, 'resume'))) refuse();
  let resume = null;
  if (Object.hasOwn(fields, 'resume')) {
    const resumed = data(fields.resume, ['currentTrial', 'stop']);
    if (resumed.currentTrial !== 1 || transactions[0]?.operation !== 'update') refuse();
    const original = data(resumed.stop, ['request', 'response']);
    const stop = validateStopExchange(original.request, original.response, resumed.currentTrial, transactions[0],
      { unitName: captured.unitName, peerIdentity });
    if (stop.dispatch > process.hrtime.bigint()) refuse();
    resume = freeze({ currentTrial: resumed.currentTrial, stop,
      stopReceipt: freeze({ trial: resumed.currentTrial, transaction: transactions[0],
        stopCommitment: stop.response.stopCommitment, dispatchAtNs: stop.response.stopExpectedAtNs,
        socket: stop.request.socket }) });
  }
  return { transition, observerLink, observerLinkMethods: link, sampler,
    transactions, trial, resume, binding: { ...captured, peerIdentity }, captureSocketEvidence, captureTreeEvidence };
}

function validateStopExchange(requestValue, responseValue, trial, transaction, binding) {
  const captured = data(requestValue, STOP_REQUEST_KEYS);
  const response = data(responseValue, ['stopExpectedAtNs', 'stopCommitment']);
  const requestTransaction = data(captured.transaction,
    ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce']);
  const scope = data(snapshotJson(captured.scope),
    ['guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation']);
  const serviceKey = binding.unitName.slice('gjc-remote-daemon@'.length, -'.service'.length);
  if (scope.guest !== 'gjc-issue240-successor' || typeof scope.machineId !== 'string' ||
      !INVOCATION.test(scope.machineId) || scope.bootId !== binding.peerIdentity.bootId.slice('linux:'.length) ||
      scope.serviceKey !== serviceKey || typeof scope.registryInvocation !== 'string' ||
      !HEX.test(scope.registryInvocation)) refuse();
  const request = {
    schemaVersion: captured.schemaVersion,
    operation: captured.operation,
    scope,
    trial: captured.trial,
    transaction: requestTransaction,
    socket: validateSocket(captured.socket),
    ordinal: captured.ordinal,
    challenge: captured.challenge,
  };
  const dispatch = decimal(response.stopExpectedAtNs, true);
  if (request.schemaVersion !== 1 || request.operation !== 'stop-expect' || request.trial !== trial ||
      !same(request.transaction, transaction) || request.trial !== transaction.serviceGeneration - 1 ||
      !Number.isSafeInteger(request.ordinal) || request.ordinal < 1 ||
      typeof request.challenge !== 'string' || !HEX.test(request.challenge) ||
      typeof response.stopCommitment !== 'string' || !HEX.test(response.stopCommitment) ||
      response.stopCommitment !== canonicalJsonHash({ scope: request.scope, trial: request.trial,
        transaction: request.transaction, socket: request.socket, ordinal: request.ordinal, challenge: request.challenge })) refuse();
  return { request: freeze(request), response: freeze({ ...response }), dispatch };
}

function validateRetirementAck(value, stopResult, currentTrial, now) {
  const ack = data(value, ['stopCommitment', 'request', 'response', 'headSha256', 'envelope']);
  const request = data(ack.request, RETIRE_REQUEST_KEYS);
  const response = data(ack.response, ['retirementCommitment', 'closedAtNs']);
  const requestTransaction = data(request.transaction,
    ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce']);
  const dispatch = decimal(stopResult.response.stopExpectedAtNs, true);
  const exited = decimal(request.exitedAtNs, true);
  const quiet = decimal(request.quietUntilNs, true);
  const maximumGap = decimal(request.maxSampleGapNs);
  const closedAt = decimal(response.closedAtNs, true);
  const envelope = data(snapshotJson(ack.envelope), ['schemaVersion', 'profile', 'index', 'previous', 'kind',
    'bootId', 'sampler', 'monotonicNs', 'boottimeNs', 'monotonicAfterNs']);
  const clock = clockRange(envelope);
  const committedAt = clock.before;
  if (envelope.schemaVersion !== 1 || envelope.profile !== LINUX_SUCCESSOR_EVIDENCE_PROFILE ||
      envelope.kind !== 'registry-retire' || envelope.bootId !== stopResult.request.scope.bootId ||
      envelope.previous !== request.evidenceSha256 || committedAt < quiet || clock.after > now ||
      linuxSuccessorEvidenceDigest({ ...envelope, request, response }) !== ack.headSha256) refuse();
  if (ack.stopCommitment !== stopResult.response.stopCommitment ||
      request.schemaVersion !== 1 || request.operation !== 'retired' || request.trial !== currentTrial ||
      request.trial !== stopResult.trial ||
      !same(request.scope, stopResult.request.scope) || !same(requestTransaction, stopResult.transaction) ||
      request.stopCommitment !== stopResult.response.stopCommitment ||
      request.dispatchAtNs !== stopResult.response.stopExpectedAtNs ||
      request.forced !== false || exited < dispatch || exited - dispatch > STOP_NS || quiet < exited + QUIET_NS ||
      quiet > now || maximumGap === 0n || maximumGap > SAMPLE_GAP_NS ||
      typeof request.evidenceSha256 !== 'string' || !HEX.test(request.evidenceSha256) ||
      typeof request.challenge !== 'string' || !HEX.test(request.challenge) ||
      request.challenge === stopResult.request.challenge || typeof response.retirementCommitment !== 'string' ||
      response.retirementCommitment !== canonicalJsonHash({ statement: request,
        closedAtNs: response.closedAtNs }) ||
      closedAt < dispatch || closedAt - dispatch > STOP_NS || now - closedAt < QUIET_NS ||
      typeof ack.headSha256 !== 'string' || !HEX.test(ack.headSha256) || ack.headSha256 === request.evidenceSha256 ||
      (stopResult.recordedHeadSha256 !== null &&
        (request.evidenceSha256 === stopResult.recordedHeadSha256 || ack.headSha256 === stopResult.recordedHeadSha256))) refuse();
  return { retirementCommitment: response.retirementCommitment, closedAtNs: response.closedAtNs,
    headSha256: ack.headSha256 };
}

/**
 * Create the fail-closed successor gate. `stop` delegates the authenticated
 * stop exchange to the observer link before invoking its one-shot callback;
 * `retire` accepts only the link's complete durable acknowledgement. After
 * arming, `observe` returns null until a complete registration/PONG witness is
 * available, then returns its application-evidence fingerprint.
 */
export function createLinuxSuccessorWitness(options) {
  try { return create(options); } catch { refuse(); }
}

function create(options) {
  const config = validatePeerPlan(options);
  let phase = config.resume === null ? 'running' : 'stopped';
  let currentTrial = config.trial;
  let busy = false;
  let closed = false;
  let failed = false;
  let stopResult = config.resume === null ? null : {
    trial: config.resume.currentTrial,
    transaction: config.transactions[config.resume.currentTrial - 1],
    request: config.resume.stop.request,
    response: config.resume.stop.response,
    recordedHeadSha256: null,
    stopReceipt: config.resume.stopReceipt,
  };
  let retirementCommitment = null;
  let armedAtNs = null;
  let lastPeerTick = 0n;
  let lastDaemonTick = 0n;
  let lastDispatchAtNs = config.resume === null ? null : config.resume.stop.dispatch;
  let acceptedReceipt = null;

  function current() {
    if (closed || failed || phase === 'failed') refuse();
    return process.hrtime.bigint();
  }

  async function exclusive(action) {
    if (busy) {
      failed = true;
      phase = 'failed';
      acceptedReceipt = null;
      refuse();
    }
    busy = true;
    try {
      current();
      return await action();
    } catch {
      failed = true;
      phase = 'failed';
      acceptedReceipt = null;
      refuse();
    } finally { busy = false; }
  }

  async function bounded(action) {
    current();
    const controller = new AbortController();
    let timer;
    try {
      return await Promise.race([
        Promise.resolve().then(() => action(controller.signal)),
        new Promise((_, reject) => { timer = setTimeout(() => {
          controller.abort();
          reject(new Error('read deadline'));
        }, LINUX_INSTALL_WITNESS_LIMITS.readMs); }),
      ]);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  async function fence() {
    const result = observerFence(await config.sampler.sampleFence());
    const now = current();
    if (BigInt(result.sample.monotonicAfterNs) > now || BigInt(result.excerpt.monotonicAfterNs) > now) refuse();
    return result;
  }

  async function readDaemon(trialValue, registrySocket, previous, lowerTick = 0n, upperTick = null) {
    const trial = validateTrial(trialValue, config.binding);
    if (trial.bootId !== registrySocket.bootId) refuse();
    const clientSocket = reverse(registrySocket.socket);
    const evidence = validateProcess(await bounded((signal) => config.captureSocketEvidence({
      pid: trial.mainPid, expectedUid: config.binding.daemonUid, socket: clientSocket, signal,
    })));
    const now = current();
    const observedAt = decimal(evidence.observedAtNs, true);
    if (observedAt > now || observedAt <= lastDaemonTick || observedAt < lowerTick ||
        (upperTick !== null && observedAt > upperTick) || evidence.pid !== trial.mainPid ||
        evidence.startTime !== trial.mainStartTime || evidence.uid !== config.binding.daemonUid ||
        evidence.executable !== trial.executable || evidence.bootId !== `linux:${trial.bootId}` ||
        !same(evidence.image, trial.daemonImage) || evidence.cgroup.path !== trial.cgroupPath ||
        !same(evidence.cgroup.identity, trial.cgroupIdentity) || evidence.socket === null ||
        !same(socketTuple(evidence.socket), clientSocket) || evidence.socket.inode === registrySocket.socket.inode) refuse();
    const tree = validateTreeEvidence(await bounded((signal) => config.captureTreeEvidence({ trial, signal })), trial, evidence);
    if (previous !== null && (!same(processIdentity(evidence), previous.processIdentity) ||
        !same(evidence.socket, previous.socket))) refuse();
    current();
    lastDaemonTick = observedAt;
    return { trial, evidence, tree, processIdentity: processIdentity(evidence), socket: evidence.socket };
  }

  function transactionForStop() {
    const transaction = config.transactions[currentTrial - 1];
    if (!transaction) refuse();
    return transaction;
  }

  function transactionForObserve() {
    const transaction = config.transactions[currentTrial - 2];
    if (!transaction) refuse();
    return transaction;
  }

  function checkResponse(response, keys) {
    return data(response, keys);
  }

  async function transitionExchange(operation, fields) {
    const envelope = data(config.transition.seal(operation, fields), ['channel', 'body', 'mac']);
    const request = data(envelope.body, ['schemaVersion', 'operation', 'scope',
      ...Object.keys(fields), 'challenge']);
    if (envelope.channel !== 'transition' || request.operation !== operation || request.schemaVersion !== 1) refuse();
    const response = await config.transition.send(envelope);
    current();
    return { request, response };
  }

  return Object.freeze({
    async stop(input) {
      return exclusive(async () => {
        if (phase !== 'running') refuse();
        const fields = data(input, ['trial', 'ordinal', 'invokeStop']);
        if (typeof fields.invokeStop !== 'function' || types.isProxy(fields.invokeStop) ||
            !Number.isSafeInteger(fields.ordinal) || fields.ordinal < 1) refuse();
        const trial = validateTrial(fields.trial, config.binding);
        const transaction = transactionForStop();
        const identified = checkResponse(await config.transition.request('identify', { trial: currentTrial }),
          ['trial', 'socketGeneration', 'socket']);
        if (identified.trial !== currentTrial || identified.socketGeneration !== currentTrial) refuse();
        const serverSocket = validateSocket(identified.socket);
        const preFence = await fence();
        checkActiveFence(preFence, trial);
        const before = await readDaemon(trial, { socket: serverSocket, bootId: trial.bootId }, null);
        validatePair({ socket: serverSocket, netns: config.binding.peerIdentity.netns }, before.evidence);

        const exchange = await transitionExchange('stop-expect', {
          trial: currentTrial, transaction, socket: serverSocket, ordinal: fields.ordinal,
        });
        const response = data(exchange.response, ['stopExpectedAtNs', 'stopCommitment', 'observerMac']);
        const stop = validateStopExchange(exchange.request,
          { stopExpectedAtNs: response.stopExpectedAtNs, stopCommitment: response.stopCommitment },
          currentTrial, transaction, config.binding);
        if (!same(stop.request.socket, serverSocket) || typeof response.observerMac !== 'string' ||
            !HEX.test(response.observerMac) ||
            stop.dispatch < BigInt(before.evidence.observedAtNs) || stop.dispatch > current()) refuse();

        // The observer link verifies and persists the original authenticated
        // exchange; its ACK must confirm the same commitment and durable head.
        const recorded = data(await config.observerLinkMethods.recordStop.call(config.observerLink,
          freeze({ request: stop.request, response: stop.response, observerMac: response.observerMac })),
        ['stopCommitment', 'headSha256']);
        if (recorded.stopCommitment !== stop.response.stopCommitment ||
            typeof recorded.headSha256 !== 'string' || !HEX.test(recorded.headSha256)) refuse();
        current();
        const after = await readDaemon(trial, { socket: serverSocket, bootId: trial.bootId }, before);
        validatePair({ socket: serverSocket, netns: config.binding.peerIdentity.netns }, after.evidence);
        if (current() > stop.dispatch + STOP_NS) refuse();
        const stopReceipt = freeze({ trial: currentTrial, transaction, stopCommitment: stop.response.stopCommitment,
          dispatchAtNs: stop.response.stopExpectedAtNs, socket: serverSocket });
        phase = 'stopping';
        await fields.invokeStop(stopReceipt);
        current();
        stopResult = { trial: currentTrial, transaction, request: stop.request, response: stop.response,
          recordedHeadSha256: recorded.headSha256, stopReceipt };
        lastDispatchAtNs = stop.dispatch;
        phase = 'stopped';
        return freeze({ stopCommitment: stop.response.stopCommitment, dispatchAtNs: stop.response.stopExpectedAtNs });
      });
    },

    async retire() {
      return exclusive(async () => {
        if (arguments.length !== 0) refuse();
        if (phase !== 'stopped' || stopResult === null) refuse();
        const result = await config.observerLinkMethods.retire.call(config.observerLink,
          freeze({ stopCommitment: stopResult.response.stopCommitment }));
        current();
        if (result !== null && typeof result === 'object' && !types.isProxy(result) &&
            Object.hasOwn(result, 'pending')) {
          const pending = data(result, ['pending', 'retryable', 'phase', 'stopCommitment']);
          if (pending.pending !== true || typeof pending.retryable !== 'boolean' ||
              pending.stopCommitment !== stopResult.response.stopCommitment ||
              (pending.retryable ? pending.phase !== 'waiting-for-quiet' : pending.phase !== 'acknowledgement-unknown')) refuse();
          if (!pending.retryable) {
            failed = true;
            phase = 'failed';
            stopResult = null;
            return freeze({ pending: true, retryable: false, phase: pending.phase });
          }
          return freeze({ pending: true, retryable: true, phase: pending.phase });
        }
        const ack = validateRetirementAck(result, stopResult, currentTrial, current());
        retirementCommitment = ack.retirementCommitment;
        stopResult = null;
        phase = 'retired';
        return freeze(ack);
      });
    },

    async arm() {
      return exclusive(async () => {
        if (phase !== 'retired' || retirementCommitment === null || currentTrial >= TRIALS) refuse();
        const transaction = config.transactions[currentTrial - 1];
        if (!transaction || transaction.operation === 'uninstall') refuse();
        const nextTrial = currentTrial + 1;
        const response = checkResponse(await config.transition.request('arm', {
          trial: nextTrial, transaction, retirementCommitment,
        }), ['armedAtNs']);
        const armedAt = decimal(response.armedAtNs, true);
        if (lastDispatchAtNs === null || armedAt < lastDispatchAtNs || armedAt > current()) refuse();
        currentTrial = nextTrial;
        armedAtNs = armedAt;
        lastPeerTick = 0n;
        lastDaemonTick = 0n;
        acceptedReceipt = null;
        retirementCommitment = null;
        phase = 'armed';
        return freeze({ trial: currentTrial, armedAtNs: response.armedAtNs });
      });
    },

    async observe(trialValue) {
      return exclusive(async () => {
        if (phase !== 'armed' && phase !== 'running') refuse();
        if (currentTrial < 2 || armedAtNs === null) refuse();
        const trial = validateTrial(trialValue, config.binding);
        const transaction = transactionForObserve();
        if (trial.bootId !== config.binding.peerIdentity.bootId.slice('linux:'.length)) refuse();
        const initial = validatePeerObservation(await config.transition.request('observe', {
          trial: currentTrial, transaction,
        }), currentTrial, armedAtNs, lastPeerTick);
        current();
        lastPeerTick = initial.snapshotAt;
        if (phase === 'running' && initial.state !== 'pong') refuse();
        validatePeerProcess(initial.peer, config.binding.peerIdentity, initial.armedAt, initial.snapshotAt);
        if (initial.state === 'armed') return null;
        const firstFence = await fence();
        checkActiveFence(firstFence, trial);
        const first = await readDaemon(trial, { socket: initial.peer.socket, bootId: trial.bootId }, null,
          BigInt(firstFence.sample.monotonicNs));
        validatePair(initial.peer, first.evidence);
        if (initial.state !== 'pong') return null;

        const middle = validatePeerObservation(await config.transition.request('observe', {
          trial: currentTrial, transaction,
        }), currentTrial, armedAtNs, lastPeerTick);
        current();
        lastPeerTick = middle.snapshotAt;
        if (middle.state !== 'pong' || !same(initial.events, middle.events) || !same(initial.peer.socket, middle.peer.socket)) refuse();
        if (decimal(first.evidence.observedAtNs) > middle.snapshotAt) refuse();
        validatePeerProcess(middle.peer, config.binding.peerIdentity, initial.snapshotAt, middle.snapshotAt);
        const secondFence = await fence();
        checkActiveFence(secondFence, trial);
        const second = await readDaemon(trial, { socket: middle.peer.socket, bootId: trial.bootId }, first,
          BigInt(secondFence.sample.monotonicNs));
        validatePair(middle.peer, second.evidence);
        const final = validatePeerObservation(await config.transition.request('observe', {
          trial: currentTrial, transaction,
        }), currentTrial, armedAtNs, lastPeerTick);
        current();
        lastPeerTick = final.snapshotAt;
        if (final.state !== 'pong' || !same(initial.events, final.events) || !same(middle.events, final.events) ||
            !same(initial.peer.socket, final.peer.socket) || !same(middle.peer.socket, final.peer.socket)) refuse();
        validatePeerProcess(final.peer, config.binding.peerIdentity, middle.snapshotAt, final.snapshotAt);
        if (BigInt(second.evidence.observedAtNs) > final.snapshotAt) refuse();
        const receipt = freeze({ schemaVersion: 1, kind: 'gjc-linux-successor-application-witness/v1',
          trial: currentTrial, transaction, unitName: trial.unitName, bootId: trial.bootId,
          invocationId: trial.invocationId, daemon: processIdentity(second.evidence), peer: processIdentity(final.peer),
          daemonSocket: second.evidence.socket, peerSocket: final.peer.socket,
          treeFingerprint: second.tree.tree.treeFingerprint,
          cgroupTreeFingerprint: second.tree.cgroup.treeFingerprint,
          cgroupMemberFingerprint: trial.cgroupMemberFingerprint,
          events: final.events, observedAtNs: String(current()) });
        acceptedReceipt = receipt;
        phase = 'running';
        return freeze({ applicationEvidenceFingerprint: canonicalJsonHash(receipt), connectivityObservation: 'startup-only' });
      });
    },

    receipt() {
      current();
      return acceptedReceipt;
    },

    close() {
      closed = true;
      phase = 'closed';
      acceptedReceipt = null;
    },
  });
}
