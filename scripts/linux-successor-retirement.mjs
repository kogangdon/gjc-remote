import { types } from 'node:util';
import { validateServiceJournalHead } from '../shared/service-lifecycle-envelope.js';
import {
  LINUX_SUCCESSOR_EVIDENCE_LIMITS, linuxSuccessorEvidenceDigest,
} from './linux-successor-evidence.mjs';

export const LINUX_SUCCESSOR_RETIREMENT_LIMITS = LINUX_SUCCESSOR_EVIDENCE_LIMITS;

const CODE = 'LINUX_SUCCESSOR_RETIREMENT_REFUSED';
const PROFILE = 'linux-daemon-successor-sampled-v1';
const ZERO = '0'.repeat(64);
const HEX = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const BOOT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const U64 = 18446744073709551615n;
const CURSOR = /^s=([0-9a-f]{32});i=([0-9a-f]{1,16});b=([0-9a-f]{32});m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$/;
const CLOCK_KEYS = ['monotonicNs', 'boottimeNs', 'monotonicAfterNs'];
const ENVELOPE = [
  'schemaVersion', 'profile', 'index', 'previous', 'kind', 'bootId', 'sampler', ...CLOCK_KEYS,
];
const PAYLOADS = Object.freeze({
  sample: ['manager', 'managerLogLevel', 'unitLogLevelMax', 'process', 'cgroupExists', 'objects'],
  excerpt: ['fromCursor', 'toCursor', 'range', 'records'],
  'registry-stop': ['request', 'response'],
  'registry-retire': ['request', 'response'],
  g1: ['anchorFingerprint', 'physicalFingerprint', 'fenceHeadSha256', 'daemon'],
  checkpoint: ['point', 'anchorFingerprint', 'headFingerprint', 'pendingFingerprint', 'fenceHeadSha256', 'transaction',
    'stopCommitment', 'stopExpectedAtNs', 'predecessor'],
  handover: ['point', 'transaction', 'delegationSha256', 'checkpointHeadFingerprint', 'checkpointFenceHeadSha256', 'predecessor'],
  'controller-retirement': ['point', 'predecessor', 'loadState', 'activeState', 'mainPid', 'process', 'cgroupExists', 'eventSeqnum'],
  'step-fence': ['nextEntryPosition', 'previousJournalFingerprint', 'fenceHeadSha256'],
  'publication-revalidation': ['point', 'mode', 'transaction', 'reservationFingerprint', 'current', 'candidate',
    'fenceHeadSha256'],
});
const REQUEST_KEYS = ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'socket', 'ordinal', 'challenge'];
const RESPONSE_KEYS = ['stopExpectedAtNs', 'stopCommitment'];
const SCOPE_KEYS = ['guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation'];
const TRANSACTION_KEYS = ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce'];
const SOCKET_KEYS = ['localAddress', 'localPort', 'remoteAddress', 'remotePort', 'inode', 'fds'];
const STEP_POSITION_KEYS = ['sequence', 'serviceGeneration', 'transactionId', 'transactionNonce', 'ordinal', 'action', 'substep'];
const RANGE_KEYS = ['seqnumId', 'firstSeqnum', 'lastSeqnum', 'count', 'lossNotices'];
const MANAGER_KEYS = [
  'ActiveState', 'ControlGroup', 'ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus',
  'InvocationID', 'LoadState', 'MainPID', 'NRestarts', 'NeedDaemonReload', 'Restart', 'Result', 'SubState', 'UnitFileState',
];
const MANAGER_NUMBER_KEYS = [
  'ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus', 'MainPID', 'NRestarts',
];
const OBJECT_KEYS = ['dropin', 'enablementLink', 'template'];
const FACT_KEYS = ['dev', 'ino', 'mode', 'uid', 'sha256'];
const JOURNAL_REQUIRED = [
  'MESSAGE', 'PRIORITY', 'UNIT', '_BOOT_ID', '_PID', '__CURSOR', '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID',
];
const JOURNAL_OPTIONAL = ['INVOCATION_ID', 'JOB_ID', 'JOB_RESULT', 'JOB_TYPE', 'MESSAGE_ID'];
const ID = Object.freeze({
  started: '39f53479d3a045ac8e11786248231fbf',
  stopping: 'de5b426a63be47a7b6ac3eaac82e2f6f',
  success: '7ad2d189f7e94e70a38c781354912448',
  stopped: '9d1aaa27d60140bd96365438aad20286',
  processExit: '98e322203f7a4ed290d09fe03c09fe15',
  failureResult: 'd9b373ed55a64feb8242e02dbe79a49c',
  starting: '7d4958e842da4a758f6c1cdc7b36dcc5',
  failed: 'be02cf6855d2428ba40df7e9d022f03d',
  restartScheduled: '5eb03494b6584516a5e9c6e1af7a8ca5',
});
const START_RECORD = /^(?:Starting|Started) /;

function refuse() {
  throw new Error(CODE);
}

function check(condition) {
  if (!condition) refuse();
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function ownData(value, keys) {
  check(plain(value) && Reflect.ownKeys(value).length === keys.length);
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    Object.defineProperty(result, key, { value: descriptor.value, enumerable: true, writable: true, configurable: true });
  }
  return result;
}

function copyJson(value, state = { nodes: 0, maxNodes: 200_000 }, depth = 0) {
  check(++state.nodes <= state.maxNodes && depth <= 16);
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') return value;
  if (typeof value === 'number') {
    check(Number.isSafeInteger(value));
    return value;
  }
  check(value !== null && typeof value === 'object' && !types.isProxy(value));
  if (Array.isArray(value)) {
    check(Object.getPrototypeOf(value) === Array.prototype && value.length <= 200_000 &&
      Reflect.ownKeys(value).length === value.length + 1);
    const result = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
      result.push(copyJson(descriptor.value, state, depth + 1));
    }
    return result;
  }
  check(Object.getPrototypeOf(value) === Object.prototype);
  const keys = Reflect.ownKeys(value);
  check(keys.every(key => typeof key === 'string'));
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    Object.defineProperty(result, key, {
      value: copyJson(descriptor.value, state, depth + 1), enumerable: true, writable: true, configurable: true,
    });
  }
  return result;
}

function exact(value, keys) {
  const result = ownData(value, keys);
  return copyJson(result);
}

function tick(value) {
  check(typeof value === 'string' && UINT.test(value));
  const number = BigInt(value);
  check(number <= U64);
  return number;
}

function clockFields(value) {
  const clock = exact(value, CLOCK_KEYS);
  const before = tick(clock.monotonicNs);
  const boot = tick(clock.boottimeNs);
  const after = tick(clock.monotonicAfterNs);
  const lower = boot - after > 0n ? boot - after : 0n;
  check(after >= before && after - before <= 10_000n && lower <= boot - before);
  return { clock, before, boot, after };
}

function same(left, right) {
  return linuxSuccessorEvidenceDigest(left) === linuxSuccessorEvidenceDigest(right);
}

function deepFreeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function chainSnapshot(value, observer) {
  const records = copyJson(value, { nodes: 0, maxNodes: 10_000_000 });
  check(Array.isArray(records) && records.length <= 200_000);
  let previous = ZERO;
  let lastAfter = 0n;
  let offsetLower = 0n;
  let sampler = null;
  let bootId = null;
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index];
    check(plain(record) && typeof record.kind === 'string' && Object.hasOwn(PAYLOADS, record.kind));
    exact(record, [...ENVELOPE, ...PAYLOADS[record.kind]]);
    check(record.schemaVersion === 1 && record.profile === PROFILE && record.index === index && record.previous === previous);
    check(typeof record.bootId === 'string' && BOOT.test(record.bootId));
    bootId ??= record.bootId;
    check(record.bootId === bootId);
    const currentSampler = exact(record.sampler, ['pid', 'startTicks']);
    check(Number.isSafeInteger(currentSampler.pid) && currentSampler.pid > 0 &&
      typeof currentSampler.startTicks === 'string' && /^[1-9][0-9]{0,19}$/.test(currentSampler.startTicks));
    sampler ??= currentSampler;
    check(same(currentSampler, sampler));
    const mono = tick(record.monotonicNs), boot = tick(record.boottimeNs), after = tick(record.monotonicAfterNs);
    check(after >= mono && after - mono <= 10_000n && mono >= lastAfter);
    const possibleLower = boot - after;
    if (possibleLower > offsetLower) offsetLower = possibleLower;
    check(offsetLower <= boot - mono);
    lastAfter = after;
    previous = linuxSuccessorEvidenceDigest(record);
    check(HEX.test(previous));
  }
  check(observer.failed !== true && observer.headSha256 === previous);
  if (records.length > 0) {
    check(observer.bootId === bootId && same(observer.sampler, sampler));
  }
  return records;
}

function validateRequest(requestValue, responseValue) {
  const request = exact(requestValue, REQUEST_KEYS);
  const response = exact(responseValue, RESPONSE_KEYS);
  check(request.schemaVersion === 1 && request.operation === 'stop-expect');
  const scope = exact(request.scope, SCOPE_KEYS);
  check(scope.guest === 'gjc-issue240-successor' && typeof scope.machineId === 'string' && HEX32.test(scope.machineId) &&
    typeof scope.bootId === 'string' && BOOT.test(scope.bootId) && typeof scope.serviceKey === 'string' &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(scope.serviceKey) && HEX.test(scope.registryInvocation));
  const transaction = exact(request.transaction, TRANSACTION_KEYS);
  check(Number.isSafeInteger(transaction.serviceGeneration) && transaction.serviceGeneration >= 2 &&
    ['update', 'rollback', 'uninstall'].includes(transaction.operation) &&
    typeof transaction.transactionId === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(transaction.transactionId) &&
    typeof transaction.transactionNonce === 'string' && HEX32.test(transaction.transactionNonce));
  const socket = exact(request.socket, SOCKET_KEYS);
  check(socket.localAddress === '127.0.0.1' && socket.remoteAddress === '127.0.0.1' &&
    Number.isSafeInteger(socket.localPort) && socket.localPort >= 1 && socket.localPort <= 65535 &&
    Number.isSafeInteger(socket.remotePort) && socket.remotePort >= 1 && socket.remotePort <= 65535 &&
    typeof socket.inode === 'string' && UINT.test(socket.inode) && socket.inode !== '0' &&
    Array.isArray(socket.fds) && socket.fds.length >= 1 && socket.fds.length <= 16 &&
    socket.fds.every((fd, index) => Number.isSafeInteger(fd) && fd >= 0 && (index === 0 || socket.fds[index - 1] < fd)));
  check(Number.isSafeInteger(request.trial) && request.trial >= 1 &&
    request.trial === transaction.serviceGeneration - 1 && Number.isSafeInteger(request.ordinal) && request.ordinal >= 1 &&
    typeof request.challenge === 'string' && HEX.test(request.challenge));
  const stopExpectedAtNs = tick(response.stopExpectedAtNs);
  check(typeof response.stopCommitment === 'string' && HEX.test(response.stopCommitment));
  const expected = linuxSuccessorEvidenceDigest({ scope, trial: request.trial, transaction, socket, ordinal: request.ordinal,
    challenge: request.challenge });
  check(response.stopCommitment === expected);
  return { request, response, scope, transaction, stopExpectedAtNs };
}

function transactionOfPosition(value) {
  const position = exact(value, STEP_POSITION_KEYS);
  check(Number.isSafeInteger(position.sequence) && position.sequence >= 1 &&
    Number.isSafeInteger(position.serviceGeneration) && position.serviceGeneration >= 2 &&
    typeof position.transactionId === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(position.transactionId) &&
    typeof position.transactionNonce === 'string' && HEX32.test(position.transactionNonce) &&
    Number.isSafeInteger(position.ordinal) && position.ordinal >= 0 && typeof position.action === 'string' &&
    typeof position.substep === 'string');
  return position;
}

function positionMatches(position, transaction) {
  return position.serviceGeneration === transaction.serviceGeneration &&
    position.transactionId === transaction.transactionId && position.transactionNonce === transaction.transactionNonce;
}

function stepFences(records) {
  return records.map((record, index) => record.kind === 'step-fence'
    ? { index, position: transactionOfPosition(record.nextEntryPosition), record }
    : null).filter(Boolean);
}

function sampleFences(records) {
  const result = [];
  let stopping = false;
  for (let index = 0; index < records.length; index += 1) {
    if (records[index].kind === 'excerpt') refuse();
    if (records[index].kind === 'registry-stop') stopping = true;
    if (records[index].kind !== 'sample') continue;
    check(index + 1 < records.length && records[index + 1].kind === 'excerpt');
    const process = sampleProcess(records[index], stopping);
    if (process === null) stopping = false;
    result.push({
      process,
      k: result.length,
      sampleIndex: index,
      excerptIndex: index + 1,
      sample: records[index],
      excerpt: records[index + 1],
      mono: tick(records[index].monotonicNs),
      boot: tick(records[index].boottimeNs),
      after: tick(records[index].monotonicAfterNs),
    });
    index += 1;
  }
  check(result.length > 0);
  for (let index = 1; index < result.length; index += 1) {
    const monoGap = result[index].after - result[index - 1].mono;
    const bootGap = result[index].boot - result[index - 1].boot;
    check(monoGap > 0n && bootGap > 0n && monoGap <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.looseGapNs &&
      bootGap <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.looseGapNs);
  }
  return result;
}

function unitFromSample(sample) {
  const manager = sample.manager;
  check(plain(manager) && typeof manager.ControlGroup === 'string');
  const match = /^\/system\.slice\/(gjc-remote-daemon@[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.service)$/.exec(manager.ControlGroup);
  check(match);
  return match[1];
}

function journalRows(fences, bootId) {
  const result = [];
  let previousTo = null;
  let lastSequence = -1n;
  for (const fence of fences) {
    const excerpt = fence.excerpt;
    check(Array.isArray(excerpt.records));
    const fromMatch = typeof excerpt.fromCursor === 'string' && CURSOR.exec(excerpt.fromCursor);
    const toMatch = typeof excerpt.toCursor === 'string' && CURSOR.exec(excerpt.toCursor);
    check(fromMatch && toMatch && fromMatch[3] === bootId.replaceAll('-', '') && toMatch[3] === fromMatch[3] &&
      fromMatch[1] === toMatch[1] && (previousTo === null || excerpt.fromCursor === previousTo));
    previousTo = excerpt.toCursor;
    const range = exact(excerpt.range, RANGE_KEYS);
    const first = tick(range.firstSeqnum), last = tick(range.lastSeqnum);
    const from = BigInt(`0x${fromMatch[2]}`), to = BigInt(`0x${toMatch[2]}`);
    check(range.seqnumId === fromMatch[1] && first === from + 1n && last === to &&
      Number.isSafeInteger(range.count) && range.count >= 0 && BigInt(range.count) === last - first + 1n &&
      range.lossNotices === 0 && (range.count !== 0 || excerpt.fromCursor === excerpt.toCursor));
    for (const rowValue of excerpt.records) {
      check(plain(rowValue));
      const row = copyJson(rowValue);
      const keys = Reflect.ownKeys(row);
      check(JOURNAL_REQUIRED.every(key => keys.includes(key)) &&
        keys.every(key => JOURNAL_REQUIRED.includes(key) || JOURNAL_OPTIONAL.includes(key)));
      for (const key of keys) check(typeof row[key] === 'string' && row[key].length <= 4096);
      const sequence = tick(row.__SEQNUM);
      const rowCursor = typeof row.__CURSOR === 'string' && CURSOR.exec(row.__CURSOR);
      check(row._PID === '1' && row._BOOT_ID === bootId.replaceAll('-', '') && row.__SEQNUM_ID === range.seqnumId &&
        /^[0-7]$/.test(row.PRIORITY) && rowCursor && rowCursor[1] === range.seqnumId &&
        BigInt(`0x${rowCursor[2]}`) === sequence && sequence >= first && sequence <= last && sequence > lastSequence);
      lastSequence = sequence;
      const eventNs = tick(row.__MONOTONIC_TIMESTAMP) * 1000n;
      check(eventNs <= fence.mono + 999n);
      result.push({ row, sequence, eventNs, fenceIndex: fence.k, excerptIndex: fence.excerptIndex });
    }
  }
  return result;
}

// `stopping` holds from an announced stop to the first sample without the
// process. deriveRetirement pins the process identity over that interval.
function sampleProcess(sample, stopping = false) {
  check(plain(sample) && typeof sample.cgroupExists === 'boolean');
  const manager = exact(sample.manager, MANAGER_KEYS);
  for (const key of MANAGER_KEYS) check(typeof manager[key] === 'string' && manager[key].length <= 256);
  for (const key of MANAGER_NUMBER_KEYS) tick(manager[key]);
  check(/^(?:[0-9a-f]{32})?$/.test(manager.InvocationID) && manager.Result === 'success' &&
    sample.managerLogLevel === 'info' && sample.unitLogLevelMax === '-1');
  const objects = exact(sample.objects, OBJECT_KEYS);
  for (const key of OBJECT_KEYS) {
    if (objects[key] === null) continue;
    const facts = exact(objects[key], FACT_KEYS);
    for (const name of ['dev', 'ino', 'mode', 'uid']) tick(facts[name]);
    check(typeof facts.sha256 === 'string' && HEX.test(facts.sha256));
  }
  if (sample.process === null) {
    check(manager.MainPID === '0' && manager.ActiveState === 'inactive' && manager.SubState === 'dead' &&
      (manager.LoadState === 'loaded' || manager.LoadState === 'not-found') && sample.cgroupExists === false);
    if (manager.LoadState === 'not-found') {
      check(manager.InvocationID === '' && manager.ExecMainPID === '0' &&
        manager.ExecMainStartTimestampMonotonic === '0' && manager.ControlGroup === '' && manager.UnitFileState === '');
    }
    return null;
  }
  const process = exact(sample.process, ['pid', 'startTicks']);
  check(Number.isSafeInteger(process.pid) && process.pid > 0 && typeof process.startTicks === 'string' &&
    /^[1-9][0-9]{0,19}$/.test(process.startTicks) && manager.MainPID === String(process.pid) &&
    manager.ExecMainPID === String(process.pid) && manager.LoadState === 'loaded' && sample.cgroupExists === true &&
    ((manager.ActiveState === 'active' && manager.SubState === 'running') ||
      (stopping && manager.ActiveState === 'deactivating' && manager.SubState === 'stop-sigterm')));
  return process;
}

function kindOf(row, unit) {
  if (row.MESSAGE_ID === ID.started && row.JOB_TYPE === 'start' && row.JOB_RESULT === 'done') return 'started';
  if (row.MESSAGE_ID === ID.stopping && row.JOB_TYPE === 'stop' && row.JOB_RESULT === undefined) return 'stopping';
  if (row.MESSAGE_ID === ID.success && row.MESSAGE === `${unit}: Deactivated successfully.`) return 'deactivated';
  if (row.MESSAGE_ID === ID.stopped && row.JOB_TYPE === 'stop' && row.JOB_RESULT === 'done') return 'stopped';
  return 'other';
}

const startLike = row => row.JOB_TYPE === 'start' || row.MESSAGE_ID === ID.starting || row.MESSAGE_ID === ID.started ||
  START_RECORD.test(row.MESSAGE);
const failedLike = row => row.MESSAGE_ID === ID.failed || /entered failed state|Failed to start/.test(row.MESSAGE);
const restartLike = row => row.MESSAGE_ID === ID.restartScheduled || /Scheduled restart job/.test(row.MESSAGE);

function cleanRow(row) {
  return Number(row.PRIORITY) >= 5 && (row.JOB_RESULT === undefined || row.JOB_RESULT === 'done') &&
    !/timed out\. Killing\.|Killing process/.test(row.MESSAGE) && row.MESSAGE_ID !== ID.processExit &&
    !/Main process exited/.test(row.MESSAGE) && row.MESSAGE_ID !== ID.failureResult && !/Failed with result/.test(row.MESSAGE);
}

function findStopProof(records, stopIndex, transaction) {
  const fences = stepFences(records).filter(item => positionMatches(item.position, transaction));
  const stoppedAction = fences.find(item => item.index < stopIndex && item.position.action === 'stop-old' &&
    item.position.substep === 'action');
  const stoppedObserved = fences.find(item => item.index > stopIndex && item.position.action === 'stop-old' &&
    item.position.substep === 'observed');
  const quiescenceAction = fences.find(item => item.index > stopIndex && item.position.action === 'prove-quiescence' &&
    item.position.substep === 'action');
  const quiescenceObserved = fences.find(item => item.index > stopIndex && item.position.action === 'prove-quiescence' &&
    item.position.substep === 'observed');
  if (stoppedAction === undefined || stoppedObserved === undefined || quiescenceAction === undefined ||
      quiescenceObserved !== undefined || !(stoppedAction.index < stopIndex && stopIndex < stoppedObserved.index &&
      stoppedObserved.index < quiescenceAction.index)) return null;
  return { stoppedAction, stoppedObserved, quiescenceAction };
}

// The controller sends this over the authenticated link while it holds the
// locks; the observer never opens CONTROL. The controller has replayed the whole
// journal. Here only the published head and its last four entries are matched
// against the observer's own step fences, never a proposed step.
function checkPublishedStop(value, proof, records, request) {
  const journal = exact(value, ['head', 'tail', 'pending']);
  const head = journal.head;
  validateServiceJournalHead(head);
  check(journal.pending === null && Array.isArray(journal.tail) && journal.tail.length === 4 &&
    head.sequence === proof.quiescenceAction.position.sequence && head.serviceKey === request.scope.serviceKey &&
    head.platform === 'linux' && head.architecture === 'x64' && head.component === 'daemon' &&
    positionMatches(head, request.transaction));
  const tail = stepFences(records).slice(-4);
  check(tail.length === 4 && tail[0].index === proof.stoppedAction.index && tail[1].index === proof.stoppedObserved.index &&
    tail[2].position.action === 'prove-quiescence' && tail[2].position.substep === 'intent' &&
    tail[3].index === proof.quiescenceAction.index);
  let previous = tail[0].record.previousJournalFingerprint;
  for (const [i, fence] of tail.entries()) {
    const sequence = head.sequence - 3 + i;
    check(plain(journal.tail[i]) && fence.position.sequence === sequence && positionMatches(fence.position, request.transaction));
    const { transactionFingerprint, ...entry } = journal.tail[i];
    check(entry.schemaVersion === 4 && entry.profile === 'linux-daemon-successor-v1' &&
      entry.serviceKey === head.serviceKey && entry.operation === request.transaction.operation &&
      positionMatches(entry, request.transaction) && entry.action === fence.position.action &&
      entry.substep === fence.position.substep && entry.ordinal === fence.position.ordinal &&
      entry.previousJournalFingerprint === previous && fence.record.previousJournalFingerprint === previous &&
      entry.fenceHeadSha256 === linuxSuccessorEvidenceDigest(fence.record) &&
      transactionFingerprint === linuxSuccessorEvidenceDigest(entry));
    if (i === 3) check(previous === head.previousJournalFingerprint);
    previous = transactionFingerprint;
  }
  check(previous === head.transactionFingerprint);
}

function deriveRetirement(records, stopIndex, stopRequest, stopResponse) {
  const fences = sampleFences(records);
  const rows = journalRows(fences, records[stopIndex].bootId);
  const tx = stopRequest.transaction;
  const proof = findStopProof(records, stopIndex, tx);
  if (proof === null) return null;
  const before = fences.filter(fence => fence.sampleIndex < stopIndex);
  const runningFence = before.findLast(fence => fence.process !== null);
  check(runningFence !== undefined);
  const process = runningFence.process;
  const unit = unitFromSample(runningFence.sample);
  const invocation = runningFence.sample.manager.InvocationID;
  check(HEX32.test(invocation) && runningFence.sample.managerLogLevel === 'info' &&
    runningFence.sample.unitLogLevelMax === '-1');
  const dispatch = tick(stopResponse.stopExpectedAtNs);
  const after = fences.filter(fence => fence.sampleIndex > stopIndex);
  const stoppedAt = proof.stoppedObserved.index;
  const observed = after.find(fence => fence.sampleIndex === stoppedAt - 2);
  check(observed !== undefined && observed.process === null &&
    observed.sample.manager.MainPID === '0' && observed.sample.cgroupExists === false);
  const exitOffset = after.findIndex(fence => fence.process === null);
  if (exitOffset < 0) {
    if (fences.at(-1).after <= dispatch + LINUX_SUCCESSOR_RETIREMENT_LIMITS.stopNs) return null;
    refuse();
  }
  const exitFence = after[exitOffset];
  const lastAlive = [...before, ...after.slice(0, exitOffset)].findLast(fence => fence.process !== null);
  check(lastAlive !== undefined);
  const identity = lastAlive.process;
  check(identity.pid === process.pid && identity.startTicks === process.startTicks &&
    lastAlive.sample.manager.InvocationID === invocation);
  for (const fence of after.slice(0, exitOffset)) {
    const observed = fence.process;
    check(observed !== null && observed.pid === process.pid && observed.startTicks === process.startTicks &&
      fence.sample.manager.InvocationID === invocation);
  }
  const exit = exitFence.after;
  check(exit >= dispatch && exit - dispatch <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.stopNs);
  for (const fence of after.slice(exitOffset)) {
    check(fence.process === null && fence.sample.managerLogLevel === 'info' &&
      fence.sample.unitLogLevelMax === '-1');
  }
  const quietOffset = after.findIndex((fence, index) => index > exitOffset &&
    fence.mono - exit >= LINUX_SUCCESSOR_RETIREMENT_LIMITS.quietNs &&
    fence.boot - exitFence.boot >= LINUX_SUCCESSOR_RETIREMENT_LIMITS.quietNs);
  if (quietOffset < 0) return null;
  const quietFence = after[quietOffset];
  const interval = [...before, ...after.slice(0, quietOffset + 1)];
  const lastAliveIndex = interval.findIndex(fence => fence.sampleIndex === lastAlive.sampleIndex);
  const quietIndex = interval.findIndex(fence => fence.sampleIndex === quietFence.sampleIndex);
  check(lastAliveIndex >= 0 && quietIndex > lastAliveIndex);
  let maxSampleGap = 0n;
  for (let index = lastAliveIndex + 1; index <= quietIndex; index += 1) {
    const monoGap = interval[index].after - interval[index - 1].mono;
    const bootGap = interval[index].boot - interval[index - 1].boot;
    check(monoGap <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.intervalGapNs &&
      bootGap <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.intervalGapNs);
    if (monoGap > maxSampleGap) maxSampleGap = monoGap;
  }
  const stopRows = rows.filter(item => item.excerptIndex > stopIndex && item.row.UNIT === unit &&
    item.row.INVOCATION_ID === invocation);
  const stopping = stopRows.filter(item => kindOf(item.row, unit) === 'stopping');
  const deactivated = stopRows.filter(item => kindOf(item.row, unit) === 'deactivated');
  const stopped = stopRows.filter(item => kindOf(item.row, unit) === 'stopped');
  if (stopping.length === 0 || deactivated.length === 0 || stopped.length === 0) {
    if (fences.at(-1).after <= dispatch + LINUX_SUCCESSOR_RETIREMENT_LIMITS.stopNs) return null;
    refuse();
  }
  check(stopping.length === 1 && deactivated.length === 1 && stopped.length === 1 &&
    stopping[0].sequence < deactivated[0].sequence && deactivated[0].sequence < stopped[0].sequence &&
    stopping[0].eventNs + 999n >= dispatch && stopped[0].eventNs <= dispatch + LINUX_SUCCESSOR_RETIREMENT_LIMITS.stopNs &&
    stopping[0].excerptIndex > stopIndex && deactivated[0].excerptIndex > stopIndex &&
    stopped[0].excerptIndex > stopIndex && stopped[0].excerptIndex < stoppedAt &&
    stopped[0].fenceIndex <= quietFence.k);
  for (const item of rows) {
    if (item.row.UNIT !== unit || item.excerptIndex <= stopIndex) continue;
    check(cleanRow(item.row));
    check(item.sequence < stopped[0].sequence ||
      !(startLike(item.row) || failedLike(item.row) || restartLike(item.row)));
  }
  check(quietFence.sample.cgroupExists === false && quietFence.sample.process === null);
  return {
    dispatchAtNs: stopResponse.stopExpectedAtNs,
    exitedAtNs: String(exit),
    quietUntilNs: String(quietFence.mono),
    maxSampleGapNs: String(maxSampleGap),
    proof,
  };
}

function sameRecord(left, right) {
  return linuxSuccessorEvidenceDigest(left) === linuxSuccessorEvidenceDigest(right);
}

function pending(stopCommitment, retryable) {
  return Object.freeze({
    pending: true,
    retryable,
    phase: retryable ? 'waiting-for-quiet' : 'acknowledgement-unknown',
    stopCommitment,
  });
}

/**
 * Bind stop and retirement exchanges to the observer's single durable chain.
 * `readChain()` must return that chain's complete record array; the observer's
 * live head is checked on every read so a second writer or stale copy is refused.
 */
export function createLinuxSuccessorRetirement(input) {
  const options = ownData(input, ['observer', 'observerClient', 'readChain']);
  const observer = options.observer;
  const observerClient = options.observerClient;
  const readChain = options.readChain;
  check(plain(observer) && typeof observer.sampleFence === 'function' && typeof observer.observeClocks === 'function' &&
    typeof observer.appendPreparedRecord === 'function' && typeof observer.headSha256 === 'string' &&
    typeof observer.bootId === 'string');
  check(plain(observerClient) && typeof observerClient.verifyStop === 'function' && typeof observerClient.seal === 'function' &&
    typeof observerClient.send === 'function' && typeof readChain === 'function');

  let busy = false;
  let poisoned = false;
  const verifiedStops = new Map();
  const attempted = new Set();
  const acknowledgements = new Map();

  async function exclusive(operation) {
    check(!busy);
    busy = true;
    try {
      return await operation();
    } finally {
      busy = false;
    }
  }

  async function readVerifiedChain() {
    let value;
    try { value = await readChain(); } catch { refuse(); }
    return chainSnapshot(value, observer);
  }

  async function appendRecord(kind, payload, expectedPrevious) {
    const before = await readVerifiedChain();
    check(observer.headSha256 === expectedPrevious && (before.length === 0 ? ZERO :
      linuxSuccessorEvidenceDigest(before.at(-1))) === expectedPrevious);
    const token = observer.observeClocks();
    const { clock } = clockFields(token);
    const record = {
      schemaVersion: 1,
      profile: PROFILE,
      index: before.length,
      previous: expectedPrevious,
      kind,
      bootId: observer.bootId,
      sampler: copyJson(observer.sampler),
      monotonicNs: clock.monotonicNs,
      boottimeNs: clock.boottimeNs,
      monotonicAfterNs: clock.monotonicAfterNs,
      ...copyJson(payload),
    };
    try {
      const appended = await observer.appendPreparedRecord(record, token);
      check(sameRecord(appended, record));
      const after = await readVerifiedChain();
      check(after.length === before.length + 1 && sameRecord(after.at(-1), record));
      return { record, headSha256: observer.headSha256 };
    } catch {
      poisoned = true;
      refuse();
    }
  }

  async function verifyFenceAppend(before, result) {
    const after = await readVerifiedChain();
    const sampled = exact(result, ['sample', 'excerpt', 'headSha256']);
    check(after.length === before.length + 2 && after.at(-2).kind === 'sample' && after.at(-1).kind === 'excerpt' &&
      sameRecord(after.at(-2), sampled.sample) && sameRecord(after.at(-1), sampled.excerpt) &&
      sampled.headSha256 === observer.headSha256);
    return after;
  }

  async function recordStop(inputValue) {
    return exclusive(async () => {
      check(!poisoned);
      const values = ownData(inputValue, ['request', 'response', 'observerMac']);
      const checked = validateRequest(values.request, values.response);
      check(typeof values.observerMac === 'string' && HEX.test(values.observerMac));
      if (verifiedStops.has(checked.response.stopCommitment) ||
          [...verifiedStops.keys()].some(key => !acknowledgements.has(key))) refuse();
      let authenticated = false;
      try { authenticated = observerClient.verifyStop(checked.request, checked.response, values.observerMac) === true; } catch {}
      check(authenticated);
      const before = await readVerifiedChain();
      check(!before.some(record => record.kind === 'registry-stop' &&
        record.response.stopCommitment === checked.response.stopCommitment));
      check(!before.some(record => ['registry-stop', 'registry-retire'].includes(record.kind) &&
        record.request.challenge === checked.request.challenge));
      const preceding = stepFences(before).filter(item => item.position.action === 'stop-old' &&
        item.position.substep === 'action' && positionMatches(item.position, checked.transaction)).at(-1);
      check(preceding !== undefined && tick(preceding.record.monotonicNs) <= checked.stopExpectedAtNs);
      const captured = await observer.sampleFence();
      const afterFence = await verifyFenceAppend(before, captured);
      const sampledProcess = sampleProcess(afterFence.at(-2));
      check(sampledProcess !== null && afterFence.at(-2).managerLogLevel === 'info' &&
        afterFence.at(-2).unitLogLevelMax === '-1' && afterFence.at(-2).manager.InvocationID.length === 32 &&
        unitFromSample(afterFence.at(-2)) === `gjc-remote-daemon@${checked.scope.serviceKey}.service` &&
        tick(afterFence.at(-2).monotonicNs) >= checked.stopExpectedAtNs);
      const stop = await appendRecord('registry-stop', { request: checked.request, response: checked.response }, observer.headSha256);
      verifiedStops.set(checked.response.stopCommitment, { request: checked.request, response: checked.response });
      return Object.freeze({ stopCommitment: checked.response.stopCommitment, headSha256: stop.headSha256 });
    });
  }

  async function retire(inputValue) {
    return exclusive(async () => {
      const values = ownData(inputValue, ['stopCommitment', 'journal']);
      const stopCommitment = values.stopCommitment;
      check(typeof stopCommitment === 'string' && HEX.test(stopCommitment) && verifiedStops.has(stopCommitment));
      if (acknowledgements.has(stopCommitment)) return acknowledgements.get(stopCommitment);
      if (attempted.has(stopCommitment)) return pending(stopCommitment, false);
      check(!poisoned);
      const storedStop = verifiedStops.get(stopCommitment);
      // Too early to retire: answer without re-reading the whole chain. The
      // observer's own schedule keeps sampling, not this request.
      if (clockFields(observer.observeClocks()).before <
          tick(storedStop.response.stopExpectedAtNs) + 65_000_000_000n) return pending(stopCommitment, true);
      const before = await readVerifiedChain();
      const stopPositions = before.map((record, index) => record.kind === 'registry-stop' &&
        record.response.stopCommitment === stopCommitment ? index : -1).filter(index => index >= 0);
      check(stopPositions.length === 1);
      const stopIndex = stopPositions[0];
      const stopRecord = before[stopIndex];
      check(same(stopRecord.request, storedStop.request) && same(stopRecord.response, storedStop.response));
      const proof = findStopProof(before, stopIndex, storedStop.request.transaction);
      if (proof === null) return pending(stopCommitment, true);
      if (before.some((record, index) => index > stopIndex && record.kind === 'registry-retire' &&
        record.request.stopCommitment === stopCommitment)) refuse();
      const captured = await observer.sampleFence();
      const records = await verifyFenceAppend(before, captured);
      const evidenceHead = observer.headSha256;
      const derived = deriveRetirement(records, stopIndex, storedStop.request, storedStop.response);
      if (derived === null) return pending(stopCommitment, true);
      if (tick(derived.maxSampleGapNs) === 0n) return pending(stopCommitment, true);
      const latestSample = records.at(-2);
      const dispatch = tick(storedStop.response.stopExpectedAtNs);
      if (tick(latestSample.monotonicNs) < dispatch + 65_000_000_000n) {
        return pending(stopCommitment, true);
      }
      const fields = {
        trial: storedStop.request.trial,
        transaction: storedStop.request.transaction,
        stopCommitment,
        dispatchAtNs: derived.dispatchAtNs,
        exitedAtNs: derived.exitedAtNs,
        quietUntilNs: derived.quietUntilNs,
        maxSampleGapNs: derived.maxSampleGapNs,
        forced: false,
        evidenceSha256: evidenceHead,
      };
      let envelope;
      try { envelope = exact(observerClient.seal('retired', fields), ['channel', 'body', 'mac']); } catch { refuse(); }
      check(envelope.channel === 'observer' && typeof envelope.mac === 'string' && HEX.test(envelope.mac));
      const request = exact(envelope.body, [
        'schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'stopCommitment', 'dispatchAtNs', 'exitedAtNs',
        'quietUntilNs', 'maxSampleGapNs', 'forced', 'evidenceSha256', 'challenge',
      ]);
      check(request.schemaVersion === 1 && request.operation === 'retired' && same(request.scope, storedStop.request.scope) &&
        request.trial === fields.trial && same(request.transaction, fields.transaction) &&
        request.stopCommitment === stopCommitment && request.dispatchAtNs === fields.dispatchAtNs &&
        request.exitedAtNs === fields.exitedAtNs && request.quietUntilNs === fields.quietUntilNs &&
        request.maxSampleGapNs === fields.maxSampleGapNs && request.forced === false &&
        request.evidenceSha256 === evidenceHead && typeof request.challenge === 'string' && HEX.test(request.challenge));
      check(!records.some(record => ['registry-stop', 'registry-retire'].includes(record.kind) &&
        record.request.challenge === request.challenge));
      checkPublishedStop(values.journal, proof, records, storedStop.request);
      check(observer.headSha256 === evidenceHead);
      const sendClock = clockFields(observer.observeClocks());
      check(sendClock.before >= dispatch + 65_000_000_000n);
      attempted.add(stopCommitment);
      try {
        const responseValue = await observerClient.send(envelope);
        const response = exact(responseValue, ['retirementCommitment', 'closedAtNs']);
        const closedAt = tick(response.closedAtNs);
        check(typeof response.retirementCommitment === 'string' && HEX.test(response.retirementCommitment) &&
          closedAt >= dispatch && closedAt - dispatch <= LINUX_SUCCESSOR_RETIREMENT_LIMITS.stopNs &&
          response.retirementCommitment === linuxSuccessorEvidenceDigest({ statement: request, closedAtNs: response.closedAtNs }));
        const clockToken = observer.observeClocks();
        const { clock: ackClock, before: ackAt } = clockFields(clockToken);
        check(ackAt >= dispatch + 65_000_000_000n && ackAt >= closedAt + LINUX_SUCCESSOR_RETIREMENT_LIMITS.quietNs);
        const current = await readVerifiedChain();
        check(current.length === records.length && observer.headSha256 === evidenceHead &&
          linuxSuccessorEvidenceDigest(current.at(-1)) === evidenceHead);
        const record = {
          schemaVersion: 1,
          profile: PROFILE,
          index: current.length,
          previous: evidenceHead,
          kind: 'registry-retire',
          bootId: observer.bootId,
          sampler: copyJson(observer.sampler),
          monotonicNs: ackClock.monotonicNs,
          boottimeNs: ackClock.boottimeNs,
          monotonicAfterNs: ackClock.monotonicAfterNs,
          request,
          response,
        };
        const appended = await observer.appendPreparedRecord(record, clockToken);
        check(sameRecord(appended, record));
        const after = await readVerifiedChain();
        check(after.length === current.length + 1 && sameRecord(after.at(-1), record));
        deepFreeze(request);
        deepFreeze(response);
        const { request: sealedRequest, response: sealedResponse, ...envelopeFields } = record;
        const acknowledgement = Object.freeze({ stopCommitment, request: sealedRequest, response: sealedResponse,
          envelope: deepFreeze(envelopeFields), headSha256: observer.headSha256 });
        acknowledgements.set(stopCommitment, acknowledgement);
        return acknowledgement;
      } catch {
        if (observer.failed === true) poisoned = true;
        return pending(stopCommitment, false);
      }
    });
  }

  return Object.freeze({ recordStop, retire });
}
