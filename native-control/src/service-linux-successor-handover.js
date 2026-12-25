import { types } from 'node:util';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { inspectLinuxSuccessorHandoverEvidence } from '../../scripts/linux-successor-evidence.mjs';
import { inspectLinuxSuccessorRecoveryBoundary } from './service-linux-successor-recovery.js';

const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxNodes: 200000 };
const HEX = /^[0-9a-f]{64}$/;
const SOCKET_FIELDS = Object.freeze(['localAddress', 'localPort', 'remoteAddress', 'remotePort', 'inode', 'fds']);
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const lengthOf = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;

function check(condition) {
  if (!condition) throw new Error('invalid handover boundary');
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function own(value, required, optional = []) {
  check(plain(value));
  const keys = Reflect.ownKeys(value);
  check(keys.length >= required.length && keys.length <= required.length + optional.length &&
    keys.every(key => typeof key === 'string' && (required.includes(key) || optional.includes(key))) &&
    required.every(key => keys.includes(key)));
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
    result[key] = descriptor.value;
  }
  return result;
}

function copyBytes(value) {
  check(!types.isProxy(value) && Buffer.isBuffer(value) && !types.isSharedArrayBuffer(bufferOf.call(value)));
  const length = lengthOf.call(value);
  check(length > 0 && length <= 16 << 20);
  const result = Buffer.alloc(length);
  result.set(value);
  return result;
}

function copyData(value, depth = 0, nodes = { count: 0 }, active = new Set()) {
  check(++nodes.count <= LIMITS.maxNodes && depth <= LIMITS.maxDepth);
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    nodes.bytes = (nodes.bytes ?? 0) + Buffer.byteLength(value, 'utf8');
    check(nodes.bytes <= LIMITS.maxBytes);
    return value;
  }
  if (typeof value === 'number') {
    check(Number.isSafeInteger(value));
    return value;
  }
  check(value !== null && typeof value === 'object' && !types.isProxy(value) && !active.has(value));
  active.add(value);
  try {
    if (Array.isArray(value)) {
      check(Object.getPrototypeOf(value) === Array.prototype && Reflect.ownKeys(value).length === value.length + 1);
      const result = [];
      for (let index = 0; index < value.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        check(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
        result.push(copyData(descriptor.value, depth + 1, nodes, active));
      }
      return result;
    }
    check(Object.getPrototypeOf(value) === Object.prototype);
    const result = {};
    for (const key of Reflect.ownKeys(value)) {
      check(typeof key === 'string');
      nodes.bytes = (nodes.bytes ?? 0) + Buffer.byteLength(key, 'utf8');
      check(nodes.bytes <= LIMITS.maxBytes);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      check(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
      Object.defineProperty(result, key, { value: copyData(descriptor.value, depth + 1, nodes, active),
        enumerable: true, writable: true, configurable: true });
    }
    return result;
  } finally {
    active.delete(value);
  }
}

function same(left, right) {
  return canonicalJsonHash(left, LIMITS) === canonicalJsonHash(right, LIMITS);
}

function refuse() {
  throw Object.assign(new Error('Linux successor handover boundary refused'), {
    code: 'SERVICE_PENDING', writes: 0, ambiguous: false,
  });
}

// Re-run before opening the locked session and under its locks. The growing
// observer chain is checked only through the historical predecessor-retirement
// fence; this returns evidence for a caller's later CAS append, never authority.
export function inspectLinuxSuccessorHandoverBoundary(input) {
  try {
    const fields = own(input, ['fixedPrefix', 'growingEvidence', 'observerStop'], ['expectedRetirementFenceSha256']);
    const fixedPrefix = fields.fixedPrefix;
    const fixed = inspectLinuxSuccessorRecoveryBoundary(fixedPrefix);
    check(fixed.scope === 'checkpoint-only' && fixed.writes === 0 && ['R1', 'R2'].includes(fixed.point));

    const fixedFields = own(fixedPrefix, ['machine', 'boot', 'sampler', 'checkpoint', 'verifiedG1MarkerSha256',
      'originalDelegationBytes', 'requestBytes', 'control', 'records', 'headSha256']);
    const checkpoint = own(fixedFields.checkpoint, ['point', 'journal', 'fenceHeadSha256', 'predecessor']);
    check(checkpoint.point === fixed.point);
    const pinnedJournal = own(checkpoint.journal, ['document', 'retained']);

    const growing = own(fields.growingEvidence, ['records', 'headSha256', 'journal', 'recoveryDelegationSha256']);
    check(growing.recoveryDelegationSha256 === null);
    const liveJournal = own(growing.journal, ['document', 'retained']);
    check(copyBytes(pinnedJournal.document).equals(copyBytes(liveJournal.document)) &&
      copyBytes(pinnedJournal.retained).equals(copyBytes(liveJournal.retained)));

    const fixedRecords = fixedFields.records;
    check(Array.isArray(fixedRecords) && !types.isProxy(fixedRecords) && Array.isArray(growing.records) &&
      !types.isProxy(growing.records) && growing.records.length > fixedRecords.length);
    const validated = inspectLinuxSuccessorHandoverEvidence({
      records: growing.records,
      headSha256: growing.headSha256,
      journal: growing.journal,
      checkpoint,
      recoveryDelegationSha256: null,
    });
    // Both chains have been replayed; the historical head commits the entire prefix.
    check(canonicalJsonHash(growing.records[fixedRecords.length - 1], LIMITS) === fixedFields.headSha256);
    check(validated.scope === 'handover-preflight-evidence' && validated.point === fixed.point && validated.writes === 0 &&
      validated.headSha256 === growing.headSha256 && validated.bootId === fixedFields.boot &&
      same(validated.sampler, fixedFields.sampler));
    if (fixed.point === 'R2') {
      const stopInput = own(fields.observerStop, ['request', 'response']);
      const observerStop = { request: copyData(stopInput.request), response: copyData(stopInput.response) };
      own(observerStop.request.socket, SOCKET_FIELDS);
      check(same(observerStop, validated.observerStop));
    } else {
      check(fields.observerStop === null && validated.observerStop === null);
    }
    if (Object.hasOwn(fields, 'expectedRetirementFenceSha256')) {
      const expectedFence = fields.expectedRetirementFenceSha256;
      check(typeof expectedFence === 'string' && HEX.test(expectedFence) &&
        expectedFence === validated.retirementFenceSha256);
    }

    return Object.freeze({
      scope: 'handover-preflight-evidence', point: fixed.point, writes: 0,
      checkpointHeadFingerprint: validated.checkpointHeadFingerprint,
      checkpointFenceHeadSha256: validated.checkpointFenceHeadSha256,
      observerStop: validated.observerStop,
      stopExpectedAtNs: validated.stopExpectedAtNs,
      stopCommitment: validated.stopCommitment,
      socket: validated.observerStop?.request.socket ?? null,
      predecessor: validated.predecessor,
      retirementEventSeqnum: validated.retirementEventSeqnum,
      retirementFenceSha256: validated.retirementFenceSha256,
      headSha256: validated.headSha256,
      casHeadSha256: validated.headSha256,
      bootId: validated.bootId,
      sampler: validated.sampler,
    });
  } catch {
    refuse();
  }
}
