// Offline verifier for the sampled evidence profile `linux-daemon-successor-sampled-v1`.
// No filesystem, process, clock, signal or network access. The head digest of the
// hash chain, the journal commitment and (for a hand-over) the digest of the
// recovery delegation are independent inputs: none of them can be derived from
// the chain or journal under review.
//
// This is a LOWER assurance profile than the G001 exact-stop observation. It
// holds no pidfd, cgroup event descriptor or bus subscription and proves
// nothing about the time between two samples. Its records are not G001
// evidence: verifyExactStopEvidence refuses them and this verifier refuses its
// inputs. Every value in a record is a statement of the sampling process. The
// verifier checks that the statements are consistent with each other, with the
// registry's rules and with the journal; it cannot check them against the guest.
//
// What the sampler states about each UNFILTERED journal range (the range
// between two consecutive cursors, read without any unit filter): the sequence
// number domain, the first and last sequence number, the number of records the
// unfiltered read returned, and the number of journal loss or suppression
// notices (journald "Journal missed messages" e9bf28e6e834481bb6f48f548ad13606,
// "Messages from a service were suppressed" a596d6fe7bfa4994828e72309e95d61e)
// found in it. The verifier checks that the range is contiguous (count equals
// last - first + 1, first follows the previous cursor, last is the new cursor)
// and that the sampler found no notice. It cannot re-read the journal.
import { types } from 'node:util';
import { assertStrictText, canonicalJsonHash, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { inspectLinuxSuccessorJournal } from './linux-successor-journal.mjs';

export const LINUX_SUCCESSOR_EVIDENCE_PROFILE = 'linux-daemon-successor-sampled-v1';
// stopNs, quietNs and intervalGapNs equal LINUX_SUCCESSOR_PEER_LIMITS of the
// registry fixture. looseGapNs is a decision of this profile (the ADR leaves the
// bound outside the one-second interval to it); it is not a registry value.
// clockBracketNs bounds each monotonic-before/after read pair.
export const LINUX_SUCCESSOR_EVIDENCE_LIMITS = Object.freeze({
  stopNs: 35_000_000_000n, quietNs: 30_000_000_000n, intervalGapNs: 1_000_000_000n, looseGapNs: 10_000_000_000n,
  clockBracketNs: 10_000n,
});
export const LINUX_SUCCESSOR_EVIDENCE_NOT_SHOWN = Object.freeze([
  'original-process-held-and-seen-to-exit', 'exit-time-finer-than-sample-gap',
  'daemon-handled-sigterm', 'signal-from-another-local-process',
  'exclusive-controller-locks', 'recovery-delegation-authentication', 'resumption-authority',
]);

const recordLimits = { maxBytes: 1 << 20, maxDepth: 16, maxNodes: 200000 };
const chainLimits = { maxBytes: 256 << 20, maxDepth: 16, maxNodes: 10_000_000 };
const journalLimits = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const recordBytes = 1 << 20;
const MAX_RECORDS = 200000;
const ZERO = '0'.repeat(64);
const HEX = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const UINT = /^(?:0|[1-9][0-9]{0,19})$/;
const BOOT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const CURSOR = /^s=([0-9a-f]{32});i=([0-9a-f]{1,16});b=([0-9a-f]{32});m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$/;
const U64 = 18446744073709551615n;
const GUEST = 'gjc-issue240-successor';
const { stopNs, quietNs, intervalGapNs, looseGapNs, clockBracketNs } = LINUX_SUCCESSOR_EVIDENCE_LIMITS;

// MESSAGE_ID values. started, stopping, success, stopped, processExit and
// failureResult are the values of the PID 1 records measured on systemd 255.4
// (probe-pid1-records.jsonl). starting, failed and restartScheduled were NOT in
// those records and were not observed by this task: they are the systemd message
// catalog values as remembered, unverified here. Every rule that uses them also
// matches JOB_TYPE or the message text, so a wrong value weakens only the id match.
const ID = Object.freeze({
  started: '39f53479d3a045ac8e11786248231fbf', stopping: 'de5b426a63be47a7b6ac3eaac82e2f6f',
  success: '7ad2d189f7e94e70a38c781354912448', stopped: '9d1aaa27d60140bd96365438aad20286',
  processExit: '98e322203f7a4ed290d09fe03c09fe15', failureResult: 'd9b373ed55a64feb8242e02dbe79a49c',
  starting: '7d4958e842da4a758f6c1cdc7b36dcc5', failed: 'be02cf6855d2428ba40df7e9d022f03d',
  restartScheduled: '5eb03494b6584516a5e9c6e1af7a8ca5',
});

const ENVELOPE = ['schemaVersion', 'profile', 'index', 'previous', 'kind', 'bootId', 'sampler', 'monotonicNs', 'boottimeNs',
  'monotonicAfterNs'];
const KINDS = {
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
};
const MANAGER = ['ActiveState', 'ControlGroup', 'ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic',
  'ExecMainStatus', 'InvocationID', 'LoadState', 'MainPID', 'NRestarts', 'NeedDaemonReload', 'Restart', 'Result',
  'SubState', 'UnitFileState'];
const MANAGER_NUMBERS = ['ExecMainCode', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus', 'MainPID', 'NRestarts'];
const OBJECTS = ['dropin', 'enablementLink', 'template'];
const JOURNAL_REQUIRED = ['MESSAGE', 'PRIORITY', 'UNIT', '_BOOT_ID', '_PID', '__CURSOR', '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID'];
const JOURNAL_OPTIONAL = ['INVOCATION_ID', 'JOB_ID', 'JOB_RESULT', 'JOB_TYPE', 'MESSAGE_ID'];
const RANGE = ['seqnumId', 'firstSeqnum', 'lastSeqnum', 'count', 'lossNotices'];
const SCOPE = ['guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation'];
const STOP_REQUEST = ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'socket', 'ordinal', 'challenge'];
const STOP_RESPONSE = ['stopExpectedAtNs', 'stopCommitment'];
const RETIRE_REQUEST = ['schemaVersion', 'operation', 'scope', 'trial', 'transaction', 'stopCommitment',
  'dispatchAtNs', 'exitedAtNs', 'quietUntilNs', 'maxSampleGapNs', 'forced', 'evidenceSha256', 'challenge'];
const RETIRE_RESPONSE = ['retirementCommitment', 'closedAtNs'];
const START_RECORD = /^(?:Starting|Started) /;
const CONTROLLER_UNIT = /^gjc-successor-controller-[a-z0-9-]{1,80}\.service$/;

function check(condition) {
  if (!condition) throw new Error('LINUX_SUCCESSOR_EVIDENCE_INVALID');
}
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  !types.isProxy(value) && Object.getPrototypeOf(value) === Object.prototype;
function exact(value, keys) {
  check(plain(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
  return value;
}
// The caller's top level object: read each own data property exactly once.
function own(value, keys) {
  check(plain(value) && Reflect.ownKeys(value).length === keys.length);
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    result[key] = descriptor.value;
  }
  return result;
}
const pattern = (value, re) => typeof value === 'string' && re.test(value);
function tick(value) {
  check(pattern(value, UINT));
  const number = BigInt(value);
  check(number <= U64);
  return number;
}
const hash = value => canonicalJsonHash(value, recordLimits);
const journalHash = value => canonicalJsonHash(value, journalLimits);
const same = (left, right) => hash(left) === hash(right);
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'buffer').get;
const byteLengthOf = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteLength').get;

function ownedBytes(value) {
  check(Buffer.isBuffer(value) && !types.isProxy(value) && !types.isSharedArrayBuffer(bufferOf.call(value)));
  const length = byteLengthOf.call(value);
  check(length > 0 && length <= journalLimits.maxBytes);
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

function recordData(value) {
  const nodes = { count: 0 };
  const active = new Set();
  const stringBytes = text => {
    assertStrictText(text);
    let bytes = Buffer.byteLength(text, 'utf8') + 2;
    for (let index = 0; index < text.length; index++) {
      if (text[index] === '"' || text[index] === '\\') bytes++;
    }
    return bytes;
  };
  function copy(item, depth, limit) {
    check(++nodes.count <= chainLimits.maxNodes && depth <= chainLimits.maxDepth);
    if (item === null) return { value: null, bytes: 4 };
    if (typeof item === 'boolean') return { value: item, bytes: item ? 4 : 5 };
    if (typeof item === 'string') {
      check(item.length <= chainLimits.maxBytes);
      const bytes = stringBytes(item);
      check(bytes <= limit);
      return { value: item, bytes };
    }
    if (typeof item === 'number') {
      check(Number.isSafeInteger(item));
      return { value: item, bytes: String(item).length };
    }
    check(typeof item === 'object' && item !== null && !types.isProxy(item) && !active.has(item));
    active.add(item);
    try {
      if (Array.isArray(item)) {
        check(Object.getPrototypeOf(item) === Array.prototype && item.length <= MAX_RECORDS * 16 &&
          Reflect.ownKeys(item).length === item.length + 1);
        let bytes = 2 + Math.max(0, item.length - 1);
        check(bytes <= limit);
        const result = [];
        for (let index = 0; index < item.length; index++) {
          const descriptor = Object.getOwnPropertyDescriptor(item, String(index));
          check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
          const child = copy(descriptor.value, depth + 1, depth === 0 ? recordBytes : limit);
          result.push(child.value);
          bytes += child.bytes;
          check(bytes <= limit);
        }
        return { value: result, bytes };
      }
      check(Object.getPrototypeOf(item) === Object.prototype);
      const keys = Reflect.ownKeys(item);
      let bytes = 2 + Math.max(0, keys.length - 1);
      check(bytes <= limit);
      const result = {};
      for (const key of keys) {
        check(typeof key === 'string');
        const descriptor = Object.getOwnPropertyDescriptor(item, key);
        check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
        const nameBytes = stringBytes(key);
        const child = copy(descriptor.value, depth + 1, limit);
        Object.defineProperty(result, key, { value: child.value, enumerable: true, writable: true, configurable: true });
        bytes += nameBytes + 1 + child.bytes;
        check(bytes <= limit);
      }
      return { value: result, bytes };
    } finally {
      active.delete(item);
    }
  }
  const copied = copy(value, 0, chainLimits.maxBytes);
  check(copied.bytes <= chainLimits.maxBytes);
  return copied.value;
}

/** The digest that links two records: the canonical hash of the whole record. */
export function linuxSuccessorEvidenceDigest(record) {
  return hash(record);
}

// --- Journal binding. What the chain must agree with comes from the published
// entries of the journal, after the journal checker accepted document and commitment.
function journalContext(journal) {
  const input = own(journal, ['document', 'retained']);
  const document = ownedBytes(input.document), retained = ownedBytes(input.retained);
  const status = inspectLinuxSuccessorJournal(document, retained);
  check(status.pending === false); // rule:journal-published
  const { anchor, head, entries } = parseCanonicalJsonBytes(document, journalLimits);
  const pins = parseCanonicalJsonBytes(retained, journalLimits);
  check(Number.isSafeInteger(head.sequence) && head.sequence >= entries.length); // rule:entry-sequence-domain
  const byGeneration = new Map();
  for (const entry of entries) {
    if (!byGeneration.has(entry.serviceGeneration)) {
      byGeneration.set(entry.serviceGeneration, { observed: new Set(), transaction: {
        serviceGeneration: entry.serviceGeneration, operation: entry.operation,
        transactionId: entry.transactionId, transactionNonce: entry.transactionNonce } });
    }
    if (entry.substep === 'observed') byGeneration.get(entry.serviceGeneration).observed.add(entry.action);
  }
  const all = [...byGeneration.values()];
  const picked = action => all.filter(item => item.observed.has(action)).map(item => item.transaction);
  return Object.freeze({
    boot: anchor.boot, machine: anchor.machine, serviceKey: anchor.installation.serviceKey,
    unit: `gjc-remote-daemon@${anchor.installation.serviceKey}.service`,
    anchor, anchorFingerprint: pins.anchorFingerprint, physicalFingerprint: anchor.physicalFingerprint,
    headFingerprint: head.headFingerprint, pendingFingerprint: pins.pendingFingerprint, entries,
    head: { operation: entries.at(-1)?.operation ?? null, action: entries.at(-1)?.action ?? null, substep: entries.at(-1)?.substep ?? null },
    firstEntrySequence: head.sequence - entries.length + 1,
    stopped: picked('stop-old'), retired: picked('prove-quiescence'), started: picked('start-trial'),
    update: all.find(item => item.transaction.operation === 'update') ?? null,
  });
}

function g1PhysicalPayload(anchor, sample) {
  check(sample.process !== null && sample.manager.InvocationID !== '' && sample.cgroupExists === true);
  check(sample.manager.MainPID === String(sample.process.pid) && sample.manager.ExecMainPID === String(sample.process.pid));
  return {
    schema: 'linux-daemon-successor-g1-physical-v1', machineId: anchor.machine, bootId: anchor.boot,
    collector: anchor.collector, serviceKey: anchor.installation.serviceKey,
    snapshotFingerprint: journalHash(anchor.snapshot), sampler: sample.sampler,
    daemon: { unit: `gjc-remote-daemon@${anchor.installation.serviceKey}.service`, invocationId: sample.manager.InvocationID,
      pid: sample.process.pid, startTicks: sample.process.startTicks, cgroup: sample.manager.ControlGroup },
    objects: sample.objects,
  };
}

/** Canonical G1 physical commitment shared with the isolated journal fixture. */
export function linuxSuccessorG1PhysicalFingerprint(anchor, sample) {
  return journalHash(g1PhysicalPayload(anchor, sample));
}

// --- Record and chain shape. Nothing here interprets a rule of the profile.
function checkSample(record) {
  const { manager, process, objects } = record;
  exact(manager, MANAGER);
  for (const key of MANAGER) check(typeof manager[key] === 'string' && manager[key].length <= 256);
  for (const key of MANAGER_NUMBERS) check(pattern(manager[key], /^[0-9]{1,20}$/));
  check(pattern(manager.InvocationID, /^(?:[0-9a-f]{32})?$/));
  check(typeof record.managerLogLevel === 'string' && typeof record.unitLogLevelMax === 'string' &&
    typeof record.cgroupExists === 'boolean');
  if (process !== null) {
    exact(process, ['pid', 'startTicks']);
    check(Number.isSafeInteger(process.pid) && process.pid >= 1 && pattern(process.startTicks, /^[1-9][0-9]{0,19}$/));
  }
  exact(objects, OBJECTS);
  for (const key of OBJECTS) {
    const facts = objects[key];
    if (facts === null) continue;
    exact(facts, ['dev', 'ino', 'mode', 'uid', 'sha256']);
    check(['dev', 'ino', 'mode', 'uid'].every(name => pattern(facts[name], UINT)) && pattern(facts.sha256, HEX));
  }
}
function checkJournalRow(row) {
  check(plain(row));
  const keys = Object.keys(row);
  check(JOURNAL_REQUIRED.every(key => keys.includes(key)) &&
    keys.every(key => (JOURNAL_REQUIRED.includes(key) || JOURNAL_OPTIONAL.includes(key)) &&
      typeof row[key] === 'string' && row[key].length <= 4096));
  check(pattern(row.PRIORITY, /^[0-7]$/) && pattern(row.__SEQNUM, UINT) && pattern(row.__MONOTONIC_TIMESTAMP, UINT));
  for (const key of ['INVOCATION_ID', 'MESSAGE_ID']) check(row[key] === undefined || pattern(row[key], HEX32));
}

function shape(records, headSha256, ctx) {
  check(Array.isArray(records) && records.length >= 2 && records.length <= MAX_RECORDS);
  let previous = ZERO, sampler = null, lastAfter = 0n, offsetLower = 0n;
  const chain = records.map((record, index) => {
    check(plain(record) && Object.hasOwn(KINDS, record.kind));
    exact(record, [...ENVELOPE, ...KINDS[record.kind]]);
    check(record.schemaVersion === 1 && record.profile === LINUX_SUCCESSOR_EVIDENCE_PROFILE); // rule:profile
    check(record.index === index); // rule:chain-index
    check(record.previous === previous); // rule:chain-link
    check(pattern(record.bootId, BOOT) && record.bootId === ctx.boot); // rule:one-boot
    exact(record.sampler, ['pid', 'startTicks']);
    check(Number.isSafeInteger(record.sampler.pid) && record.sampler.pid >= 1 &&
      pattern(record.sampler.startTicks, /^[1-9][0-9]{0,19}$/));
    sampler ??= record.sampler;
    check(same(record.sampler, sampler)); // rule:one-sampler
    const mono = tick(record.monotonicNs), boot = tick(record.boottimeNs), after = tick(record.monotonicAfterNs);
    check(after >= mono && after - mono <= clockBracketNs); // rule:clock-read-bracket
    check(mono >= lastAfter); // rule:clock-monotonic
    const possibleOffsetLower = boot - after > offsetLower ? boot - after : offsetLower;
    const nextOffsetLower = possibleOffsetLower > 0n ? possibleOffsetLower : 0n;
    check(nextOffsetLower <= boot - mono); // rule:boottime-offset-interval
    lastAfter = after;
    offsetLower = nextOffsetLower;
    if (record.kind === 'sample') checkSample(record);
    previous = hash(record);
    return { r: record, i: index, mono, after, boot, kind: record.kind };
  });
  check(previous === headSha256); // rule:head
  return chain;
}

// A fence is one sample immediately followed by one cursor read.
function layout(chain) {
  const fences = [];
  for (let i = 0; i < chain.length; i++) {
    check(chain[i].kind !== 'excerpt'); // rule:fence-stray-excerpt
    if (chain[i].kind !== 'sample') continue;
    check(i + 1 < chain.length && chain[i + 1].kind === 'excerpt'); // rule:fence-unpaired-sample
    fences.push({ k: fences.length, sample: i, excerpt: i + 1, last: null });
    i++;
  }
  check(fences.length > 0);
  return fences;
}

// --- Journal excerpts. Cursor tiling, completeness of the unfiltered ranges,
// record selection and the per-epoch records of the stop.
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
const abnormalControllerExit = row => row.MESSAGE_ID === ID.processExit &&
  row.MESSAGE === `${row.UNIT}: Main process exited, code=exited, status=1/FAILURE`;

// A record of a stopped invocation (or of none) that shows a forced, late or
// unclean stop. The manager's own LogLevel must be info (checked per sample):
// at debug a clean main exit would be logged too.
function unclean(row) {
  check(Number(row.PRIORITY) >= 5); // rule:priority
  check(row.JOB_RESULT === undefined || row.JOB_RESULT === 'done'); // rule:job-result
  check(!/timed out\. Killing\.|Killing process/.test(row.MESSAGE)); // rule:killing
  // At manager LogLevel info a clean main exit leaves no record; killed/9 and every other exit does.
  check(row.MESSAGE_ID !== ID.processExit && !/Main process exited/.test(row.MESSAGE)); // rule:main-exit
  check(row.MESSAGE_ID !== ID.failureResult && !/Failed with result/.test(row.MESSAGE)); // rule:result-record
}

function readJournal(chain, fences, ctx) {
  const boot32 = ctx.boot.replaceAll('-', '');
  const rows = [];
  const controllerUnits = new Set(chain.filter(entry => entry.kind === 'checkpoint' || entry.kind === 'handover')
    .map(entry => entry.r.predecessor.unit));
  let previousTo = null, lastSeq = -1n;
  const cursor = text => {
    const match = pattern(text, CURSOR) && CURSOR.exec(text);
    check(match && match[3] === boot32); // rule:cursor-boot
    return { s: match[1], i: BigInt(`0x${match[2]}`) };
  };
  for (const fence of fences) {
    const e = chain[fence.excerpt].r;
    const from = cursor(e.fromCursor), to = cursor(e.toCursor);
    check(from.s === to.s); // rule:range-one-domain
    check(previousTo === null || e.fromCursor === previousTo); // rule:cursor-chain
    previousTo = e.toCursor;
    exact(e.range, RANGE);
    const first = tick(e.range.firstSeqnum), last = tick(e.range.lastSeqnum);
    check(e.range.seqnumId === from.s); // rule:range-domain
    check(first === from.i + 1n && last === to.i); // rule:range-cursors
    check(Number.isSafeInteger(e.range.count) && e.range.count >= 0 && BigInt(e.range.count) === last - first + 1n); // rule:range-contiguous
    check(e.range.count !== 0 || e.fromCursor === e.toCursor);
    check(e.range.lossNotices === 0); // rule:no-loss-notice
    check(Array.isArray(e.records));
    fence.last = last;
    for (const row of e.records) {
      checkJournalRow(row);
      const seq = BigInt(row.__SEQNUM);
      check(row._PID === '1'); // rule:pid1-only
      check(row._BOOT_ID === boot32); // rule:row-boot
      check(row.__SEQNUM_ID === from.s); // rule:row-domain
      check(row.UNIT === ctx.unit || controllerUnits.has(row.UNIT)); // rule:row-unit
      const at = cursor(row.__CURSOR);
      check(at.s === from.s && at.i === seq); // rule:row-cursor
      check(seq >= first && seq <= last && seq > lastSeq); // rule:row-in-range
      check(BigInt(row.__MONOTONIC_TIMESTAMP) * 1000n <= chain[fence.sample].mono + 999n); // rule:event-not-after-read
      lastSeq = seq;
      rows.push({ row, seq, k: fence.k, pos: fence.excerpt, eventNs: BigInt(row.__MONOTONIC_TIMESTAMP) * 1000n,
        kind: row.UNIT === ctx.unit ? kindOf(row, ctx.unit) : 'controller' });
    }
  }
  // Epochs are the invocations the PID 1 records show started, in order.
  const epochs = [], byInv = new Map();
  for (const item of rows) {
    if (item.kind !== 'started') continue;
    const inv = item.row.INVOCATION_ID;
    check(inv !== undefined && !byInv.has(inv)); // rule:invocation-per-epoch
    const epoch = { n: epochs.length, inv, pos: item.pos, startedAt: item.eventNs,
      identity: null, seen: false, L: null, F: null, stop: null, retire: null, stopping: null, deactivated: null, stopped: null };
    epochs.push(epoch);
    byInv.set(inv, epoch);
  }
  check(epochs.length === 1 + ctx.started.length); // rule:start-count
  for (const item of rows) {
    if (item.row.UNIT !== ctx.unit) continue;
    const inv = item.row.INVOCATION_ID;
    const epoch = inv === undefined ? null : byInv.get(inv) ?? null;
    check(inv === undefined || epoch !== null); // rule:invocation-set
    if (item.kind !== 'started' && item.kind !== 'other') {
      check(epoch !== null && epoch[item.kind] === null); // rule:stop-records
      epoch[item.kind] = item;
    }
    if (item.row.UNIT === ctx.unit) unclean(item.row);
  }
  for (const epoch of epochs.slice(0, ctx.stopped.length)) {
    const { stopping, deactivated, stopped } = epoch;
    check(stopping && deactivated && stopped && stopping.seq < deactivated.seq && deactivated.seq < stopped.seq); // rule:stop-records
  }
  return { rows, epochs, byInv };
}

function checkpointContext(input, ctx) {
  const { point, journal, fenceHeadSha256, predecessor } = own(input, ['point', 'journal', 'fenceHeadSha256', 'predecessor']);
  check(point === 'R1' || point === 'R2');
  check(pattern(fenceHeadSha256, HEX));
  const safePredecessor = checkPredecessor(predecessor);
  const pinned = journalContext(journal);
  check(pinned.anchorFingerprint === ctx.anchorFingerprint && pinned.boot === ctx.boot &&
    pinned.machine === ctx.machine && pinned.serviceKey === ctx.serviceKey && pinned.pendingFingerprint === null);
  check(pinned.entries.length > 0 && pinned.entries.length <= ctx.entries.length);
  check(pinned.entries.every((entry, index) => journalHash(entry) === journalHash(ctx.entries[index]))); // rule:checkpoint-prefix
  const last = pinned.entries.at(-1);
  const action = point === 'R1' ? 'publish-release' : 'stop-old';
  check(last.operation === 'update' && last.action === action && last.substep === 'observed'); // rule:checkpoint-head
  if (point === 'R1') {
    // `floor` is the committed sequence, not the live CONTROL floor record.
    const reserve = pinned.entries.find(entry => entry.action === 'reserve' && entry.substep === 'observed');
    check(last.floor === 15 && last.plan.candidate.releaseSequence === 16 &&
      reserve?.transactionId === last.transactionId && reserve.transactionNonce === last.transactionNonce &&
      pattern(reserve.evidence, HEX) &&
      last.evidence.manifestFingerprint === last.plan.candidate.applicationManifestFingerprint); // rule:r1-reservation
  } else {
    check(!pinned.entries.some(entry => entry.operation === 'update' && entry.action === 'prove-quiescence' && entry.substep === 'observed')); // rule:r2-open-stop
  }
  return Object.freeze({ ...pinned, point, fenceHeadSha256, last, transaction: {
    serviceGeneration: last.serviceGeneration, operation: last.operation, transactionId: last.transactionId,
    transactionNonce: last.transactionNonce,
  }, predecessor: safePredecessor });
}

function checkPredecessor(value) {
  const predecessor = own(value, ['unit', 'invocationId', 'pid', 'startTicks', 'cgroup']);
  check(pattern(predecessor.unit, CONTROLLER_UNIT) && pattern(predecessor.invocationId, HEX32) && Number.isSafeInteger(predecessor.pid) &&
    predecessor.pid > 0 && pattern(predecessor.startTicks, /^[1-9][0-9]{0,19}$/) &&
    predecessor.cgroup === `/system.slice/${predecessor.unit}`);
  return Object.freeze(predecessor);
}

function checkArtifactReadback(value, expected) {
  exact(value, ['manifestFingerprint', 'releaseTreeFingerprint', 'bindingFingerprint']);
  check(value.manifestFingerprint === expected.manifestFingerprint &&
    value.releaseTreeFingerprint === expected.treeFingerprint && value.bindingFingerprint === expected.bindingFingerprint);
}

function checkPublicationRevalidation(record, ctx, transaction, reserve, publication) {
  check(record.kind === 'publication-revalidation' && record.fenceHeadSha256 === record.previous &&
    record.point === 'R1' && record.mode === 'read-only' && same(record.transaction, transaction) &&
    record.reservationFingerprint === reserve.evidence && pattern(record.reservationFingerprint, HEX));
  const current = ctx.anchor.snapshot.records.references.value.current.artifacts[0];
  checkArtifactReadback(record.current, current);
  checkArtifactReadback(record.candidate, publication.evidence);
}

// Entry fences are the physical preconditions for one journal entry. Keep the
// R1 read-only artifact revalidation as a separate physical record before the
// resumed commit-floor intent, rather than folding it into that entry's fence.
function checkStepFences(chain, ctx) {
  const stepFences = chain.filter(entry => entry.kind === 'step-fence');
  check(stepFences.length === ctx.entries.length); // rule:every-journal-entry-fenced
  let previousPosition = -1;
  const used = new Set();
  for (const [index, entry] of ctx.entries.entries()) {
    const fence = stepFences[index];
    check(fence.i > previousPosition && fence.i >= 2 && chain[fence.i - 1].kind === 'excerpt' &&
      chain[fence.i - 2].kind === 'sample' && fence.r.fenceHeadSha256 === fence.r.previous); // rule:entry-fence-sample
    const position = exact(fence.r.nextEntryPosition, ['sequence', 'serviceGeneration', 'transactionId', 'transactionNonce',
      'ordinal', 'action', 'substep']);
    const fingerprint = hash(fence.r);
    check(Number.isSafeInteger(position.sequence) && position.sequence === ctx.firstEntrySequence + index &&
      position.serviceGeneration === entry.serviceGeneration && position.transactionId === entry.transactionId &&
      position.transactionNonce === entry.transactionNonce && position.ordinal === entry.ordinal &&
      position.action === entry.action && position.substep === entry.substep &&
      fence.r.previousJournalFingerprint === entry.previousJournalFingerprint && entry.fenceHeadSha256 === fingerprint &&
      !used.has(fingerprint)); // rule:entry-fence-position
    used.add(fingerprint);
    previousPosition = fence.i;
  }
  return stepFences;
}

function checkPhysicalEffects(chain, ctx, stepFences) {
  const g1 = chain[0].r;
  check(g1.manager.Restart === 'on-failure' && g1.manager.NeedDaemonReload === 'no' &&
    g1.objects.dropin !== null && g1.objects.enablementLink !== null); // rule:g1-systemd-baseline
  for (const entry of chain) {
    if (entry.kind === 'sample') {
      check(same(entry.r.objects.template, g1.objects.template)); // rule:template-stable
    }
  }
  const sampleFor = entry => {
    const fence = stepFences[ctx.entries.indexOf(entry)];
    check(fence !== undefined);
    return chain[fence.i - 2].r;
  };
  const physicalActions = new Set(['unlink-enable', 'suppress-old', 'reload-old', 'publish-trial', 'reload-trial',
    'arm-restart', 'reload-restart', 'enable', 'remove-dropin', 'reload-removed']);
  const physicalView = sample => ({ objects: sample.objects,
    manager: { Restart: sample.manager.Restart, NeedDaemonReload: sample.manager.NeedDaemonReload } });
  const changes = new Set();
  for (const [i, entry] of ctx.entries.entries()) {
    if (entry.substep !== 'action' || !physicalActions.has(entry.action)) continue;
    const before = physicalView(sampleFor(entry));
    const after = physicalView(sampleFor(ctx.entries[i + 1]));
    let changed = false;
    for (let j = stepFences[i].i + 1; j < stepFences[i + 1].i; j++) {
      if (chain[j].kind !== 'sample') continue;
      const view = physicalView(chain[j].r);
      if (!changed && same(view, before)) continue;
      check(same(view, after));
      if (!changed) changes.add(j);
      changed = true;
    }
  }
  let previousSample = null;
  for (const [index, entry] of chain.entries()) {
    if (entry.kind !== 'sample') continue;
    if (previousSample !== null && !changes.has(index)) {
      check(same(physicalView(previousSample.r), physicalView(entry.r))); // rule:physical-state-only-changes-at-action
    }
    previousSample = entry;
  }
  const physicalEqualExcept = (left, right, changedObjects = [], changedManager = []) =>
    OBJECTS.filter(key => !changedObjects.includes(key)).every(key => same(left.objects[key], right.objects[key])) &&
    ['Restart', 'NeedDaemonReload'].filter(key => !changedManager.includes(key))
      .every(key => left.manager[key] === right.manager[key]);
  for (const [i, entry] of ctx.entries.entries()) {
    if (entry.substep !== 'action' || !physicalActions.has(entry.action)) continue;
    const intent = sampleFor(ctx.entries[i - 1]), observed = sampleFor(ctx.entries[i + 1]);
    check(same(physicalView(intent), physicalView(sampleFor(entry))));
    if (entry.action === 'suppress-old' || entry.action === 'publish-trial') {
      const { template, dropin, enablementLink } = observed.objects;
      check(template !== null && dropin !== null && enablementLink === null);
      const resource = journalHash({ kind: 'linux-service-resource/v1', component: 'daemon',
        serviceKey: ctx.serviceKey, botUnitSha256: null, templateSha256: template.sha256,
        dropinSha256: dropin.sha256, enablementLink: 'absent' });
      check(resource === ctx.entries[i + 1].evidence); // rule:measured-trial-resource
    }
    switch (entry.action) {
      case 'unlink-enable':
        check(intent.objects.enablementLink !== null && observed.objects.enablementLink === null &&
          physicalEqualExcept(intent, observed, ['enablementLink'])); // rule:unlink-enable-observed
        break;
      case 'suppress-old':
        check(intent.manager.Restart === 'on-failure' && intent.manager.NeedDaemonReload === 'no' &&
          intent.objects.dropin !== null && !same(intent.objects.dropin, observed.objects.dropin) &&
          observed.objects.dropin !== null &&
          observed.manager.Restart === 'on-failure' && observed.manager.NeedDaemonReload === 'yes' &&
          physicalEqualExcept(intent, observed, ['dropin'], ['NeedDaemonReload'])); // rule:suppress-old-observed
        break;
      // The stopped unit is unloaded: PID 1 reads it from disk for every query, so
      // no reload is ever pending until the next start (ADR 0006).
      case 'publish-trial':
        check(intent.manager.Restart === 'no' && intent.manager.NeedDaemonReload === 'no' &&
          intent.objects.dropin !== null && !same(intent.objects.dropin, observed.objects.dropin) &&
          observed.objects.dropin !== null &&
          physicalEqualExcept(intent, observed, ['dropin'])); // rule:publish-trial-observed
        break;
      case 'arm-restart':
        check(intent.manager.Restart === 'no' && intent.manager.NeedDaemonReload === 'no' &&
          intent.objects.dropin !== null && !same(intent.objects.dropin, observed.objects.dropin) &&
          observed.objects.dropin !== null &&
          observed.manager.Restart === 'no' && observed.manager.NeedDaemonReload === 'yes' &&
          physicalEqualExcept(intent, observed, ['dropin'], ['NeedDaemonReload'])); // rule:restart-dropin-action-observed
        break;
      case 'reload-old':
        check(intent.manager.Restart === 'on-failure' && intent.manager.NeedDaemonReload === 'yes' &&
          observed.manager.Restart === 'no' && observed.manager.NeedDaemonReload === 'no' &&
          physicalEqualExcept(intent, observed, [], ['Restart', 'NeedDaemonReload'])); // rule:reload-old-observed
        break;
      case 'reload-trial':
        check(intent.manager.Restart === 'no' && intent.manager.NeedDaemonReload === 'no' &&
          physicalEqualExcept(intent, observed)); // rule:reload-trial-observed
        break;
      case 'reload-restart':
        check(intent.manager.Restart === 'no' && intent.manager.NeedDaemonReload === 'yes' &&
          observed.manager.Restart === 'on-failure' && observed.manager.NeedDaemonReload === 'no' &&
          physicalEqualExcept(intent, observed, [], ['Restart', 'NeedDaemonReload'])); // rule:reload-restart-observed
        break;
      case 'enable':
        check(intent.objects.enablementLink === null && observed.objects.enablementLink !== null &&
          physicalEqualExcept(intent, observed, ['enablementLink'])); // rule:enable-observed
        break;
      case 'remove-dropin':
        check(intent.objects.dropin !== null && observed.objects.dropin === null &&
          intent.manager.Restart === 'no' && intent.manager.NeedDaemonReload === 'no' &&
          observed.manager.Restart === 'on-failure' &&
          physicalEqualExcept(intent, observed, ['dropin'], ['Restart'])); // rule:remove-dropin-observed
        break;
      case 'reload-removed':
        // The shared template stays, so the instance is still loadable.
        check(intent.manager.Restart === 'on-failure' && intent.manager.NeedDaemonReload === 'no' &&
          observed.manager.LoadState === 'loaded' && observed.manager.MainPID === '0' &&
          observed.process === null && !observed.cgroupExists && observed.objects.dropin === null &&
          observed.objects.enablementLink === null &&
          physicalEqualExcept(intent, observed)); // rule:reload-removed-observed
        break;
      default:
        break;
    }
  }
}

function ordinaryFencesBetween(chain, from, to) {
  for (let index = from + 1; index < to; index++) {
    if (chain[index].kind !== 'sample' || index + 1 >= to || chain[index + 1].kind !== 'excerpt') return false;
    index++;
  }
  return true;
}

function checkCheckpointBinding(chain, fences, ctx, checkpoint, recovery, handoverPending = false) {
  const markers = chain.filter(entry => entry.kind === 'checkpoint');
  const handovers = chain.filter(entry => entry.kind === 'handover');
  const retirements = chain.filter(entry => entry.kind === 'controller-retirement');
  const publicationRevalidations = chain.filter(entry => entry.kind === 'publication-revalidation');
  const stepFences = checkStepFences(chain, ctx);
  checkPhysicalEffects(chain, ctx, stepFences);
  if (checkpoint === null) {
    check(markers.length === 0 && handovers.length === 0 && retirements.length === 0 &&
      publicationRevalidations.length === 0 && recovery === null);
    check(!(ctx.head.operation === 'update' && ctx.head.substep === 'observed' &&
      (ctx.head.action === 'publish-release' || ctx.head.action === 'stop-old'))); // rule:checkpoint-required
    return null;
  }
  check(markers.length === 1);
  const marker = markers[0], external = checkpoint;
  const boundaryIndex = external.entries.length - 1;
  const boundaryFence = stepFences[boundaryIndex];
  check(boundaryFence !== undefined && external.fenceHeadSha256 === hash(boundaryFence.r) &&
    marker.i > boundaryFence.i && ordinaryFencesBetween(chain, boundaryFence.i, marker.i));
  check(marker.r.point === external.point && marker.r.anchorFingerprint === external.anchorFingerprint &&
    marker.r.headFingerprint === external.headFingerprint && marker.r.pendingFingerprint === null &&
    marker.r.fenceHeadSha256 === external.fenceHeadSha256 &&
    same(marker.r.transaction, external.transaction) && same(marker.r.predecessor, external.predecessor)); // rule:checkpoint-fence
  const r2Stop = marker.r.point === 'R2';
  if (r2Stop) {
    check(pattern(marker.r.stopCommitment, HEX) && marker.r.stopExpectedAtNs !== null && pattern(marker.r.stopExpectedAtNs, UINT));
  } else {
    check(marker.r.stopCommitment === null && marker.r.stopExpectedAtNs === null);
  }
  const expectedContinuation = ctx.entries.slice(external.entries.length);
  const expectedNext = external.point === 'R1' ? ['commit-floor', 'intent'] : ['prove-quiescence', 'intent'];
  if (handovers.length === 0) {
    if (handoverPending) {
      check(retirements.length === 1 && recovery === null &&
        expectedContinuation.length === 0 && publicationRevalidations.length === 0);
      const retirement = retirements[0];
      check(retirement.i > marker.i && retirement.i >= 2 && chain[retirement.i - 1].kind === 'excerpt' &&
        chain[retirement.i - 2].kind === 'sample' && ordinaryFencesBetween(chain, marker.i, retirement.i));
      const expectedRetirement = checkPredecessor(retirement.r.predecessor);
      check(same(expectedRetirement, external.predecessor) && retirement.r.point === external.point &&
        ((retirement.r.loadState === 'loaded' && retirement.r.activeState === 'failed') ||
          (retirement.r.loadState === 'not-found' && retirement.r.activeState === 'inactive')) &&
        retirement.r.mainPid === '0' && retirement.r.process === null && retirement.r.cgroupExists === false &&
        pattern(retirement.r.eventSeqnum, UINT)); // rule:controller-retirement-pre-handover
      return Object.freeze({ ...external, marker, fence: boundaryFence, continued: false, preHandover: true,
        handover: null, retirement, stepFences: [] });
    }
    check(retirements.length === 0 && recovery === null && expectedContinuation.length === 0 &&
      publicationRevalidations.length === 0);
    return Object.freeze({ ...external, marker, fence: boundaryFence, continued: false, handover: null });
  }
  check(handovers.length === 1 && retirements.length === 1 && recovery !== null);
  const handover = handovers[0];
  check(handover.r.point === external.point &&
    same(handover.r.transaction, external.transaction) && handover.r.delegationSha256 === recovery &&
    handover.r.checkpointHeadFingerprint === external.headFingerprint &&
    handover.r.checkpointFenceHeadSha256 === external.fenceHeadSha256 && same(handover.r.predecessor, external.predecessor)); // rule:handover-checkpoint
  const handoverPredecessor = checkPredecessor(handover.r.predecessor);
  const retirement = retirements[0];
  check(retirement.i > marker.i && retirement.i >= 2 && chain[retirement.i - 1].kind === 'excerpt' &&
    chain[retirement.i - 2].kind === 'sample' && ordinaryFencesBetween(chain, marker.i, retirement.i) &&
    handover.i > retirement.i && ordinaryFencesBetween(chain, retirement.i, handover.i)); // rule:controller-retired-before-handover
  const expectedRetirement = checkPredecessor(retirement.r.predecessor);
  check(same(expectedRetirement, handoverPredecessor) && retirement.r.point === external.point &&
    ((retirement.r.loadState === 'loaded' && retirement.r.activeState === 'failed') ||
      (retirement.r.loadState === 'not-found' && retirement.r.activeState === 'inactive')) &&
    retirement.r.mainPid === '0' && retirement.r.process === null && retirement.r.cgroupExists === false &&
    pattern(retirement.r.eventSeqnum, UINT)); // rule:controller-absence
  check(expectedContinuation.length > 0 && expectedContinuation[0].action === expectedNext[0] &&
    expectedContinuation[0].substep === expectedNext[1]); // rule:resume-next-step
  const continuationFences = stepFences.slice(external.entries.length);
  check(continuationFences.length === expectedContinuation.length && continuationFences[0].i > handover.i); // rule:resumed-step-fence
  if (external.point === 'R1') {
    const reserve = external.entries.find(entry => entry.action === 'reserve' && entry.substep === 'observed');
    const publication = external.entries.find(entry => entry.action === 'publish-release' && entry.substep === 'observed');
    const revalidation = publicationRevalidations[0];
    // Ordinary sample/excerpt fences may intervene before the separate R1
    // readback; commit-floor intent then gets its own later step fence.
    check(reserve !== undefined && publication !== undefined && publicationRevalidations.length === 1 &&
      revalidation.i > handover.i && ordinaryFencesBetween(chain, handover.i, revalidation.i) &&
      chain[revalidation.i - 2].kind === 'sample' &&
      chain[revalidation.i - 1].kind === 'excerpt' && revalidation.r.fenceHeadSha256 === revalidation.r.previous &&
      revalidation.i < continuationFences[0].i &&
      expectedContinuation[0].operation === 'update' && expectedContinuation[0].action === 'commit-floor' &&
      expectedContinuation[0].substep === 'intent' &&
      continuationFences[0].r.nextEntryPosition.sequence === ctx.firstEntrySequence + external.entries.length);
    checkPublicationRevalidation(revalidation.r, ctx,
      external.transaction, reserve, publication);
    const verified = expectedContinuation.findIndex(entry => entry.operation === 'update' &&
      entry.action === 'verify-publications' && entry.substep === 'observed');
    const protectedAt = expectedContinuation.findIndex(entry => entry.operation === 'update' &&
      entry.action === 'protect-provisional' && entry.substep === 'observed');
    check(verified >= 0 && protectedAt > verified); // rule:r1-reverify-publications
  } else {
    check(publicationRevalidations.length === 0);
    check(expectedContinuation.some(entry => entry.operation === 'update' && entry.action === 'prove-quiescence' &&
      entry.substep === 'observed')); // rule:r2-full-quiescence
  }
  return Object.freeze({ ...external, marker, fence: boundaryFence, continued: true, handover, retirement,
    stepFences: continuationFences });
}

function checkG1Binding(chain, fences, journal, ctx) {
  check(chain.length >= 3 && chain[0].kind === 'sample' && chain[1].kind === 'excerpt' && chain[2].kind === 'g1');
  const first = chain[0].r, marker = chain[2].r;
  check(fences[0]?.sample === 0 && fences[0]?.excerpt === 1 && marker.fenceHeadSha256 === marker.previous &&
    marker.anchorFingerprint === ctx.anchorFingerprint && marker.physicalFingerprint === ctx.physicalFingerprint &&
    same(marker.sampler, first.sampler)); // rule:g1-fence
  exact(marker.daemon, ['unit', 'invocationId', 'pid', 'startTicks', 'cgroup']);
  check(marker.daemon.unit === ctx.unit && marker.daemon.invocationId === first.manager.InvocationID &&
    first.process !== null && marker.daemon.pid === first.process.pid && marker.daemon.startTicks === first.process.startTicks &&
    marker.daemon.cgroup === first.manager.ControlGroup && first.objects.template.sha256 === ctx.anchor.installation.templateSha256 &&
    ctx.physicalFingerprint === linuxSuccessorG1PhysicalFingerprint(ctx.anchor, first)); // rule:g1-physical-commitment
  check(journal.epochs.length > 0 && journal.epochs[0].inv === marker.daemon.invocationId);
  return marker;
}

// --- One ordered pass over the chain.
function walk(chain, fences, journal, recovery, ctx, checkpoint) {
  const { rows, epochs, byInv } = journal;
  const fenceOf = new Map(fences.map(fence => [fence.sample, fence]));
  const stepFences = chain.filter(entry => entry.kind === 'step-fence');
  const stepFenceByEntry = new Map(ctx.entries.map((entry, index) => [entry, stepFences[index]]));
  const samples = [], stops = [], challenges = new Set();
  let scopeSeen = null, handover = null, cur = null, retirements = 0, maxGap = 0n;
  const zeroed = m => m.InvocationID === '' && m.ExecMainPID === '0' && m.ExecMainStartTimestampMonotonic === '0';
  const triple = m => `${m.InvocationID}:${m.ExecMainPID}:${m.ExecMainStartTimestampMonotonic}`;

  function onSample(entry, fence) {
    const s = entry.r, m = s.manager;
    check(s.managerLogLevel === 'info'); // rule:manager-loglevel
    check(s.unitLogLevelMax === '-1'); // rule:unit-loglevelmax
    check(m.Result === 'success'); // rule:result-success
    if (s.process === null) {
      check(m.MainPID === '0' && m.ActiveState === 'inactive' && m.SubState === 'dead' && !s.cgroupExists); // rule:absent-manager-consistent
      check(m.LoadState === 'loaded' || m.LoadState === 'not-found'); // rule:absent-load-state
      if (m.LoadState === 'not-found') {
        check(m.InvocationID === '' && m.ExecMainPID === '0' && m.ExecMainStartTimestampMonotonic === '0' &&
          m.ControlGroup === '' && m.UnitFileState === ''); // rule:unloaded-manager-consistent
      }
    } else {
      // PID 1 reports an announced stop as deactivating until the process exits.
      const terminating = m.ActiveState === 'deactivating' && m.SubState === 'stop-sigterm' &&
        cur !== null && cur.stop !== null && cur.F === null && m.InvocationID === cur.inv;
      check(m.LoadState === 'loaded' && s.cgroupExists &&
        ((m.ActiveState === 'active' && m.SubState === 'running') || terminating) &&
        m.MainPID === String(s.process.pid) && m.ExecMainPID === String(s.process.pid) &&
        m.ControlGroup === `/system.slice/${ctx.unit}`); // rule:present-manager-consistent
    }
    const j = samples.length, previous = samples[j - 1] ?? null;
    if (previous !== null) {
      const gap = entry.after - previous.mono, boot = entry.boot - previous.boot;
      check(gap > 0n && boot > 0n); // rule:sample-order
      check(gap <= looseGapNs && boot <= looseGapNs); // rule:loose-gap
      if (gap > maxGap) maxGap = gap;
    }
    samples.push({ s, k: fence.k, mono: entry.mono, after: entry.after, boot: entry.boot });
    const before = cur;
    let epoch = null;
    if (m.InvocationID !== '') {
      epoch = byInv.get(m.InvocationID) ?? null;
      check(epoch !== null); // rule:sample-invocation-known
      if (epoch !== cur) {
        check(cur === null || cur.retire !== null); // rule:sample-after-retirement
        if (epoch !== null) cur = epoch;
      }
    }
    // While loaded, the invocation, main PID and start timestamp only change
    // for a start of the next epoch or for the unloaded state after an
    // announced stop. NRestarts is recorded but never used.
    if (previous !== null && previous.s.manager.LoadState === 'loaded' && m.LoadState === 'loaded' &&
        triple(previous.s.manager) !== triple(m)) {
      check(cur !== before || (zeroed(m) && before !== null && before.stop !== null)); // rule:invocation-unchanged
    }
    if (s.process !== null) {
      check(cur !== null && epoch === cur && m.ExecMainPID === String(s.process.pid)); // rule:process-matches-manager
      const identity = `${s.process.pid}:${s.process.startTicks}`;
      if (cur.identity === null) {
        check(!epochs.some(other => other.identity === identity)); // rule:identity-unique
        cur.identity = identity;
      }
      check(cur.identity === identity); // rule:identity-stable
      check(cur.F === null); // rule:no-resurrection
      cur.seen = true;
      cur.L = j;
    } else if (cur !== null) {
      if (cur.stop === null) check(!cur.seen); // rule:no-unannounced-exit
      else if (cur.F === null) {
        check(cur.seen);
        cur.F = j;
      }
      if (cur.stopped !== null && fence.k > cur.stopped.k) check(!s.cgroupExists); // rule:cgroup-absent
    }
  }

  function checkScope(value) {
    exact(value, SCOPE);
    check(value.guest === GUEST && value.machineId === ctx.machine && value.bootId === ctx.boot &&
      value.serviceKey === ctx.serviceKey && pattern(value.registryInvocation, HEX)); // rule:registry-scope
    scopeSeen ??= value;
    check(same(value, scopeSeen)); // rule:registry-scope-same
  }
  function consume(challenge) {
    check(pattern(challenge, HEX) && !challenges.has(challenge)); // rule:challenge-once
    challenges.add(challenge);
  }

  function onStop(entry) {
    const { request, response } = entry.r;
    check(cur !== null && cur.seen && cur.stop === null && cur.n === stops.length && stops.length < ctx.stopped.length); // rule:stop-count
    const tx = ctx.stopped[stops.length];
    exact(request, STOP_REQUEST);
    exact(response, STOP_RESPONSE);
    check(request.schemaVersion === 1 && request.operation === 'stop-expect'); // rule:stop-shape
    checkScope(request.scope);
    check(request.trial === tx.serviceGeneration - 1); // rule:stop-trial
    check(same(request.transaction, tx)); // rule:stop-transaction
    check(Number.isSafeInteger(request.ordinal) && request.ordinal >= 1); // rule:stop-request
    exact(request.socket, ['localAddress', 'localPort', 'remoteAddress', 'remotePort', 'inode', 'fds']);
    check(request.socket.localAddress === '127.0.0.1' && request.socket.remoteAddress === '127.0.0.1' &&
      Number.isSafeInteger(request.socket.localPort) && request.socket.localPort > 0 && request.socket.localPort <= 65535 &&
      Number.isSafeInteger(request.socket.remotePort) && request.socket.remotePort > 0 && request.socket.remotePort <= 65535 &&
      pattern(request.socket.inode, UINT) && request.socket.inode !== '0' && Array.isArray(request.socket.fds) &&
      request.socket.fds.length >= 1 && request.socket.fds.length <= 16 &&
      request.socket.fds.every((fd, i) => Number.isSafeInteger(fd) && fd >= 0 &&
        (i === 0 || request.socket.fds[i - 1] < fd)));
    consume(request.challenge);
    const at = tick(response.stopExpectedAtNs);
    check(entry.mono >= at); // rule:announcement-tick
    check(response.stopCommitment === hash({ scope: request.scope, trial: request.trial, transaction: request.transaction,
      socket: request.socket, ordinal: request.ordinal, challenge: request.challenge })); // rule:stop-commitment
    cur.stop = { pos: entry.i, at, tx, commitment: response.stopCommitment, trial: tx.serviceGeneration - 1 };
    const observed = ctx.entries.find(row => row.action === 'stop-old' && row.substep === 'observed' &&
      row.serviceGeneration === tx.serviceGeneration && row.transactionId === tx.transactionId && row.transactionNonce === tx.transactionNonce);
    const fence = stepFenceByEntry.get(observed);
    const action = stepFences[ctx.entries.indexOf(observed) - 1];
    check(observed !== undefined && fence !== undefined && action !== undefined &&
      action.i < entry.i && action.mono <= at && entry.i < fence.i &&
      [cur.stopping, cur.deactivated, cur.stopped].every(item => item !== null && item.pos > entry.i && item.pos <= fence.i - 1) &&
      chain[fence.i - 2].r.process === null && chain[fence.i - 2].r.manager.MainPID === '0' &&
      chain[fence.i - 2].r.cgroupExists === false); // rule:stop-rows-before-observed-entry
    stops.push(cur.stop);
  }

  // The first sample without the process is at most 35 seconds after the
  // announcement. Returns the exit tick.
  function exitTick(epoch) {
    check(epoch.F !== null); // rule:exit-seen
    const exit = samples[epoch.F].after;
    check(exit - epoch.stop.at <= stopNs); // rule:exit-bound
    return exit;
  }
  // From the last sample that still shows the process to `end`, every sample's
  // after-before upper gap and BOOTTIME gap are at most one second. Returns the
  // largest monotonic upper gap.
  function oneSecond(epoch, end) {
    let largest = 0n;
    for (let j = epoch.L + 1; j <= end; j++) {
      const gap = samples[j].after - samples[j - 1].mono, boot = samples[j].boot - samples[j - 1].boot;
      check(gap <= intervalGapNs && boot <= intervalGapNs); // rule:one-second
      if (gap > largest) largest = gap;
    }
    return largest;
  }
  // No start, started, failed or restart-scheduled record from the stopped
  // record up to the cursor read after the last sample of the interval.
  function window(epoch, lastSeq) {
    for (const { row, seq } of rows) {
      if (row.UNIT !== ctx.unit) continue;
      check(!(seq >= epoch.stopped.seq && seq <= lastSeq && (startLike(row) || failedLike(row) || restartLike(row)))); // rule:restart-window
    }
  }

  // The last sample of the quiet interval: both before2-after1 and BOOTTIME2-
  // BOOTTIME1 are at least 30 seconds from the first absent sample. -1 if absent.
  const quietEnd = (epoch, exit) => {
    const exited = samples[epoch.F];
    return samples.findIndex((row, j) => j > epoch.F && row.mono - exit >= quietNs &&
      row.boot - exited.boot >= quietNs);
  };

  function onRetire(entry) {
    const { request, response } = entry.r;
    check(cur !== null && cur.stop !== null && cur.retire === null && cur.n === retirements && retirements < ctx.retired.length); // rule:retire-count
    const epoch = cur, stop = epoch.stop;
    const exit = exitTick(epoch);
    const end = quietEnd(epoch, exit);
    check(end >= 0); // rule:quiet-interval
    check(epoch.stopped.k <= samples[end].k); // rule:stopped-read
    const largest = oneSecond(epoch, end);
    window(epoch, fences[samples[end].k].last);
    exact(request, RETIRE_REQUEST);
    exact(response, RETIRE_RESPONSE);
    check(request.schemaVersion === 1 && request.operation === 'retired'); // rule:retire-shape
    checkScope(request.scope);
    check(request.trial === stop.trial && same(request.transaction, stop.tx)); // rule:retire-transaction
    check(request.stopCommitment === stop.commitment); // rule:retire-stop-commitment
    check(request.forced === false); // rule:not-forced
    check(tick(request.dispatchAtNs) === stop.at); // rule:dispatch-tick
    check(tick(request.exitedAtNs) === exit); // rule:exit-tick
    check(tick(request.quietUntilNs) === samples[end].mono); // rule:quiet-tick
    check(tick(request.maxSampleGapNs) === largest); // rule:gap-statement
    check(request.evidenceSha256 === entry.r.previous); // rule:evidence-digest
    consume(request.challenge);
    const closed = tick(response.closedAtNs);
    check(closed >= stop.at); // rule:close-after-announcement
    check(closed - stop.at <= stopNs); // rule:close-bound
    check(entry.mono >= closed + quietNs); // rule:registry-quiet
    check(response.retirementCommitment === hash({ statement: request, closedAtNs: response.closedAtNs })); // rule:retirement-commitment
    const observed = ctx.entries.find(row => row.action === 'prove-quiescence' && row.substep === 'observed' &&
      row.serviceGeneration === request.transaction.serviceGeneration && row.transactionId === request.transaction.transactionId &&
      row.transactionNonce === request.transaction.transactionNonce);
    const fence = stepFenceByEntry.get(observed);
    const observedSample = fence && fences.find(item => item.excerpt === fence.i - 1);
    const action = stepFences[ctx.entries.indexOf(observed) - 1];
    check(observed !== undefined && observedSample !== undefined && action !== undefined &&
      action.i < entry.i && entry.i < fence.i && observedSample.k >= samples[end].k &&
      chain[fence.i - 2].r.process === null && chain[fence.i - 2].r.manager.MainPID === '0' &&
      chain[fence.i - 2].r.cgroupExists === false); // rule:quiescence-before-observed-entry
    epoch.retire = { pos: entry.i, at: entry.mono };
    retirements++;
  }

  function onHandover(entry) {
    const { point, transaction, delegationSha256, checkpointHeadFingerprint, checkpointFenceHeadSha256, predecessor } = entry.r;
    check(handover === null); // rule:handover-once
    check(point === 'R1' || point === 'R2'); // rule:handover-point
    check(delegationSha256 === recovery); // rule:handover-delegation
    const update = ctx.update;
    check(update !== null && same(transaction, update.transaction)); // rule:handover-update-only
    check(checkpoint?.continued === true && checkpoint.point === point &&
      checkpointHeadFingerprint === checkpoint.headFingerprint && checkpointFenceHeadSha256 === checkpoint.fenceHeadSha256);
    checkPredecessor(predecessor);
    handover = point;
  }

  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    if (entry.kind === 'sample') {
      onSample(entry, fenceOf.get(i));
      i++;
    } else {
      if (entry.kind === 'registry-stop') onStop(entry);
      else if (entry.kind === 'registry-retire') onRetire(entry);
      else if (entry.kind === 'handover') onHandover(entry);
    }
  }

  check(stops.length === ctx.stopped.length && retirements === ctx.retired.length); // rule:journal-counts
  check((handover === null) === (recovery === null)); // rule:handover-delegation-unused
  if (checkpoint?.point === 'R2') {
    const stop = stops.find(item => same(item.tx, checkpoint.transaction));
    check(stop !== undefined && stop.pos < checkpoint.marker.i &&
      checkpoint.marker.r.stopCommitment === stop.commitment &&
      tick(checkpoint.marker.r.stopExpectedAtNs) === stop.at); // rule:r2-stop-preserved
  }
  check(epochs.every(epoch => epoch.seen)); // rule:epoch-seen
  for (const entry of ctx.entries.filter(row => row.action === 'start-trial' && row.substep === 'observed')) {
    const fence = stepFenceByEntry.get(entry);
    const sample = fence === undefined ? null : chain[fence.i - 2]?.r;
    const epoch = sample?.manager.InvocationID ? byInv.get(sample.manager.InvocationID) : null;
    const action = stepFences[ctx.entries.indexOf(entry) - 1];
    check(epoch !== null && epoch !== undefined && action !== undefined && epoch.startedAt > action.mono &&
      epoch.startedAt <= chain[fence.i - 2].mono + 999n && sample.process !== null &&
      sample.manager.MainPID === String(sample.process.pid) && epoch.inv === sample.manager.InvocationID); // rule:start-effect-before-observed-entry
  }
  // A start is read after the retirement of the epoch before it, not merely sampled after it.
  for (const epoch of epochs.slice(1)) {
    const prior = epochs[epoch.n - 1].retire;
    check(prior !== null && prior.at < epoch.startedAt); // rule:start-after-retirement-event-time
  }
  for (const epoch of epochs) {
    if (epoch.stop === null) {
      check(epoch.stopping === null && epoch.deactivated === null && epoch.stopped === null); // rule:stop-announced
      continue;
    }
    check(epoch.stopping.pos > epoch.stop.pos); // rule:stop-after-announcement
    // The PID 1 records carry CLOCK_MONOTONIC microseconds, the registry and the samples nanoseconds.
    check(BigInt(epoch.stopping.row.__MONOTONIC_TIMESTAMP) * 1000n + 999n >= epoch.stop.at); // rule:stopping-after-announcement
    check(BigInt(epoch.stopped.row.__MONOTONIC_TIMESTAMP) * 1000n <= epoch.stop.at + stopNs); // rule:stopped-record-bound
    if (epoch.retire === null) {
      // Open stop: only a hand-over at R2 leaves one. The exit was seen and the records so far are consistent.
      check(handover === 'R2' || checkpoint?.preHandover === true ||
        (checkpoint?.continued === false && checkpoint.point === 'R2')); // rule:open-stop
      const end = quietEnd(epoch, exitTick(epoch));
      const through = end >= 0 ? end : samples.length - 1;
      oneSecond(epoch, through);
      window(epoch, fences[samples[through].k].last);
    }
  }
  if (checkpoint?.continued === true || checkpoint?.preHandover === true) {
    const { handover: handoverEntry, retirement } = checkpoint;
    const predecessor = handoverEntry?.r.predecessor ?? retirement.r.predecessor;
    const start = rows.find(item => item.row.UNIT === predecessor.unit && item.row.INVOCATION_ID === predecessor.invocationId &&
      item.kind === 'controller' && item.row.MESSAGE_ID === ID.started && item.row.JOB_TYPE === 'start' && item.row.JOB_RESULT === 'done');
    const exited = rows.find(item => item.seq.toString() === retirement.r.eventSeqnum && item.row.UNIT === predecessor.unit &&
      item.row.INVOCATION_ID === predecessor.invocationId && abnormalControllerExit(item.row));
    check(start !== undefined && start.eventNs < chain[checkpoint.marker.i].mono &&
      exited !== undefined && exited.eventNs >= chain[checkpoint.marker.i].mono &&
      // A background sample may read the exit row before the cgroup is gone.
      exited.k <= fences.find(fence => fence.excerpt === retirement.i - 1)?.k &&
      exited.eventNs <= chain[retirement.i - 2].mono + 999n); // rule:controller-pid1-abnormal-retirement
  }
  return { stops: stops.length, retirements, starts: epochs.length - 1, epochs: epochs.length, samples: samples.length,
    handover, maxGap };
}

function freezeTree(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return Object.freeze(value.map(freezeTree));
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [key, freezeTree(item)])));
}

function inspectEvidence(input, handoverPending = false) {
  const { records, headSha256, journal, checkpoint, recoveryDelegationSha256 } =
    own(input, ['records', 'headSha256', 'journal', 'checkpoint', 'recoveryDelegationSha256']);
  check(Array.isArray(records) && !types.isProxy(records) && records.length >= 2 && records.length <= MAX_RECORDS && pattern(headSha256, HEX) &&
    (checkpoint === null || (plain(checkpoint) && !types.isProxy(checkpoint))) &&
    (recoveryDelegationSha256 === null || pattern(recoveryDelegationSha256, HEX))); // rule:input-shape
  const copied = recordData(records);
  const ctx = journalContext(journal);
  const chain = shape(copied, headSha256, ctx);
  const fences = layout(chain);
  const checkpointData = checkpoint === null ? null : checkpointContext(checkpoint, ctx);
  const boundCheckpoint = checkCheckpointBinding(chain, fences, ctx, checkpointData, recoveryDelegationSha256, handoverPending);
  const journalEvidence = readJournal(chain, fences, ctx);
  checkG1Binding(chain, fences, journalEvidence, ctx);
  const result = walk(chain, fences, journalEvidence, recoveryDelegationSha256, ctx, boundCheckpoint);
  if (handoverPending) {
    check(boundCheckpoint?.preHandover === true &&
      boundCheckpoint.retirement !== undefined && recoveryDelegationSha256 === null);
    const marker = boundCheckpoint.marker.r;
    const stopRows = copied.filter(record => record.kind === 'registry-stop' && same(record.request.transaction, marker.transaction));
    check(stopRows.length === (boundCheckpoint.point === 'R2' ? 1 : 0));
    const stop = stopRows[0];
    if (stop) check(stop.response.stopExpectedAtNs === marker.stopExpectedAtNs && stop.response.stopCommitment === marker.stopCommitment);
    const retirementIndex = boundCheckpoint.retirement.i;
    const sample = copied[retirementIndex - 2];
    const excerpt = copied[retirementIndex - 1];
    const retirement = copied[retirementIndex];
    const retirementFenceSha256 = hash({ sampleSha256: hash(sample), excerptSha256: hash(excerpt), retirementSha256: hash(retirement) });
    return Object.freeze({
      scope: 'handover-preflight-evidence', point: boundCheckpoint.point, writes: 0, headSha256,
      bootId: chain[0].r.bootId, sampler: freezeTree(chain[0].r.sampler),
      observerStop: stop ? freezeTree({ request: stop.request, response: stop.response }) : null,
      stopExpectedAtNs: marker.stopExpectedAtNs, stopCommitment: marker.stopCommitment,
      checkpointHeadFingerprint: boundCheckpoint.headFingerprint,
      checkpointFenceHeadSha256: boundCheckpoint.fenceHeadSha256,
      predecessor: freezeTree(retirement.predecessor), retirementEventSeqnum: retirement.eventSeqnum,
      retirementFenceSha256,
    });
  }
  return Object.freeze({
    scope: 'offline-validation', consistent: true, profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE,
    assurance: boundCheckpoint?.continued === false ? 'checkpoint-only' : 'sampled',
    stops: result.stops, retirements: result.retirements, starts: result.starts, epochs: result.epochs,
    samples: result.samples, handover: result.handover, maxSampleGapNs: String(result.maxGap), headSha256,
    checkpoint: boundCheckpoint === null ? null : Object.freeze({ point: boundCheckpoint.point,
      headFingerprint: boundCheckpoint.headFingerprint, fenceHeadSha256: boundCheckpoint.fenceHeadSha256,
      resumed: boundCheckpoint.continued }),
    notShown: LINUX_SUCCESSOR_EVIDENCE_NOT_SHOWN,
  });
}

/** Validate one complete sampled evidence chain without granting resumption authority. */
export function verifyLinuxSuccessorEvidence(input) {
  try {
    return inspectEvidence(input);
  } catch {
    throw new Error('LINUX_SUCCESSOR_EVIDENCE_INVALID');
  }
}

/** Verify the read-only handover prefix through predecessor retirement, before appending handover. */
export function inspectLinuxSuccessorHandoverEvidence(input) {
  try {
    return inspectEvidence(input, true);
  } catch {
    throw new Error('LINUX_SUCCESSOR_EVIDENCE_INVALID');
  }
}
