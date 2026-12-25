import { types } from 'node:util';
import {
  LINUX_SUCCESSOR_EVIDENCE_LIMITS, LINUX_SUCCESSOR_EVIDENCE_PROFILE, linuxSuccessorEvidenceDigest as digest,
} from './linux-successor-evidence.mjs';
import { createLinuxSuccessorRetirement } from './linux-successor-retirement.mjs';

// Sampling cadence. The verifier allows 10 s between ordinary samples and 1 s
// from the last living sample to the end of the 30 s quiet interval.
export const LINUX_SUCCESSOR_OBSERVER_SERVICE_LIMITS = Object.freeze({
  looseMs: 5000, stoppingMs: 500, effectMs: 8000, quietNs: 30_000_000_000n,
});

const CODE = 'LINUX_SUCCESSOR_OBSERVER_SERVICE_REFUSED';
const HEX = /^[0-9a-f]{64}$/;
const PROCESS_EXIT = '98e322203f7a4ed290d09fe03c09fe15';
const TRANSACTION = ['serviceGeneration', 'operation', 'transactionId', 'transactionNonce'];
const ACTOR = ['unit', 'invocationId', 'cgroup'];
const BOUNDARY = Object.freeze({ R1: 'publish-release', R2: 'stop-old' });
// A sample reads the manager and the unit files one after another. Do not take
// a background sample while the controller is changing them.
const EFFECTS = new Set(['unlink-enable', 'suppress-old', 'reload-old', 'publish-trial', 'reload-trial', 'start-trial',
  'arm-restart', 'reload-restart', 'enable', 'reload-enabled', 'remove-dropin', 'remove-directory', 'reload-removed']);

function refuse() {
  throw Object.assign(new Error(CODE), { code: CODE });
}
function check(condition) {
  if (!condition) refuse();
}
function fields(value, keys) {
  check(value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length);
  return Object.fromEntries(keys.map(key => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
    return [key, descriptor.value];
  }));
}
const same = (left, right) => digest(left) === digest(right);
const isHash = value => typeof value === 'string' && HEX.test(value);

/**
 * Own the observer's one chain. Every read or append passes one queue, so a
 * request can never fall between a sample and its excerpt.
 *
 * Controllers send intentions, never records. The registry key stays inside
 * `observerClient`; `readController(predecessor)` reads the predecessor's
 * manager state, PID and cgroup. This grants no recovery authority: the
 * administrator's credential does, and the offline verifier replays the result.
 */
export function createLinuxSuccessorObserverService(input) {
  const { observer, observerClient, readChain, readController, transactions, now } = fields(input,
    ['observer', 'observerClient', 'readChain', 'readController', 'transactions', 'now']);
  check(Array.isArray(transactions) && transactions.length > 0);
  const plan = transactions.map(value => Object.freeze(fields(value, TRANSACTION)));
  const limits = LINUX_SUCCESSOR_OBSERVER_SERVICE_LIMITS;

  let queue = Promise.resolve();
  let nextIndex = 0, lastSampleAt = null, lastFence = null;
  let g1 = null, nextSequence = null, previousFingerprint = null, lastStep = null;
  let opened = 0, completed = 0, session = null;
  let stopping = false, absentAt = null, stop = null;
  let checkpoint = null, exitSeqnum = null, retirement = null, handover = null, revalidated = false;
  let handoverHeads = new Set();
  let previousSample = null, gapExceeded = false;

  function exclusive(operation) {
    const result = queue.then(() => {
      check(observer.failed === false && !gapExceeded);
      return operation();
    });
    queue = result.catch(() => {});
    return result;
  }

  async function sampleFence() {
    const startedAt = now();
    const result = await observer.sampleFence();
    const { sample, excerpt, headSha256 } = result;
    nextIndex = excerpt.index + 1;
    lastSampleAt = startedAt;
    // The verifier refuses the whole chain after one longer gap. Stop here, not
    // after the daemon has been stopped for a run that cannot be accepted.
    const { looseGapNs } = LINUX_SUCCESSOR_EVIDENCE_LIMITS;
    gapExceeded ||= previousSample !== null &&
      (BigInt(sample.monotonicAfterNs) - BigInt(previousSample.monotonicNs) > looseGapNs ||
        BigInt(sample.boottimeNs) - BigInt(previousSample.boottimeNs) > looseGapNs);
    previousSample = sample;
    check(!gapExceeded);
    if (stopping && sample.process === null) {
      absentAt ??= BigInt(sample.monotonicAfterNs);
      if (BigInt(sample.monotonicNs) - absentAt >= limits.quietNs) stopping = false;
    }
    if (checkpoint !== null && exitSeqnum === null) {
      const { unit, invocationId } = checkpoint.predecessor;
      exitSeqnum = excerpt.records.find(row => row.UNIT === unit && row.INVOCATION_ID === invocationId &&
        row.MESSAGE_ID === PROCESS_EXIT &&
        row.MESSAGE === `${unit}: Main process exited, code=exited, status=1/FAILURE`)?.__SEQNUM ?? null;
    }
    if (retirement !== null && handover === null) handoverHeads.add(headSha256);
    return result;
  }

  // The retirement module samples and appends on its own; route it through the
  // same bookkeeping so there is a single view of the chain.
  const tracked = Object.freeze({
    sampleFence,
    observeClocks: () => observer.observeClocks(),
    async appendPreparedRecord(record, token) {
      const appended = await observer.appendPreparedRecord(record, token);
      nextIndex = record.index + 1;
      return appended;
    },
    bootId: observer.bootId,
    sampler: observer.sampler,
    get headSha256() { return observer.headSha256; },
    get failed() { return observer.failed; },
  });
  const stops = createLinuxSuccessorRetirement({ observer: tracked, observerClient, readChain });

  async function append(kind, payload) {
    const token = observer.observeClocks();
    return tracked.appendPreparedRecord({ schemaVersion: 1, profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE, index: nextIndex,
      previous: observer.headSha256, kind, bootId: observer.bootId, sampler: observer.sampler, ...token, ...payload }, token);
  }

  /**
   * Seal the first record set after G1. `assemble` receives the first sample,
   * its excerpt and the clock reading that the g1 record must carry. The next
   * sample follows at once because the 10 s bound runs from the first one.
   */
  function sealG1(assemble) {
    return exclusive(async () => {
      check(g1 === null && nextIndex === 0);
      const { sample, excerpt } = await sampleFence();
      const clock = observer.observeClocks();
      const result = fields(await assemble(Object.freeze({ sample, excerpt, clock })),
        ['record', 'nextSequence', 'previousJournalFingerprint']);
      check(result.record?.kind === 'g1' && result.record.fenceHeadSha256 === observer.headSha256 &&
        Number.isSafeInteger(result.nextSequence) && result.nextSequence > 1 && isHash(result.previousJournalFingerprint));
      const record = await tracked.appendPreparedRecord(result.record, clock);
      const headSha256 = observer.headSha256;
      await sampleFence();
      g1 = record;
      nextSequence = result.nextSequence;
      previousFingerprint = result.previousJournalFingerprint;
      return Object.freeze({ headSha256 });
    });
  }

  function dueInMs() {
    if (g1 === null) return null;
    const effect = lastStep?.substep === 'action' && EFFECTS.has(lastStep.action);
    const interval = stopping ? limits.stoppingMs : effect ? limits.effectMs : limits.looseMs;
    return Math.max(0, lastSampleAt + interval - now());
  }

  // The predecessor is retired by observation only: PID 1's exit row, then a
  // later fence with its PID, start time and cgroup gone.
  async function observeRetirement() {
    if (checkpoint === null || exitSeqnum === null || retirement !== null) return;
    const state = await readController(checkpoint.predecessor);
    const { loadState, activeState, mainPid, process, cgroupExists } = fields(state,
      ['loadState', 'activeState', 'mainPid', 'process', 'cgroupExists']);
    if (mainPid !== '0' || process !== null || cgroupExists !== false ||
        !((loadState === 'loaded' && activeState === 'failed') ||
          (loadState === 'not-found' && activeState === 'inactive'))) return;
    const fence = lastFence;
    const record = await append('controller-retirement', { point: checkpoint.point, predecessor: checkpoint.predecessor,
      loadState, activeState, mainPid, process, cgroupExists, eventSeqnum: exitSeqnum });
    retirement = Object.freeze({ fenceSha256: digest({ sampleSha256: digest(fence.sample),
      excerptSha256: digest(fence.excerpt), retirementSha256: digest(record) }) });
    handoverHeads = new Set([observer.headSha256]);
  }

  function background() {
    return exclusive(async () => {
      if (dueInMs() !== 0) return;
      lastFence = await sampleFence();
      await observeRetirement();
    });
  }

  /**
   * Admit one controller for one credential. A transaction is opened once. The
   * only second session is the recovery of a sealed checkpoint whose controller
   * has been observed to retire.
   */
  function openSession(value) {
    return exclusive(() => {
      const credential = fields(value, ['transaction', 'stopPoint', 'controller']);
      const transaction = fields(credential.transaction, TRANSACTION);
      const controller = Object.freeze(fields(credential.controller, ACTOR));
      check(g1 !== null && session === null);
      const recovery = checkpoint !== null && handover === null;
      if (recovery) {
        check(retirement !== null && !checkpoint.recoveryOpened && credential.stopPoint === 'none' &&
          same(transaction, checkpoint.transaction) && controller.unit !== checkpoint.predecessor.unit);
        checkpoint.recoveryOpened = true;
      } else {
        check(opened === completed && opened < plan.length && same(transaction, plan[opened]) &&
          (credential.stopPoint === 'none' ||
            (Object.hasOwn(BOUNDARY, credential.stopPoint) && transaction.operation === 'update')));
        opened += 1;
        stop = null;
      }
      session = Object.freeze({ transaction: Object.freeze(transaction), stopPoint: credential.stopPoint, controller, recovery });
    });
  }
  const closeSession = () => exclusive(() => { session = null; });
  // A recovery credential may arrive before its predecessor is seen to retire.
  // Reading it then would spend it, so the caller waits. After R2 it also waits
  // for the quiet interval: a recovery reads the whole chain several times, which
  // could delay a sample beyond the one second allowed there.
  const accepting = () => session === null && (checkpoint === null || (retirement !== null && !stopping));

  const operations = {
    __proto__: null,
    async sampleFence(body) {
      fields(body, []);
      return sampleFence();
    },
    async readChain(body) {
      fields(body, []);
      return { headSha256: observer.headSha256, records: await readChain() };
    },
    async stepFence(body) {
      const { nextEntryPosition, previousJournalFingerprint } = fields(body, ['nextEntryPosition', 'previousJournalFingerprint']);
      const position = fields(nextEntryPosition,
        ['sequence', 'serviceGeneration', 'transactionId', 'transactionNonce', 'ordinal', 'action', 'substep']);
      const { serviceGeneration, transactionId, transactionNonce } = session.transaction;
      check(position.sequence === nextSequence && position.serviceGeneration === serviceGeneration &&
        position.transactionId === transactionId && position.transactionNonce === transactionNonce &&
        isHash(previousJournalFingerprint) && opened > completed &&
        (previousFingerprint === null || previousJournalFingerprint === previousFingerprint));
      // Nothing follows a checkpoint until its recovery is handed over, and R1
      // also reads both publications again first.
      check(checkpoint === null || handover !== null);
      check(!session.recovery || checkpoint.point !== 'R1' || revalidated);
      await sampleFence();
      const record = await append('step-fence', { nextEntryPosition: position, previousJournalFingerprint,
        fenceHeadSha256: observer.headSha256 });
      nextSequence += 1;
      previousFingerprint = null;
      lastStep = Object.freeze({ action: position.action, substep: position.substep, sha256: digest(record) });
      if (position.action === 'committed' && position.substep === 'observed') completed += 1;
      return { headSha256: observer.headSha256 };
    },
    async recordStop(body) {
      const recorded = await stops.recordStop(body);
      stop = Object.freeze({ stopCommitment: recorded.stopCommitment, stopExpectedAtNs: body.response.stopExpectedAtNs });
      stopping = true;
      absentAt = null;
      // The one second runs from the last living sample, and the chain reads
      // above grow with the chain. The controller stops the daemon only after
      // this answer, so take that sample now.
      const { sample } = await sampleFence();
      check(sample.process !== null);
      return recorded;
    },
    retire: body => stops.retire(body),
    async checkpoint(body, sender) {
      const { point, headFingerprint } = fields(body, ['point', 'headFingerprint']);
      check(checkpoint === null && !session.recovery && Object.hasOwn(BOUNDARY, point) && point === session.stopPoint &&
        isHash(headFingerprint) && lastStep?.action === BOUNDARY[point] && lastStep.substep === 'observed' &&
        (point === 'R2') === (stop !== null));
      const predecessor = Object.freeze({ ...sender });
      await append('checkpoint', { point, anchorFingerprint: g1.anchorFingerprint, headFingerprint, pendingFingerprint: null,
        fenceHeadSha256: lastStep.sha256, transaction: session.transaction, stopCommitment: stop?.stopCommitment ?? null,
        stopExpectedAtNs: stop?.stopExpectedAtNs ?? null, predecessor });
      checkpoint = { point, headFingerprint, fenceHeadSha256: lastStep.sha256, transaction: session.transaction, predecessor,
        recoveryOpened: false };
      return { point, headFingerprint, headSha256: observer.headSha256, durable: true };
    },
    async commitHandover(body) {
      const { expectedHeadSha256, retirementFenceSha256, ...payload } = fields(body, ['expectedHeadSha256', 'point', 'transaction',
        'delegationSha256', 'checkpointHeadFingerprint', 'checkpointFenceHeadSha256', 'predecessor', 'retirementFenceSha256']);
      check(session.recovery && handover === null && retirement?.fenceSha256 === retirementFenceSha256 &&
        isHash(payload.delegationSha256) && payload.point === checkpoint.point &&
        same(payload.transaction, checkpoint.transaction) && same(payload.predecessor, checkpoint.predecessor) &&
        payload.checkpointHeadFingerprint === checkpoint.headFingerprint &&
        payload.checkpointFenceHeadSha256 === checkpoint.fenceHeadSha256 && handoverHeads.has(expectedHeadSha256));
      // One full read of the stored chain before a record that cannot be undone.
      const stored = await readChain();
      const previousHeadSha256 = observer.headSha256;
      check(stored.length === nextIndex && digest(stored.at(-1)) === previousHeadSha256);
      handover = await append('handover', payload);
      return { expectedHeadSha256, previousHeadSha256, headSha256: observer.headSha256, durable: true };
    },
    async publicationRevalidation(body) {
      const { reservationFingerprint, current, candidate } = fields(body, ['reservationFingerprint', 'current', 'candidate']);
      check(session.recovery && handover !== null && checkpoint.point === 'R1' && !revalidated && isHash(reservationFingerprint));
      for (const artifact of [current, candidate]) {
        check(Object.values(fields(artifact, ['manifestFingerprint', 'releaseTreeFingerprint', 'bindingFingerprint'])).every(isHash));
      }
      await sampleFence();
      await append('publication-revalidation', { point: 'R1', mode: 'read-only', transaction: session.transaction,
        reservationFingerprint, current, candidate, fenceHeadSha256: observer.headSha256 });
      revalidated = true;
      return { headSha256: observer.headSha256, durable: true };
    },
  };

  /** Run one request. `sender` is the controller identity the IPC helper authenticated. */
  function handle(operation, body, senderValue) {
    return exclusive(() => {
      check(session !== null && Object.hasOwn(operations, operation));
      const sender = fields(senderValue, ['unit', 'invocationId', 'pid', 'startTicks', 'cgroup']);
      check(ACTOR.every(key => sender[key] === session.controller[key]));
      return operations[operation](body, sender);
    });
  }

  return Object.freeze({ sealG1, background, dueInMs, accepting, openSession, closeSession, handle });
}
