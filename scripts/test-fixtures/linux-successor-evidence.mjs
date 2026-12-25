import assert from 'node:assert/strict';
import { canonicalJsonBytes, canonicalJsonHash } from '../../shared/strict-json.js';
import { buildServiceTombstone, serviceJournalHeadFingerprint } from '../../shared/service-lifecycle-envelope.js';
import { linuxSuccessorEvidenceDigest as digest, verifyLinuxSuccessorEvidence } from '../linux-successor-evidence.mjs';
import { inspectLinuxSuccessorJournal } from '../linux-successor-journal.mjs';

// Builders for chains of the `linux-daemon-successor-sampled-v1` profile. Pure
// data: no guest, no systemd, no clock. The PID 1 rows are modelled on the
// records measured on systemd 255.4 for a stand-in unit (MESSAGE_ID values,
// JOB_TYPE/JOB_RESULT and message shapes), with the stand-in unit name replaced.
// The starting row is not from those records: its MESSAGE_ID is a catalog value.
// The sampler's own tests are expected to reuse buildSuccessorEvidence().
const S = 1_000_000_000n;
const ms = value => BigInt(value) * 1_000_000n;
const ZERO = '0'.repeat(64);
const OFFSET = 3_000_000_000n;
const SEQNUM_ID = '8c2f355e7f974b07a108dce66b2c4983';
const journalLimits = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const chainLimits = { maxBytes: 256 << 20, maxDepth: 16, maxNodes: 10_000_000 };
const journalHash = value => canonicalJsonHash(value, journalLimits);
const hex = value => BigInt(value).toString(16).padStart(8, '0');
const sha = label => digest({ label });
const incrementalSession = Symbol('incremental successor evidence session');
export const successorInvocation = n => n === 0 ? 'c'.repeat(32) : sha(`invocation ${n}`).slice(0, 32);
const MESSAGE_ID = Object.freeze({
  started: '39f53479d3a045ac8e11786248231fbf', stopping: 'de5b426a63be47a7b6ac3eaac82e2f6f',
  success: '7ad2d189f7e94e70a38c781354912448', stopped: '9d1aaa27d60140bd96365438aad20286',
  processExit: '98e322203f7a4ed290d09fe03c09fe15', failureResult: 'd9b373ed55a64feb8242e02dbe79a49c',
});
const SAMPLER = Object.freeze({ pid: 777, startTicks: '9999' });
const PROCESSES = [{ pid: 42001, startTicks: '123456' }, { pid: 5252, startTicks: '223456' }, { pid: 6262, startTicks: '323456' }];
const FACTS = { dev: '2049', ino: '1000', mode: '33188', uid: '0', sha256: sha('object') };
const OBJECTS = { dropin: { ...FACTS, ino: '1001', sha256: '8'.repeat(64) }, enablementLink: { ...FACTS, ino: '1002' }, template: { ...FACTS, ino: '1003' } };

/** The facts of a journal document the builder needs; the verifier derives the same from the same bytes. */
export function readSuccessorJournal(document) {
  const { anchor, head, entries } = JSON.parse(document);
  const byGeneration = new Map();
  for (const entry of entries) {
    if (!byGeneration.has(entry.serviceGeneration)) {
      byGeneration.set(entry.serviceGeneration, { observed: new Set(), transaction: { serviceGeneration: entry.serviceGeneration,
        operation: entry.operation, transactionId: entry.transactionId, transactionNonce: entry.transactionNonce } });
    }
    if (entry.substep === 'observed') byGeneration.get(entry.serviceGeneration).observed.add(entry.action);
  }
  return { boot: anchor.boot, machine: anchor.machine, serviceKey: anchor.installation.serviceKey,
    templateSha256: anchor.installation.templateSha256, anchorFingerprint: digest(anchor),
    physicalFingerprint: anchor.physicalFingerprint, headFingerprint: head.headFingerprint,
    firstEntrySequence: head.sequence - entries.length + 1, entries, transactions: [...byGeneration.values()] };
}

/**
 * Chain a list of records: index and previous digest, and fill the registry
 * statements that are functions of other records (stop commitment, retire stop
 * commitment, evidence digest and retirement commitment) where they still hold
 * the placeholder ZERO. A value set by the caller is kept, so a test can plant a wrong one.
 * `index: false` keeps the indexes, `link(i, previous)` replaces a previous digest.
 * Returns the head digest.
 */
export function sealSuccessorEvidence(records, { index = true, link = (i, previous) => previous,
  beforeRecord = null, afterRecord = null } = {}) {
  let previous = ZERO, stop = null, checkpointFenceHeadSha256 = null;
  for (const [i, record] of records.entries()) {
    if (index) record.index = i;
    record.previous = link(i, previous);
    if (['g1', 'checkpoint', 'step-fence', 'publication-revalidation'].includes(record.kind) && record.fenceHeadSha256 === ZERO) {
      record.fenceHeadSha256 = previous;
    }
    if (record.kind === 'checkpoint') checkpointFenceHeadSha256 = record.fenceHeadSha256;
    if (record.kind === 'handover' && record.checkpointFenceHeadSha256 === ZERO) {
      record.checkpointFenceHeadSha256 = checkpointFenceHeadSha256;
    }
    if (record.kind === 'registry-stop') {
      const { scope, trial, transaction, socket, ordinal, challenge } = record.request;
      if (record.response.stopCommitment === ZERO) record.response.stopCommitment = digest({ scope, trial, transaction, socket, ordinal, challenge });
      stop = record.response.stopCommitment;
    }
    if (record.kind === 'registry-retire') {
      if (record.request.stopCommitment === ZERO) record.request.stopCommitment = stop;
      if (record.request.evidenceSha256 === ZERO) record.request.evidenceSha256 = previous;
      if (record.response.retirementCommitment === ZERO) record.response.retirementCommitment = retireCommitment(record);
    }
    beforeRecord?.(record, i, previous);
    previous = digest(record);
    afterRecord?.(record, i, previous);
  }
  return previous;
}

/** The registry's retirement commitment of a registry-retire record. */
export const retireCommitment = (record) => digest({ statement: record.request, closedAtNs: record.response.closedAtNs });
const tx = (item) => item.transaction;
function defaults(options) {
  return {
    spacing: 5n * S, fast: ms(500), exitDelay: ms(1500), quiet: 30n * S, closeAfter: ms(1200), retireLag: ms(50),
    checkpoint: null, controllerStarted: false, predecessor: null, rowEnd: null, fastStep: null, quietStep: null,
    stayAlive: false, unloaded: false, retained: false,
    skipStart: false, skipStop: false, afterSpacing: 5n * S, waitRegistry: true, processes: PROCESSES, extraStart: false, unseenStart: false,
    stoppingAt: null, stoppingStamp: null, retireAfterStart: false, startRowLate: false, earlyStartRow: false,
    ...options };
}

/**
 * Build a valid chain for a published journal prefix. `document` is the journal
 * document bytes. Options (all optional) exist so tests can change exactly one
 * property of the schedule: spacing (between samples outside the one-second
 * interval), fast (inside it), exitDelay (announcement to first absent sample),
 * quiet (first absent sample to the end of the quiet interval), closeAfter,
 * handover ('R1' | 'R2'). `edit(records, {ticks, scope, unit, boot32})` runs before
 * sealing; `link` and `keepIndex` are passed to the seal.
 * Returns {records, headSha256, ticks} where ticks lists the registry ticks of each stop.
 */
export function buildSuccessorEvidence(document, options = {}) {
  const incremental = options[incrementalSession] === true;
  const o = defaults(options);
  let currentDocument = document;
  let journal = readSuccessorJournal(currentDocument);
  let checkpoint = o.checkpoint === null ? null : readSuccessorJournal(o.checkpoint.journal.document);
  let checkpointRetained = o.checkpoint === null ? null : JSON.parse(o.checkpoint.journal.retained);
  let checkpointHead = checkpoint?.entries.at(-1) ?? null;
  const point = o.checkpoint?.point ?? options.autoCheckpointPoint ?? null;
  const predecessor = o.checkpoint?.predecessor ?? o.predecessor ?? {
    unit: `gjc-successor-controller-${point?.toLowerCase() ?? 'none'}-1.service`,
    invocationId: sha('predecessor invocation').slice(0, 32), pid: 8181, startTicks: '818100',
    cgroup: `/system.slice/gjc-successor-controller-${point?.toLowerCase() ?? 'none'}-1.service`,
  };
  const boot32 = journal.boot.replaceAll('-', '');
  const unit = `gjc-remote-daemon@${journal.serviceKey}.service`;
  const scope = { guest: 'gjc-issue240-successor', machineId: journal.machine, bootId: journal.boot,
    serviceKey: journal.serviceKey, registryInvocation: sha('registry') };
  const records = [], pending = [], ticks = [], boundEntries = [];
  let seq = 4000n, challenge = 0, epoch = 0, running = true, lastAt = 0n, stopState = null, checkpointRecord = null;
  let processedEntries = 0, previousRecordFingerprint = ZERO, stopCommitment = null,
    checkpointFenceHeadSha256 = null, checkpointRecords = null, checkpointJournalPair = null;
  const invocation = successorInvocation;
  const physical = { dropin: structuredClone(OBJECTS.dropin), enablementLink: structuredClone(OBJECTS.enablementLink),
    unitFileState: 'enabled', restart: 'on-failure', needDaemonReload: 'no', dropinVersion: 0 };
  function changeDropin(label) {
    physical.dropinVersion++;
    physical.dropin = { ...OBJECTS.dropin, ino: String(2000 + physical.dropinVersion), sha256: sha(`drop-in ${label}`) };
  }
  function applyPhysicalAction(entry) {
    if (entry.substep !== 'observed') return;
    switch (entry.action) {
      case 'unlink-enable':
        physical.enablementLink = null;
        break;
      case 'suppress-old':
        changeDropin('suppress-old');
        physical.dropin.sha256 = (entry.operation === 'rollback' ? 'c' : 'b').repeat(64);
        physical.needDaemonReload = 'yes';
        break;
      case 'reload-old':
        physical.needDaemonReload = 'no';
        physical.restart = 'no';
        physical.unitFileState = 'disabled';
        break;
      case 'publish-trial':
        changeDropin('publish-trial');
        // The stopped unit is unloaded: no reload is pending after this change.
        physical.dropin.sha256 = (entry.operation === 'update' ? 'c' : 'b').repeat(64);
        break;
      case 'arm-restart':
        changeDropin('arm-restart');
        physical.needDaemonReload = 'yes';
        break;
      case 'reload-restart':
        physical.needDaemonReload = 'no';
        physical.restart = 'on-failure';
        break;
      case 'enable':
        physical.enablementLink = { ...OBJECTS.enablementLink, ino: '3001', sha256: sha('enablement link enabled') };
        break;
      case 'reload-enabled':
        physical.unitFileState = 'enabled';
        break;
      case 'remove-dropin':
        // Only the template's own settings are left, visible at once.
        physical.dropin = null;
        physical.restart = 'on-failure';
        break;
      default:
        break;
    }
  }
  const cursor = value => `s=${SEQNUM_ID};i=${value.toString(16)};b=${boot32};m=${hex(value)};t=${hex(value)};x=${hex(value)}`;
  let lastCursor = cursor(seq);
  function sealIncrementalRecord(record) {
    record.index = records.length - 1;
    record.previous = previousRecordFingerprint;
    if (['g1', 'checkpoint', 'step-fence', 'publication-revalidation'].includes(record.kind) &&
      record.fenceHeadSha256 === ZERO) record.fenceHeadSha256 = previousRecordFingerprint;
    if (record.kind === 'checkpoint') checkpointFenceHeadSha256 = record.fenceHeadSha256;
    if (record.kind === 'handover' && record.checkpointFenceHeadSha256 === ZERO) {
      record.checkpointFenceHeadSha256 = checkpointFenceHeadSha256;
    }
    if (record.kind === 'registry-stop') {
      const { scope: stopScope, trial, transaction, socket, ordinal, challenge: stopChallenge } = record.request;
      if (record.response.stopCommitment === ZERO) {
        record.response.stopCommitment = digest({ scope: stopScope, trial, transaction, socket, ordinal, challenge: stopChallenge });
      }
      stopCommitment = record.response.stopCommitment;
    }
    if (record.kind === 'registry-retire') {
      if (record.request.stopCommitment === ZERO) record.request.stopCommitment = stopCommitment;
      if (record.request.evidenceSha256 === ZERO) record.request.evidenceSha256 = previousRecordFingerprint;
      if (record.response.retirementCommitment === ZERO) record.response.retirementCommitment = retireCommitment(record);
    }
    previousRecordFingerprint = digest(record);
  }
  const push = (kind, at, fields) => {
    const record = { schemaVersion: 1, profile: 'linux-daemon-successor-sampled-v1', index: 0, previous: ZERO, kind,
      bootId: journal.boot, sampler: { ...SAMPLER }, monotonicNs: String(at), boottimeNs: String(at + OFFSET),
      monotonicAfterNs: String(at), ...fields };
    records.push(record);
    if (incremental) sealIncrementalRecord(record);
    return record;
  };
  const row = (kind, at, inv, extra = {}, rowUnit = unit) => {
    const shapes = {
      started: { MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${rowUnit} - gjc daemon.` },
      controllerStarted: { MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${rowUnit} - gjc successor controller.` },
      starting: { MESSAGE_ID: '7d4958e842da4a758f6c1cdc7b36dcc5', JOB_TYPE: 'start', MESSAGE: `Starting ${rowUnit} - gjc daemon...` },
      stopping: { MESSAGE_ID: MESSAGE_ID.stopping, JOB_TYPE: 'stop', MESSAGE: `Stopping ${rowUnit} - gjc daemon...` },
      deactivated: { MESSAGE_ID: MESSAGE_ID.success, MESSAGE: `${rowUnit}: Deactivated successfully.` },
      stopped: { MESSAGE_ID: MESSAGE_ID.stopped, JOB_TYPE: 'stop', JOB_RESULT: 'done', MESSAGE: `Stopped ${rowUnit} - gjc daemon.` },
      controllerExited: { MESSAGE_ID: MESSAGE_ID.processExit,
        MESSAGE: `${rowUnit}: Main process exited, code=exited, status=1/FAILURE` },
    };
    return { at, row: { PRIORITY: '6', UNIT: rowUnit, _BOOT_ID: boot32, _PID: '1', __SEQNUM_ID: SEQNUM_ID,
      __MONOTONIC_TIMESTAMP: String(at / 1000n), INVOCATION_ID: inv, ...shapes[kind], ...extra } };
  };
  function sample(at, state) {
    if (at <= lastAt) throw new Error('fixture: sample time did not advance');
    lastAt = at;
    const inv = state.inv ?? '';
    const alive = state.process ?? null;
    const keep = alive === null && o.retained && state.keep ? state.keep : null;
    const manager = keep
      ? { ActiveState: 'inactive', ControlGroup: '', ExecMainCode: '1', ExecMainPID: String(keep.pid),
        ExecMainStartTimestampMonotonic: String(20_000_000n + BigInt(epoch) * 1_000_000_000n), ExecMainStatus: '0', InvocationID: inv,
        LoadState: 'loaded', MainPID: '0', NRestarts: '0', NeedDaemonReload: physical.needDaemonReload, Restart: physical.restart, Result: 'success',
        SubState: 'dead', UnitFileState: physical.unitFileState }
      : alive
      ? { ActiveState: 'active', ControlGroup: `/system.slice/${unit}`, ExecMainCode: '0', ExecMainPID: String(alive.pid),
        ExecMainStartTimestampMonotonic: String(20_000_000n + BigInt(epoch) * 1_000_000_000n), ExecMainStatus: '0', InvocationID: inv, LoadState: 'loaded',
        MainPID: String(alive.pid), NRestarts: '0', NeedDaemonReload: physical.needDaemonReload, Restart: physical.restart, Result: 'success',
        SubState: 'running', UnitFileState: physical.unitFileState }
      : { ActiveState: 'inactive', ControlGroup: '', ExecMainCode: '0', ExecMainPID: '0', ExecMainStartTimestampMonotonic: '0',
        ExecMainStatus: '0', InvocationID: '', LoadState: o.unloaded ? 'not-found' : 'loaded', MainPID: '0', NRestarts: '0',
        NeedDaemonReload: physical.needDaemonReload, Restart: physical.restart, Result: 'success', SubState: 'dead',
        UnitFileState: o.unloaded ? '' : physical.unitFileState };
    const objects = { dropin: physical.dropin === null ? null : { ...physical.dropin },
      enablementLink: physical.enablementLink === null ? null : { ...physical.enablementLink }, template: structuredClone(OBJECTS.template) };
    objects.template.sha256 = journal.templateSha256;
    push('sample', at, { manager, managerLogLevel: 'info', unitLogLevelMax: '-1', process: alive ? { ...alive } : null,
      cgroupExists: alive !== null, objects });
    // The cursor read follows the sample immediately. The unfiltered range holds
    // the unit's PID 1 rows and filler rows of other units; the last sequence
    // number is free so a test can place one more unit row there.
    const due = pending.filter(item => item.at <= at).sort((a, b) => (a.at < b.at ? -1 : 1));
    pending.splice(0, pending.length, ...pending.filter(item => item.at > at));
    const first = seq + 1n, last = first + BigInt(due.length) + 1n;
    const rows = due.map((item, i) => {
      const number = first + 1n + BigInt(i);
      return { ...item.row, __SEQNUM: String(number), __CURSOR: cursor(number) };
    });
    push('excerpt', at + ms(1), { fromCursor: lastCursor, toCursor: cursor(last),
      range: { seqnumId: SEQNUM_ID, firstSeqnum: String(first), lastSeqnum: String(last), count: Number(last - first + 1n), lossNotices: 0 },
      records: rows });
    const excerpt = records.at(-1);
    lastCursor = cursor(last);
    seq = last;
    return excerpt;
  }
  const alive = () => (o.unseenStart && epoch > 0 ? gone() : { inv: invocation(epoch), process: o.processes[epoch] });
  const gone = () => (o.retained ? { inv: invocation(epoch), process: null, keep: o.processes[epoch] } : { inv: '', process: null });
  function emitCheckpoint(point, stop = null) {
    if (o.checkpoint === null || o.checkpoint.point !== point || checkpointRecord !== null) return;
    const stopCommitment = stop === null ? null : digest({ scope: stop.request.scope, trial: stop.request.trial,
      transaction: stop.request.transaction, socket: stop.request.socket, ordinal: stop.request.ordinal, challenge: stop.request.challenge });
    if (typeof checkpointHead.fenceHeadSha256 !== 'string') throw new Error('fixture: checkpoint observed fence is missing');
    sample(lastAt + ms(3), running ? alive() : gone());
    push('checkpoint', lastAt + ms(1), { point, anchorFingerprint: checkpointRetained.anchorFingerprint,
      headFingerprint: checkpointRetained.headFingerprint, pendingFingerprint: checkpointRetained.pendingFingerprint,
      fenceHeadSha256: checkpointHead.fenceHeadSha256, transaction: { serviceGeneration: checkpointHead.serviceGeneration, operation: checkpointHead.operation,
        transactionId: checkpointHead.transactionId, transactionNonce: checkpointHead.transactionNonce },
      stopCommitment, stopExpectedAtNs: stop === null ? null : String(stop.response.stopExpectedAtNs), predecessor: { ...predecessor } });
    checkpointRecord = records.at(-1);
    if (incremental && options.autoCheckpointPoint !== undefined) checkpointRecords = records.slice();
    if (!o.checkpoint.continued) return;
    const eventAt = lastAt + ms(12);
    pending.push(row('controllerExited', eventAt, predecessor.invocationId, {}, predecessor.unit));
    const excerpt = sample(eventAt + ms(1), running ? alive() : gone());
    const retiredRow = excerpt.records.find(item => item.UNIT === predecessor.unit && item.INVOCATION_ID === predecessor.invocationId &&
      item.MESSAGE_ID === MESSAGE_ID.processExit);
    if (!retiredRow) throw new Error('fixture: controller abnormal exit row was not sampled');
    // A background sample can read the exit row before the retirement's own fence.
    if (o.checkpoint.exitReadEarly) sample(lastAt + ms(3), running ? alive() : gone());
    const unitState = o.checkpoint.controllerLoadState ?? 'loaded';
    push('controller-retirement', lastAt + ms(1), { point, predecessor: { ...predecessor },
      loadState: unitState, activeState: unitState === 'not-found' ? 'inactive' : 'failed', mainPid: '0', process: null,
      cgroupExists: false, eventSeqnum: retiredRow.__SEQNUM });
    sample(lastAt + ms(3), running ? alive() : gone());
    push('handover', lastAt + ms(2), { point, transaction: { serviceGeneration: checkpointHead.serviceGeneration,
      operation: checkpointHead.operation, transactionId: checkpointHead.transactionId, transactionNonce: checkpointHead.transactionNonce },
    delegationSha256: sha('recovery delegation'), checkpointHeadFingerprint: checkpointRetained.headFingerprint,
    checkpointFenceHeadSha256: ZERO, predecessor });
  }

  function transaction(entry) {
    return { serviceGeneration: entry.serviceGeneration, operation: entry.operation,
      transactionId: entry.transactionId, transactionNonce: entry.transactionNonce };
  }
  function announceStop(entry) {
    const tx = transaction(entry), at = lastAt + ms(10);
    const socket = { localAddress: '127.0.0.1', localPort: 32100 + epoch,
      remoteAddress: '127.0.0.1', remotePort: 32200 + epoch, inode: String(900 + epoch), fds: [4 + epoch, 5 + epoch] };
    const request = { schemaVersion: 1, operation: 'stop-expect', scope, trial: tx.serviceGeneration - 1, transaction: tx,
      socket, ordinal: 1, challenge: sha(`challenge ${challenge++}`) };
    const response = { stopExpectedAtNs: String(at), stopCommitment: ZERO };
    push('registry-stop', at + ms(1), { request, response });
    const exit = at + o.exitDelay;
    pending.push(row('stopping', o.stoppingAt === null ? at + ms(300) : at + o.stoppingAt, invocation(epoch),
      o.stoppingStamp === null ? {} : { __MONOTONIC_TIMESTAMP: String((at + o.stoppingStamp) / 1000n) }));
    const rowEnd = o.rowEnd === null ? exit : at + o.rowEnd;
    pending.push(row('deactivated', rowEnd - ms(300), invocation(epoch)));
    pending.push(row('stopped', rowEnd - ms(290), invocation(epoch)));
    stopState = { at, exit, closed: at + o.closeAfter, tx, request, response, lastAlive: lastAt };
  }
  function retireStop() {
    if (stopState === null) throw new Error('fixture: quiescence has no stop');
    const stop = stopState;
    const after = o.stayAlive ? alive : gone;
    let end = lastAt;
    for (let step = 0; end - stop.exit < o.quiet; step++) {
      end += o.quietStep === null ? o.fast : o.quietStep(step);
      sample(end, after());
    }
    if (o.earlyStartRow) {
      pending.push(row('started', end - ms(100), invocation(epoch + 1)));
      end += ms(1);
      sample(end, after());
    }
    const sampledAt = records.filter(record => record.kind === 'sample').map(record => ({
      before: BigInt(record.monotonicNs), after: BigInt(record.monotonicAfterNs),
    })).filter(sample => sample.before >= stop.lastAlive && sample.before <= end);
    let largest = 0n;
    for (let index = 1; index < sampledAt.length; index++) {
      const gap = sampledAt[index].after - sampledAt[index - 1].before;
      if (gap > largest) largest = gap;
    }
    const request = { schemaVersion: 1, operation: 'retired', scope, trial: stop.request.trial,
      transaction: stop.tx, stopCommitment: ZERO, dispatchAtNs: String(stop.at), exitedAtNs: String(stop.exit),
      quietUntilNs: String(end), maxSampleGapNs: String(largest), forced: false, evidenceSha256: ZERO,
      challenge: sha(`challenge ${challenge++}`) };
    push('registry-retire', end + o.retireLag, { request,
      response: { retirementCommitment: ZERO, closedAtNs: String(stop.closed) } });
    ticks.push({ announced: stop.at, exit: stop.exit, end, quietStart: stop.lastAlive });
    running = false;
    stopState = null;
  }
  function startTrial() {
    const at = lastAt + ms(200);
    epoch++;
    pending.push(row('starting', at - ms(100), invocation(epoch)));
    pending.push(row('started', o.startRowLate ? at + 3n * S : at, invocation(epoch)));
    running = true;
  }
  function publicationRevalidation() {
    const reservation = journal.entries.find(entry => entry.operation === 'update' && entry.action === 'reserve' && entry.substep === 'observed');
    const publication = journal.entries.find(entry => entry.operation === 'update' && entry.action === 'publish-release' && entry.substep === 'observed');
    const current = JSON.parse(currentDocument).anchor.snapshot.records.references.value.current.artifacts[0];
    const bind = item => ({ manifestFingerprint: item.manifestFingerprint,
      releaseTreeFingerprint: item.treeFingerprint, bindingFingerprint: item.bindingFingerprint });
    return { point: 'R1', mode: 'read-only', transaction: transaction(publication),
      reservationFingerprint: reservation.evidence, current: bind(current), candidate: bind(publication.evidence) };
  }
  function emitStepFence(entry, index, at) {
    sample(at, running ? alive() : gone());
    const nextEntryPosition = { sequence: journal.firstEntrySequence + index,
      serviceGeneration: entry.serviceGeneration, transactionId: entry.transactionId, transactionNonce: entry.transactionNonce,
      ordinal: entry.ordinal, action: entry.action, substep: entry.substep };
    push('step-fence', lastAt + ms(1), { nextEntryPosition, previousJournalFingerprint: entry.previousJournalFingerprint,
      fenceHeadSha256: ZERO });
    const fence = records.at(-1);
    if (incremental) {
      const previousJournalFingerprint = index === 0
        ? entry.previousJournalFingerprint : boundEntries[index - 1]?.transactionFingerprint;
      if (previousJournalFingerprint === undefined || previousJournalFingerprint !== entry.previousJournalFingerprint) {
        throw new Error('fixture: callback journal predecessor differs from the generated fence');
      }
      fence.previousJournalFingerprint = previousJournalFingerprint;
      const body = { ...entry };
      delete body.transactionFingerprint;
      const bound = { ...body, previousJournalFingerprint, fenceHeadSha256: digest(fence) };
      bound.transactionFingerprint = journalHash(bound);
      boundEntries[index] = bound;
    }
    return fence;
  }

  function journalPairFor(entries) {
    const parsed = JSON.parse(currentDocument);
    const count = entries.length;
    const tail = entries.at(-1);
    const head = { ...parsed.head, sequence: parsed.head.sequence - parsed.entries.length + count };
    if (tail !== undefined) Object.assign(head, { serviceGeneration: tail.serviceGeneration,
      transactionId: tail.transactionId, transactionNonce: tail.transactionNonce,
      transactionFingerprint: tail.transactionFingerprint, previousJournalFingerprint: tail.previousJournalFingerprint });
    head.headFingerprint = serviceJournalHeadFingerprint(head);
    const retained = { anchorFingerprint: digest(parsed.anchor), headFingerprint: head.headFingerprint, pendingFingerprint: null };
    return [canonicalJsonBytes({ anchor: parsed.anchor, entries, head }, journalLimits), canonicalJsonBytes(retained, journalLimits)];
  }

  function emitPublicationRevalidation() {
    sample(lastAt + ms(3), running ? alive() : gone());
    sample(lastAt + ms(3), running ? alive() : gone());
    push('publication-revalidation', lastAt + ms(1), { ...publicationRevalidation(), fenceHeadSha256: ZERO });
  }

  // Genesis: the daemon runs, with its Started record in the first excerpt.
  pending.push(row('started', 199n * S, invocation(0)));
  sample(200n * S, alive());
  push('g1', lastAt + ms(1), { anchorFingerprint: journal.anchorFingerprint, physicalFingerprint: journal.physicalFingerprint,
    fenceHeadSha256: ZERO, sampler: { ...SAMPLER }, daemon: { unit, invocationId: invocation(0), pid: o.processes[0].pid,
      startTicks: o.processes[0].startTicks, cgroup: `/system.slice/${unit}` } });
  // The successor controller starts only after the independently sealed G1.
  if (o.checkpoint !== null || o.controllerStarted) {
    pending.push(row('controllerStarted', lastAt + ms(1), predecessor.invocationId, {}, predecessor.unit));
  }
  function processEntry(entry, index) {
    let at = lastAt + o.spacing;
    applyPhysicalAction(entry);
    if (entry.action === 'stop-old' && entry.substep === 'observed') {
      if (!running || o.skipStop) throw new Error('fixture: stop needs a running epoch');
      announceStop(entry);
      while (stopState.exit - lastAt > S) {
        sample(lastAt + S, alive());
        stopState.lastAlive = lastAt;
      }
      running = false;
      at = stopState.exit;
    } else if (entry.action === 'prove-quiescence' && entry.substep === 'intent') {
      at = lastAt + o.fast;
    } else if (entry.action === 'prove-quiescence' && entry.substep === 'action') {
      at = lastAt + o.fast;
    } else if (entry.action === 'prove-quiescence' && entry.substep === 'observed') {
      retireStop();
      at = lastAt + o.retireLag + ms(10);
    } else if (entry.action === 'start-trial' && entry.substep === 'observed') {
      if (o.skipStart) throw new Error('fixture: start action was skipped');
      startTrial();
      at = lastAt + ms(200);
    }
    if (o.checkpoint?.point === 'R1' && o.checkpoint.continued === true &&
      index === checkpoint.entries.length && entry.operation === 'update' && entry.action === 'commit-floor' && entry.substep === 'intent') {
      emitPublicationRevalidation();
    }
    const fence = emitStepFence(entry, index, at);
    if (incremental && checkpoint === null && options.autoCheckpointPoint !== undefined &&
      entry.operation === 'update' && entry.substep === 'observed' &&
      ((options.autoCheckpointPoint === 'R1' && entry.action === 'publish-release') ||
        (options.autoCheckpointPoint === 'R2' && entry.action === 'stop-old'))) {
      checkpointJournalPair = journalPairFor(boundEntries);
      checkpoint = readSuccessorJournal(checkpointJournalPair[0]);
      checkpointRetained = JSON.parse(checkpointJournalPair[1]);
      checkpointHead = checkpoint.entries.at(-1);
      o.checkpoint = { point: options.autoCheckpointPoint,
        journal: { document: checkpointJournalPair[0], retained: checkpointJournalPair[1] },
        continued: true, predecessor };
    }
    if (entry.operation === 'update' && entry.action === 'publish-release' && entry.substep === 'observed') emitCheckpoint('R1');
    if (entry.operation === 'update' && entry.action === 'stop-old' && entry.substep === 'observed') {
      const stop = records.filter(record => record.kind === 'registry-stop').at(-1);
      emitCheckpoint('R2', stop);
    }
    if (fence.kind !== 'step-fence') throw new Error('fixture: step fence was not appended');
    return fence;
  }

  function advance(nextDocument, parsed = JSON.parse(nextDocument)) {
    if (parsed.entries.length !== processedEntries + 1 || digest(parsed.anchor) !== journal.anchorFingerprint ||
      parsed.anchor.boot !== journal.boot) {
      throw new Error('fixture: incremental evidence must advance by one journal entry');
    }
    currentDocument = nextDocument;
    journal.firstEntrySequence = parsed.head.sequence - parsed.entries.length + 1;
    journal.entries.push(parsed.entries.at(-1));
    const fence = processEntry(journal.entries[processedEntries], processedEntries);
    processedEntries++;
    return fence;
  }

  if (incremental) {
    journal.entries = [];
    return Object.freeze({
      advance,
      finish() {
        if (processedEntries !== journal.entries.length || boundEntries.length !== processedEntries) {
          throw new Error('fixture: incremental evidence chain is incomplete');
        }
        const journalPair = journalPairFor(boundEntries);
        return { records, headSha256: previousRecordFingerprint, journalPair, checkpointJournalPair,
          checkpointRecords, ticks, scope, unit, boot32,
          recoveryDelegationSha256: o.checkpoint?.continued ? sha('recovery delegation') : null,
          checkpointFenceHeadSha256: checkpointRecord?.fenceHeadSha256 ?? null, predecessor };
      },
      records,
      latestJournalEntry: () => boundEntries.at(-1) ?? null,
      checkpointPrefix: () => checkpointRecords === null ? null : {
        records: checkpointRecords, headSha256: digest(checkpointRecords.at(-1)),
      },
      get checkpointJournalPair() { return checkpointJournalPair; },
      predecessor,
    });
  }

  for (const [index, entry] of journal.entries.entries()) {
    processEntry(entry, index);
    processedEntries++;
  }
  if (o.extraStart) {
    startTrial();
    sample(lastAt + o.spacing, alive());
  }
  records.forEach((record, i) => { record.index = i; });
  options.edit?.(records, { ticks, scope, unit, boot32 });
  const journalPair = bindJournalFences(currentDocument, records, options);
  checkpointJournalPair = checkpoint === null ? null : bindJournalFences(o.checkpoint.journal.document, records, options,
    checkpoint.entries.length);
  const headSha256 = sealSuccessorEvidence(records, { index: !options.keepIndex, link: options.link });
  return { records, headSha256, journalPair, checkpointJournalPair, ticks, scope, unit, boot32,
    recoveryDelegationSha256: o.checkpoint?.continued ? sha('recovery delegation') : null,
    checkpointFenceHeadSha256: checkpointRecord?.fenceHeadSha256 ?? null, predecessor };
}

function bindJournalFences(document, records, options = {}, entryCount = null) {
  const parsed = JSON.parse(document);
  const count = entryCount ?? parsed.entries.length;
  const entries = structuredClone(parsed.entries.slice(0, count));
  const stepFences = records.filter(record => record.kind === 'step-fence').slice(0, count);
  if (entries.length !== count || stepFences.length !== count) throw new Error('fixture: journal entry fence count mismatch');
  let previousJournalFingerprint = entries[0]?.previousJournalFingerprint;
  let entryIndex = 0, activeEntry = null, tombstoneFingerprint = null;
  let transaction, reservation, publication;
  sealSuccessorEvidence(records, { index: !options.keepIndex, link: options.link,
    beforeRecord(record) {
      if (record.kind !== 'step-fence' || entryIndex >= entries.length) return;
      activeEntry = entries[entryIndex++];
      activeEntry.previousJournalFingerprint = previousJournalFingerprint;
      record.previousJournalFingerprint = previousJournalFingerprint;
    },
    afterRecord(record, _index, recordFingerprint) {
      if (record.kind !== 'step-fence' || activeEntry === null) return;
      activeEntry.fenceHeadSha256 = recordFingerprint;
      if (activeEntry.substep === 'observed') {
        const { action, plan, references } = activeEntry;
        if (action === 'reserve') {
          reservation = journalHash({ previousFloor: parsed.anchor.snapshot.records.applicationFloor.value.floorFingerprint,
            transaction, candidate: plan.candidate.candidateFingerprint, sequence: 16 });
          activeEntry.evidence = reservation;
        } else if (action === 'publish-release') {
          publication = activeEntry.evidence.bindingFingerprint;
        } else if (action === 'commit-floor') {
          activeEntry.evidence = journalHash({ reservation, binding: publication, sequence: 16 });
        } else if (action === 'verify-publications') {
          const candidate = activeEntry.operation === 'update' ? publication : references.previous.bindingFingerprint;
          activeEntry.evidence = journalHash({ current: references.current.bindingFingerprint, candidate, transaction });
        }
      }
      if (activeEntry.action === 'publish-tombstone' && activeEntry.substep === 'observed') {
        const { serviceGeneration, serviceKey, transactionId, plan, floor } = activeEntry;
        activeEntry.evidence = buildServiceTombstone({
          platform: 'linux', architecture: 'x64', component: 'daemon', serviceKey, serviceGeneration, transactionId,
          transactionFingerprint: entries[entryIndex - 3].transactionFingerprint,
          resourceProof: plan.old.resourceProof, currentManifestFingerprint: plan.old.manifestFingerprint,
          applicationSequenceFloor: floor, shawlSequenceFloor: null,
        });
        tombstoneFingerprint = activeEntry.evidence.tombstoneFingerprint;
      }
      activeEntry.tombstoneFingerprint = tombstoneFingerprint;
      if (activeEntry.action === 'release-references' && activeEntry.substep === 'observed') {
        activeEntry.evidence = tombstoneFingerprint;
      }
      const { transactionFingerprint, ...body } = activeEntry;
      activeEntry.transactionFingerprint = journalHash(body);
      if (activeEntry.action === 'prepared') transaction = activeEntry.transactionFingerprint;
      previousJournalFingerprint = activeEntry.transactionFingerprint;
      activeEntry = null;
    },
  });
  if (entryIndex !== count || activeEntry !== null) throw new Error('fixture: journal entry fence binding was incomplete');
  const countSequence = parsed.head.sequence - parsed.entries.length + count;
  const tail = entries.at(-1);
  const head = { ...parsed.head, sequence: countSequence };
  if (tail !== undefined) Object.assign(head, { serviceGeneration: tail.serviceGeneration,
    transactionId: tail.transactionId, transactionNonce: tail.transactionNonce,
    transactionFingerprint: tail.transactionFingerprint, previousJournalFingerprint: tail.previousJournalFingerprint });
  head.headFingerprint = serviceJournalHeadFingerprint(head);
  const pins = { anchorFingerprint: digest(parsed.anchor), headFingerprint: head.headFingerprint, pendingFingerprint: null };
  return [canonicalJsonBytes({ anchor: parsed.anchor, entries, head }, journalLimits), canonicalJsonBytes(pins, journalLimits)];
}

/** Append each callback's journal step once, then return the same completed chains. */
export function createSuccessorEvidenceFenceProvider() {
  const traces = new Map();
  const spacingByScenario = { full: 5n * S, direct: 6n * S, r1: 7n * S, r2: 8n * S };
  const samePair = (actual, expected) => {
    assert.ok(Array.isArray(actual) && Array.isArray(expected) && actual.length === 2 && expected.length === 2);
    assert.deepEqual(actual[0], expected[0]);
    assert.deepEqual(actual[1], expected[1]);
  };
  const positionMatches = (left, right) => canonicalJsonBytes(left).equals(canonicalJsonBytes(right));
  function stateFor(scenario) {
    let state = traces.get(scenario);
    if (state === undefined) {
      state = { fences: [], trace: null, latestBuilt: null, checkpointBuilt: null, checkpointJournal: null };
      traces.set(scenario, state);
    }
    return state;
  }
  function fenceHeadSha256(draft) {
    const scenario = draft.scenario;
    if (!Object.hasOwn(spacingByScenario, scenario)) throw new Error('fixture: fence scenario is required');
    if (!draft.position || !Number.isSafeInteger(draft.position.sequence)) {
      throw new Error('fixture: fence boot and position are required');
    }
    const parsed = JSON.parse(draft.document);
    if (draft.bootId !== parsed.anchor.boot) throw new Error('fixture: fence boot and position are required');
    const state = stateFor(scenario);
    const point = scenario === 'r1' ? 'R1' : scenario === 'r2' ? 'R2' : null;
    const predecessor = point === null ? null : {
      unit: `gjc-successor-controller-${point.toLowerCase()}-1.service`,
      invocationId: sha('predecessor invocation').slice(0, 32), pid: 8181, startTicks: '818100',
      cgroup: `/system.slice/gjc-successor-controller-${point.toLowerCase()}-1.service`,
    };
    const options = { spacing: spacingByScenario[scenario], controllerStarted: point !== null, predecessor,
      autoCheckpointPoint: point };
    const incoming = parsed.entries.at(-1);
    const firstEntrySequence = parsed.head.sequence - parsed.entries.length + 1;
    if (!incoming || draft.position.sequence !== firstEntrySequence + parsed.entries.length - 1 ||
      draft.position.operation !== incoming.operation || draft.position.serviceGeneration !== incoming.serviceGeneration ||
      draft.position.transactionId !== incoming.transactionId || draft.position.transactionNonce !== incoming.transactionNonce ||
      draft.position.ordinal !== incoming.ordinal || draft.position.action !== incoming.action ||
      draft.position.substep !== incoming.substep || draft.operation !== incoming.operation ||
      draft.serviceGeneration !== incoming.serviceGeneration || draft.transactionId !== incoming.transactionId ||
      draft.transactionNonce !== incoming.transactionNonce || draft.ordinal !== incoming.ordinal ||
      draft.action !== incoming.action || draft.substep !== incoming.substep ||
      draft.previousJournalFingerprint !== incoming.previousJournalFingerprint) {
      throw new Error('fixture: callback position does not identify its journal entry');
    }
    if (state.trace === null) {
      state.trace = buildSuccessorEvidence(draft.document, { ...options, [incrementalSession]: true });
    }
    const fence = state.trace.advance(draft.document, parsed);
    if (fence === undefined) throw new Error('fixture: callback position has no generated step fence');
    if (fence.previousJournalFingerprint !== draft.previousJournalFingerprint) {
      throw new Error('fixture: callback journal predecessor differs from the generated fence');
    }
    const fenceHeadSha256 = digest(fence);
    const journalEntry = state.trace.latestJournalEntry();
    if (journalEntry?.fenceHeadSha256 !== fenceHeadSha256) throw new Error('fixture: callback fence differs from journal entry');
    if (draft.publicationRevalidation !== null) {
      const record = state.trace.records.find(item => item.kind === 'publication-revalidation');
      if (record === undefined) throw new Error('fixture: R1 callback is missing publication revalidation');
      const { point: recordPoint, mode, transaction, reservationFingerprint, current, candidate } = record;
      assert.deepEqual({ point: recordPoint, mode, transaction, reservationFingerprint, current, candidate },
        draft.publicationRevalidation);
    }
    state.fences.push({ position: structuredClone(draft.position), record: fence });
    if (state.trace.checkpointJournalPair !== null && state.checkpointBuilt === null) {
      state.checkpointJournal = { document: state.trace.checkpointJournalPair[0], retained: state.trace.checkpointJournalPair[1] };
      const prefix = state.trace.checkpointPrefix();
      state.checkpointBuilt = { ...prefix, predecessor: state.trace.predecessor };
    }
    return fenceHeadSha256;
  }
  function finish(inputDocuments) {
    const documents = { ...inputDocuments };
    for (const [scenario, key] of [['full', 'full'], ['direct', 'direct'], ['r1', 'r1Full'], ['r2', 'r2Full']]) {
      const state = traces.get(scenario);
      if (state === undefined || state.trace === null ||
        state.fences.length !== JSON.parse(inputDocuments[key][0]).entries.length) {
        throw new Error(`fixture: ${scenario} callback chain is incomplete`);
      }
      state.latestBuilt = state.trace.finish();
      samePair(state.latestBuilt.journalPair, inputDocuments[key]);
      const finalFences = state.latestBuilt.records.filter(record => record.kind === 'step-fence');
      if (finalFences.length !== state.fences.length) throw new Error(`fixture: ${scenario} finish lost a callback fence`);
      for (const [index, previous] of state.fences.entries()) {
        const { operation, ...nextEntryPosition } = previous.position;
        assert.ok(positionMatches(finalFences[index].nextEntryPosition, nextEntryPosition));
        assert.deepEqual(finalFences[index], previous.record);
      }
      documents[key] = state.latestBuilt.journalPair;
    }
    const r1 = traces.get('r1'), r2 = traces.get('r2');
    if (r1.checkpointBuilt === null || r2.checkpointBuilt === null) throw new Error('fixture: checkpoint callback chain is incomplete');
    samePair(r1.latestBuilt.checkpointJournalPair, inputDocuments.r1);
    samePair(r2.latestBuilt.checkpointJournalPair, inputDocuments.r2);
    documents.r1 = r1.latestBuilt.checkpointJournalPair;
    documents.r2 = r2.latestBuilt.checkpointJournalPair;
    const checkpointRecords = state => {
      const end = state.latestBuilt.records.findIndex(record => record.kind === 'checkpoint');
      if (end < 0) throw new Error('fixture: checkpoint marker is missing from the full callback chain');
      const prefix = state.latestBuilt.records.slice(0, end + 1);
      assert.deepEqual(canonicalJsonBytes(state.checkpointBuilt.records, chainLimits), canonicalJsonBytes(prefix, chainLimits));
      return { records: prefix, headSha256: digest(prefix.at(-1)) };
    };
    const fenceRecordsByScenario = {
      full: { records: traces.get('full').latestBuilt.records, headSha256: traces.get('full').latestBuilt.headSha256 },
      direct: { records: traces.get('direct').latestBuilt.records, headSha256: traces.get('direct').latestBuilt.headSha256 },
      r1: { records: r1.latestBuilt.records, headSha256: r1.latestBuilt.headSha256 },
      r2: { records: r2.latestBuilt.records, headSha256: r2.latestBuilt.headSha256 },
      r1Checkpoint: checkpointRecords(r1),
      r2Checkpoint: checkpointRecords(r2),
    };
    return Object.freeze({ documents, fenceRecordsByScenario });
  }
  return Object.freeze({ fenceHeadSha256, finish });
}

/** A journalctl cursor of the stand-in sequence domain; `value` is the sequence number. */
export function successorCursor(boot32, value, domain = SEQNUM_ID) {
  return `s=${domain};i=${BigInt(value).toString(16)};b=${boot32};m=${hex(value)};t=${hex(value)};x=${hex(value)}`;
}
/** A PID 1 row of the unit that the excerpt record `excerpt` can take at its free first or last sequence number. */
export function successorExtraRow(built, excerpt, extra, where = 'last') {
  const number = where === 'last' ? BigInt(excerpt.range.lastSeqnum) : BigInt(excerpt.range.firstSeqnum);
  return { PRIORITY: '6', UNIT: built.unit, _BOOT_ID: built.boot32, _PID: '1', __SEQNUM_ID: SEQNUM_ID, __SEQNUM: String(number),
    __CURSOR: successorCursor(built.boot32, number), __MONOTONIC_TIMESTAMP: '1', MESSAGE: 'noise', ...extra };
}
export const SUCCESSOR_FIXTURE = Object.freeze({ MESSAGE_ID, SEQNUM_ID, SAMPLER, PROCESSES, ZERO, OFFSET });

/** Exercise the sampled profile against published journal prefixes from the G1 fixture. */
export function exerciseSuccessorEvidence({ documents, fenceRecordsByScenario }) {
  const invalid = /LINUX_SUCCESSOR_EVIDENCE_INVALID/;
  let accepted = 0, rejected = 0;
  const input = (built, pair, checkpoint = null, recovery = built.recoveryDelegationSha256) => ({
    records: built.records, headSha256: built.headSha256,
    journal: { document: built.journalPair?.[0] ?? pair[0], retained: built.journalPair?.[1] ?? pair[1] },
    checkpoint: checkpoint === null ? null : { ...checkpoint,
      journal: built.checkpointJournalPair === null ? checkpoint.journal :
        { document: built.checkpointJournalPair[0], retained: built.checkpointJournalPair[1] } },
    recoveryDelegationSha256: recovery,
  });
  const verify = (pair, options = {}, recovery) => {
    const built = Object.keys(options).length === 0
      ? { ...fenceRecordsByScenario[pair === documents.direct ? 'direct' : 'full'], journalPair: pair,
        recoveryDelegationSha256: null }
      : buildSuccessorEvidence(pair[0], options);
    return { built, result: verifyLinuxSuccessorEvidence(input(built, pair,
      null, recovery === undefined ? built.recoveryDelegationSha256 : recovery)) };
  };
  const accept = (pair, options = {}) => {
    const { result } = verify(pair, options);
    assert.equal(result.scope, 'offline-validation');
    assert.equal(result.consistent, true);
    assert.equal(result.assurance, 'sampled');
    accepted++;
  };
  const reject = (pair, options = {}, recovery, checkpoint = null) => {
    const built = buildSuccessorEvidence(pair[0], options);
    assert.throws(() => verifyLinuxSuccessorEvidence(input(built, pair, checkpoint,
      recovery === undefined ? built.recoveryDelegationSha256 : recovery)), invalid);
    rejected++;
  };
  const reseal = (records) => {
    for (const record of records) {
      if (record.kind === 'registry-stop') record.response.stopCommitment = ZERO;
      if (record.kind === 'registry-retire') {
        record.request.stopCommitment = ZERO;
        record.request.evidenceSha256 = ZERO;
        record.response.retirementCommitment = ZERO;
      }
    }
    return sealSuccessorEvidence(records);
  };
  const rejectMutation = (pair, mutate, options = {}, checkpoint = null) => {
    const built = buildSuccessorEvidence(pair[0], options);
    mutate(built.records);
    built.headSha256 = reseal(built.records);
    assert.throws(() => verifyLinuxSuccessorEvidence(input(built, pair, checkpoint)), invalid);
    rejected++;
  };
  const rejectLinkedMutation = (pair, mutate, options = {}) => {
    const built = buildSuccessorEvidence(pair[0], options);
    mutate(built.records);
    for (const record of built.records) {
      if (['g1', 'checkpoint', 'step-fence', 'publication-revalidation'].includes(record.kind)) {
        record.fenceHeadSha256 = ZERO;
      }
    }
    built.journalPair = bindJournalFences(pair[0], built.records, options);
    built.headSha256 = sealSuccessorEvidence(built.records);
    assert.notDeepEqual(built.journalPair, pair);
    assert.equal(inspectLinuxSuccessorJournal(...built.journalPair).scope, 'offline-consistency');
    assert.throws(() => verifyLinuxSuccessorEvidence(input(built, pair)), invalid);
    rejected++;
  };
  const rejectMutations = (pair, mutations, options = {}, checkpoint = null) => {
    for (const mutate of mutations) {
      const built = buildSuccessorEvidence(pair[0], options);
      mutate(built.records);
      built.headSha256 = reseal(built.records);
      assert.throws(() => verifyLinuxSuccessorEvidence(input(built, pair, checkpoint)), invalid);
    }
    rejected++;
  };
  const checkpointInput = (point, pair, built, fenceHeadSha256 = built.checkpointFenceHeadSha256) => ({
    point, journal: { document: (built.checkpointJournalPair ?? built.journalPair)[0],
      retained: (built.checkpointJournalPair ?? built.journalPair)[1] }, fenceHeadSha256, predecessor: built.predecessor,
  });
  const acceptCheckpointOnly = (point, pair) => {
    const options = { spacing: point === 'R1' ? 7n * S : 8n * S,
      checkpoint: { point, journal: { document: pair[0], retained: pair[1] }, continued: false } };
    const independent = buildSuccessorEvidence(pair[0], options);
    const built = { ...fenceRecordsByScenario[`${point.toLowerCase()}Checkpoint`], journalPair: pair,
      checkpointJournalPair: null, predecessor: independent.predecessor };
    const checkpoint = checkpointInput(point, pair, built, independent.checkpointFenceHeadSha256);
    const result = verifyLinuxSuccessorEvidence(input(built, pair, checkpoint, null));
    assert.equal(result.scope, 'offline-validation');
    assert.equal(result.consistent, true);
    assert.equal(result.assurance, 'checkpoint-only');
    assert.equal(result.checkpoint.resumed, false);
    accepted++;
  };
  const acceptContinuation = (point, prefix, controllerLoadState = 'loaded', exitReadEarly = false) => {
    const baseOptions = { spacing: point === 'R1' ? 7n * S : 8n * S,
      checkpoint: { point, journal: { document: prefix[0], retained: prefix[1] }, continued: false } };
    const independent = buildSuccessorEvidence(prefix[0], baseOptions);
    const options = { spacing: baseOptions.spacing, checkpoint: { ...baseOptions.checkpoint, continued: true, controllerLoadState,
      exitReadEarly, predecessor: independent.predecessor } };
    const full = point === 'R1' ? documents.r1Full : documents.r2Full;
    const built = controllerLoadState === 'loaded' && !exitReadEarly
      ? { ...fenceRecordsByScenario[point.toLowerCase()], journalPair: full, checkpointJournalPair: prefix,
        checkpointFenceHeadSha256: independent.checkpointFenceHeadSha256, predecessor: independent.predecessor,
        recoveryDelegationSha256: sha('recovery delegation') }
      : buildSuccessorEvidence(full[0], options);
    const checkpoint = checkpointInput(point, prefix, built, independent.checkpointFenceHeadSha256);
    assert.equal(built.checkpointFenceHeadSha256, independent.checkpointFenceHeadSha256);
    const result = verifyLinuxSuccessorEvidence(input(built, full, checkpoint));
    assert.equal(result.scope, 'offline-validation');
    assert.equal(result.consistent, true);
    assert.equal(result.assurance, 'sampled');
    assert.equal(result.handover, point);
    assert.equal(result.checkpoint.resumed, true);
    const stepFences = built.records.filter(record => record.kind === 'step-fence');
    const boundary = stepFences[JSON.parse(prefix[0]).entries.length - 1];
    const markerIndex = built.records.findIndex(record => record.kind === 'checkpoint');
    const retirementIndex = built.records.findIndex(record => record.kind === 'controller-retirement');
    const handoverIndex = built.records.findIndex(record => record.kind === 'handover');
    assert.ok(markerIndex > built.records.indexOf(boundary) + 1);
    assert.equal(built.records[markerIndex - 1].kind, 'excerpt');
    assert.ok(handoverIndex > retirementIndex + 1);
    assert.equal(built.records[retirementIndex + 1].kind, 'sample');
    assert.equal(built.records[retirementIndex + 2].kind, 'excerpt');
    if (point === 'R1') {
      const revalidationIndex = built.records.findIndex(record => record.kind === 'publication-revalidation');
      assert.ok(revalidationIndex > handoverIndex + 3);
      assert.equal(built.records[revalidationIndex - 2].kind, 'sample');
      assert.equal(built.records[revalidationIndex - 1].kind, 'excerpt');
    }
    accepted++;
    return { built, checkpoint };
  };

  accept(documents.full);
  accept(documents.direct);
  // The template is always installed, so a removed instance is never not-found.
  reject(documents.direct, { unloaded: true });
  // A reload that seems pending while the unit is stopped means that something
  // still holds the old unit in memory.
  const pendingReload = (pair, changed, reloaded, manager) => rejectLinkedMutation(pair, records => {
    const sampleOf = action => {
      const fence = records.findIndex(record => record.kind === 'step-fence' &&
        record.nextEntryPosition.action === action && record.nextEntryPosition.substep === 'observed');
      assert.ok(fence >= 2);
      return fence - 2;
    };
    for (const record of records.slice(sampleOf(changed), sampleOf(reloaded))) {
      if (record.kind === 'sample') Object.assign(record.manager, manager);
    }
  });
  pendingReload(documents.full, 'publish-trial', 'reload-trial', { NeedDaemonReload: 'yes' });
  pendingReload(documents.direct, 'remove-dropin', 'reload-removed', { NeedDaemonReload: 'yes', Restart: 'no' });
  rejectLinkedMutation(documents.full, records => {
    let changed = 0;
    for (const record of records) {
      if (record.kind === 'sample' && record.objects.dropin?.sha256 === 'c'.repeat(64)) {
        record.objects.dropin.sha256 = 'b'.repeat(64);
        changed++;
      }
      if (changed && record.kind === 'step-fence' && record.nextEntryPosition.action === 'arm-restart' &&
          record.nextEntryPosition.substep === 'action') break;
    }
    assert.ok(changed > 0);
  });
  const r1 = acceptContinuation('R1', documents.r1);
  const r2 = acceptContinuation('R2', documents.r2);
  acceptContinuation('R2', documents.r2, 'not-found');
  acceptContinuation('R1', documents.r1, 'loaded', true);
  acceptCheckpointOnly('R1', documents.r1);
  acceptCheckpointOnly('R2', documents.r2);
  accept(documents.full, { spacing: 10n * S });
  accept(documents.full, { fast: S });
  accept(documents.full, { exitDelay: 35n * S });
  accept(documents.full, { quiet: 30n * S });

  reject(documents.r1); // A bare historical prefix is not a pinned checkpoint.
  reject(documents.r2); // `none` cannot leave an open stop at R2.
  reject(documents.full, { rowEnd: 5n * S }); // stop records delayed beyond the observed excerpt are not complete evidence.
  reject(documents.full, {}, digest({ label: 'unused recovery delegation' }));
  const wrongHead = buildSuccessorEvidence(documents.full[0]);
  wrongHead.headSha256 = digest({ label: 'wrong retained head' });
  assert.throws(() => verifyLinuxSuccessorEvidence(input(wrongHead, documents.full, null, null)), invalid);
  rejected++;
  const changedJournal = buildSuccessorEvidence(documents.full[0]);
  const changedDocument = Buffer.from(documents.full[0]);
  changedDocument[0] = 0x20;
  changedJournal.journalPair = [changedDocument, documents.full[1]];
  assert.throws(() => verifyLinuxSuccessorEvidence(input(changedJournal, documents.full, null, null)), invalid);
  rejected++;
  const r1Options = { spacing: 7n * S, checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] },
    continued: true, predecessor: r1.built.predecessor } };
  rejectMutations(documents.r1Full, [
    records => {
      const marker = records.find(record => record.kind === 'checkpoint');
      marker.fenceHeadSha256 = marker.previous;
    },
    records => { records.find(record => record.kind === 'sample').managerLogLevel = 'debug'; },
    records => {
      const marker = records.findIndex(record => record.kind === 'publication-revalidation');
      records.splice(marker, 1);
    },
    records => {
      const markerIndex = records.findIndex(record => record.kind === 'publication-revalidation');
      const marker = records.splice(markerIndex, 1)[0];
      const fence = records.findIndex(record => record.kind === 'step-fence' && record.nextEntryPosition.action === 'commit-floor' &&
        record.nextEntryPosition.substep === 'intent');
      records.splice(fence, 0, marker);
    },
    records => {
      const markerIndex = records.findIndex(record => record.kind === 'publication-revalidation');
      const marker = records.splice(markerIndex, 1)[0];
      const fence = records.findIndex(record => record.kind === 'step-fence' && record.nextEntryPosition.action === 'commit-floor' &&
        record.nextEntryPosition.substep === 'intent');
      records.splice(fence + 1, 0, marker);
    },
    records => {
      const marker = records.findIndex(record => record.kind === 'publication-revalidation');
      const handover = records.findIndex(record => record.kind === 'handover');
      [records[marker], records[handover]] = [records[handover], records[marker]];
    },
    records => {
      const markerIndex = records.findIndex(record => record.kind === 'publication-revalidation');
      records.splice(markerIndex + 1, 0, structuredClone(records[markerIndex]));
    },
    records => {
      const marker = records.find(record => record.kind === 'publication-revalidation');
      marker.candidate.bindingFingerprint = digest({ label: 'substituted publication binding' });
    },
  ], r1Options, r1.checkpoint);
  rejectMutation(documents.r1Full, records => {
    const excerpt = records.find(record => record.kind === 'excerpt' &&
      record.records.some(row => row.MESSAGE_ID === MESSAGE_ID.processExit));
    const row = excerpt.records.find(item => item.MESSAGE_ID === MESSAGE_ID.processExit);
    row.MESSAGE = 'Main process exited, code=exited, status=1/FAILURE';
  }, r1Options, r1.checkpoint);
  rejectLinkedMutation(documents.full, records => {
    for (const position of ['action', 'observed']) {
      const fence = records.find(record => record.kind === 'step-fence' &&
        record.nextEntryPosition.action === 'arm-restart' && record.nextEntryPosition.substep === position);
      records[records.indexOf(fence) - 2].manager.NeedDaemonReload = 'no';
    }
  });
  rejectMutation(documents.full, records => {
    const excerpt = records.find(record => record.kind === 'excerpt' &&
      record.records.some(row => row.MESSAGE_ID === MESSAGE_ID.stopping));
    excerpt.records = excerpt.records.filter(row => row.MESSAGE_ID !== MESSAGE_ID.stopping);
  });
  rejectMutation(documents.full, records => {
    const sample = records.findIndex((record, index) => index > 0 && record.kind === 'sample');
    records.splice(sample, 2);
  });
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'excerpt').range.lossNotices = 1;
  });
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'excerpt').range.count++;
  });
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'sample').objects.dropin.ino = '9999';
  });
  const changedSocket = buildSuccessorEvidence(documents.full[0]);
  const changedSocketStop = changedSocket.records.find(record => record.kind === 'registry-stop');
  assert.deepEqual(Object.keys(changedSocketStop.request.socket).sort(),
    ['fds', 'inode', 'localAddress', 'localPort', 'remoteAddress', 'remotePort']);
  changedSocketStop.request.socket.remotePort++;
  changedSocket.headSha256 = sealSuccessorEvidence(changedSocket.records);
  assert.throws(() => verifyLinuxSuccessorEvidence(input(changedSocket, documents.full)), invalid);
  rejected++;
  rejectMutation(documents.full, records => {
    const socket = records.find(record => record.kind === 'registry-stop').request.socket;
    socket.fds[1] = socket.fds[0];
  });
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'registry-stop').request.socket.inode = '0';
  });
  rejectMutation(documents.r1Full, records => {
    const handover = records.find(record => record.kind === 'handover');
    handover.predecessor.unit = 'gjc-successor-controller-other.service';
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.r1Full, records => {
    const retired = records.find(record => record.kind === 'controller-retirement');
    retired.predecessor.pid++;
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.r1Full, records => {
    const retired = records.find(record => record.kind === 'controller-retirement');
    retired.predecessor.cgroup = '/sys/fs/cgroup/other';
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const sample = records.find(record => record.kind === 'sample');
    sample.process = null;
  });
  rejectMutation(documents.full, records => {
    const sample = records.find(record => record.kind === 'sample');
    sample.process = null;
    sample.manager.ActiveState = 'active';
    sample.manager.MainPID = '4242';
    sample.cgroupExists = true;
  });
  reject(documents.full, { spacing: 10n * S + 1n });
  reject(documents.full, { fast: S + 1n });
  reject(documents.full, { exitDelay: 35n * S + 1n });
  reject(documents.full, { earlyStartRow: true, closeAfter: 2n * S });
  rejectMutation(documents.full, records => {
    const retirement = records.find(record => record.kind === 'registry-retire');
    retirement.request.quietUntilNs = String(BigInt(retirement.request.quietUntilNs) - 1n);
  });
  const wrongCheckpoint = { ...r1.checkpoint, headFingerprint: digest({ label: 'wrong checkpoint head' }) };
  assert.throws(() => verifyLinuxSuccessorEvidence(input(r1.built, documents.r1Full, wrongCheckpoint)), invalid);
  rejected++;
  rejectMutation(documents.r1Full, records => {
    records.find(record => record.kind === 'handover').delegationSha256 = digest({ label: 'other delegation' });
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.r1Full, records => {
    const retirement = records.find(record => record.kind === 'controller-retirement');
    retirement.process = { pid: retirement.predecessor.pid, startTicks: retirement.predecessor.startTicks };
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.r1Full, records => {
    const retirement = records.find(record => record.kind === 'controller-retirement');
    retirement.cgroupExists = true;
  }, r1Options, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const first = records.find(record => record.kind === 'sample');
    const excerpt = records[1];
    [records[0], records[1]] = [excerpt, first];
  });
  const getter = buildSuccessorEvidence(documents.full[0]);
  let getterCalled = false;
  Object.defineProperty(getter.records[0], 'managerLogLevel', { enumerable: true, get() { getterCalled = true; throw new Error('getter executed'); } });
  assert.throws(() => verifyLinuxSuccessorEvidence(input(getter, documents.full, null, null)), invalid);
  assert.equal(getterCalled, false);
  rejected++;

  return Object.freeze({ accepted, rejected });
}
