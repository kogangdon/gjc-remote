import assert from 'node:assert/strict';
import { linuxSuccessorEvidenceDigest as digest, verifyLinuxSuccessorEvidence } from '../linux-successor-evidence.mjs';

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
const hex = value => BigInt(value).toString(16).padStart(8, '0');
const sha = label => digest({ label });
export const successorInvocation = n => sha(`invocation ${n}`).slice(0, 32);
const MESSAGE_ID = Object.freeze({
  started: '39f53479d3a045ac8e11786248231fbf', stopping: 'de5b426a63be47a7b6ac3eaac82e2f6f',
  success: '7ad2d189f7e94e70a38c781354912448', stopped: '9d1aaa27d60140bd96365438aad20286',
  processExit: '98e322203f7a4ed290d09fe03c09fe15', failureResult: 'd9b373ed55a64feb8242e02dbe79a49c',
});
const SAMPLER = Object.freeze({ pid: 777, startTicks: '9999' });
const PROCESSES = [{ pid: 4242, startTicks: '123456' }, { pid: 5252, startTicks: '223456' }, { pid: 6262, startTicks: '323456' }];
const FACTS = { dev: '2049', ino: '1000', mode: '33188', uid: '0', sha256: sha('object') };
const OBJECTS = { dropin: { ...FACTS, ino: '1001' }, enablementLink: { ...FACTS, ino: '1002' }, template: { ...FACTS, ino: '1003' } };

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
    entries, transactions: [...byGeneration.values()] };
}

/**
 * Chain a list of records: index and previous digest, and fill the registry
 * statements that are functions of other records (stop commitment, retire stop
 * commitment, evidence digest and retirement commitment) where they still hold
 * the placeholder ZERO. A value set by the caller is kept, so a test can plant a wrong one.
 * `index: false` keeps the indexes, `link(i, previous)` replaces a previous digest.
 * Returns the head digest.
 */
export function sealSuccessorEvidence(records, { index = true, link = (i, previous) => previous } = {}) {
  let previous = ZERO, stop = null, checkpointFenceHeadSha256 = null;
  for (const [i, record] of records.entries()) {
    if (index) record.index = i;
    record.previous = link(i, previous);
    if (['g1', 'checkpoint', 'step-fence'].includes(record.kind) && record.fenceHeadSha256 === ZERO) {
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
    previous = digest(record);
  }
  return previous;
}

/** The registry's retirement commitment of a registry-retire record. */
export const retireCommitment = (record) => digest({ statement: record.request, closedAtNs: record.response.closedAtNs });
const tx = (item) => item.transaction;
function defaults(options) {
  return {
    spacing: 5n * S, fast: ms(500), exitDelay: ms(1500), quiet: 30n * S, closeAfter: ms(1200), retireLag: ms(50),
    checkpoint: null, rowEnd: null, fastStep: null, quietStep: null, stayAlive: false, unloaded: true, retained: false,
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
  const o = defaults(options);
  const journal = readSuccessorJournal(document);
  const checkpoint = o.checkpoint === null ? null : readSuccessorJournal(o.checkpoint.journal.document);
  const checkpointRetained = o.checkpoint === null ? null : JSON.parse(o.checkpoint.journal.retained);
  const checkpointHead = checkpoint?.entries.at(-1) ?? null;
  const predecessor = o.checkpoint?.predecessor ?? {
    unit: `gjc-successor-controller-${o.checkpoint?.point.toLowerCase() ?? 'none'}-1.service`,
    invocationId: sha('predecessor invocation').slice(0, 32), pid: 8181, startTicks: '818100',
    cgroup: `/system.slice/gjc-successor-controller-${o.checkpoint?.point.toLowerCase() ?? 'none'}-1.service`,
  };
  const boot32 = journal.boot.replaceAll('-', '');
  const unit = `gjc-remote-daemon@${journal.serviceKey}.service`;
  const scope = { guest: 'gjc-issue240-successor', machineId: journal.machine, bootId: journal.boot,
    serviceKey: journal.serviceKey, registryInvocation: sha('registry') };
  const records = [], pending = [], ticks = [];
  let now = 200n * S, seq = 4000n, challenge = 0, epoch = 0, running = true, lastAt = 0n, deferred = null, earlyStarted = false;
  const invocation = successorInvocation;
  const cursor = value => `s=${SEQNUM_ID};i=${value.toString(16)};b=${boot32};m=${hex(value)};t=${hex(value)};x=${hex(value)}`;
  let lastCursor = cursor(seq);
  const push = (kind, at, fields) => {
    records.push({ schemaVersion: 1, profile: 'linux-daemon-successor-sampled-v1', index: 0, previous: ZERO, kind,
      bootId: journal.boot, sampler: { ...SAMPLER }, monotonicNs: String(at), boottimeNs: String(at + OFFSET), ...fields });
  };
  const row = (kind, at, inv, extra = {}, rowUnit = unit) => {
    const shapes = {
      started: { MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${rowUnit} - gjc daemon.` },
      controllerStarted: { MESSAGE_ID: MESSAGE_ID.started, JOB_TYPE: 'start', JOB_RESULT: 'done', MESSAGE: `Started ${rowUnit} - gjc successor controller.` },
      starting: { MESSAGE_ID: '7d4958e842da4a758f6c1cdc7b36dcc5', JOB_TYPE: 'start', MESSAGE: `Starting ${rowUnit} - gjc daemon...` },
      stopping: { MESSAGE_ID: MESSAGE_ID.stopping, JOB_TYPE: 'stop', MESSAGE: `Stopping ${rowUnit} - gjc daemon...` },
      deactivated: { MESSAGE_ID: MESSAGE_ID.success, MESSAGE: `${rowUnit}: Deactivated successfully.` },
      stopped: { MESSAGE_ID: MESSAGE_ID.stopped, JOB_TYPE: 'stop', JOB_RESULT: 'done', MESSAGE: `Stopped ${rowUnit} - gjc daemon.` },
      controllerStopped: { MESSAGE_ID: MESSAGE_ID.stopped, JOB_TYPE: 'stop', JOB_RESULT: 'done', MESSAGE: `Stopped ${rowUnit} - gjc successor controller.` },
    };
    return { at, row: { PRIORITY: '6', UNIT: rowUnit, _BOOT_ID: boot32, _PID: '1', __SEQNUM_ID: SEQNUM_ID,
      __MONOTONIC_TIMESTAMP: String(at / 1000n), INVOCATION_ID: inv, ...shapes[kind], ...extra } };
  };
  function sample(at, state) {
    now = at;
    lastAt = at;
    const inv = state.inv ?? '';
    const alive = state.process ?? null;
    const keep = alive === null && o.retained && state.keep ? state.keep : null;
    const manager = keep
      ? { ActiveState: 'inactive', ControlGroup: '', ExecMainCode: '1', ExecMainPID: String(keep.pid),
        ExecMainStartTimestampMonotonic: String(20_000_000n + BigInt(epoch) * 1_000_000_000n), ExecMainStatus: '0', InvocationID: inv,
        LoadState: 'loaded', MainPID: '0', NRestarts: '0', NeedDaemonReload: 'no', Restart: 'no', Result: 'success',
        SubState: 'dead', UnitFileState: 'disabled' }
      : alive
      ? { ActiveState: 'active', ControlGroup: `/system.slice/${unit}`, ExecMainCode: '0', ExecMainPID: String(alive.pid),
        ExecMainStartTimestampMonotonic: String(20_000_000n + BigInt(epoch) * 1_000_000_000n), ExecMainStatus: '0', InvocationID: inv, LoadState: 'loaded',
        MainPID: String(alive.pid), NRestarts: '0', NeedDaemonReload: 'no', Restart: 'no', Result: 'success',
        SubState: 'running', UnitFileState: 'disabled' }
      : { ActiveState: 'inactive', ControlGroup: '', ExecMainCode: '0', ExecMainPID: '0', ExecMainStartTimestampMonotonic: '0',
        ExecMainStatus: '0', InvocationID: '', LoadState: o.unloaded ? 'not-found' : 'loaded', MainPID: '0', NRestarts: '0',
        NeedDaemonReload: 'no', Restart: 'no', Result: 'success', SubState: 'dead', UnitFileState: o.unloaded ? '' : 'disabled' };
    const objects = structuredClone(OBJECTS);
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
    now = at + ms(1);
    return excerpt;
  }
  const alive = () => (o.unseenStart && epoch > 0 ? gone() : { inv: invocation(epoch), process: o.processes[epoch] });
  const gone = () => (o.retained ? { inv: invocation(epoch), process: null, keep: o.processes[epoch] } : { inv: '', process: null });
  const run = (count) => { for (let i = 0; i < count; i++) sample(lastAt + o.spacing, alive()); };
  let checkpointRecord = null;
  function emitCheckpoint(point, stop = null, afterAt = null) {
    if (o.checkpoint === null || o.checkpoint.point !== point || checkpointRecord !== null) return;
    const fenceAt = afterAt ?? lastAt + ms(20);
    sample(fenceAt, running ? alive() : gone());
    const stopCommitment = stop === null ? null : digest({ scope: stop.request.scope, trial: stop.request.trial,
      transaction: stop.request.transaction, socket: stop.request.socket, ordinal: stop.request.ordinal, challenge: stop.request.challenge });
    push('checkpoint', lastAt + ms(1), { point, anchorFingerprint: checkpointRetained.anchorFingerprint,
      headFingerprint: checkpointRetained.headFingerprint, pendingFingerprint: checkpointRetained.pendingFingerprint,
      fenceHeadSha256: ZERO, transaction: { serviceGeneration: checkpointHead.serviceGeneration, operation: checkpointHead.operation,
        transactionId: checkpointHead.transactionId, transactionNonce: checkpointHead.transactionNonce },
      stopCommitment, stopExpectedAtNs: stop === null ? null : String(stop.response.stopExpectedAtNs), predecessor: { ...predecessor } });
    checkpointRecord = records.at(-1);
    if (!o.checkpoint.continued) return;
    push('handover', lastAt + ms(2), { point, transaction: { serviceGeneration: checkpointHead.serviceGeneration,
      operation: checkpointHead.operation, transactionId: checkpointHead.transactionId, transactionNonce: checkpointHead.transactionNonce },
    delegationSha256: sha('recovery delegation'), checkpointHeadFingerprint: checkpointRetained.headFingerprint,
    checkpointFenceHeadSha256: ZERO, predecessor });
    const eventAt = lastAt + ms(12);
    pending.push(row('controllerStopped', eventAt, predecessor.invocationId, {}, predecessor.unit));
    const excerpt = sample(eventAt + ms(1), running ? alive() : gone());
    const retiredRow = excerpt.records.find(item => item.UNIT === predecessor.unit && item.INVOCATION_ID === predecessor.invocationId &&
      item.MESSAGE_ID === MESSAGE_ID.stopped);
    if (!retiredRow) throw new Error('fixture: controller stop row was not sampled');
    const unitState = o.checkpoint.controllerLoadState ?? 'failed';
    push('controller-retirement', lastAt + ms(1), { point, predecessor: { ...predecessor },
      loadState: unitState, activeState: unitState === 'failed' ? 'failed' : 'inactive', mainPid: '0', process: null,
      cgroupExists: false, eventSeqnum: retiredRow.__SEQNUM });
  }

  function stopSequence(item, retire) {
    const T = now + ms(200);
    const transaction = tx(item);
    const socket = { localAddress: '127.0.0.1', localPort: 32100 + epoch,
      remoteAddress: '127.0.0.1', remotePort: 32200 + epoch };
    const request = { schemaVersion: 1, operation: 'stop-expect', scope, trial: transaction.serviceGeneration - 1, transaction,
      socket,
      ordinal: 1, challenge: sha(`challenge ${challenge++}`) };
    push('registry-stop', T + ms(10), { request, response: { stopExpectedAtNs: String(T), stopCommitment: ZERO },
      socketObservation: { ...socket, inode: String(900 + epoch), fds: [4 + epoch, 5 + epoch] } });
    if (transaction.operation === 'update') emitCheckpoint('R2', { request, response: { stopExpectedAtNs: String(T) } }, T + ms(20));
    const inv = invocation(epoch);
    const exit = T + o.exitDelay;
    pending.push(row('stopping', o.stoppingAt === null ? T + ms(300) : T + o.stoppingAt, inv,
      o.stoppingStamp === null ? {} : { __MONOTONIC_TIMESTAMP: String((T + o.stoppingStamp) / 1000n) }));
    const rowEnd = o.rowEnd === null ? exit : T + o.rowEnd;
    pending.push(row('deactivated', rowEnd - ms(300), inv));
    pending.push(row('stopped', rowEnd - ms(290), inv));
    let at = T;
    let L = null;
    for (let step = 0; ; step++) {
      at += o.fastStep === null ? o.fast : o.fastStep(step);
      if (at >= exit) break;
      sample(at, alive());
      L = at;
    }
    const after = o.stayAlive ? alive : gone;
    sample(exit, after());
    const quietStart = records.length;
    let end = exit;
    if (retire) {
      for (let step = 0; end - exit < o.quiet; step++) {
        end += o.quietStep === null ? o.fast : o.quietStep(step);
        sample(end, after());
      }
      const closed = T + o.closeAfter;
      const first = L ?? 0n;
      let largest = 0n, previous = first;
      for (const entry of records.slice(records.findIndex(r => r.kind === 'sample' && BigInt(r.monotonicNs) === first)).filter(r => r.kind === 'sample')) {
        const here = BigInt(entry.monotonicNs);
        if (here > previous && here - previous > largest) largest = here - previous;
        previous = here;
      }
      const statement = { schemaVersion: 1, operation: 'retired', scope, trial: request.trial, transaction, stopCommitment: ZERO,
        dispatchAtNs: String(T), exitedAtNs: String(exit), quietUntilNs: String(end), maxSampleGapNs: String(largest),
        forced: false, evidenceSha256: ZERO, challenge: sha(`challenge ${challenge++}`) };
      const emit = () => {
        // The registry accepts the acknowledgement only 30 seconds after the close it saw.
        while (o.waitRegistry && !o.retireAfterStart && lastAt + o.retireLag < closed + 30n * S + ms(1)) sample(lastAt + o.afterSpacing, after());
        push('registry-retire', lastAt + o.retireLag, { request: statement, response: { retirementCommitment: ZERO, closedAtNs: String(closed) } });
        now = lastAt + o.retireLag;
        if (o.earlyStartRow) {
          pending.push(row('started', end + ms(100), invocation(epoch + 1)));
          earlyStarted = true;
        }
      };
      if (o.retireAfterStart) deferred = emit; else emit();
    } else {
      for (let step = 0; step < 4; step++) {
        end += o.quietStep === null ? o.fast : o.quietStep(step);
        sample(end, after());
      }
    }
    ticks.push({ announced: T, exit, end, quietStart });
    running = false;
  }
  function startSequence() {
    const at = lastAt + 2n * S;
    epoch++;
    pending.push(row('starting', at - ms(100), invocation(epoch)));
    if (!earlyStarted) pending.push(row('started', o.startRowLate ? at + 3n * S : at, invocation(epoch)));
    earlyStarted = false;
    sample(at + ms(200), alive());
    if (deferred !== null) {
      const emit = deferred;
      deferred = null;
      emit();
    }
    running = true;
  }

  // Genesis: the daemon runs, with its Started record in the first excerpt.
  if (o.checkpoint !== null) {
    pending.push(row('controllerStarted', now - 2n * S, predecessor.invocationId, {}, predecessor.unit));
  }
  pending.push(row('started', now - S, invocation(0)));
  sample(now, alive());
  push('g1', now + ms(2), { anchorFingerprint: journal.anchorFingerprint, physicalFingerprint: journal.physicalFingerprint,
    fenceHeadSha256: ZERO, sampler: { ...SAMPLER }, daemon: { unit, invocationId: invocation(0), pid: o.processes[0].pid,
      startTicks: o.processes[0].startTicks, cgroup: `/system.slice/${unit}` } });
  run(2);
  emitCheckpoint('R1');
  const planned = journal.transactions;
  for (const item of planned) {
    if (item.observed.has('stop-old') && !o.skipStop) {
      if (!running) throw new Error('fixture: a stop needs a running epoch');
      if (item !== planned[0]) run(1);
      stopSequence(item, item.observed.has('prove-quiescence'));
    }
    if (item.observed.has('start-trial') && !o.skipStart) {
      startSequence();
      run(2);
    }
  }
  if (o.extraStart) {
    startSequence();
    run(2);
  }
  if (o.checkpoint?.continued) {
    for (const entry of journal.entries.slice(checkpoint.entries.length)) {
      sample(BigInt(records.at(-1).monotonicNs) + ms(10), running ? alive() : gone());
      push('step-fence', lastAt + ms(1), { nextEntryFingerprint: entry.transactionFingerprint,
        previousJournalFingerprint: entry.previousJournalFingerprint, fenceHeadSha256: ZERO });
    }
  }
  records.forEach((record, i) => { record.index = i; });
  options.edit?.(records, { ticks, scope, unit, boot32 });
  const headSha256 = sealSuccessorEvidence(records, { index: !options.keepIndex, link: options.link });
  return { records, headSha256, ticks, scope, unit, boot32,
    recoveryDelegationSha256: o.checkpoint?.continued ? sha('recovery delegation') : null,
    checkpointFenceHeadSha256: checkpointRecord?.fenceHeadSha256 ?? null, predecessor };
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
export function exerciseSuccessorEvidence(documents) {
  const invalid = /LINUX_SUCCESSOR_EVIDENCE_INVALID/;
  let accepted = 0, rejected = 0;
  const input = (built, pair, checkpoint = null, recovery = built.recoveryDelegationSha256) => ({
    records: built.records, headSha256: built.headSha256,
    journal: { document: pair[0], retained: pair[1] }, checkpoint, recoveryDelegationSha256: recovery,
  });
  const verify = (pair, options = {}, recovery) => {
    const built = buildSuccessorEvidence(pair[0], options);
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
  const checkpointInput = (point, pair, built, fenceHeadSha256 = built.checkpointFenceHeadSha256) => ({
    point, journal: { document: pair[0], retained: pair[1] }, fenceHeadSha256, predecessor: built.predecessor,
  });
  const acceptCheckpointOnly = (point, pair) => {
    const options = { checkpoint: { point, journal: { document: pair[0], retained: pair[1] }, continued: false } };
    const independent = buildSuccessorEvidence(pair[0], options);
    const built = buildSuccessorEvidence(pair[0], options);
    const checkpoint = checkpointInput(point, pair, built, independent.checkpointFenceHeadSha256);
    const result = verifyLinuxSuccessorEvidence(input(built, pair, checkpoint, null));
    assert.equal(result.scope, 'offline-validation');
    assert.equal(result.consistent, true);
    assert.equal(result.assurance, 'checkpoint-only');
    assert.equal(result.checkpoint.resumed, false);
    accepted++;
  };
  const acceptContinuation = (point, prefix, controllerLoadState = 'failed') => {
    const baseOptions = { checkpoint: { point, journal: { document: prefix[0], retained: prefix[1] }, continued: false } };
    const independent = buildSuccessorEvidence(prefix[0], baseOptions);
    const options = { checkpoint: { ...baseOptions.checkpoint, continued: true, controllerLoadState,
      predecessor: independent.predecessor } };
    const built = buildSuccessorEvidence(documents.full[0], options);
    const checkpoint = checkpointInput(point, prefix, built, independent.checkpointFenceHeadSha256);
    assert.equal(built.checkpointFenceHeadSha256, independent.checkpointFenceHeadSha256);
    const result = verifyLinuxSuccessorEvidence(input(built, documents.full, checkpoint));
    assert.equal(result.scope, 'offline-validation');
    assert.equal(result.consistent, true);
    assert.equal(result.assurance, 'sampled');
    assert.equal(result.handover, point);
    assert.equal(result.checkpoint.resumed, true);
    accepted++;
    return { built, checkpoint };
  };

  accept(documents.full);
  accept(documents.direct);
  const r1 = acceptContinuation('R1', documents.r1);
  const r2 = acceptContinuation('R2', documents.r2);
  acceptContinuation('R2', documents.r2, 'not-found');
  acceptCheckpointOnly('R1', documents.r1);
  acceptCheckpointOnly('R2', documents.r2);
  accept(documents.full, { spacing: 10n * S });
  accept(documents.full, { fast: S });
  accept(documents.full, { exitDelay: 35n * S });
  accept(documents.full, { quiet: 30n * S });

  reject(documents.r1); // A bare historical prefix is not a pinned checkpoint.
  reject(documents.r2); // `none` cannot leave an open stop at R2.
  reject(documents.full, {}, digest({ label: 'unused recovery delegation' }));
  const wrongHead = buildSuccessorEvidence(documents.full[0]);
  wrongHead.headSha256 = digest({ label: 'wrong retained head' });
  assert.throws(() => verifyLinuxSuccessorEvidence(input(wrongHead, documents.full, null, null)), invalid);
  rejected++;
  const changedJournal = buildSuccessorEvidence(documents.full[0]);
  const changedDocument = Buffer.from(documents.full[0]);
  changedDocument[0] = 0x20;
  assert.throws(() => verifyLinuxSuccessorEvidence(input(changedJournal, [changedDocument, documents.full[1]], null, null)), invalid);
  rejected++;
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'sample').managerLogLevel = 'debug';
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
  rejectMutation(documents.full, records => {
    const stop = records.find(record => record.kind === 'registry-stop');
    stop.request.socket = { localAddress: '127.0.0.1', localPort: 32100, remoteAddress: '127.0.0.1', remotePort: 32200,
      inode: '900', fds: [4, 5] };
  });
  rejectMutation(documents.full, records => {
    delete records.find(record => record.kind === 'registry-stop').socketObservation;
  });
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'registry-stop').socketObservation.remotePort++;
  });
  rejectMutation(documents.full, records => {
    const handover = records.find(record => record.kind === 'handover');
    handover.predecessor.unit = 'gjc-successor-controller-other.service';
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const retired = records.find(record => record.kind === 'controller-retirement');
    retired.predecessor.pid++;
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const retired = records.find(record => record.kind === 'controller-retirement');
    retired.predecessor.cgroup = '/sys/fs/cgroup/other';
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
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
  assert.throws(() => verifyLinuxSuccessorEvidence(input(r1.built, documents.full, wrongCheckpoint)), invalid);
  rejected++;
  rejectMutation(documents.full, records => {
    records.find(record => record.kind === 'handover').delegationSha256 = digest({ label: 'other delegation' });
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const retirement = records.find(record => record.kind === 'controller-retirement');
    retirement.process = { pid: retirement.predecessor.pid, startTicks: retirement.predecessor.startTicks };
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
  rejectMutation(documents.full, records => {
    const retirement = records.find(record => record.kind === 'controller-retirement');
    retirement.cgroupExists = true;
  }, { checkpoint: { point: 'R1', journal: { document: documents.r1[0], retained: documents.r1[1] }, continued: true } }, r1.checkpoint);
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
