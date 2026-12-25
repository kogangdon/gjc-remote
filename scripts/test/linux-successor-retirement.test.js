import assert from 'node:assert/strict';
import test from 'node:test';
import { createLinuxSuccessorObserver } from '../service-linux-successor-observer.mjs';
import { linuxSuccessorEvidenceDigest } from '../linux-successor-evidence.mjs';
import { createLinuxSuccessorRetirement } from '../linux-successor-retirement.mjs';
import { LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT as UNIT } from '../linux-successor-journal-range.mjs';
import { buildServiceJournalHead } from '../../shared/service-lifecycle-envelope.js';

const CODE = 'LINUX_SUCCESSOR_RETIREMENT_REFUSED';
const S = 1_000_000_000n;
const ZERO = '0'.repeat(64);
const MAC = 'd'.repeat(64);
const BOOT = 'a1b2c3d4-0102-0304-0506-0708090a0b0c';
const BOOT32 = BOOT.replaceAll('-', '');
const DOMAIN = '0123456789abcdef0123456789abcdef';
const INVOCATION = 'c'.repeat(32);
const TX = Object.freeze({
  serviceGeneration: 2,
  operation: 'update',
  transactionId: 'tx-2',
  transactionNonce: 'a'.repeat(32),
});
const SCOPE = Object.freeze({
  guest: 'gjc-issue240-successor',
  machineId: 'b'.repeat(32),
  bootId: BOOT,
  serviceKey: UNIT.slice('gjc-remote-daemon@'.length, -'.service'.length),
  registryInvocation: 'e'.repeat(64),
});
const hash = linuxSuccessorEvidenceDigest;
const cursor = sequence => `s=${DOMAIN};i=${BigInt(sequence).toString(16)};b=${BOOT32};m=1;t=2;x=3`;

function manager(running) {
  return {
    ActiveState: running ? 'active' : 'inactive',
    ControlGroup: `/system.slice/${UNIT}`,
    ExecMainCode: '0',
    ExecMainPID: running ? '4242' : '0',
    ExecMainStartTimestampMonotonic: '123456',
    ExecMainStatus: '0',
    InvocationID: INVOCATION,
    LoadState: 'loaded',
    MainPID: running ? '4242' : '0',
    NRestarts: '0',
    NeedDaemonReload: 'no',
    Restart: 'no',
    Result: 'success',
    SubState: running ? 'running' : 'dead',
    UnitFileState: 'enabled',
  };
}

function row(sequence, monotonicNs, fields = {}) {
  return {
    MESSAGE: 'Stopping GJC successor service.',
    PRIORITY: '6',
    UNIT,
    _BOOT_ID: BOOT32,
    _PID: '1',
    __CURSOR: cursor(sequence),
    __MONOTONIC_TIMESTAMP: String(BigInt(monotonicNs) / 1000n),
    __SEQNUM: String(sequence),
    __SEQNUM_ID: DOMAIN,
    INVOCATION_ID: INVOCATION,
    ...fields,
  };
}

function stopRows(dispatchAtNs, forced = false) {
  const rows = [row(11, dispatchAtNs + 200_000_000n, {
    MESSAGE: 'Stopping GJC successor service...',
    MESSAGE_ID: 'de5b426a63be47a7b6ac3eaac82e2f6f',
    JOB_TYPE: 'stop',
  })];
  if (forced) {
    rows.push(row(12, dispatchAtNs + 300_000_000n, {
      MESSAGE: `${UNIT}: Main process exited, code=killed, status=9/KILL`,
      MESSAGE_ID: '98e322203f7a4ed290d09fe03c09fe15',
      PRIORITY: '3',
    }));
  }
  const deactivatedSequence = forced ? 13 : 12;
  const stoppedSequence = forced ? 14 : 13;
  rows.push(row(deactivatedSequence, dispatchAtNs + 400_000_000n, {
    MESSAGE: `${UNIT}: Deactivated successfully.`,
    MESSAGE_ID: '7ad2d189f7e94e70a38c781354912448',
  }));
  rows.push(row(stoppedSequence, dispatchAtNs + 500_000_000n, {
    MESSAGE: 'Stopped GJC successor service.',
    MESSAGE_ID: '9d1aaa27d60140bd96365438aad20286',
    JOB_TYPE: 'stop',
    JOB_RESULT: 'done',
  }));
  return rows;
}

function appendStore() {
  let head = ZERO;
  const records = [];
  return {
    records,
    get head() { return head; },
    async append(record, expected) {
      assert.equal(expected.previousHeadSha256, head);
      const proposed = hash(record);
      assert.equal(expected.proposedHeadSha256, proposed);
      records.push(record);
      const previousHeadSha256 = head;
      head = proposed;
      return { previousHeadSha256, headSha256: head, durable: true };
    },
  };
}

async function appendStepFence(observer, state, action, substep) {
  const clock = observer.observeClocks();
  const sequence = state.sequence++;
  const ordinal = state.ordinal++;
  const record = {
    schemaVersion: 1,
    profile: 'linux-daemon-successor-sampled-v1',
    index: state.store.records.length,
    previous: observer.headSha256,
    kind: 'step-fence',
    bootId: BOOT,
    sampler: observer.sampler,
    monotonicNs: clock.monotonicNs,
    boottimeNs: clock.boottimeNs,
    monotonicAfterNs: clock.monotonicAfterNs,
    nextEntryPosition: {
      sequence,
      serviceGeneration: TX.serviceGeneration,
      transactionId: TX.transactionId,
      transactionNonce: TX.transactionNonce,
      ordinal,
      action,
      substep,
    },
    previousJournalFingerprint: state.previous,
    fenceHeadSha256: observer.headSha256,
  };
  await observer.appendPreparedRecord(record, clock);
  const body = { schemaVersion: 4, profile: 'linux-daemon-successor-v1', serviceKey: SCOPE.serviceKey, ...TX,
    action, substep, ordinal, previousJournalFingerprint: state.previous, fenceHeadSha256: hash(record) };
  const transactionFingerprint = hash(body);
  const { operation, ...identity } = TX;
  const head = buildServiceJournalHead({ ...identity, serviceKey: SCOPE.serviceKey, component: 'daemon',
    platform: 'linux', architecture: 'x64', sequence, transactionFingerprint, previousJournalFingerprint: state.previous });
  state.journal.head = head;
  state.journal.tail = [...state.journal.tail, { ...body, transactionFingerprint }].slice(-4);
  state.previous = transactionFingerprint;
}

function makeFixture({ verify = true, sendFails = false, forced = false } = {}) {
  const store = appendStore();
  const state = {
    mono: 100n * S,
    dispatch: 100n * S + 10_000_000n,
    running: true,
    rows: [],
    sequence: 2,
    journal: { head: null, tail: [], pending: null },
    previous: '1'.repeat(64),
    ordinal: 1,
    managerState: {},
    sent: [],
  };
  state.store = store;
  let clockOffset = 0n;
  const source = {
    readBootId: () => BOOT,
    readSampler: pid => ({ pid, startTicks: '12345' }),
    readCursor: () => cursor(10),
    readClocks: () => {
      clockOffset += 1000n;
      const monotonicNs = state.mono + clockOffset;
      return {
        monotonicNs: String(monotonicNs),
        boottimeNs: String(monotonicNs + 500n),
        monotonicAfterNs: String(monotonicNs + 1000n),
      };
    },
    readSample: () => ({
      manager: { ...manager(state.running), ...(state.running ? state.managerState : {}) },
      managerLogLevel: 'info',
      unitLogLevelMax: '-1',
      process: state.running ? { pid: 4242, startTicks: '90001' } : null,
      cgroupExists: state.running,
      objects: { dropin: null, enablementLink: null, template: null },
    }),
    readJournalRange(fromCursor) {
      const from = BigInt(`0x${/;i=([0-9a-f]+);/.exec(fromCursor)[1]}`);
      const selected = state.rows.filter(item => BigInt(item.__SEQNUM) > from);
      const last = selected.length ? BigInt(selected.at(-1).__SEQNUM) : from;
      return {
        fromCursor,
        toCursor: cursor(last),
        range: {
          seqnumId: DOMAIN,
          firstSeqnum: String(from + 1n),
          lastSeqnum: String(last),
          count: Number(last - from),
          lossNotices: 0,
        },
        records: selected,
      };
    },
  };
  const observer = createLinuxSuccessorObserver({ append: store.append, source });
  const stopRequest = {
    schemaVersion: 1,
    operation: 'stop-expect',
    scope: SCOPE,
    trial: 1,
    transaction: TX,
    socket: {
      localAddress: '127.0.0.1', localPort: 32100, remoteAddress: '127.0.0.1', remotePort: 32200,
      inode: '901', fds: [4, 5],
    },
    ordinal: 1,
    challenge: 'f'.repeat(64),
  };
  const stopResponse = {
    stopExpectedAtNs: String(state.dispatch),
    stopCommitment: hash({ scope: stopRequest.scope, trial: stopRequest.trial, transaction: stopRequest.transaction,
      socket: stopRequest.socket, ordinal: stopRequest.ordinal, challenge: stopRequest.challenge }),
  };
  let challenge = 0;
  const observerClient = {
    verifyStop(request, response, observerMac) {
      return verify && observerMac === MAC && request.operation === 'stop-expect' && response.stopCommitment === stopResponse.stopCommitment;
    },
    seal(operation, fields) {
      return {
        channel: 'observer',
        body: {
          ...fields,
          schemaVersion: 1,
          operation,
          scope: SCOPE,
          challenge: `${String(++challenge).padStart(2, '0')}${'9'.repeat(62)}`,
        },
        mac: '8'.repeat(64),
      };
    },
    async send(envelope) {
      state.sent.push(envelope);
      if (sendFails) throw new Error('response unavailable');
      const closedAtNs = String(BigInt(stopResponse.stopExpectedAtNs) + 5n * S);
      return { retirementCommitment: hash({ statement: envelope.body, closedAtNs }), closedAtNs };
    },
  };
  const retirement = createLinuxSuccessorRetirement({ observer, observerClient, readChain: () => store.records });

  async function begin() {
    await observer.sampleFence();
    await appendStepFence(observer, state, 'stop-old', 'action');
    state.mono = state.dispatch;
    const receipt = await retirement.recordStop({ request: stopRequest, response: stopResponse, observerMac: MAC });
    assert.equal(receipt.headSha256, store.head);
    return receipt;
  }

  async function finishActionFences() {
    state.rows = stopRows(BigInt(stopResponse.stopExpectedAtNs), forced);
    await sampleAtNs(500_000_000n);
    await appendStepFence(observer, state, 'stop-old', 'observed');
    await observer.sampleFence();
    await appendStepFence(observer, state, 'prove-quiescence', 'intent');
    await observer.sampleFence();
    await appendStepFence(observer, state, 'prove-quiescence', 'action');
  }

  async function sampleAtNs(offsetNs) {
    state.mono = BigInt(stopResponse.stopExpectedAtNs) + BigInt(offsetNs);
    if (BigInt(offsetNs) >= 500_000_000n) state.running = false;
    await observer.sampleFence();
  }

  return { state, store, observer, retirement, stopRequest, stopResponse, begin, finishActionFences, sampleAtNs };
}

async function prepareQuietFixture(options = {}) {
  const fixture = makeFixture(options);
  const receipt = await fixture.begin();
  await fixture.finishActionFences();
  for (let offsetMs = 500; offsetMs <= 31_100; offsetMs += 900) {
    await fixture.sampleAtNs(BigInt(offsetMs) * 1_000_000n);
  }
  await fixture.sampleAtNs(40n * S);
  await fixture.sampleAtNs(49n * S);
  await fixture.sampleAtNs(58n * S);
  await fixture.sampleAtNs(60n * S);
  return { ...fixture, receipt };
}

test('authenticated stop is sealed into the observer chain without persisting either MAC', async () => {
  const fixture = makeFixture({ verify: false });
  await fixture.observer.sampleFence();
  await appendStepFence(fixture.observer, fixture.state, 'stop-old', 'action');
  const before = fixture.store.records.length;
  await assert.rejects(fixture.retirement.recordStop({
    request: fixture.stopRequest, response: fixture.stopResponse, observerMac: MAC,
  }), { message: CODE });
  assert.equal(fixture.store.records.length, before);
  assert.equal(fixture.store.records.some(record => record.kind === 'registry-stop'), false);
});

test('retirement waits until announcement plus 65 seconds and keeps the first eligible quiet sample', async () => {
  const fixture = await prepareQuietFixture();
  assert.equal(fixture.receipt.stopCommitment, fixture.stopResponse.stopCommitment);
  assert.equal(fixture.receipt.headSha256, hash(fixture.store.records.find(record => record.kind === 'registry-stop')));

  await fixture.sampleAtNs(64n * S);
  const waiting = await fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal });
  assert.deepEqual(waiting, {
    pending: true, retryable: true, phase: 'waiting-for-quiet', stopCommitment: fixture.receipt.stopCommitment,
  });
  assert.equal(fixture.state.sent.length, 0);

  await fixture.sampleAtNs(65n * S);
  const ack = await fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal });
  assert.equal(ack.stopCommitment, fixture.receipt.stopCommitment);
  assert.equal(ack.response.closedAtNs, String(BigInt(fixture.stopResponse.stopExpectedAtNs) + 5n * S));
  assert.equal(ack.request.dispatchAtNs, fixture.stopResponse.stopExpectedAtNs);
  let previousAfter = 0n;
  let offsetLower = 0n;
  for (const record of fixture.store.records) {
    assert.ok(/^(?:0|[1-9][0-9]{0,19})$/.test(record.monotonicAfterNs));
    const before = BigInt(record.monotonicNs);
    const boot = BigInt(record.boottimeNs);
    const after = BigInt(record.monotonicAfterNs);
    assert.ok(after >= before && after - before <= 10_000n);
    assert.ok(before >= previousAfter);
    const possibleLower = boot - after;
    if (possibleLower > offsetLower) offsetLower = possibleLower;
    assert.ok(offsetLower <= boot - before);
    previousAfter = after;
  }
  const samples = fixture.store.records.filter(record => record.kind === 'sample');
  const exit = samples.find(record => BigInt(record.monotonicNs) > BigInt(ack.request.dispatchAtNs) && record.process === null);
  const quiet = samples.find(record => BigInt(record.monotonicNs) - BigInt(exit.monotonicAfterNs) >= 30n * S &&
    BigInt(record.boottimeNs) - BigInt(exit.boottimeNs) >= 30n * S);
  assert.equal(ack.request.exitedAtNs, exit.monotonicAfterNs);
  assert.equal(ack.request.quietUntilNs, quiet.monotonicNs);
  const lastAliveIndex = samples.findLastIndex(record =>
    BigInt(record.monotonicNs) < BigInt(exit.monotonicAfterNs) && record.process !== null);
  const quietIndex = samples.indexOf(quiet);
  const gaps = samples.slice(lastAliveIndex, quietIndex + 1).slice(1).map((record, index) =>
    BigInt(record.monotonicAfterNs) - BigInt(samples[lastAliveIndex + index].monotonicNs));
  assert.equal(ack.request.maxSampleGapNs, String(gaps.reduce((largest, gap) => gap > largest ? gap : largest, 0n)));
  assert.equal(ack.request.forced, false);
  assert.equal(ack.request.evidenceSha256, fixture.store.records.at(-1).previous);
  assert.equal(ack.headSha256, fixture.store.head);
  assert.equal(ack.headSha256, hash({ ...ack.envelope, request: ack.request, response: ack.response }));
  assert.notEqual(ack.headSha256, ack.request.evidenceSha256);
  assert.equal(fixture.state.sent.length, 1);
  assert.equal(JSON.stringify(fixture.store.records).includes(MAC), false);
  assert.equal(JSON.stringify(fixture.store.records).includes('8'.repeat(64)), false);
  assert.deepEqual(await fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal }), ack);
  assert.equal(fixture.state.sent.length, 1);
});

test('samples taken while the announced stop is in progress count as alive', async () => {
  const fixture = makeFixture();
  const receipt = await fixture.begin();
  fixture.state.managerState = { ActiveState: 'deactivating', SubState: 'stop-sigterm' };
  await fixture.sampleAtNs(100_000_000n);
  await fixture.finishActionFences();
  for (let offsetMs = 500; offsetMs <= 31_100; offsetMs += 900) await fixture.sampleAtNs(BigInt(offsetMs) * 1_000_000n);
  for (const seconds of [40n, 49n, 58n, 65n]) await fixture.sampleAtNs(seconds * S);
  const ack = await fixture.retirement.retire({ stopCommitment: receipt.stopCommitment, journal: fixture.state.journal });
  const exit = fixture.store.records.find(record => record.kind === 'sample' && record.process === null);
  assert.equal(ack.request.exitedAtNs, exit.monotonicAfterNs);
  assert.equal(fixture.state.sent.length, 1);
});

test('a proposed action without a settled locked journal cannot retire', async () => {
  const fixture = await prepareQuietFixture();
  await fixture.sampleAtNs(65n * S);
  const { head, tail } = fixture.state.journal;
  for (const journal of [
    { head, tail: tail.slice(1), pending: null },
    { head, tail: [...tail.slice(0, 3), { ...tail[3], ordinal: tail[3].ordinal + 1 }], pending: null },
    { head: { ...head, sequence: head.sequence + 1 }, tail, pending: null },
  ]) {
    await assert.rejects(fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal }));
  }
  fixture.state.journal.pending = tail.at(-1);
  await assert.rejects(fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal }), { message: CODE });
  assert.equal(fixture.state.sent.length, 0);
});

test('forced PID 1 evidence is refused without reaching the peer', async () => {
  const fixture = await prepareQuietFixture({ forced: true });
  await fixture.sampleAtNs(65n * S);
  await assert.rejects(fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal }), { message: CODE });
  assert.equal(fixture.state.sent.length, 0);
});

test('an ambiguous retirement send becomes terminal pending and is never retransmitted', async () => {
  const fixture = await prepareQuietFixture({ sendFails: true });
  await fixture.sampleAtNs(65n * S);
  const first = await fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal });
  assert.deepEqual(first, {
    pending: true, retryable: false, phase: 'acknowledgement-unknown', stopCommitment: fixture.receipt.stopCommitment,
  });
  fixture.state.mono += S;
  const second = await fixture.retirement.retire({ stopCommitment: fixture.receipt.stopCommitment, journal: fixture.state.journal });
  assert.deepEqual(second, first);
  assert.equal(fixture.state.sent.length, 1);
});

test('a sample gap wider than one second is refused without acknowledging the stop', async () => {
  const fixture = makeFixture();
  const receipt = await fixture.begin();
  await fixture.finishActionFences();
  await fixture.sampleAtNs(500_000_000n);
  await fixture.sampleAtNs(3n * S);
  for (let seconds = 4; seconds <= 32; seconds += 1) await fixture.sampleAtNs(BigInt(seconds) * S);
  await fixture.sampleAtNs(40n * S);
  await fixture.sampleAtNs(49n * S);
  await fixture.sampleAtNs(58n * S);
  await fixture.sampleAtNs(65n * S);
  await assert.rejects(fixture.retirement.retire({ stopCommitment: receipt.stopCommitment, journal: fixture.state.journal }), { message: CODE });
  assert.equal(fixture.state.sent.length, 0);
});
