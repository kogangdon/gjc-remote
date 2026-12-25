import assert from 'node:assert/strict';
import test from 'node:test';
import { createLinuxSuccessorObserver } from '../service-linux-successor-observer.mjs';
import { createLinuxSuccessorObserverService } from '../linux-successor-observer-service.mjs';
import { linuxSuccessorEvidenceDigest as digest } from '../linux-successor-evidence.mjs';
import { LINUX_SUCCESSOR_JOURNAL_RANGE_DAEMON_UNIT as UNIT } from '../linux-successor-journal-range.mjs';

const refusal = { code: 'LINUX_SUCCESSOR_OBSERVER_SERVICE_REFUSED' };
const BOOT = 'a1b2c3d4-0102-0304-0506-0708090a0b0c';
const BOOT32 = BOOT.replaceAll('-', '');
const DOMAIN = '0123456789abcdef0123456789abcdef';
const ZERO = '0'.repeat(64);
const START = 'a'.repeat(64);
const S = 1_000_000_000n;
const cursor = sequence => `s=${DOMAIN};i=${BigInt(sequence).toString(16)};b=${BOOT32};m=1;t=2;x=3`;
const controller = name => {
  const unit = `gjc-successor-controller-${name}.service`;
  return { unit, invocationId: digest({ name }).slice(0, 32), cgroup: `/system.slice/${unit}` };
};
const FIRST = controller('first'), SECOND = controller('second');
const sender = (actor, pid = 8181) => ({ ...actor, pid, startTicks: String(pid * 100) });
const UPDATE = { serviceGeneration: 2, operation: 'update', transactionId: 'tx-update', transactionNonce: 'b'.repeat(32) };
const ROLLBACK = { serviceGeneration: 3, operation: 'rollback', transactionId: 'tx-rollback', transactionNonce: 'c'.repeat(32) };
const credential = (actor, stopPoint = 'none', transaction = UPDATE) => ({ transaction, stopPoint, controller: actor });

async function rig({ seal = true } = {}) {
  const records = [];
  const state = { head: ZERO, ms: 0, chainReadMs: 0, reads: 0n, rows: [], alive: true,
    controller: { loadState: 'loaded', activeState: 'active', mainPid: '8181', process: { pid: 8181, startTicks: '818100' }, cgroupExists: true } };
  const manager = () => ({ ActiveState: state.alive ? 'active' : 'inactive', ControlGroup: state.alive ? `/system.slice/${UNIT}` : '',
    ExecMainCode: '0', ExecMainPID: state.alive ? '4242' : '0', ExecMainStartTimestampMonotonic: '1', ExecMainStatus: '0',
    InvocationID: 'd'.repeat(32), LoadState: 'loaded', MainPID: state.alive ? '4242' : '0', NRestarts: '0', NeedDaemonReload: 'no',
    Restart: 'no', Result: 'success', SubState: state.alive ? 'running' : 'dead', UnitFileState: 'enabled' });
  const observer = createLinuxSuccessorObserver({
    predecessorUnit: FIRST.unit,
    async append(record, expected) {
      assert.equal(expected.previousHeadSha256, state.head);
      const previousHeadSha256 = state.head;
      records.push(record);
      state.onRecord?.(record);
      state.head = digest(record);
      return { previousHeadSha256, headSha256: state.head, durable: true };
    },
    source: {
      readBootId: () => BOOT, readSampler: pid => ({ pid, startTicks: '12345' }), readCursor: () => cursor(10),
      readClocks() {
        const at = 100n * S + BigInt(state.ms) * 1_000_000n + (state.reads += 1000n);
        return { monotonicNs: String(at), boottimeNs: String(at + 5n), monotonicAfterNs: String(at + 10n) };
      },
      readSample: () => ({ manager: manager(), managerLogLevel: 'info', unitLogLevelMax: '-1',
        process: state.alive ? { pid: 4242, startTicks: '90001' } : null, cgroupExists: state.alive,
        objects: { dropin: null, enablementLink: null, template: null } }),
      readJournalRange(fromCursor) {
        const from = BigInt(`0x${/;i=([0-9a-f]+);/.exec(fromCursor)[1]}`);
        const rows = state.rows.filter(row => BigInt(row.__SEQNUM) > from), last = from + BigInt(rows.length);
        return { fromCursor, toCursor: cursor(last), records: rows, range: { seqnumId: DOMAIN, firstSeqnum: String(from + 1n),
          lastSeqnum: String(last), count: rows.length, lossNotices: 0 } };
      },
    },
  });
  const service = createLinuxSuccessorObserverService({ observer, transactions: [UPDATE, ROLLBACK], now: () => state.ms,
    observerClient: { verifyStop: () => true, seal() { throw new Error('unused'); }, async send() { throw new Error('unused'); } },
    readChain() { state.ms += state.chainReadMs; return records; }, readController: async () => structuredClone(state.controller) });
  const assemble = ({ sample, excerpt, clock }) => ({ nextSequence: 36, previousJournalFingerprint: START,
    record: { schemaVersion: 1, profile: sample.profile, index: 2, previous: digest(excerpt), kind: 'g1', bootId: BOOT,
      sampler: sample.sampler, ...clock, anchorFingerprint: 'e'.repeat(64), physicalFingerprint: 'f'.repeat(64),
      fenceHeadSha256: digest(excerpt), daemon: {} } });
  let sequence = 36;
  const step = (action, substep, actor = FIRST, { transaction = UPDATE, previous = START, at = sequence } = {}) => {
    const { operation, ...identity } = transaction;
    const sent = service.handle('stepFence', { previousJournalFingerprint: previous,
      nextEntryPosition: { sequence: at, ...identity, ordinal: 1, action, substep } }, sender(actor));
    return sent.then(value => { sequence += 1; return value; });
  };
  const exitRow = actor => state.rows.push({ MESSAGE: `${actor.unit}: Main process exited, code=exited, status=1/FAILURE`,
    MESSAGE_ID: '98e322203f7a4ed290d09fe03c09fe15', PRIORITY: '5', UNIT: actor.unit, INVOCATION_ID: actor.invocationId,
    _BOOT_ID: BOOT32, _PID: '1', __CURSOR: cursor(11 + state.rows.length), __MONOTONIC_TIMESTAMP: '1',
    __SEQNUM: String(11 + state.rows.length), __SEQNUM_ID: DOMAIN });
  const later = async ms => { state.ms += ms; await service.background(); };
  const announce = () => {
    const scope = { guest: 'gjc-issue240-successor', machineId: '1'.repeat(32), bootId: BOOT,
      serviceKey: UNIT.slice('gjc-remote-daemon@'.length, -'.service'.length), registryInvocation: '2'.repeat(64) };
    const request = { schemaVersion: 1, operation: 'stop-expect', scope, trial: 1, transaction: UPDATE, ordinal: 1, challenge: '3'.repeat(64),
      socket: { localAddress: '127.0.0.1', localPort: 1, remoteAddress: '127.0.0.1', remotePort: 2, inode: '9', fds: [4] } };
    const { schemaVersion, operation, ...committed } = request;
    return { request, observerMac: '4'.repeat(64),
      response: { stopExpectedAtNs: String(BigInt(records.at(-1).monotonicAfterNs) + 1n), stopCommitment: digest(committed) } };
  };
  if (seal) await service.sealG1(assemble);
  return { service, records, state, assemble, step, exitRow, later, announce, kinds: () => records.map(record => record.kind) };
}

test('G1 is sealed third, once, with the next sample taken at once', async () => {
  const r = await rig({ seal: false });
  assert.equal(r.service.dueInMs(), null);
  await assert.rejects(r.service.openSession(credential(FIRST)), refusal);
  await r.service.sealG1(r.assemble);
  assert.deepEqual(r.kinds(), ['sample', 'excerpt', 'g1', 'sample', 'excerpt']);
  await assert.rejects(r.service.sealG1(r.assemble), refusal);
  assert.equal(r.records.length, 5);
});

test('a step fence commits its own sample and refuses another position, transaction or sender', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  for (const wrong of [r.step('prepared', 'none', FIRST, { at: 37 }), r.step('prepared', 'none', FIRST, { transaction: ROLLBACK }),
    r.step('prepared', 'none', FIRST, { previous: ZERO }), r.step('prepared', 'none', SECOND)]) await assert.rejects(wrong, refusal);
  assert.equal(r.records.length, 5);
  const { headSha256 } = await r.step('prepared', 'none');
  assert.deepEqual(r.kinds().slice(-3), ['sample', 'excerpt', 'step-fence']);
  assert.equal(headSha256, digest(r.records.at(-1)));
  assert.equal(r.records.at(-1).fenceHeadSha256, digest(r.records.at(-2)));
});

test('background samples slow down around an effect and speed up only until the stop is quiet', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  await r.step('prepared', 'none');
  assert.equal(r.service.dueInMs(), 5000);
  await r.step('suppress-old', 'action');
  assert.equal(r.service.dueInMs(), 8000);
  await r.step('suppress-old', 'observed');
  assert.equal(r.service.dueInMs(), 5000);
  await r.step('stop-old', 'action');
  await r.service.handle('recordStop', r.announce(), sender(FIRST));
  assert.equal(r.service.dueInMs(), 500);
  r.state.alive = false;
  await r.later(500);
  for (let i = 0; i < 59; i++) await r.later(500);
  assert.equal(r.service.dueInMs(), 500);
  await r.later(500);
  assert.equal(r.service.dueInMs(), 5000);
});

test('R1 hands over once, after observed retirement, across later background samples', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST, 'R1'));
  const seal = () => r.service.handle('checkpoint', { point: 'R1', headFingerprint: '5'.repeat(64) }, sender(FIRST));
  await r.step('publish-release', 'action');
  await assert.rejects(seal(), refusal);
  await r.step('publish-release', 'observed');
  assert.equal((await seal()).durable, true);
  const checkpoint = r.records.at(-1);
  assert.deepEqual(checkpoint.predecessor, sender(FIRST));
  await assert.rejects(seal(), refusal);
  await assert.rejects(r.step('commit-floor', 'intent'), refusal);
  await r.service.closeSession();

  // The exit row is read while the cgroup still exists, then it disappears.
  r.exitRow(FIRST);
  await r.later(5000);
  assert.equal(r.kinds().includes('controller-retirement'), false);
  await assert.rejects(r.service.openSession(credential(SECOND)), refusal);
  r.state.controller = { loadState: 'loaded', activeState: 'failed', mainPid: '0', process: null, cgroupExists: false };
  await r.later(5000);
  assert.deepEqual(r.kinds().slice(-3), ['sample', 'excerpt', 'controller-retirement']);
  assert.equal(r.records.at(-1).eventSeqnum, '11');
  const [sample, excerpt, retired] = r.records.slice(-3).map(digest);

  await assert.rejects(r.service.openSession(credential(FIRST)), refusal);
  await assert.rejects(r.service.openSession(credential(SECOND, 'R1')), refusal);
  await r.service.openSession(credential(SECOND));
  const body = { expectedHeadSha256: retired, point: 'R1', transaction: UPDATE, delegationSha256: '6'.repeat(64),
    checkpointHeadFingerprint: '5'.repeat(64), checkpointFenceHeadSha256: checkpoint.fenceHeadSha256, predecessor: sender(FIRST),
    retirementFenceSha256: digest({ sampleSha256: sample, excerptSha256: excerpt, retirementSha256: retired }) };
  const hand = overrides => r.service.handle('commitHandover', { ...body, ...overrides }, sender(SECOND, 9191));
  await assert.rejects(hand({ expectedHeadSha256: excerpt }), refusal);
  await assert.rejects(hand({ retirementFenceSha256: ZERO }), refusal);
  await assert.rejects(r.step('commit-floor', 'intent', SECOND), refusal);
  await r.later(5000);
  const receipt = await hand();
  assert.equal(receipt.expectedHeadSha256, retired);
  assert.equal(receipt.previousHeadSha256, r.records.at(-1).previous);
  assert.notEqual(receipt.previousHeadSha256, retired);
  assert.equal(receipt.headSha256, r.state.head);
  await assert.rejects(hand(), refusal);

  const artifact = { manifestFingerprint: '7'.repeat(64), releaseTreeFingerprint: '8'.repeat(64), bindingFingerprint: '9'.repeat(64) };
  const revalidate = () => r.service.handle('publicationRevalidation',
    { reservationFingerprint: 'a'.repeat(64), current: artifact, candidate: artifact }, sender(SECOND, 9191));
  const resume = () => r.service.handle('stepFence', { previousJournalFingerprint: START, nextEntryPosition: { sequence: 38,
    serviceGeneration: 2, transactionId: 'tx-update', transactionNonce: 'b'.repeat(32), ordinal: 1, action: 'commit-floor',
    substep: 'intent' } }, sender(SECOND, 9191));
  await assert.rejects(resume(), refusal);
  await revalidate();
  await assert.rejects(revalidate(), refusal);
  await resume();
  assert.deepEqual(r.kinds().slice(-7), ['handover', 'sample', 'excerpt', 'publication-revalidation', 'sample', 'excerpt', 'step-fence']);
});

test('a sample gap the verifier would refuse ends the observer, also while G1 is sealed', async () => {
  const slow = await rig({ seal: false });
  await assert.rejects(slow.service.sealG1(value => { slow.state.ms += 10_001; return slow.assemble(value); }), refusal);
  await assert.rejects(slow.service.openSession(credential(FIRST)), refusal);

  const r = await rig();
  await r.later(9_000);
  await r.service.openSession(credential(FIRST));
  await assert.rejects(r.later(10_001), refusal);
  await assert.rejects(r.later(5_000), refusal);
});

test('a recovery credential is not read before the predecessor has retired', async () => {
  const r = await rig();
  assert.equal(r.service.accepting(), true);
  await r.service.openSession(credential(FIRST, 'R1'));
  assert.equal(r.service.accepting(), false);
  await r.step('publish-release', 'observed');
  await r.service.handle('checkpoint', { point: 'R1', headFingerprint: '5'.repeat(64) }, sender(FIRST));
  await r.service.closeSession();
  assert.equal(r.service.accepting(), false);
  r.exitRow(FIRST);
  r.state.controller = { loadState: 'loaded', activeState: 'failed', mainPid: '0', process: null, cgroupExists: false };
  await r.later(5000);
  assert.equal(r.service.accepting(), true);
  await r.service.openSession(credential(SECOND));
  // A controller that never connected has still used the one recovery.
  await r.service.closeSession();
  await assert.rejects(r.service.openSession(credential(SECOND)), refusal);
});

test('R2 hands over a stopped daemon without a publication check', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST, 'R2'));
  await r.step('stop-old', 'action');
  const stop = r.announce();
  await r.service.handle('recordStop', stop, sender(FIRST));
  r.state.alive = false;
  await r.step('stop-old', 'observed');
  await r.service.handle('checkpoint', { point: 'R2', headFingerprint: '5'.repeat(64) }, sender(FIRST));
  const checkpoint = r.records.at(-1);
  assert.equal(checkpoint.stopCommitment, stop.response.stopCommitment);
  await r.service.closeSession();
  r.exitRow(FIRST);
  r.state.controller = { loadState: 'loaded', activeState: 'failed', mainPid: '0', process: null, cgroupExists: false };
  await r.later(500);
  const [sample, excerpt, retired] = r.records.slice(-3).map(digest);
  // Retired, but the daemon's quiet interval still needs its half-second samples.
  assert.equal(r.kinds().includes('controller-retirement'), true);
  assert.equal(r.service.accepting(), false);
  for (let i = 0; i < 60; i++) await r.later(500);
  assert.equal(r.service.accepting(), true);
  await r.service.openSession(credential(SECOND));
  await r.service.handle('commitHandover', { expectedHeadSha256: retired, point: 'R2', transaction: UPDATE,
    delegationSha256: '6'.repeat(64), checkpointHeadFingerprint: '5'.repeat(64),
    checkpointFenceHeadSha256: checkpoint.fenceHeadSha256, predecessor: sender(FIRST),
    retirementFenceSha256: digest({ sampleSha256: sample, excerptSha256: excerpt, retirementSha256: retired }) }, sender(SECOND, 9191));
  await r.step('prove-quiescence', 'intent', SECOND);
  assert.deepEqual(r.kinds().slice(-4), ['handover', 'sample', 'excerpt', 'step-fence']);
});

test('slow chain reads stay ahead of the last living sample before a stop', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  await r.step('stop-old', 'action');
  r.state.chainReadMs = 450;
  const before = r.records.length;
  const recorded = await r.service.handle('recordStop', r.announce(), sender(FIRST));
  assert.equal(r.service.dueInMs(), 500, 'no chain read follows the last living sample');
  assert.deepEqual(r.kinds().slice(before), ['sample', 'excerpt', 'registry-stop', 'sample', 'excerpt']);
  assert.equal(recorded.headSha256, digest(r.records[before + 2]));
  // The daemon is gone before the next scheduled sample.
  r.state.alive = false;
  await r.later(r.service.dueInMs());
  const samples = r.records.filter(({ kind }) => kind === 'sample');
  const [living, absent] = samples.slice(-2);
  assert.notEqual(living.process, null);
  assert.equal(absent.process, null);
  assert.ok(BigInt(absent.monotonicAfterNs) - BigInt(living.monotonicNs) <= S);
});

test('a daemon that is gone before the stop is acknowledged refuses the stop', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  await r.step('stop-old', 'action');
  const stop = r.announce();
  const before = r.records.length;
  r.state.onRecord = ({ kind }) => { if (kind === 'registry-stop') r.state.alive = false; };
  await assert.rejects(r.service.handle('recordStop', stop, sender(FIRST)), refusal);
  assert.deepEqual(r.kinds().slice(before), ['sample', 'excerpt', 'registry-stop', 'sample', 'excerpt']);
});

test('an interrupted transaction without a sealed checkpoint cannot be opened again', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  await r.step('publish-release', 'observed');
  await assert.rejects(r.service.handle('checkpoint', { point: 'R1', headFingerprint: '5'.repeat(64) }, sender(FIRST)), refusal);
  await r.service.closeSession();
  await assert.rejects(r.service.openSession(credential(SECOND)), refusal);
  await assert.rejects(r.service.openSession(credential(SECOND, 'none', ROLLBACK)), refusal);
});

test('the next planned transaction opens only after the previous one is committed', async () => {
  const r = await rig();
  await r.service.openSession(credential(FIRST));
  await assert.rejects(r.service.openSession(credential(SECOND, 'none', ROLLBACK)), refusal);
  await r.step('committed', 'observed');
  await r.service.closeSession();
  await assert.rejects(r.service.openSession(credential(SECOND)), refusal);
  await assert.rejects(r.service.openSession(credential(SECOND, 'R1', ROLLBACK)), refusal);
  await r.service.openSession(credential(SECOND, 'none', ROLLBACK));
});
