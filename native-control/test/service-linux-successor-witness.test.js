import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { WebSocket } from 'ws';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  createLinuxInstallPeerClient,
  readLinuxInstallSocketEvidence,
} from '../src/service-linux-install-witness.js';
import {
  createLinuxSuccessorWitness,
  LINUX_SUCCESSOR_WITNESS_REFUSED,
} from '../src/service-linux-successor-witness.js';
import {
  createLinuxSuccessorPeerClient,
  LINUX_SUCCESSOR_PEER_LIMITS,
} from '../test-fixtures/service-linux-successor-peer.mjs';
import {
  LINUX_SUCCESSOR_EVIDENCE_PROFILE,
  linuxSuccessorEvidenceDigest,
} from '../../scripts/linux-successor-evidence.mjs';

const eligible = process.platform === 'linux' && typeof process.getuid === 'function' &&
  process.getuid() > 0 && process.geteuid() === process.getuid();
const controlled = { skip: !eligible };
const refusal = { code: LINUX_SUCCESSOR_WITNESS_REFUSED, message: LINUX_SUCCESSOR_WITNESS_REFUSED };
const hash = (character) => character.repeat(64);
const plan = [
  { serviceGeneration: 2, operation: 'update', transactionId: 'successor-2', transactionNonce: '2'.repeat(32) },
  { serviceGeneration: 3, operation: 'rollback', transactionId: 'successor-3', transactionNonce: '3'.repeat(32) },
  { serviceGeneration: 4, operation: 'uninstall', transactionId: 'successor-4', transactionNonce: '4'.repeat(32) },
];

async function fixture(t) {
  const originalClock = process.hrtime.bigint;
  const realClock = originalClock.bind(process.hrtime);
  let offsetNs = 0n;
  process.hrtime.bigint = () => realClock() + offsetNs;
  t.after(() => { process.hrtime.bigint = originalClock; });

  const directory = await mkdtemp(join(tmpdir(), 'gjc-successor-witness-'));
  await chmod(directory, 0o700);
  const ipcPath = join(directory, 'peer.sock');
  const keys = { ipcKey: randomBytes(32), transitionKey: randomBytes(32), observerKey: randomBytes(32) };
  const hostId = 'successor-witness-test';
  const hostToken = randomBytes(32).toString('base64url');
  const machineId = (await readFile('/etc/machine-id', 'utf8')).trim();
  const bootId = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
  const script = `
    import { createInterface } from 'node:readline';
    import { startLinuxSuccessorPeer } from ${JSON.stringify(new URL('../test-fixtures/service-linux-successor-peer.mjs', import.meta.url).href)};
    const real = process.hrtime.bigint.bind(process.hrtime);
    let offset = 0n;
    process.hrtime.bigint = () => real() + offset;
    const say = (kind, value) => process.stdout.write(kind + ' ' + JSON.stringify(value) + '\\n');
    let peer = null;
    for await (const line of createInterface({ input: process.stdin })) {
      const input = JSON.parse(line);
      if (peer === null) {
        for (const name of ['ipcKey', 'transitionKey', 'observerKey']) input[name] = Buffer.from(input[name], 'hex');
        try {
          peer = await startLinuxSuccessorPeer(input);
          say('PEER_READY', { peerIdentity: peer.peerIdentity, address: peer.address, scope: peer.scope });
        } catch (error) { say('PEER_REFUSED', { code: error?.code ?? null }); }
      } else if (input.close) {
        let closed = true;
        try { await peer.close(); } catch { closed = false; }
        say('PEER_CLOSED', { closed });
      } else {
        offset += BigInt(input.advanceMs) * 1000000n;
        say('PEER_CLOCK', {});
      }
    }
  `;
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
  });
  const sockets = new Set();
  const waiting = [];
  let pending = '';
  let failed = false;
  child.stderr.resume();
  child.stdout.on('data', (chunk) => {
    pending += chunk;
    for (;;) {
      const end = pending.indexOf('\n');
      if (end < 0) break;
      const line = pending.slice(0, end);
      pending = pending.slice(end + 1);
      const match = /^(PEER_READY|PEER_REFUSED|PEER_CLOSED|PEER_CLOCK) (.*)$/.exec(line);
      if (match) waiting.shift()?.resolve({ kind: match[1], ...JSON.parse(match[2]) });
    }
  });
  child.once('exit', () => {
    failed = true;
    for (const item of waiting.splice(0)) item.reject(new Error('successor peer child exited'));
  });
  function command(value) {
    return new Promise((resolve, reject) => {
      if (failed) return reject(new Error('successor peer child exited'));
      const timer = setTimeout(() => reject(new Error('successor peer child command deadline')), 5000);
      waiting.push({ resolve: (result) => { clearTimeout(timer); resolve(result); }, reject });
      child.stdin.write(`${JSON.stringify(value)}\n`);
    });
  }
  t.after(async () => {
    for (const socket of sockets) socket.terminate();
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 5000);
        child.once('exit', () => { clearTimeout(timer); resolve(); });
        child.kill('SIGTERM');
      });
    }
    await rm(directory, { recursive: true });
  });
  const ready = await command({ hostId, hostToken, port: 0,
    ipcPath, machineId, bootId, transactions: plan,
    ...Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, key.toString('hex')])) });
  assert.equal(ready.kind, 'PEER_READY');
  const transition = createLinuxSuccessorPeerClient({ socketPath: ipcPath, channel: 'transition',
    key: keys.transitionKey, scope: ready.scope });
  const createObserverLink = (observer) => createTestObserverLink(observer,
    createLinuxSuccessorPeerClient({ socketPath: ipcPath, channel: 'observer',
      key: keys.observerKey, scope: ready.scope }));
  const firstInstall = createLinuxInstallPeerClient({ socketPath: ipcPath, key: keys.ipcKey });

  function daemon() {
    const socket = new WebSocket(`ws://127.0.0.1:${ready.address.port}`);
    sockets.add(socket);
    const connected = new Promise((resolve, reject) => {
      socket.once('error', reject);
      socket.once('open', () => {
        socket.send(JSON.stringify({ type: 'register', hostId, token: hostToken }));
        resolve();
      });
    });
    socket.on('error', () => {});
    socket.on('message', (raw) => {
      if (JSON.parse(raw.toString()).type === 'ping' && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: 'pong' }));
      }
    });
    return { socket, connected };
  }

  async function advance(ms) {
    offsetNs += BigInt(ms) * 1_000_000n;
    assert.equal((await command({ advanceMs: ms })).kind, 'PEER_CLOCK');
  }

  return { child, command, daemon, advance, transition, createObserverLink, firstInstall, ready,
    close() { for (const socket of sockets) socket.terminate(); } };
}

async function until(action, predicate) {
  const deadline = process.hrtime.bigint() + 5_000_000_000n;
  for (;;) {
    const value = await action();
    if (predicate(value)) return value;
    if (process.hrtime.bigint() >= deadline) assert.fail('controlled successor witness deadline');
    await delay(20);
  }
}

async function startFirst(f) {
  const operationId = randomBytes(32).toString('hex');
  await f.firstInstall.request('arm', operationId);
  const daemon = f.daemon();
  await daemon.connected;
  await until(() => f.firstInstall.request('observe', operationId), (evidence) => evidence.state === 'pong');
  return { daemon, operationId };
}

function testTree(real, trial) {
  const processFact = { pid: real.pid, parentPid: real.parentPid, startTime: real.startTime,
    executable: real.executable, owner: `uid:${real.uid}`, state: 'S', depth: 0 };
  const members = [{ pid: processFact.pid, parentPid: processFact.parentPid, startTime: processFact.startTime,
    executable: processFact.executable, owner: processFact.owner, depth: processFact.depth }];
  const memberFingerprint = canonicalJsonHash({ kind: 'linux-cgroup-members/v3', members });
  trial.cgroupMemberFingerprint = memberFingerprint;
  let sample = 0;
  return () => {
    const observed = { ...processFact, state: sample++ % 2 === 0 ? 'S' : 'R' };
    return {
      cgroup: { identity: real.cgroup.identity, processes: [observed], treeFingerprint: trial.cgroupTreeFingerprint, processCount: 1 },
      tree: { processes: [observed], treeFingerprint: trial.treeFingerprint, processCount: 1 },
    };
  };
}

function makeTrial(real, ready, index = 1) {
  const unitName = `gjc-remote-daemon@${ready.scope.serviceKey}.service`;
  return { unitName, bootId: ready.scope.bootId, boundaryMs: Date.now(), preStartCursor: '',
    invocationId: String(index).repeat(32), mainPid: real.pid, mainStartTime: real.startTime,
    executable: real.executable, owner: `uid:${real.uid}`, cgroupPath: real.cgroup.path,
    cgroupIdentity: real.cgroup.identity, treeFingerprint: hash('a'), cgroupTreeFingerprint: hash('a'),
    cgroupMemberFingerprint: hash('b'), transactionFingerprint: hash('c'), resourceFingerprint: hash('d'),
    releaseFingerprint: hash('e'), daemonImage: real.image };
}

function fakeObserver(trial, running = true, { failAppend = false } = {}) {
  let head = '0'.repeat(64);
  let index = 0;
  let currentTrial = trial;
  let active = running;
  const persisted = [];
  const sampler = { pid: process.pid, startTicks: trial.mainStartTime };
  const unitControlGroup = () => currentTrial.cgroupPath.slice('/sys/fs/cgroup'.length) || '/';
  function manager() {
    const alive = active;
    return { ActiveState: alive ? 'active' : 'inactive', ControlGroup: alive ? unitControlGroup() : '',
      ExecMainCode: '0', ExecMainPID: alive ? String(currentTrial.mainPid) : '0',
      ExecMainStartTimestampMonotonic: alive ? '1' : '0', ExecMainStatus: '0',
      InvocationID: alive ? currentTrial.invocationId : '', LoadState: alive ? 'loaded' : 'not-found',
      MainPID: alive ? String(currentTrial.mainPid) : '0', NRestarts: '0', NeedDaemonReload: 'no',
      Restart: 'no', Result: 'success', SubState: alive ? 'running' : 'dead', UnitFileState: alive ? 'enabled' : '' };
  }
  function nextRecord(kind, previous, indexValue, clock) {
    return { schemaVersion: 1, profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE, index: indexValue, previous, kind,
      bootId: trial.bootId, sampler, monotonicNs: String(clock), boottimeNs: String(clock + 1000n),
      monotonicAfterNs: String(clock) };
  }
  return {
    persisted,
    setTrial(value) { currentTrial = value; active = true; },
    setStopped() { active = false; },
    async sampleFence() {
      const clock = process.hrtime.bigint();
      const sample = { ...nextRecord('sample', head, index++, clock), manager: manager(), managerLogLevel: 'info',
        unitLogLevelMax: '-1', process: active ? { pid: currentTrial.mainPid, startTicks: currentTrial.mainStartTime } : null,
        cgroupExists: active, objects: { dropin: null, enablementLink: null, template: null } };
      head = linuxSuccessorEvidenceDigest(sample);
      const cursor = `s=${'a'.repeat(32)};i=1;b=${trial.bootId.replaceAll('-', '')};m=0;t=0;x=0`;
      const excerpt = { ...nextRecord('excerpt', head, index++, clock), fromCursor: cursor, toCursor: cursor,
        range: { seqnumId: 'a'.repeat(32), firstSeqnum: '2', lastSeqnum: '1', count: 0, lossNotices: 0 }, records: [] };
      head = linuxSuccessorEvidenceDigest(excerpt);
      return Object.freeze({ sample: Object.freeze(sample), excerpt: Object.freeze(excerpt), headSha256: head });
    },
    appendRegistryExchange(kind, request, response) {
      if (failAppend) throw new Error('durable append refused');
      const clock = process.hrtime.bigint();
      const record = { ...nextRecord(kind, head, index++, clock), request, response };
      persisted.push(record);
      head = linuxSuccessorEvidenceDigest(record);
      return record;
    },
  };
}

function createTestObserverLink(observer, observerClient) {
  let stop = null;
  const attempted = new Set();
  return Object.freeze({
    async recordStop(input) {
      assert.ok(Object.isFrozen(input));
      assert.ok(Object.isFrozen(input.request));
      assert.ok(Object.isFrozen(input.response));
      const { request, response, observerMac } = input;
      if (observerClient.verifyStop(request, response, observerMac) !== true) throw new Error('stop MAC refused');
      const record = observer.appendRegistryExchange('registry-stop', request, response);
      stop = { request, response, headSha256: linuxSuccessorEvidenceDigest(record) };
      return Object.freeze({ stopCommitment: response.stopCommitment, headSha256: stop.headSha256 });
    },
    async retire(input) {
      assert.ok(Object.isFrozen(input));
      assert.deepEqual(Object.keys(input), ['stopCommitment']);
      if (stop === null || input.stopCommitment !== stop.response.stopCommitment) throw new Error('stop link mismatch');
      if (attempted.has(input.stopCommitment)) {
        return Object.freeze({ pending: true, retryable: false, phase: 'acknowledgement-unknown',
          stopCommitment: input.stopCommitment });
      }
      const fence = await observer.sampleFence();
      const dispatch = BigInt(stop.response.stopExpectedAtNs);
      const exitedAtNs = String(dispatch + 5_000_000n);
      const quietUntilNs = String(BigInt(exitedAtNs) + 30_000_000_000n);
      if (process.hrtime.bigint() < BigInt(quietUntilNs)) {
        return Object.freeze({ pending: true, retryable: true, phase: 'waiting-for-quiet',
          stopCommitment: input.stopCommitment });
      }
      const envelope = observerClient.seal('retired', {
        trial: stop.request.trial, transaction: stop.request.transaction,
        stopCommitment: stop.response.stopCommitment, dispatchAtNs: stop.response.stopExpectedAtNs,
        exitedAtNs, quietUntilNs, maxSampleGapNs: '900000000', forced: false,
        evidenceSha256: fence.headSha256,
      });
      attempted.add(input.stopCommitment);
      try {
        const response = await observerClient.send(envelope);
        const record = observer.appendRegistryExchange('registry-retire', envelope.body, response);
        const { request: saved, response: reply, ...fields } = record;
        return Object.freeze({ stopCommitment: input.stopCommitment, request: saved, response: reply, envelope: fields,
          headSha256: linuxSuccessorEvidenceDigest(record) });
      } catch {
        return Object.freeze({ pending: true, retryable: false, phase: 'acknowledgement-unknown',
          stopCommitment: input.stopCommitment });
      }
    },
  });
}

async function witnessFixture(t, options = {}) {
  const f = await fixture(t);
  const initial = await startFirst(f);
  const real = await readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(), socket: null });
  const trial = makeTrial(real, f.ready);
  const captureTreeEvidence = testTree(real, trial);
  const observer = fakeObserver(trial, true, options);
  const observerLink = f.createObserverLink(observer);
  const observerSampler = Object.freeze({ sampleFence: observer.sampleFence.bind(observer) });
  let stopCalls = 0;
  let identifyCalls = 0;
  let stopExpectCalls = 0;
  let armCalls = 0;
  const daemonSocketTuples = [];
  const baseTransition = f.transition;
  const transition = Object.freeze({
    seal: baseTransition.seal,
    async send(envelope) {
      if (envelope.body.operation === 'stop-expect') stopExpectCalls += 1;
      return baseTransition.send(envelope);
    },
    async request(operation, fields) {
      if (operation === 'identify') identifyCalls += 1;
      if (operation === 'arm') armCalls += 1;
      return baseTransition.request(operation, fields);
    },
  });
  const captureSocketEvidence = options.captureSocketEvidence ?? readLinuxInstallSocketEvidence;
  const capture = async (input) => {
    daemonSocketTuples.push(input.socket);
    return captureSocketEvidence(input);
  };
  const witness = createLinuxSuccessorWitness({ transitionClient: transition, observerLink, observer: observerSampler,
    transactions: plan, binding: { unitName: trial.unitName, daemonUid: real.uid,
      peerIdentity: f.ready.peerIdentity }, captureTreeEvidence, captureSocketEvidence: capture });
  return { ...f, initial, real, trial, captureTreeEvidence, observer, witness,
    get stopCalls() { return stopCalls; }, get identifyCalls() { return identifyCalls; },
    get stopExpectCalls() { return stopExpectCalls; }, get armCalls() { return armCalls; }, daemonSocketTuples,
    async stop() {
      const result = await witness.stop({ trial, ordinal: 4, async invokeStop() {
        stopCalls += 1;
        assert.equal(observer.persisted.at(-1).kind, 'registry-stop', 'stop runs only after persistence');
        const closed = new Promise((resolve) => initial.daemon.socket.once('close', resolve));
        initial.daemon.socket.close(1000, 'test stop');
        await closed;
        await delay(250);
        observer.setStopped();
      } });
      return result;
    } };
}

function contractResume() {
  const bootId = '00000000-0000-4000-8000-000000000001';
  const serviceKey = serviceKeyForTarget({ component: 'daemon', hostId: 'successor-witness-contract-test' });
  const scope = { guest: 'gjc-issue240-successor', machineId: hash('1').slice(0, 32), bootId, serviceKey,
    registryInvocation: hash('2') };
  const request = { schemaVersion: 1, operation: 'stop-expect', scope, trial: 1, transaction: plan[0],
    socket: { localAddress: '127.0.0.1', localPort: 31001, remoteAddress: '127.0.0.1', remotePort: 31002,
      inode: '42', fds: [7] }, ordinal: 4, challenge: hash('a') };
  const stopCommitment = canonicalJsonHash({ scope: request.scope, trial: request.trial,
    transaction: request.transaction, socket: request.socket, ordinal: request.ordinal, challenge: request.challenge });
  return { currentTrial: 1, stop: { request,
    response: { stopExpectedAtNs: '20000000000', stopCommitment } } };
}

function contractBinding() {
  const bootId = '00000000-0000-4000-8000-000000000001';
  const serviceKey = serviceKeyForTarget({ component: 'daemon', hostId: 'successor-witness-contract-test' });
  return { unitName: `gjc-remote-daemon@${serviceKey}.service`, daemonUid: 1000,
    peerIdentity: { pid: 123, parentPid: 1, startTime: '10', uid: 1000, gid: 1000, groups: [1000],
      executable: '/usr/bin/gjc-peer', image: { device: '1', inode: '2', size: '3', mode: 0o100755,
        uid: 1000, gid: 1000, sha256: hash('3') }, bootId: `linux:${bootId}`,
      netns: { device: '1', inode: '4' }, cgroup: { path: '/sys/fs/cgroup/gjc-peer',
        identity: { device: '1', inode: '5' } }, socket: null, observedAtNs: '10', collectorUid: 1000 } };
}

function contractAck(resume) {
  const stop = resume.stop;
  const request = { schemaVersion: 1, operation: 'retired', scope: stop.request.scope, trial: resume.currentTrial,
      transaction: stop.request.transaction, stopCommitment: stop.response.stopCommitment,
      dispatchAtNs: stop.response.stopExpectedAtNs, exitedAtNs: '20005000000', quietUntilNs: '50005000000',
      maxSampleGapNs: '900000000', forced: false, evidenceSha256: hash('e'), challenge: hash('f') };
  const response = { retirementCommitment: canonicalJsonHash({ statement: request, closedAtNs: '20010000000' }),
    closedAtNs: '20010000000' };
  const envelope = { schemaVersion: 1, profile: LINUX_SUCCESSOR_EVIDENCE_PROFILE, kind: 'registry-retire',
    previous: request.evidenceSha256, index: 200, bootId: request.scope.bootId, sampler: { pid: 777, startTicks: '9999' },
    monotonicNs: '85000000000', boottimeNs: '85000000000', monotonicAfterNs: '85000000000' };
  return { stopCommitment: stop.response.stopCommitment, request, response, envelope,
    headSha256: linuxSuccessorEvidenceDigest({ ...envelope, request, response }) };
}

function resumedContract({ resume = contractResume(), retireResult, observerLink: suppliedLink } = {}) {
  let retireCalls = 0;
  let recordStopCalls = 0;
  const retireInputs = [];
  const transitionCalls = [];
  const observerLink = suppliedLink ?? Object.freeze({
    recordStop() { recordStopCalls += 1; throw new Error('R2 must not re-record stop'); },
    async retire(input) {
      retireCalls += 1;
      retireInputs.push(input);
      return typeof retireResult === 'function' ? retireResult(retireCalls, resume) :
        (retireResult ?? contractAck(resume));
    },
  });
  const transitionClient = Object.freeze({
    seal() { throw new Error('R2 must not reannounce stop'); },
    send() { throw new Error('R2 must not send stop-expect'); },
    async request(operation, fields) {
      transitionCalls.push({ operation, fields });
      if (operation !== 'arm') throw new Error('unexpected transition request');
      return { armedAtNs: '100000000000' };
    },
  });
  const observer = Object.freeze({ sampleFence() { throw new Error('R2 retirement proof belongs to observerLink'); } });
  const witness = createLinuxSuccessorWitness({ transitionClient, observerLink, observer, transactions: plan,
    binding: contractBinding(), captureTreeEvidence() { throw new Error('not used in R2 contract'); }, resume });
  return { witness, retireInputs, transitionCalls, get retireCalls() { return retireCalls; },
    get recordStopCalls() { return recordStopCalls; } };
}

test('a later transaction begins at the epoch it stops, never by resuming one', async () => {
  const binding = contractBinding();
  const calls = [];
  const create = (extra) => createLinuxSuccessorWitness({ transactions: plan, binding,
    transitionClient: Object.freeze({ seal() { throw new Error('unused'); }, send() { throw new Error('unused'); },
      async request(operation, fields) { calls.push({ operation, fields }); throw new Error('identified'); } }),
    observerLink: Object.freeze({ recordStop() {}, retire() {} }), observer: Object.freeze({ sampleFence() {} }),
    captureTreeEvidence() {}, ...extra });
  const trial = { unitName: binding.unitName, bootId: binding.peerIdentity.bootId.slice('linux:'.length), boundaryMs: 1,
    preStartCursor: null, invocationId: hash('1').slice(0, 32), mainPid: 456, mainStartTime: '20', executable: '/usr/bin/gjc-daemon',
    owner: 'uid:1000', cgroupPath: '/sys/fs/cgroup/gjc-daemon', cgroupIdentity: { device: '1', inode: '6' },
    treeFingerprint: hash('1'), cgroupTreeFingerprint: hash('1'), cgroupMemberFingerprint: hash('2'),
    transactionFingerprint: hash('3'), resourceFingerprint: hash('4'), releaseFingerprint: hash('5'),
    daemonImage: binding.peerIdentity.image };
  const stop = { trial, ordinal: 4, invokeStop() { throw new Error('unused'); } };
  await assert.rejects(create({ trial: 2 }).stop(stop), refusal);
  await assert.rejects(create({}).stop(stop), refusal);
  assert.deepEqual(calls, [2, 1].map((value) => ({ operation: 'identify', fields: { trial: value } })));
  for (const value of [0, plan.length + 1, 1.5, '2', null]) assert.throws(() => create({ trial: value }), refusal);
  assert.throws(() => create({ trial: 2, resume: contractResume() }), refusal);
});

test('R2 resume delegates a verified stop to the observer link without re-announcing it', async (t) => {
  const realClock = process.hrtime.bigint;
  process.hrtime.bigint = () => 100_000_000_000n;
  t.after(() => { process.hrtime.bigint = realClock; });
  const f = resumedContract();
  const retired = await f.witness.retire();
  assert.equal(retired.retirementCommitment, contractAck(contractResume()).response.retirementCommitment);
  assert.deepEqual(f.retireInputs, [{ stopCommitment: contractResume().stop.response.stopCommitment }]);
  assert.equal(f.recordStopCalls, 0);
  const armed = await f.witness.arm();
  assert.deepEqual(armed, { trial: 2, armedAtNs: '100000000000' });
  assert.deepEqual(f.transitionCalls.map(({ operation }) => operation), ['arm']);
});

test('R2 refuses the removed caller-supplied retirement proof and only retries a waiting observer link', async (t) => {
  const realClock = process.hrtime.bigint;
  process.hrtime.bigint = () => 100_000_000_000n;
  t.after(() => { process.hrtime.bigint = realClock; });
  const rejected = resumedContract();
  await assert.rejects(rejected.witness.retire({ exitedAtNs: '20005000000', maxSampleGapNs: '900000000', forced: false }), refusal);
  assert.equal(rejected.retireCalls, 0);

  const waiting = resumedContract({ retireResult(call, resume) {
    return call === 1 ? { pending: true, retryable: true, phase: 'waiting-for-quiet',
      stopCommitment: resume.stop.response.stopCommitment } : contractAck(resume);
  } });
  assert.deepEqual(await waiting.witness.retire(), { pending: true, retryable: true, phase: 'waiting-for-quiet' });
  const retired = await waiting.witness.retire();
  assert.equal(retired.retirementCommitment, contractAck(contractResume()).response.retirementCommitment);
  assert.equal(waiting.retireCalls, 2);
  assert.deepEqual((await waiting.witness.arm()).trial, 2);

  const terminal = resumedContract({ retireResult(call, resume) {
    return { pending: true, retryable: false, phase: 'acknowledgement-unknown',
      stopCommitment: resume.stop.response.stopCommitment };
  } });
  assert.deepEqual(await terminal.witness.retire(),
    { pending: true, retryable: false, phase: 'acknowledgement-unknown' });
  await assert.rejects(terminal.witness.arm(), refusal);
  await assert.rejects(terminal.witness.retire(), refusal);
  assert.equal(terminal.retireCalls, 1);
});

test('R2 accepts only a current-trial-bound external original stop exchange', (t) => {
  const realClock = process.hrtime.bigint;
  process.hrtime.bigint = () => 100_000_000_000n;
  t.after(() => { process.hrtime.bigint = realClock; });
  const mismatchedTrial = contractResume();
  mismatchedTrial.currentTrial = 2;
  assert.throws(() => resumedContract({ resume: mismatchedTrial }), refusal);
  const mismatchedRequestTrial = contractResume();
  mismatchedRequestTrial.stop.request.trial = 2;
  assert.throws(() => resumedContract({ resume: mismatchedRequestTrial }), refusal);
  const mismatchedTransaction = contractResume();
  mismatchedTransaction.stop.request.transaction = { ...plan[1] };
  assert.throws(() => resumedContract({ resume: mismatchedTransaction }), refusal);
  const unboundResponse = contractResume();
  unboundResponse.stop.response.stopCommitment = 'not-a-commitment';
  assert.throws(() => resumedContract({ resume: unboundResponse }), refusal);
  assert.throws(() => resumedContract({ observerLink: { recordStop() {}, retire() {} } }), refusal);
});

test('R2 retirement ACK binds scope, trial, transaction, commitment and distinct chain heads before arm', async (t) => {
  const realClock = process.hrtime.bigint;
  process.hrtime.bigint = () => 100_000_000_000n;
  t.after(() => { process.hrtime.bigint = realClock; });
  const invalid = [
    ['trial', (ack) => ({ ...ack, request: { ...ack.request, trial: 2 } })],
    ['transaction', (ack) => ({ ...ack, request: { ...ack.request,
      transaction: { ...ack.request.transaction, transactionId: 'other-transaction' } } })],
    ['scope', (ack) => ({ ...ack, request: { ...ack.request,
      scope: { ...ack.request.scope, registryInvocation: hash('9') } } })],
    ['ack stop commitment', (ack) => ({ ...ack, stopCommitment: hash('9') })],
    ['request stop commitment', (ack) => ({ ...ack, request: { ...ack.request, stopCommitment: hash('9') } })],
    ['dispatch', (ack) => ({ ...ack, request: { ...ack.request, dispatchAtNs: '20000000001' } })],
    ['evidence digest', (ack) => ({ ...ack, request: { ...ack.request, evidenceSha256: 'bad' } })],
    ['same predecessor and result head', (ack) => ({ ...ack, headSha256: ack.request.evidenceSha256 })],
    ['unrelated durable head', (ack) => ({ ...ack, headSha256: hash('d') })],
    ['forced proof', (ack) => ({ ...ack, request: { ...ack.request, forced: true } })],
    ['late exit', (ack) => ({ ...ack, request: { ...ack.request, exitedAtNs: '55000000001' } })],
    ['short quiet period', (ack) => ({ ...ack, request: { ...ack.request, quietUntilNs: '50004999999' } })],
    ['clock read width exceeds 10000ns', (ack) => {
      const envelope = { ...ack.envelope,
        monotonicAfterNs: String(BigInt(ack.envelope.monotonicNs) + 10_001n) };
      return { ...ack, envelope,
        headSha256: linuxSuccessorEvidenceDigest({ ...envelope, request: ack.request, response: ack.response }) };
    }],
    ['replayed challenge', (ack, resume) => ({ ...ack, request: { ...ack.request,
      challenge: resume.stop.request.challenge } })],
    ['retirement commitment', (ack) => ({ ...ack, response: { ...ack.response, retirementCommitment: 'bad' } })],
    ['invalid close tick', (ack) => ({ ...ack, response: { ...ack.response, closedAtNs: '19999999999' } })],
  ];
  for (const [label, change] of invalid) {
    await t.test(label, async () => {
      const resume = contractResume();
      const f = resumedContract({ resume, retireResult: () => change(contractAck(resume), resume) });
      await assert.rejects(f.witness.retire(), refusal);
      await assert.rejects(f.witness.arm(), refusal);
      assert.equal(f.transitionCalls.length, 0);
    });
  }
});

// Controlled nonroot loopback peer and same-UID proc reader only. No systemd,
// guest, service command or installation mutation is invoked in these tests.
test('identify, reverse socket attribution, durable stop record, retirement, arm and PONG evidence are ordered', controlled, async (t) => {
  assert.deepEqual(LINUX_SUCCESSOR_PEER_LIMITS, { trials: 3, stopNs: 35_000_000_000n,
    quietNs: 30_000_000_000n, sampleGapNs: 1_000_000_000n });
  const f = await witnessFixture(t);
  const stop = await f.stop();
  assert.equal(f.stopCalls, 1);
  assert.equal(f.identifyCalls, 1);
  assert.equal(f.stopExpectCalls, 1);
  assert.equal(f.observer.persisted.length, 1);
  assert.equal(f.observer.persisted[0].kind, 'registry-stop');
  assert.equal(f.observer.persisted[0].request.operation, 'stop-expect');
  assert.equal(f.observer.persisted[0].response.stopCommitment, stop.stopCommitment);
  assert.deepEqual(Object.keys(f.observer.persisted[0].response).sort(), ['stopCommitment', 'stopExpectedAtNs']);
  assert.equal(Object.hasOwn(f.observer.persisted[0], 'observerMac'), false);
  const stopHead = linuxSuccessorEvidenceDigest(f.observer.persisted[0]);
  const registrySocket = f.observer.persisted[0].request.socket;
  assert.deepEqual(f.daemonSocketTuples[0], { localAddress: registrySocket.remoteAddress,
    localPort: registrySocket.remotePort, remoteAddress: registrySocket.localAddress,
    remotePort: registrySocket.localPort });

  await f.advance(66_000);
  const retirement = await f.witness.retire();
  assert.match(retirement.retirementCommitment, /^[0-9a-f]{64}$/);
  assert.equal(f.observer.persisted.at(-1).kind, 'registry-retire');
  assert.equal(f.observer.persisted.at(-1).request.operation, 'retired');
  assert.equal(f.observer.persisted.at(-1).request.stopCommitment, stop.stopCommitment);
  assert.equal(f.observer.persisted.at(-1).response.retirementCommitment, retirement.retirementCommitment);
  assert.equal(f.observer.persisted.at(-1).request.evidenceSha256, f.observer.persisted.at(-1).previous);
  assert.equal(retirement.headSha256, linuxSuccessorEvidenceDigest(f.observer.persisted.at(-1)));
  assert.notEqual(f.observer.persisted.at(-1).request.evidenceSha256, stopHead);
  assert.notEqual(retirement.headSha256, f.observer.persisted.at(-1).request.evidenceSha256);

  const armed = await f.witness.arm();
  assert.equal(armed.trial, 2);
  const trial2 = makeTrial(f.real, f.ready, 2);
  trial2.cgroupMemberFingerprint = f.trial.cgroupMemberFingerprint;
  f.observer.setTrial(trial2);
  const second = f.daemon();
  await second.connected;
  const application = await until(() => f.witness.observe(trial2), (value) => value !== null);
  assert.match(application.applicationEvidenceFingerprint, /^[0-9a-f]{64}$/);
  const receipt = f.witness.receipt();
  assert.equal(receipt.trial, 2);
  const events = Object.values(receipt.events).map(BigInt);
  assert.equal(events.length, 4);
  assert.ok(events.every((value, index) => index === 0 || value > events[index - 1]));
  assert.deepEqual(Object.keys(receipt.daemonSocket).sort(),
    ['fds', 'inode', 'localAddress', 'localPort', 'remoteAddress', 'remotePort'].sort());
  assert.deepEqual(Object.keys(receipt.peerSocket).sort(),
    ['fds', 'inode', 'localAddress', 'localPort', 'remoteAddress', 'remotePort'].sort());
  assert.deepEqual({ localAddress: receipt.daemonSocket.localAddress, localPort: receipt.daemonSocket.localPort,
    remoteAddress: receipt.daemonSocket.remoteAddress, remotePort: receipt.daemonSocket.remotePort },
  { localAddress: receipt.peerSocket.remoteAddress, localPort: receipt.peerSocket.remotePort,
    remoteAddress: receipt.peerSocket.localAddress, remotePort: receipt.peerSocket.localPort });
  assert.equal(receipt.daemonSocket.localPort, receipt.peerSocket.remotePort);
  assert.equal(receipt.daemonSocket.remotePort, receipt.peerSocket.localPort);
  assert.notEqual(receipt.daemonSocket.inode, receipt.peerSocket.inode);
  assert.equal(receipt.treeFingerprint, trial2.treeFingerprint);
  assert.equal(receipt.cgroupTreeFingerprint, trial2.cgroupTreeFingerprint);
  assert.equal(receipt.cgroupMemberFingerprint, trial2.cgroupMemberFingerprint);
  assert.equal(receipt.daemon.pid, trial2.mainPid);
  assert.equal(receipt.daemon.startTime, trial2.mainStartTime);
  assert.deepEqual(receipt.daemon.image, trial2.daemonImage);
  assert.equal(receipt.peer.pid, f.ready.peerIdentity.pid);
  assert.equal(receipt.peer.startTime, f.ready.peerIdentity.startTime);
  assert.deepEqual(receipt.peer.image, f.ready.peerIdentity.image);
});

test('socket mismatch and failed observer persistence deny stop without a second attempt', controlled, async (t) => {
  const f = await witnessFixture(t, { captureSocketEvidence: async (input) => {
    const evidence = await readLinuxInstallSocketEvidence(input);
    return { ...evidence, socket: { ...evidence.socket, remotePort: evidence.socket.remotePort + 1 } };
  } });
  let invoked = false;
  await assert.rejects(f.witness.stop({ trial: f.trial, ordinal: 4, invokeStop() { invoked = true; } }), refusal);
  assert.equal(invoked, false);
  assert.equal(f.stopExpectCalls, 0);
  await assert.rejects(f.witness.stop({ trial: f.trial, ordinal: 4, invokeStop() { invoked = true; } }), refusal);
  assert.equal(f.identifyCalls, 1);
  assert.equal(invoked, false);
});

test('arm is refused before the observer has authenticated and persisted retirement', controlled, async (t) => {
  const f = await witnessFixture(t);
  await assert.rejects(f.witness.arm(), refusal);
  assert.equal(f.armCalls, 0);
  assert.equal(f.observer.persisted.length, 0);
});

test('observer append failure after stop-expect never reaches the stop callback and latches the witness', controlled, async (t) => {
  const f = await witnessFixture(t, { failAppend: true });
  let invoked = false;
  await assert.rejects(f.witness.stop({ trial: f.trial, ordinal: 4, invokeStop() { invoked = true; } }), refusal);
  assert.equal(f.stopExpectCalls, 1);
  assert.equal(f.identifyCalls, 1);
  assert.equal(invoked, false);
  assert.equal(f.observer.persisted.length, 0);
  await assert.rejects(f.witness.stop({ trial: f.trial, ordinal: 4, invokeStop() { invoked = true; } }), refusal);
  assert.equal(f.stopExpectCalls, 1);
  assert.equal(f.identifyCalls, 1);
  assert.equal(invoked, false);
});
