import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, lstat, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { WebSocket } from 'ws';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  createLinuxInstallPeerAuthenticator, createLinuxInstallPeerClient, createLinuxInstallWitness,
  LINUX_INSTALL_WITNESS_LIMITS, readLinuxInstallSocketEvidence,
} from '../src/service-linux-install-witness.js';
import {
  createLinuxSuccessorPeerClient, LINUX_SUCCESSOR_ACTIVATED_PATHS,
  LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT, LINUX_SUCCESSOR_GUEST, LINUX_SUCCESSOR_PEER_LIMITS,
} from '../test-fixtures/service-linux-successor-peer.mjs';

// Controlled NONROOT loopback fixture only. The registry, WebSocket frames,
// kernel socket identities and Unix IPC are real. The "daemon" is a local
// client that does not exit, and every retirement acknowledgement is test
// input: nothing here is guest, systemd, process-exit or installed-service
// evidence. Deadlines are reached by advancing only the peer child's
// monotonic clock. Each deadline test moves one condition at a time.
const eligible = process.platform === 'linux' && typeof process.getuid === 'function' &&
  process.getuid() > 0 && process.geteuid() === process.getuid();
const controlled = { skip: !eligible };
const hostId = 'successor-fixture';
const hash = (character) => character.repeat(64);
const refusal = { code: 'SERVICE_LINUX_SUCCESSOR_PEER_REFUSED', message: 'SERVICE_LINUX_SUCCESSOR_PEER_REFUSED' };
const g1Refusal = { code: 'SERVICE_LINUX_INSTALL_WITNESS_REFUSED' };
const { stopNs, quietNs, sampleGapNs } = LINUX_SUCCESSOR_PEER_LIMITS;
const plan = (...operations) => operations.map((operation, index) => ({ serviceGeneration: index + 2, operation,
  transactionId: `successor-${index + 2}`, transactionNonce: String(index + 2).repeat(32) }));

async function fixture(t, { transactions = plan('update', 'rollback', 'uninstall'), change = (input) => input } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'gjc-successor-peer-'));
  await chmod(directory, 0o700);
  const ipcPath = join(directory, 'peer.sock');
  const keys = { ipcKey: randomBytes(32), transitionKey: randomBytes(32), observerKey: randomBytes(32) };
  const hostToken = randomBytes(32).toString('base64url');
  const machineId = (await readFile('/etc/machine-id', 'utf8')).trim();
  const bootId = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
  // Fresh nonroot actor without the runner's descriptors. Credentials travel
  // on private stdin. Later lines advance this child's monotonic clock or
  // close the peer; a refused start is reported by code, never by a timeout.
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
        for (const name of ['ipcKey', 'transitionKey', 'observerKey']) {
          if (typeof input[name] === 'string') input[name] = Buffer.from(input[name], 'hex');
        }
        try {
          peer = await startLinuxSuccessorPeer(input);
          say('PEER_READY', { peerIdentity: peer.peerIdentity, address: peer.address, scope: peer.scope });
        } catch (error) { say('PEER_REFUSED', { code: error?.code ?? null }); }
      } else if (input.close) {
        let closed = true;
        try { await peer.close(); await peer.close(); } catch { closed = false; }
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
  t.after(async () => {
    for (const socket of sockets) socket.terminate();
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('own peer child did not exit')), 5000);
        child.once('exit', () => { clearTimeout(timer); resolve(); });
        child.kill('SIGTERM');
      });
    }
    await rm(directory, { recursive: true });
  });
  child.stderr.resume();
  const waiting = [];
  let pending = '';
  let failed = false;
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
  child.once('exit', () => { failed = true; for (const { reject } of waiting.splice(0)) reject(new Error('peer exited')); });
  function command(value) {
    return new Promise((resolve, reject) => {
      if (failed) return reject(new Error('peer exited'));
      const timer = setTimeout(() => reject(new Error('peer command deadline')), 5000);
      waiting.push({ resolve: (result) => { clearTimeout(timer); resolve(result); },
        reject: (error) => { clearTimeout(timer); reject(error); } });
      child.stdin.write(`${JSON.stringify(value)}\n`);
    });
  }
  const peer = await command(change({ hostId, hostToken, port: 0, ipcPath, machineId, bootId, transactions,
    ...Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, key.toString('hex')])) }));
  if (peer.kind !== 'PEER_READY') return { refused: peer, ipcPath };
  const client = (channel, key, scope = peer.scope) => createLinuxSuccessorPeerClient({ socketPath: ipcPath, channel, key, scope });
  function daemon({ answer = true, token = hostToken, register = true } = {}) {
    const socket = new WebSocket(`ws://127.0.0.1:${peer.address.port}`);
    sockets.add(socket);
    const frame = () => socket.send(JSON.stringify({ type: 'register', hostId, token }));
    const ready = new Promise((resolve, reject) => {
      socket.once('error', reject);
      socket.once('open', () => { if (register) frame(); resolve(); });
    });
    socket.on('error', () => {});
    // The registry sends one application PING per heartbeat deadline. A
    // silent daemon therefore owes that PING's answer when it starts answering.
    let answering = answer;
    let owed = false;
    const pong = () => socket.send(JSON.stringify({ type: 'pong' }));
    socket.on('message', (raw) => {
      if (JSON.parse(raw.toString()).type !== 'ping') return;
      if (answering) pong(); else owed = true;
    });
    return { socket, ready, register: frame, answer() { answering = true; if (owed) pong(); owed = false; } };
  }
  return { peer, keys, hostToken, ipcPath, transactions, client, daemon,
    advance: (advanceMs) => command({ advanceMs }), close: () => command({ close: true }),
    g1: createLinuxInstallPeerClient({ socketPath: ipcPath, key: keys.ipcKey }),
    transition: client('transition', keys.transitionKey), observer: client('observer', keys.observerKey) };
}

async function until(action, predicate) {
  const deadline = process.hrtime.bigint() + 5_000_000_000n;
  for (;;) {
    const value = await action();
    if (predicate(value)) return value;
    if (process.hrtime.bigint() >= deadline) assert.fail('controlled fixture deadline');
    await delay(20);
  }
}

// What the real daemon does on SIGTERM: a normal close frame. Then let the
// registry side observe its own transport close.
async function closeNormally(socket, code = 1000) {
  const closed = new Promise((resolve) => socket.once('close', resolve));
  if (code === null) socket.terminate(); else socket.close(code, 'daemon shutting down');
  await closed;
  await delay(250);
}

async function installed(f) {
  const operationId = randomBytes(32).toString('hex');
  assert.equal((await f.g1.request('arm', operationId)).state, 'armed');
  const process = f.daemon();
  await process.ready;
  const evidence = await until(() => f.g1.request('observe', operationId), (value) => value.state === 'pong');
  return { operationId, process, evidence };
}
const stopFields = (trial, transaction, evidence) => ({ trial, transaction, socket: evidence.peer.socket, ordinal: 4 });
// By default every observer statement is consistent with a prompt, quiet stop.
function retirementFields(trial, transaction, expected, change = {}) {
  const dispatch = BigInt(expected.stopExpectedAtNs);
  const exited = dispatch + 5_000_000n;
  return { trial, transaction, stopCommitment: expected.stopCommitment, dispatchAtNs: String(dispatch),
    exitedAtNs: String(exited), quietUntilNs: String(exited + quietNs),
    maxSampleGapNs: '900000000', forced: false, evidenceSha256: hash('e'), ...change };
}
async function announced(f, trial, transaction, running) {
  const expected = await f.transition.request('stop-expect', stopFields(trial, transaction, running.evidence));
  await closeNormally(running.process.socket);
  return expected;
}
// Announce, close normally, then retire after the peer's clock passed the quiet interval.
async function stopped(f, trial, transaction, running) {
  const expected = await announced(f, trial, transaction, running);
  await f.advance(31_000);
  const retired = await f.observer.request('retired', retirementFields(trial, transaction, expected));
  return { expected, ...retired };
}
async function started(f, trial, transaction, retirementCommitment) {
  await f.transition.request('arm', { trial, transaction, retirementCommitment });
  const process = f.daemon();
  await process.ready;
  const evidence = await until(() => f.transition.request('observe', { trial, transaction }), (value) => value.state === 'pong');
  return { process, evidence };
}
function chronology(evidence) {
  const times = [evidence.armedAtNs, ...['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs']
    .map((name) => evidence.events[name])].map(BigInt);
  assert.ok(times.every((time, index) => index === 0 || time > times[index - 1]));
}
// A latched registry refuses every channel, including with valid keys.
async function latched(f, running) {
  await assert.rejects(f.g1.request('observe', running.operationId), g1Refusal);
  await assert.rejects(f.g1.request('arm', hash('9')), g1Refusal);
  await assert.rejects(f.transition.request('stop-expect', stopFields(1, f.transactions[0], running.evidence)), refusal);
}

test('one registry admits exactly three real registrations with application PONG, each after an acknowledged retirement', controlled, async (t) => {
  const f = await fixture(t);
  const [update, rollback, uninstall] = f.transactions;
  assert.deepEqual(Object.keys(f.peer.scope), ['guest', 'machineId', 'bootId', 'serviceKey', 'registryInvocation']);
  assert.equal(f.peer.scope.guest, LINUX_SUCCESSOR_GUEST);
  assert.equal(f.peer.scope.serviceKey, serviceKeyForTarget({ component: 'daemon', hostId }));

  // G1 keeps the unchanged first-install request, response and generation.
  const first = await installed(f);
  assert.equal(first.evidence.socketGeneration, 1);
  assert.equal(first.evidence.operationId, first.operationId);
  assert.deepEqual(Object.keys(first.evidence).sort(), ['armedAtNs', 'events', 'operationId', 'peer', 'schemaVersion',
    'snapshotAtNs', 'socketGeneration', 'state'].sort());
  chronology(first.evidence);
  await assert.rejects(f.g1.request('arm', first.operationId), g1Refusal);

  const one = await stopped(f, 1, update, first);
  const second = await started(f, 2, update, one.retirementCommitment);
  const two = await stopped(f, 2, rollback, second);
  const third = await started(f, 3, rollback, two.retirementCommitment);
  for (const [trial, { evidence }] of [[2, second], [3, third]]) {
    assert.equal(evidence.trial, trial);
    assert.equal(evidence.socketGeneration, trial);
    chronology(evidence);
    assert.equal(evidence.peer.pid, first.evidence.peer.pid);
    assert.equal(evidence.peer.startTime, first.evidence.peer.startTime);
  }
  // Same listener and registry process, three distinct kernel sockets.
  const connections = [first, second, third].map(({ evidence }) => evidence.peer.socket);
  assert.equal(new Set(connections.map(({ localPort }) => localPort)).size, 1);
  assert.equal(connections[0].localPort, f.peer.address.port);
  assert.equal(new Set(connections.map(({ inode }) => inode)).size, 3);
  assert.equal(new Set(connections.map(({ remotePort }) => remotePort)).size, 3);
  assert.equal(new Set([one, two].map(({ expected }) => expected.stopCommitment)).size, 2);
  // The acknowledgement returns the close this registry itself observed.
  for (const { expected, closedAtNs } of [one, two]) assert.ok(BigInt(closedAtNs) > BigInt(expected.stopExpectedAtNs));

  const serialized = JSON.stringify([first, second, third].map(({ evidence }) => evidence));
  for (const secret of [f.hostToken, ...Object.values(f.keys).map((key) => key.toString('hex'))]) {
    assert.equal(serialized.includes(secret), false);
  }
  // Removal ends the plan: no fourth epoch, even with a valid retirement.
  const three = await stopped(f, 3, uninstall, third);
  await assert.rejects(f.transition.request('arm', { trial: 4, transaction: uninstall,
    retirementCommitment: three.retirementCommitment }), refusal);
  await assert.rejects(f.transition.request('arm', { trial: 3, transaction: uninstall,
    retirementCommitment: three.retirementCommitment }), refusal);
  // The owner's close removes only its own IPC socket and is repeatable.
  assert.deepEqual(await f.close(), { kind: 'PEER_CLOSED', closed: true });
  await assert.rejects(lstat(f.ipcPath), { code: 'ENOENT' });
});

test('the unchanged first-install witness completes against the successor registry for G1', controlled, async (t) => {
  const f = await fixture(t);
  const real = await readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(), socket: null });
  const unitName = `gjc-remote-daemon@${f.peer.scope.serviceKey}.service`;
  const daemonUid = real.uid === 65534 ? 65533 : 65534;
  const trial = { unitName, bootId: real.bootId, boundaryMs: Date.now(), preStartCursor: '', invocationId: '1'.repeat(32),
    mainPid: real.pid + 100_000, mainStartTime: real.startTime, executable: real.executable, owner: `uid:${daemonUid}`,
    cgroupPath: real.cgroup.path, cgroupIdentity: real.cgroup.identity, treeFingerprint: hash('1'),
    cgroupTreeFingerprint: hash('2'), cgroupMemberFingerprint: hash('3'), transactionFingerprint: hash('4'),
    resourceFingerprint: hash('5'), releaseFingerprint: hash('6') };
  const binding = { unitName, daemonUid, peerIdentity: f.peer.peerIdentity, releaseFingerprint: trial.releaseFingerprint,
    configurationFingerprint: hash('7'), resourceFingerprint: trial.resourceFingerprint,
    restartArmedResourceFingerprint: hash('8'), daemonImage: real.image };
  // Only the registry side and the local TCP transport are real. The daemon
  // account, manager and journal are an explicit fixed double, as in the
  // first-install witness tests. The original journal record must not rotate.
  const journalRecords = [{ cursor: 'fixture-A', unitName, bootId: trial.bootId, invocationId: trial.invocationId,
    pid: trial.mainPid, realtimeMs: trial.boundaryMs, monotonicUsec: String(process.hrtime.bigint() / 1000n) }];
  const witness = createLinuxInstallWitness({ peerClient: f.g1, binding,
    async captureSocketEvidence({ socket, signal }) {
      const actual = await readLinuxInstallSocketEvidence({ pid: real.pid, expectedUid: real.uid, socket, signal });
      return { ...actual, pid: trial.mainPid, uid: daemonUid, collectorUid: daemonUid };
    },
    captureTrialEvidence: () => ({ manager: { unitName, bootId: trial.bootId, invocationId: trial.invocationId,
      mainPid: trial.mainPid, activeState: 'active', subState: 'running', cgroupPath: trial.cgroupPath,
      cgroupIdentity: trial.cgroupIdentity, releaseFingerprint: binding.releaseFingerprint,
      configurationFingerprint: binding.configurationFingerprint, resourceFingerprint: binding.resourceFingerprint,
      transactionFingerprint: trial.transactionFingerprint },
    originalBoundary: { preStartCursor: trial.preStartCursor, boundaryMs: trial.boundaryMs, bootId: trial.bootId },
    journalRecords }) });
  await witness.arm();
  await f.daemon().ready;
  const result = await until(() => witness.observeApplication(trial), (value) => value !== null);
  assert.deepEqual(Object.keys(result).sort(), ['applicationEvidenceFingerprint', 'connectivityObservation']);
  const receipt = witness.receipt();
  assert.equal(receipt.socketGeneration, 1);
  assert.equal(receipt.unitName, unitName);
});

test('channel keys are independent, bound to this registry invocation and refused without changing state', controlled, async (t) => {
  const f = await fixture(t);
  const [update] = f.transactions;
  const first = await installed(f);
  const stop = stopFields(1, update, first.evidence);
  // Each key authenticates only its own channel and direction.
  for (const [channel, key] of [['transition', f.keys.ipcKey], ['transition', f.keys.observerKey],
    ['transition', randomBytes(32)], ['observer', f.keys.transitionKey]]) {
    await assert.rejects(f.client(channel, key).request('stop-expect', stop), refusal);
  }
  await assert.rejects(f.observer.request('stop-expect', stop), refusal);
  for (const scope of [{ ...f.peer.scope, registryInvocation: hash('0') }, { ...f.peer.scope, guest: 'gjc-issue240-first-install' },
    { ...f.peer.scope, bootId: '00000000-0000-0000-0000-000000000000' }, { ...f.peer.scope, serviceKey: `daemon-other-${hash('1')}` }]) {
    await assert.rejects(f.client('transition', f.keys.transitionKey, scope).request('stop-expect', stop), refusal);
    await assert.rejects(f.client('observer', f.keys.observerKey, scope).request('retired', {}), refusal);
  }
  // A successor key cannot speak the first-install protocol, nor the reverse.
  for (const key of [f.keys.transitionKey, f.keys.observerKey]) {
    const foreign = createLinuxInstallPeerClient({ socketPath: f.ipcPath, key });
    await assert.rejects(foreign.request('observe', first.operationId), g1Refusal);
  }
  const g1Auth = createLinuxInstallPeerAuthenticator(f.keys.ipcKey);
  const relabelled = { channel: 'transition', ...g1Auth.request({ schemaVersion: 1, operation: 'observe',
    operationId: first.operationId, challenge: hash('c') }) };
  await assert.rejects(f.transition.send(relabelled), refusal);
  // Control requests are handled one at a time. Two requests stay below the
  // limit of four control sockets, so only the in-progress guard can refuse
  // the second. Its challenge is not consumed and nothing is recorded.
  let overlapped = false;
  for (let attempt = 0; attempt < 20 && !overlapped; attempt += 1) {
    const pair = await Promise.allSettled([f.g1.request('observe', first.operationId),
      f.g1.request('observe', first.operationId)]);
    assert.ok(pair.some(({ status }) => status === 'fulfilled'));
    for (const { status, value } of pair) if (status === 'fulfilled') assert.equal(value.state, 'pong');
    overlapped = pair.some(({ status }) => status === 'rejected');
  }
  assert.equal(overlapped, true, 'an overlapping control request must be refused');
  // None of these refusals failed the run: the original connection is still observed.
  assert.equal((await f.g1.request('observe', first.operationId)).state, 'pong');
  assert.match((await f.transition.request('stop-expect', stop)).stopCommitment, /^[0-9a-f]{64}$/);
});

test('a challenge is consumed by its first use, whether that request was accepted or refused', controlled, async (t) => {
  const f = await fixture(t);
  const [update] = f.transactions;
  const first = await installed(f);
  const one = await announced(f, 1, update, first);
  // Refused once only for being early. The same envelope is not a second chance.
  const early = f.observer.seal('retired', retirementFields(1, update, one));
  await assert.rejects(f.observer.send(early), refusal);
  await f.advance(31_000);
  await assert.rejects(f.observer.send(early), refusal);
  const { retirementCommitment } = await f.observer.request('retired', retirementFields(1, update, one));
  await started(f, 2, update, retirementCommitment);
  // An accepted read-only request changes no state, so only its challenge can refuse the replay.
  const observe = f.transition.seal('observe', { trial: 2, transaction: update });
  assert.equal((await f.transition.send(observe)).state, 'pong');
  await assert.rejects(f.transition.send(observe), refusal);
  assert.equal((await f.transition.request('observe', { trial: 2, transaction: update })).state, 'pong');
});

test('a stop names the accepted connection and planned transaction; only one matching retirement opens one arm', controlled, async (t) => {
  const f = await fixture(t);
  const [update, rollback] = f.transactions;
  const operationId = randomBytes(32).toString('hex');
  await f.g1.request('arm', operationId);
  const silent = f.daemon({ answer: false });
  await silent.ready;
  const registered = await until(() => f.g1.request('observe', operationId), (value) => value.state === 'registered');
  // No application PONG yet: nothing to stop.
  await assert.rejects(f.transition.request('stop-expect', stopFields(1, update, registered)), refusal);
  silent.answer();
  const evidence = await until(() => f.g1.request('observe', operationId), (value) => value.state === 'pong');
  const stop = stopFields(1, update, evidence);
  for (const change of [{ transaction: rollback }, { transaction: { ...update, transactionNonce: 'f'.repeat(32) } },
    { trial: 2 }, { ordinal: 0 }, { socket: { ...stop.socket, inode: String(BigInt(stop.socket.inode) + 1n) } },
    { socket: { ...stop.socket, remotePort: stop.socket.remotePort + 1 } }]) {
    await assert.rejects(f.transition.request('stop-expect', { ...stop, ...change }), refusal);
  }
  // No retirement or arm exists before the announced stop and its close.
  await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment: hash('a') }), refusal);
  const expected = await f.transition.request('stop-expect', stop);
  const statement = retirementFields(1, update, expected);
  await assert.rejects(f.observer.request('retired', statement), refusal);
  await closeNormally(silent.socket);
  await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment: expected.stopCommitment }), refusal);
  await f.advance(31_000);
  // Statements about another stop, or malformed ones, are refused and change nothing.
  for (const change of [{ stopCommitment: hash('b') }, { transaction: rollback }, { trial: 2 }, { evidenceSha256: 'quiet' },
    { forced: 'no' }, { dispatchAtNs: String(BigInt(expected.stopExpectedAtNs) - 1n) },
    { exitedAtNs: String(BigInt(statement.dispatchAtNs) - 1n) },
    { quietUntilNs: String(BigInt(statement.exitedAtNs) + quietNs - 1n) },
    { quietUntilNs: String(BigInt(statement.exitedAtNs) + 10n * quietNs) }]) {
    await assert.rejects(f.observer.request('retired', { ...statement, ...change }), refusal);
  }
  // The transition key holder cannot acknowledge its own stop.
  await assert.rejects(f.client('observer', f.keys.transitionKey).request('retired', statement), refusal);
  const { retirementCommitment } = await f.observer.request('retired', statement);
  await assert.rejects(f.observer.request('retired', statement), refusal);
  assert.notEqual(retirementCommitment, expected.stopCommitment);
  for (const change of [{ retirementCommitment: expected.stopCommitment }, { transaction: rollback }, { trial: 3 }, { trial: 1 }]) {
    await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment, ...change }), refusal);
  }
  const second = await started(f, 2, update, retirementCommitment);
  assert.equal(second.evidence.socketGeneration, 2);
  await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment }), refusal);
  // The first-install key and the retired epoch cannot observe the new connection.
  await assert.rejects(f.g1.request('observe', operationId), g1Refusal);
  await assert.rejects(f.transition.request('observe', { trial: 1, transaction: update }), refusal);
  await assert.rejects(f.transition.request('observe', { trial: 2, transaction: rollback }), refusal);
  // The old epoch's socket identity cannot stop the new one.
  await assert.rejects(f.transition.request('stop-expect', stopFields(2, rollback, evidence)), refusal);
  assert.equal((await f.transition.request('observe', { trial: 2, transaction: update })).state, 'pong');
});

test('an authenticated observer report of a forced or late exit, or a sampling gap, cannot be withdrawn', controlled, async (t) => {
  const [update] = plan('update', 'rollback', 'uninstall');
  // The dispatch stays inside the announced stop and the observed close, so
  // this is a statement about this stop and not a mismatched one.
  const late = (expected) => {
    const exited = BigInt(expected.stopExpectedAtNs) + stopNs + 1n;
    return { exitedAtNs: String(exited), quietUntilNs: String(exited + quietNs) };
  };
  for (const [name, change, advanceMs] of [
    ['forced exit', () => ({ forced: true }), 31_000],
    // Even a report sent before the quiet interval is a report.
    ['forced exit reported early', () => ({ forced: true }), 0],
    // Only the observer's own 35 second bound is violated: its quiet claim is long enough and in the past.
    ['exit later than 35 seconds after dispatch', late, 70_000],
    ['sample gap above one second', () => ({ maxSampleGapNs: String(sampleGapNs + 1n) }), 31_000],
    // The stop commitment names the stop. Ticks that are out of range do not
    // make a forced exit or a sampling gap withdrawable.
    ['forced exit with a dispatch before the announced stop',
      (expected) => ({ forced: true, dispatchAtNs: String(BigInt(expected.stopExpectedAtNs) - 1n) }), 31_000],
    ['forced exit with a dispatch after the observed close', (expected) => {
      const dispatch = BigInt(expected.stopExpectedAtNs) + 20_000_000_000n;
      return { forced: true, dispatchAtNs: String(dispatch), exitedAtNs: String(dispatch + 1n),
        quietUntilNs: String(dispatch + 1n + quietNs) };
    }, 70_000],
    ['sampling gap with an exit before its dispatch', (expected) => ({ maxSampleGapNs: String(sampleGapNs + 1n),
      exitedAtNs: String(BigInt(expected.stopExpectedAtNs) - 1n) }), 31_000],
  ]) {
    await t.test(name, async (s) => {
      const f = await fixture(s);
      const first = await installed(f);
      const expected = await announced(f, 1, update, first);
      if (advanceMs) await f.advance(advanceMs);
      await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected, change(expected))), refusal);
      // The favourable statement that would otherwise be accepted is now refused, and so is everything else.
      await f.advance(31_000);
      await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected)), refusal);
      await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update,
        retirementCommitment: expected.stopCommitment }), refusal);
      await assert.rejects(f.g1.request('arm', hash('9')), g1Refusal);
    });
  }
  await t.test('a statement about a different stop does not latch', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await announced(f, 1, update, first);
    await f.advance(31_000);
    // Not bound to this stop commitment, trial or transaction: refused, nothing recorded.
    for (const change of [{ forced: true, stopCommitment: hash('b') }, { forced: true, trial: 2 },
      { forced: true, transaction: plan('update', 'rollback')[1] }, { forced: 1 }]) {
      await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected, change)), refusal);
    }
    // A late exit is only meaningful for a dispatch inside the announced stop and the close.
    const dispatch = BigInt(expected.stopExpectedAtNs) - 1n;
    await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected, { dispatchAtNs: String(dispatch),
      exitedAtNs: String(dispatch + stopNs + 2n), quietUntilNs: String(dispatch + stopNs + 2n + quietNs) })), refusal);
    assert.match((await f.observer.request('retired', retirementFields(1, update, expected))).retirementCommitment, /^[0-9a-f]{64}$/);
  });
});

test('each deadline is enforced by the registry clock on its own', controlled, async (t) => {
  const [update] = plan('update', 'rollback', 'uninstall');
  await t.test('quiet interval since the close the registry saw', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await f.transition.request('stop-expect', stopFields(1, update, first.evidence));
    // Every observer tick is satisfied before the close; only the registry's own quiet interval is not.
    await f.advance(31_000);
    await closeNormally(first.process.socket);
    const dispatch = BigInt(expected.stopExpectedAtNs);
    const statement = retirementFields(1, update, expected, { exitedAtNs: String(dispatch + 1n),
      quietUntilNs: String(dispatch + 1n + quietNs) });
    await assert.rejects(f.observer.request('retired', statement), refusal);
    await f.advance(31_000);
    assert.match((await f.observer.request('retired', statement)).retirementCommitment, /^[0-9a-f]{64}$/);
  });
  await t.test('dispatch after the close the registry saw', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await announced(f, 1, update, first);
    await f.advance(70_000);
    const dispatch = BigInt(expected.stopExpectedAtNs) + 20_000_000_000n;
    await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected, { dispatchAtNs: String(dispatch),
      exitedAtNs: String(dispatch + 1n), quietUntilNs: String(dispatch + 1n + quietNs) })), refusal);
    // Not a statement about this stop, so nothing latched.
    assert.match((await f.observer.request('retired', retirementFields(1, update, expected))).retirementCommitment, /^[0-9a-f]{64}$/);
  });
  await t.test('normal close later than 35 seconds after the announced stop', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await f.transition.request('stop-expect', stopFields(1, update, first.evidence));
    await f.advance(36_000);
    await closeNormally(first.process.socket);
    await f.advance(31_000);
    await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected)), refusal);
    await latched(f, first);
  });
  await t.test('a close that arrives after the stop deadline is judged at the close itself', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await f.transition.request('stop-expect', stopFields(1, update, first.evidence));
    // No control request reaches the registry between the deadline and the
    // close, so only the close event can have recorded the failure.
    await f.advance(36_000);
    await closeNormally(first.process.socket);
    await f.advance(31_000);
    const dispatch = BigInt(expected.stopExpectedAtNs);
    await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected,
      { exitedAtNs: String(dispatch + 1n), quietUntilNs: String(dispatch + 1n + quietNs) })), refusal);
    await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update,
      retirementCommitment: expected.stopCommitment }), refusal);
  });
  // The 60 second observation limit refuses every observe after the window
  // anyway. These cases therefore prove the latch through stop-expect, which
  // has no observation limit of its own, and through a later valid epoch.
  await t.test('a connection after the startup window is refused and ends the run', async (s) => {
    const f = await fixture(s);
    const operationId = randomBytes(32).toString('hex');
    await f.g1.request('arm', operationId);
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    // No control request is sent first: the connection handler alone decides.
    const late = f.daemon();
    const closed = new Promise((resolve) => late.socket.once('close', resolve));
    await late.ready.catch(() => {});
    await Promise.race([closed, delay(1500)]);
    assert.notEqual(late.socket.readyState, WebSocket.OPEN);
    await assert.rejects(f.g1.request('observe', operationId), g1Refusal);
  });
  await t.test('a PONG that arrived in time stays valid after the window', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    // Observation ends with the window, but the accepted epoch is not failed:
    // its stop can still be announced, closed and retired.
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    await assert.rejects(f.g1.request('observe', first.operationId), g1Refusal);
    const one = await stopped(f, 1, update, first);
    const second = await started(f, 2, update, one.retirementCommitment);
    assert.equal(second.evidence.socketGeneration, 2);
  });
  await t.test('the socket to stop is identified after the window, without the installer or its evidence', async (s) => {
    const f = await fixture(s);
    const [, rollback] = f.transactions;
    const first = await installed(f);
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    // A later controller has neither the first-install operation ID nor a
    // startup observation. It learns only the registry-side socket identity.
    const identified = await f.transition.request('identify', { trial: 1 });
    assert.deepEqual(Object.keys(identified).sort(), ['socket', 'socketGeneration', 'trial']);
    assert.deepEqual(identified, { trial: 1, socketGeneration: 1, socket: first.evidence.peer.socket });
    // Read-only and repeatable with a fresh challenge. It does not reopen observation.
    assert.deepEqual(await f.transition.request('identify', { trial: 1 }), identified);
    await assert.rejects(f.g1.request('observe', first.operationId), g1Refusal);
    // The same sealed request is not answered twice.
    const sealed = f.transition.seal('identify', { trial: 1 });
    assert.deepEqual(await f.transition.send(sealed), identified);
    await assert.rejects(f.transition.send(sealed), refusal);
    for (const [client, fields] of [[f.transition, { trial: 2 }], [f.transition, { trial: 0 }],
      [f.transition, { trial: 1, transaction: update }], [f.observer, { trial: 1 }],
      [f.client('transition', f.keys.ipcKey), { trial: 1 }], [f.client('transition', f.keys.observerKey), { trial: 1 }]]) {
      await assert.rejects(client.request('identify', fields), refusal);
    }
    const expected = await f.transition.request('stop-expect', { trial: 1, transaction: update, socket: identified.socket, ordinal: 4 });
    // Nothing is identified once the stop is announced, or before the next epoch has answered.
    await assert.rejects(f.transition.request('identify', { trial: 1 }), refusal);
    await closeNormally(first.process.socket);
    await f.advance(31_000);
    const { retirementCommitment } = await f.observer.request('retired', retirementFields(1, update, expected));
    await assert.rejects(f.transition.request('identify', { trial: 1 }), refusal);
    await f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment });
    await assert.rejects(f.transition.request('identify', { trial: 2 }), refusal);
    const silent = f.daemon({ answer: false });
    await silent.ready;
    await until(() => f.transition.request('observe', { trial: 2, transaction: update }), (value) => value.state === 'registered');
    await assert.rejects(f.transition.request('identify', { trial: 2 }), refusal);
    silent.answer();
    const next = await until(() => f.transition.request('observe', { trial: 2, transaction: update }), (value) => value.state === 'pong');
    const again = await f.transition.request('identify', { trial: 2 });
    assert.deepEqual(again, { trial: 2, socketGeneration: 2, socket: next.peer.socket });
    assert.notEqual(again.socket.inode, identified.socket.inode);
    // After this epoch's window the identity is still returned while its
    // startup observation, at the same moment, is refused.
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    assert.deepEqual(await f.transition.request('identify', { trial: 2 }), again);
    await assert.rejects(f.transition.request('observe', { trial: 2, transaction: update }), refusal);
    // The retired epoch's identity cannot stop the new one; the current one can.
    await assert.rejects(f.transition.request('stop-expect', { trial: 2, transaction: rollback, socket: identified.socket, ordinal: 4 }), refusal);
    assert.match((await f.transition.request('stop-expect', { trial: 2, transaction: rollback, socket: again.socket, ordinal: 4 })).stopCommitment, /^[0-9a-f]{64}$/);
  });
  await t.test('a latched registry identifies nothing, although the accepted connection is still open', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    assert.equal((await f.transition.request('identify', { trial: 1 })).trial, 1);
    // A duplicate connection latches the registry and leaves the accepted
    // one open, so only the latch itself can refuse the request.
    await f.daemon().ready.catch(() => {});
    await delay(100);
    assert.equal(first.process.socket.readyState, WebSocket.OPEN);
    await assert.rejects(f.transition.request('identify', { trial: 1 }), refusal);
  });
  await t.test('a PONG after the startup window fails the epoch at the PONG itself', async (s) => {
    const f = await fixture(s);
    const operationId = randomBytes(32).toString('hex');
    await f.g1.request('arm', operationId);
    const silent = f.daemon({ answer: false });
    await silent.ready;
    const registered = await until(() => f.g1.request('observe', operationId), (value) => value.state === 'registered');
    // Registered in time, answered late. The first control request after the
    // deadline is a stop-expect naming the real connection. A registry that
    // had recorded the late PONG would accept it; the latch must refuse it.
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    silent.answer();
    await delay(400);
    await assert.rejects(f.transition.request('stop-expect', stopFields(1, update, registered)), refusal);
    await assert.rejects(f.g1.request('arm', hash('9')), g1Refusal);
  });
  await t.test('a window that passes without PONG is a failure even with no further events', async (s) => {
    const f = await fixture(s);
    const operationId = randomBytes(32).toString('hex');
    await f.g1.request('arm', operationId);
    const silent = f.daemon({ answer: false });
    await silent.ready;
    const registered = await until(() => f.g1.request('observe', operationId), (value) => value.state === 'registered');
    await f.advance(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000);
    // The daemon never answers. Only the next control request can notice the
    // deadline; rewinding the clock afterwards must not revive the epoch.
    await assert.rejects(f.transition.request('stop-expect', stopFields(1, update, registered)), refusal);
    await f.advance(-(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1000));
    silent.answer();
    await delay(400);
    await assert.rejects(f.g1.request('observe', operationId), g1Refusal);
  });
});

test('unexpected closes, early or duplicate connections, bad frames and killed daemons are permanent failures', controlled, async (t) => {
  const [update] = plan('update', 'rollback', 'uninstall');
  async function dead(f, running) {
    await latched(f, running);
    const late = f.daemon();
    await late.ready.catch(() => {});
    await delay(100);
    await assert.rejects(f.g1.request('observe', running.operationId), g1Refusal);
  }
  await t.test('close without an announced stop', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    await closeNormally(first.process.socket);
    await dead(f, first);
  });
  await t.test('second connection during an epoch', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    await f.daemon().ready.catch(() => {});
    await delay(100);
    await dead(f, first);
  });
  await t.test('connection before the first arm', async (s) => {
    const f = await fixture(s);
    await f.daemon().ready.catch(() => {});
    await delay(100);
    await assert.rejects(f.g1.request('arm', hash('1')), g1Refusal);
  });
  // The real HostRegistry closes a connection that sends a wrong token or a
  // first frame that is binary or not JSON. These cases show that such a
  // connection ends the run. They do not isolate the fixture's own frame
  // checks, which the registry's close makes redundant here.
  for (const [name, send] of [
    ['wrong HOST_TOKEN', (f) => f.daemon({ token: randomBytes(32).toString('base64url') })],
    ['second REGISTER frame', (f) => { const d = f.daemon(); d.socket.once('open', () => d.register()); return d; }],
    ['binary frame', (f) => { const d = f.daemon({ register: false }); d.socket.once('open', () => d.socket.send(Buffer.from([1, 2, 3]))); return d; }],
    ['frame that is not JSON', (f) => { const d = f.daemon({ register: false }); d.socket.once('open', () => d.socket.send('{')); return d; }],
  ]) {
    await t.test(`${name} ends the run`, async (s) => {
      const f = await fixture(s);
      const operationId = randomBytes(32).toString('hex');
      await f.g1.request('arm', operationId);
      await send(f).ready.catch(() => {});
      await delay(300);
      await assert.rejects(f.g1.request('observe', operationId), g1Refusal);
      await assert.rejects(f.g1.request('arm', hash('9')), g1Refusal);
    });
  }
  await t.test('an oversized frame on the accepted connection ends the run', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    // The real registry accepts frames far above the fixture's 16 KiB limit and
    // treats this one as an ordinary PONG, so only the fixture's own size
    // check can end the run. The connection itself stays open.
    first.process.socket.send(JSON.stringify({ type: 'pong', padding: 'x'.repeat(17 * 1024) }));
    await delay(300);
    await latched(f, first);
  });
  for (const [name, code] of [['killed after the announced stop', null], ['non-normal close code', 4000]]) {
    await t.test(name, async (s) => {
      const f = await fixture(s);
      const first = await installed(f);
      const expected = await f.transition.request('stop-expect', stopFields(1, update, first.evidence));
      await closeNormally(first.process.socket, code);
      await f.advance(31_000);
      await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected)), refusal);
    });
  }
  await t.test('reconnect before the retirement and arm', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const expected = await announced(f, 1, update, first);
    await f.daemon().ready.catch(() => {});
    await delay(100);
    await f.advance(31_000);
    await assert.rejects(f.observer.request('retired', retirementFields(1, update, expected)), refusal);
  });
  await t.test('reconnect after the retirement but before the arm', async (s) => {
    const f = await fixture(s);
    const first = await installed(f);
    const { retirementCommitment } = await stopped(f, 1, update, first);
    await f.daemon().ready.catch(() => {});
    await delay(100);
    await assert.rejects(f.transition.request('arm', { trial: 2, transaction: update, retirementCommitment }), refusal);
  });
});

test('the transaction plan and credentials are fixed, and a refused start creates no IPC socket', controlled, async (t) => {
  const direct = await fixture(t, { transactions: plan('uninstall') });
  const first = await installed(direct);
  const { retirementCommitment } = await stopped(direct, 1, direct.transactions[0], first);
  await assert.rejects(direct.transition.request('arm', { trial: 2, transaction: direct.transactions[0], retirementCommitment }), refusal);

  // An update-only plan has no second stop to announce.
  const single = await fixture(t, { transactions: plan('update') });
  const [update] = single.transactions;
  const second = await started(single, 2, update, (await stopped(single, 1, update, await installed(single))).retirementCommitment);
  await assert.rejects(single.transition.request('stop-expect', stopFields(2, plan('update', 'rollback')[1], second.evidence)), refusal);
  await assert.rejects(single.transition.request('stop-expect', stopFields(2, update, second.evidence)), refusal);

  const three = plan('update', 'rollback', 'uninstall');
  const operation = (value) => [{ ...three[0], operation: value }];
  for (const change of [
    (input) => ({ ...input, transitionKey: input.ipcKey }),
    (input) => ({ ...input, observerKey: input.transitionKey }),
    (input) => ({ ...input, hostToken: input.observerKey }),
    (input) => ({ ...input, ipcKey: input.ipcKey.slice(2) }),
    (input) => ({ ...input, machineId: '0'.repeat(32) }),
    (input) => ({ ...input, bootId: '00000000-0000-0000-0000-000000000000' }),
    // The guest is a fixed label of this fixture, not a selectable input.
    (input) => ({ ...input, guest: 'gjc-issue240-first-install' }),
    (input) => ({ ...input, transactions: [] }),
    (input) => ({ ...input, transactions: plan('rollback') }),
    (input) => ({ ...input, transactions: plan('update', 'uninstall') }),
    (input) => ({ ...input, transactions: plan('uninstall', 'update') }),
    (input) => ({ ...input, transactions: plan('update', 'rollback', 'uninstall', 'uninstall') }),
    (input) => ({ ...input, transactions: [three[0], { ...three[1], transactionNonce: three[0].transactionNonce }] }),
    (input) => ({ ...input, transactions: [{ ...three[0], serviceGeneration: 3 }] }),
    // Neither an array nor a comma can stand in for a planned sequence.
    (input) => ({ ...input, transactions: operation(['uninstall']) }),
    (input) => ({ ...input, transactions: operation(['update']) }),
    (input) => ({ ...input, transactions: operation('update,rollback,uninstall') }),
    (input) => ({ ...input, transactions: operation('install') }),
  ]) {
    const refusedStart = await fixture(t, { change });
    assert.deepEqual(refusedStart.refused, { kind: 'PEER_REFUSED', code: 'SERVICE_LINUX_SUCCESSOR_PEER_REFUSED' });
    await assert.rejects(lstat(refusedStart.ipcPath), { code: 'ENOENT' });
  }
});

test('G002 activated entrypoint isolates the systemd observer channel and keeps the default fixture intact', async () => {
  assert.deepEqual(LINUX_SUCCESSOR_ACTIVATED_PATHS, {
    ipc: '/run/gjc-first-install/peer/registry.sock',
    scope: '/run/gjc-first-install/peer/scope.json',
    observer: '/run/gjc-successor/retire/registry.sock',
  });
  assert.equal(LINUX_SUCCESSOR_ACTIVATED_SCOPE_FINGERPRINT,
    '22f81038341766e869e14529498854c55cf3839afa7ede649f472689a429aabb');
  const [fixtureSource, startSource, launcherSource] = await Promise.all([
    readFile(new URL('../test-fixtures/service-linux-successor-peer.mjs', import.meta.url), 'utf8'),
    readFile(new URL('../../scripts/start-linux-successor-registry.mjs', import.meta.url), 'utf8'),
    readFile(new URL('../../scripts/linux-successor-registry-exec.py', import.meta.url), 'utf8'),
  ]);
  assert.match(fixtureSource, /export async function startLinuxSuccessorPeer\(input\)\s*\{\s*try \{ return await start\(input\); \}/);
  assert.match(fixtureSource, /export async function startLinuxSuccessorPeerActivated\(input\)/);
  assert.match(fixtureSource, /LISTEN_PID.*LISTEN_FDS.*LISTEN_FDNAMES/s);
  assert.match(fixtureSource, /entry\.name !== '3' \|\| target !== activatedListener\.target/);
  assert.match(fixtureSource, /observerServer\.listen\(\{ fd: 3 \}/);
  assert.match(fixtureSource, /afterListen\.ino !== beforeListen\.ino/);
  assert.match(fixtureSource, /process\.env\.GJC_LISTENER_ID/);
  assert.doesNotMatch(fixtureSource, /observerServer\.address\(/);
  assert.match(fixtureSource, /route === 'observer' && \(channel !== 'observer' \|\| body\?\.operation !== 'retired'\)/);
  assert.match(fixtureSource, /O_CREAT \| constants\.O_EXCL \| constants\.O_NOFOLLOW, 0o600/);
  assert.match(fixtureSource, /requestCount > LINUX_INSTALL_WITNESS_LIMITS\.requests \* LINUX_SUCCESSOR_PEER_LIMITS\.trials/);
  assert.match(startSource, /const HOST_ID = 'gjc-first-install-daemon'/);
  assert.match(startSource, /const PORT = 13791/);
  assert.match(startSource, /const CREDENTIALS = \['daemon', 'ipc', 'transition', 'observer', 'plan'\]/);
  assert.match(startSource, /gjc-successor-registry-ready:\$\{plan\.scopeFingerprint\}/);
  assert.match(startSource, /startLinuxSuccessorPeerActivated/);
  assert.match(launcherSource, /getsockopt\(socket\.SOL_SOCKET, socket\.SO_ACCEPTCONN\) == 1/);
  assert.match(launcherSource, /handle\.getsockname\(\) == LISTENER/);
  assert.match(launcherSource, /inherited == \{'0', '1', '2', '3'\}/);
  assert.match(launcherSource, /LISTEN_FDNAMES.*observer/);
  assert.match(launcherSource, /NODE_SHA256 = 'e9808148eec2028d0274b28cd495aa871c8d0b4982a1f600187664e903f98d0f'/);
  assert.match(launcherSource, /os\.execve\(NODE, \[str\(NODE\), str\(ENTRYPOINT\)\], environment\)/);
});
