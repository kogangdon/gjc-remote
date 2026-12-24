import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { WebSocket } from 'ws';
import { serviceKeyForTarget } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { namespaceMatchesProfile } from '../src/service-linux-install-observation.js';
import {
  createLinuxInstallPeerAuthenticator,
  createLinuxInstallPeerClient,
  createLinuxInstallWitness,
  LINUX_INSTALL_WITNESS_LIMITS,
  readLinuxInstallSocketEvidence,
} from '../src/service-linux-install-witness.js';

// Controlled NONROOT fixtures only. Never launch a guest, systemd, signed
// application, privileged actor, provider, or store mutation. Cleanup signals
// only the test's own nonroot peer child, never an installed service.
// The peer/proc tests use real local sockets. Observer composition tests use a
// deliberately labelled fixed actor double for the distinct daemon UID and
// manager/journal; they are NOT distinct-account or installed-daemon evidence.
const eligible = process.platform === 'linux' && typeof process.getuid === 'function' &&
  process.getuid() > 0 && process.geteuid() === process.getuid();
const controlled = { skip: !eligible };
const hash = (character) => character.repeat(64);
const refusal = (error) => error?.code === 'SERVICE_LINUX_INSTALL_WITNESS_REFUSED' &&
  error.message === 'SERVICE_LINUX_INSTALL_WITNESS_REFUSED';
const unitName = `gjc-remote-daemon@${serviceKeyForTarget({ component: 'daemon', hostId: 'witness-fixture' })}.service`;

function assertApplicationChronology(events) {
  const times = ['registeredAtNs', 'registerOkAtNs', 'pingAtNs', 'pongAtNs'].map((name) => BigInt(events[name]));
  assert.ok(times.every((time, index) => index === 0 || time > times[index - 1]),
    'REGISTER acceptance must precede REGISTER_OK, application PING and application PONG');
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'gjc-witness-'));
  await chmod(directory, 0o700);
  const ipcPath = join(directory, 'peer.sock');
  const key = randomBytes(32);
  const hostToken = randomBytes(32).toString('base64url');
  const selfIdentity = await readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(), socket: null });
  // Fresh nonroot actor, not the test runner's inherited IPC descriptors.
  // Credentials travel only in its private setup stdin, never argv. EOF does
  // NOT stop the registry: the fixture owner retains its independent lifetime.
  const script = `
    import { startLinuxInstallPeer } from ${JSON.stringify(new URL('../test-fixtures/service-linux-install-peer.mjs', import.meta.url).href)};
    let bytes = '';
    for await (const chunk of process.stdin) {
      bytes += chunk;
      if (bytes.length > 16384) throw new Error('fixture-input-limit');
    }
    const input = JSON.parse(bytes);
    input.ipcKey = Buffer.from(input.ipcKey, 'hex');
    const peer = await startLinuxInstallPeer(input);
    process.stdout.write('WITNESS_READY ' + JSON.stringify({ peerIdentity: peer.peerIdentity, address: peer.address }) + '\\n');
  `;
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
  });
  const sockets = new Set();
  t.after(async () => {
    for (const socket of sockets) socket.terminate();
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('own peer child did not exit')), 2000);
        child.once('exit', () => { clearTimeout(timer); resolve(); });
        if (!child.kill('SIGTERM')) {
          clearTimeout(timer);
          reject(new Error('own peer child signal failed'));
        }
      });
    }
    await rm(directory, { recursive: true });
  });
  child.stderr.resume();
  const peer = await new Promise((resolve, reject) => {
    let pending = '';
    let ready = false;
    const timer = setTimeout(() => reject(new Error('nonroot peer startup deadline')), 5000);
    const failed = () => { clearTimeout(timer); reject(new Error('nonroot peer startup refused')); };
    child.once('error', failed);
    child.once('exit', failed);
    child.stdout.on('data', (chunk) => {
      if (ready) return;
      pending += chunk;
      if (pending.length > LINUX_INSTALL_WITNESS_LIMITS.wireBytes) return failed();
      for (;;) {
        const end = pending.indexOf('\n');
        if (end < 0) break;
        const line = pending.slice(0, end);
        pending = pending.slice(end + 1);
        if (!line.startsWith('WITNESS_READY ')) continue;
        try {
          ready = true;
          clearTimeout(timer);
          resolve(JSON.parse(line.slice('WITNESS_READY '.length)));
        } catch { failed(); }
      }
    });
    child.stdin.end(JSON.stringify({ hostId: 'witness-fixture', hostToken, ipcPath, ipcKey: key.toString('hex'), port: 0 }));
  });
  assert.notEqual(peer.peerIdentity.pid, process.pid);
  const client = createLinuxInstallPeerClient({ socketPath: ipcPath, key });
  function connectDaemon({ token = hostToken, answer = true } = {}) {
    const socket = new WebSocket(`ws://127.0.0.1:${peer.address.port}`);
    sockets.add(socket);
    const ready = new Promise((resolve, reject) => {
      socket.once('error', reject);
      socket.once('open', () => {
        socket.send(JSON.stringify({ type: 'register', hostId: 'witness-fixture', token }));
        resolve();
      });
    });
    socket.on('error', () => {});
    socket.on('message', (raw) => {
      const message = JSON.parse(raw.toString());
      if (answer && message.type === 'ping') socket.send(JSON.stringify({ type: 'pong' }));
    });
    return { socket, ready };
  }
  return { peer, selfIdentity, client, key, hostToken, ipcPath, connectDaemon };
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

function composition(f, overrides = {}) {
  const real = f.selfIdentity;
  const daemonUid = real.uid === 65534 ? 65533 : 65534;
  const trial = {
    unitName, bootId: real.bootId, boundaryMs: Date.now(), preStartCursor: '', invocationId: '1'.repeat(32),
    mainPid: real.pid + 100_000, mainStartTime: real.startTime, executable: real.executable, owner: `uid:${daemonUid}`,
    cgroupPath: real.cgroup.path, cgroupIdentity: real.cgroup.identity, treeFingerprint: hash('1'),
    cgroupTreeFingerprint: hash('2'), cgroupMemberFingerprint: hash('3'), transactionFingerprint: hash('4'),
    resourceFingerprint: hash('5'), releaseFingerprint: hash('6'),
  };
  const binding = { unitName, daemonUid, peerIdentity: f.peer.peerIdentity, releaseFingerprint: trial.releaseFingerprint,
    configurationFingerprint: hash('7'), resourceFingerprint: trial.resourceFingerprint,
    restartArmedResourceFingerprint: hash('8'), daemonImage: real.image };
  const record = (cursor) => ({ cursor, unitName, bootId: trial.bootId, invocationId: trial.invocationId,
    pid: trial.mainPid, realtimeMs: trial.boundaryMs, monotonicUsec: String(process.hrtime.bigint() / 1000n) });
  const state = { resource: binding.resourceFingerprint, records: [record('fixture-A')], mutate: (value) => value };
  // Only the peer side and local TCP transport are real in this unit
  // composition. Projection is an explicit fixed daemon-actor contract double.
  async function captureSocketEvidence({ pid, socket, signal }) {
    assert.equal(pid, trial.mainPid);
    const actual = await readLinuxInstallSocketEvidence({ pid: real.pid, expectedUid: real.uid, socket, signal });
    return state.mutate({ ...actual, pid: trial.mainPid, uid: daemonUid, collectorUid: daemonUid });
  }
  function captureTrialEvidence() {
    return { manager: { unitName, bootId: trial.bootId, invocationId: trial.invocationId, mainPid: trial.mainPid,
      activeState: 'active', subState: 'running', cgroupPath: trial.cgroupPath, cgroupIdentity: trial.cgroupIdentity,
      releaseFingerprint: binding.releaseFingerprint, configurationFingerprint: binding.configurationFingerprint,
      resourceFingerprint: state.resource, transactionFingerprint: trial.transactionFingerprint },
    originalBoundary: { preStartCursor: trial.preStartCursor, boundaryMs: trial.boundaryMs, bootId: trial.bootId },
    journalRecords: state.records };
  }
  const witness = createLinuxInstallWitness({ peerClient: f.client, binding, captureSocketEvidence,
    captureTrialEvidence, ...overrides });
  return { witness, trial, binding, state, record, captureSocketEvidence, captureTrialEvidence };
}

async function complete(c, f) {
  await c.witness.arm();
  await f.connectDaemon().ready;
  return until(() => c.witness.observeApplication(c.trial), (value) => value !== null);
}

test('peer authentication binds purpose, operation and fresh challenge without exposing credentials', controlled, () => {
  const key = randomBytes(32);
  const auth = createLinuxInstallPeerAuthenticator(key);
  const request = { schemaVersion: 1, operation: 'observe', operationId: hash('1'), challenge: hash('2') };
  assert.deepEqual(auth.verifyRequest(auth.request(request)), request);
  const response = auth.response({ ...request, ok: true, evidence: { state: 'armed' } });
  assert.deepEqual(auth.verifyResponse(response, request), { state: 'armed' });
  assert.throws(() => auth.verifyResponse(response, { ...request, challenge: hash('3') }), refusal);
  assert.throws(() => auth.verifyResponse(auth.request(request), request), refusal);
  const wrong = createLinuxInstallPeerAuthenticator(randomBytes(32));
  assert.throws(() => wrong.verifyRequest(auth.request(request)), refusal);
});

test('canonical IPC key sorting neither reverses protocol chronology nor hides an out-of-order PONG', controlled, () => {
  const auth = createLinuxInstallPeerAuthenticator(randomBytes(32));
  const request = { schemaVersion: 1, operation: 'observe', operationId: hash('1'), challenge: hash('2') };
  const events = { registeredAtNs: '1', registerOkAtNs: '2', pingAtNs: '3', pongAtNs: '4' };
  const roundtrip = (value) => auth.verifyResponse(JSON.parse(canonicalJsonBytes(auth.response({ ...request,
    ok: true, evidence: { events: value } })).toString('utf8')), request).events;
  assertApplicationChronology(roundtrip(events));
  assert.throws(() => assertApplicationChronology(roundtrip({ ...events, pongAtNs: '2' })), assert.AssertionError);
});

test('same-UID proc actor refuses root/foreign credentials, getters and cancelled reads', controlled, async () => {
  await assert.rejects(readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: 0, socket: null }), refusal);
  const foreign = process.getuid() === 65534 ? 65533 : 65534;
  await assert.rejects(readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: foreign, socket: null }), refusal);
  let called = false;
  const input = { pid: process.pid, expectedUid: process.getuid() };
  Object.defineProperty(input, 'socket', { enumerable: true, get() { called = true; throw new Error('secret'); } });
  await assert.rejects(readLinuxInstallSocketEvidence(input), refusal);
  assert.equal(called, false);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(), socket: null,
    signal: controller.signal }), refusal);
});

test('guest-loopback accepts only the guest identity; private never falls back to guest networking', () => {
  const guest = { dev: 4n, ino: 123n };
  const shared = { device: '4', inode: '123' };
  const isolated = { device: '4', inode: '124' };
  assert.equal(namespaceMatchesProfile('guest-loopback', shared, guest), true);
  assert.equal(namespaceMatchesProfile('guest-loopback', isolated, guest), false);
  assert.equal(namespaceMatchesProfile('systemd-private', isolated, guest), true);
  assert.equal(namespaceMatchesProfile('systemd-private', shared, guest), false);
  for (const mode of ['guest-loopback', 'systemd-private', 'auto']) {
    assert.equal(namespaceMatchesProfile(mode, {}, guest), false);
    assert.equal(namespaceMatchesProfile(mode, shared, null), false);
  }
  assert.equal(namespaceMatchesProfile('auto', isolated, guest), false);
});

test('guest-loopback: real nonroot HostRegistry proves REGISTER_OK then application PING/PONG and both kernel socket endpoints', controlled, async (t) => {
  const f = await fixture(t);
  const operationId = randomBytes(32).toString('hex');
  const armed = await f.client.request('arm', operationId);
  assert.equal(armed.state, 'armed');
  assert.equal(armed.peer.socket, null);
  await f.connectDaemon().ready;
  const evidence = await until(() => f.client.request('observe', operationId), (value) => value.state === 'pong');
  const server = evidence.peer.socket;
  const client = await readLinuxInstallSocketEvidence({ pid: process.pid, expectedUid: process.getuid(),
    socket: { localAddress: server.remoteAddress, localPort: server.remotePort,
      remoteAddress: server.localAddress, remotePort: server.localPort } });
  const current = await stat('/proc/self/ns/net', { bigint: true });
  assert.deepEqual(client.netns, evidence.peer.netns);
  assert.equal(namespaceMatchesProfile('guest-loopback', client.netns, current), true);
  assert.equal(namespaceMatchesProfile('systemd-private', client.netns, current), false);
  assert.equal(server.localAddress, '127.0.0.1');
  assert.equal(server.remoteAddress, '127.0.0.1');
  assert.notEqual(client.socket.inode, server.inode);
  assert.ok(client.socket.fds.length > 0);
  assert.ok(server.fds.length > 0);
  assert.equal(evidence.socketGeneration, 1);
  assertApplicationChronology(evidence.events);
  assert.equal(JSON.stringify(evidence).includes(f.hostToken), false);
  assert.equal(JSON.stringify(evidence).includes(f.key.toString('hex')), false);
  await assert.rejects(f.client.request('arm', operationId), refusal);
});

test('authenticated listener/control-pong alone stays pending, never application success', controlled, async (t) => {
  const f = await fixture(t);
  const c = composition(f);
  await c.witness.arm();
  assert.equal(await c.witness.observeApplication(c.trial), null);
  const daemon = f.connectDaemon({ answer: false });
  await daemon.ready;
  await delay(350);
  daemon.socket.pong();
  assert.equal(await c.witness.observeApplication(c.trial), null);
  assert.equal(c.witness.receipt(), null);
  c.witness.close();
  // Closing an observer must not close its independently owned peer.
  assert.equal(daemon.socket.readyState, WebSocket.OPEN);
});

test('prior sockets, bad REGISTER token, and replacement sockets cannot produce a peer witness', controlled, async (t) => {
  await t.test('prior socket', async (s) => {
    const f = await fixture(s);
    await f.connectDaemon().ready.catch(() => {});
    await assert.rejects(f.client.request('arm', hash('1')), refusal);
  });
  await t.test('bad token', async (s) => {
    const f = await fixture(s);
    await f.client.request('arm', hash('1'));
    const daemon = f.connectDaemon({ token: randomBytes(32).toString('base64url') });
    const closed = new Promise((resolve) => daemon.socket.once('close', resolve));
    await daemon.ready;
    await closed;
    await assert.rejects(f.client.request('observe', hash('1')), refusal);
  });
  await t.test('replacement', async (s) => {
    const f = await fixture(s);
    const c = composition(f);
    await complete(c, f);
    await f.connectDaemon().ready.catch(() => {});
    await assert.rejects(c.witness.revalidate(c.trial), refusal);
  });
});

test('fixed actor composition returns credential-free evidence and accepts only its declared resource transition', controlled, async (t) => {
  const f = await fixture(t);
  const c = composition(f);
  const initial = await complete(c, f);
  assert.deepEqual(Object.keys(initial).sort(), ['applicationEvidenceFingerprint', 'connectivityObservation']);
  assert.equal(c.witness.startupObservation(), null);
  assert.equal((await c.witness.revalidate(c.trial)).connectivityObservation, 'startup-only');
  const receipt = c.witness.receipt();
  assert.equal(receipt.daemon.startTime, c.trial.mainStartTime);
  assert.equal(receipt.daemon.uid, c.binding.daemonUid);
  assert.equal(receipt.socketGeneration, 1);
  assert.equal(JSON.stringify(receipt).includes(f.hostToken), false);
  assert.equal(JSON.stringify(receipt).includes(f.key.toString('hex')), false);
  assert.equal(JSON.stringify(receipt).includes('fixture-A'), false);
  assert.ok(Object.isFrozen(receipt));
  c.state.resource = c.binding.restartArmedResourceFingerprint;
  await c.witness.revalidate(c.trial, 'final-restart-armed');
  assert.equal(c.witness.receipt().resourceFingerprint, c.binding.restartArmedResourceFingerprint);
  const captured = c.witness.startupObservation();
  assert.equal(canonicalJsonHash(captured.applicationWitness), initial.applicationEvidenceFingerprint);
  assert.equal(canonicalJsonHash(captured.journalEvidence), captured.applicationWitness.journalEvidenceFingerprint);
  assert.equal(canonicalJsonHash(captured.preEnableJournalEvidence), captured.preEnableWitness.journalEvidenceFingerprint);
  assert.equal(captured.preEnableWitness.resourceFingerprint, c.binding.restartArmedResourceFingerprint);
  assert.equal(JSON.stringify(captured).includes(f.hostToken), false);
  assert.ok(Object.isFrozen(captured.journalEvidence.journalRecords));
  await assert.rejects(c.witness.revalidate(c.trial, 'trial'), refusal);
  c.witness.close();
  assert.equal(c.witness.startupObservation(), null);
});

test('journal tails may advance from an empty original cursor but required original evidence cannot rotate away', controlled, async (t) => {
  const f = await fixture(t);
  const c = composition(f);
  await complete(c, f);
  const boundary = c.witness.receipt().originalBoundaryFingerprint;
  c.state.records.push(c.record('fixture-B'));
  await c.witness.revalidate(c.trial);
  assert.equal(c.witness.receipt().originalBoundaryFingerprint, boundary);
  c.state.records = [c.record('fixture-C')];
  await assert.rejects(c.witness.revalidate(c.trial), refusal);
});

test('PID start, boot, namespace, cgroup, image inode and client socket inode substitutions refuse despite matching hashes', controlled, async (t) => {
  const mutations = {
    start: (value) => ({ ...value, startTime: String(BigInt(value.startTime) + 1n) }),
    boot: (value) => ({ ...value, bootId: 'linux:00000000-0000-0000-0000-000000000000' }),
    netns: (value) => ({ ...value, netns: { ...value.netns, inode: String(BigInt(value.netns.inode) + 1n) } }),
    cgroup: (value) => ({ ...value, cgroup: { ...value.cgroup, identity: { ...value.cgroup.identity,
      inode: String(BigInt(value.cgroup.identity.inode) + 1n) } } }),
    image: (value) => ({ ...value, image: { ...value.image, inode: String(BigInt(value.image.inode) + 1n) } }),
    socket: (value) => ({ ...value, socket: { ...value.socket, inode: String(BigInt(value.socket.inode) + 1n) } }),
  };
  for (const [name, mutate] of Object.entries(mutations)) {
    await t.test(name, async (s) => {
      const f = await fixture(s);
      const c = composition(f);
      await complete(c, f);
      c.state.mutate = mutate;
      await assert.rejects(c.witness.revalidate(c.trial), refusal);
    });
  }
});

test('supplied digests, secret-bearing failures, and changed original trial boundary never become success', controlled, async (t) => {
  await t.test('digest only', async (s) => {
    const f = await fixture(s);
    const c = composition(f, { captureSocketEvidence: () => ({ applicationEvidenceFingerprint: hash('a') }) });
    await c.witness.arm();
    await assert.rejects(c.witness.observeApplication(c.trial), refusal);
  });
  await t.test('untrusted error', async (s) => {
    const f = await fixture(s);
    const c = composition(f, { captureSocketEvidence: () => {
      throw Object.assign(new Error(f.hostToken), { code: 'SERVICE_LINUX_INSTALL_WITNESS_REFUSED' });
    } });
    await c.witness.arm();
    await assert.rejects(c.witness.observeApplication(c.trial), (error) => refusal(error) && !String(error).includes(f.hostToken));
  });
  await t.test('original boundary', async (s) => {
    const f = await fixture(s);
    const c = composition(f);
    await complete(c, f);
    await assert.rejects(c.witness.revalidate({ ...c.trial, preStartCursor: 'new-tail' }), refusal);
  });
});

test('private IPC rejects wrong keys and broadened socket access', controlled, async (t) => {
  const f = await fixture(t);
  const wrong = createLinuxInstallPeerClient({ socketPath: f.ipcPath, key: randomBytes(32) });
  await assert.rejects(wrong.request('arm', hash('1')), refusal);
  await chmod(f.ipcPath, 0o666);
  await assert.rejects(f.client.request('arm', hash('1')), refusal);
  await chmod(f.ipcPath, 0o600);
});

test('monotonic expiry closes the witness before any late observation can publish', controlled, async (t) => {
  const f = await fixture(t);
  const c = composition(f);
  await c.witness.arm();
  const now = process.hrtime.bigint();
  const mock = t.mock.method(process.hrtime, 'bigint', () => now + BigInt(LINUX_INSTALL_WITNESS_LIMITS.windowMs + 1) * 1_000_000n);
  await assert.rejects(c.witness.observeApplication(c.trial), refusal);
  assert.throws(() => c.witness.receipt(), refusal);
  mock.mock.restore();
});

test('cancelling an in-flight fixed actor discards its late result without stopping the peer', controlled, async (t) => {
  const f = await fixture(t);
  let release;
  let entered;
  const waiting = new Promise((resolve) => { entered = resolve; });
  const c = composition(f, { captureSocketEvidence: async () => {
    entered();
    return new Promise((resolve) => { release = resolve; });
  } });
  await c.witness.arm();
  const observing = c.witness.observeApplication(c.trial);
  await waiting;
  c.witness.close();
  release(f.peer.peerIdentity);
  await assert.rejects(observing, refusal);
  assert.throws(() => c.witness.receipt(), refusal);
});
