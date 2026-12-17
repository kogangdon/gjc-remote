import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { closeSync, copyFileSync, fstatSync, mkdtempSync, openSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { spawnStatusCommandHostInternal, spawnStatusWorkerInternal } from '../src/service-status-host-launch.js';
import { STATUS_MESSAGE_TYPE as T } from '../src/service-status-protocol.js';
import { createStatusTransport } from '../src/service-status-transport.js';

// Compile and execute only as an unprivileged caller, not root on a checkout.
// The test owns these images. It does not qualify them as release artifacts.
const skip = process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch) ||
  process.getuid() === 0 || process.getgid() === 0 || process.getuid() !== process.geteuid() ||
  process.getgid() !== process.getegid() || process.getgroups().some((g) => g !== process.getgid());
const src = fileURLToPath(new URL('../src/', import.meta.url));
const require = createRequire(import.meta.url);

test('fixed Linux worker receives both image descriptors and refuses bad input before loading either', { skip, timeout: 10000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'gjc-worker-fds-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'inert');
  writeFileSync(path, 'not a library');
  const bridgeFd = openSync(path, 'r');
  const addonFd = openSync(path, 'r');
  let child;
  try {
    assert.throws(() => spawnStatusWorkerInternal({ bridgeFd, addonFd: bridgeFd, nonce: '0'.repeat(32) }));
    child = spawnStatusWorkerInternal({ bridgeFd, addonFd, nonce: '0'.repeat(32) });
  } finally { closeSync(addonFd); closeSync(bridgeFd); }
  const closed = once(child, 'close');
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill(); });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  child.stdio[3].resume();
  child.stdin.end('{}');
  assert.deepEqual(await closed, [1, null], stderr);
  const report = JSON.parse(stdout);
  assert.equal(report.computationSettled, false);
  assert.equal(report.protocolSettled, false);
  for (const key of ['bridgeClose', 'moduleClose', 'canonicalModuleClose']) {
    assert.deepEqual(report[key], { attempted: true, explicitlyClosed: true, closeErrno: 0 });
  }
});

test('sealed production H executes by child fd and refuses a different valid target before executable lookup', { skip, timeout: 60000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'gjc-status-host-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const hostPath = join(dir, 'host');
  const bridgePath = join(dir, 'bridge.node');
  execFileSync('c++', ['-std=c++17', '-o', hostPath, join(src, 'service-status-host.cc')], { timeout: 30000 });
  execFileSync('c++', ['-std=c++17', '-shared', '-fPIC', '-DNAPI_VERSION=8', '-I',
    resolve(dirname(process.execPath), '../include/node'), '-o', bridgePath, join(src, 'service-status-bridge.cc')], { timeout: 30000 });
  // Exercise H's own identity check; a launcher's input check cannot establish
  // the credentials that actually reached H. Refusals precede even fd3 access.
  const args = ['--nonce', '0'.repeat(32), '--deadline-ns', '1', '--executable', '/usr/bin/systemctl',
    '--sha256', '0'.repeat(64), '--unit', 'gjc-remote-bot.service'];
  for (const [uid, gid, reason] of [
    [0, process.getgid(), 'HOST_UID'], [process.getuid(), '01', 'HOST_GID'],
    [2147483648, process.getgid(), 'HOST_UID'],
    [process.getuid() === 1 ? 2 : 1, process.getgid(), 'HOST_UID'],
    [process.getuid(), process.getgid() === 1 ? 2 : 1, 'HOST_GID'],
  ]) {
    const refused = spawnSync(hostPath, [...args, '--host-uid', String(uid), '--host-gid', String(gid)],
      { cwd: '/', env: { LC_ALL: 'C' }, encoding: 'utf8', timeout: 3000 });
    assert.equal(refused.status, 2);
    assert.equal(refused.stderr, `STATUS_HOST_${reason}\n`);
  }
  // Real fd3 control socket but deliberately no fd4. H observes EBADF on
  // its checked image close; a successful bulk close_range is not enough.
  const noImage = spawnSync(hostPath, [...args, '--host-uid', String(process.getuid()),
    '--host-gid', String(process.getgid())], { cwd: '/', env: { LC_ALL: 'C' },
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'], encoding: 'utf8', timeout: 3000 });
  assert.equal(noImage.status, 3, noImage.stderr);
  const bridge = require(bridgePath);
  const privateSource = join(dir, 'source');
  copyFileSync(hostPath, privateSource);
  const sourceFd = openSync(privateSource, 'r');
  let image;
  try {
    const ordinary = bridge.createSealedFile(sourceFd, 16 * 1024 * 1024);
    try { assert.equal(fstatSync(ordinary.descriptor()).mode & 0o7777, 0o500); }
    finally { assert.equal(ordinary.close().explicitlyClosed, true); }
    for (const profile of ['command-host\0', 'command-host-extra', 'Command-host', 0o511, null]) {
      assert.throws(() => bridge.createSealedFile(sourceFd, 16 * 1024 * 1024, profile));
    }
    image = bridge.createSealedFile(sourceFd, 16 * 1024 * 1024, 'command-host');
  } finally { closeSync(sourceFd); }
  try {
    const hostImageFd = image.descriptor();
    assert.equal(fstatSync(hostImageFd).mode & 0o7777, 0o511);
    assert.equal(image.seals, 0x3f);
    assert.throws(() => writeSync(hostImageFd, Buffer.from('X'), 0, 1, 0), { code: 'EPERM' });
    writeFileSync(privateSource, 'not an executable');
    const nonce = randomBytes(16);
    const profile = { target: { component: 'bot' }, uid: process.getuid(), gid: process.getgid(), nonce: nonce.toString('hex'),
      deadlineNs: bridge.monotonicNs() + 5_000_000_000n, systemctlSha256: 'a'.repeat(64), hostImageFd };
    for (const invalid of [{ uid: 0 }, { gid: 0 }, { gid: profile.gid + 1 }, { hostImageFd: 2 },
      { nonce: profile.nonce + '\n' }, { systemctlSha256: profile.systemctlSha256 + '\n' }, { deadlineNs: 0n }]) {
      assert.throws(() => spawnStatusCommandHostInternal({ ...profile, ...invalid }));
    }
    const host = spawnStatusCommandHostInternal(profile);
    const closed = once(host, 'close');
    const watchdog = setTimeout(() => host.kill('SIGKILL'), 7000);
    let stderr = '';
    host.stdout.resume();
    host.stderr.setEncoding('utf8').on('data', (part) => { stderr += part; });
    const events = [];
    const args = ['/usr/bin/systemctl', 'show', `gjc-remote-daemon@test-${'0'.repeat(64)}.service`,
      '--property=LoadState,ActiveState,SubState,MainPID'];
    const word = (value) => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(value); return bytes; };
    const payload = Buffer.concat([word(args.length), ...args.flatMap((arg) => [word(arg.length), Buffer.from(arg)])]);
    let refused;
    const transport = createStatusTransport({ stream: host.stdio[3], role: 'requester', ownership: 'owned', nonce,
      onEvent(event) {
        events.push(event.type);
        if (event.type === T.RESULT && event.requestId === 1n) transport.enqueue({ type: T.INVOKE, requestId: 2n, payload });
        else if (event.type === T.RESULT) { refused = Buffer.from(event.payload); transport.done(); }
      } });
    try {
      transport.enqueue({ type: T.CHECK, requestId: 1n, payload: Buffer.alloc(0) });
      assert.deepEqual(await closed, [0, null], stderr);
      await transport.ownershipSettled;
      assert.deepEqual(events, [T.RESULT, T.RESULT, T.ACK]);
      assert.equal(refused.length, 40);
      assert.equal(refused.readUInt32BE(4), 3); // launch refusal, not a reaped command
      assert.equal(refused.readUInt32BE(8), 10); // refused during argument admission
      assert.equal(refused.readUInt32BE(12), 0);
      assert.equal(refused.readUInt32BE(24), 4 | 16 | 32); // empty/ECHILD/closed; no qualification or GO
      assert.equal(transport.evidence.protocolSettled, true);
      assert.equal(transport.evidence.readableEnded, true);
      assert.equal(transport.evidence.closeObserved, true);
      assert.equal(transport.evidence.failure, null);
      assert.equal(stderr, '');
    } finally {
      clearTimeout(watchdog);
      if (host.pid && host.exitCode === null && host.signalCode === null) { host.kill('SIGKILL'); await closed; }
      transport.dispose();
    }
  } finally { assert.equal(image.close().explicitlyClosed, true); }
});
