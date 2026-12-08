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
import { spawnStatusCommandHostInternal } from '../src/service-status-host-launch.js';
import { STATUS_MESSAGE_TYPE as T } from '../src/service-status-protocol.js';
import { createStatusTransport } from '../src/service-status-transport.js';

// Compile and execute only as an unprivileged caller, not root on a checkout.
// The test owns these images. It does not qualify them as release artifacts.
const skip = process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch) ||
  process.getuid() === 0 || process.getgid() === 0 || process.getuid() !== process.geteuid() ||
  process.getgid() !== process.getegid() || process.getgroups().some((g) => g !== process.getgid());
const src = fileURLToPath(new URL('../src/', import.meta.url));
const require = createRequire(import.meta.url);

test('sealed production H executes by child fd, admits CHECK and closes without a service invocation', { skip, timeout: 60000 }, async (t) => {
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
    '--sha256', '0'.repeat(64)];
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
    const profile = { uid: process.getuid(), gid: process.getgid(), nonce: nonce.toString('hex'),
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
    const transport = createStatusTransport({ stream: host.stdio[3], role: 'requester', ownership: 'owned', nonce,
      onEvent(event) { events.push(event.type); if (event.type === T.RESULT) transport.done(); } });
    try {
      transport.enqueue({ type: T.CHECK, requestId: 1n, payload: Buffer.alloc(0) });
      assert.deepEqual(await closed, [0, null], stderr);
      await transport.ownershipSettled;
      assert.deepEqual(events, [T.RESULT, T.ACK]);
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
