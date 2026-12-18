import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { closeSync, openSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';

const supported = process.platform === 'linux' && process.getuid() !== 0 &&
  process.getuid() === process.geteuid() && process.getgid() === process.getegid();
const linuxOnly = { skip: supported ? false : 'requires an ordinary nonroot Linux account' };

async function build(t, source) {
  const cwd = await mkdtemp(join(tmpdir(), 'gjc-host-state-'));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const executable = join(cwd, 'service-host-state');
  const result = spawnSync('g++', [
    '-std=c++17', '-Wall', '-Wextra', '-O2', '-fstack-protector-strong', '-fPIE', '-pie',
    '-Wl,-z,relro,-z,now,-z,noexecstack', fileURLToPath(new URL(source, import.meta.url)),
    '-o', executable, '-lacl',
  ], { cwd, timeout: 60000, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return (input, args = []) => {
    // Extra arguments are rejected before stdin is read. Preload the valid
    // request so a fast exit cannot race the parent's pipe write (EPIPE).
    let fd;
    let run;
    try {
      if (args.length) {
        const path = join(cwd, 'request.json');
        writeFileSync(path, input, { mode: 0o600 });
        fd = openSync(path, 'r');
      }
      const io = fd === undefined ? { input } : { stdio: [fd, 'pipe', 'pipe'] };
      run = spawnSync(executable, args, { cwd, ...io, timeout: 30000 });
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
    assert.ifError(run.error);
    assert.equal(run.signal, null, run.stderr.toString());
    assert.equal(run.stderr.toString(), '');
    return run;
  };
}

test('host-state native operation: retained joins, no-replace races and partial effects', linuxOnly, async (t) => {
  const run = await build(t, './service-host-state.test.cc');
  const { status, stdout } = run();
  assert.equal(status, 0);
  const lines = stdout.toString().split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines.pop(), '');
  for (const line of lines) {
    const reply = parseCanonicalJsonBytes(Buffer.from(line));
    assert.match(reply.device, /^(0|[1-9][0-9]*)$/);
    assert.match(reply.inode, /^[1-9][0-9]*$/);
    assert.ok(Number.isSafeInteger(reply.writes) && reply.writes >= 7);
    assert.deepEqual({ ...reply, cleanup: { ...reply.cleanup } }, {
      schemaVersion: 1, status: 'prepared', ambiguous: false, writes: reply.writes,
      cleanup: { temporary: 'removed', descriptors: 'closed' },
      path: '/var/lib/gjc-remote/host-state', device: reply.device, inode: reply.inode,
      mode: 16832, owner: 'uid:1003',
    });
  }
});

test('production host-state executable: exact request grammar, no options and no nonroot authority', linuxOnly, async (t) => {
  const run = await build(t, '../src/service-host-state.cc');
  const uid = (id) => ({ kind: 'uid', value: `uid:${id}` });
  const controlRoot = {
    platform: 'linux', path: '/var/lib/gjc-remote/service-control', device: '1', inode: '2',
    rootNonce: 'c'.repeat(32),
    roles: { system: uid(0), management: uid(1000), bot: uid(1001), daemon: uid(1003), recovery: uid(1002) },
  };
  const request = (changes = {}) => canonicalJsonBytes({ schemaVersion: 1, controlRoot: { ...controlRoot, ...changes } }).toString();
  const valid = request();
  function refused(input, code = 'SERVICE_INVALID', args = []) {
    const { status, stdout } = run(input, args);
    assert.equal(status, 1);
    assert.equal(stdout.toString(), canonicalJsonBytes({
      schemaVersion: 1, status: 'refused', code, writes: 0, ambiguous: false,
      cleanup: { temporary: 'absent', descriptors: 'closed' },
    }).toString() + '\n');
  }
  refused(valid, 'SERVICE_ACCESS_DENIED');
  refused(request({ device: '0', inode: '18446744073709551615',
    roles: { ...controlRoot.roles, bot: uid(4294967294) } }), 'SERVICE_ACCESS_DENIED');
  refused(valid, 'SERVICE_INVALID', ['--help']);
  for (const input of [
    '', ' '.repeat(16385), `${valid}\n`, ` ${valid}`, valid.slice(0, -1), `${valid}\0`,
    valid.replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1'),
    valid.replace('"schemaVersion":1', '"schemaVersion":1.0'),
    valid.replace('"kind":"uid"', '"kind":"uid","kind":"uid"'),
    valid.replace('"kind":"uid","value":"uid:1001"', '"value":"uid:1001","kind":"uid"'),
    valid.replace('uid:1001', 'uid:01001'), valid.replace('uid:1001', 'uid:4294967295'),
    valid.replace('uid:1001', 'uid:1002'), valid.replace('uid:0', 'uid:1004'),
    valid.replace('"uid"', '"gid"'), valid.replace('"linux"', '"linu\\u0078"'),
    request({ device: '18446744073709551616' }), request({ inode: '-1' }), request({ inode: '01' }),
    request({ rootNonce: 'C'.repeat(32) }), request({ rootNonce: 'a'.repeat(31) }),
    request({ platform: 'win32' }), request({ path: '/tmp/control' }), request({ fd: 3 }),
    request({ command: 'prepare' }), request({ argv: [] }), request({ options: {} }),
  ]) refused(input);
});
