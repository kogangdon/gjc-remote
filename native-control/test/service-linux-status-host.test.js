import assert from 'node:assert/strict';
import test from 'node:test';
import { PassThrough } from 'node:stream';
import { existsSync } from 'node:fs';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { computeQualifiedLinuxStatusInternal } from '../src/service-linux-status-host.js';

// Private pre-dispatch models, never first-exec or positive deployment evidence.
const skip = process.platform !== 'linux' || process.getuid() === 0 || process.getuid() !== process.geteuid() ||
  process.getgid() !== process.getegid() || process.getgroups().some((g) => g !== process.getgid());
function operation() {
  const principal = (value) => ({ kind: 'uid', value: `uid:${value}` });
  const roleIds = [1, 2, 3, 4].filter((id) => id !== process.getuid());
  const roles = { management: principal(process.getuid()), bot: principal(roleIds[0]), daemon: principal(roleIds[1]),
    recovery: principal(roleIds[2]), system: principal(0) };
  let reads = 0;
  return { binding: { roles, managementGid: process.getgid() }, seed: { monotonicNs: () => BigInt(++reads) },
    stdin: new PassThrough(), inputGuard: { failed: false }, reads: () => reads };
}

test('qualified reader owns timeout before incomplete input and distinguishes generic cancellation', { skip }, async () => {
  const options = operation(); const abort = new AbortController(); options.signal = abort.signal;
  const pending = computeQualifiedLinuxStatusInternal(options);
  options.stdin.write('{'); assert.ok(options.reads() > 0);
  abort.abort('SIGTERM'); // user-selected string is not evidence of an OS signal
  const result = await pending;
  assert.equal(result.receipt.code, 'SERVICE_ABORTED'); assert.equal(result.exitCode, 1);
  assert.equal(result.receipt.ambiguous, false); assert.equal(options.stdin.destroyed, false);
  options.stdin.destroy();
});

test('qualified reader does not admit actors on malformed input or a different complete role tuple', { skip }, async () => {
  for (const malformed of [true, false]) {
    const options = operation(); const { roles } = options.binding;
    const wrong = { ...roles, bot: roles.daemon, daemon: roles.bot };
    options.stdin.end(malformed ? '{' : canonicalJsonBytes({ schemaVersion: 1, roles: wrong, target: { component: 'bot' } }));
    const result = await computeQualifiedLinuxStatusInternal(options);
    assert.equal(result.receipt.code, malformed ? 'SERVICE_INVALID' : 'SERVICE_ACCESS_DENIED');
    assert.equal(result.exitCode, malformed ? 64 : 1); assert.equal(result.receipt.writes, 0);
    assert.equal(result.receipt.ambiguous, false);
  }
});

test('only the frontend OS-signal controller can supply an already-observed SIGTERM', { skip }, async () => {
  const options = operation(); const osAbort = new AbortController();
  osAbort.abort('SIGTERM');
  const result = await computeQualifiedLinuxStatusInternal({ ...options, processSignal: osAbort.signal });
  assert.equal(result.exitCode, 143);
  assert.equal(result.receipt.code, 'SERVICE_ABORTED');
  assert.equal(result.receipt.writes, 0);
  options.stdin.destroy();
});

test('loss of the fixed bootstrap after START cannot fabricate a clean missing-service receipt', {
  skip: skip || existsSync(new URL('../build/Release/service-status-bridge.node', import.meta.url)),
  timeout: 10000,
}, async () => {
  const options = operation();
  // Private development fixture with no native seed. Nothing is loaded or
  // installed to make this look like a qualified successful observation.
  const policy = { byteLength: 64, sha256: 'c'.repeat(64) };
  Object.assign(options.binding, { generation: 'a'.repeat(64), inventoryWrapperSha256: 'b'.repeat(64),
    privatePolicy: policy, canonicalPolicy: policy });
  options.stdin.end(canonicalJsonBytes({ schemaVersion: 1, roles: options.binding.roles, target: { component: 'bot' } }));
  const result = await computeQualifiedLinuxStatusInternal(options);
  assert.equal(result.exitCode, 1);
  assert.equal(result.receipt.code, 'SERVICE_IO_FAILED');
  assert.equal(result.receipt.ambiguous, true);
});
