import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, mkdir, realpath, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { buildServiceStatusReceipt } from '../../shared/service-lifecycle-envelope.js';
import { serviceReceiptBytes } from '../../native-control/src/service-cli.js';
import { classifyBotObservation, verifyBotStatus } from '../linux-status-oracle.mjs';
import {
  checkCliResult, checkFixtureScenario, checkGuest, checkPackageBin, cliEnvironment,
  validateCheckoutSnapshot, validateInvocation, validatePasswd,
} from '../verify-linux-status.mjs';

const commit = 'a'.repeat(40);
const root = '/trusted/source';
const index = [
  'scripts/verify-linux-status.mjs', 'scripts/linux-status-oracle.mjs',
  'native-control/package.json', 'native-control/src/service-entrypoint.js', 'shared/package.json',
].map((file) => `H ${file}\0`).join('');
const snapshot = { top: `${root}\n`, head: `${commit}\n`, index, status: '' };
const observedAtMs = 1_000;
const observation = { load: 'not-found', active: 'inactive', sub: 'dead', fragment: '', pid: 0, unitFileState: '' };
function receipt(time = observedAtMs) {
  return serviceReceiptBytes({
    status: 'ok', operation: 'status', writes: 0,
    receipt: buildServiceStatusReceipt({
      component: 'bot', serviceKey: 'bot', platform: 'linux', architecture: 'x64',
      serviceGeneration: 0, manifestFingerprint: null, resourceProof: null, transactionFingerprint: null,
      ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
      startupEvidence: 'none', connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
      supervisorProvenance: 'not-applicable', recovery: 'clean', observedAtMs: time,
    }),
  });
}
function cli(patch = {}) {
  return { status: 0, signal: null, error: null, stdout: receipt(), stderr: Buffer.alloc(0), ...patch };
}
function refused(code = 'SERVICE_UNSUPPORTED') {
  return Buffer.from(`${JSON.stringify({ status: 'refused', operation: 'status', code, writes: 0, ambiguous: false })}\n`);
}
const accounts = 'gjc-status-test:x:1000:1000::/home/gjc-status-test:/bin/bash\n' +
  'daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nbin:x:2:2::/bin:/usr/sbin/nologin\n' +
  'sys:x:3:3::/dev:/usr/sbin/nologin\nroot:x:0:0::/root:/bin/bash\n';

test('only an exact commit and one fixed scenario are admitted, without path or shell input', () => {
  for (const scenario of ['absent', 'running', 'stopped']) {
    assert.deepEqual(validateInvocation([commit, scenario]), { commit, scenario });
  }
  for (const argv of [[], [commit], [commit, 'absent', 'extra'], ['b'.repeat(39), 'absent'],
    ['A'.repeat(40), 'absent'], [` ${commit}`, 'absent'], [`${commit}\n`, 'absent'], [commit, 'absent\n'],
    ['/tmp/archive', 'absent'], [commit, 'status'], [commit, '--running'],
    [{ toString: () => commit }, 'absent']]) {
    assert.throws(() => validateInvocation(argv), { code: 'LINUX_STATUS_USAGE', verdict: 'BLOCKED' });
  }
});

test('only the x64 Linux management UID can enter guest verification; root is not an exception', () => {
  assert.doesNotThrow(() => checkGuest('linux', 'x64', 1000, '26.0.0'));
  for (const [platform, architecture, uid] of [['linux', 'x64', 0], ['linux', 'x64', 1],
    ['linux', 'x64', 2], ['linux', 'x64', 3], ['linux', 'x64', null],
    ['linux', 'arm64', 1000], ['win32', 'x64', 1000]]) {
    assert.throws(() => checkGuest(platform, architecture, uid, '26.0.0'),
      { code: 'LINUX_STATUS_GUEST_REQUIRED', verdict: 'BLOCKED' });
  }
  for (const version of ['22.0.0', '25.9.0', 'invalid']) {
    assert.throws(() => checkGuest('linux', 'x64', 1000, version),
      { code: 'LINUX_STATUS_NODE_REQUIRED', verdict: 'BLOCKED' });
  }
});

test('a different independently observed fixture is BLOCKED, not a product failure', () => {
  const actual = classifyBotObservation(observation);
  assert.doesNotThrow(() => checkFixtureScenario(actual, 'absent'));
  for (const expected of ['running', 'stopped']) {
    assert.throws(() => checkFixtureScenario(actual, expected),
      { code: 'LINUX_STATUS_FIXTURE_MISMATCH', verdict: 'BLOCKED' });
  }
});

test('wrong HEAD, dirty tracked files and hidden index flags cannot reach the CLI', () => {
  assert.doesNotThrow(() => validateCheckoutSnapshot(root, commit, snapshot));
  for (const head of [`${'b'.repeat(40)}\n`, `${commit}\n${commit}\n`, `${commit} \n`]) {
    assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, head }), { code: 'LINUX_STATUS_COMMIT_MISMATCH' });
  }
  for (const status of [' M native-control/src/service-entrypoint.js\0', 'M  shared/protocol.js\0', 'D  bot/src/bot.js\0',
    '?? native-control/src/injected.js\0', '!! native-control/src/ignored.env\0', '?? scripts/stale-verifier.mjs\0']) {
    assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, status }));
  }
  for (const flag of ['h', 'S', 's']) {
    assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, index: index.replace(/^H /, `${flag} `) }),
      { code: 'LINUX_STATUS_TRACKED_HIDDEN' });
  }
  assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, index: 'H unrelated.js\0' }),
    { code: 'LINUX_STATUS_CHECKOUT_INVALID' });
  assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, top: '/archived/source\n' }),
    { code: 'LINUX_STATUS_CHECKOUT_INVALID' });
});

test('only explicitly excluded dependency/build outputs may be untracked or ignored', () => {
  for (const file of ['node_modules/', 'native-control/node_modules/', 'shared/node_modules/', 'native-control/build/']) {
    assert.doesNotThrow(() => validateCheckoutSnapshot(root, commit, { ...snapshot, status: `!! ${file}\0` }));
  }
  for (const file of ['native-control/src/node_modules/', 'scripts/node_modules/', '.env', '.gjc/',
    'native-control/release-keys/local-dev.json', 'native-control/build/../src/injected.js']) {
    assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, status: `!! ${file}\0` }),
      { code: 'LINUX_STATUS_UNTRACKED_SOURCE' });
  }
  assert.throws(() => validateCheckoutSnapshot(root, commit, { ...snapshot, status: '?? partial.js' }),
    { code: 'LINUX_STATUS_CHECKOUT_INVALID' });
});

test('fixed role UIDs must be unique and management must be gjc-status-test, not an alias', () => {
  assert.doesNotThrow(() => validatePasswd(accounts));
  for (const text of [accounts.replace('gjc-status-test:', 'another-user:'),
    accounts.replace('sys:x:3:3::/dev:/usr/sbin/nologin\n', ''),
    `${accounts}alias:x:1000:1000::/:/bin/false\n`, `${accounts}root:x:44:44::/:/bin/false\n`,
    accounts.replace('bin:x:2:', 'bin:x:02:'), accounts.replace('sys:x:3:', 'sys:x:1003:'),
    accounts.replaceAll('\n', '\r\n')]) {
    assert.throws(() => validatePasswd(text), { code: 'LINUX_STATUS_ROLE_ACCOUNTS', verdict: 'BLOCKED' });
  }
});

test('an otherwise matching, fingerprint-valid status cannot be replayed outside the CLI guest-clock window', () => {
  const stdout = receipt();
  assert.doesNotThrow(() => verifyBotStatus(stdout, observation, 'absent', 'x64'));
  for (const [before, after] of [[999, 1_001], [1_000, 1_000]]) {
    assert.doesNotThrow(() => checkCliResult(cli({ stdout }), before, after));
  }
  for (const [before, after] of [[1_001, 1_002], [998, 999]]) {
    assert.throws(() => checkCliResult(cli({ stdout }), before, after),
      { code: 'LINUX_STATUS_RECEIPT_STALE', verdict: 'FAIL' });
  }
  assert.throws(() => checkCliResult(cli(), 1_001, 1_000), { code: 'LINUX_STATUS_CLOCK_INVALID', verdict: 'BLOCKED' });
});

test('signals, start errors, timeouts, stderr, malformed/empty output and nonzero exits never pass', () => {
  const cases = [
    [{ signal: 'SIGTERM', status: null }, 'LINUX_STATUS_CLI_SIGNAL', 'FAIL'],
    [{ signal: 'SIGKILL', status: 0 }, 'LINUX_STATUS_CLI_SIGNAL', 'FAIL'],
    [{ error: { code: 'ENOENT' }, status: null }, 'LINUX_STATUS_CLI_UNAVAILABLE', 'BLOCKED'],
    [{ error: { code: 'ETIMEDOUT' }, status: null }, 'LINUX_STATUS_CLI_TIMEOUT', 'FAIL'],
    [{ error: { code: 'ENOBUFS' }, status: null }, 'LINUX_STATUS_CLI_OUTPUT_LIMIT', 'FAIL'],
    [{ stderr: Buffer.from('\n') }, 'LINUX_STATUS_CLI_STDERR', 'FAIL'],
    [{ status: 7 }, 'LINUX_STATUS_CLI_EXIT', 'FAIL'],
    [{ stdout: Buffer.alloc(0) }, 'LINUX_STATUS_CLI_RECEIPT', 'FAIL'],
    [{ stdout: Buffer.from('{') }, 'LINUX_STATUS_CLI_RECEIPT', 'FAIL'],
    [{ stdout: Buffer.from('null\n') }, 'LINUX_STATUS_CLI_RECEIPT', 'FAIL'],
    [{ stdout: Buffer.from([0xff]) }, 'LINUX_STATUS_CLI_RECEIPT', 'FAIL'],
    [{ stdout: Buffer.alloc(65_537, 0x61) }, 'LINUX_STATUS_CLI_OUTPUT_LIMIT', 'FAIL'],
  ];
  for (const [patch, code, verdict] of cases) {
    assert.throws(() => checkCliResult(cli(patch), 999, 1_001), { code, verdict });
  }
});

test('actual SERVICE_* refusal and exit survive sanitization, including a false zero exit', () => {
  for (const status of [0, 4, 64]) {
    assert.throws(() => checkCliResult(cli({ status, stdout: refused() }), 999, 1_001),
      { code: 'LINUX_STATUS_CLI_REFUSED', verdict: 'FAIL', cliExit: status, cliCode: 'SERVICE_UNSUPPORTED' });
  }
  assert.throws(() => checkCliResult(cli({ status: 4, stdout: refused('SERVICE_ACCESS_DENIED'), stderr: Buffer.from('private detail') }), 999, 1_001),
    { code: 'LINUX_STATUS_CLI_STDERR', cliExit: 4, cliCode: 'SERVICE_ACCESS_DENIED' });
  assert.throws(() => checkCliResult(cli({ status: 4, stdout: refused('SERVICE_SECRET\nprivate detail') }), 999, 1_001), (error) => {
    assert.equal(error.verdict, 'FAIL');
    assert.equal(error.cliExit, 4);
    assert.equal(Object.hasOwn(error, 'cliCode'), false);
    assert.equal(error.message.includes('private detail'), false);
    return true;
  });
  assert.throws(() => checkCliResult(cli({ status: 4, stdout: refused('SERVICE_UNSUPPORTED\n') }), 999, 1_001), (error) => {
    assert.equal(Object.hasOwn(error, 'cliCode'), false);
    return true;
  });
});

test('the package bin must resolve exactly to this checkout entrypoint, not a stale checkout or wrapper', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'gjc-linux-status-bin-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const sourceRoot = await realpath(directory);
  const source = join(sourceRoot, 'native-control', 'src', 'service-entrypoint.js');
  const other = join(sourceRoot, 'other-entrypoint.js');
  const manifest = join(sourceRoot, 'native-control', 'package.json');
  const bin = join(sourceRoot, 'node_modules', '.bin', 'gjc-remote-service');
  await mkdir(join(sourceRoot, 'native-control', 'src'), { recursive: true });
  await mkdir(join(sourceRoot, 'node_modules', '.bin'), { recursive: true });
  await writeFile(source, '#!/usr/bin/env node\n', { mode: 0o755 });
  await chmod(source, 0o755);
  await writeFile(other, '#!/usr/bin/env node\n', { mode: 0o755 });
  await writeFile(manifest, JSON.stringify({ bin: { 'gjc-remote-service': './src/service-entrypoint.js' } }));
  try { await symlink(source, bin, 'file'); }
  catch (error) {
    if (process.platform === 'win32' && error.code === 'EPERM') {
      t.skip('Windows requires symlink privilege; Linux guest runs this identity check');
      return;
    }
    throw error;
  }
  await assert.doesNotReject(checkPackageBin(sourceRoot));
  await unlink(bin);
  await symlink(other, bin, 'file');
  await assert.rejects(checkPackageBin(sourceRoot), { code: 'LINUX_STATUS_BIN_MISMATCH', verdict: 'BLOCKED' });
  await unlink(bin);
  await writeFile(bin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await assert.rejects(checkPackageBin(sourceRoot), { code: 'LINUX_STATUS_BIN_MISMATCH' });
  await unlink(bin);
  await symlink(source, bin, 'file');
  await writeFile(manifest, JSON.stringify({ bin: { 'gjc-remote-service': './src/stale-entrypoint.js' } }));
  await assert.rejects(checkPackageBin(sourceRoot), { code: 'LINUX_STATUS_BIN_MISMATCH' });
  await unlink(bin);
  await assert.rejects(checkPackageBin(sourceRoot), { code: 'LINUX_STATUS_BIN_MISMATCH' });
  if (process.platform === 'linux') {
    await mkdir(join(sourceRoot, 'shared'));
    await mkdir(join(sourceRoot, 'node_modules', '@gjc-remote'));
    await symlink(join(sourceRoot, 'shared'), join(sourceRoot, 'node_modules', '@gjc-remote', 'shared'), 'dir');
    const env = await cliEnvironment(sourceRoot);
    assert.deepEqual(env.PATH.split(':'), [dirname(await realpath(process.execPath)), join(sourceRoot, 'node_modules', '.bin')]);
    for (const name of ['NODE_OPTIONS', 'NODE_PATH', 'LD_PRELOAD', 'BASH_ENV', 'ENV', 'GIT_CONFIG']) {
      assert.equal(Object.hasOwn(env, name), false);
    }
    // No stand-in CLI is executed: removal must be ENOENT, never a global
    // installation from /usr/bin, /bin, or inherited PATH.
    const missing = spawnSync('gjc-remote-service', ['status'], {
      cwd: sourceRoot, env, encoding: 'utf8', timeout: 5_000, maxBuffer: 4_096,
    });
    assert.equal(missing.error?.code, 'ENOENT');
    assert.equal(missing.status, null);
    assert.equal(missing.stdout ?? '', '');
  }
});

test('public invalid-invocation receipt is exactly one bounded JSON line with actual euid and a nonzero exit', () => {
  const runner = fileURLToPath(new URL('../verify-linux-status.mjs', import.meta.url));
  const child = spawnSync(process.execPath, [runner, 'wrong-sha', 'absent'], {
    encoding: 'utf8', timeout: 5_000, maxBuffer: 4_096,
    env: { PATH: process.env.PATH ?? '', SystemRoot: process.env.SystemRoot ?? '' },
  });
  assert.ifError(child.error);
  assert.equal(child.signal, null);
  assert.equal(child.status, 2);
  assert.equal(child.stderr, '');
  const expected = {
    schemaVersion: 1, kind: 'linux-status-verification', commit: null, scenario: null,
    verdict: 'BLOCKED', code: 'LINUX_STATUS_USAGE',
    uid: typeof process.geteuid === 'function' ? process.geteuid() : null,
  };
  assert.equal(child.stdout, `${JSON.stringify(expected)}\n`);
  assert.deepEqual(JSON.parse(child.stdout), expected);
});

test('a direct root guest invocation is BLOCKED with exit 2 before reading or running the candidate',
  { skip: process.platform !== 'linux' || process.geteuid() !== 0 }, () => {
    const runner = fileURLToPath(new URL('../verify-linux-status.mjs', import.meta.url));
    const child = spawnSync(process.execPath, [runner, commit, 'absent'], {
      encoding: 'utf8', timeout: 5_000, maxBuffer: 4_096, env: { PATH: '/usr/bin:/bin' },
    });
    assert.ifError(child.error);
    assert.equal(child.signal, null);
    assert.equal(child.status, 2);
    assert.equal(child.stderr, '');
    assert.equal(child.stdout, `${JSON.stringify({
      schemaVersion: 1, kind: 'linux-status-verification', commit, scenario: 'absent',
      verdict: 'BLOCKED', code: 'LINUX_STATUS_GUEST_REQUIRED', uid: 0,
    })}\n`);
  });
