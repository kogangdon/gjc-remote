import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, mkdir, realpath, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { buildServiceStatusReceipt, serviceKeyForTarget } from '../../shared/service-lifecycle-envelope.js';
import { canonicalJsonBytes } from '../../shared/strict-json.js';
import {
  classifyBotObservation, installedManagerArgv, INSTALLED_MANAGER_PROPERTIES, INSTALLED_STATUS_CELLS, verifyBotStatus,
} from '../linux-status-oracle.mjs';
import {
  checkCliResult, checkFixtureScenario, checkGuest, checkPackageBin, checkVerifierBoundary, cliEnvironment, collectInstalledStatusCase,
  validateCheckoutSnapshot, validateInvocation, validatePasswd,
} from '../verify-linux-status.mjs';
import { evaluateGate, runInstalledStatusCases } from '../linux-status-gate.mjs';

const commit = 'a'.repeat(40);
const root = '/trusted/source';
const index = [
  'scripts/verify-linux-status.mjs', 'scripts/linux-status-oracle.mjs',
  'native-control/package.json', 'native-control/src/service-entrypoint.js', 'shared/package.json',
].map((file) => `H ${file}\0`).join('');
const snapshot = { top: `${root}\n`, head: `${commit}\n`, index, status: '' };
const observedAtMs = 1_000;
const observation = { load: 'not-found', active: 'inactive', sub: 'dead', fragment: '', pid: 0, unitFileState: '' };
function serviceReceiptBytes(value) {
  return Buffer.concat([canonicalJsonBytes(value), Buffer.from('\n')]);
}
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

function testQualification() {
  return { commit, profile: 'test-profile', generation: 'test-generation', architecture: 'x64', executionDomain: 'test-domain',
    ...Object.fromEntries(['immutableScope', 'firstExec', 'inventory', 'runtimeClosure', 'seed', 'addonPolicy', 'hostPolicy',
      'systemctlClosure'].map((key) => [`${key}Sha256`, 'e'.repeat(64)])) };
}

function installedCase(cellName) {
  const cell = INSTALLED_STATUS_CELLS.find((entry) => entry.cell === cellName);
  const absent = cell.scenario === 'absent';
  const target = cell.component === 'bot' ? { component: 'bot' } : { component: 'daemon', hostId: 'matrix-host' };
  const serviceKey = serviceKeyForTarget(target);
  return { cell: cellName, qualification: testQualification(),
    caller: cell.caller === 'root' ? { kind: 'root', name: 'root', uid: 0, gid: 0, groups: [0] } :
      { kind: 'management', name: 'gjc-status-test', uid: 1000, gid: 1000, groups: [1000] },
    roles: { bot: 1, daemon: 2, management: 1000, recovery: 3, system: 0 }, hostCredentials: { uid: 1000, gid: 1000, groups: [] },
    target, serviceKey, unit: cell.component === 'bot' ? 'gjc-remote-bot.service' : `gjc-remote-daemon@${serviceKey}.service`,
    scenario: cell.scenario, activation: absent ? 'disabled-not-startable' : 'enabled',
    proof: { serviceGeneration: absent ? 0 : 7, manifestFingerprint: absent ? null : 'a'.repeat(64), resourceProof: absent ? null : 'b'.repeat(64),
      applicationManifestFingerprint: absent ? null : 'c'.repeat(64), applicationExecutableSha256: absent ? null : 'd'.repeat(64) },
    objects: { store: '1'.repeat(64), unit: absent ? null : '2'.repeat(64), template: cell.component === 'bot' ? null : '3'.repeat(64),
      dropIn: absent || cell.component === 'bot' ? null : '4'.repeat(64), protectedProof: absent ? null : '5'.repeat(64) } };
}

function installedObservation(expected, { collectionId, phase }) {
  const absent = expected.scenario === 'absent';
  const running = expected.scenario === 'running';
  const manager = absent ? { ...observation } : { load: 'loaded', active: running ? 'active' : 'inactive', sub: running ? 'running' : 'dead',
    pid: running ? 4321 : 0, unitFileState: 'enabled',
    fragment: `/etc/systemd/system/${expected.target.component === 'bot' ? expected.unit : 'gjc-remote-daemon@.service'}` };
  const properties = Object.fromEntries((absent ? ['LoadState', 'ActiveState', 'SubState', 'MainPID'] : INSTALLED_MANAGER_PROPERTIES).map((key) => [key, '']));
  Object.assign(properties, { LoadState: manager.load, ActiveState: manager.active, SubState: manager.sub, MainPID: String(manager.pid) });
  if (!absent) Object.assign(properties, { UnitFileState: 'enabled', FragmentPath: manager.fragment,
    DropInPaths: expected.target.component === 'bot' ? '' : `/etc/systemd/system/${expected.unit}.d/50-gjc-release.conf`, NeedDaemonReload: 'no',
    UID: String(expected.roles[expected.target.component]), InvocationID: running ? 'f'.repeat(32) : '',
    ControlGroup: running ? `/system.slice/${expected.unit}` : '' });
  return { collectionId, phase, qualification: testQualification(), target: structuredClone(expected.target), serviceKey: expected.serviceKey,
    unit: expected.unit, manager, managerOutput: Object.entries(properties).map(([key, value]) => `${key}=${value}\n`).join(''),
    proof: structuredClone(expected.proof), objects: structuredClone(expected.objects),
    runtime: { bootId: '01234567-89ab-cdef-0123-456789abcdef', invocationId: running ? 'f'.repeat(32) : null, pid: manager.pid,
      startTicks: running ? '1234' : null, cgroup: running ? `/system.slice/${expected.unit}` : null,
      executableSha256: running ? 'd'.repeat(64) : null, quiescent: !running } };
}

function installedReceipt(expected, patch = {}) {
  const absent = expected.scenario === 'absent';
  return serviceReceiptBytes({ status: 'ok', operation: 'status', writes: 0, receipt: buildServiceStatusReceipt({
    component: expected.target.component, serviceKey: expected.serviceKey, platform: 'linux', architecture: 'x64',
    serviceGeneration: absent ? 0 : 7, manifestFingerprint: absent ? null : 'a'.repeat(64), resourceProof: absent ? null : 'b'.repeat(64),
    transactionFingerprint: null, ownership: absent ? 'absent' : 'owned', service: absent ? 'missing' : expected.scenario,
    activation: expected.activation, tree: absent ? 'empty' : 'unknown', startupEvidence: absent ? 'none' : 'unavailable',
    connectivityObservation: 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown', supervisorProvenance: 'not-applicable',
    recovery: 'clean', observedAtMs, ...patch }) });
}

// These explicit mock adapters are only in-process comparison tests. No fixture,
// privileged launch, issuer or installed-product acceptance is exercised here.
function independentFixture(t, overrides = {}) {
  if (typeof process.geteuid === 'function' && process.geteuid() === 0) t.mock.method(process, 'geteuid', () => 1000);
  const events = [];
  const independent = {
    auditCandidate: async (expected, context) => { events.push([expected.cell, `audit-${context.phase}`]); return testQualification(); },
    observe: async (expected, context) => {
      events.push([expected.cell, context.phase]);
      const value = installedObservation(expected, context);
      return overrides.observation ? overrides.observation(value, expected, context) : value;
    },
    invokeSubject: async (command, input, { expected }) => {
      events.push([expected.cell, 'subject']);
      assert.deepEqual(command, { executable: 'gjc-remote-service', args: ['status'], cwd: '/', shell: false });
      const request = JSON.parse(input.toString('utf8'));
      assert.deepEqual(request.target, expected.target);
      assert.deepEqual(request.roles.management, { kind: 'uid', value: 'uid:1000' });
      const result = { status: 0, signal: null, error: null, stdout: installedReceipt(expected), stderr: Buffer.alloc(0) };
      return overrides.result ? overrides.result(result, expected) : result;
    },
    observeInvocation: async (expected, context) => {
      events.push([expected.cell, 'invocation']);
      const observed = installedObservation(expected, { ...context, phase: 'before' });
      const caller = expected.caller;
      const value = { collectionId: context.collectionId, qualification: testQualification(),
        caller: { uid: caller.uid, euid: caller.uid, gid: caller.gid, egid: caller.gid, groups: [...caller.groups] },
        roles: { bot: 1, daemon: 2, management: 1000, recovery: 3, system: 0 }, hostCredentials: { uid: 1000, gid: 1000, groups: [] },
        target: observed.target, serviceKey: observed.serviceKey, unit: observed.unit, command: context.command,
        requestSha256: context.requestSha256, resultSha256: context.resultSha256,
        commands: Array.from({ length: 2 }, () => ({ argv: installedManagerArgv(expected), status: 0, signal: null,
          stdout: observed.managerOutput, stderr: '', writes: 0 })), settlement: { evidenceSha256: '8'.repeat(64), writes: 0, elapsedNs: '42' } };
      return overrides.invocation ? overrides.invocation(value, expected) : value;
    },
  };
  return { independent, events };
}

test('installed collection refuses a root verifier before importing oracle code or calling external interfaces', async () => {
  assert.throws(() => checkVerifierBoundary('linux', 0), { code: 'LINUX_STATUS_UNPRIVILEGED_VERIFIER_REQUIRED' });
  assert.doesNotThrow(() => checkVerifierBoundary('linux', 1000));
  assert.doesNotThrow(() => checkVerifierBoundary('win32', null));
  if (process.platform !== 'linux' || process.geteuid() !== 0) return;
  const interfaces = Object.fromEntries(['auditCandidate', 'observe', 'invokeSubject', 'observeInvocation'].map((key) => [key, assert.fail]));
  const row = await collectInstalledStatusCase(installedCase('M01'), interfaces);
  assert.equal(row.verdict, 'BLOCKED');
  assert.equal(row.code, 'LINUX_STATUS_UNPRIVILEGED_VERIFIER_REQUIRED');
  assert.equal(row.attempted, false);
});

test('root subject is only fixed by-name status with canonical stdin; source audit and parsing remain unprivileged', async (t) => {
  const { independent, events } = independentFixture(t);
  const row = await collectInstalledStatusCase(installedCase('M05'), independent);
  assert.equal(row.verdict, 'PASS');
  assert.equal(row.attempted, true);
  assert.deepEqual(events, ['audit-before', 'before', 'subject', 'after', 'audit-after', 'invocation'].map((phase) => ['M05', phase]));
  assert.equal(row.evidence.invocation.caller.euid, 0);
  assert.equal(row.evidence.invocation.command.executable, 'gjc-remote-service');
  assert.equal(Object.hasOwn(row.evidence.invocation.command, 'checkout'), false);
});

test('invalid declared caller/H groups or GID block before any independent interface or subject invocation', async (t) => {
  const { independent, events } = independentFixture(t);
  for (const mutate of [
    (value) => { value.caller.groups = [0, 1000]; },
    (value) => { value.caller.groups = [1001]; },
    (value) => { value.caller.groups = [1000, 1000, 1001]; },
    (value) => { value.caller.gid = 1001; },
    (value) => { value.hostCredentials.gid = 0; value.caller.gid = 0; value.caller.groups = []; },
    (value) => { value.hostCredentials.gid = 0x80000000; value.caller.gid = 0x80000000; value.caller.groups = []; },
    (value) => { value.hostCredentials.uid = 0x80000000; value.roles.management = 0x80000000; value.caller.uid = 0x80000000; },
    (value) => { value.hostCredentials.groups = [0]; },
    (value) => { value.hostCredentials.groups = [1000, 1001]; },
    (value) => { value.hostCredentials.groups = [1000, 1000, 1001]; },
  ]) {
    const expected = installedCase('M07');
    mutate(expected);
    const row = await collectInstalledStatusCase(expected, independent);
    assert.equal(row.verdict, 'BLOCKED');
    assert.equal(row.code, 'LINUX_STATUS_EXPECTATION_INVALID');
    assert.equal(row.attempted, false);
  }
  const rootProfile = installedCase('M01');
  rootProfile.hostCredentials.gid = 0;
  const rootRow = await collectInstalledStatusCase(rootProfile, independent);
  assert.equal(rootRow.verdict, 'BLOCKED');
  assert.equal(rootRow.code, 'LINUX_STATUS_EXPECTATION_INVALID');
  assert.equal(rootRow.attempted, false);
  assert.deepEqual(events, []);
});

test('valid primary-GID group entries require matching observed facts after duplicate normalization', async (t) => {
  for (const callerGroups of [[], [2000], [2000, 2000]]) for (const hostGroups of [[], [2000], [2000, 2000]]) {
    const expected = installedCase('M07');
    expected.caller.gid = 2000;
    expected.caller.groups = callerGroups;
    expected.hostCredentials.gid = 2000;
    expected.hostCredentials.groups = hostGroups;
    const { independent } = independentFixture(t, { invocation: (value) => {
      value.caller = { uid: 1000, euid: 1000, gid: 2000, egid: 2000, groups: callerGroups.length ? [2000, 2000, 2000] : [] };
      value.hostCredentials = { uid: 1000, gid: 2000, groups: hostGroups.length ? [2000, 2000, 2000] : [] };
      return value;
    } });
    const row = await collectInstalledStatusCase(expected, independent);
    assert.equal(row.verdict, 'PASS');
    assert.deepEqual(row.evidence.invocation.caller.groups, callerGroups.length ? [2000, 2000, 2000] : []);
    assert.deepEqual(row.evidence.invocation.hostCredentials.groups, hostGroups.length ? [2000, 2000, 2000] : []);
  }
  for (const invocation of [
    (value) => { value.caller.groups = [0, 1000]; return value; },
    (value) => { value.caller.groups = [1000, 1000, 1001]; return value; },
    (value) => { value.caller.egid = 0; return value; },
    (value) => { value.hostCredentials.gid = 0; return value; },
    (value) => { value.hostCredentials.groups = [0]; return value; },
    (value) => { value.hostCredentials.groups = [1000, 1000, 1001]; return value; },
  ]) {
    const { independent } = independentFixture(t, { invocation });
    const row = await collectInstalledStatusCase(installedCase('M07'), independent);
    assert.equal(row.verdict, 'BLOCKED');
    assert.equal(row.code, 'LINUX_STATUS_PROVENANCE_MISMATCH');
    assert.equal(row.attempted, true);
  }
});

test('full collection tolerates guest/host wall-clock skew without reading the host clock', async (t) => {
  t.mock.method(Date, 'now', () => { throw Error('cross-host wall clock must not be consulted'); });
  for (const guestObservedAtMs of [0, Number.MAX_SAFE_INTEGER]) {
    const { independent } = independentFixture(t, { result: (value, expected) => ({ ...value,
      stdout: installedReceipt(expected, { observedAtMs: guestObservedAtMs }) }) });
    const row = await collectInstalledStatusCase(installedCase('M01'), independent);
    assert.equal(row.verdict, 'PASS');
    assert.equal(JSON.parse(row.evidence.result.stdout.toString('utf8')).receipt.observedAtMs, guestObservedAtMs);
  }
});

test('a stale collection ID cannot replay identical guest receipt bytes even with unrestricted wall-clock skew', async (t) => {
  const { independent } = independentFixture(t, { result: (value, expected) => ({ ...value,
    stdout: installedReceipt(expected, { observedAtMs: 0 }) }) });
  const first = await collectInstalledStatusCase(installedCase('M01'), independent);
  assert.equal(first.verdict, 'PASS');
  const stale = structuredClone(first.evidence.invocation);
  const replay = await collectInstalledStatusCase(installedCase('M01'), { ...independent, observeInvocation: async () => stale });
  assert.notEqual(replay.collectionId, first.collectionId);
  assert.ok(replay.evidence.result.stdout.equals(first.evidence.result.stdout));
  assert.equal(replay.verdict, 'BLOCKED');
  assert.equal(replay.code, 'LINUX_STATUS_PROVENANCE_MISMATCH');
});

test('missing issuer/observer interfaces block rather than making case input authoritative', async (t) => {
  independentFixture(t);
  for (const independent of [undefined, {}, { invokeSubject: assert.fail }]) {
    const row = await collectInstalledStatusCase(installedCase('M01'), independent);
    assert.equal(row.verdict, 'BLOCKED');
    assert.equal(row.code, 'LINUX_STATUS_INDEPENDENT_REQUIRED');
    assert.equal(row.attempted, false);
  }
  const { independent, events } = independentFixture(t, { observation: (value) => {
    if (value.phase === 'before') throw Error('protected observation unavailable');
    return value;
  } });
  const row = await collectInstalledStatusCase(installedCase('M02'), independent);
  assert.equal(row.verdict, 'BLOCKED');
  assert.equal(row.attempted, false);
  assert.ok(events.some(([, phase]) => phase === 'after'));
});

test('post observations and source audit run after refusal, timeout, failed spawn and throwing launch interface', async (t) => {
  for (const result of [
    (value) => ({ ...value, status: 1, stdout: refused() }),
    (value) => ({ ...value, status: null, error: { code: 'ETIMEDOUT' }, stdout: Buffer.alloc(0) }),
    (value) => ({ ...value, status: null, error: { code: 'ENOENT' }, stdout: Buffer.alloc(0) }),
    () => { throw Error('launch route unavailable'); },
  ]) {
    const { independent, events } = independentFixture(t, { result });
    const row = await collectInstalledStatusCase(installedCase('M01'), independent);
    assert.notEqual(row.verdict, 'PASS');
    assert.equal(row.attempted, true);
    assert.ok(events.some(([, phase]) => phase === 'after'));
    assert.ok(events.some(([, phase]) => phase === 'audit-after'));
    assert.ok(events.some(([, phase]) => phase === 'invocation'));
  }
});

test('missing post proof cannot erase a real product refusal from a matrix with missing fixtures', async (t) => {
  const { independent } = independentFixture(t, {
    result: (value) => ({ ...value, status: 1, stdout: refused('SERVICE_UNSUPPORTED') }),
    observation: (value) => { if (value.phase === 'after') throw Error('protected proof inaccessible'); return value; },
  });
  const matrix = await runInstalledStatusCases([installedCase('M01')], independent);
  assert.equal(matrix.state, 'BLOCKED');
  assert.ok(matrix.missing.some((entry) => entry.cell === 'M02' && entry.code === 'LINUX_STATUS_CELL_REQUIRED'));
  assert.ok(matrix.failures.some((entry) => entry.cell === 'M01' && entry.code === 'LINUX_STATUS_CLI_REFUSED' && entry.cliExit === 1 && entry.cliCode === 'SERVICE_UNSUPPORTED'));
  assert.equal(JSON.stringify(matrix).includes('protected proof inaccessible'), false);
});

test('full reduction requires twelve fresh bound cells and recollects every invocation', async (t) => {
  const { independent, events } = independentFixture(t);
  const cases = INSTALLED_STATUS_CELLS.map(({ cell }) => installedCase(cell));
  for (let run = 0; run < 2; run += 1) {
    const matrix = await runInstalledStatusCases(cases, independent);
    assert.equal(matrix.state, 'COMPLETE');
    assert.equal(matrix.code, 'OK');
    assert.equal(matrix.kind, 'linux-installed-status-matrix');
    assert.deepEqual(matrix.checks.map((check) => check.cell), INSTALLED_STATUS_CELLS.map(({ cell }) => cell));
    assert.ok(matrix.checks.every((check) => check.verdict === 'PASS' && check.attempted));
  }
  assert.equal(events.filter(([, phase]) => phase === 'subject').length, 24);
});

test('legacy two-row COMPLETE is labelled narrow and cannot be submitted as twelve-cell evidence', async (t) => {
  const { independent, events } = independentFixture(t);
  const narrow = evaluateGate({ root, checkout: '/opt/gjc', nodePath: '/opt/node/bin/node', absentDistro: 'absent-guest',
    managedDistro: 'managed-guest', managedScenario: 'running', managedUnitSha256: 'a'.repeat(64) }, () => commit,
  (_config, _name, scenario) => ({ scenario, verdict: 'PASS', code: 'OK' }));
  assert.equal(narrow.state, 'COMPLETE');
  assert.equal(narrow.scope, 'narrow-bot-management-development');
  const matrix = await runInstalledStatusCases([narrow, ...narrow.checks], independent);
  assert.equal(matrix.state, 'BLOCKED');
  assert.equal(matrix.checks.length, 12);
  assert.ok(matrix.checks.every((check) => check.verdict === 'BLOCKED'));
  assert.equal(events.length, 0);
});

test('duplicate, mixed qualification, neighboring daemon and zero-command evidence cannot complete', async (t) => {
  const all = () => INSTALLED_STATUS_CELLS.map(({ cell }) => installedCase(cell));
  const duplicate = all();
  duplicate[11] = installedCase('M11');
  const changedGeneration = all();
  changedGeneration[11].qualification.generation = 'other-generation';
  const neighbor = all();
  const target = { component: 'daemon', hostId: 'neighbor' };
  neighbor[11].target = target;
  neighbor[11].serviceKey = serviceKeyForTarget(target);
  neighbor[11].unit = `gjc-remote-daemon@${neighbor[11].serviceKey}.service`;
  for (const [cases, code] of [[duplicate, 'LINUX_STATUS_DUPLICATE_CELL'], [changedGeneration, 'LINUX_STATUS_QUALIFICATION_MISMATCH'],
    [neighbor, 'LINUX_STATUS_TARGET_MISMATCH']]) {
    const { independent } = independentFixture(t);
    const matrix = await runInstalledStatusCases(cases, independent);
    assert.equal(matrix.state, 'BLOCKED');
    assert.ok(matrix.missing.some((entry) => entry.code === code));
  }
  const { independent } = independentFixture(t, { invocation: (value) => { value.commands = []; return value; } });
  const matrix = await runInstalledStatusCases(all(), independent);
  assert.equal(matrix.state, 'CONTINUE');
  assert.ok(matrix.failures.every((entry) => entry.code === 'LINUX_STATUS_COMMAND_EVIDENCE'));
});

test('observed caller/provenance/output mismatch is missing qualification, not a product PASS', async (t) => {
  for (const invocation of [
    (value) => { value.caller.euid = 1000; return value; },
    (value) => { value.qualification.seedSha256 = '0'.repeat(64); return value; },
    (value) => { value.requestSha256 = '0'.repeat(64); return value; },
    (value) => { value.resultSha256 = '0'.repeat(64); return value; },
    (value) => { value.collectionId = 'retained-invocation'; return value; },
    (value) => { value.settlement = null; return value; },
  ]) {
    const { independent } = independentFixture(t, { invocation });
    const row = await collectInstalledStatusCase(installedCase('M02'), independent);
    assert.equal(row.verdict, 'BLOCKED');
    assert.ok(row.missing.length > 0);
  }
});

test('wrong canonical product proof and a fully observed changed fixture remain product failures', async (t) => {
  const wrongProof = independentFixture(t, { result: (value, expected) => ({ ...value,
    stdout: installedReceipt(expected, { resourceProof: '0'.repeat(64) }) }) });
  const proofRow = await collectInstalledStatusCase(installedCase('M02'), wrongProof.independent);
  assert.equal(proofRow.verdict, 'FAIL');
  assert.equal(proofRow.code, 'LINUX_STATUS_PROOF_MISMATCH');
  const changed = independentFixture(t, { observation: (value) => {
    if (value.phase === 'after') value.objects.unit = '0'.repeat(64);
    return value;
  } });
  const changedRow = await collectInstalledStatusCase(installedCase('M02'), changed.independent);
  assert.equal(changedRow.verdict, 'FAIL');
  assert.equal(changedRow.code, 'LINUX_STATUS_OBSERVATION_CHANGED');
  assert.notDeepEqual(changedRow.evidence.before.objects, changedRow.evidence.after.objects);
});

test('missing external lineage/quiescence or partial manager observations block, including post-invocation', async (t) => {
  for (const mutate of [
    (value) => { value.runtime.startTicks = null; },
    (value) => { value.runtime.quiescent = null; },
    (value) => { value.managerOutput = value.managerOutput.replace('Conditions=\n', ''); },
  ]) for (const phase of ['before', 'after']) {
    const { independent, events } = independentFixture(t, { observation: (value) => {
      if (value.phase === phase) mutate(value);
      return value;
    } });
    const row = await collectInstalledStatusCase(installedCase('M02'), independent);
    assert.equal(row.verdict, 'BLOCKED');
    assert.equal(row.attempted, phase === 'after');
    assert.ok(events.some(([, event]) => event === 'after'));
  }
});

test('oversized subject output is bounded, never accepted, and still independently post-observed', async (t) => {
  const { independent, events } = independentFixture(t, { result: (value) => ({ ...value, stdout: Buffer.alloc(1_000_000, 0x61) }) });
  const row = await collectInstalledStatusCase(installedCase('M01'), independent);
  assert.equal(row.verdict, 'FAIL');
  assert.ok(row.failures.some((entry) => entry.code === 'LINUX_STATUS_CLI_OUTPUT_LIMIT'));
  assert.equal(row.evidence.result.outputLimited, true);
  assert.equal(row.evidence.result.stdout.length, 65_537);
  assert.ok(events.some(([, phase]) => phase === 'after'));
});

test('observed zero-command failure cannot hide independently missing settlement evidence', async (t) => {
  const { independent } = independentFixture(t, { invocation: (value) => {
    value.commands = [];
    value.settlement = null;
    return value;
  } });
  const matrix = await runInstalledStatusCases(INSTALLED_STATUS_CELLS.map(({ cell }) => installedCase(cell)), independent);
  assert.equal(matrix.state, 'BLOCKED');
  assert.equal(matrix.failures.length, 12);
  assert.ok(matrix.failures.every((entry) => entry.code === 'LINUX_STATUS_COMMAND_EVIDENCE'));
  assert.equal(matrix.missing.length, 12);
  assert.ok(matrix.missing.every((entry) => entry.code === 'LINUX_STATUS_INDEPENDENT_INVALID'));
});
