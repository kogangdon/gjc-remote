// Controlled adapter and CLI contract tests only. They do not load the native
// addon, read protected files, start a service or connect to a guest.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import {
  createLinuxSuccessorInstallationSelectorForTestInternal,
} from '../src/service-linux-successor-adapter.js';
import { REQUEST_LIMITS, runServiceCli } from '../src/service-cli.js';
import { acquireLinuxSuccessorInstallationInternal } from '../src/service-entrypoint-runtime.js';

const roles = Object.freeze({
  management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
  bot: Object.freeze({ kind: 'uid', value: 'uid:999' }),
  recovery: Object.freeze({ kind: 'uid', value: 'uid:995' }),
  daemon: Object.freeze({ kind: 'uid', value: 'uid:997' }),
  system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
});
const uninstallRequest = Object.freeze({
  schemaVersion: 1,
  target: Object.freeze({ component: 'daemon', hostId: 'gjc-first-install-daemon' }),
  roles,
  expected: Object.freeze({
    serviceGeneration: 1,
    resourceProof: 'a'.repeat(64),
    currentManifestFingerprint: 'b'.repeat(64),
  }),
  acceptServiceDisruption: true,
});
const recoverRequest = Object.freeze({
  schemaVersion: 1,
  target: Object.freeze({ component: 'daemon', hostId: 'gjc-first-install-daemon' }),
  roles,
  expected: Object.freeze({ transactionId: 'tx-recover', journalFingerprint: 'c'.repeat(64) }),
  acceptServiceDisruption: true,
});
const hash = (value) => createHash('sha256').update(canonicalJsonBytes(value, REQUEST_LIMITS)).digest('hex');

function invocation(operation, overrides = {}) {
  const env = Object.freeze(Object.assign(Object.create(null), {
    HOME: '/nonexistent', LANG: 'C', LC_ALL: 'C', PATH: '/opt/gjc-management/runtime/bin', TZ: 'UTC',
  }));
  return Object.freeze({
    platform: 'linux',
    architecture: 'x64',
    argv: Object.freeze(['/opt/gjc-management/runtime/bin/node',
      '/opt/gjc-management/native-control/src/service-entrypoint.js', operation]),
    execArgv: Object.freeze([]),
    execPath: '/opt/gjc-management/runtime/bin/node',
    executableRealPath: '/opt/gjc-management/runtime/bin/node',
    entrypointRealPath: '/opt/gjc-management/native-control/src/service-entrypoint.js',
    cwd: '/',
    env,
    ...overrides,
  });
}

function currentInvocation(expected, overrides = {}) {
  return Object.freeze({
    ...expected,
    uid: 0,
    euid: 0,
    gid: 0,
    egid: 0,
    groups: Object.freeze([0]),
    ...overrides,
  });
}

function frozenFunction(fn) {
  return Object.freeze(fn);
}

function fixture({ operation = 'uninstall', request = uninstallRequest, host, current = null } = {}) {
  const binding = Object.freeze({ operation, requestSha256: hash(request) });
  let consumes = 0;
  const authority = Object.freeze({ delegation: 'pre-bound-test-authority' });
  const consume = frozenFunction(function consumeOnce() {
    consumes += 1;
    return authority;
  });
  const authorizationConsumer = Object.freeze({ binding, consume });
  const fixed = invocation(operation);
  const actual = current ?? currentInvocation(fixed);
  const selector = createLinuxSuccessorInstallationSelectorForTestInternal({
    authorizationConsumer,
    executionHost: host,
    invocation: fixed,
  }, actual);
  return { selector, authority, get consumes() { return consumes; } };
}

async function runThroughRuntimeAcquisition(selector, operation, request, observeLifecycle = () => {}) {
  return runServiceCli({
    argv: [operation],
    input: canonicalJsonBytes(request, REQUEST_LIMITS),
    platform: 'linux',
    architecture: 'x64',
    lifecycleFactory: ({ operation: parsedOperation, request: parsedRequest }) => {
      const lifecycle = acquireLinuxSuccessorInstallationInternal(selector, parsedOperation, parsedRequest);
      observeLifecycle(lifecycle);
      return lifecycle;
    },
  });
}

function uninstallResult(writes = 1) {
  return Object.freeze({
    operation: 'uninstall',
    transactionId: 'tx-uninstall',
    transactionFingerprint: 'd'.repeat(64),
    serviceGeneration: 2,
    writes,
  });
}

test('one-shot acquisition reaches the operation host through the real entrypoint acquire and CLI paths', async () => {
  let hostCalls = 0;
  let receivedRequest;
  let receivedAuthority;
  const hostMethod = frozenFunction(async function uninstall(request, authority) {
    hostCalls += 1;
    receivedRequest = request;
    receivedAuthority = authority;
    return uninstallResult();
  });
  const setup = fixture({ host: Object.freeze({ uninstall: hostMethod }) });
  assert.equal(Object.isFrozen(setup.selector), true);
  const selected = setup.selector();
  assert.equal(Object.isFrozen(selected), true);
  assert.deepEqual(Reflect.ownKeys(selected), ['binding', 'acquire']);

  const receipt = await runThroughRuntimeAcquisition(setup.selector, 'uninstall', uninstallRequest);

  assert.equal(receipt.status, 'ok');
  assert.equal(receipt.operation, 'uninstall');
  assert.equal(receipt.receipt.transactionId, 'tx-uninstall');
  assert.equal(receipt.writes, 1);
  assert.equal(setup.consumes, 1);
  assert.equal(hostCalls, 1);
  assert.deepEqual(receivedRequest, uninstallRequest);
  assert.notEqual(receivedRequest, uninstallRequest, 'the host receives a frozen canonical snapshot');
  assert.equal(receivedAuthority, setup.authority);
  assert.equal(Object.isFrozen(receivedRequest), true);
});

test('host failure is returned by the CLI without retrying consumed authority', async () => {
  let hostCalls = 0;
  const hostMethod = frozenFunction(async function uninstall() {
    hostCalls += 1;
    throw Object.assign(new Error('private diagnostic'), {
      code: 'SERVICE_STALE', writes: 0, ambiguous: false,
    });
  });
  const setup = fixture({ host: Object.freeze({ uninstall: hostMethod }) });

  const receipt = await runThroughRuntimeAcquisition(setup.selector, 'uninstall', uninstallRequest);

  assert.deepEqual({ status: receipt.status, code: receipt.code, writes: receipt.writes, ambiguous: receipt.ambiguous }, {
    status: 'refused', code: 'SERVICE_STALE', writes: 0, ambiguous: false,
  });
  assert.equal(setup.consumes, 1);
  assert.equal(hostCalls, 1);
  assert.doesNotMatch(receipt.message, /private diagnostic/);
});

test('reusing the same frozen selector refuses after its one acquisition and one operation', async () => {
  let hostCalls = 0;
  const hostMethod = frozenFunction(async function uninstall() {
    hostCalls += 1;
    return uninstallResult(0);
  });
  const setup = fixture({ host: Object.freeze({ uninstall: hostMethod }) });
  let facade;

  const first = await runThroughRuntimeAcquisition(setup.selector, 'uninstall', uninstallRequest, (value) => {
    facade = value;
  });
  const second = await runThroughRuntimeAcquisition(setup.selector, 'uninstall', uninstallRequest);
  await assert.rejects(facade.uninstall(uninstallRequest), (error) => error.code === 'SERVICE_ACCESS_DENIED');

  assert.equal(first.status, 'ok');
  assert.equal(second.status, 'refused');
  assert.equal(second.code, 'SERVICE_INVALID');
  assert.equal(setup.consumes, 1);
  assert.equal(hostCalls, 1);
});

test('argv, environment, cwd and executable mismatch deny before authority consumption', async () => {
  const fixed = invocation('uninstall');
  const envWithExtra = Object.freeze(Object.assign(Object.create(null), fixed.env, { EXTRA: '1' }));
  const cases = [
    ['argv', { argv: Object.freeze([...fixed.argv, 'extra']) }],
    ['operation argument', { argv: Object.freeze([...fixed.argv.slice(0, 2), 'rollback']) }],
    ['runtime arguments', { execArgv: Object.freeze(['--require=/tmp/injected.js']) }],
    ['environment', { env: envWithExtra }],
    ['cwd', { cwd: '/var/empty' }],
    ['executable path', { execPath: '/tmp/replaced-node' }],
    ['executable', { executableRealPath: '/tmp/replaced-node' }],
    ['entrypoint', { entrypointRealPath: '/tmp/replaced-entrypoint.js' }],
  ];
  for (const [name, changed] of cases) {
    let hostCalls = 0;
    const hostMethod = frozenFunction(async function uninstall() {
      hostCalls += 1;
      return uninstallResult(0);
    });
    const setup = fixture({
      host: Object.freeze({ uninstall: hostMethod }),
      current: currentInvocation(fixed, changed),
    });

    const receipt = await runThroughRuntimeAcquisition(setup.selector, 'uninstall', uninstallRequest);

    assert.equal(receipt.status, 'refused', name);
    assert.equal(setup.consumes, 0, name);
    assert.equal(hostCalls, 0, name);
  }
});

test('recovery opens a session only after its read-only R1/R2 precheck and rejects checkpoint-only as success', async () => {
  const order = [];
  const next = Object.freeze({
    operation: 'update', serviceGeneration: 2, transactionId: 'tx-recover',
    transactionNonce: '1'.repeat(32), ordinal: 1, action: 'commit-floor', substep: 'intent', expected: null,
  });
  const precheckRecovery = frozenFunction(async function precheck(request, authority) {
    order.push('read-only-precheck');
    assert.equal(request.expected.transactionId, 'tx-recover');
    assert.equal(authority.delegation, 'pre-bound-test-authority');
    return Object.freeze({
      scope: 'checkpoint-only', point: 'R1', next, headFingerprint: 'f'.repeat(64), writes: 0,
    });
  });
  const authorization = Object.freeze({ kind: 'verified-recovery-delegation' });
  const predecessorRetirement = Object.freeze({ kind: 'verified-predecessor-retirement' });
  const revalidation = Object.freeze({ kind: 'verified-under-locks-checkpoint' });
  const authenticateRecoveryDelegation = frozenFunction(async function authenticate() {
    order.push('authenticate-new-delegation');
    return authorization;
  });
  const confirmPredecessorRetirement = frozenFunction(async function confirmRetirement() {
    order.push('confirm-predecessor-retirement');
    return predecessorRetirement;
  });
  const withRecoverySession = frozenFunction(async function withSession(context, resume) {
    order.push('recovery-session');
    assert.equal(context.checkpoint.point, 'R1');
    return resume(Object.freeze({ kind: 'controlled-recovery-session' }));
  });
  const revalidateRecoveryCheckpoint = frozenFunction(async function revalidate() {
    order.push('revalidate-under-locks');
    return revalidation;
  });
  const resumeRecovery = frozenFunction(async function resume(context) {
    order.push('resume');
    assert.equal(context.authorization, authorization);
    assert.equal(context.predecessorRetirement, predecessorRetirement);
    assert.equal(context.revalidation, revalidation);
    return Object.freeze({
      assurance: 'checkpoint-only',
      continuation: 'complete',
      result: Object.freeze({
        operation: 'recover', transactionId: 'tx-recover', transactionFingerprint: 'e'.repeat(64), writes: 1,
      }),
    });
  });
  const setup = fixture({
    operation: 'recover',
    request: recoverRequest,
    host: Object.freeze({ precheckRecovery, authenticateRecoveryDelegation, confirmPredecessorRetirement,
      withRecoverySession, revalidateRecoveryCheckpoint, resumeRecovery }),
  });

  const receipt = await runThroughRuntimeAcquisition(setup.selector, 'recover', recoverRequest);

  assert.deepEqual(order, ['read-only-precheck', 'authenticate-new-delegation', 'confirm-predecessor-retirement',
    'recovery-session', 'revalidate-under-locks', 'resume']);
  assert.deepEqual({ status: receipt.status, code: receipt.code, writes: receipt.writes, ambiguous: receipt.ambiguous }, {
    status: 'refused', code: 'SERVICE_PENDING', writes: 1, ambiguous: true,
  });
  assert.equal(setup.consumes, 1);
});

test('an unexpected `none` recovery boundary is refused before authority gates or a recovery session', async () => {
  const order = [];
  const next = Object.freeze({
    operation: 'update', serviceGeneration: 2, transactionId: 'tx-recover',
    transactionNonce: '1'.repeat(32), ordinal: 1, action: 'commit-floor', substep: 'intent', expected: null,
  });
  const precheckRecovery = frozenFunction(async function precheck() {
    order.push('read-only-precheck');
    return Object.freeze({
      scope: 'checkpoint-only', point: 'none', next, headFingerprint: 'f'.repeat(64), writes: 0,
    });
  });
  const mustNotRun = frozenFunction(async function mustNotRun() {
    assert.fail('a none boundary cannot reach recovery authorization or session acquisition');
  });
  const setup = fixture({
    operation: 'recover',
    request: recoverRequest,
    host: Object.freeze({
      precheckRecovery,
      authenticateRecoveryDelegation: mustNotRun,
      confirmPredecessorRetirement: mustNotRun,
      withRecoverySession: mustNotRun,
      revalidateRecoveryCheckpoint: mustNotRun,
      resumeRecovery: mustNotRun,
    }),
  });

  const receipt = await runThroughRuntimeAcquisition(setup.selector, 'recover', recoverRequest);

  assert.deepEqual(order, ['read-only-precheck']);
  assert.equal(receipt.status, 'refused');
  assert.equal(receipt.code, 'SERVICE_PENDING');
  assert.equal(receipt.writes, 0);
  assert.equal(receipt.ambiguous, false);
  assert.equal(setup.consumes, 1);
});

test('a sampled recovery result succeeds only after all explicit recovery gates and continuation', async () => {
  const order = [];
  const next = Object.freeze({
    operation: 'update', serviceGeneration: 2, transactionId: 'tx-recover',
    transactionNonce: '1'.repeat(32), ordinal: 4, action: 'prove-quiescence', substep: 'intent', expected: null,
  });
  const authorization = Object.freeze({ kind: 'verified-recovery-delegation' });
  const predecessorRetirement = Object.freeze({ kind: 'verified-predecessor-retirement' });
  const revalidation = Object.freeze({ kind: 'verified-under-locks-checkpoint' });
  const precheckRecovery = frozenFunction(async function precheck() {
    order.push('read-only-precheck');
    return Object.freeze({ scope: 'checkpoint-only', point: 'R2', next, headFingerprint: 'f'.repeat(64), writes: 0 });
  });
  const authenticateRecoveryDelegation = frozenFunction(async function authenticate() {
    order.push('authenticate-new-delegation');
    return authorization;
  });
  const confirmPredecessorRetirement = frozenFunction(async function confirmRetirement() {
    order.push('confirm-predecessor-retirement');
    return predecessorRetirement;
  });
  const withRecoverySession = frozenFunction(async function withSession(context, resume) {
    order.push('recovery-session-with-exclusive-locks');
    assert.equal(context.checkpoint.point, 'R2');
    return resume(Object.freeze({ kind: 'controlled-recovery-session' }));
  });
  const revalidateRecoveryCheckpoint = frozenFunction(async function revalidate() {
    order.push('revalidate-under-locks');
    return revalidation;
  });
  const resumeRecovery = frozenFunction(async function resume(context) {
    order.push('resume-complete-continuation');
    assert.equal(context.authorization, authorization);
    assert.equal(context.predecessorRetirement, predecessorRetirement);
    assert.equal(context.revalidation, revalidation);
    return Object.freeze({
      assurance: 'sampled',
      continuation: 'complete',
      result: Object.freeze({
        operation: 'recover', transactionId: 'tx-recover', transactionFingerprint: 'e'.repeat(64), writes: 2,
      }),
    });
  });
  const setup = fixture({
    operation: 'recover',
    request: recoverRequest,
    host: Object.freeze({ precheckRecovery, authenticateRecoveryDelegation, confirmPredecessorRetirement,
      withRecoverySession, revalidateRecoveryCheckpoint, resumeRecovery }),
  });

  const receipt = await runThroughRuntimeAcquisition(setup.selector, 'recover', recoverRequest);

  assert.deepEqual(order, ['read-only-precheck', 'authenticate-new-delegation', 'confirm-predecessor-retirement',
    'recovery-session-with-exclusive-locks', 'revalidate-under-locks', 'resume-complete-continuation']);
  assert.equal(receipt.status, 'ok');
  assert.equal(receipt.receipt.transactionId, 'tx-recover');
  assert.equal(receipt.writes, 2);
  assert.equal(setup.consumes, 1);
});
