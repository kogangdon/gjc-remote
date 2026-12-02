// Inert contract assertions only. These objects are not native proof, portable
// execution evidence, or an alternative success path in the guest CLI.
import assert from 'node:assert/strict';
import test from 'node:test';
import { parseStrictJsonBytes } from '../../shared/strict-json.js';
import {
  PORTABLE_MAPPING_RECEIPT_MAX_BYTES,
  assertExpectedMapping,
  assertExpectedMappingTarget,
  assertFinalizedMappingSnapshot,
  assertMappingAbsolutePath,
  assertMappingLaunch,
  assertMappingReadResult,
  assertMappingRuntime,
  assertMappingSelfTest,
  mappingProbeFailure,
} from '../portable-mapping-probe.mjs';

const expected = Object.freeze({ channelId: '710000000000000001', hostId: 'zip-host-01',
  workspaceId: 'zip-ws-01', mappingId: 'zip-map-01' });
const fingerprint = 'a'.repeat(64);
const root = 'C:\\admitted\\bot';
const environment = (extra = {}) => ({ GJC_PORTABLE_CHECKOUT_TEST: '1', ...extra });
const withRoles = (extra = {}) => environment({ GJC_MANAGEMENT_ROLE_BINDINGS: '{"inert":"not-provisioning"}', ...extra });
const nodeRuntime = (extra = {}) => ({ platform: 'win32', arch: 'x64', execPath: 'C:\\Node\\node.exe',
  versions: { node: '26.7.0' }, release: { name: 'node' }, execArgv: [], ...extra });
const bunRuntime = (extra = {}) => ({ platform: 'win32', arch: 'x64', execPath: `${root}\\runtime\\bun.exe`,
  versions: { node: '24.3.0', bun: '1.4.5' }, execArgv: ['--no-install', '--no-env-file'], ...extra });
const route = () => ({ hostId: expected.hostId, workspaceId: expected.workspaceId,
  mappingId: expected.mappingId, workDir: null });
const target = () => ({ tokenConfigHostSetFingerprint: fingerprint, targetState: 'managed',
  dispatchClass: 'workspace-only', routes: { [expected.channelId]: { channelId: expected.channelId, ...route() } },
  mappings: { [expected.mappingId]: route() } });
const finalized = () => ({ nativeVerified: true, controlRootName: 'control-root.json',
  wrapperName: 'managed-v1-wrapper.json', controlRootBytes: Buffer.from('inert'),
  wrapperBytes: Buffer.from('inert'), targetBytes: Buffer.from('inert'),
  genesisRequestBytes: Buffer.from('{"requestedReaderMode":"handshake"}'),
  rvfBytes: Buffer.from('inert'), receiptBytes: Buffer.from('inert') });
const successor = (readerMode = 'bound-reader') => ({ ...finalized(), successorBundle: {
  head: { phase: 'terminal' }, request: { readerMode }, finality: {}, receipt: { readerMode },
} });
const mapped = () => ({ ok: true, map: { [expected.channelId]: route() },
  classification: { sourceKind: 'managed-v1', routeDisposition: 'no-route', dispatchClass: 'workspace-only' } });
const noBindings = () => ({ nativeVerified: false, code: 'MANAGEMENT_ROLE_BINDING_REQUIRED',
  writesPerformed: false, managedAuthorityWrites: 0, targetWrites: 0, controlWrites: 0,
  targetWritesCommitted: 0, botStateCommittedWrites: 0 });
const unavailable = () => ({ ok: false, map: {},
  classification: { sourceKind: 'unavailable', routeDisposition: 'no-route', dispatchClass: 'workspace-only' } });
const rejects = (fn, code) => assert.throws(fn, { code });

test('expected fixture is exactly four nonsecret identifiers, without coercion', () => {
  assert.deepEqual(assertExpectedMapping(expected), expected);
  for (const value of [null, [], { ...expected, token: 'not-allowed' }, { ...expected, channelId: 123 },
    { ...expected, channelId: '1'.repeat(21) }, { ...expected, hostId: ' trailing ' },
    { ...expected, hostId: 'bad\nline' }, { ...expected, hostId: 'x'.repeat(129) },
    { ...expected, workspaceId: '../workspace' }, { ...expected, mappingId: '' }, Object.create(expected)]) {
    rejects(() => assertExpectedMapping(value), 'EXPECTED_INVALID');
  }
});

test('launch guard is opt-in, rejects service claims even empty, and has no scratch-kit modes', () => {
  for (const mode of ['candidate', 'validate-input', 'read', 'dispatch', '', null]) {
    rejects(() => assertMappingLaunch(mode, withRoles()), 'USAGE');
  }
  rejects(() => assertMappingLaunch('management', {}), 'GUEST_OPT_IN_REQUIRED');
  rejects(() => assertMappingLaunch('management', withRoles({ gjc_remote_service_component: '' })), 'SERVICE_LAUNCH_REFUSED');
  rejects(() => assertMappingLaunch('bot', withRoles({ GJC_REMOTE_SERVICE_COMPONENT: 'bot' })), 'SERVICE_LAUNCH_REFUSED');
  rejects(() => assertMappingLaunch('management', withRoles({ GJC_REMOTE_LAUNCH_FINGERPRINT: '' })), 'ENVIRONMENT_REFUSED');
  rejects(() => assertMappingLaunch('management', withRoles({ node_options: '--import=untrusted' })), 'ENVIRONMENT_REFUSED');
  rejects(() => assertMappingLaunch('management', withRoles({ BUN_INSPECT_PRELOAD: 'untrusted' })), 'ENVIRONMENT_REFUSED');
  rejects(() => assertMappingLaunch('management', withRoles({ gjc_portable_checkout_test: '1' })), 'ENVIRONMENT_REFUSED');
  assertMappingLaunch('management', withRoles());
});

test('bot is blocked without the finalized/exclusive operator prerequisite', () => {
  rejects(() => assertMappingLaunch('bot', withRoles()), 'FINALIZED_EXCLUSIVE_REQUIRED');
  const env = assertMappingLaunch('bot', withRoles({ GJC_PORTABLE_MAPPING_FINALIZED_EXCLUSIVE: '1' }));
  assert.equal(env.get('GJC_PORTABLE_MAPPING_FINALIZED_EXCLUSIVE'), '1');
});

test('missing-roles requires actual absence, not an empty, null, or ignored binding', () => {
  assertMappingLaunch('missing-roles', environment());
  for (const value of ['', null, undefined, '{}']) {
    rejects(() => assertMappingLaunch('missing-roles', environment({ gjc_management_role_bindings: value })),
      'ROLE_BINDINGS_MUST_BE_ABSENT');
  }
  for (const value of ['', 'x'.repeat(8193)]) {
    rejects(() => assertMappingLaunch('management', withRoles({ GJC_MANAGEMENT_ROLE_BINDINGS: value })),
      'ROLE_BINDINGS_REQUIRED');
  }
});

test('approved-path syntax admits filenames but refuses relative, network, device and alias paths', () => {
  assert.equal(assertMappingAbsolutePath('C:/admitted/bot/runtime/bun.exe'), `${root}\\runtime\\bun.exe`);
  assert.equal(assertMappingAbsolutePath('C:\\fixture\\.gjc-remote-control\\control-root.json'),
    'C:\\fixture\\.gjc-remote-control\\control-root.json');
  for (const value of ['', null, 'relative\\channels.json', 'C:channels.json', '\\channels.json',
    '\\\\server\\share\\channels.json', '\\\\?\\C:\\fixture\\channels.json',
    'C:\\fixture\\..\\channels.json', 'C:\\fixture\\.\\channels.json',
    'C:\\fixture\\channels.json:stream', 'C:\\fixture.\\channels.json', 'C:\\fixture\\bad\nname']) {
    rejects(() => assertMappingAbsolutePath(value), 'PATH_REFUSED');
  }
});

test('management requires real Node >=26, not Bun Node-compatibility version or a compiled app', () => {
  assertMappingRuntime('management', nodeRuntime(), root);
  assertMappingRuntime('management', nodeRuntime({ versions: { node: '27.0.0' } }), root);
  for (const runtime of [bunRuntime({ versions: { node: '26.7.0', bun: '1.4.5' } }),
    nodeRuntime({ versions: { node: '25.9.0' } }), nodeRuntime({ versions: { node: 'invalid' } }),
    nodeRuntime({ release: { name: 'other' } }), nodeRuntime({ execPath: 'C:\\admitted\\gjc-remote-bot.exe' }),
    nodeRuntime({ execArgv: ['--import=untrusted'] }), nodeRuntime({ platform: 'linux' }), nodeRuntime({ arch: 'arm64' })]) {
    rejects(() => assertMappingRuntime('management', runtime, root), 'RUNTIME_REFUSED');
  }
});

test('reader modes require the exact packaged stock-Bun identity/path and offline launch flags', () => {
  for (const mode of ['bot', 'missing-roles']) {
    assertMappingRuntime(mode, bunRuntime(), root);
    assertMappingRuntime(mode, bunRuntime({ execPath: `${root.toUpperCase()}\\RUNTIME\\BUN.EXE` }), root);
    for (const runtime of [nodeRuntime(), bunRuntime({ versions: { bun: '1.4.4' } }),
      bunRuntime({ execPath: 'C:\\other\\bun.exe' }), bunRuntime({ execPath: `${root}\\gjc-remote-bot.exe` }),
      bunRuntime({ arch: 'arm64' }), bunRuntime({ platform: 'linux' }), bunRuntime({ execArgv: [] }),
      bunRuntime({ execArgv: ['--no-install', '--preload=untrusted'] })]) {
      rejects(() => assertMappingRuntime(mode, runtime, root), 'RUNTIME_REFUSED');
    }
  }
});

test('self-test contract requires exact role, actual MST/BST booleans and native writes:0', () => {
  for (const mode of ['management', 'bot']) {
    const result = { role: mode, mst: mode === 'management', bst: mode === 'bot', writes: 0 };
    assert.deepEqual(assertMappingSelfTest(mode, result), result);
    for (const bad of [{ ...result, writes: 1 }, { ...result, writes: '0' },
      { ...result, role: 'recovery' }, { ...result, mst: 1 }, { ...result, bst: null },
      { ...result, diagnostic: 'must-not-escape' }]) {
      rejects(() => assertMappingSelfTest(mode, bad), 'NATIVE_SELF_TEST_FAILED');
    }
  }
});

test('native preflight blocks pending and ambiguous authority before an auto-handshaking reader', () => {
  assertFinalizedMappingSnapshot(finalized(), parseStrictJsonBytes);
  assertFinalizedMappingSnapshot(successor(), parseStrictJsonBytes);
  for (const phase of ['reader-pending', 'prepared', 'replaced']) {
    rejects(() => assertFinalizedMappingSnapshot(
      { ...finalized(), successorBundle: { head: { phase } } }, parseStrictJsonBytes), 'NATIVE_SNAPSHOT_PENDING');
  }
  for (const changed of [{ nativeVerified: false }, { controlRootAbsent: true }, { managementMarkerPresent: true },
    { bootstrapBlockerPresent: true }, { genesisProbePresent: true }, { recoveryBytes: Buffer.from('inert') },
    { manualCleanupBytes: Buffer.from('inert') }, { terminalCloseBytes: Buffer.from('inert') },
    { wrapperName: 'legacy-retained.json' }, { targetBytes: Buffer.alloc(0) }, { rvfBytes: undefined },
    { receiptBytes: undefined }, { genesisRequestBytes: undefined }, { genesisRequestBytes: Buffer.from('{invalid') },
    { genesisRequestBytes: Buffer.from('null') },
    { genesisRequestBytes: Buffer.from('{"requestedReaderMode":"no-reader","requestedReaderMode":"handshake"}') },
    { successorBundle: { head: { phase: 'terminal' }, finality: {} } }]) {
    rejects(() => assertFinalizedMappingSnapshot({ ...finalized(), ...changed }, parseStrictJsonBytes),
      'NATIVE_SNAPSHOT_AMBIGUOUS');
  }
});

test('terminal finality cannot substitute for the authenticated bound-reader mode', () => {
  const snapshots = [successor('no-reader')];
  for (const requestedReaderMode of ['no-reader', 'bound-reader', '', null, true, undefined]) {
    snapshots.push({ ...finalized(), genesisRequestBytes: Buffer.from(JSON.stringify({ requestedReaderMode })) });
  }
  for (const key of ['request', 'receipt']) {
    for (const readerMode of ['no-reader', 'handshake', '', null, true, undefined]) {
      const snapshot = successor();
      snapshot.successorBundle[key] = { readerMode };
      snapshots.push(snapshot);
    }
  }
  for (const snapshot of snapshots) {
    assert.throws(() => assertFinalizedMappingSnapshot(snapshot, parseStrictJsonBytes),
      { code: 'NATIVE_SNAPSHOT_READER_REQUIRED', status: 'BLOCKED' });
  }
});

test('raw target must have the exact single-host fingerprint, one route and its one workspace mapping', () => {
  assertExpectedMappingTarget(target(), expected, fingerprint);
  for (const mutate of [
    (value) => { value.tokenConfigHostSetFingerprint = 'b'.repeat(64); },
    (value) => { value.targetState = 'managed-empty'; },
    (value) => { value.dispatchClass = 'dispatch'; },
    (value) => { value.routes.extra = { ...route() }; },
    (value) => { value.mappings.extra = { ...route() }; },
    (value) => { value.routes[expected.channelId].channelId = '999'; },
    (value) => { value.routes[expected.channelId].workDir = 'C:\\work'; },
    (value) => { value.routes[expected.channelId] = null; },
    (value) => { value.mappings[expected.mappingId].workspaceId = 'wrong-workspace'; },
  ]) {
    const value = target();
    mutate(value);
    rejects(() => assertExpectedMappingTarget(value, expected, fingerprint), 'MAPPING_ASSERTION_FAILED');
  }
});

test('reader success requires actual native verification, no-route and exactly the expected projected route', () => {
  const evidence = assertMappingReadResult('bot', { nativeVerified: true }, mapped(), expected);
  assert.equal(evidence.mappedChannels, 1);
  assert.equal(evidence.workDir, null);
  for (const changed of [{}, { nativeVerified: false }, { nativeVerified: 'true' }]) {
    rejects(() => assertMappingReadResult('bot', changed, mapped(), expected), 'MAPPING_ASSERTION_FAILED');
  }
  for (const mutate of [
    (state) => { state.ok = false; },
    (state) => { state.classification.sourceKind = 'legacy-v0'; },
    (state) => { state.classification.routeDisposition = 'workspace-only'; },
    (state) => { state.classification.dispatchClass = 'dispatch'; },
    (state) => { state.map.extra = route(); },
    (state) => { delete state.map[expected.channelId]; },
    ...['hostId', 'workspaceId', 'mappingId', 'workDir'].map((key) =>
      (state) => { state.map[expected.channelId][key] = 'wrong'; }),
  ]) {
    const state = mapped();
    mutate(state);
    rejects(() => assertMappingReadResult('bot', { nativeVerified: true }, state, expected), 'MAPPING_ASSERTION_FAILED');
  }
});

test('missing binding negative cannot pass for generic failure, truthy verification or retained channels', () => {
  const evidence = assertMappingReadResult('missing-roles', noBindings(), unavailable(), expected);
  assert.equal(evidence.readerCode, 'MANAGEMENT_ROLE_BINDING_REQUIRED');
  assert.equal(evidence.mappedChannels, 0);
  for (const change of [{ code: 'MANAGED_NATIVE_UNAVAILABLE' }, { nativeVerified: true },
    { writesPerformed: true }, { botStateCommittedWrites: 1 }, { targetWrites: undefined }]) {
    rejects(() => assertMappingReadResult('missing-roles', { ...noBindings(), ...change }, unavailable(), expected),
      'MISSING_ROLES_ASSERTION_FAILED');
  }
  for (const state of [mapped(), { ...unavailable(), ok: true },
    { ...unavailable(), map: { [expected.channelId]: route() } },
    { ...unavailable(), classification: { sourceKind: 'unavailable', routeDisposition: 'workspace-only' } }]) {
    rejects(() => assertMappingReadResult('missing-roles', noBindings(), state, expected), 'MISSING_ROLES_ASSERTION_FAILED');
  }
});

test('failure receipts retain only fixed codes, never exception diagnostics or service/dispatch claims', () => {
  const unknown = Object.assign(new Error('secret token and C:\\private\\channels.json'),
    { code: 'secret-code', status: 'PASS', sid: 'private-sid' });
  const safe = mappingProbeFailure('bot', unknown);
  assert.equal(safe.status, 'FAIL');
  assert.equal(safe.code, 'PROBE_FAILED');
  assert.equal(safe.actualServiceLifecycle, false);
  assert.equal(safe.dispatchAuthorized, false);
  const output = `${JSON.stringify(safe)}\n`;
  assert.ok(Buffer.byteLength(output, 'utf8') <= PORTABLE_MAPPING_RECEIPT_MAX_BYTES);
  assert.doesNotMatch(output, /secret|private|channels\.json/);
  assert.equal(mappingProbeFailure('untrusted-mode', unknown).mode, null);
  try {
    assertMappingLaunch('bot', withRoles());
    assert.fail('missing exclusive prerequisite accepted');
  } catch (error) {
    const blocked = mappingProbeFailure('bot', error);
    assert.equal(blocked.status, 'BLOCKED');
    assert.equal(blocked.code, 'FINALIZED_EXCLUSIVE_REQUIRED');
  }
});
