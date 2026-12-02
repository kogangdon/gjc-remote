// Guest-only child of the external archive-admission harness. Absolute inputs
// and the opt-in are not admission or identity proofs; the trusted parent owns
// those proofs, the runtime hash, process isolation, and the execution deadline.
// No app entrypoint, network client, dispatch, or authority-creation API is used.
import { Buffer } from 'node:buffer';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve, win32 as windowsPath } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const MODES = new Set(['management', 'bot', 'missing-roles']);
const EXPECTED_KEYS = ['channelId', 'hostId', 'workspaceId', 'mappingId'];
const OPAQUE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const REFUSALS = new WeakSet();
export const PORTABLE_MAPPING_RECEIPT_MAX_BYTES = 2048;

function refusal(code, status = 'FAIL') {
  const error = new Error('Portable mapping probe refused');
  error.code = code;
  error.status = status;
  REFUSALS.add(error);
  return Object.freeze(error);
}

function requireCondition(condition, code, status) {
  if (!condition) throw refusal(code, status);
}

function record(value) {
  return value !== null && typeof value === 'object' &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exact(value, keys) {
  return record(value) && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key));
}

export function assertExpectedMapping(value) {
  requireCondition(exact(value, EXPECTED_KEYS), 'EXPECTED_INVALID');
  requireCondition(typeof value.channelId === 'string' && /^[0-9]{1,20}$/.test(value.channelId), 'EXPECTED_INVALID');
  requireCondition(typeof value.hostId === 'string' && value.hostId.length > 0 &&
    value.hostId === value.hostId.trim() && Buffer.byteLength(value.hostId, 'utf8') <= 128 &&
    !/[=\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value.hostId), 'EXPECTED_INVALID');
  requireCondition(['workspaceId', 'mappingId'].every((key) =>
    typeof value[key] === 'string' && OPAQUE_ID.test(value[key])), 'EXPECTED_INVALID');
  return Object.freeze(Object.fromEntries(EXPECTED_KEYS.map((key) => [key, value[key]])));
}

// Case-insensitive even in inert tests on a non-Windows test host.
export function assertMappingLaunch(mode, environment) {
  requireCondition(MODES.has(mode), 'USAGE');
  const env = new Map();
  for (const [key, value] of Object.entries(environment)) {
    const name = key.toUpperCase();
    requireCondition(!env.has(name), 'ENVIRONMENT_REFUSED');
    env.set(name, value);
  }
  requireCondition(!env.has('GJC_REMOTE_SERVICE_COMPONENT'), 'SERVICE_LAUNCH_REFUSED');
  requireCondition(![...env.keys()].some((key) => key.startsWith('GJC_REMOTE_')), 'ENVIRONMENT_REFUSED');
  requireCondition(env.get('GJC_PORTABLE_CHECKOUT_TEST') === '1', 'GUEST_OPT_IN_REQUIRED', 'BLOCKED');
  for (const key of ['NODE_OPTIONS', 'NODE_PATH', 'BUN_OPTIONS', 'BUN_INSPECT', 'BUN_INSPECT_CONNECT_TO', 'BUN_INSPECT_PRELOAD']) {
    requireCondition(!env.get(key), 'ENVIRONMENT_REFUSED');
  }
  if (mode === 'missing-roles') {
    requireCondition(!env.has('GJC_MANAGEMENT_ROLE_BINDINGS'), 'ROLE_BINDINGS_MUST_BE_ABSENT');
  } else {
    const roles = env.get('GJC_MANAGEMENT_ROLE_BINDINGS');
    requireCondition(typeof roles === 'string' && roles.length > 0 &&
      Buffer.byteLength(roles, 'utf8') <= 8192, 'ROLE_BINDINGS_REQUIRED', 'BLOCKED');
  }
  if (mode === 'bot') {
    // The shipped reader may complete a pending handshake. This assertion must
    // come from an operator who stopped M/R writers and all other B readers for
    // the entire stage. Neither this flag nor preflight constitutes a lock.
    requireCondition(env.get('GJC_PORTABLE_MAPPING_FINALIZED_EXCLUSIVE') === '1',
      'FINALIZED_EXCLUSIVE_REQUIRED', 'BLOCKED');
  }
  return env;
}

function sameWindowsPath(left, right) {
  return typeof left === 'string' && typeof right === 'string' &&
    windowsPath.normalize(left).toLowerCase() === windowsPath.normalize(right).toLowerCase();
}

export function assertMappingRuntime(mode, runtime, root) {
  requireCondition(MODES.has(mode), 'USAGE');
  requireCondition(runtime?.platform === 'win32' && runtime.arch === 'x64' &&
    typeof runtime.execPath === 'string' && typeof root === 'string' &&
    Array.isArray(runtime.execArgv), 'RUNTIME_REFUSED');
  if (mode === 'management') {
    const version = runtime.versions?.node;
    const major = typeof version === 'string' ? Number(version.split('.')[0]) : NaN;
    requireCondition(runtime.versions?.bun === undefined && runtime.release?.name === 'node' &&
      Number.isInteger(major) && major >= 26 &&
      windowsPath.basename(runtime.execPath).toLowerCase() === 'node.exe' &&
      runtime.execArgv.length === 0, 'RUNTIME_REFUSED');
  } else {
    requireCondition(runtime.versions?.bun === '1.4.5' &&
      sameWindowsPath(runtime.execPath, windowsPath.join(root, 'runtime', 'bun.exe')) &&
      runtime.execArgv.length === 2 &&
      runtime.execArgv.includes('--no-install') && runtime.execArgv.includes('--no-env-file'), 'RUNTIME_REFUSED');
  }
}

export function assertMappingSelfTest(mode, result) {
  requireCondition(['management', 'bot'].includes(mode) &&
    exact(result, ['role', 'mst', 'bst', 'writes']) && result.role === mode &&
    result.mst === (mode === 'management') && result.bst === (mode === 'bot') &&
    result.writes === 0, 'NATIVE_SELF_TEST_FAILED');
  // This is the native self-test's committed-write result. MST exercises and
  // removes private scratch files; it is not zero transient filesystem I/O.
  return Object.freeze({ role: result.role, mst: result.mst, bst: result.bst, writes: 0 });
}

function bytes(value) {
  return value instanceof Uint8Array && value.byteLength > 0;
}

export function assertFinalizedMappingSnapshot(snapshot, parseJsonBytes) {
  const ambiguous = 'NATIVE_SNAPSHOT_AMBIGUOUS';
  const readerRequired = 'NATIVE_SNAPSHOT_READER_REQUIRED';
  requireCondition(record(snapshot) && snapshot.nativeVerified === true &&
    snapshot.controlRootAbsent !== true && snapshot.managementMarkerPresent !== true &&
    snapshot.bootstrapBlockerPresent !== true && snapshot.genesisProbePresent !== true &&
    snapshot.code == null && snapshot.manualCleanupBytes == null &&
    snapshot.terminalCloseBytes == null && snapshot.recoveryBytes == null &&
    snapshot.controlRootName === 'control-root.json' && snapshot.wrapperName === 'managed-v1-wrapper.json' &&
    ['controlRootBytes', 'wrapperBytes', 'targetBytes'].every((key) => bytes(snapshot[key])), ambiguous, 'BLOCKED');
  if (snapshot.successorBundle !== undefined) {
    const bundle = snapshot.successorBundle;
    requireCondition(record(bundle) && record(bundle.head), ambiguous, 'BLOCKED');
    requireCondition(bundle.head.phase === 'terminal', 'NATIVE_SNAPSHOT_PENDING', 'BLOCKED');
    requireCondition(record(bundle.request) && record(bundle.finality) && record(bundle.receipt), ambiguous, 'BLOCKED');
    // Native verification binds these fields to the terminal authority graph;
    // finality alone also admits the product's valid no-reader mode.
    requireCondition(bundle.request.readerMode === 'bound-reader' && bundle.receipt.readerMode === 'bound-reader',
      readerRequired, 'BLOCKED');
  } else {
    requireCondition(bytes(snapshot.genesisRequestBytes) && bytes(snapshot.rvfBytes) && bytes(snapshot.receiptBytes),
      ambiguous, 'BLOCKED');
    // Parse the request bytes already authenticated by native preflight.
    let request;
    try { request = parseJsonBytes(snapshot.genesisRequestBytes); } catch { throw refusal(ambiguous, 'BLOCKED'); }
    requireCondition(record(request), ambiguous, 'BLOCKED');
    requireCondition(request.requestedReaderMode === 'handshake', readerRequired, 'BLOCKED');
  }
}

function expectedRoute(route, expected) {
  return record(route) && ['hostId', 'workspaceId', 'mappingId'].every((key) => route[key] === expected[key]) &&
    route.workDir === null;
}

export function assertExpectedMappingTarget(target, expected, expectedHostSetFingerprint) {
  requireCondition(record(target) && target.tokenConfigHostSetFingerprint === expectedHostSetFingerprint &&
    target.targetState === 'managed' && target.dispatchClass === 'workspace-only' &&
    exact(target.routes, [expected.channelId]) && exact(target.mappings, [expected.mappingId]) &&
    expectedRoute(target.routes[expected.channelId], expected) &&
    target.routes[expected.channelId].channelId === expected.channelId &&
    expectedRoute(target.mappings[expected.mappingId], expected), 'MAPPING_ASSERTION_FAILED');
}

export function assertMappingReadResult(mode, snapshot, state, expected) {
  requireCondition(['bot', 'missing-roles'].includes(mode), 'USAGE');
  if (mode === 'missing-roles') {
    requireCondition(snapshot?.nativeVerified === false && snapshot.code === 'MANAGEMENT_ROLE_BINDING_REQUIRED' &&
      snapshot.writesPerformed === false &&
      ['managedAuthorityWrites', 'targetWrites', 'controlWrites', 'targetWritesCommitted', 'botStateCommittedWrites']
        .every((key) => snapshot[key] === 0) &&
      state?.ok === false && exact(state.map, []) && state.classification?.sourceKind === 'unavailable' &&
      state.classification?.routeDisposition === 'no-route' &&
      state.classification?.dispatchClass === 'workspace-only', 'MISSING_ROLES_ASSERTION_FAILED');
    return Object.freeze({ nativeVerified: false, readerCode: 'MANAGEMENT_ROLE_BINDING_REQUIRED',
      mappedChannels: 0, sourceKind: 'unavailable', routeDisposition: 'no-route' });
  }
  requireCondition(snapshot?.nativeVerified === true && state?.ok === true &&
    state.classification?.sourceKind === 'managed-v1' && state.classification?.routeDisposition === 'no-route' &&
    state.classification?.dispatchClass === 'workspace-only' && exact(state.map, [expected.channelId]) &&
    expectedRoute(state.map[expected.channelId], expected), 'MAPPING_ASSERTION_FAILED');
  return Object.freeze({ nativeVerified: true, mappedChannels: 1, expectedRouteMatched: true,
    workDir: null, sourceKind: 'managed-v1', routeDisposition: 'no-route' });
}

function receipt(mode, status, code, evidence = {}) {
  return Object.freeze({ version: 1, probe: 'portable-mapping', mode: MODES.has(mode) ? mode : null,
    status, code, actualServiceLifecycle: false, dispatchAuthorized: false, ...evidence });
}

export function mappingProbeFailure(mode, error) {
  return receipt(mode, REFUSALS.has(error) ? error.status : 'FAIL',
    REFUSALS.has(error) ? error.code : 'PROBE_FAILED');
}

export function assertMappingAbsolutePath(value) {
  requireCondition(typeof value === 'string' && value.length <= 32760 && /^[A-Za-z]:[\\/]/.test(value) &&
    !/[\u0000-\u001f]/u.test(value), 'PATH_REFUSED');
  for (const segment of value.slice(3).split(/[\\/]/u).filter(Boolean)) {
    requireCondition(segment !== '.' && segment !== '..' &&
      !/[:*?"<>|]/u.test(segment) && !/[ .]$/u.test(segment), 'PATH_REFUSED');
  }
  return windowsPath.normalize(value);
}

function physicalAbsolutePath(value, kind) {
  const normalized = assertMappingAbsolutePath(value);
  let current = windowsPath.parse(normalized).root;
  const segments = normalized.slice(current.length).split('\\').filter(Boolean);
  const paths = [current];
  for (const segment of segments) {
    current = windowsPath.join(current, segment);
    paths.push(current);
  }
  for (const [index, path] of paths.entries()) {
    const stat = lstatSync(path);
    const leafFile = index === paths.length - 1 && kind === 'file';
    requireCondition(!stat.isSymbolicLink() && (leafFile ? stat.isFile() && stat.nlink === 1 : stat.isDirectory()) &&
      sameWindowsPath(realpathSync(path), path), 'PATH_REFUSED');
  }
  return normalized;
}

function physicalModule(root, relative) {
  const path = physicalAbsolutePath(windowsPath.join(root, relative), 'file');
  const within = windowsPath.relative(root, path);
  requireCondition(within !== '' && !within.startsWith('..') && !windowsPath.isAbsolute(within), 'MODULE_REFUSED');
  return path;
}

function boundedFile(path, maximum) {
  const before = lstatSync(path);
  requireCondition(before.isFile() && before.size > 0 && before.size <= maximum, 'INPUT_REFUSED');
  const content = readFileSync(path);
  const after = lstatSync(path);
  requireCondition(content.length === before.size && content.length <= maximum &&
    ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs'].every((key) => before[key] === after[key]), 'INPUT_REFUSED');
  return content;
}

function assertPackageResolution(root, source) {
  const require = createRequire(pathToFileURL(source));
  for (const [specifier, relative] of [
    ['@gjc-remote/shared/package.json', 'node_modules/@gjc-remote/shared/package.json'],
    ['@gjc-remote/shared/mapping-envelope', 'node_modules/@gjc-remote/shared/mapping-envelope.js'],
    ['@gjc-remote/native-control', 'node_modules/@gjc-remote/native-control/src/public.js'],
  ]) {
    requireCondition(sameWindowsPath(physicalAbsolutePath(require.resolve(specifier), 'file'),
      physicalModule(root, relative)), 'MODULE_REFUSED');
  }
}

async function runChild(args) {
  const mode = MODES.has(args[0]) ? args[0] : null;
  let failureCode = 'PROBE_FAILED';
  try {
    requireCondition(args.length === 4 && mode !== null, 'USAGE');
    const environment = assertMappingLaunch(mode, process.env);
    const [, suppliedRoot, suppliedConfig, suppliedExpected] = args;
    assertMappingRuntime(mode, process, suppliedRoot);
    failureCode = 'PATH_REFUSED';
    const root = physicalAbsolutePath(suppliedRoot, 'directory');
    const configPath = physicalAbsolutePath(suppliedConfig, 'file');
    const expectedPath = physicalAbsolutePath(suppliedExpected, 'file');
    physicalAbsolutePath(process.execPath, 'file');
    physicalAbsolutePath(fileURLToPath(import.meta.url), 'file');
    assertMappingRuntime(mode, process, root);
    failureCode = 'MODULE_REFUSED';
    const fromRoot = (relative) => import(pathToFileURL(physicalModule(root, relative)).href);
    const configModulePath = physicalModule(root, 'bot/src/config.js');
    const readerModulePath = physicalModule(root, 'bot/src/managed-authority-reader.js');
    const nativeModulePath = physicalModule(root, 'node_modules/@gjc-remote/native-control/src/index.js');
    for (const source of [configModulePath, readerModulePath, nativeModulePath]) assertPackageResolution(root, source);
    const { parseStrictJsonBytes } = await fromRoot('node_modules/@gjc-remote/shared/strict-json.js');
    failureCode = 'EXPECTED_INVALID';
    const expected = assertExpectedMapping(parseStrictJsonBytes(boundedFile(expectedPath, 4096),
      { maxBytes: 4096, maxDepth: 4, maxNodes: 32 }));
    failureCode = 'MODULE_REFUSED';
    const { managedHostSetFingerprint, validateManagedChannelsV2 } = await fromRoot('node_modules/@gjc-remote/shared/mapping-envelope.js');
    // The algorithm hashes host IDs only. No token catalog or secret is read.
    const expectedHostSetFingerprint = managedHostSetFingerprint(new Map([[expected.hostId, null]]));
    const { parseProvisionedManagementRoleBindings, loadManagedChannelMapState } = await import(pathToFileURL(configModulePath).href);
    let roles;
    let native;
    let selfTest;
    if (mode !== 'missing-roles') {
      failureCode = 'ROLE_BINDINGS_INVALID';
      roles = parseProvisionedManagementRoleBindings(environment.get('GJC_MANAGEMENT_ROLE_BINDINGS'));
      failureCode = 'NATIVE_PROVENANCE_REQUIRED';
      const { verifyPinnedNativeBuildManifest } = await fromRoot('node_modules/@gjc-remote/native-control/src/native-provenance.js');
      const nativeBase = 'node_modules/@gjc-remote/native-control/';
      physicalModule(root, `${nativeBase}build/Release/native_control.node`);
      verifyPinnedNativeBuildManifest({
        manifestBytes: boundedFile(physicalModule(root, `${nativeBase}build/Release/native-control.manifest.json`), 1024 * 1024),
        signatureBytes: boundedFile(physicalModule(root, `${nativeBase}build/Release/native-control.manifest.json.sig`), 16 * 1024),
        packageBytes: boundedFile(physicalModule(root, `${nativeBase}package.json`), 1024 * 1024),
        bundledTrustBytes: boundedFile(physicalModule(root, `${nativeBase}release-keys/trusted.json`), 64 * 1024),
        platform: process.platform,
        architecture: process.arch,
      });
      failureCode = 'NATIVE_UNAVAILABLE';
      const { createManagementNative } = await import(pathToFileURL(nativeModulePath).href);
      native = await createManagementNative({ configPath, roles });
      await native.configureManagementRoles(roles);
      failureCode = 'NATIVE_SELF_TEST_FAILED';
      selfTest = assertMappingSelfTest(mode, await native.runStartupSelfTest());
      if (mode === 'management') return receipt(mode, 'PASS', 'MANAGEMENT_SELF_TEST_VERIFIED', { selfTest });
    }
    let preflight;
    if (mode === 'bot') {
      // Never call the shipped auto-handshaking reader on pending, ambiguous or
      // no-reader authority. Actual operator-enforced exclusive access is required to
      // close the race; neither the assertion flag nor this read can do so.
      try {
        preflight = await native.readManagedMappingSnapshot();
      } catch (error) {
        throw refusal(error?.code === 'MANAGED_HANDSHAKE_PENDING'
          ? 'NATIVE_SNAPSHOT_PENDING' : 'NATIVE_SNAPSHOT_AMBIGUOUS', 'BLOCKED');
      }
      assertFinalizedMappingSnapshot(preflight, parseStrictJsonBytes);
      failureCode = 'NATIVE_SNAPSHOT_AMBIGUOUS';
      let target;
      try {
        target = parseStrictJsonBytes(preflight.targetBytes);
        validateManagedChannelsV2(target);
      } catch {
        throw refusal('NATIVE_SNAPSHOT_AMBIGUOUS', 'BLOCKED');
      }
      assertExpectedMappingTarget(target, expected, expectedHostSetFingerprint);
    }
    failureCode = 'READER_REFUSED';
    const { createManagedAuthorityReader } = await import(pathToFileURL(readerModulePath).href);
    const options = { configPath, expectedHostSetFingerprint };
    // In the negative stage the property is genuinely omitted, not null,
    // fabricated, parsed from an empty variable, or replaced with fake native IO.
    if (mode === 'bot') options.roleBindings = roles;
    const reader = await createManagedAuthorityReader(options);
    const snapshot = await reader.readSnapshot();
    const state = await loadManagedChannelMapState({ current: {}, readSnapshot: async () => snapshot });
    const evidence = assertMappingReadResult(mode, snapshot, state, expected);
    if (mode === 'bot') {
      requireCondition(['controlRootBytes', 'wrapperBytes', 'targetBytes'].every((key) =>
        bytes(snapshot[key]) && Buffer.from(snapshot[key]).equals(Buffer.from(preflight[key]))) &&
        snapshot.targetIdentity === preflight.targetIdentity &&
        snapshot.targetAclFingerprint === preflight.targetAclFingerprint, 'SNAPSHOT_CHANGED');
      return receipt(mode, 'PASS', 'BOT_MAPPING_VERIFIED',
        { selfTest, finalizedExclusivePrerequisite: true, ...evidence });
    }
    return receipt(mode, 'PASS', 'MISSING_ROLES_REFUSED', evidence);
  } catch (error) {
    return mappingProbeFailure(mode, REFUSALS.has(error) ? error : refusal(failureCode));
  }
}

const invokedPath = process.argv[1] && resolve(process.argv[1]);
const thisPath = fileURLToPath(import.meta.url);
if (invokedPath && (process.platform === 'win32' ? sameWindowsPath(invokedPath, thisPath) : invokedPath === thisPath)) {
  let result = await runChild(process.argv.slice(2));
  let output = `${JSON.stringify(result)}\n`;
  if (Buffer.byteLength(output, 'utf8') > PORTABLE_MAPPING_RECEIPT_MAX_BYTES) {
    result = mappingProbeFailure(result.mode, refusal('OUTPUT_LIMIT'));
    output = `${JSON.stringify(result)}\n`;
  }
  process.stdout.write(output);
  process.exitCode = result.status === 'PASS' ? 0 : 1;
}
