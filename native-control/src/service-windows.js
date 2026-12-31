import {
  SERVICE_LIFECYCLE_LIMITS,
  SERVICE_TRANSACTION_PHASES,
  buildServicePlatformState,
  buildServiceStartupProof,
  buildServiceTransaction,
  buildServiceTrialBoundary,
  validateServiceBootClock,
  validateServiceCursorSet,
  validateServiceKey,
  validateServiceLogEvidence,
  validateServiceRoles,
  validateServiceTrialBoundary,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { createHash } from 'node:crypto';

// Windows Shawl service controller (G003 slices 9-10).  The adapter is deliberately closed:
// all operating-system interaction is through the injected native facade and
// store session.  It never opens files, invokes a shell, or accepts caller
// supplied trust/root overrides.
export const WINDOWS_SERVICE_CONTROLLER_LIMITS = Object.freeze({
  argvElementBytes: 4096,
  // QueryServiceConfigW returns at most 8 KB: a 64-bit structure of 64 bytes and all strings
  // of the service in UTF-16, each with its terminator.
  registrationBytes: 8192,
  outputBytes: 64 * 1024,
  startPollAttempts: 60,
  startPollMs: 250,
  launchCheckAttempts: 20,
  startupWindowMs: 60_000,
  stopWindowMs: 35_000,
  // One native observer page.  The gate reads at most startupReadPages pages
  // inside the boot-monotonic 60s budget; the recorded boundary deadline, not
  // the page count, is the authority for timeout.
  logReadBytes: 1024 * 1024,
  startupReadPages: 512,
  // Half the 2 MiB per-file cursor bound: Shawl rotates only after a write
  // crosses this size, so the crossing record must still fit the cursor.
  logRotateBytes: 1_048_576,
  logRetain: 2,
});

export const WINDOWS_SERVICE_ERROR_CODES = Object.freeze([
  'SERVICE_INVALID', 'SERVICE_UNSUPPORTED', 'SERVICE_ACCESS_DENIED',
  'SERVICE_ALREADY_EXISTS', 'SERVICE_NOT_FOUND', 'SERVICE_STALE',
  'SERVICE_PENDING', 'SERVICE_IO_FAILED', 'SERVICE_TRIAL_NOT_OBSERVED',
  'SERVICE_STARTUP_TIMEOUT', 'SERVICE_MANUAL_CLEANUP', 'SERVICE_AMBIGUOUS',
  'SERVICE_PROCESS_AMBIGUOUS', 'SERVICE_TREE_OVERFLOW',
  'SERVICE_TREE_AMBIGUOUS', 'SERVICE_TREE_SURVIVOR', 'SERVICE_OUTPUT_LIMIT',
]);

// ERROR_PROCESS_ABORTED: the wrapper ended without reporting its stop. Windows may restart
// it by itself, exactly as after a termination by this controller.
const WRAPPER_ABORTED = 1067;

export const WINDOWS_SERVICE_CONTROLLER_REASONS = Object.freeze([
  'resource-drift', 'activation-drift', 'tree-not-quiescent',
  'tree-overflow', 'invocation-not-observed', 'startup-receipt-invalidated',
  'log-epoch-invalid', 'log-offset-gap', 'controller-loss', 'reboot',
  'foreign-resource', 'unmarked-resource', 'process-epoch-changed',
  'ambiguous-process-tree', 'process-tree-overflow', 'tree-survivor',
  'deletion-pending', 'recreated-resource', 'config-drift', 'log-cursor-invalid',
  'stale-epoch', 'registration-too-long',
]);

const NATIVE = Object.freeze([
  'open_win32_service', 'close_win32_service', 'query_win32_service',
  'plan_win32_service_resource', 'create_win32_service_disabled', 'protect_win32_service',
  'set_win32_service_marker', 'configure_win32_service_launch',
  'set_win32_service_start_type', 'set_win32_service_failure_actions',
  'set_win32_service_failure_actions_flag', 'start_win32_service',
  'stop_win32_service', 'delete_win32_service', 'terminate_win32_service_tree',
  'read_boot_id', 'read_process_facts', 'enumerate_process_tree',
  'read_file_facts_no_follow', 'read_win32_boot_clock',
  'open_win32_service_log_observer', 'read_win32_service_log_observer',
  'close_service_handle',
]);
const SESSION_METHODS = Object.freeze(['readJournal', 'appendJournal', 'readStartupProof', 'publishStartupProof', 'readReferences', 'readTrialBoundary', 'publishTrialBoundary']);
const OBSERVER_OPEN_KEYS = Object.freeze(['handle', 'clock', 'cursor', 'wrapperEpochFingerprint', 'childEpochFingerprint', 'treeFingerprint', 'writes']);
const OBSERVER_READ_KEYS = Object.freeze(['clock', 'beforeCursor', 'afterCursor', 'wrapperEpochFingerprint', 'childEpochFingerprint', 'treeFingerprint', 'chunks', 'eof', 'continuity', 'writes']);
const SERVICE_NAME_BOT = 'GJCRemoteBot';
const MARKER_PREFIX = 'gjc-remote:v1:';
const HEX = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;
const EMPTY_FILE_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const NODE_RUNTIME = Object.freeze({ version: '26.7.0', sourceRevision: 'b4f23d3619c98bed09af93a21192f6080197a8c6' });
const BUN_RUNTIME = Object.freeze({ version: '1.4.2', sourceRevision: '744846f844374847c902b5e7fd59b4342a51ef99' });
const LAUNCH_KEYS = Object.freeze([
  'supervisorPath', 'supervisorSha256', 'workingDirectory', 'homeDirectory',
  'runtimePath', 'runtimeSha256', 'runtimeVersion', 'runtimeSourceRevision',
  'entrypointPath', 'entrypointSha256', 'bootstrapPath', 'bootstrapSha256',
  'bootstrapClosureFingerprint', 'runtimeConfigRoot',
  'runtimeConfigRootIdentityFingerprint', 'runtimeConfigPath',
  'runtimeConfigSha256', 'runtimeConfigIdentityFingerprint', 'sdkProfilePath',
  'scopeFingerprint', 'logDirectory', 'logAs', 'logCmdAs', 'channelsConfig',
  'effectiveConfigFingerprint', 'configSourceIdentityFingerprint',
  'runtimePolicyFingerprint',
]);
const START_TYPES = new Set(['disabled', 'demand', 'auto']);
const SERVICE_STATES = new Set(['stopped', 'start-pending', 'running', 'stop-pending', 'continue-pending', 'pause-pending', 'paused']);
const WIN_BOOT = /^win32:[0-9]+$/;
const SNAPSHOT_KEYS = Object.freeze([
  'name', 'serviceRole', 'serviceType', 'startType', 'errorControl', 'tagId',
  'binaryPath', 'loadOrderGroup', 'dependencies', 'accountName',
  'displayName', 'description', 'delayedAutoStart', 'failureResetPeriod',
  'failureRebootMessage', 'failureCommand', 'failureActions',
  'failureActionsOnNonCrashFailures', 'failurePolicy', 'serviceSidType',
  'requiredPrivileges', 'triggerCount', 'preshutdownTimeout', 'securitySha256',
  'aclMatches', 'accountMatchesRole', 'configFingerprint', 'runtime',
]);
const RUNTIME_KEYS = Object.freeze([
  'state', 'controlsAccepted', 'win32ExitCode', 'serviceExitCode',
  'checkpoint', 'waitHint', 'processId', 'serviceFlags', 'fingerprint',
]);
const RESOURCE_DESCRIPTOR_KEYS = Object.freeze([
  'name', 'component', 'serviceKey', 'serviceRole', 'serviceType', 'startType',
  'errorControl', 'tagId', 'binaryPath', 'loadOrderGroup', 'dependencies',
  'accountName', 'displayName', 'description', 'delayedAutoStart',
  'failureResetPeriod', 'failureRebootMessage', 'failureCommand',
  'failureActionsOnNonCrashFailures', 'failureActions', 'failurePolicy',
  'serviceSidType', 'requiredPrivileges', 'triggerCount', 'preshutdownTimeout',
  'securitySha256', 'aclMatches', 'accountMatchesRole', 'configFingerprint',
  'runtimeFingerprint',
]);

function plain(value) { return value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype; }
function exact(value, keys) { return plain(value) && Reflect.ownKeys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)); }
function exactDataValues(value, keys) {
  if (!exact(value, keys)) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const values = Object.create(null);
  for (const key of keys) {
    const descriptor = descriptors[key];
    if (!descriptor || descriptor.enumerable !== true || descriptor.get || descriptor.set || !Object.hasOwn(descriptor, 'value')) return null;
    values[key] = descriptor.value;
  }
  return values;
}
function freeze(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(freeze));
  if (plain(value)) {
    const copy = {};
    for (const key of Reflect.ownKeys(value)) copy[key] = freeze(value[key]);
    return Object.freeze(copy);
  }
  return value;
}
function fail(code, operation, writes = 0, ambiguous = false, reason = undefined) { const error = new Error(`${operation} failed`); error.name = 'ServiceWindowsError'; error.code = code; error.operation = operation; error.writes = writes; error.ambiguous = ambiguous; if (reason !== undefined) error.reason = reason; throw error; }
function writesOf(value) { return Number.isSafeInteger(value) && value >= 0 ? value : 0; }
function marker(fingerprint) { return `${MARKER_PREFIX}${fingerprint}`; }
function validMarker(value) { return typeof value === 'string' && value.startsWith(MARKER_PREFIX) && validHash(value.slice(MARKER_PREFIX.length)); }
function validPath(value) { return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= SERVICE_LIFECYCLE_LIMITS.pathBytes && /^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/]+)/.test(value); }
function validHash(value) { return typeof value === 'string' && HEX.test(value); }
function validCanonicalWindowsPath(value) {
  if (typeof value !== 'string' || !validPath(value) || !/^[A-Z]:\\/.test(value) || value.includes('/') || value.endsWith('\\')) return false;
  const parts = value.slice(3).split('\\');
  if (parts.length === 0 || parts.some((part) => part === '' || part === '.' || part === '..' || /[<>:"|?*\u0000-\u001f]/.test(part) || /[. ]$/.test(part))) return false;
  return true;
}
// CommandLineToArgvW-compatible serialization used by addon.cc.  The native
// side quotes every argument (including arguments without whitespace), doubles
// trailing backslashes, and escapes backslashes immediately preceding quotes.
export function serializeWindowsCommandLine(argv) {
  if (!Array.isArray(argv) || argv.length === 0 || argv.some((value) => typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > WINDOWS_SERVICE_CONTROLLER_LIMITS.argvElementBytes)) throw new TypeError('invalid Windows command line');
  return argv.map((argument) => {
    let result = '"'; let backslashes = 0;
    for (const character of argument) {
      if (character === '\\') { backslashes += 1; continue; }
      if (character === '"') { result += '\\'.repeat(backslashes * 2 + 1) + '"'; backslashes = 0; continue; }
      result += '\\'.repeat(backslashes) + character; backslashes = 0;
    }
    return result + '\\'.repeat(backslashes * 2) + '"';
  }).join(' ');
}
function contentAddressedShawlPath(value, digest) {
  if (!validPath(value) || !validHash(digest)) return false;
  const normalized = value.replaceAll('\\', '/').toLowerCase();
  return normalized.endsWith('/shawl.exe') && normalized.includes(`/shawl/${digest}/`);
}
function roleKey(component, serviceKey) { return component === 'bot' ? SERVICE_NAME_BOT : `GJCRemoteDaemon-${serviceKey}`; }
function expectedStopTimeout(component) { return component === 'bot' ? 30000 : 20000; }
function expectedLogAs(component, serviceKey) {
  return component === 'bot' ? 'gjc-remote-bot-wrapper' : `gjc-remote-daemon-${serviceKey}-wrapper`;
}
function expectedLogCmdAs(component, serviceKey) {
  return component === 'bot' ? 'gjc-remote-bot-child' : `gjc-remote-daemon-${serviceKey}-child`;
}
// This is the native ABI's normalized wire value.  Do not use the expanded
// comma representation here: addon.cc accepts exactly this token.
function actionPolicy(final) { return final ? 'restart-3x-10s' : 'none'; }

export function windowsServiceName(component, serviceKey) {
  if (component === 'bot' && serviceKey === 'bot') return SERVICE_NAME_BOT;
  if (component === 'daemon' && typeof serviceKey === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?-[0-9a-f]{64}$/.test(serviceKey)) return roleKey(component, serviceKey);
  throw new TypeError('invalid Windows service key');
}

function launchFields(value, component, serviceKey, requirePolicy) {
  const policyKeys = LAUNCH_KEYS.filter((key) => key !== 'runtimePolicyFingerprint');
  const fields = requirePolicy
    ? exactDataValues(value, LAUNCH_KEYS)
    : exactDataValues(value, LAUNCH_KEYS) ?? exactDataValues(value, policyKeys);
  if (!fields || (component !== 'bot' && component !== 'daemon')) throw new TypeError('invalid Windows Launch');
  if (!requirePolicy) delete fields.runtimePolicyFingerprint;
  windowsServiceName(component, serviceKey);
  const pathKeys = [
    'supervisorPath', 'workingDirectory', 'homeDirectory', 'runtimePath',
    'entrypointPath', 'bootstrapPath', 'logDirectory',
  ];
  if (pathKeys.some((key) => !validCanonicalWindowsPath(fields[key]))) throw new TypeError('invalid Windows Launch path');
  const runtime = component === 'bot' ? NODE_RUNTIME : BUN_RUNTIME;
  const hashKeys = [
    'supervisorSha256', 'runtimeSha256', 'entrypointSha256', 'bootstrapSha256',
    'bootstrapClosureFingerprint', 'scopeFingerprint',
    'effectiveConfigFingerprint', 'configSourceIdentityFingerprint',
  ];
  if (hashKeys.some((key) => !validHash(fields[key])) ||
      fields.runtimeVersion !== runtime.version || fields.runtimeSourceRevision !== runtime.sourceRevision ||
      !HEX40.test(fields.runtimeSourceRevision) ||
      (component === 'bot' && (fields.runtimeConfigRoot !== null ||
        fields.runtimeConfigRootIdentityFingerprint !== null || fields.runtimeConfigPath !== null ||
        fields.runtimeConfigSha256 !== null || fields.runtimeConfigIdentityFingerprint !== null ||
        fields.sdkProfilePath !== null || !validCanonicalWindowsPath(fields.channelsConfig))) ||
      (component === 'daemon' && (!validCanonicalWindowsPath(fields.runtimeConfigRoot) ||
        !validHash(fields.runtimeConfigRootIdentityFingerprint) ||
        !validCanonicalWindowsPath(fields.runtimeConfigPath) || fields.runtimeConfigSha256 !== EMPTY_FILE_SHA256 ||
        !validHash(fields.runtimeConfigIdentityFingerprint) ||
        (fields.sdkProfilePath !== null && !validCanonicalWindowsPath(fields.sdkProfilePath)) ||
        fields.channelsConfig !== null ||
        fields.runtimeConfigRoot !== `${fields.workingDirectory}\\runtime-config` ||
        fields.runtimeConfigPath !== `${fields.runtimeConfigRoot}\\.bunfig.toml`)) ||
      !validCanonicalWindowsPath(fields.bootstrapPath) ||
      (component === 'bot' ? !validCanonicalWindowsPath(fields.channelsConfig) : fields.channelsConfig !== null) ||
      !validWin32Leaf(fields.supervisorPath, 'shawl.exe') ||
      !validWin32Leaf(fields.runtimePath, component === 'bot' ? 'node.exe' : 'bun.exe') ||
      !validWin32Leaf(fields.entrypointPath, component === 'bot' ? 'bot.js' : 'daemon.js') ||
      !validWin32Leaf(fields.bootstrapPath, 'service-bootstrap.js') ||
      fields.logAs !== expectedLogAs(component, serviceKey) ||
      fields.logCmdAs !== expectedLogCmdAs(component, serviceKey) ||
      (requirePolicy && !validHash(fields.runtimePolicyFingerprint))) {
    throw new TypeError('invalid Windows Launch policy');
  }
  return fields;
}

function validWin32Leaf(value, expected) {
  const leaf = value.slice(value.lastIndexOf('\\') + 1).toLowerCase();
  return leaf === expected;
}

function serviceEnvironment(launch, component, serviceKey, launchFingerprint, policyTemplate) {
  const environment = [
    ['HOME', launch.homeDirectory], ['USERPROFILE', launch.homeDirectory],
    ['NODE_OPTIONS', ''], ['NODE_PATH', ''],
  ];
  if (component === 'daemon') {
    environment.push(
      ['BUN_OPTIONS', ''], ['BUN_INSPECT_PRELOAD', launch.bootstrapPath],
      ['XDG_CONFIG_HOME', launch.runtimeConfigRoot], ['BUN_INSPECT', ''],
      ['BUN_INSPECT_CONNECT_TO', ''], ['GJC_CODING_AGENT_DIR', launch.sdkProfilePath ?? ''],
    );
  } else {
    environment.push(['CHANNELS_CONFIG', launch.channelsConfig]);
  }
  environment.push(
    ['GJC_REMOTE_SERVICE_COMPONENT', component],
    ['GJC_REMOTE_SERVICE_KEY', serviceKey],
    ['GJC_REMOTE_SUPERVISOR_SHA256', launch.supervisorSha256],
    ['GJC_REMOTE_RUNTIME_VERSION', launch.runtimeVersion],
    ['GJC_REMOTE_RUNTIME_SOURCE_REVISION', launch.runtimeSourceRevision],
    ['GJC_REMOTE_RUNTIME_SHA256', launch.runtimeSha256],
    ['GJC_REMOTE_ENTRYPOINT_SHA256', launch.entrypointSha256],
    ['GJC_REMOTE_BOOTSTRAP_PATH', launch.bootstrapPath],
    ['GJC_REMOTE_BOOTSTRAP_SHA256', launch.bootstrapSha256],
    ['GJC_REMOTE_BOOTSTRAP_CLOSURE_FINGERPRINT', launch.bootstrapClosureFingerprint],
    ['GJC_REMOTE_RUNTIME_CONFIG_ROOT_IDENTITY_FINGERPRINT', launch.runtimeConfigRootIdentityFingerprint ?? ''],
    ['GJC_REMOTE_RUNTIME_CONFIG_PATH', launch.runtimeConfigPath ?? ''],
    ['GJC_REMOTE_RUNTIME_CONFIG_SHA256', launch.runtimeConfigSha256 ?? ''],
    ['GJC_REMOTE_RUNTIME_CONFIG_IDENTITY_FINGERPRINT', launch.runtimeConfigIdentityFingerprint ?? ''],
    ['GJC_REMOTE_SDK_PROFILE_PATH', launch.sdkProfilePath ?? ''],
    ['GJC_REMOTE_SCOPE_FINGERPRINT', launch.scopeFingerprint],
    ['GJC_REMOTE_EFFECTIVE_CONFIG_FINGERPRINT', launch.effectiveConfigFingerprint],
    ['GJC_REMOTE_CONFIG_SOURCE_IDENTITY_FINGERPRINT', launch.configSourceIdentityFingerprint],
    ['GJC_REMOTE_LAUNCH_FINGERPRINT', launchFingerprint],
    ['GJC_REMOTE_RUNTIME_POLICY_FINGERPRINT', policyTemplate ? '@runtime-policy-fingerprint' : launch.runtimePolicyFingerprint],
  );
  return Object.freeze(environment.map((entry) => Object.freeze(entry)));
}

function childArguments(launch, component) {
  // Bun takes the file after a separate --config for the script to run.
  return component === 'bot'
    ? [launch.runtimePath, launch.entrypointPath]
    : [launch.runtimePath, `--config=${launch.runtimeConfigPath}`, '--no-env-file', launch.entrypointPath];
}

export function windowsServiceLaunchFingerprint(value, component, serviceKey) {
  const launch = launchFields(value, component, serviceKey, true);
  const fields = Object.fromEntries(LAUNCH_KEYS.filter((key) => key !== 'runtimePolicyFingerprint').map((key) => [key, launch[key]]));
  return canonicalJsonHash({
    kind: 'gjc-remote/windows-service-launch/v1', component, serviceKey, launch: fields,
  });
}

export function windowsServiceRuntimePolicyFingerprint(value, component, serviceKey) {
  const launch = launchFields(value, component, serviceKey, false);
  const fields = Object.fromEntries(LAUNCH_KEYS.filter((key) => key !== 'runtimePolicyFingerprint').map((key) => [key, launch[key]]));
  const launchFingerprint = canonicalJsonHash({
    kind: 'gjc-remote/windows-service-launch/v1', component, serviceKey, launch: fields,
  });
  const environment = Object.fromEntries(serviceEnvironment(
    launch, component, serviceKey, launchFingerprint, true,
  ));
  return canonicalJsonHash({
    argv: childArguments(launch, component), component, environment,
    kind: 'gjc-remote/windows-runtime-policy/v1', launchFingerprint,
    runtimeSourceRevision: launch.runtimeSourceRevision,
    runtimeVersion: launch.runtimeVersion, serviceKey,
  });
}

export function buildWindowsShawlArgv(input) {
  if (!exact(input, ['component', 'serviceKey', 'launch'])) throw new TypeError('invalid Shawl input');
  const { component, serviceKey } = input;
  const launch = launchFields(input.launch, component, serviceKey, true);
  windowsServiceName(component, serviceKey);
  // Fingerprint helpers revalidate a plain caller record; `launch` is the
  // null-prototype captured copy, so hash the same captured values via a
  // plain snapshot rather than re-reading the caller object.
  const snapshot = { ...launch };
  const policyFingerprint = windowsServiceRuntimePolicyFingerprint(snapshot, component, serviceKey);
  if (launch.runtimePolicyFingerprint !== policyFingerprint) throw new TypeError('invalid Windows runtime policy fingerprint');
  const launchFingerprint = windowsServiceLaunchFingerprint(snapshot, component, serviceKey);
  const timeout = expectedStopTimeout(component);
  const argv = [
    launch.supervisorPath, 'run', '--name', windowsServiceName(component, serviceKey), '--cwd', launch.workingDirectory,
  ];
  for (const [key, value] of serviceEnvironment(launch, component, serviceKey, launchFingerprint, false)) {
    argv.push('--env', `${key}=${value}`);
  }
  argv.push(
    '--kill-process-tree', '--restart-if-not', '0', '--restart-delay', '10000', '--stop-timeout', String(timeout),
    '--log-dir', launch.logDirectory, '--log-as', launch.logAs, '--log-cmd-as', launch.logCmdAs,
    '--log-rotate', `bytes=${WINDOWS_SERVICE_CONTROLLER_LIMITS.logRotateBytes}`,
    '--log-retain', String(WINDOWS_SERVICE_CONTROLLER_LIMITS.logRetain),
    '--', ...childArguments(launch, component),
  );
  return Object.freeze(argv);
}

const START_TYPE_CODES = Object.freeze({ auto: 2, demand: 3, disabled: 4 });
const FAILURE_ACTION_CODES = Object.freeze({ none: 0, restart: 1, reboot: 2, 'run-command': 3 });

// The same value as Win32ServiceConfigFingerprint in addon.cc. Recovery needs it for a
// service that was left between two recorded configurations.
export function windowsServiceConfigFingerprint(service) {
  const hash = createHash('sha256');
  const field = (value) => {
    if (value === undefined || value === null) throw new TypeError('invalid Windows service configuration');
    const bytes = Buffer.from(typeof value === 'boolean' ? (value ? '1' : '0') : String(value), 'utf8');
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(bytes.length));
    hash.update(length).update(bytes);
  };
  for (const value of [
    'gjc-remote/win32-service-config/v1', service.name, service.serviceRole, service.serviceType,
    START_TYPE_CODES[service.startType], service.errorControl, service.tagId, service.binaryPath, service.loadOrderGroup,
    ...service.dependencies, service.accountName, service.displayName, service.description, service.delayedAutoStart,
    service.failureResetPeriod, service.failureRebootMessage, service.failureCommand,
    ...service.failureActions.flatMap(({ type, delayMs }) => [FAILURE_ACTION_CODES[type], delayMs]),
    service.failureActionsOnNonCrashFailures, service.serviceSidType, ...service.requiredPrivileges,
    service.triggerCount, service.preshutdownTimeout, service.securitySha256,
  ]) field(value);
  return hash.digest('hex');
}

export function windowsServiceResourceFingerprint(descriptor) {
  if (!plain(descriptor)) throw new TypeError('invalid Windows resource descriptor');
  // The platform resource CAS covers immutable SCM configuration only.  SCM
  // runtime state (including the wrapper/runtime fingerprint) changes on
  // every start/stop and is proved separately by the process/boot receipts.
  // Normalize this field here as a defensive boundary so callers cannot
  // accidentally fold a dynamic runtime observation into T.
  const identity = { ...descriptor, runtimeFingerprint: null };
  // Accepting a nested runtime object in a caller-provided descriptor must
  // not reintroduce SCM state into the identity hash either.  The service controller
  // emits only the flattened descriptor below, but this guard keeps the
  // exported fingerprint boundary unambiguous.
  delete identity.runtime;
  return canonicalJsonHash({ kind: 'windows-service-resource/v1', ...identity });
}

function validateConfiguration(configuration, component) {
  const pathKeys = ['runtimePath', 'workingDirectory', 'homeDirectory', 'logDirectory'];
  const required = component === 'bot' ? [...pathKeys, 'channelsConfig', 'expectedHostSetFingerprint', 'expectedHostCount'] : pathKeys;
  if (!exact(configuration, required) || pathKeys.some((key) => !validPath(configuration[key]))) return false;
  if (component === 'bot' && !validPath(configuration.channelsConfig)) return false;
  if (component === 'bot' && (!validHash(configuration.expectedHostSetFingerprint) || !Number.isSafeInteger(configuration.expectedHostCount) || configuration.expectedHostCount < 0)) return false;
  return true;
}

/** The arguments of a serialized service command line, or null if it is not one. */
export function parseWindowsCommandLine(binaryPath) {
  if (typeof binaryPath !== 'string' || binaryPath.length === 0) return null;
  const args = []; let index = 0;
  while (index < binaryPath.length) {
    while (index < binaryPath.length && /\s/.test(binaryPath[index])) index += 1;
    if (index >= binaryPath.length) break;
    if (binaryPath[index] !== '"') return null;
    index += 1; let value = '';
    while (index < binaryPath.length) {
      let slashes = 0;
      while (index < binaryPath.length && binaryPath[index] === '\\') { slashes += 1; index += 1; }
      if (index < binaryPath.length && binaryPath[index] === '"') {
        value += '\\'.repeat(Math.floor(slashes / 2));
        if (slashes % 2 === 1) { value += '"'; index += 1; continue; }
        index += 1; break;
      }
      value += '\\'.repeat(slashes);
      if (index >= binaryPath.length) return null;
      value += binaryPath[index++];
    }
    if (index > binaryPath.length || (index === binaryPath.length && binaryPath[index - 1] !== '"')) return null;
    args.push(value);
  }
  return args;
}

export function validateWindowsServiceSnapshot(snapshot, op) {
  // snapshot schema is intentionally closed; native additions must be reviewed
  if (!exact(snapshot, SNAPSHOT_KEYS) || !exact(snapshot.runtime, RUNTIME_KEYS) ||
      typeof snapshot.name !== 'string' || typeof snapshot.serviceRole !== 'string' ||
      !Number.isSafeInteger(snapshot.serviceType) || snapshot.serviceType <= 0 ||
      !START_TYPES.has(snapshot.startType) || !Number.isSafeInteger(snapshot.errorControl) || snapshot.errorControl < 0 ||
      !Number.isSafeInteger(snapshot.tagId) || snapshot.tagId < 0 ||
      !SERVICE_STATES.has(snapshot.runtime.state) || typeof snapshot.binaryPath !== 'string' ||
      typeof snapshot.loadOrderGroup !== 'string' || typeof snapshot.accountName !== 'string' ||
      typeof snapshot.displayName !== 'string' || typeof snapshot.description !== 'string' ||
      typeof snapshot.delayedAutoStart !== 'boolean' || !Number.isSafeInteger(snapshot.failureResetPeriod) || snapshot.failureResetPeriod < 0 ||
      typeof snapshot.failureRebootMessage !== 'string' || typeof snapshot.failureCommand !== 'string' ||
      !Array.isArray(snapshot.failureActions) || !snapshot.failureActions.every((a) => exact(a, ['type', 'delayMs']) && typeof a.type === 'string' && Number.isSafeInteger(a.delayMs) && a.delayMs >= 0) ||
      !['none', 'restart-3x-10s', 'other'].includes(snapshot.failurePolicy) ||
      !Array.isArray(snapshot.dependencies) || !snapshot.dependencies.every((v) => typeof v === 'string') ||
      !Number.isSafeInteger(snapshot.serviceSidType) || snapshot.serviceSidType < 0 ||
      !Array.isArray(snapshot.requiredPrivileges) || !snapshot.requiredPrivileges.every((v) => typeof v === 'string') ||
      !Number.isSafeInteger(snapshot.triggerCount) || snapshot.triggerCount < 0 ||
      !Number.isSafeInteger(snapshot.preshutdownTimeout) || snapshot.preshutdownTimeout < 0 ||
      !validHash(snapshot.securitySha256) || !validHash(snapshot.configFingerprint) || !validHash(snapshot.runtime.fingerprint) ||
      typeof snapshot.runtime.processId !== 'number' || !Number.isSafeInteger(snapshot.runtime.processId) || snapshot.runtime.processId < 0 ||
      !Number.isSafeInteger(snapshot.runtime.controlsAccepted) || snapshot.runtime.controlsAccepted < 0 ||
      !Number.isSafeInteger(snapshot.runtime.win32ExitCode) || snapshot.runtime.win32ExitCode < 0 ||
      !Number.isSafeInteger(snapshot.runtime.serviceExitCode) || snapshot.runtime.serviceExitCode < 0 ||
      !Number.isSafeInteger(snapshot.runtime.checkpoint) || snapshot.runtime.checkpoint < 0 ||
      !Number.isSafeInteger(snapshot.runtime.waitHint) || snapshot.runtime.waitHint < 0 ||
      !Number.isSafeInteger(snapshot.runtime.serviceFlags) || snapshot.runtime.serviceFlags < 0 ||
      typeof snapshot.failureActionsOnNonCrashFailures !== 'boolean' ||
      typeof snapshot.aclMatches !== 'boolean' || typeof snapshot.accountMatchesRole !== 'boolean') fail('SERVICE_INVALID', op, 0, true);
  return snapshot;
}

function validateResourceDescriptor(value, component, serviceKey, op) {
  if (!exact(value, RESOURCE_DESCRIPTOR_KEYS) || value.component !== component ||
      value.serviceKey !== serviceKey || value.serviceRole !== component ||
      typeof value.name !== 'string' || value.name !== windowsServiceName(component, serviceKey) ||
      !Number.isSafeInteger(value.serviceType) || value.serviceType !== 0x10 ||
      !START_TYPES.has(value.startType) || !Number.isSafeInteger(value.errorControl) || value.errorControl !== 1 ||
      !Number.isSafeInteger(value.tagId) || value.tagId !== 0 || typeof value.binaryPath !== 'string' ||
      typeof value.loadOrderGroup !== 'string' || !Array.isArray(value.dependencies) ||
      !value.dependencies.every((item) => typeof item === 'string') ||
      typeof value.accountName !== 'string' || value.accountName.length === 0 ||
      typeof value.displayName !== 'string' || typeof value.description !== 'string' ||
      typeof value.delayedAutoStart !== 'boolean' || !Number.isSafeInteger(value.failureResetPeriod) || value.failureResetPeriod < 0 ||
      typeof value.failureRebootMessage !== 'string' || typeof value.failureCommand !== 'string' ||
      typeof value.failureActionsOnNonCrashFailures !== 'boolean' || !Array.isArray(value.failureActions) ||
      !value.failureActions.every((action) => exact(action, ['type', 'delayMs']) &&
        typeof action.type === 'string' && Number.isSafeInteger(action.delayMs) && action.delayMs >= 0) ||
      !['none', 'restart-3x-10s', 'other'].includes(value.failurePolicy) ||
      !Number.isSafeInteger(value.serviceSidType) || value.serviceSidType < 0 ||
      !Array.isArray(value.requiredPrivileges) || !value.requiredPrivileges.every((item) => typeof item === 'string') ||
      !Number.isSafeInteger(value.triggerCount) || value.triggerCount < 0 ||
      !Number.isSafeInteger(value.preshutdownTimeout) || value.preshutdownTimeout < 0 ||
      !validHash(value.securitySha256) || typeof value.aclMatches !== 'boolean' ||
      typeof value.accountMatchesRole !== 'boolean' || !validHash(value.configFingerprint) ||
      value.runtimeFingerprint !== null) fail('SERVICE_INVALID', op, 0, true);
  return value;
}

export function createWindowsServiceController(options) {
  const op = 'create_windows_service_driver';
  const optionKeys = ['native', 'session', 'roles', 'configuration', 'launch', 'shawl', 'clock', 'sleep'];
  const optionalKeys = ['servicePassword', 'servicePasswordRequired'];
  if (!plain(options) || Reflect.ownKeys(options).some((key) => !optionKeys.includes(key) && !optionalKeys.includes(key)) || optionKeys.some((key) => !Object.hasOwn(options, key))) fail('SERVICE_INVALID', op);
  const { native, session, roles, configuration, launch: launchInput, shawl } = options;
  const servicePassword = options.servicePassword;
  const servicePasswordRequired = options.servicePasswordRequired === true;
  const nowMs = options.clock ?? (() => Date.now());
  const sleepMs = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  if (typeof nowMs !== 'function' || typeof sleepMs !== 'function') fail('SERVICE_INVALID', op);
  if ((native === null || (typeof native !== 'object' && typeof native !== 'function')) || !plain(session) || !plain(shawl)) fail('SERVICE_INVALID', op);
  for (const method of SESSION_METHODS) if (typeof session[method] !== 'function') fail('SERVICE_INVALID', op);
  if (session.platform !== 'win32' || session.architecture !== 'x64' || (session.component !== 'bot' && session.component !== 'daemon')) fail('SERVICE_INVALID', op);
  const component = session.component; const serviceKey = session.serviceKey;
  try { validateServiceKey(serviceKey, component); validateServiceRoles(roles, 'win32'); } catch { fail('SERVICE_INVALID', op); }
  if (!validateConfiguration(configuration, component)) fail('SERVICE_INVALID', op);
  if (!exact(shawl, ['path', 'sha256', 'manifestFingerprint', 'runtimeSha256', 'entrypointSha256']) || !validHash(shawl.manifestFingerprint) || !contentAddressedShawlPath(shawl.path, shawl.sha256) || !validHash(shawl.runtimeSha256) || !validHash(shawl.entrypointSha256)) fail('SERVICE_INVALID', op);
  let launch;
  try {
    launch = Object.freeze({ ...launchFields(launchInput, component, serviceKey, true) });
    if (launch.supervisorPath !== shawl.path || launch.supervisorSha256 !== shawl.sha256 ||
        launch.workingDirectory !== configuration.workingDirectory || launch.homeDirectory !== configuration.homeDirectory ||
        launch.runtimePath !== configuration.runtimePath || launch.runtimeSha256 !== shawl.runtimeSha256 ||
        launch.entrypointSha256 !== shawl.entrypointSha256 || launch.logDirectory !== configuration.logDirectory ||
        launch.channelsConfig !== (component === 'bot' ? configuration.channelsConfig : null) ||
        launch.runtimePolicyFingerprint !== windowsServiceRuntimePolicyFingerprint(launch, component, serviceKey)) {
      fail('SERVICE_INVALID', op);
    }
  } catch {
    fail('SERVICE_INVALID', op);
  }
  if (servicePassword !== undefined && (typeof servicePassword !== 'string' || servicePassword.length === 0 || Buffer.byteLength(servicePassword, 'utf8') > SERVICE_LIFECYCLE_LIMITS.servicePasswordBytes || servicePassword.includes('\0'))) fail('SERVICE_INVALID', op);
  if (servicePasswordRequired && servicePassword === undefined) fail('SERVICE_INVALID', op, 0, false, 'service-password-required');
  const descriptors = Object.getOwnPropertyDescriptors(native); const calls = Object.create(null);
  for (const name of NATIVE) { const d = descriptors[name]; if (!d || d.get || d.set || !Object.hasOwn(d, 'value') || typeof d.value !== 'function') fail('SERVICE_INVALID', op); calls[name] = d.value; }
  let serviceControllerWrites = 0; const name = windowsServiceName(component, serviceKey); const expectedOwner = roles[component].value;
  let activeTrial = null;
  // Controller-private native log observer for the active trial.  The handle
  // never leaves the service controller; callers only see validated LogRead pages through
  // the injected observeApplication factory.
  let activeObserver = null;
  const logFamily = { stdout: `child-${serviceKey}-stdout`, stderr: `child-${serviceKey}-stderr`, wrapper: `shawl-${serviceKey}` };

  function nativeCall(method, ...args) { try { const value = Reflect.apply(calls[method], undefined, args); if (plain(value) && Object.hasOwn(value, 'writes')) serviceControllerWrites += writesOf(value.writes); return value; } catch (error) { serviceControllerWrites += writesOf(error?.writes); const code = WINDOWS_SERVICE_ERROR_CODES.includes(error?.code) ? error.code : 'SERVICE_IO_FAILED'; fail(code, typeof error?.operation === 'string' ? error.operation : method, serviceControllerWrites, error?.ambiguous === true || !Number.isSafeInteger(error?.writes)); } }
  // Keep the Windows journal order identical to the shared envelope.  In
  // particular, stopping/quiescent precede resource-published so an update
  // or rollback cannot publish over a live predecessor.
  const phaseOrder = SERVICE_TRANSACTION_PHASES;
  const substepOrder = Object.freeze({ none: 0, intent: 1, action: 2, observed: 3 });
  function sameJson(left, right) { try { return canonicalJsonHash(left) === canonicalJsonHash(right); } catch { return false; } }
  function journal() {
    const value = session.readJournal();
    if (!plain(value) || !Array.isArray(value.entries) || value.entries.length === 0) fail('SERVICE_PENDING', 'read_service_journal', serviceControllerWrites);
    return value;
  }
  // A journal pending record is a prepared transaction edge.  Resolve it from
  // the last committed head before any operation is allowed to inspect or
  // mutate the SCM.  A pending record for another head is deliberately left
  // pending: callers must retry the exact operation after recovery.
  function resolvePending(value, operation, allowed = null) {
    if (value.pending === null || value.pending === undefined) return value.entries.at(-1);
    const pending = value.pending;
    if (!plain(pending) || !['none', 'intent', 'action', 'observed'].includes(pending.substep) ||
        (allowed !== null && !allowed.some((entry) => entry.phase === pending.phase &&
          (entry.substep === undefined || entry.substep === pending.substep)))) {
      fail('SERVICE_PENDING', operation, serviceControllerWrites);
    }
    const latest = value.entries.at(-1);
    // The store exposes the uncommitted record as the final journal entry.
    // Never infer a committed head from a different shape: a detached or
    // mismatched pending record is a write-free recovery condition.
    if (!sameJson(latest, pending)) fail('SERVICE_PENDING', operation, serviceControllerWrites);
    const committed = value.head?.present === true && plain(value.head.value) && Number.isSafeInteger(value.head.value.sequence)
      ? value.entries[value.head.value.sequence - 1]
      : value.entries.at(-2);
    if (!committed) fail('SERVICE_PENDING', operation, serviceControllerWrites);
    let replay;
    try {
      replay = buildServiceTransaction({ ...committed, phase: pending.phase, substep: pending.substep, previousJournalFingerprint: committed.transactionFingerprint });
    } catch {
      fail('SERVICE_PENDING', operation, serviceControllerWrites);
    }
    if (!sameJson(replay, pending)) fail('SERVICE_PENDING', operation, serviceControllerWrites);
    // If the store already exposes the pending record as its committed tail,
    // there is nothing left to append.  Otherwise append the byte-identical
    // replay; appendJournal is the store's linearization point.
    session.appendJournal(pending);
    return replay;
  }
  function transactionBinding(transaction, operation) {
    if (!plain(transaction) || transaction.component !== component || transaction.serviceKey !== serviceKey || transaction.platform !== 'win32' || transaction.architecture !== 'x64' || !plain(transaction.old) || !plain(transaction.candidate) || !plain(transaction.transition) || !plain(transaction.final) || transaction.transition.oldFingerprint !== transaction.old.oldFingerprint || transaction.transition.candidateFingerprint !== transaction.candidate.candidateFingerprint || !validHash(transaction.transactionFingerprint) || !validHash(transaction.transition.transitionFingerprint)) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'resource-drift');
    return transaction;
  }
  function append(phase, substep) {
    const value = journal();
    if (value.pending !== null && value.pending !== undefined) {
      if (!sameJson(value.entries.at(-1), value.pending)) fail('SERVICE_PENDING', 'append_service_journal', serviceControllerWrites);
      const committed = value.head?.present === true && plain(value.head.value) && Number.isSafeInteger(value.head.value.sequence)
        ? value.entries[value.head.value.sequence - 1]
        : value.entries.at(-2);
      if (!plain(value.pending) || value.pending.phase !== phase || value.pending.substep !== substep || !committed) fail('SERVICE_PENDING', 'append_service_journal', serviceControllerWrites);
      let replay;
      try { replay = buildServiceTransaction({ ...committed, phase, substep, previousJournalFingerprint: committed.transactionFingerprint }); } catch { fail('SERVICE_PENDING', 'append_service_journal', serviceControllerWrites); }
      if (!sameJson(replay, value.pending)) fail('SERVICE_PENDING', 'append_service_journal', serviceControllerWrites);
      session.appendJournal(value.pending);
      return value.pending;
    }
    const current = transactionBinding(value.entries.at(-1), 'append_service_journal');
    const previousPhase = phaseOrder.indexOf(current.phase); const nextPhase = phaseOrder.indexOf(phase);
    // A phase may contain more than one independently journaled mutation
    // (for example AUTO then failure-actions).  Repeating a phase is not a
    // rewind; only moving to an earlier lifecycle phase is forbidden.
    // A running trial is stopped as a rollback/uninstall edge after
    // resource-published; the shared order still places stopping before the
    // publish edge so update/rollback can quiesce the old T first.  This is
    // the sole lifecycle back-edge and is only admitted for stop phases.
    const lateStop = (phase === 'stopping' || phase === 'quiescent') && previousPhase >= phaseOrder.indexOf('resource-published');
    if (nextPhase < 0 || (nextPhase < previousPhase && !lateStop)) fail('SERVICE_PENDING', 'append_service_journal', serviceControllerWrites);
    let next;
    try { next = buildServiceTransaction({ ...current, phase, substep, previousJournalFingerprint: current.transactionFingerprint }); } catch { fail('SERVICE_INVALID', 'append_service_journal', serviceControllerWrites); }
    session.appendJournal(next); return next;
  }
  // `native` is the role-projected public facade. Roles are captured by the
  // factory and injected there; passing them here would shift the ABI and make
  // the real facade reject the call before SCM access.
  function handle(access, operation) { const value = nativeCall('open_win32_service', name, component, access); if (value === null) return null; if (value === undefined || (typeof value !== 'object' && typeof value !== 'function')) fail('SERVICE_INVALID', operation, serviceControllerWrites, true); return value; }
  function close(value) { if (value !== null) { try { nativeCall('close_win32_service', value); } catch { /* preserve primary error */ } } }
  function closeObserverHandle(value) { if (value !== null && value !== undefined) { try { nativeCall('close_service_handle', value); } catch { /* preserve primary error */ } } }
  function releaseObserver() { const current = activeObserver; activeObserver = null; if (current !== null) closeObserverHandle(current.handle); }
  function bootClock(value, operation) {
    try { validateServiceBootClock(value); } catch { fail('SERVICE_IO_FAILED', operation, serviceControllerWrites, true); }
    return value;
  }
  function readBootClock(operation) { return bootClock(nativeCall('read_win32_boot_clock'), operation); }
  function boundCursor(cursor, bootFingerprint, operation) {
    try { validateServiceCursorSet(cursor); } catch { fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'log-cursor-invalid'); }
    if (cursor.bootFingerprint !== bootFingerprint || cursor.serviceKey !== serviceKey || cursor.configFingerprint !== launch.effectiveConfigFingerprint) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    return cursor;
  }
  // Epochs are either all absent (no wrapper/child yet) or three hashes with
  // distinct wrapper and child identities.  Any mixed shape is refused.
  function liveEpochs(value, operation) {
    const fields = [value.wrapperEpochFingerprint, value.childEpochFingerprint, value.treeFingerprint];
    if (fields.every((field) => field === null)) return null;
    if (!fields.every(validHash) || value.wrapperEpochFingerprint === value.childEpochFingerprint) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'log-epoch-invalid');
    return Object.freeze({ wrapperEpochFingerprint: value.wrapperEpochFingerprint, childEpochFingerprint: value.childEpochFingerprint, treeFingerprint: value.treeFingerprint });
  }
  function openObserver(service, resumeCursor, operation) {
    const value = nativeCall('open_win32_service_log_observer', service, { ...launch }, resumeCursor);
    if (!exact(value, OBSERVER_OPEN_KEYS) || value.writes !== 0 || value.handle === null || (typeof value.handle !== 'object' && typeof value.handle !== 'function')) {
      closeObserverHandle(plain(value) ? value.handle : null);
      fail('SERVICE_IO_FAILED', operation, serviceControllerWrites, true);
    }
    try {
      const clock = bootClock(value.clock, operation);
      const cursor = boundCursor(value.cursor, clock.bootFingerprint, operation);
      // A resumed observer starts exactly at the protected cursor; evidence
      // must never begin after bytes this controller did not reduce.
      if (resumeCursor !== null && cursor.cursorFingerprint !== resumeCursor.cursorFingerprint) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'log-cursor-invalid');
      return Object.freeze({ handle: value.handle, clock, cursor, epoch: liveEpochs(value, operation) });
    } catch (error) { closeObserverHandle(value.handle); throw error; }
  }
  function readObserverPage(observer) {
    return nativeCall('read_win32_service_log_observer', observer.handle, observer.cursorFingerprint, WINDOWS_SERVICE_CONTROLLER_LIMITS.logReadBytes);
  }
  // Service controller-side structural check of a LogRead page used for final activation
  // rechecks.  The startup gate delegates full page validation to the
  // injected startup observer.
  function validatePage(read, boundary, observer, operation) {
    if (!exact(read, OBSERVER_READ_KEYS) || read.writes !== 0 || read.continuity !== 'complete' || typeof read.eof !== 'boolean' || !Array.isArray(read.chunks)) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    const clock = bootClock(read.clock, operation);
    const before = boundCursor(read.beforeCursor, boundary.bootFingerprint, operation);
    const after = boundCursor(read.afterCursor, boundary.bootFingerprint, operation);
    if (clock.bootFingerprint !== boundary.bootFingerprint || before.cursorFingerprint !== observer.cursorFingerprint) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    const epoch = liveEpochs(read, operation);
    if (epoch === null || epoch.wrapperEpochFingerprint !== boundary.wrapperEpochFingerprint || epoch.childEpochFingerprint !== boundary.childEpochFingerprint) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
    for (let index = 0; index < 2; index += 1) {
      if (after.families[index].directoryIdentityFingerprint !== before.families[index].directoryIdentityFingerprint || after.families[index].nextLogicalOffset < before.families[index].nextLogicalOffset) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-offset-gap');
    }
    return Object.freeze({ clock, after, epoch, eof: read.eof });
  }
  function readBoundary(operation) {
    const receipt = session.readTrialBoundary();
    if (!plain(receipt) || typeof receipt.present !== 'boolean') fail('SERVICE_IO_FAILED', operation, serviceControllerWrites, true);
    if (!receipt.present) return receipt;
    try { validateServiceTrialBoundary(receipt.value); } catch { fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid'); }
    return receipt;
  }
  function boundaryFields(boundary) {
    return {
      serviceKey: boundary.serviceKey, transactionId: boundary.transactionId, transactionNonce: boundary.transactionNonce,
      transitionFingerprint: boundary.transitionFingerprint, attempt: boundary.attempt, revision: boundary.revision,
      previousBoundaryFingerprint: boundary.previousBoundaryFingerprint, phase: boundary.phase,
      bootFingerprint: boundary.bootFingerprint, startTickMs: boundary.startTickMs, lastTickMs: boundary.lastTickMs,
      applicationManifestFingerprint: boundary.applicationManifestFingerprint, resourceFingerprint: boundary.resourceFingerprint,
      effectiveConfigFingerprint: boundary.effectiveConfigFingerprint, configSourceIdentityFingerprint: boundary.configSourceIdentityFingerprint,
      wrapperEpochFingerprint: boundary.wrapperEpochFingerprint, childEpochFingerprint: boundary.childEpochFingerprint,
      initialCursor: boundary.initialCursor, childCursor: boundary.childCursor,
    };
  }
  function boundaryMatches(boundary, transaction, applicationManifestFingerprint) {
    return boundary.serviceKey === serviceKey && boundary.transactionId === transaction.transactionId &&
      boundary.transactionNonce === transaction.transactionNonce &&
      boundary.transitionFingerprint === transaction.transition.transitionFingerprint &&
      boundary.applicationManifestFingerprint === applicationManifestFingerprint &&
      boundary.resourceFingerprint === transaction.transition.platformResourceFingerprint &&
      boundary.effectiveConfigFingerprint === launch.effectiveConfigFingerprint &&
      boundary.configSourceIdentityFingerprint === launch.configSourceIdentityFingerprint;
  }
  function publishBoundary(fields, prior, operation) {
    let boundary;
    try { boundary = buildServiceTrialBoundary(fields); } catch { fail('SERVICE_INVALID', operation, serviceControllerWrites); }
    session.publishTrialBoundary(boundary, prior);
    const published = readBoundary(operation);
    if (!published.present || published.value.boundaryFingerprint !== boundary.boundaryFingerprint) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    return published;
  }
  // Capture (or, for a crash before StartService, reuse) the pre-start
  // boundary.  The 60s budget starts here, before the native start.
  function captureBoundary(service, transaction, applicationManifestFingerprint, operation) {
    const existing = readBoundary(operation);
    if (existing.present) {
      const boundary = existing.value;
      if (boundary.phase !== 'captured' || !boundaryMatches(boundary, transaction, applicationManifestFingerprint)) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
      const opened = openObserver(service, boundary.initialCursor, operation);
      closeObserverHandle(opened.handle);
      if (opened.clock.bootFingerprint !== boundary.bootFingerprint) fail('SERVICE_TRIAL_NOT_OBSERVED', operation, serviceControllerWrites, true, 'reboot');
      if (opened.epoch !== null) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'stale-epoch');
      if (opened.clock.tickMs > boundary.deadlineTickMs) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
      return existing;
    }
    const opened = openObserver(service, null, operation);
    closeObserverHandle(opened.handle);
    if (opened.epoch !== null) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'stale-epoch');
    return publishBoundary({
      serviceKey, transactionId: transaction.transactionId, transactionNonce: transaction.transactionNonce,
      transitionFingerprint: transaction.transition.transitionFingerprint, attempt: 1, revision: 1,
      previousBoundaryFingerprint: null, phase: 'captured', bootFingerprint: opened.clock.bootFingerprint,
      startTickMs: opened.clock.tickMs, lastTickMs: opened.clock.tickMs, applicationManifestFingerprint,
      resourceFingerprint: transaction.transition.platformResourceFingerprint,
      effectiveConfigFingerprint: launch.effectiveConfigFingerprint,
      configSourceIdentityFingerprint: launch.configSourceIdentityFingerprint,
      wrapperEpochFingerprint: null, childEpochFingerprint: null, initialCursor: opened.cursor, childCursor: null,
    }, existing, operation);
  }
  // Open the observer at the boundary resume cursor against a live wrapper
  // and child.  Returns null when epochs are not (yet) available.
  function openLiveObserver(service, boundary, operation) {
    const opened = openObserver(service, boundary.childCursor ?? boundary.initialCursor, operation);
    if (opened.clock.bootFingerprint !== boundary.bootFingerprint) { closeObserverHandle(opened.handle); fail('SERVICE_TRIAL_NOT_OBSERVED', operation, serviceControllerWrites, true, 'reboot'); }
    if (opened.clock.tickMs > boundary.deadlineTickMs) { closeObserverHandle(opened.handle); fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated'); }
    if (opened.epoch === null) { closeObserverHandle(opened.handle); return null; }
    if (boundary.phase === 'observed' && (opened.epoch.wrapperEpochFingerprint !== boundary.wrapperEpochFingerprint || opened.epoch.childEpochFingerprint !== boundary.childEpochFingerprint)) {
      closeObserverHandle(opened.handle); fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'process-epoch-changed');
    }
    return opened;
  }
  // Promote a captured boundary to observed with the unique live epochs.  An
  // already observed boundary is reused unchanged.
  function observeBoundary(receipt, opened, operation) {
    const boundary = receipt.value;
    if (boundary.phase === 'observed') return receipt;
    return publishBoundary({
      ...boundaryFields(boundary), revision: boundary.revision + 1,
      previousBoundaryFingerprint: boundary.boundaryFingerprint, phase: 'observed',
      lastTickMs: Math.max(boundary.lastTickMs, opened.clock.tickMs),
      wrapperEpochFingerprint: opened.epoch.wrapperEpochFingerprint,
      childEpochFingerprint: opened.epoch.childEpochFingerprint, childCursor: opened.cursor,
    }, receipt, operation);
  }
  function bindObserver(opened, boundary) {
    releaseObserver();
    activeObserver = { handle: opened.handle, boundaryFingerprint: boundary.boundaryFingerprint, cursorFingerprint: (boundary.childCursor ?? boundary.initialCursor).cursorFingerprint, startupProof: null };
  }
  // Final activation rechecks the same observer: identical epochs, same
  // boot, bounded clock, continuous cursor through EOF.  A lost observer is
  // a retriable pending state; a changed epoch or expired deadline
  // invalidates the startup receipt.
  function recheckLogCursor(operation) {
    const observer = activeObserver;
    if (observer === null || observer.startupProof === null) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    const receipt = readBoundary(operation);
    const proof = session.readStartupProof();
    if (!receipt.present || receipt.value.boundaryFingerprint !== observer.boundaryFingerprint || !proof?.present || proof.value?.startupProof !== observer.startupProof) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
    const boundary = receipt.value;
    try {
      for (let page = 0; page < WINDOWS_SERVICE_CONTROLLER_LIMITS.startupReadPages; page += 1) {
        let read;
        try { read = readObserverPage(observer); } catch (error) {
          if (error?.code === 'SERVICE_STALE') fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
          fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
        }
        const checked = validatePage(read, boundary, observer, operation);
        if (checked.clock.tickMs > boundary.deadlineTickMs) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
        observer.cursorFingerprint = checked.after.cursorFingerprint;
        if (checked.eof) return;
      }
    } catch (error) { releaseObserver(); throw error; }
    releaseObserver();
    fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
  }
  function query(service, operation) { if (service === null) return null; return validateWindowsServiceSnapshot(nativeCall('query_win32_service', service), operation); }
  function expectedBinary(entrypointPath) {
    if (entrypointPath !== launch.entrypointPath) return null;
    return serializeWindowsCommandLine(buildWindowsShawlArgv({ component, serviceKey, launch }));
  }
  const expectedBinaryFor = expectedBinary;
  function resourcePlan(phase, applicationManifestFingerprint, operation) {
    if (!['trial', 'final-auto', 'final'].includes(phase) || !validHash(applicationManifestFingerprint)) fail('SERVICE_INVALID', operation, serviceControllerWrites);
    const value = nativeCall('plan_win32_service_resource', name, component, launch,
      applicationManifestFingerprint, phase);
    if (!exact(value, ['descriptor', 'configFingerprint', 'writes']) || value.writes !== 0 ||
        value.configFingerprint !== value.descriptor?.configFingerprint) fail('SERVICE_INVALID', operation, serviceControllerWrites, true);
    // A longer registration could be written but never read again. Long directories cause it.
    const { binaryPath, loadOrderGroup, accountName, displayName } = value.descriptor;
    const characters = [binaryPath, loadOrderGroup, accountName, displayName, ''].reduce((sum, text) => sum + String(text).length + 1, 0);
    if (64 + characters * 2 > WINDOWS_SERVICE_CONTROLLER_LIMITS.registrationBytes) fail('SERVICE_INVALID', operation, serviceControllerWrites, false, 'registration-too-long');
    const resourceDescriptor = validateResourceDescriptor(value.descriptor, component, serviceKey, operation);
    return freeze({
      resourceFingerprint: windowsServiceResourceFingerprint(resourceDescriptor),
      resourceDescriptor,
    });
  }
  function descriptor(snapshot) {
    return { name, component, serviceKey, serviceRole: snapshot?.serviceRole ?? null, serviceType: snapshot?.serviceType ?? null, startType: snapshot?.startType ?? 'absent', errorControl: snapshot?.errorControl ?? null, tagId: snapshot?.tagId ?? null, binaryPath: snapshot?.binaryPath ?? null, loadOrderGroup: snapshot?.loadOrderGroup ?? null, dependencies: snapshot?.dependencies ?? [], accountName: snapshot?.accountName ?? null, displayName: snapshot?.displayName ?? null, description: snapshot?.description ?? null, delayedAutoStart: snapshot?.delayedAutoStart ?? false, failureResetPeriod: snapshot?.failureResetPeriod ?? 0, failureRebootMessage: snapshot?.failureRebootMessage ?? null, failureCommand: snapshot?.failureCommand ?? null, failureActionsOnNonCrashFailures: snapshot?.failureActionsOnNonCrashFailures ?? false, failureActions: snapshot?.failureActions ?? [], failurePolicy: snapshot?.failurePolicy ?? 'none', serviceSidType: snapshot?.serviceSidType ?? null, requiredPrivileges: snapshot?.requiredPrivileges ?? [], triggerCount: snapshot?.triggerCount ?? null, preshutdownTimeout: snapshot?.preshutdownTimeout ?? null, securitySha256: snapshot?.securitySha256 ?? null, aclMatches: snapshot?.aclMatches ?? false, accountMatchesRole: snapshot?.accountMatchesRole ?? false, configFingerprint: snapshot?.configFingerprint ?? null, runtimeFingerprint: null }; }
  function resourceIdentity(value) { if (!plain(value)) return null; const copy = { ...value, runtimeFingerprint: null }; return windowsServiceResourceFingerprint(copy); }
  // SCM stores the complete Shawl command line, including the immutable
  // release entrypoint.  Recover that path from the observed resource rather
  // than trusting the controller constructor release.  The marker and
  // resource CAS together bind the observed path to exactly one declared
  // transaction release.
  function commandLineEntrypoint(binaryPath) {
    const entrypointPath = parseWindowsCommandLine(binaryPath)?.at(-1);
    return validPath(entrypointPath) ? entrypointPath : null;
  }
  function deriveReleaseBinding(transaction, snapshot, operation) {
    if (snapshot === null) return null;
    if (!plain(transaction) || !plain(snapshot) || !validMarker(snapshot.description)) return null;
    const applicationManifestFingerprint = snapshot.description.slice(MARKER_PREFIX.length);
    const candidate = transaction.candidate?.applicationManifestFingerprint ?? null;
    const old = transaction.old?.applicationManifestFingerprint ?? null;
    if (applicationManifestFingerprint !== candidate && applicationManifestFingerprint !== old) {
      fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
    }
    const observedResource = windowsServiceResourceFingerprint(descriptor(snapshot));
    const expectedResources = applicationManifestFingerprint === candidate
      ? [transaction.transition?.platformResourceFingerprint, transaction.transition?.expectedAfterResourceFingerprint]
      : [transaction.transition?.expectedBeforeResourceFingerprint];
    const declaredResources = [...new Set(expectedResources.filter((value) => validHash(value)))];
    if (declaredResources.filter((value) => value === observedResource).length !== 1) {
      // Between the two activation steps the service is AUTO without restart actions.
      // The transaction does not declare that state, and its native configuration
      // fingerprint differs from both declared ones. Accept only the exact planned
      // state of a launch whose planned trial is the declared trial.
      const activating = applicationManifestFingerprint === candidate &&
        snapshot.startType === 'auto' && snapshot.failurePolicy === actionPolicy(false) &&
        resourcePlan('trial', candidate, operation).resourceFingerprint === transaction.transition?.platformResourceFingerprint &&
        resourcePlan('final-auto', candidate, operation).resourceFingerprint === observedResource;
      if (!activating) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
    }
    const entrypointPath = commandLineEntrypoint(snapshot.binaryPath);
    if (entrypointPath === null) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
    return Object.freeze({ entrypointPath, applicationManifestFingerprint });
  }
  // The journaled resource CAS covers the complete SCM command line, so a
  // binding derived by deriveReleaseBinding authenticates the observed
  // launch even when this controller was constructed for another release.
  function evaluate(snapshot, binding) {
    if (snapshot === null) return { phase: 'absent', state: buildServicePlatformState('win32', 'absent'), reasons: [] };
    if (snapshot.serviceRole !== component || typeof snapshot.accountName !== 'string' || snapshot.accountName.length === 0 || !validMarker(snapshot.description)) return { phase: null, state: null, reasons: [snapshot.serviceRole === component ? 'unmarked-resource' : 'foreign-resource'] };
    if (binding === null || !validPath(binding.entrypointPath)) return { phase: null, state: null, reasons: ['resource-drift'] };
    const noActions = snapshot.failureActions.length === 0 && snapshot.failureResetPeriod === 0 && snapshot.failureRebootMessage === '' && snapshot.failureCommand === '';
    const restartActions = snapshot.failureResetPeriod === 600 && snapshot.failureRebootMessage === '' && snapshot.failureCommand === '' && snapshot.failureActions.length === 4 && snapshot.failureActions[0].type === 'restart' && snapshot.failureActions[1].type === 'restart' && snapshot.failureActions[2].type === 'restart' && snapshot.failureActions[3].type === 'none' && snapshot.failureActions.slice(0, 3).every((a) => a.delayMs === 10000) && snapshot.failureActions[3].delayMs === 0;
    if (!snapshot.aclMatches || !snapshot.accountMatchesRole || commandLineEntrypoint(snapshot.binaryPath) !== binding.entrypointPath || snapshot.failureActionsOnNonCrashFailures || snapshot.dependencies.length !== 0 || (snapshot.failurePolicy === 'none' && !noActions) || (snapshot.failurePolicy === actionPolicy(true) && !restartActions)) return { phase: null, state: null, reasons: ['resource-drift'] };
    const startType = snapshot.startType; const policy = snapshot.failurePolicy;
    const phase = startType === 'disabled' && policy === 'none' ? 'created-protected' : startType === 'demand' && policy === 'none' ? 'trial' : startType === 'auto' && policy === 'none' ? 'final-auto' : startType === 'auto' && policy === actionPolicy(true) ? 'final' : null;
    return phase === null ? { phase: null, state: null, reasons: ['resource-drift'] } : { phase, state: buildServicePlatformState('win32', phase), reasons: [] };
  }
  function processEvidence(snapshot, operation) { const pid = snapshot?.runtime?.processId ?? 0; if (pid === 0) return { pid: 0, tree: null, facts: null }; const facts = nativeCall('read_process_facts', pid); if (facts === null) fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree'); if (!plain(facts) || facts.pid !== pid || typeof facts.startTime !== 'string' || facts.executable !== shawl.path || facts.owner !== expectedOwner) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift'); const tree = nativeCall('enumerate_process_tree', pid, facts.startTime, facts.executable, facts.owner); if (!plain(tree) || !Array.isArray(tree.processes) || !Number.isSafeInteger(tree.processCount) || tree.processCount < 1 || tree.processes.length !== tree.processCount || typeof tree.treeFingerprint !== 'string' || !validHash(tree.treeFingerprint)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'tree-overflow'); return { pid, facts, tree }; }
  function probe(operation = 'probe_windows_service', transaction = null) {
    if (transaction === null) {
      const value = journal();
      transaction = transactionBinding(resolvePending(value, operation), operation);
    }
    const service = handle('query', operation);
    try {
      const snapshot = query(service, operation);
      const binding = deriveReleaseBinding(transaction, snapshot, operation);
      const evaluation = evaluate(snapshot, binding);
      const bootId = nativeCall('read_boot_id'); if (typeof bootId !== 'string' || !WIN_BOOT.test(bootId)) fail('SERVICE_IO_FAILED', 'read_boot_id', serviceControllerWrites, true);
      const process = processEvidence(snapshot, operation); const descriptorValue = descriptor(snapshot);
      return freeze({ bootId, service: snapshot, platformState: evaluation.state, platformPhase: evaluation.phase, driftReasons: evaluation.reasons, releaseBinding: binding, resourceDescriptor: descriptorValue, resourceFingerprint: windowsServiceResourceFingerprint(descriptorValue), process, logFamily: { ...logFamily } });
    } finally { close(service); }
  }
  function assertHead(operation, phases) {
    const value = journal();
    const allowed = phases.map((entry) => typeof entry === 'string' ? { phase: entry } : entry);
    const latest = transactionBinding(resolvePending(value, operation, allowed), operation);
    const match = allowed.some((entry) => entry.phase === latest.phase && (entry.substep === undefined || entry.substep === latest.substep));
    if (!match) fail('SERVICE_PENDING', operation, serviceControllerWrites);
    return latest;
  }
  function mutation(method, args, operation, options = {}) {
    const result = nativeCall(method, ...args);
    // StopService may return a writes:0 acknowledgement after SCM has already
    // crossed into STOP_PENDING.  That is a valid replay boundary, not a
    // failed mutation; the returned runtime snapshot is the acknowledgement.
    if (!result || (plain(result) && Object.hasOwn(result, 'writes') && result.writes < 1 && options.allowZeroWrites !== true)) fail('SERVICE_INVALID', operation, serviceControllerWrites, true);

    // A mutation is observed only after an exact post-action SCM probe.  The
    // native handle is the first argument for every SCM mutation.
    if (args[0] !== undefined && method !== 'delete_win32_service') query(args[0], operation);
    return result;
  }
  function journalMutation(phase, method, args, operation) {
    append(phase, 'intent');
    append(phase, 'action');
    const result = mutation(method, args, operation);
    // mutation() performs an exact SCM query immediately after the native
    // call; only then is the observed edge durable.
    append(phase, 'observed');
    return result;
  }
  // A transition action record does not carry an operation discriminator in
  // the shared envelope.  Recovery therefore reconciles the declared target
  // in a fixed order, using the current SCM snapshot as the CAS witness.  An
  // operation which already has its exact post-state is observed without a
  // second native call; a partial state resumes at the first unmatched edge.
  function reconcileTransition(service, snapshot, input, transaction, operation) {
    let current = snapshot;
    const journalPhase = ['stopping', 'quiescent'].includes(transaction.phase) ? 'resource-published' : 'transition-marker-intent';
    const ensure = (matches, method, args) => {
      if (matches(current)) return;
      journalMutation(journalPhase, method, [service, current.configFingerprint, current.runtime.fingerprint, ...args], operation);
      current = query(service, operation);
    };
    if (current.startType === 'auto') ensure((value) => value.startType === 'demand', 'set_win32_service_start_type', ['demand']);
    if (current.failurePolicy === actionPolicy(true)) {
      ensure((value) => value.failurePolicy === actionPolicy(false), 'set_win32_service_failure_actions', [actionPolicy(false)]);
      ensure((value) => value.failureActionsOnNonCrashFailures === false, 'set_win32_service_failure_actions_flag', [false]);
    }
    const expectedBinary = expectedBinaryFor(input.release.entrypointPath);
    ensure((value) => value.binaryPath === expectedBinary, 'configure_win32_service_launch', [
      launch,
    ]);
    ensure((value) => value.description === marker(input.release.applicationManifestFingerprint), 'set_win32_service_marker', [marker(input.release.applicationManifestFingerprint)]);
    ensure((value) => value.startType === 'demand', 'set_win32_service_start_type', ['demand']);
    ensure((value) => value.failurePolicy === actionPolicy(false), 'set_win32_service_failure_actions', [actionPolicy(false)]);
    ensure((value) => value.failureActionsOnNonCrashFailures === false, 'set_win32_service_failure_actions_flag', [false]);
    const head = journal().entries.at(-1);
    if (head.phase === 'transition-marker-intent' && head.substep !== 'observed') append('transition-marker-intent', 'observed');
    return current;
  }
  function treeReceipt(value, captured, forced, operation) {
    if (plain(value) && exact(value, ['tree', 'forced', 'terminated', 'writes'])) {
      if (!['empty', 'ambiguous', 'overflow', 'survivor'].includes(value.tree) || typeof value.forced !== 'boolean' || !Number.isSafeInteger(value.terminated) || value.terminated < 0 || !Number.isSafeInteger(value.writes) || value.writes < 0) fail('SERVICE_INVALID', operation, serviceControllerWrites, true);
      return value;
    }
    // stop_win32_service returns an SCM snapshot, not a tree receipt. It is
    // only an acknowledgement; callers must obtain an independent post-stop
    // tree probe before certifying quiescence.
    if (plain(value) && plain(value.runtime) && Number.isSafeInteger(value.runtime.processId)) return null;
    fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
  }
  // The native enumerator has no answer for a root that has exited, so it cannot
  // prove an empty tree. Read every process captured before the stop instead: it
  // ended when its PID is absent or belongs to a process with another start time.
  // A child created after the capture is not visible here. Shawl keeps its
  // children in a job that ends them together with the wrapper.
  async function postStopTreeReceipt(captured, forced, operation, until) {
    const processes = captured?.tree?.processes;
    if (!Array.isArray(processes) || processes.length === 0 || processes.some((entry) => !plain(entry) ||
        !Number.isSafeInteger(entry.pid) || entry.pid < 1 || typeof entry.startTime !== 'string' || entry.startTime.length === 0)) {
      fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
    }
    let remaining = processes;
    for (;;) {
      let unreadable = false;
      remaining = remaining.filter((entry) => {
        let facts;
        try { facts = nativeCall('read_process_facts', entry.pid); } catch (error) {
          // A process that is just exiting can be listed but not readable.
          if (error?.code !== 'SERVICE_PROCESS_AMBIGUOUS') throw error;
          unreadable = true;
          return true;
        }
        if (facts === null) return false;
        if (!plain(facts) || facts.pid !== entry.pid || typeof facts.startTime !== 'string') fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
        return facts.startTime === entry.startTime;
      });
      if (remaining.length === 0) return Object.freeze({ tree: 'empty', forced, terminated: processes.length, writes: 1 });
      if (nowMs() >= until) {
        if (unreadable) fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
        fail('SERVICE_TREE_SURVIVOR', operation, serviceControllerWrites, true, 'tree-survivor');
      }
      await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
    }
  }
  function freshActivationReceipt(service, before, transaction, operation) {
    const after = query(service, operation);
    const boot = nativeCall('read_boot_id');
    const live = probe(operation, transaction);
    if (boot === null || typeof boot !== 'string' || boot !== live.bootId || resourceIdentity(live.resourceDescriptor) !== resourceIdentity(descriptor(after))) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, true, 'stale-epoch');
    if (before.runtime.processId > 0) {
      const previous = processEvidence(before, operation);
      const current = processEvidence(after, operation);
      if (current.pid !== previous.pid || current.facts?.startTime !== previous.facts?.startTime || current.tree?.treeFingerprint !== previous.tree?.treeFingerprint) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, true, 'process-epoch-changed');
    }
    if (live.process.pid <= 0 || live.process.facts === null || live.process.tree === null || !validHash(live.process.tree.treeFingerprint)) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'invocation-not-observed');
    if (live.service?.configFingerprint !== after.configFingerprint || live.service?.runtime?.fingerprint !== after.runtime.fingerprint) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, true, 'activation-drift');
    return live;
  }
  function reconstructTrial(transaction, observed, operation) {
    if (!observed || observed.platformPhase !== 'trial' || observed.process.pid <= 0 || observed.process.facts === null || observed.process.tree === null) return null;
    const binding = deriveReleaseBinding(transaction, observed.service, operation);
    if (binding === null || observed.resourceFingerprint !== transaction.transition.platformResourceFingerprint) return null;
    const releaseFingerprint = binding.applicationManifestFingerprint;
    if (!validHash(releaseFingerprint) || !validHash(observed.resourceFingerprint)) return null;
    // A fresh controller resumes only the exact protected boundary: same boot,
    // live deadline, and (once observed) identical wrapper/child epochs.  The
    // new observer starts at the protected child cursor.
    const receipt = readBoundary(operation);
    if (!receipt.present || !boundaryMatches(receipt.value, transaction, releaseFingerprint)) return null;
    const service = handle('query', operation);
    if (service === null) return null;
    let opened;
    try {
      try { opened = openLiveObserver(service, receipt.value, operation); } catch { return null; }
    } finally { close(service); }
    if (opened === null) return null;
    let boundary;
    try { boundary = observeBoundary(receipt, opened, operation).value; } catch (error) { closeObserverHandle(opened.handle); throw error; }
    bindObserver(opened, boundary);
    const trial = freeze({
      serviceName: name,
      bootId: observed.bootId,
      boundaryFingerprint: boundary.boundaryFingerprint,
      binaryPath: observed.resourceDescriptor.binaryPath,
      resourceFingerprint: observed.resourceFingerprint,
      resourceDescriptor: observed.resourceDescriptor,
      configFingerprint: observed.resourceDescriptor.configFingerprint,
      releaseFingerprint,
      releaseBinding: binding,
      transactionFingerprint: transaction.transactionFingerprint,
      transitionFingerprint: transaction.transition.transitionFingerprint,
      wrapper: { pid: observed.process.pid, fingerprint: observed.service.runtime.fingerprint },
      process: observed.process,
      logFamily,
    });
    activeTrial = trial;
    return trial;
  }
  function publishCas(input, currentFingerprint) {
    const transaction = assertHead('publish_suppressed_resource', [
      { phase: 'prepared', substep: 'none' }, { phase: 'sequence-reserved' },
      { phase: 'release-published' }, { phase: 'transition-marker-intent' },
      { phase: 'stopping' }, { phase: 'quiescent' },
      { phase: 'resource-published' },
    ]);
    const declared = [transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null);
    if (transaction.candidate.shawlManifestFingerprint !== shawl.manifestFingerprint || !declared.includes(input.release.applicationManifestFingerprint)) fail('SERVICE_STALE', 'publish_suppressed_resource', serviceControllerWrites, true, 'resource-drift');
    const expectedBefore = transaction.transition.expectedBeforeResourceFingerprint;
    if (currentFingerprint === null) {
      if (input.expectedCurrentSha256 !== null || expectedBefore !== null) fail('SERVICE_MANUAL_CLEANUP', 'publish_suppressed_resource', serviceControllerWrites, true, 'recreated-resource');
    } else if (!(transaction.phase === 'transition-marker-intent' && ['intent', 'action'].includes(transaction.substep) && input.expectedCurrentSha256 === expectedBefore) &&
               (input.expectedCurrentSha256 !== currentFingerprint || expectedBefore !== currentFingerprint)) {
      fail('SERVICE_MANUAL_CLEANUP', 'publish_suppressed_resource', serviceControllerWrites, true, 'resource-drift');
    }
    if (transaction.transition.candidateFingerprint !== transaction.candidate.candidateFingerprint || transaction.transition.oldFingerprint !== transaction.old.oldFingerprint || transaction.final.applicationManifestFingerprint !== transaction.candidate.applicationManifestFingerprint) fail('SERVICE_STALE', 'publish_suppressed_resource', serviceControllerWrites, true, 'resource-drift');
    return transaction;
  }
  function validateOperationRelease(value, operation) {
    if (!exact(value, ['entrypointPath', 'applicationManifestFingerprint']) ||
        !validCanonicalWindowsPath(value.entrypointPath) || !validHash(value.applicationManifestFingerprint) ||
        value.entrypointPath !== launch.entrypointPath) fail('SERVICE_INVALID', operation, serviceControllerWrites);
    return value;
  }

  const api = {
    get writes() { return serviceControllerWrites; },
    serviceName: name,
    unitName: name,
    launchFingerprint: windowsServiceLaunchFingerprint(launch, component, serviceKey),
    planResource(input) {
      const operation = 'plan_win32_service_resource';
      if (!exact(input, ['phase', 'applicationManifestFingerprint'])) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      return resourcePlan(input.phase, input.applicationManifestFingerprint, operation);
    },
    probe() { return probe(); },
    // Opens and closes the log observer with this launch. The native call checks the same
    // files, permissions and runtime as the configuration of the service, without a write,
    // so a launch that could not be used is refused while the old service still runs.
    async checkLaunch() {
      const operation = 'check_win32_service_launch';
      for (let attempt = 1; ; attempt += 1) {
        const service = handle('query', operation);
        if (service === null) fail('SERVICE_NOT_FOUND', operation, serviceControllerWrites);
        try {
          closeObserverHandle(openObserver(service, null, operation).handle);
          return;
        } catch (error) {
          // A rotated log or a process that is just ending is no answer yet.
          if (!['SERVICE_PENDING', 'SERVICE_OUTPUT_LIMIT'].includes(error?.code) || attempt >= WINDOWS_SERVICE_CONTROLLER_LIMITS.launchCheckAttempts) throw error;
        } finally { close(service); }
        await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
      }
    },
    publishSuppressedResource(input) {
      const operation = 'publish_suppressed_resource'; if (!exact(input, ['phase', 'release', 'expectedCurrentSha256'])) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      if (!['transition-marker-intent', 'resource-published'].includes(input.phase) || (input.expectedCurrentSha256 !== null && !validHash(input.expectedCurrentSha256))) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      validateOperationRelease(input.release, operation);
      const transaction = assertHead(operation, [
        { phase: 'prepared', substep: 'none' }, { phase: 'sequence-reserved' },
        { phase: 'release-published' }, { phase: 'transition-marker-intent' },
        { phase: 'stopping' }, { phase: 'quiescent' },
        { phase: 'resource-published' },
      ]);
      const transitionReplay = transaction.phase === 'transition-marker-intent' && ['intent', 'action'].includes(transaction.substep) && input.expectedCurrentSha256 === transaction.transition.expectedBeforeResourceFingerprint;
      const planned = resourcePlan('trial', input.release.applicationManifestFingerprint, operation);
      const plannedFinal = resourcePlan('final', input.release.applicationManifestFingerprint, operation);
      if (planned.resourceFingerprint !== transaction.transition.platformResourceFingerprint || plannedFinal.resourceFingerprint !== transaction.transition.expectedAfterResourceFingerprint) {
        fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'resource-drift');
      }
      // The operation's release is authoritative for this transaction.  A
      // fresh controller's constructor release may be a different candidate
      // (notably on rollback), so never use it to reject the recorded old T
      // path before the transaction CAS has been checked.
      const currentProbe = probe(operation, transaction);
      if (transaction.phase === 'resource-published' && transaction.substep === 'observed') {
        if (currentProbe.resourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        return currentProbe;
      }
      if (currentProbe.service !== null) {
        if (currentProbe.service.serviceRole !== component) fail('SERVICE_ACCESS_DENIED', operation, serviceControllerWrites, true, 'foreign-resource');
        if (!validMarker(currentProbe.service.description)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, currentProbe.service.description ? 'foreign-resource' : 'unmarked-resource');
        const acceptedMarkers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
        if (!acceptedMarkers.has(currentProbe.service.description)) fail('SERVICE_ACCESS_DENIED', operation, serviceControllerWrites, true, 'foreign-resource');
      }
      publishCas(input, currentProbe.service === null ? null : currentProbe.resourceFingerprint);
      const firstWitness = currentProbe.service === null ? null : Object.freeze({
        resourceFingerprint: currentProbe.resourceFingerprint,
        configFingerprint: currentProbe.service.configFingerprint,
        marker: currentProbe.service.description,
      });
      const expectedBefore = transaction.transition.expectedBeforeResourceFingerprint;
      if (transitionReplay && currentProbe.service !== null) {
        // A durable action may have completed before the controller vanished.
        // Accept only the exact declared post-state; hybrids are never
        // repaired by guessing which native edge crossed the ABI.
        if (currentProbe.resourceFingerprint === transaction.transition.platformResourceFingerprint) {
          if (currentProbe.service.description !== marker(transaction.candidate.applicationManifestFingerprint)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
          append('transition-marker-intent', 'observed');
          append('resource-published', 'observed');
          return currentProbe;
        }
        if (currentProbe.resourceFingerprint !== expectedBefore || transaction.old.applicationManifestFingerprint === null || currentProbe.service.description !== marker(transaction.old.applicationManifestFingerprint)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      }
      const headBeforePublish = journal().entries.at(-1);
      if (headBeforePublish.phase === 'transition-marker-intent' && substepOrder[headBeforePublish.substep] < substepOrder.intent) append('transition-marker-intent', 'intent');
      const current = handle('mutate', operation); if (current !== null) {
        let existing = query(current, operation);
        // Query and mutate handles are separate native observations.  Refuse
        // any change between them before issuing the first setter; this is
        // the immutable old/T CAS witness for transition replay.
        if (firstWitness !== null && (windowsServiceResourceFingerprint(descriptor(existing)) !== firstWitness.resourceFingerprint || existing.configFingerprint !== firstWitness.configFingerprint || existing.description !== firstWitness.marker)) {
          close(current); fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        }
        if (!validMarker(existing.description)) { close(current); fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, existing.description ? 'foreign-resource' : 'unmarked-resource'); }
        const acceptedMarkers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
        if (!acceptedMarkers.has(existing.description)) { close(current); fail('SERVICE_ACCESS_DENIED', operation, serviceControllerWrites, true, 'foreign-resource'); }
        const existingFingerprint = windowsServiceResourceFingerprint(descriptor(existing));
        if ((!transitionReplay && input.expectedCurrentSha256 !== null && input.expectedCurrentSha256 !== existingFingerprint) ||
            (input.expectedCurrentSha256 === null && expectedBefore !== null)) { close(current); fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, expectedBefore === null ? 'recreated-resource' : 'resource-drift'); }
        if (existing.serviceType !== 0x10 || existing.errorControl !== 1 || existing.delayedAutoStart || existing.triggerCount !== 0 || existing.dependencies.length !== 0 || !existing.aclMatches || !existing.accountMatchesRole || existing.failureActionsOnNonCrashFailures || existing.loadOrderGroup !== '' || existing.failureRebootMessage !== '' || existing.failureCommand !== '') { close(current); fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'config-drift'); }
        if (existing.runtime.processId !== 0) { close(current); fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'tree-not-quiescent'); }
        // configure_win32_service_launch is intentionally restricted to a
        // suppressed service.  Recovery of any transition action uses the
        // same ordered CAS operations and skips mutations whose exact target
        // state is already visible after a controller crash.
        existing = reconcileTransition(current, existing, input, transaction, operation);
        close(current);
        append('resource-published', 'observed');
        const published = probe(operation);
        if (published.resourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        return published;
      }
      const headBeforeCreate = journal().entries.at(-1);
      if (headBeforeCreate.phase !== 'transition-marker-intent' || substepOrder[headBeforeCreate.substep] < substepOrder.action) append('transition-marker-intent', 'action');
      const created = nativeCall('create_win32_service_disabled', name, component, launch, servicePassword ?? null);
      if (!created) fail('SERVICE_IO_FAILED', operation, serviceControllerWrites, true);
      // This capability returns an opaque handle, not a writes receipt.
      // Its successful CreateServiceW effect precedes every following probe.
      serviceControllerWrites += 1;
      try {
        const initial = query(created, operation);
        append('transition-marker-intent', 'observed');
        journalMutation('transition-marker-intent', 'protect_win32_service', [created, initial.configFingerprint, initial.runtime.fingerprint, marker(input.release.applicationManifestFingerprint)], operation);
        const protectedSnapshot = query(created, operation);
        journalMutation('transition-marker-intent', 'set_win32_service_start_type', [created, protectedSnapshot.configFingerprint, protectedSnapshot.runtime.fingerprint, 'demand'], operation);
        const demandSnapshot = query(created, operation);
        journalMutation('transition-marker-intent', 'set_win32_service_failure_actions', [created, demandSnapshot.configFingerprint, demandSnapshot.runtime.fingerprint, actionPolicy(false)], operation);
        const emptyActions = query(created, operation);
        journalMutation('transition-marker-intent', 'set_win32_service_failure_actions_flag', [created, emptyActions.configFingerprint, emptyActions.runtime.fingerprint, false], operation);
        append('resource-published', 'observed');
        const published = probe(operation);
        if (published.resourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        return published;
      } finally { close(created); }
    },
    async startTrial(input = {}) {
      const operation = 'start_trial'; if (!plain(input) || Reflect.ownKeys(input).some((key) => key !== 'expectedResourceFingerprint')) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const transaction = assertHead(operation, [
        { phase: 'resource-published', substep: 'observed' },
        { phase: 'trial-start-intent', substep: 'intent' }, { phase: 'trial-start-intent', substep: 'action' },
        { phase: 'trial-start-observed', substep: 'observed' }, { phase: 'starting', substep: 'intent' }, { phase: 'starting', substep: 'action' },
      ]);
      const planned = resourcePlan('trial', transaction.candidate.applicationManifestFingerprint, operation);
      const before = probe(operation, transaction); if (!['trial', 'created-protected'].includes(before.platformPhase)) fail('SERVICE_STALE', operation, serviceControllerWrites);
      if (before.platformPhase === 'created-protected') fail('SERVICE_STALE', operation, serviceControllerWrites, false, 'activation-drift');
      if (planned.resourceFingerprint !== before.resourceFingerprint || planned.resourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      if (input.expectedResourceFingerprint !== undefined && input.expectedResourceFingerprint !== before.resourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      if (before.resourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      const service = handle('mutate', operation);
      if (service === null) fail('SERVICE_NOT_FOUND', operation, serviceControllerWrites, true);
      try {
        const startHead = journal().entries.at(-1);
        // A fresh controller can recover an already-running wrapper from a
        // durable observed/starting head.  Do not issue StartService again;
        // the process epoch and static resource CAS are the replay witness.
        if (['trial-start-observed', 'starting'].includes(startHead.phase) && before.service.runtime.processId > 0) {
          const recovered = reconstructTrial(transaction, before, operation);
          if (recovered === null) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'invocation-not-observed');
          return recovered;
        }
        const actionAlreadyJournaled = startHead.phase === 'trial-start-intent' && startHead.substep === 'action';
        const retrialPhase = ['trial-start-observed', 'starting'].includes(startHead.phase);
        const replayStart = actionAlreadyJournaled && before.service.runtime.processId === 0 && before.service.runtime.state === 'stopped';
        if (!actionAlreadyJournaled || replayStart) {
          // A dead wrapper after a durable observed/starting head needs a new
          // attempt, which the protected boundary only admits after an
          // observed quiescent edge.  Never restart it under the old budget.
          if (retrialPhase) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'controller-loss');
          captureBoundary(service, transaction, before.releaseBinding.applicationManifestFingerprint, operation);
          if (!actionAlreadyJournaled && startHead.phase === 'resource-published') {
            if (startHead.phase !== 'trial-start-intent' || substepOrder[startHead.substep] < substepOrder.intent) append('trial-start-intent', 'intent');
            if (journal().entries.at(-1).phase !== 'trial-start-intent' || substepOrder[journal().entries.at(-1).substep] < substepOrder.action) append('trial-start-intent', 'action');
          }
          if (startHead.phase === 'trial-start-intent' && startHead.substep === 'intent') append('trial-start-intent', 'action');
          mutation('start_win32_service', [service, before.service.configFingerprint, before.service.runtime.fingerprint], operation);
        }
        let observed = null;
        for (let attempt = 0; attempt < WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollAttempts; attempt += 1) {
          const snapshot = query(service, operation);
          if (snapshot.runtime.state === 'running' && snapshot.runtime.processId > 0 && snapshot.runtime.processId !== before.service.runtime.processId) { observed = snapshot; break; }
          await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
        }
        if (!observed) fail('SERVICE_TRIAL_NOT_OBSERVED', operation, serviceControllerWrites, false, 'invocation-not-observed');
        const bootId = nativeCall('read_boot_id');
        if (bootId !== before.bootId) fail('SERVICE_TRIAL_NOT_OBSERVED', operation, serviceControllerWrites, true, 'reboot');
        const captured = readBoundary(operation);
        if (!captured.present || captured.value.phase !== 'captured' || !boundaryMatches(captured.value, transaction, before.releaseBinding.applicationManifestFingerprint)) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
        let opened = null;
        for (let attempt = 0; attempt < WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollAttempts && opened === null; attempt += 1) {
          opened = openLiveObserver(service, captured.value, operation);
          if (opened === null) await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
        }
        if (opened === null) fail('SERVICE_TRIAL_NOT_OBSERVED', operation, serviceControllerWrites, false, 'invocation-not-observed');
        let observedBoundary; let process;
        try {
          // Shawl reports its service as running before it starts the child. Capture
          // the tree only now that the child is known, or the later comparison sees it
          // as a change.
          process = processEvidence(observed, operation);
          if (journal().entries.at(-1).phase === 'trial-start-intent') append('trial-start-intent', 'observed');
          append('trial-start-observed', 'observed');
          observedBoundary = observeBoundary(captured, opened, operation).value;
        } catch (error) { closeObserverHandle(opened.handle); throw error; }
        bindObserver(opened, observedBoundary);
        const observedTransaction = journal().entries.at(-1);
        const trial = freeze({ serviceName: name, bootId, boundaryFingerprint: observedBoundary.boundaryFingerprint, binaryPath: before.resourceDescriptor.binaryPath, resourceFingerprint: transaction.transition.platformResourceFingerprint, resourceDescriptor: before.resourceDescriptor, configFingerprint: before.resourceDescriptor.configFingerprint, releaseFingerprint: before.releaseBinding.applicationManifestFingerprint, releaseBinding: before.releaseBinding, transactionFingerprint: observedTransaction.transactionFingerprint, transitionFingerprint: observedTransaction.transition.transitionFingerprint, wrapper: { pid: observed.runtime.processId, fingerprint: observed.runtime.fingerprint }, process, logFamily });
        activeTrial = trial;
        return trial;
      } finally { close(service); }
    },
    async runStartupGate(input) {
      const operation = 'run_startup_gate'; if (!exact(input, ['trial', 'observeApplication']) || typeof input.observeApplication !== 'function') fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const trial = input.trial; if (!plain(trial) || activeTrial === null || !sameJson(trial, activeTrial) || typeof trial.bootId !== 'string' || !validHash(trial.boundaryFingerprint) || !plain(trial.process) || !Number.isSafeInteger(trial.process.pid) || !plain(trial.process.facts) || typeof trial.process.facts.startTime !== 'string' || !plain(trial.process.tree) || !validHash(trial.process.tree.treeFingerprint) || !validHash(trial.resourceFingerprint) || !validHash(trial.releaseFingerprint) || !plain(trial.releaseBinding) || !validPath(trial.releaseBinding.entrypointPath) || trial.releaseBinding.applicationManifestFingerprint !== trial.releaseFingerprint || !validHash(trial.transactionFingerprint) || !validHash(trial.transitionFingerprint)) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const trialTransaction = assertHead(operation, [
        { phase: 'trial-start-observed', substep: 'observed' },
        { phase: 'starting', substep: 'intent' }, { phase: 'starting', substep: 'action' }, { phase: 'starting', substep: 'observed' },
      ]);
      const declaredRelease = trialTransaction.candidate.applicationManifestFingerprint === trial.releaseFingerprint || trialTransaction.old.applicationManifestFingerprint === trial.releaseFingerprint;
      if (!declaredRelease || trial.transactionFingerprint !== trialTransaction.transactionFingerprint || trial.transitionFingerprint !== trialTransaction.transition.transitionFingerprint || trial.resourceFingerprint !== trialTransaction.transition.platformResourceFingerprint || trialTransaction.transition.candidateFingerprint !== trialTransaction.candidate.candidateFingerprint || trialTransaction.transition.oldFingerprint !== trialTransaction.old.oldFingerprint) fail('SERVICE_STALE', operation, serviceControllerWrites, true, 'resource-drift');
      const observer = activeObserver;
      if (observer === null || observer.boundaryFingerprint !== trial.boundaryFingerprint) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
      const receipt = readBoundary(operation);
      if (!receipt.present || receipt.value.phase !== 'observed' || receipt.value.boundaryFingerprint !== trial.boundaryFingerprint || !boundaryMatches(receipt.value, trialTransaction, trial.releaseFingerprint)) {
        releaseObserver(); fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'log-cursor-invalid');
      }
      const boundary = receipt.value;
      if (trialTransaction.phase === 'trial-start-observed') append('starting', 'intent');
      // The caller supplies only an observer factory.  It receives the
      // protected trial observation and returns the page reducer; the native
      // observer handle and its cursor stay private to this service controller.
      let observe;
      try {
        observe = await input.observeApplication(Object.freeze({
          component, serviceKey, serviceName: name,
          bootFingerprint: boundary.bootFingerprint,
          wrapperEpochFingerprint: boundary.wrapperEpochFingerprint,
          childEpochFingerprint: boundary.childEpochFingerprint,
          resourceFingerprint: boundary.resourceFingerprint,
          applicationManifestFingerprint: boundary.applicationManifestFingerprint,
          effectiveConfigFingerprint: boundary.effectiveConfigFingerprint,
          boundaryReceipt: Object.freeze({ present: true, value: boundary }),
        }));
      } catch { releaseObserver(); fail('SERVICE_INVALID', operation, serviceControllerWrites); }
      if (typeof observe !== 'function') { releaseObserver(); fail('SERVICE_INVALID', operation, serviceControllerWrites); }
      let application = null;
      let treeFingerprint = null;
      try {
        for (let page = 0; page < WINDOWS_SERVICE_CONTROLLER_LIMITS.startupReadPages && application === null; page += 1) {
          let read;
          try { read = readObserverPage(observer); } catch (error) {
            fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, error?.code === 'SERVICE_STALE' ? 'process-epoch-changed' : 'log-epoch-invalid');
          }
          if (!plain(read) || !plain(read.clock) || !Number.isSafeInteger(read.clock.tickMs)) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'log-epoch-invalid');
          if (read.clock.tickMs >= boundary.deadlineTickMs) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
          let result;
          try { result = await observe(read); } catch { fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'log-epoch-invalid'); }
          // The observer validated beforeCursor continuity, epochs, and the
          // afterCursor binding; advance only after that acceptance.
          observer.cursorFingerprint = read.afterCursor.cursorFingerprint;
          treeFingerprint = read.treeFingerprint;
          if (result !== null) { application = result; break; }
          if (read.eof) await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
        }
        if (application === null) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
        if (!exact(application, ['ready', 'logEvidence', 'applicationEvidenceFingerprint']) || application.ready !== true || !validHash(application.applicationEvidenceFingerprint)) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'startup-receipt-invalidated');
        try { validateServiceLogEvidence(application.logEvidence, boundary); } catch { fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, false, 'log-epoch-invalid'); }
        if (journal().entries.at(-1).phase === 'starting' && substepOrder[journal().entries.at(-1).substep] < substepOrder.action) append('starting', 'action');
        const fresh = probe(operation, trialTransaction); if (fresh.bootId !== trial.bootId || !sameJson(fresh.releaseBinding, trial.releaseBinding) || resourceIdentity(fresh.resourceDescriptor) !== resourceIdentity(trial.resourceDescriptor) || fresh.resourceDescriptor.binaryPath !== trial.binaryPath || fresh.resourceDescriptor.configFingerprint !== trial.configFingerprint || fresh.process.pid !== trial.wrapper.pid || fresh.process.facts?.startTime !== trial.process.facts.startTime || fresh.process.tree?.treeFingerprint !== trial.process.tree.treeFingerprint) fail('SERVICE_STARTUP_TIMEOUT', operation, serviceControllerWrites, true, 'startup-receipt-invalidated');
        const transaction = transactionBinding(journal().entries.at(-1), operation);
        let proof;
        try {
          proof = buildServiceStartupProof({
            component, serviceKey, platform: 'win32', architecture: 'x64',
            serviceGeneration: transaction.serviceGeneration,
            transactionId: transaction.transactionId,
            resourceProof: transaction.final.resourceProof,
            applicationManifestFingerprint: trial.releaseFingerprint,
            bootFingerprint: boundary.bootFingerprint,
            processEpochFingerprint: canonicalJsonHash({ kind: 'windows-process-epoch/v1', wrapperEpochFingerprint: boundary.wrapperEpochFingerprint, childEpochFingerprint: boundary.childEpochFingerprint, wrapper: trial.wrapper, tree: trial.process.tree }),
            platformEvidenceFingerprint: canonicalJsonHash({ kind: 'windows-platform-evidence/v1', serviceName: name, wrapperPid: trial.wrapper.pid, boundaryFingerprint: boundary.boundaryFingerprint, logTreeFingerprint: treeFingerprint }),
            applicationEvidenceFingerprint: application.applicationEvidenceFingerprint,
            platformState: buildServicePlatformState('win32', 'trial'),
            startupEvidence: 'fresh-current-epoch',
            connectivityObservation: component === 'bot' ? 'last-observed-connected' : 'startup-only',
            clockKind: 'windows-boot-tick',
            boundaryFingerprint: boundary.boundaryFingerprint,
            observedTickMs: application.logEvidence.observedTickMs,
            deadlineTickMs: boundary.deadlineTickMs,
            logEvidenceFingerprint: application.logEvidence.evidenceFingerprint,
          });
        } catch { fail('SERVICE_INVALID', operation, serviceControllerWrites); }
        session.publishStartupProof(proof, session.readStartupProof()); append('startup-observed', 'observed');
        observer.startupProof = proof.startupProof;
        return freeze(proof);
      } catch (error) { releaseObserver(); throw error; }
    },
    armFinalRestart() {
      const operation = 'arm_final_restart'; const transaction = assertHead(operation, [{ phase: 'startup-observed', substep: 'observed' }, { phase: 'activation-observed', substep: 'intent' }, { phase: 'activation-observed', substep: 'action' }]);
      if (transaction.phase === 'activation-observed' && transaction.substep === 'action') fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'controller-loss');
      recheckLogCursor(operation);
      const plannedFinalAuto = resourcePlan('final-auto', transaction.candidate.applicationManifestFingerprint, operation);
      const beforeProbe = probe(operation, transaction); const activationMarkers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
      if (beforeProbe.resourceFingerprint !== transaction.transition.platformResourceFingerprint || beforeProbe.platformPhase !== 'trial' || !beforeProbe.service || !activationMarkers.has(beforeProbe.service.description) || (activeTrial && resourceIdentity(beforeProbe.resourceDescriptor) !== resourceIdentity(activeTrial.resourceDescriptor))) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      const service = handle('mutate', operation); if (service === null) fail('SERVICE_NOT_FOUND', operation, serviceControllerWrites, true); try {
        const before = query(service, operation);
        if (journal().entries.at(-1).phase !== 'activation-observed' || substepOrder[journal().entries.at(-1).substep] < substepOrder.intent) append('activation-observed', 'intent');
        if (journal().entries.at(-1).phase !== 'activation-observed' || substepOrder[journal().entries.at(-1).substep] < substepOrder.action) append('activation-observed', 'action');
        mutation('set_win32_service_start_type', [service, before.configFingerprint, before.runtime.fingerprint, 'auto'], operation);
        const live = freshActivationReceipt(service, before, transaction, operation);
        if (live.platformPhase !== 'final-auto' || live.resourceFingerprint !== plannedFinalAuto.resourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'activation-drift');
        append('activation-observed', 'observed'); return live;
      } finally { close(service); }
    },
    enableFinal() {
      const operation = 'enable_final'; const transaction = assertHead(operation, [{ phase: 'activation-observed', substep: 'observed' }]);
      recheckLogCursor(operation);
      const plannedFinalAuto = resourcePlan('final-auto', transaction.candidate.applicationManifestFingerprint, operation);
      const plannedFinal = resourcePlan('final', transaction.candidate.applicationManifestFingerprint, operation);
      const beforeProbe = probe(operation, transaction); const activationMarkers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
      if (beforeProbe.resourceFingerprint !== plannedFinalAuto.resourceFingerprint || beforeProbe.platformPhase !== 'final-auto' || !beforeProbe.service || !activationMarkers.has(beforeProbe.service.description)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      const service = handle('mutate', operation); if (service === null) fail('SERVICE_NOT_FOUND', operation, serviceControllerWrites, true); try {
        const before = query(service, operation);
        append('activation-observed', 'intent'); append('activation-observed', 'action');
        mutation('set_win32_service_failure_actions', [service, before.configFingerprint, before.runtime.fingerprint, actionPolicy(true)], operation);
        const auto = freshActivationReceipt(service, before, transaction, operation);
        // The non-crash flag was cleared at creation, so restart actions
        // alone already evaluate as the final shape; the flag write below
        // re-asserts it against concurrent drift.
        if (auto.platformPhase !== 'final') fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'activation-drift');
        append('activation-observed', 'observed');
        append('activation-observed', 'intent'); append('activation-observed', 'action');
        const after = query(service, operation);
        mutation('set_win32_service_failure_actions_flag', [service, after.configFingerprint, after.runtime.fingerprint, false], operation);
        const live = freshActivationReceipt(service, after, transaction, operation);
        if (live.platformPhase !== 'final' || live.resourceFingerprint !== plannedFinal.resourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'activation-drift');
        append('activation-observed', 'observed'); releaseObserver(); return live;
      } finally { close(service); }
    },
    async stopAndQuiesce(input = {}) {
      const operation = 'stop_and_quiesce';
      releaseObserver();
      if (!plain(input) || Reflect.ownKeys(input).some((key) => key !== 'deadlineMs' && key !== 'expectedResourceFingerprint')) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const deadline = input.deadlineMs ?? WINDOWS_SERVICE_CONTROLLER_LIMITS.stopWindowMs;
      if (!Number.isSafeInteger(deadline) || deadline < 1 || deadline > WINDOWS_SERVICE_CONTROLLER_LIMITS.stopWindowMs) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const transaction = assertHead(operation, [
        { phase: 'transition-marker-intent' }, { phase: 'stopping' }, { phase: 'quiescent' },
        { phase: 'resource-published', substep: 'observed' }, { phase: 'trial-start-observed' },
        { phase: 'startup-observed' }, { phase: 'activation-observed' }, { phase: 'quiescent' },
        { phase: 'stopping', substep: 'intent' }, { phase: 'stopping', substep: 'action' }, { phase: 'stopping', substep: 'observed' },
      ]);
      const service = handle('mutate', operation);
      if (service === null) {
        // An absent SCM name is not proof that its prior process tree was
        // quiescent.  Even an uninstall transaction whose declared endpoint
        // is absent may have a detached wrapper/child tree; without a
        // service-scoped receipt this remains pending/manual cleanup.
        fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
      }
      try {
        const before = query(service, operation);
        const beforeFingerprint = windowsServiceResourceFingerprint(descriptor(before));
        const pretrial = validHash(transaction.transition.expectedBeforeResourceFingerprint) && ['transition-marker-intent', 'stopping', 'quiescent'].includes(transaction.phase);
        const expectedResource = pretrial ? transaction.transition.expectedBeforeResourceFingerprint : transaction.transition.platformResourceFingerprint;
        const stopMarkers = new Set([(pretrial ? transaction.old.applicationManifestFingerprint : transaction.candidate.applicationManifestFingerprint)].filter((value) => value !== null).map(marker));
        if (!validHash(expectedResource) || beforeFingerprint !== expectedResource || (input.expectedResourceFingerprint !== undefined && (input.expectedResourceFingerprint !== beforeFingerprint || input.expectedResourceFingerprint !== expectedResource)) || !stopMarkers.has(before.description)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        // Recovery from an already acknowledged STOP_PENDING edge must not
        // enumerate a tree that is ending.  Without a tree from before the stop
        // nothing can prove later that the children ended, so the receipt below
        // refuses.
        const captured = before.runtime.state === 'stop-pending' && before.runtime.processId > 0
          ? { pid: before.runtime.processId, facts: nativeCall('read_process_facts', before.runtime.processId), tree: null }
          : processEvidence(before, operation);
        if (captured.pid > 0 && captured.facts === null) fail('SERVICE_PROCESS_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
        if (captured.pid > 0 && (!plain(captured.facts) || captured.facts.pid !== captured.pid || captured.facts.executable !== shawl.path || captured.facts.owner !== expectedOwner)) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        if (captured.pid === 0) {
          // PID zero carries no service-scoped lineage.  The current Windows
          // ABI cannot provide a post-stop tree receipt for that case, so do
          // not infer an empty tree or advance the quiescent head.
          fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
        }
        const stopHead = journal().entries.at(-1);
        const stoppingAction = stopHead.phase === 'stopping' && stopHead.substep === 'action';
        if (!stoppingAction && stopHead.phase !== 'stopping') append('stopping', 'intent');
        let stopReceipt = null;
        if (before.runtime.processId > 0) {
          // A stopping/action head is replayed only against the current root
          // lineage and exact config/runtime CAS.  Once SCM reports
          // STOP_PENDING, the native call is known to have crossed the ABI and
          // must not be issued again.
          const callAlreadyCrossed = stoppingAction && before.runtime.state === 'stop-pending';
          if (!callAlreadyCrossed) {
            if (!stoppingAction) { if (stopHead.phase !== 'stopping') append('stopping', 'intent'); append('stopping', 'action'); }
            treeReceipt(mutation('stop_win32_service', [service, before.configFingerprint, before.runtime.fingerprint], operation, { allowZeroWrites: true }), captured, false, operation);
            append('stopping', 'observed');
          }
        }
        const until = nowMs() + deadline;
        while (nowMs() < until) {
          const current = query(service, operation);
          // STOP_PENDING is only an acknowledgement.  Do not ask the generic
          // process-tree enumerator for an empty result while the root is
          // still alive; an empty race would be a false quiescence proof.
          if (current.runtime.processId === 0 && current.runtime.state === 'stopped') {
            const aborted = current.runtime.win32ExitCode === WRAPPER_ABORTED;
            stopReceipt = await postStopTreeReceipt(captured, aborted, operation, until);
            if (!stopReceipt || stopReceipt.tree !== 'empty' || stopReceipt.forced !== aborted || stopReceipt.terminated < 0) fail('SERVICE_TREE_AMBIGUOUS', operation, serviceControllerWrites, true, 'ambiguous-process-tree');
            append('quiescent', 'intent');
            append('quiescent', 'observed');
            return freeze({ serviceName: name, quiescent: true, tree: stopReceipt.tree, forced: stopReceipt.forced, terminated: stopReceipt.terminated, writes: stopReceipt.writes });
          }
          await sleepMs(WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
        }
        const residual = query(service, operation);
        if (residual.runtime.processId > 0) {
          const process = processEvidence(residual, operation);
          append('stopping', 'intent'); append('stopping', 'action');
          const forceReceipt = treeReceipt(mutation('terminate_win32_service_tree', [service, residual.configFingerprint, process.facts.pid, process.facts.startTime, process.facts.executable, process.facts.owner, process.tree.treeFingerprint], operation), process, true, operation);
          const freshForceReceipt = await postStopTreeReceipt(process, true, operation,
            nowMs() + WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollAttempts * WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollMs);
          append('stopping', 'observed');
          const afterForce = query(service, operation);
          if (afterForce.runtime.processId > 0) {
            const remaining = processEvidence(afterForce, operation);
            if (remaining.tree.processCount > 0) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'tree-not-quiescent');
          }
          if (afterForce.runtime.processId === 0 && freshForceReceipt.tree === 'empty' && freshForceReceipt.forced === true && freshForceReceipt.terminated >= 1) {
            append('quiescent', 'intent');
            append('quiescent', 'observed');
            return freeze({ serviceName: name, quiescent: true, tree: freshForceReceipt.tree, forced: freshForceReceipt.forced, terminated: freshForceReceipt.terminated, writes: freshForceReceipt.writes });
          }
        }
        fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'tree-not-quiescent');
      } finally { close(service); }
    },
    removeResource(input) {
      const operation = 'remove_windows_resource';
      if (!exact(input, ['expectedResourceFingerprint'])) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      const transaction = assertHead(operation, [
        { phase: 'quiescent', substep: 'observed' },
        { phase: 'tombstoned', substep: 'intent' }, { phase: 'tombstoned', substep: 'action' }, { phase: 'tombstoned', substep: 'observed' },
      ]);
      const service = handle('mutate', operation);
      const tombstoneAction = transaction.phase === 'tombstoned' && ['action', 'observed'].includes(transaction.substep);
      if (service === null) {
        // A controller restart after DeleteService can observe an absent SCM
        // name.  Absence is proof only when the tombstoned action is already
        // durable; an intent-only head still requires manual/pending review.
        if (tombstoneAction && input.expectedResourceFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        if (tombstoneAction) {
          if (transaction.substep !== 'observed') append('tombstoned', 'observed');
          return freeze({ serviceName: name, removed: true });
        }
        fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'deletion-pending');
      }
      try {
        const current = query(service, operation);
        if (current === null) {
          close(service);
          if (tombstoneAction && input.expectedResourceFingerprint === transaction.transition.platformResourceFingerprint) {
            if (transaction.substep !== 'observed') append('tombstoned', 'observed');
            return freeze({ serviceName: name, removed: true });
          }
          fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'deletion-pending');
        }
        const currentFingerprint = windowsServiceResourceFingerprint(descriptor(current));
        const removalMarkers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
        if (!removalMarkers.has(current.description) || input.expectedResourceFingerprint !== currentFingerprint || currentFingerprint !== transaction.transition.platformResourceFingerprint) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
        const alreadyDeleted = tombstoneAction;
        if (!alreadyDeleted) { append('tombstoned', 'intent'); append('tombstoned', 'action'); }
        const receipt = alreadyDeleted ? null : mutation('delete_win32_service', [service, current.configFingerprint, current.runtime.fingerprint], operation);
        close(service);
        for (let attempt = 0; attempt < WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollAttempts; attempt += 1) {
          const reopened = handle('query', operation);
          if (reopened === null) {
            append('tombstoned', 'observed');
            return freeze({ serviceName: name, removed: true });
          }
          const still = query(reopened, operation); close(reopened);
          if (still === null) {
            append('tombstoned', 'observed');
            return freeze({ serviceName: name, removed: true });
          }
          if (attempt + 1 === WINDOWS_SERVICE_CONTROLLER_LIMITS.startPollAttempts) fail('SERVICE_PENDING', operation, serviceControllerWrites, true, 'deletion-pending');
        }
      } finally { close(service); }
    },
    removeSharedTemplate(input) {
      const operation = 'remove_shared_template';
      if (!exact(input, ['evidence']) || !plain(input.evidence)) fail('SERVICE_INVALID', operation, serviceControllerWrites);
      // Windows has no shared unit template.  Keep the Linux-compatible
      // lifecycle seam explicit: only a proof of no shared object is accepted.
      if (input.evidence.present === true) fail('SERVICE_MANUAL_CLEANUP', operation, serviceControllerWrites, true, 'resource-drift');
      return freeze({ removed: true, platform: 'win32' });
    },
    recoverTrialState() {
      const operation = 'recover_trial_state';
      const transaction = assertHead(operation, [
        { phase: 'transition-marker-intent' }, { phase: 'stopping' },
        { phase: 'resource-published' }, { phase: 'trial-start-intent' },
        { phase: 'trial-start-observed' }, { phase: 'starting' },
        { phase: 'startup-observed' }, { phase: 'activation-observed' },
        { phase: 'stopping', substep: 'intent' }, { phase: 'stopping', substep: 'action' }, { phase: 'stopping', substep: 'observed' },
        { phase: 'quiescent' }, { phase: 'tombstoned' },
        { phase: 'resource-removed' }, { phase: 'committed' },
      ]);
      // Recovery binds the marker/resource pair observed in SCM.  A newer or
      // undeclared constructor release is never used as an expected path.
      // Preserve the classified input phase even if recovery promotes the journal.
      let observed;
      try { observed = { ...probe(operation, transaction), phase: transaction.phase }; } catch (error) {
        if (error?.code === 'SERVICE_MANUAL_CLEANUP') return freeze({ phase: transaction.phase, recovery: 'manual-cleanup', reason: error.reason ?? 'resource-drift' });
        throw error;
      }
      if (observed.platformPhase === null) return freeze({ ...observed, recovery: 'manual-cleanup', reason: observed.driftReasons[0] ?? 'resource-drift' });
      if (observed.platformPhase === 'final') {
        const markerSet = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
        if (transaction.phase !== 'committed' || !observed.service || !markerSet.has(observed.service.description) || observed.process.pid <= 0 || observed.process.tree === null) return freeze({ ...observed, recovery: 'pending', reason: 'log-cursor-invalid' });
        // No authoritative service-scoped log cursor/epoch exists in this ABI;
        // a final-looking marker is never promoted to stable on that basis.
        return freeze({ ...observed, recovery: 'pending', reason: 'log-cursor-invalid' });
      }
      if (transaction.phase === 'transition-marker-intent') {
        const oldMarker = transaction.old.applicationManifestFingerprint === null ? null : marker(transaction.old.applicationManifestFingerprint);
        if (!validHash(transaction.transition.expectedBeforeResourceFingerprint) || observed.resourceFingerprint !== transaction.transition.expectedBeforeResourceFingerprint || !observed.service || observed.service.description !== oldMarker) return freeze({ ...observed, recovery: 'manual-cleanup', reason: 'resource-drift' });
        if (observed.process.pid === 0) return freeze({ ...observed, recovery: 'pending', reason: 'ambiguous-process-tree' });
        return freeze({ ...observed, recovery: 'resume', reason: 'controller-loss' });
      }
      if (observed.platformPhase !== 'trial') return freeze({ ...observed, recovery: 'pending', reason: 'activation-drift' });
      if (transaction.phase === 'stopping') {
        const markers = new Set([transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint].filter((value) => value !== null).map(marker));
        if (!observed.service || observed.resourceFingerprint !== transaction.transition.platformResourceFingerprint || !markers.has(observed.service.description)) return freeze({ ...observed, recovery: 'manual-cleanup', reason: 'resource-drift' });
        if (observed.process.pid === 0) return freeze({ ...observed, recovery: 'pending', reason: 'ambiguous-process-tree' });
        // stopAndQuiesce performs the final lineage/CAS check and resumes the
        // exact stop/poll edge; recovery never promotes a stopping head.
        return freeze({ ...observed, recovery: 'resume', reason: 'controller-loss' });
      }
      const proof = session.readStartupProof();
      const latest = journal().entries.at(-1);
      const boundaryReceipt = readBoundary(operation);
      const persistedBoot = proof?.present ? proof.value?.bootFingerprint : (boundaryReceipt.present ? boundaryReceipt.value.bootFingerprint : null);
      if (persistedBoot !== null && persistedBoot !== readBootClock(operation).bootFingerprint) return freeze({ ...observed, recovery: 'retrial', reason: 'reboot' });
      if (latest?.phase === 'trial-start-intent') {
        if (latest.substep === 'action' && observed.process.pid > 0) {
          // The native start crossed the ABI before the controller was lost.
          // Promote the durable action to observed only after validating the
          // current process epoch, then reconstruct a callable trial.
          append('trial-start-intent', 'observed');
          const observedTransaction = append('trial-start-observed', 'observed');
          const trial = reconstructTrial(observedTransaction, observed, operation);
          if (trial !== null) return freeze({ ...observed, recovery: 'resume', reason: 'controller-loss', trial });
        }
        // Intent/action with no validated current wrapper is a callable
        // StartService replay; never advertise runStartupGate without a
        // reconstructed activeTrial.
        return freeze({ ...observed, recovery: 'retrial', reason: 'controller-loss' });
      }
      if (latest?.phase === 'trial-start-observed' || latest?.phase === 'starting') {
        if (observed.process.pid > 0) {
          const trial = reconstructTrial(transaction, observed, operation);
          if (trial !== null) return freeze({ ...observed, recovery: 'resume', reason: 'controller-loss', trial });
        }
        return freeze({ ...observed, recovery: 'retrial', reason: 'controller-loss' });
      }
      if (observed.process.pid === 0) return freeze({ ...observed, recovery: 'retrial', reason: 'controller-loss' });
      return freeze({ ...observed, recovery: 'retrial', reason: 'process-epoch-changed' });
    },
  };
  return Object.freeze(api);
}
