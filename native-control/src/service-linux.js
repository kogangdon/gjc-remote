// Issue #240 slice 9: Linux systemd service controller.
//
// This service controller implements the Linux half of the approved service-lifecycle
// plan on top of the G001 native facade and the G002 protected store:
//
//   - release-independent true gjc-remote-daemon@.service template plus a
//     proof-owned per-instance drop-in
//     gjc-remote-daemon@<instance-key>.service.d/50-gjc-release.conf
//     (ExecStart= reset, exact absolute runtime + immutable entrypoint,
//     stable external cwd, per-instance HOME, release fingerprint, never a
//     raw HOST_ID);
//   - a byte-exact bot unit carrying its immutable release pin and explicit
//     external cwd/HOME/CHANNELS_CONFIG;
//   - the suppressed-but-controller-startable trial state: the exact unit is
//     loaded, unmasked, disabled, Restart=no, has no false Condition*/Assert*
//     and no owned or foreign inbound activator, so fixed-argv
//     `systemctl start <exact-unit>` is the only activation path;
//   - the post-gate final policy (After/Wants=network-online.target,
//     Restart=on-failure, RestartSec=10s, StartLimitIntervalSec=600s,
//     StartLimitBurst=5, KillSignal=SIGTERM, KillMode=control-group,
//     TimeoutStopSec=35s, UMask=0077), then creation of only the proof-owned
//     multi-user.target.wants link — the boot-activation linearization point;
//   - controller-loss/reboot recovery that never claims controller death
//     stops processes: it revalidates the transition proof, activation graph,
//     boot identity, invocation, and tree; resumes only a fresh same-epoch
//     receipt; otherwise stops an exact lineage, proves quiescence, and
//     retrials.
//
// OS interaction is exclusively (a) native facade primitives for
// unit/drop-in/enablement state (open_linux_service_scope,
// read/publish/remove_linux_service_object) and process/cgroup facts, and
// (b) fixed-argv systemctl/journalctl invocation through the injected runner.
// The service controller never builds shell strings and never touches the filesystem
// directly. Every durable intent/action/observed boundary is journaled through
// the store session transaction journal around the OS calls.
//
// Proof preimages stay non-self-referential: published bytes embed only the
// release fingerprint (the signed application manifest never covers unit
// bytes), while the durable binding between bytes and transaction is the
// journal-declared platformResourceFingerprint over the canonical resource
// descriptor. Embedding the transaction or transition fingerprint in the
// bytes would be circular, so it is deliberately absent.
//
// Lock handoff contract: native publish/remove calls require the exclusive
// store lock handles (artifact -> shared-template -> service-key) that the
// open store session already holds. The orchestrator passes those handles in
// as `locks`; this module never acquires or releases them (slice-11 store
// accessor integration point).
//
// The service controller never sees a raw HOST_ID: daemon instance identity is the
// derived service key. Runtime binaries, accounts, configuration, homes,
// logs, and env files are preprovisioned external state and are only
// referenced, never created or rewritten here.

import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { createServiceControllerCallsInternal } from './service-store.js';
import { linuxServiceAbsenceArgv, parseLinuxServiceAbsenceResult } from './service-linux-absence-probe.js';
import {
  FIRST_INSTALL_KEY, FIRST_INSTALL_NETWORK, FIRST_INSTALL_CONFIGURATION, renderFirstInstallNetworkTemplate,
} from './service-linux-first-install-scope.js';
import { readFileSync } from 'node:fs';
import {
  canonicalJson,
  canonicalJsonHash,
  isHex64,
  parseStrictJson,
} from '@gjc-remote/shared/strict-json';
import {
  LINUX_BOT_SERVICE_MARKER,
  SERVICE_LIFECYCLE_LIMITS,
  SERVICE_STATUS_VALUES,
  SERVICE_TRANSACTION_PHASES,
  buildServicePlatformState,
  buildServiceStartupProof,
  buildServiceTransaction,
  isServiceTransactionSettled,
  serviceConfigurationFingerprint,
  serviceRolesFingerprint,
  validateServiceKey,
  validateServiceReferenceRecord,
  validateServiceResourceProof,
  validateServiceRoles,
  validateServiceTransaction,
} from '@gjc-remote/shared/service-lifecycle-envelope';

export const LINUX_SERVICE_CONTROLLER_LIMITS = Object.freeze({
  showBytes: 64 * 1024,
  journalCursorBytes: 16 * 1024,
  journalRecords: 256,
  argvElementBytes: 4096,
  startupWindowMs: SERVICE_LIFECYCLE_LIMITS.startupWindowMs,
  stopDeadlineMs: 35_000,
  stopPollMs: 250,
  startPollMs: 100,
  startPollAttempts: 30,
});

const JOURNAL_LIMITS = Object.freeze({
  bytes: LINUX_SERVICE_CONTROLLER_LIMITS.showBytes, records: LINUX_SERVICE_CONTROLLER_LIMITS.journalRecords,
});
// Every connection attempt of a peer adds a line to the bot log, and the trial reads
// all of them again. A message page stays below the byte limit even if every message
// comes back as an array of 4096 numbers.
export const LINUX_BOT_JOURNAL_LIMITS = Object.freeze({ bytes: 1024 * 1024, records: 2048, messagePage: 32 });

// Closed service controller error code set. Native codes pass through unchanged; the two
// trial-specific codes name a refused/invalidated trial start and a startup
// gate deadline, neither of which is an I/O, CAS, or ambiguity failure.
export const LINUX_SERVICE_ERROR_CODES = Object.freeze([
  'SERVICE_INVALID',
  'SERVICE_ACCESS_DENIED',
  'SERVICE_ALREADY_EXISTS',
  'SERVICE_IO_FAILED',
  'SERVICE_MANUAL_CLEANUP',
  'SERVICE_PENDING',
  'SERVICE_PROCESS_AMBIGUOUS',
  'SERVICE_REFERENCED',
  'SERVICE_STALE',
  'SERVICE_STARTUP_TIMEOUT',
  'SERVICE_TRIAL_NOT_OBSERVED',
  'SERVICE_TREE_AMBIGUOUS',
  'SERVICE_TREE_OVERFLOW',
  'SERVICE_TREE_SURVIVOR',
]);

// Closed sanitized classification tags. Never raw paths, unit contents,
// environment values, or identity material.
export const LINUX_SERVICE_CONTROLLER_REASONS = Object.freeze([
  'absent-expected',
  'activation-drift',
  'boot-mismatch',
  'epoch-lost',
  'false-condition',
  'inbound-activator',
  'invocation-not-observed',
  'mask-drift',
  'resource-drift',
  'sibling-drift',
  'startup-receipt-invalidated',
  'template-drift',
  'template-referenced',
  'tree-not-quiescent',
  'recreated-resource',
]);

const SYSTEMCTL = '/usr/bin/systemctl';
const JOURNALCTL = '/usr/bin/journalctl';

const SYSTEMD_ROOT = '/etc/systemd/system';
const BOT_UNIT_FILE = 'gjc-remote-bot.service';
const DAEMON_TEMPLATE_FILE = 'gjc-remote-daemon@.service';
const DAEMON_DROPIN_FILE = '50-gjc-release.conf';
const CGROUP_ROOT = '/sys/fs/cgroup';
const SLICE_NAME = 'system.slice';

const SHOW_PROPERTIES = Object.freeze([
  'LoadState',
  'UnitFileState',
  'Type',
  'User',
  'UID',
  'Description',
  'SyslogIdentifier',
  'ActiveState',
  'SubState',
  'InvocationID',
  'MainPID',
  'ExecMainStartTimestamp',
  'Restart',
  'ConditionResult',
  'AssertResult',
  'Conditions',
  'Asserts',
  'RefuseManualStart',
  'TriggeredBy',
  'WantedBy',
  'RequiredBy',
  'Before',
  'Requires',
  'Requisite',
  'BindsTo',
  'PartOf',
  'Conflicts',
  'Slice',
  'EnvironmentFiles',
  'WorkingDirectory',
  'ControlGroup',
  'FragmentPath',
  'DropInPaths',
  'Environment',
  'ExecStart',
  'RestartUSec',
  'KillSignal',
  'KillMode',
  'TimeoutStopUSec',
  'UMask',
  'After',
  'Wants',
  'StartLimitIntervalUSec',
  'StartLimitBurst',
  'NeedDaemonReload',
]);
const SHOW_PROPERTY_SET = new Set(SHOW_PROPERTIES);
const INSTALL_SHOW_PROPERTIES = new Set([...SHOW_PROPERTIES, 'Id', 'ConditionTimestampMonotonic',
  'AssertTimestampMonotonic', 'ExecMainStartTimestampMonotonic', 'NRestarts']);
const INSTALL_BUS_PROPERTIES = [
  ['Id', 's'], ['Conditions', 'a(sbbsi)'], ['Asserts', 'a(sbbsi)'],
  ['ConditionTimestampMonotonic', 't'], ['AssertTimestampMonotonic', 't'],
  ['ConditionResult', 'b'], ['AssertResult', 'b'], ['InvocationID', 'ay'],
  ['ActiveState', 's'], ['SubState', 's'],
];

// Offline systemd 255 --system --test model for the exact G004 template
// and fixed network/configuration. These are implicit edges, not a set of
// tolerated extras. The independently qualified target graph adds exactly
// multi-user.target ordering only for the verified owned enablement link.
// This proves effective policy, not continuity of the target's live epoch;
// qualification separately brackets that epoch with a read-only collector.
// Each build must qualify its own pinned input against the offline graph.
const FIRST_INSTALL_SYSTEMD_255_ORIGINAL_SHA256 = 'ae38b182173d6721f174d850145062222a083f20b765be24e410ad7f77467ac5';
const FIRST_INSTALL_SYSTEMD_255_TEMPLATE_SHA256 = {
  'systemd-private': '22e210d4437a4980a4a903410dd98f3561866109f710d2e9754ea3fffb8d2763',
  'guest-loopback': 'caee2583bd3c53d98bed3d7df61880835cb8e65c98f48ee12194cfdd21456d50',
}[FIRST_INSTALL_NETWORK];
const FIRST_INSTALL_SYSTEMD_255_IMPLICIT = Object.freeze({
  Requires: Object.freeze(['sysinit.target', 'system.slice']),
  After: Object.freeze(['-.mount', 'basic.target', 'sysinit.target', 'system.slice', 'systemd-journald.socket']),
  Before: Object.freeze(['shutdown.target']),
  Conflicts: Object.freeze(['shutdown.target']),
});

export function linuxServiceShowArgv(unitName) {
  return Object.freeze([SYSTEMCTL, 'show', unitName, `--property=${SHOW_PROPERTIES.join(',')}`]);
}

export function linuxFirstInstallShowArgv(unitName) {
  return Object.freeze([SYSTEMCTL, 'show', unitName, `--property=${[...INSTALL_SHOW_PROPERTIES].join(',')}`]);
}

export function linuxFirstInstallConditionsArgv(unitName) {
  const escaped = unitName.replace(/[^a-zA-Z0-9]/g, (c) => `_${c.charCodeAt(0).toString(16)}`);
  return Object.freeze(['/usr/bin/busctl', '--system', '--no-pager', '--json=short', 'get-property',
    'org.freedesktop.systemd1', `/org/freedesktop/systemd1/unit/${escaped}`, 'org.freedesktop.systemd1.Unit',
    ...INSTALL_BUS_PROPERTIES.map(([name]) => name)]);
}

// Manager keys compared across daemon-reload for sibling invariance. Runtime
// fields (active state, invocation, PIDs, timestamps, condition results) are
// deliberately excluded; a reload must never change a sibling's effective
// configuration view.
const SIBLING_STABLE_KEYS = Object.freeze([
  'LoadState',
  'UnitFileState',
  'Restart',
  'FragmentPath',
  'DropInPaths',
  'TriggeredBy',
  'WantedBy',
  'RequiredBy',
  'ExecStart',
  'UID',
  'Description',
  'SyslogIdentifier',
  'Environment',
  'Slice',
]);

// Unit values the service controller renders use a closed charset so published bytes
// never need systemd quoting/escaping and compare byte-exact.
const UNIT_VALUE = /^[A-Za-z0-9_./:@+-]+$/;
const RESTART_POLICIES = new Set(['no', 'on-failure']);
const INVOCATION_ID = /^[0-9a-f]{32}$/;
const BOOT_ID = /^linux:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EXEC_TIMESTAMP = /^([A-Z][a-z]{2}) ([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) (UTC|KST)$/;
const CURSOR_LINE = /^-- cursor: ([A-Za-z0-9_.:,;+/=-]+)$/;
const CURSOR_VALUE = /^[A-Za-z0-9_.:,;+/=-]+$/;
const JOURNAL_FIELDS = '_SYSTEMD_UNIT,UNIT,_SYSTEMD_INVOCATION_ID,INVOCATION_ID,_PID';
const JOURNAL_REQUIRED_KEYS = Object.freeze(['__CURSOR', '__REALTIME_TIMESTAMP', '__MONOTONIC_TIMESTAMP', '_BOOT_ID']);
const JOURNAL_ALLOWED_KEYS = new Set([...JOURNAL_REQUIRED_KEYS, ...JOURNAL_FIELDS.split(',')]);
const LIVE_PROCESS_STATES = new Set(['R', 'S']);
// journald returns a message with a tab or a Unicode line separator as text, not as bytes.
const MESSAGE_CONTROL_CODES = new Set([0x09, 0x2028, 0x2029]);
// Reads of a ready bot that may be repeated because a process waits for the disk.
const SETTLED_READ_ATTEMPTS = 10;
// Internal signal of the bot's startup gate; never leaves this module.
const DISK_WAIT = new Error('process waits for the disk');
const FORBIDDEN_UNIT_DIRECTIVE = /^(?:Condition[A-Za-z]*|Assert[A-Za-z]*|RefuseManualStart)\s*=/m;
const SHOW_PID = /^(0|[1-9][0-9]{0,9})$/;
const ARGV_ELEMENT = /^[A-Za-z0-9_./:@+,=-]+$/;

const SERVICE_CONTROLLER_NATIVE = Object.freeze([
  'open_linux_service_scope',
  'read_linux_service_object',
  'publish_linux_service_object',
  'remove_linux_service_object',
  'close_service_handle',
  'read_boot_id',
  'read_process_facts',
  'enumerate_process_tree',
  'read_linux_service_cgroup',
  'terminate_linux_service_cgroup',
]);

const LOCK_KEYS = Object.freeze(['artifact', 'sharedTemplate', 'serviceKey']);
const SESSION_METHODS = Object.freeze([
  'readJournal',
  'appendJournal',
  'readStartupProof',
  'publishStartupProof',
  'readReferences',
]);
const SNAPSHOT_KEYS = Object.freeze([
  'objectKind',
  'state',
  'parentIdentity',
  'containerIdentity',
  'bytes',
  'facts',
  'target',
]);
const OBJECT_STATES = new Set(['file', 'directory', 'symlink', 'absent', 'parent-absent']);
const PROCESS_FACTS_KEYS = Object.freeze(['pid', 'parentPid', 'startTime', 'executable', 'owner', 'state', 'depth']);
const CGROUP_KEYS = Object.freeze(['identity', 'processes', 'treeFingerprint', 'processCount']);

const TRIAL_KEYS = Object.freeze([
  'unitName',
  'bootId',
  'boundaryMs',
  'preStartCursor',
  'invocationId',
  'mainPid',
  'mainStartTime',
  'executable',
  'owner',
  'cgroupPath',
  'cgroupIdentity',
  'treeFingerprint',
  'cgroupTreeFingerprint',
  'cgroupMemberFingerprint',
  'transactionFingerprint',
  'resourceFingerprint',
  'releaseFingerprint',
]);
const PHASES = Object.freeze(['absent', 'trial', 'final-restart-armed', 'final']);
const STOPPABLE_HEADS = Object.freeze([
  { phase: 'transition-marker-intent', substep: 'observed' },
  { phase: 'resource-published', substep: 'observed' },
  { phase: 'trial-start-observed', substep: 'observed' },
  { phase: 'starting', substep: 'intent' },
  { phase: 'startup-observed', substep: 'observed' },
  { phase: 'activation-observed', substep: 'observed' },
  { phase: 'stopping', substep: 'action' },
  { phase: 'stopping', substep: 'observed' },
]);
// An install publishes its trial unit first; an update or rollback stops the old bot before.
const TRIAL_UNIT_PUBLICATIONS = new Set(['transition-marker-intent:publish:bot-unit', 'resource-published:publish:bot-unit']);
const LATE_STOP_PHASES = new Set([
  'resource-published',
  'trial-start-observed',
  'starting',
  'startup-observed',
  'activation-observed',
]);

function fail(code, operation, writes, ambiguous = false, reason = undefined, cause = undefined) {
  if (!LINUX_SERVICE_ERROR_CODES.includes(code)) {
    throw new Error(`unknown service controller error code: ${code}`);
  }
  if (reason !== undefined && !LINUX_SERVICE_CONTROLLER_REASONS.includes(reason)) {
    throw new Error(`unknown service controller error reason: ${reason}`);
  }
  const error = new Error(`${operation} failed`);
  Object.defineProperties(error, {
    name: { value: 'ServiceLinuxError' },
    code: { value: code, enumerable: true },
    operation: { value: operation, enumerable: true },
    writes: { value: writes, enumerable: true },
    ambiguous: { value: ambiguous, enumerable: true },
    ...(reason === undefined
      ? {}
      : { reason: { value: reason, enumerable: true } }),
    ...(cause === undefined ? {} : { cause: { value: cause } }),
  });
  throw error;
}

function validWrites(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exactKeys(value, keys) {
  if (!plain(value)) return false;
  const own = Reflect.ownKeys(value);
  return own.length === keys.length &&
    own.every((key) => typeof key === 'string') &&
    keys.every((key) => Object.hasOwn(value, key));
}

function sha256hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function freezeDeep(value) {
  if (Buffer.isBuffer(value) || ArrayBuffer.isView(value)) return value;
  if (value !== null && typeof value === 'object') {
    for (const child of Array.isArray(value) ? value : Object.values(value)) {
      freezeDeep(child);
    }
    Object.freeze(value);
  }
  return value;
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function unitValue(value) {
  return typeof value === 'string' && value.length > 0 &&
    Buffer.byteLength(value, 'utf8') <= SERVICE_LIFECYCLE_LIMITS.pathBytes &&
    UNIT_VALUE.test(value);
}

function absoluteUnitPath(value) {
  return unitValue(value) && value.startsWith('/');
}

/**
 * Reads the two checked-in unit sources. The bot file is a render template
 * carrying @GJC_REMOTE_*@ tokens; the daemon template is the literal
 * invariant unit bytes published verbatim.
 */
export function loadLinuxServiceTemplates() {
  const botUnit = readFileSync(
    new URL('./systemd/gjc-remote-bot.service', import.meta.url),
  );
  const daemonTemplate = readFileSync(
    new URL('./systemd/gjc-remote-daemon@.service', import.meta.url),
  );
  return Object.freeze({ botUnit, daemonTemplate });
}

function firstInstallTemplates(templates) {
  return Object.freeze({
    botUnit: templates.botUnit,
    daemonTemplate: renderFirstInstallNetworkTemplate(templates.daemonTemplate),
  });
}

export function linuxServiceUnitName(component, serviceKey) {
  validateServiceKey(serviceKey, component);
  return component === 'bot'
    ? BOT_UNIT_FILE
    : `gjc-remote-daemon@${serviceKey}.service`;
}

export function linuxDaemonDropinDirectoryName(serviceKey) {
  validateServiceKey(serviceKey, 'daemon');
  return `gjc-remote-daemon@${serviceKey}.service.d`;
}

export function linuxDaemonTemplateFingerprint(templateBytes) {
  if (!Buffer.isBuffer(templateBytes) || templateBytes.length === 0) {
    fail('SERVICE_INVALID', 'linux_daemon_template_fingerprint', 0);
  }
  return sha256hex(templateBytes);
}

function objectNames(component, serviceKey) {
  const unitName = linuxServiceUnitName(component, serviceKey);
  if (component === 'bot') {
    return Object.freeze({
      component,
      serviceKey,
      unitName,
      linkName: BOT_UNIT_FILE,
      linkTarget: `${SYSTEMD_ROOT}/${BOT_UNIT_FILE}`,
      fragmentPath: `${SYSTEMD_ROOT}/${BOT_UNIT_FILE}`,
      dropinPath: null,
      cgroupPath: `${CGROUP_ROOT}/${SLICE_NAME}/${BOT_UNIT_FILE}`,
      controlGroup: `/${SLICE_NAME}/${BOT_UNIT_FILE}`,
    });
  }
  const dropinDirectory = linuxDaemonDropinDirectoryName(serviceKey);
  return Object.freeze({
    component,
    serviceKey,
    unitName,
    linkName: unitName,
    linkTarget: `${SYSTEMD_ROOT}/${DAEMON_TEMPLATE_FILE}`,
    fragmentPath: `${SYSTEMD_ROOT}/${DAEMON_TEMPLATE_FILE}`,
    dropinPath: `${SYSTEMD_ROOT}/${dropinDirectory}/${DAEMON_DROPIN_FILE}`,
    cgroupPath: `${CGROUP_ROOT}/${SLICE_NAME}/${unitName}`,
    controlGroup: `/${SLICE_NAME}/${unitName}`,
  });
}

const BOT_TOKENS = Object.freeze([
  '@GJC_REMOTE_CHANNELS_CONFIG@',
  '@GJC_REMOTE_HOME_DIRECTORY@',
  '@GJC_REMOTE_WORKING_DIRECTORY@',
  '@GJC_REMOTE_RUNTIME_PATH@',
  '@GJC_REMOTE_ENTRYPOINT_PATH@',
  '@GJC_REMOTE_RESTART@',
  '@GJC_REMOTE_RELEASE_FINGERPRINT@',
  '@GJC_REMOTE_PROOF_FINGERPRINT@',
]);

function validateServiceControllerConfiguration(configuration, component) {
  const common = ['runtimePath', 'workingDirectory', 'homeDirectory', 'logDirectory'];
  const keys = component === 'bot'
    ? [...common, 'channelsConfig', 'expectedHostSetFingerprint', 'expectedHostCount']
    : common;
  if (!exactKeys(configuration, keys)) return null;
  for (const field of common) {
    if (!absoluteUnitPath(configuration[field])) return null;
  }
  if (component === 'bot' &&
      (!absoluteUnitPath(configuration.channelsConfig) ||
        !isHex64(configuration.expectedHostSetFingerprint) ||
        !Number.isSafeInteger(configuration.expectedHostCount) ||
        configuration.expectedHostCount < 0 ||
        configuration.expectedHostCount > SERVICE_LIFECYCLE_LIMITS.expectedHostCount)) {
    return null;
  }
  return configuration;
}

/**
 * Renders the proof-owned bot unit bytes from the checked-in template. Every
 * token must be present exactly once in the template and no token may remain
 * in the output; the rendered bytes are deterministic per input.
 */
export function renderLinuxBotUnit(templates, input) {
  const operation = 'render_linux_bot_unit';
  if (!exactKeys(templates, ['botUnit', 'daemonTemplate']) ||
      !Buffer.isBuffer(templates.botUnit)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (!exactKeys(input, ['configuration', 'entrypointPath', 'restart', 'releaseFingerprint']) ||
      !validateServiceControllerConfiguration(input.configuration, 'bot') ||
      !absoluteUnitPath(input.entrypointPath) ||
      !RESTART_POLICIES.has(input.restart) ||
      !isHex64(input.releaseFingerprint)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  const values = {
    '@GJC_REMOTE_CHANNELS_CONFIG@': input.configuration.channelsConfig,
    '@GJC_REMOTE_HOME_DIRECTORY@': input.configuration.homeDirectory,
    '@GJC_REMOTE_WORKING_DIRECTORY@': input.configuration.workingDirectory,
    '@GJC_REMOTE_RUNTIME_PATH@': input.configuration.runtimePath,
    '@GJC_REMOTE_ENTRYPOINT_PATH@': input.entrypointPath,
    '@GJC_REMOTE_RESTART@': input.restart,
    '@GJC_REMOTE_RELEASE_FINGERPRINT@': input.releaseFingerprint,
    '@GJC_REMOTE_PROOF_FINGERPRINT@': input.releaseFingerprint,
  };
  let text = templates.botUnit.toString('utf8');
  for (const token of BOT_TOKENS) {
    if (text.split(token).length - 1 !== 1) fail('SERVICE_INVALID', operation, 0);
    text = text.replaceAll(token, values[token]);
  }
  if (/@GJC_REMOTE_[A-Z_*]+@/.test(text) || FORBIDDEN_UNIT_DIRECTIVE.test(text)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  return Buffer.from(text, 'utf8');
}

/**
 * Renders the per-instance daemon drop-in bytes. The layout is canonical:
 * ExecStart= reset, exact absolute runtime + immutable entrypoint, stable
 * external cwd, per-instance HOME, explicit restart policy, and the release
 * fingerprint comment. No raw HOST_ID ever appears.
 */
export function renderLinuxDaemonDropin(input) {
  const operation = 'render_linux_daemon_dropin';
  if (!exactKeys(input, ['configuration', 'entrypointPath', 'restart', 'releaseFingerprint']) ||
      !validateServiceControllerConfiguration(input.configuration, 'daemon') ||
      !absoluteUnitPath(input.entrypointPath) ||
      !RESTART_POLICIES.has(input.restart) ||
      !isHex64(input.releaseFingerprint)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  const configuration = input.configuration;
  const text = [
    '# gjc-remote proof-owned instance release pin; managed only by gjc-remote-service.',
    `# gjc-remote-release: ${input.releaseFingerprint}`,
    '[Service]',
    'ExecStart=',
    `ExecStart=${configuration.runtimePath} ${input.entrypointPath}`,
    `WorkingDirectory=${configuration.workingDirectory}`,
    `Environment=HOME=${configuration.homeDirectory}`,
    `Restart=${input.restart}`,
    '',
  ].join('\n');
  if (FORBIDDEN_UNIT_DIRECTIVE.test(text)) fail('SERVICE_INVALID', operation, 0);
  return Buffer.from(text, 'utf8');
}

/**
 * Canonical OS-resource descriptor behind the transaction's
 * platformResourceFingerprint / expectedBeforeResourceFingerprint /
 * expectedAfterResourceFingerprint values. It binds only durable resource
 * state: owned object bytes and the proof-owned enablement link. Runtime
 * manager state (invocations, PIDs) is startup evidence, never part of this
 * fingerprint.
 */
export function linuxServiceResourceFingerprint(descriptor) {
  const operation = 'linux_service_resource_fingerprint';
  const keys = ['kind', 'component', 'serviceKey', 'botUnitSha256', 'templateSha256', 'dropinSha256', 'enablementLink'];
  if (!exactKeys(descriptor, keys) || descriptor.kind !== 'linux-service-resource/v1') {
    fail('SERVICE_INVALID', operation, 0);
  }
  try {
    validateServiceKey(descriptor.serviceKey, descriptor.component);
  } catch {
    fail('SERVICE_INVALID', operation, 0);
  }
  const hashes = [descriptor.botUnitSha256, descriptor.templateSha256, descriptor.dropinSha256];
  if (hashes.some((value) => value !== null && !isHex64(value)) ||
      (descriptor.enablementLink !== 'absent' && descriptor.enablementLink !== 'owned')) {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (descriptor.component === 'bot'
      ? (descriptor.templateSha256 !== null || descriptor.dropinSha256 !== null)
      : descriptor.botUnitSha256 !== null) {
    fail('SERVICE_INVALID', operation, 0);
  }
  return canonicalJsonHash(descriptor);
}

function parseShowOutput(text, operation, writes, keys = SHOW_PROPERTY_SET) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > LINUX_SERVICE_CONTROLLER_LIMITS.showBytes) {
    fail('SERVICE_IO_FAILED', operation, writes);
  }
  const result = Object.create(null);
  const lines = text.endsWith('\n') ? text.slice(0, -1).split('\n') : text.split('\n');
  for (const line of lines) {
    const separator = line.indexOf('=');
    const key = separator > 0 ? line.slice(0, separator) : '';
    if (!keys.has(key) || Object.hasOwn(result, key)) {
      fail('SERVICE_IO_FAILED', operation, writes);
    }
    result[key] = line.slice(separator + 1);
  }
  // `systemctl show` is a closed observation boundary.  A partial response
  // must never be interpreted through defaults (especially for activation,
  // condition, or reload state), since doing so can certify an unknown unit.
  if (lines.length !== keys.size) {
    fail('SERVICE_IO_FAILED', operation, writes);
  }
  return result;
}

// A display placeholder cannot establish absence. Only the fixed install
// command can supply these ten positional, independently typed D-Bus values.
function checkInstallProperties(text, manager, operation, writes) {
  const invalid = () => fail('SERVICE_STALE', operation, writes, false, 'resource-drift');
  if (!text.endsWith('\n')) invalid();
  const lines = text.slice(0, -1).split('\n');
  if (lines.length !== INSTALL_BUS_PROPERTIES.length) invalid();
  for (const [index, [name, type]] of INSTALL_BUS_PROPERTIES.entries()) {
    let record;
    try { record = parseStrictJson(lines[index], { maxBytes: 2048, maxDepth: 3, maxNodes: 32 }); }
    catch { invalid(); }
    if (!exactKeys(record, ['type', 'data']) || record.type !== type) invalid();
    const { data } = record;
    const raw = manager[name];
    switch (type) {
      case 'a(sbbsi)':
        if (!Array.isArray(data) || data.length || !['', '[unprintable]'].includes(raw)) invalid();
        break;
      case 'ay':
        if (!Array.isArray(data) || data.length !== (raw === '' ? 0 : 16) ||
            data.some((n) => !Number.isInteger(n) || n < 0 || n > 255) ||
            Buffer.from(data).toString('hex') !== raw) invalid();
        break;
      case 'b':
        if (typeof data !== 'boolean' || raw !== (data ? 'yes' : 'no')) invalid();
        break;
      case 't':
        if (!Number.isSafeInteger(data) || data < 0 || raw !== String(data)) invalid();
        break;
      default:
        if (data !== raw) invalid();
    }
  }
}

function stableInstallManager(manager) {
  const stable = { ...manager };
  for (const key of ['After', 'Before', 'Wants', 'Requires', 'Requisite', 'BindsTo', 'PartOf',
    'Conflicts', 'WantedBy', 'RequiredBy', 'TriggeredBy']) {
    stable[key] = showList(manager[key]).sort();
  }
  return stable;
}

function showList(value) {
  if (typeof value !== 'string' || value.length === 0) return [];
  return value.trim().split(/\s+/).filter((entry) => entry.length > 0);
}

function cgroupMemberFingerprint(cgroup, invalidState) {
  if (!exactKeys(cgroup, CGROUP_KEYS) || !Array.isArray(cgroup.processes) ||
      cgroup.processCount !== cgroup.processes.length ||
      !Number.isSafeInteger(cgroup.processCount) || cgroup.processCount < 0 ||
      !exactKeys(cgroup.identity, ['device', 'inode']) ||
      !canonicalUint64(cgroup.identity.device) || !canonicalUint64(cgroup.identity.inode) ||
      !isHex64(cgroup.treeFingerprint)) return null;
  const members = [];
  const pids = new Set();
  for (const process of cgroup.processes) {
    if (!plain(process) || !exactKeys(process, PROCESS_FACTS_KEYS) ||
        !Number.isSafeInteger(process.pid) || process.pid < 1 || pids.has(process.pid) ||
        !Number.isSafeInteger(process.parentPid) || process.parentPid < 0 ||
        typeof process.startTime !== 'string' || process.startTime.length === 0 ||
        typeof process.executable !== 'string' || process.executable.length === 0 ||
        typeof process.owner !== 'string' || process.owner.length === 0) {
      return null;
    }
    if (!LIVE_PROCESS_STATES.has(process.state)) {
      invalidState?.();
      return null;
    }
    if (!Number.isSafeInteger(process.depth) || process.depth < 0 || process.depth > 64) return null;
    pids.add(process.pid);
    const { state, ...identity } = process;
    members.push(identity);
  }
  members.sort((left, right) => left.pid - right.pid);
  // Scheduler R/S is liveness, not identity. Parent/root depth and the full
  // start/image/owner tuple remain bound against PID reuse and lineage drift.
  return canonicalJsonHash({ kind: 'linux-cgroup-members/v3', members });
}

// Linux native receipts carry kernel device/inode values as canonical
// unsigned decimal strings.  Never accept a lossy JS number, a signed value,
// or an alternate spelling (leading zeroes/hex) for a physical identity.
function canonicalUint64(value) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value)) return false;
  try { return BigInt(value) <= 0xffffffffffffffffn; } catch { return false; }
}

function validUid(value) {
  return typeof value === 'string' && /^uid:(?:0|[1-9][0-9]*)$/.test(value) &&
    BigInt(value.slice(4)) <= 0xffffffffn;
}

function validLinuxParentIdentity(value) {
  return plain(value) && exactKeys(value, ['kind', 'device', 'inode', 'mode', 'owner']) &&
    value.kind === 'linux-parent-v1' && canonicalUint64(value.device) &&
    canonicalUint64(value.inode) && value.mode === 0o40755 && value.owner === 'uid:0';
}

function validLinuxContainerIdentity(value) {
  return value === null || validLinuxParentIdentity(value);
}

function validLinuxFacts(state, value) {
  if (value === null) return state === 'absent' || state === 'parent-absent';
  if (state === 'directory') return validLinuxParentIdentity(value);
  if (state === 'symlink') {
    return plain(value) && exactKeys(value, ['kind', 'device', 'inode', 'mode', 'owner']) &&
      value.kind === 'linux-symlink-v1' && canonicalUint64(value.device) &&
      canonicalUint64(value.inode) && value.mode === 0o120777 && value.owner === 'uid:0';
  }
  if (state !== 'file' || !plain(value) || !exactKeys(value, [
    'kind', 'device', 'inode', 'size', 'sha256', 'mode', 'owner', 'securitySha256',
  ])) return false;
  return value.kind === 'linux-file-v1' && canonicalUint64(value.device) &&
    canonicalUint64(value.inode) && Number.isSafeInteger(value.size) && value.size >= 0 &&
    isHex64(value.sha256) && value.mode === 0o100644 && value.owner === 'uid:0' && isHex64(value.securitySha256);
}

function parseShowPid(value) {
  if (typeof value !== 'string' || !SHOW_PID.test(value)) return null;
  const pid = Number(value);
  return pid <= 0x7fffffff ? pid : null;
}

function parseExecTimestamp(value) {
  if (typeof value !== 'string' || value.length === 0) return null;
  const match = EXEC_TIMESTAMP.exec(value);
  if (!match) return null;
  const [, weekday, year, month, day, hour, minute, second, zone] = match;
  const local = Date.UTC(+year, +month - 1, +day, +hour, +minute, +second);
  const date = new Date(local);
  if (+year < 1970 || date.getUTCFullYear() !== +year || date.getUTCMonth() !== +month - 1 ||
      date.getUTCDate() !== +day || date.getUTCHours() !== +hour ||
      date.getUTCMinutes() !== +minute || date.getUTCSeconds() !== +second ||
      ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][date.getUTCDay()] !== weekday) return null;
  return local - (zone === 'KST' ? 9 * 60 * 60 * 1000 : 0);
}

function parseJournalCursor(stdout, operation, writes) {
  if (typeof stdout !== 'string' ||
      Buffer.byteLength(stdout, 'utf8') > LINUX_SERVICE_CONTROLLER_LIMITS.journalCursorBytes) {
    fail('SERVICE_IO_FAILED', operation, writes);
  }
  const lines = stdout.split('\n').filter((line) => line.length > 0);
  // An empty journal has no cursor.  This explicit baseline remains safe
  // because invocation, lineage, and boot checks prove the current run.
  if (lines.length === 0) return '';
  if (lines.length !== 1) fail('SERVICE_IO_FAILED', operation, writes);
  const match = CURSOR_LINE.exec(lines[0]);
  if (!match) fail('SERVICE_IO_FAILED', operation, writes);
  return match[1];
}

function installSequenceMatches(record) {
  const { __SEQNUM: sequence, __SEQNUM_ID: id, __CURSOR: cursor } = record;
  if (!canonicalUint64(sequence) || sequence === '0' || typeof id !== 'string' ||
      !/^[0-9a-f]{32}$/.test(id) || typeof cursor !== 'string') return false;
  const parts = cursor.split(';');
  const ids = parts.filter((field) => field.startsWith('s='));
  const indexes = parts.filter((field) => field.startsWith('i='));
  return ids.length === 1 && ids[0] === `s=${id}` && indexes.length === 1 &&
    indexes[0] === `i=${BigInt(sequence).toString(16)}`;
}

// With `messages`, each record also carries MESSAGE. It is moved into that list and
// can be null (too long) or an array (bytes that are not printable text).
function parseJournalRecords(stdout, operation, writes, sequenced, limits = JOURNAL_LIMITS, messages = null) {
  if (typeof stdout !== 'string' || Buffer.byteLength(stdout, 'utf8') > limits.bytes) {
    fail('SERVICE_IO_FAILED', operation, writes);
  }
  const lines = stdout === '' ? [] : (stdout.endsWith('\n') ? stdout.slice(0, -1) : stdout).split('\n');
  if (lines.length > limits.records) fail('SERVICE_IO_FAILED', operation, writes);
  const cursors = new Set();
  return lines.map((line) => {
    let record;
    try {
      record = parseStrictJson(line, { maxBytes: LINUX_SERVICE_CONTROLLER_LIMITS.showBytes,
        maxDepth: messages === null ? 2 : 3, maxNodes: messages === null ? 32 : 4200 },
      messages === null ? {} : { allowedValueControlCodes: MESSAGE_CONTROL_CODES });
    }
    catch { fail('SERVICE_IO_FAILED', operation, writes); }
    if (sequenced) {
      // systemd 255 includes both fields even with --output-fields. The
      // retained cursor already binds them, without a lossy Number conversion.
      if (!plain(record) || !installSequenceMatches(record)) fail('SERVICE_IO_FAILED', operation, writes);
      delete record.__SEQNUM;
      delete record.__SEQNUM_ID;
    }
    if (messages !== null && plain(record)) {
      messages.push(record.MESSAGE ?? null);
      delete record.MESSAGE;
    }
    if (!plain(record) || JOURNAL_REQUIRED_KEYS.some((key) => !Object.hasOwn(record, key)) ||
        Object.entries(record).some(([key, value]) => !JOURNAL_ALLOWED_KEYS.has(key) || typeof value !== 'string') ||
        !CURSOR_VALUE.test(record.__CURSOR) || record.__CURSOR.length > LINUX_SERVICE_CONTROLLER_LIMITS.argvElementBytes - 16 ||
        cursors.has(record.__CURSOR) || !/^[0-9a-f]{32}$/.test(record._BOOT_ID) ||
        !canonicalUint64(record.__REALTIME_TIMESTAMP) || !canonicalUint64(record.__MONOTONIC_TIMESTAMP)) {
      fail('SERVICE_IO_FAILED', operation, writes);
    }
    cursors.add(record.__CURSOR);
    return record;
  });
}

/** One page of the log of a bot trial after `cursor`, or from the start of an empty journal. */
export function linuxBotMessagesArgv(trial, cursor) {
  return Object.freeze([
    JOURNALCTL, '--quiet', '--no-pager', '--output=json', `--output-fields=${JOURNAL_FIELDS},MESSAGE`,
    `--boot=${trial.bootId.slice('linux:'.length).replaceAll('-', '')}`, `--unit=${trial.unitName}`,
    `_SYSTEMD_UNIT=${trial.unitName}`, `_SYSTEMD_INVOCATION_ID=${trial.invocationId}`, `_PID=${trial.mainPid}`,
    cursor === '' ? `--since=@${Math.floor(trial.boundaryMs / 1000)}` : `--after-cursor=${cursor}`,
    `--lines=+${LINUX_BOT_JOURNAL_LIMITS.messagePage}`,
  ]);
}

export function parseLinuxBotMessages(stdout) {
  const messages = [];
  const records = parseJournalRecords(stdout, 'observe_bot_readiness', 0, true,
    { bytes: LINUX_BOT_JOURNAL_LIMITS.bytes, records: LINUX_BOT_JOURNAL_LIMITS.messagePage }, messages);
  return records.map((record, index) => ({ record, message: messages[index] }));
}

function bootFingerprint(bootId) {
  return canonicalJsonHash({ kind: 'linux-boot/v1', bootId });
}

function processEpochFingerprint(epoch) {
  // The epoch binds the exact root lineage only. Tree membership may grow
  // (children) without ending the epoch; tree fingerprints gate stop/force
  // CAS instead.
  return canonicalJsonHash({
    kind: 'linux-process-epoch/v1',
    pid: epoch.mainPid,
    startTime: epoch.mainStartTime,
    executable: epoch.executable,
    owner: epoch.owner,
  });
}

function platformEvidenceFingerprint(evidence) {
  return canonicalJsonHash({ kind: 'linux-platform-evidence/v1', ...evidence });
}

function unitBytesContainForbiddenDirective(bytes) {
  return bytes !== null && FORBIDDEN_UNIT_DIRECTIVE.test(bytes.toString('utf8'));
}

function linkAbsent(snapshot) {
  return snapshot !== null && snapshot !== undefined &&
    (snapshot.state === 'absent' || snapshot.state === 'parent-absent');
}

// The rendered proof-owned bytes carry exactly one release fingerprint
// comment; parsing it back binds a running/observed resource to the release
// it executes without ever embedding a transaction fingerprint (which would
// be a circular preimage).
const RELEASE_COMMENT = /^# gjc-remote-release: ([0-9a-f]{64})$/m;

function parseReleaseFingerprint(objects, component) {
  const file = component === 'bot' ? objects.botUnit : objects.dropin;
  if (file?.state !== 'file') return null;
  const match = RELEASE_COMMENT.exec(file.bytes.toString('utf8'));
  return match === null ? null : match[1];
}

function unitDirective(bytes, name, all = false) {
  if (!Buffer.isBuffer(bytes)) return all ? [] : null;
  const values = [];
  for (const line of bytes.toString('utf8').split('\n')) {
    if (line.startsWith(`${name}=`)) values.push(line.slice(name.length + 1));
  }
  return all ? values : values.at(-1) ?? null;
}

function managerExecArgv(value) {
  if (typeof value !== 'string' || value.length === 0) return null;
  let raw = value.trim();
  if (raw.startsWith('{') && raw.endsWith('}')) {
    const match = /(?:^|;)\s*argv\[\]=([^;]*?)(?:\s*;|$)/.exec(raw.slice(1, -1));
    if (!match) return null;
    raw = match[1].trim();
  }
  const argv = raw.split(/\s+/);
  return argv.length > 0 && argv.every((entry) => ARGV_ELEMENT.test(entry)) ? argv : null;
}

function normalizeSignal(value) {
  if (value === 'SIGTERM' || value === 'TERM' || value === '15') return 'SIGTERM';
  return null;
}

function normalizeUser(value, uid) {
  if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(value) ||
      typeof uid !== 'string' || !/^(0|[1-9][0-9]*)$/.test(uid)) return null;
  return { account: value, uid };
}

function canonicalDependencies(value) {
  const list = showList(value);
  if (list.some((entry) => !UNIT_VALUE.test(entry))) return null;
  return [...new Set(list)].sort();
}

function canonicalEnvironment(value) {
  const list = showList(value);
  if (list.some((entry) => !/^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_./:@+-]+$/.test(entry))) return null;
  return [...new Set(list)].sort();
}

function canonicalEnvironmentFiles(value) {
  if (typeof value !== 'string') return null;
  if (value.length === 0) return [];
  const records = [];
  // EnvironmentFiles is systemd's a(sb) property: each path is paired with
  // ignore_errors metadata. Optional files are not equivalent to required
  // files, so the metadata is parsed and required to be "no".
  const objectPattern = /\{\s*path=([^;\s]+)\s*;\s*ignore_errors=(yes|no)\s*;\s*\}/g;
  let match;
  while ((match = objectPattern.exec(value)) !== null) {
    records.push({ path: match[1], ignoreErrors: match[2] === 'yes' });
  }
  if (records.length === 0) {
    const displayPattern = /(?:^|\s)([^\s()]+)\s+\(ignore_errors=(yes|no)\)/g;
    while ((match = displayPattern.exec(value)) !== null) {
      records.push({ path: match[1], ignoreErrors: match[2] === 'yes' });
    }
  }
  if (records.length === 0) return null;
  const objectWire = records.map(({ path, ignoreErrors }) =>
    `{ path=${path} ; ignore_errors=${ignoreErrors ? 'yes' : 'no'} ; }`).join(' ');
  const displayWire = records.map(({ path, ignoreErrors }) =>
    `${path} (ignore_errors=${ignoreErrors ? 'yes' : 'no'})`).join(' ');
  if (value !== objectWire && value !== displayWire) return null;
  if (records.some(({ path, ignoreErrors }) =>
    ignoreErrors || !/^-?[A-Za-z0-9_./:@+-]+$/.test(path) || path.startsWith('-'))) return null;
  return [...new Set(records.map(({ path }) => path))].sort();
}

function canonicalDuration(value) {
  if (typeof value !== 'string' || !/^[0-9]+(?:us|ms|s|min|m|h|d)?(?: [0-9]+(?:us|ms|s|min|m|h|d))*$/.test(value)) return null;
  const multipliers = {
    us: 1n, ms: 1_000n, s: 1_000_000n, min: 60_000_000n,
    m: 60_000_000n, h: 3_600_000_000n, d: 86_400_000_000n,
  };
  const parts = value.split(' ');
  let micros = 0n;
  let previous = null;
  for (const part of parts) {
    const [, amount, unit] = /^(\d+)(us|ms|s|min|m|h|d)?$/.exec(part);
    if (unit === undefined && parts.length !== 1) return null;
    const multiplier = multipliers[unit ?? 'us'];
    if (previous !== null && multiplier >= previous) return null;
    micros += BigInt(amount) * multiplier;
    previous = multiplier;
  }
  return micros <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(micros) : null;
}

function normalizeManagerPolicy(manager, expectUnsetUid) {
  const user = expectUnsetUid && manager.UID === '[not set]'
    ? { account: manager.User, uid: manager.UID } : normalizeUser(manager.User, manager.UID);
  const execStart = managerExecArgv(manager.ExecStart);
  const dependencies = {};
  for (const key of ['After', 'Wants', 'Before', 'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Conflicts']) {
    dependencies[key] = canonicalDependencies(manager[key]);
    if (dependencies[key] === null) return null;
  }
  const environment = canonicalEnvironment(manager.Environment);
  const environmentFiles = canonicalEnvironmentFiles(manager.EnvironmentFiles);
  const dropInPaths = canonicalDependencies(manager.DropInPaths);
  const wantedBy = canonicalDependencies(manager.WantedBy);
  const killSignal = normalizeSignal(manager.KillSignal);
  if (user === null || execStart === null || environment === null || environmentFiles === null ||
      dropInPaths === null || wantedBy === null || killSignal === null) return null;
  if (![manager.Type, manager.Slice, manager.WorkingDirectory,
    manager.FragmentPath, manager.DropInPaths, manager.Description, manager.SyslogIdentifier]
    .every((value) => typeof value === 'string')) return null;
  const restartUsec = canonicalDuration(manager.RestartUSec);
  const timeoutStopUsec = canonicalDuration(manager.TimeoutStopUSec);
  const startLimitIntervalUsec = canonicalDuration(manager.StartLimitIntervalUSec);
  if (!/^(0|[1-9][0-9]*)$/.test(manager.StartLimitBurst) ||
      restartUsec === null || timeoutStopUsec === null || startLimitIntervalUsec === null ||
      !/^[0-7]{3,4}$/.test(manager.UMask)) return null;
  return {
    Type: manager.Type,
    User: user.account,
    UID: user.uid,
    Slice: manager.Slice,
    FragmentPath: manager.FragmentPath,
    DropInPaths: dropInPaths,
    WantedBy: wantedBy,
    EnvironmentFiles: environmentFiles,
    WorkingDirectory: manager.WorkingDirectory,
    Environment: environment,
    ExecStart: execStart,
    Restart: manager.Restart,
    RestartUSec: restartUsec,
    KillSignal: killSignal,
    KillMode: manager.KillMode,
    TimeoutStopUSec: timeoutStopUsec,
    UMask: manager.UMask,
    StartLimitIntervalUSec: startLimitIntervalUsec,
    StartLimitBurst: manager.StartLimitBurst,
    Description: manager.Description,
    SyslogIdentifier: manager.SyslogIdentifier,
    Conditions: manager.Conditions,
    Asserts: manager.Asserts,
    ConditionResult: manager.ConditionResult,
    AssertResult: manager.AssertResult,
    RefuseManualStart: manager.RefuseManualStart,
    NeedDaemonReload: manager.NeedDaemonReload,
    ...dependencies,
  };
}

function processFactsFingerprint(processes, invalidState) {
  if (!Array.isArray(processes)) return null;
  const normalized = [];
  const pids = new Set();
  for (const process of processes) {
    if (!plain(process) || !exactKeys(process, PROCESS_FACTS_KEYS) ||
        !Number.isSafeInteger(process.pid) || process.pid < 1 || pids.has(process.pid) ||
        !Number.isSafeInteger(process.parentPid) || process.parentPid < 0 ||
        typeof process.startTime !== 'string' || process.startTime.length === 0 ||
        typeof process.executable !== 'string' || process.executable.length === 0 ||
        typeof process.owner !== 'string' || process.owner.length === 0) return null;
    if (!LIVE_PROCESS_STATES.has(process.state)) {
      invalidState?.();
      return null;
    }
    if (!Number.isSafeInteger(process.depth) || process.depth < 0 || process.depth > 64) return null;
    pids.add(process.pid);
    const { state, ...identity } = process;
    normalized.push(identity);
  }
  normalized.sort((left, right) => left.pid - right.pid);
  return canonicalJsonHash({ kind: 'linux-process-members/v3', members: normalized });
}

function cgroupTreeFailure(cgroup, tree, mainPid) {
  if (cgroupMemberFingerprint(cgroup) === null ||
      !exactKeys(tree, ['processes', 'treeFingerprint', 'processCount']) ||
      tree.processCount !== tree.processes.length || !isHex64(tree.treeFingerprint)) return 'tree-shape';
  if (tree.treeFingerprint !== cgroup.treeFingerprint) return 'tree-fingerprint';
  if (processFactsFingerprint(cgroup.processes) !== processFactsFingerprint(tree.processes)) return 'tree-members';
  const roots = cgroup.processes.filter((process) => process.depth === 0);
  const root = cgroup.processes.find((process) => process.pid === mainPid);
  // A cgroup receipt has one and only one root.  Accepting a second depth-0
  // member would allow a replacement tree to be smuggled through a PID-only
  // check even when the member digest happens to match.
  return roots.length === 1 && root !== undefined && root.depth === 0 ? null : 'tree-root';
}

function cgroupMatchesTree(cgroup, tree, mainPid) {
  return cgroupTreeFailure(cgroup, tree, mainPid) === null;
}

function effectiveUnitPolicy(names, objects, configuration, expectedOwner, systemd255 = false) {
  const instanceFile = names.component === 'bot' ? objects.botUnit : objects.dropin;
  const templateFile = names.component === 'daemon' ? objects.template : null;
  const unitBytes = instanceFile?.state === 'file' ? instanceFile.bytes : null;
  const templateBytes = templateFile?.state === 'file' ? templateFile.bytes : null;
  const directive = (name) => unitDirective(unitBytes, name) ?? unitDirective(templateBytes, name);
  const execStart = managerExecArgv(directive('ExecStart'));
  const account = names.component === 'bot' ? 'gjc-bot' : 'gjc-daemon';
  const uid = expectedOwner.startsWith('uid:') ? expectedOwner.slice(4) : '';
  const env = names.component === 'bot'
    ? [`CHANNELS_CONFIG=${configuration.channelsConfig}`, `HOME=${configuration.homeDirectory}`,
      `${LINUX_BOT_SERVICE_MARKER.name}=${LINUX_BOT_SERVICE_MARKER.value}`].sort()
    : [`HOME=${configuration.homeDirectory}`];
  const environmentFile = names.component === 'bot'
    ? ['/etc/gjc-remote/bot.env']
    : [`/etc/gjc-remote/daemon-${names.serviceKey}.env`];
  const enabled = objects.enablementLink?.state === 'symlink' && objects.enablementLink.target === names.linkTarget;
  return {
    Type: 'simple',
    User: account,
    UID: uid,
    Slice: SLICE_NAME,
    FragmentPath: names.fragmentPath,
    DropInPaths: names.component === 'daemon' ? [names.dropinPath] : [],
    EnvironmentFiles: environmentFile,
    WorkingDirectory: configuration.workingDirectory,
    Environment: env,
    ExecStart: execStart,
    Restart: directive('Restart'),
    RestartUSec: canonicalDuration('10s'),
    KillSignal: 'SIGTERM',
    KillMode: 'control-group',
    TimeoutStopUSec: canonicalDuration('35s'),
    UMask: '0077',
    After: 'network-online.target',
    Wants: 'network-online.target',
    StartLimitIntervalUSec: canonicalDuration('600s'),
    StartLimitBurst: '5',
    Description: directive('Description'),
    SyslogIdentifier: (directive('SyslogIdentifier') ?? '').replaceAll('%i', names.serviceKey),
    Conditions: '',
    Asserts: '',
    ConditionResult: 'yes',
    AssertResult: 'yes',
    RefuseManualStart: 'no',
    NeedDaemonReload: 'no',
    ...Object.fromEntries(['After', 'Wants', 'Before', 'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Conflicts']
      .map((key) => [key, canonicalDependencies([
        directive(key) ?? '', ...(systemd255 ? FIRST_INSTALL_SYSTEMD_255_IMPLICIT[key] ?? [] : []),
        ...(systemd255 && enabled && key === 'Before' ? ['multi-user.target'] : []),
      ].join(' '))])),
    ...(systemd255 ? { WantedBy: enabled ? ['multi-user.target'] : [] } : {}),
  };
}

function loadedPolicyFailure(manager, policy, installObservation) {
  if (policy === null || policy.ExecStart === null || Object.values(policy).some((value) => value === null)) return 'policy-invalid';
  const preStart = installObservation && manager.ActiveState === 'inactive';
  const normalized = normalizeManagerPolicy(manager, preStart || policy.UID === '[not set]');
  if (normalized === null) return 'policy-normalization';
  // Only the bracketed private reader proves the typed arrays empty. Do not
  // invent a runtime UID or positive condition result for a never-started unit.
  if (installObservation) {
    normalized.Conditions = '';
    normalized.Asserts = '';
    if (preStart) policy = { ...policy, UID: '[not set]', ConditionResult: 'no', AssertResult: 'no' };
  }
  for (const [key, expected] of Object.entries(policy)) {
    if (!sameJson(normalized[key], expected)) return SHOW_PROPERTY_SET.has(key) ? `policy-${key}` : 'policy-invalid';
  }
  return null;
}

function loadedPolicyMismatch(manager, policy, loaded, installObservation = false) {
  return loaded && loadedPolicyFailure(manager, policy, installObservation) !== null;
}

/**
 * Maps one observation onto the closed Linux platform-state templates. Every
 * template field must match exactly; anything else is drift (phase null).
 */
function evaluatePlatformState(names, objects, manager, policy, installObservation = false, stoppedProjection = false) {
  const reasons = [];
  // Keep the manager schema closed.  Unknown values fail closed instead of
  // falling through to the absent/suppressed templates.
  if (!['loaded', 'not-found', 'masked'].includes(manager.LoadState) ||
      !['disabled', 'enabled', 'masked'].includes(manager.UnitFileState) ||
      !['inactive', 'active', 'failed'].includes(manager.ActiveState) ||
      !['dead', 'running'].includes(manager.SubState) ||
      !['', 'no', 'on-failure'].includes(manager.Restart) ||
      !['yes', 'no'].includes(manager.ConditionResult) ||
      !['yes', 'no'].includes(manager.AssertResult) ||
      typeof manager.Conditions !== 'string' ||
      typeof manager.Asserts !== 'string' ||
      !['yes', 'no'].includes(manager.RefuseManualStart) ||
      !['yes', 'no'].includes(manager.NeedDaemonReload) ||
      typeof manager.TriggeredBy !== 'string' ||
      typeof manager.WantedBy !== 'string' ||
      typeof manager.RequiredBy !== 'string') {
    return { phase: null, state: null, reasons: ['resource-drift'] };
  }
  const instanceFile = names.component === 'bot' ? objects.botUnit : objects.dropin;
  const unitBytes = instanceFile?.state === 'file' ? instanceFile.bytes : null;
  const instancePresent = names.component === 'bot'
    ? objects.botUnit?.state === 'file'
    : objects.dropin?.state === 'file';
  const linkOwned = objects.enablementLink?.state === 'symlink' &&
    objects.enablementLink.target === names.linkTarget;
  const linkPresent = objects.enablementLink?.state === 'symlink';
  const loadState = manager.LoadState;
  const loaded = loadState === 'loaded';
  // ControlGroup is a live manager observation, not a static unit directive.
  // Keep the supported runtime value exact; an unobserved/empty projection is
  // not authority to infer a cgroup or weaken the later native membership proof.
  const preStart = installObservation && manager.ActiveState === 'inactive';
  // The pinned prior invocation released its runtime UID and cgroup, but
  // unlike the installer sentinel it still requires successful conditions.
  if (stoppedProjection && policy !== null) policy = { ...policy, UID: '[not set]' };
  if (loadedPolicyMismatch(manager, policy, loaded, installObservation) ||
      (loaded && manager.ControlGroup !== (preStart || stoppedProjection ? '' : names.controlGroup))) {
    return { phase: null, state: null, reasons: ['resource-drift'] };
  }
  const masked = loadState === 'masked' || manager.UnitFileState === 'masked';
  if (masked) reasons.push('mask-drift');
  if (loaded && !instancePresent) reasons.push('resource-drift');
  let unitFileState = 'absent';
  if (masked) unitFileState = 'masked';
  else if (manager.UnitFileState === 'enabled') unitFileState = 'enabled';
  else if (manager.UnitFileState === 'disabled') unitFileState = 'disabled';
  else if (manager.UnitFileState !== undefined && manager.UnitFileState !== '') {
    unitFileState = 'other';
  }
  if (loaded && linkPresent !== (unitFileState === 'enabled')) {
    reasons.push('activation-drift');
  }
  if (linkPresent && !linkOwned) reasons.push('activation-drift');
  const restartPolicy = !loaded ? 'none'
    : manager.Restart === 'no' || manager.Restart === 'on-failure' ? manager.Restart
      : 'other';
  if (restartPolicy === 'other') reasons.push('resource-drift');
  const triggeredBy = showList(manager.TriggeredBy);
  const wantedBy = showList(manager.WantedBy);
  const requiredBy = showList(manager.RequiredBy);
  const foreignInbound = wantedBy.filter((name) => name !== 'multi-user.target' || !linkOwned)
    .concat(requiredBy).length;
  const inboundActivatorCount = triggeredBy.length + foreignInbound;
  if (inboundActivatorCount !== 0) reasons.push('inbound-activator');
  const dropInPaths = showList(manager.DropInPaths);
  const dropinDrift = loaded && (names.component === 'bot'
    ? dropInPaths.length !== 0
    : dropInPaths.length !== 1 || dropInPaths[0] !== names.dropinPath);
  const fragmentDrift = loaded && manager.FragmentPath !== names.fragmentPath;
  if (dropinDrift || fragmentDrift) reasons.push('resource-drift');
  const conditionFailed = !preStart && (manager.ConditionResult === 'no' || manager.AssertResult === 'no');
  const forbiddenDirective = unitBytesContainForbiddenDirective(unitBytes);
  const hasStartBlockingCondition = conditionFailed || forbiddenDirective ||
    dropinDrift || fragmentDrift;
  if (conditionFailed || forbiddenDirective) reasons.push('false-condition');
  if (loaded && manager.NeedDaemonReload === 'yes') reasons.push('resource-drift');
  let activation = 'disabled-not-startable';
  if (loaded && !masked && inboundActivatorCount === 0 && !hasStartBlockingCondition) {
    if (unitFileState === 'enabled' && linkOwned) activation = 'enabled';
    else if (unitFileState === 'disabled' && !linkPresent) {
      activation = 'suppressed-controller-startable';
    }
  }
  const observed = {
    loaded,
    masked,
    unitFileState: loaded || masked ? unitFileState : 'absent',
    restartPolicy: loaded || masked ? restartPolicy : 'none',
    inboundActivatorCount,
    hasStartBlockingCondition,
    activation: loaded || masked ? activation : 'disabled-not-startable',
  };
  for (const phase of PHASES) {
    const template = buildServicePlatformState('linux', phase);
    if (template.loaded === observed.loaded &&
        template.masked === observed.masked &&
        template.unitFileState === observed.unitFileState &&
        template.restartPolicy === observed.restartPolicy &&
        template.inboundActivatorCount === observed.inboundActivatorCount &&
        template.hasStartBlockingCondition === observed.hasStartBlockingCondition &&
        template.activation === observed.activation) {
      return { phase, state: template, reasons: [] };
    }
  }
  return { phase: null, state: null, reasons: [...new Set(reasons)] };
}

export function createLinuxServiceController(options) {
  return createServiceControllerWithTemplates(options, loadLinuxServiceTemplates());
}

// The first-install artifact retains the shipping template verbatim and one
// separately measured variant. No request field can select a directive or path.
export function createLinuxFirstInstallController(options, checkpoint) {
  const original = loadLinuxServiceTemplates();
  if (sha256hex(original.daemonTemplate) !== FIRST_INSTALL_SYSTEMD_255_ORIGINAL_SHA256) {
    fail('SERVICE_STALE', 'create_linux_first_install_driver', 0);
  }
  const templates = firstInstallTemplates(original);
  if (options?.session?.component !== 'daemon' || options.session.platform !== 'linux' ||
      options.session.architecture !== 'x64' || options.session.serviceKey !== FIRST_INSTALL_KEY ||
      !plain(options.configuration) || !sameJson(options.configuration, FIRST_INSTALL_CONFIGURATION) ||
      options.templates !== undefined || typeof checkpoint !== 'function') {
    fail('SERVICE_INVALID', 'create_linux_first_install_driver', 0);
  }
  if (sha256hex(templates.daemonTemplate) !== FIRST_INSTALL_SYSTEMD_255_TEMPLATE_SHA256) {
    fail('SERVICE_STALE', 'create_linux_first_install_driver', 0);
  }
  // Publish this verified immutable byte copy. Staging still separately binds
  // its template artifact; runtime needs no second pathname read or selector.
  return createServiceControllerWithTemplates(options, templates, checkpoint);
}

// Only W in the separately composed V2 status package uses this view. B must
// independently prove the typed condition lists before sealing W's result.
export function createLinuxPackageStatusController(options, matchesRunningProjection) {
  if (typeof matchesRunningProjection !== 'function') fail('SERVICE_UNSUPPORTED', 'create_linux_package_status_driver', 0);
  return createServiceControllerWithTemplates(options, loadLinuxServiceTemplates(), null, matchesRunningProjection);
}

// The bot as one systemd 255 unit, for install, status and uninstall. The manager
// values were measured once with this unit text and a stand-in for the bot.
export function createLinuxBotServiceController(options) {
  if (options?.session?.component !== 'bot' || options.session.platform !== 'linux' ||
      options.session.architecture !== 'x64' || options.session.serviceKey !== 'bot' ||
      options.templates !== undefined) {
    fail('SERVICE_INVALID', 'create_linux_bot_driver', 0);
  }
  return createServiceControllerWithTemplates(options, loadLinuxServiceTemplates(), null, null, true);
}

function createServiceControllerWithTemplates(options, canonicalTemplates, installCheckpoint = null, matchesRunningProjection = null, botRules = false) {
  const firstInstall = installCheckpoint !== null;
  // Both read systemd 255 with typed conditions and sequenced journal records.
  const typedManager = firstInstall || botRules;
  const journalLimits = botRules ? LINUX_BOT_JOURNAL_LIMITS : JOURNAL_LIMITS;
  const operation = 'create_linux_service_driver';
  if (!exactKeys(options, ['native', 'session', 'locks', 'invoke', 'roles', 'configuration', 'clock', 'sleep', 'templates'])) {
    fail('SERVICE_INVALID', operation, 0);
  }
  const {
    native, session, locks, invoke, roles, configuration,
    clock, sleep, templates,
  } = options;
  if (typeof invoke !== 'function' ||
      (clock !== undefined && typeof clock !== 'function') ||
      (sleep !== undefined && typeof sleep !== 'function')) {
    fail('SERVICE_INVALID', operation, 0);
  }
  const nowMs = clock ?? (() => Date.now());
  const sleepMs = sleep ?? ((ms) => new Promise((resolve) => { setTimeout(resolve, ms); }));
  const suppliedTemplates = templates ?? canonicalTemplates;
  if (!exactKeys(suppliedTemplates, ['botUnit', 'daemonTemplate']) ||
      !Buffer.isBuffer(suppliedTemplates.botUnit) || suppliedTemplates.botUnit.length === 0 ||
      !Buffer.isBuffer(suppliedTemplates.daemonTemplate) || suppliedTemplates.daemonTemplate.length === 0) {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (!suppliedTemplates.botUnit.equals(canonicalTemplates.botUnit) ||
      !suppliedTemplates.daemonTemplate.equals(canonicalTemplates.daemonTemplate)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  // Native callers may retain and mutate their input buffers after service controller
  // construction.  Pin a private byte copy (and its source identity) so all
  // subsequent renders and fingerprints remain bound to construction-time
  // checked-in/template bytes.
  const unitTemplates = Object.freeze({
    botUnit: Buffer.from(suppliedTemplates.botUnit),
    daemonTemplate: Buffer.from(suppliedTemplates.daemonTemplate),
  });
  const systemd255SourceMatches = sha256hex(canonicalTemplates.daemonTemplate) ===
    (firstInstall ? FIRST_INSTALL_SYSTEMD_255_TEMPLATE_SHA256 : FIRST_INSTALL_SYSTEMD_255_ORIGINAL_SHA256);
  const templateSourceIdentity = sha256hex(Buffer.concat([
    unitTemplates.botUnit,
    unitTemplates.daemonTemplate,
  ]));
  if (session === null || typeof session !== 'object' || Array.isArray(session)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  for (const method of SESSION_METHODS) {
    if (typeof session[method] !== 'function') fail('SERVICE_INVALID', operation, 0);
  }
  const component = session.component;
  const serviceKey = session.serviceKey;
  const architecture = session.architecture;
  if (session.platform !== 'linux' ||
      (architecture !== 'x64' && architecture !== 'arm64')) {
    fail('SERVICE_INVALID', operation, 0);
  }
  try {
    validateServiceKey(serviceKey, component);
  } catch {
    fail('SERVICE_INVALID', operation, 0);
  }
  try {
    validateServiceRoles(roles, 'linux');
  } catch {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (!validateServiceControllerConfiguration(configuration, component)) {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (!exactKeys(locks, LOCK_KEYS) ||
      LOCK_KEYS.some((key) => locks[key] === null || typeof locks[key] !== 'object')) {
    fail('SERVICE_INVALID', operation, 0);
  }
  if (native === null || (typeof native !== 'object' && typeof native !== 'function')) {
    fail('SERVICE_INVALID', operation, 0);
  }
  const descriptors = Object.getOwnPropertyDescriptors(native);
  const captured = Object.create(null);
  for (const name of SERVICE_CONTROLLER_NATIVE) {
    const descriptor = descriptors[name];
    if (!descriptor || descriptor.get !== undefined || descriptor.set !== undefined ||
        !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function') {
      fail('SERVICE_INVALID', operation, 0);
    }
    captured[name] = descriptor.value;
  }
  const nativeCalls = Object.freeze(captured);
  const names = objectNames(component, serviceKey);
  const templateFingerprint = component === 'daemon'
    ? linuxDaemonTemplateFingerprint(unitTemplates.daemonTemplate)
    : null;
  const expectedOwner = roles[component].value;
  let calls;
  // Read-only mirror for the service controller's existing validation errors. Calls alone
  // owns accounting, including commands and independent close failures.
  let serviceControllerWrites = 0;
  // The raw startup epoch is retained only for the lifetime of this service controller.
  // The durable receipt intentionally stores fingerprints, not process
  // identity fields; keeping this context lets the final activation boundary
  // compare those fields without widening the shared receipt schema.
  let startupContext = null;
  // Only this controller can bind an original pre-start journal boundary to
  // the returned trial. Appending records advances availability, not that
  // proof preimage. A recreated controller cannot replace it with today's tail.
  let trialJournalContext = null;
  // A one-shot first-install host may inspect only the first failed predicate.
  // This is not a receipt, and must not re-query transient manager/process facts.
  let trialDiagnostic = null;
  function trialFailure(phase, check, op, ambiguous = false, reason = 'invocation-not-observed',
    code = 'SERVICE_TRIAL_NOT_OBSERVED') {
    if (firstInstall && trialDiagnostic === null && code === 'SERVICE_TRIAL_NOT_OBSERVED') {
      trialDiagnostic = `${phase}.${check}`;
    }
    fail(code, op, serviceControllerWrites, ambiguous, reason);
  }
  // Same-content replay is valid only for the exact physical object that
  // this transaction already observed. Bytes alone cannot distinguish a
  // deleted/recreated path, so retain the native identity/container/link
  // receipt for the lifetime of this service controller.
  const objectIdentityReceipts = new Map();
  const receiptActionBindings = new Map();
  let activeReceiptDiscriminator = null;
  // Action observations collect candidate identities separately from the
  // retained pre-action receipts.  They are promoted only after the exact
  // postcondition has been observed and immediately before its journal edge.
  const pendingActionReceipts = new Map();
  let removalTombstones = new Map();
  // Action records carry no schema extension. Keep their discriminator in
  // this live controller session so a recreated controller cannot attribute
  // an action head to the wrong native call.
  const actionDiscriminators = new Map();
  // Journal intent is not native entry or object ownership. Publication
  // replay additionally needs this controller's completed native result,
  // then an independent observation of that exact physical identity.
  const publicationAttempts = new Map();
  let activePublicationAttempt = null;
  // Initial absence is live, exact-target authority, never a durable ownership
  // receipt or a substitute for the full managed-unit observation.
  let initialInstallBaseline = null;
  // Only this controller's own stop makes a stopped bot an expected state.
  let stopIssued = false;
  // Set once systemd has loaded the trial unit that this controller published.
  let trialUnitLoaded = false;

  function assertTemplateSourceIdentity(op) {
    const current = sha256hex(Buffer.concat([
      unitTemplates.botUnit,
      unitTemplates.daemonTemplate,
    ]));
    if (current !== templateSourceIdentity) fail('SERVICE_INVALID', op, serviceControllerWrites);
  }

  function nativeCall(name, ...args) {
    try { return calls.invoke(name, ...args); }
    finally { serviceControllerWrites = calls.writes; }
  }

  function identityReceipt(snapshot) {
    if (!plain(snapshot) || snapshot.state === 'absent' || snapshot.state === 'parent-absent') return null;
    if (!validLinuxParentIdentity(snapshot.parentIdentity) ||
        !validLinuxContainerIdentity(snapshot.containerIdentity) ||
        !validLinuxFacts(snapshot.state, snapshot.facts)) return null;
    return canonicalJson({
      parentIdentity: snapshot.parentIdentity,
      containerIdentity: snapshot.containerIdentity,
      facts: snapshot.facts,
      target: snapshot.target,
    });
  }

  // A verified removal has an exact physical post-state even though the
  // object itself no longer carries an identity receipt.  Keep the tombstone
  // through the remainder of that operation so preflight can distinguish the
  // one object just removed from an unrelated disappearance or parent drift.
  function removalTombstone(snapshot) {
    return canonicalJson({
      objectKind: snapshot.objectKind,
      state: snapshot.state,
      parentIdentity: snapshot.parentIdentity,
      containerIdentity: snapshot.containerIdentity,
      bytes: snapshot.bytes,
      facts: snapshot.facts,
      target: snapshot.target,
    });
  }

  function requireIdentityReceipt(objectKind, snapshot, op) {
    const current = identityReceipt(snapshot);
    const recorded = objectIdentityReceipts.get(objectKind);
    const bound = receiptActionBindings.get(objectKind);
    if (current === null || recorded === undefined || current !== recorded ||
        (activeReceiptDiscriminator !== null && bound !== undefined &&
          bound !== activeReceiptDiscriminator)) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
    }
  }

  // A receipt may be learned from an explicit prepared/initial-install
  // baseline or the exact postcondition of an action owned by this controller. The native
  // post-write return value itself is never authority; promotion happens only
  // after the action's independent observation succeeds.
  function captureBaselineReceipt(objectKind, snapshot, discriminator = null) {
    if (linkAbsent(snapshot)) return;
    const receipt = identityReceipt(snapshot);
    if (receipt === null) return;
    if (!objectIdentityReceipts.has(objectKind)) {
      objectIdentityReceipts.set(objectKind, receipt);
      if (discriminator !== null) receiptActionBindings.set(objectKind, discriminator);
    }
  }

  function captureActionReceipt(objectKind, snapshot) {
    if (activeReceiptDiscriminator === null || linkAbsent(snapshot)) return;
    const receipt = identityReceipt(snapshot);
    if (publishedObjectKind(activeReceiptDiscriminator) === objectKind) {
      const attempt = publicationAttempts.get(journalState().latest.transactionFingerprint);
      if (!attempt?.nativeEntered || attempt.objectKind !== objectKind ||
          attempt.receipt === null || attempt.receipt !== receipt) {
        fail('SERVICE_MANUAL_CLEANUP', 'observe_linux_service_publication', serviceControllerWrites, true, 'recreated-resource');
      }
    }
    if (receipt !== null) pendingActionReceipts.set(objectKind, receipt);
  }

  function promoteActionReceipts(discriminator) {
    for (const [objectKind, receipt] of pendingActionReceipts) {
      objectIdentityReceipts.set(objectKind, receipt);
      receiptActionBindings.set(objectKind, discriminator);
    }
    pendingActionReceipts.clear();
  }

  function clearRemovalReceipt(discriminator) {
    const removed = discriminator.match(/:remove:([a-z-]+)$/)?.[1];
    if (removed !== undefined) {
      objectIdentityReceipts.delete(removed);
      receiptActionBindings.delete(removed);
    }
  }


  function objectReceiptsPresent(objects, objectKeys) {
    const kinds = {
      botUnit: 'bot-unit',
      template: 'daemon-template',
      dropinDirectory: 'daemon-dropin-directory',
      dropin: 'daemon-dropin',
      enablementLink: 'enablement-link',
      enablementDirectory: 'enablement-directory',
    };
    return objectKeys.every((key) => {
      const snapshot = objects[key];
      if (snapshot === undefined || linkAbsent(snapshot)) return true;
      const current = identityReceipt(snapshot);
      return current !== null && objectIdentityReceipts.get(kinds[key]) === current;
    });
  }

  // A mutating boundary may rely only on the complete set of physical
  // receipts retained by this controller.  Bytes and paths are deliberately
  // insufficient: a same-content delete/recreate must stop before the next
  // systemd/native mutation.  The sole absence exception is the install
  // admission boundary (and the prepared transaction admission that precedes
  // it); suppressed trial/final-restart states intentionally have no
  // enablement link, so that optional object is checked only when present.
  function assertCompleteResourceReceipts(componentForAssertion, operationName,
    { capture = false, objects = null, replayTarget = null, resolvedRemoval = null,
      removalTombstones: tombstones = removalTombstones } = {}) {
    if (componentForAssertion !== component) fail('SERVICE_INVALID', operationName, serviceControllerWrites);
    const { latest } = journalState();
    if (capture && !(latest.phase === 'prepared' && latest.substep === 'none')) {
      fail('SERVICE_PENDING', operationName, serviceControllerWrites);
    }
    const source = objects ?? {};
    const activeAction = latest.substep === 'action'
      ? actionDiscriminators.get(latest.transactionFingerprint)
      : undefined;
    const activeTarget = actionTarget(activeAction);
    const targetOwnsObject = (objectKind) => {
      if (objectKind === 'enablement-link') return activeTarget === 'link-remove' || activeTarget === 'link-publish';
      if (objectKind === 'daemon-template') return activeTarget === 'template';
      if (objectKind === 'daemon-dropin-directory') {
        return activeTarget === 'dropin-directory-publish' || activeTarget === 'dropin-directory-remove';
      }
      if (objectKind === 'daemon-dropin') return activeTarget === 'dropin-publish' || activeTarget === 'dropin-remove';
      if (objectKind === 'bot-unit') return activeTarget === 'bot-unit-publish' || activeTarget === 'bot-unit-remove';
      return false;
    };
    const kinds = component === 'bot'
      ? [['botUnit', 'bot-unit']]
      : [['template', 'daemon-template'], ['dropinDirectory', 'daemon-dropin-directory'],
        ['dropin', 'daemon-dropin']];
    const installAdmission = replayTarget === null && (latest.phase === 'prepared' ||
      (latest.phase === 'transition-marker-intent' && latest.substep === 'observed' &&
        latest.operation === 'install' && latest.transition.expectedBeforeResourceFingerprint === null) ||
      (initialInstallBaseline !== null && latest.phase === 'transition-marker-intent' &&
        latest.operation === 'install' && latest.old.disposition === 'absent' &&
        latest.transition.expectedBeforeResourceFingerprint === null));
    for (const [key, objectKind] of kinds) {
      const snapshot = source[key];
      if (snapshot === undefined || linkAbsent(snapshot)) {
        if (installAdmission) continue;
        const exactRemoval = resolvedRemoval !== null &&
          resolvedRemoval.objectKind === objectKind && snapshot !== undefined &&
          removalTombstone(snapshot) === resolvedRemoval.tombstone;
        const retainedRemoval = tombstones.get(objectKind);
        const exactRetainedRemoval = retainedRemoval !== undefined && snapshot !== undefined &&
          removalTombstone(snapshot) === retainedRemoval;
        const exactDirectoryPublishGap = replayTarget === 'dropin-directory-publish' &&
          objectKind === 'daemon-dropin' && snapshot !== undefined &&
          linkAbsent(snapshot) && !objectIdentityReceipts.has(objectKind);
        const exactTemplatePublishGap = replayTarget === 'template' && component === 'daemon' &&
          (objectKind === 'daemon-dropin-directory' || objectKind === 'daemon-dropin') &&
          snapshot !== undefined && linkAbsent(snapshot) && !objectIdentityReceipts.has(objectKind);
        if (exactRemoval || exactRetainedRemoval || exactDirectoryPublishGap || exactTemplatePublishGap) continue;
        if (targetOwnsObject(objectKind) && snapshot !== undefined &&
            objectIdentityReceipts.has(objectKind) && activeTarget?.endsWith('-remove')) continue;
        fail('SERVICE_MANUAL_CLEANUP', operationName, serviceControllerWrites, true, 'recreated-resource');
      }
      if (capture) captureBaselineReceipt(objectKind, snapshot);
      if (targetOwnsObject(objectKind) && objectIdentityReceipts.has(objectKind) &&
          identityReceipt(snapshot) !== objectIdentityReceipts.get(objectKind)) continue;
      requireIdentityReceipt(objectKind, snapshot, operationName);
    }
    for (const [key, objectKind] of [
      ['enablementDirectory', 'enablement-directory'],
      ['enablementLink', 'enablement-link'],
    ]) {
      const snapshot = source[key];
      if (snapshot === undefined || linkAbsent(snapshot)) continue;
      if (capture) captureBaselineReceipt(objectKind, snapshot);
      if (targetOwnsObject(objectKind) && objectIdentityReceipts.has(objectKind) &&
          identityReceipt(snapshot) !== objectIdentityReceipts.get(objectKind)) continue;
      requireIdentityReceipt(objectKind, snapshot, operationName);
    }
  }

  function requireLiveIdentityReceipts(op) {
    if (objectIdentityReceipts.size === 0) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
    }
  }

  function assertIntentionalAbsence(objectKind, phase, discriminator, op) {
    if (!objectIdentityReceipts.has(objectKind)) return;
    const latest = journalState().latest;
    const replay = latest.phase === phase && latest.substep === 'action' &&
      actionDiscriminators.get(latest.transactionFingerprint) === discriminator;
    if (!replay) fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
  }

  function runArgv(argv, op, stdoutBytes = LINUX_SERVICE_CONTROLLER_LIMITS.showBytes) {
    if (!Array.isArray(argv) || argv.length === 0 ||
        argv.some((element) => typeof element !== 'string' || element.length === 0 ||
          Buffer.byteLength(element, 'utf8') > LINUX_SERVICE_CONTROLLER_LIMITS.argvElementBytes ||
          (!ARGV_ELEMENT.test(element) && !/^--(?:after-)?cursor=[A-Za-z0-9_.:,;+/=-]+$/.test(element)))) {
      fail('SERVICE_INVALID', op, serviceControllerWrites);
    }
    const result = nativeCall('invoke_linux_service_command', Object.freeze([...argv]));
    if (!exactKeys(result, ['code', 'stdout', 'stderr', 'writes']) ||
        !Number.isSafeInteger(result.code) || result.code < 0 || result.code > 255 ||
        typeof result.stdout !== 'string' || typeof result.stderr !== 'string' ||
        !validWrites(result.writes) ||
        Buffer.byteLength(result.stdout, 'utf8') > stdoutBytes ||
        Buffer.byteLength(result.stderr, 'utf8') > LINUX_SERVICE_CONTROLLER_LIMITS.showBytes) {
      fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
    }
    return result;
  }

  function openScope(key, access, op) {
    const result = nativeCall('open_linux_service_scope', key, access);
    if (!exactKeys(result, ['handle', 'parentIdentity', 'writes']) ||
        result.handle === null || typeof result.handle !== 'object' || result.writes !== 0 ||
        !validLinuxParentIdentity(result.parentIdentity)) {
      fail('SERVICE_INVALID', 'open_linux_service_scope', serviceControllerWrites, true);
    }
    return result.handle;
  }

  function withScopeSpan(op, fn) {
    try { return calls.withScopeSpan(op, fn); }
    finally { serviceControllerWrites = calls.writes; }
  }

  function validateObjectSnapshot(snapshot, objectKind, op) {
    if (!exactKeys(snapshot, SNAPSHOT_KEYS) || snapshot.objectKind !== objectKind ||
        !OBJECT_STATES.has(snapshot.state) ||
        (snapshot.state === 'file' && !Buffer.isBuffer(snapshot.bytes)) ||
        (snapshot.state !== 'file' && snapshot.bytes !== null) ||
        (snapshot.state === 'symlink' && typeof snapshot.target !== 'string') ||
        !validLinuxParentIdentity(snapshot.parentIdentity) ||
        !validLinuxContainerIdentity(snapshot.containerIdentity) ||
        !validLinuxFacts(snapshot.state, snapshot.facts) ||
        (snapshot.state !== 'symlink' && snapshot.target !== null)) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    if (snapshot.state === 'symlink' && objectKind === 'enablement-link' &&
        snapshot.target !== names.linkTarget) {
      // A foreign enablement target is inbound-activation drift and is never
      // silently removed or adopted.
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
    }
  }

  function readObject(scope, objectKind, op) {
    const result = nativeCall('read_linux_service_object', scope, objectKind);
    if (!exactKeys(result, ['snapshot', 'writes']) || result.writes !== 0) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    validateObjectSnapshot(result.snapshot, objectKind, op);
    captureActionReceipt(objectKind, result.snapshot);
    if (activeReceiptDiscriminator !== null &&
        activeReceiptDiscriminator.match(/:remove:[a-z-]+$/) && linkAbsent(result.snapshot)) {
      removalTombstones.set(objectKind, removalTombstone(result.snapshot));
    }
    return result.snapshot;
  }

  function lockFor(objectKind) {
    return objectKind === 'daemon-template' || objectKind === 'enablement-directory'
      ? locks.sharedTemplate
      : locks.serviceKey;
  }

  function publishObject(scope, objectKind, bytes, expected, op, beforePublish = null) {
    const latest = journalState().latest;
    if (latest.substep !== 'action' ||
        publishedObjectKind(actionDiscriminators.get(latest.transactionFingerprint)) !== objectKind) {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    const attempt = { objectKind, nativeEntered: false, receipt: null };
    publicationAttempts.set(latest.transactionFingerprint, attempt);
    if (beforePublish !== null) beforePublish();
    let result;
    activePublicationAttempt = attempt;
    try {
      result = nativeCall(
        'publish_linux_service_object', scope, objectKind, bytes, expected, lockFor(objectKind),
      );
    } finally { activePublicationAttempt = null; }
    if (!exactKeys(result, ['snapshot', 'writes']) || result.writes < 1) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    validateObjectSnapshot(result.snapshot, objectKind, op);
    const receipt = identityReceipt(result.snapshot);
    if (!attempt.nativeEntered || receipt === null) fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    // Keep the native result only as a comparison bound. Promotion still
    // requires a separate postcondition read, including on a live retry.
    attempt.receipt = receipt;
    return result.snapshot;
  }

  function removeObject(scope, objectKind, expected, op) {
    // Removal is authorized only by the live receipt captured for this exact
    // physical object.  A same-content replacement at the same path is not a
    // replay of the current session and must never be deleted.
    requireIdentityReceipt(objectKind, expected, op);
    const result = nativeCall(
      'remove_linux_service_object', scope, objectKind, expected, lockFor(objectKind),
    );
    if (!exactKeys(result, ['snapshot', 'writes']) || result.writes < 1 ||
        (result.snapshot.state !== 'absent' && result.snapshot.state !== 'parent-absent')) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    return result.snapshot;
  }

  function showUnit(unitName, op) {
    if (firstInstall && unitName === names.unitName) return showInstallUnit(op);
    if (botRules && unitName === names.unitName) return showBotUnit(op);
    const result = runArgv(linuxServiceShowArgv(unitName), op);
    if (result.code !== 0 || result.writes !== 0) {
      fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
    }
    return parseShowOutput(result.stdout, op, serviceControllerWrites);
  }

  function managerDrift(op) {
    fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
  }

  // Two equal manager reads around one typed read of the same loaded unit.
  function readTypedManager(op, checkTime) {
    const read = (argv) => {
      const result = runArgv(argv, op);
      checkTime?.();
      if (result.code !== 0 || result.writes !== 0 || result.stderr !== '') {
        fail('SERVICE_IO_FAILED', op, serviceControllerWrites, serviceControllerWrites > 0);
      }
      return result.stdout;
    };
    const show = () => parseShowOutput(read(linuxFirstInstallShowArgv(names.unitName)),
      op, serviceControllerWrites, INSTALL_SHOW_PROPERTIES);
    const before = show();
    checkInstallProperties(read(linuxFirstInstallConditionsArgv(names.unitName)), before, op, serviceControllerWrites);
    const manager = show();
    if (!sameJson(stableInstallManager(before), stableInstallManager(manager)) ||
        manager.Id !== names.unitName || manager.LoadState !== 'loaded') managerDrift(op);
    return manager;
  }

  function neverStartedManager(manager) {
    return manager.UnitFileState === 'disabled' && manager.SubState === 'dead' &&
      manager.MainPID === '0' && manager.InvocationID === '' && manager.ExecMainStartTimestamp === '' &&
      manager.ExecMainStartTimestampMonotonic === '0' && manager.ControlGroup === '' &&
      manager.UID === '[not set]' && manager.ConditionResult === 'no' && manager.AssertResult === 'no' &&
      manager.ConditionTimestampMonotonic === '0' && manager.AssertTimestampMonotonic === '0';
  }

  function runningManager(manager) {
    return manager.ActiveState === 'active' && manager.SubState === 'running' &&
      INVOCATION_ID.test(manager.InvocationID) && !/^0+$/.test(manager.InvocationID) &&
      parseShowPid(manager.MainPID) > 0 && `uid:${manager.UID}` === expectedOwner &&
      manager.ControlGroup === names.controlGroup && parseExecTimestamp(manager.ExecMainStartTimestamp) !== null &&
      manager.ConditionResult === 'yes' && manager.AssertResult === 'yes' &&
      canonicalUint64(manager.ExecMainStartTimestampMonotonic) &&
      [manager.ConditionTimestampMonotonic, manager.AssertTimestampMonotonic].every((time) =>
        time !== '0' && BigInt(time) <= BigInt(manager.ExecMainStartTimestampMonotonic));
  }

  function assertNoServiceProcess(op) {
    const cgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
    if (cgroup !== null && (cgroupMemberFingerprint(cgroup) === null || cgroup.processCount !== 0)) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
    }
  }

  // The values of a unit that never ran and of one that stopped can look alike.
  // What this controller did decides which of them is acceptable.
  function showBotUnit(op) {
    let manager;
    try { manager = readTypedManager(op); } catch (error) {
      // A bot that ends between the two manager reads makes them differ. One more read
      // shows whether it has ended; for a running bot the difference stands.
      if (error?.code !== 'SERVICE_STALE' || trialJournalContext === null || stopIssued) throw error;
      manager = readTypedManager(op);
      if (manager.ActiveState === 'active') throw error;
    }
    const { latest } = journalState();
    const installing = latest.phase !== 'committed' && (latest.operation === 'install' || trialUnitLoaded);
    if (manager.User !== 'gjc-bot' || (installing && manager.NRestarts !== '0')) managerDrift(op);
    if (manager.ActiveState === 'active') {
      if ((installing && trialJournalContext === null) || !runningManager(manager)) managerDrift(op);
    } else if (stopIssued) {
      // The other values of a stopped bot are not measured, so they decide
      // nothing. stopAndQuiesce refuses `failed`.
      if (!['inactive', 'failed'].includes(manager.ActiveState) || manager.MainPID !== '0') managerDrift(op);
    } else {
      // The bot ended by itself during its trial, for example because of a wrong token.
      if (installing && trialJournalContext !== null && manager.Restart === 'no') {
        trialFailure('startup', 'process-absent', op, false, 'epoch-lost');
      }
      if (manager.ActiveState !== 'inactive' || trialJournalContext !== null || manager.Restart !== 'no' ||
          !TRIAL_UNIT_PUBLICATIONS.has(receiptActionBindings.get('bot-unit')) ||
          !neverStartedManager(manager)) managerDrift(op);
      assertNoServiceProcess(op);
    }
    return manager;
  }

  // While the stop runs, the unit may be between two states. Check only the
  // shape here; the read after the wait decides.
  function showStoppingBot(op) {
    const result = runArgv(linuxFirstInstallShowArgv(names.unitName), op);
    if (result.code !== 0 || result.writes !== 0) fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
    return parseShowOutput(result.stdout, op, serviceControllerWrites, INSTALL_SHOW_PROPERTIES);
  }

  // systemd may leave out properties of a unit that does not exist, so the
  // complete parser cannot read it. The bot has no template that keeps it loadable.
  function showAbsentBot(op) {
    const result = runArgv(linuxServiceAbsenceArgv(names.unitName), op);
    try { return parseLinuxServiceAbsenceResult(result); }
    catch (error) { fail(error.code, op, serviceControllerWrites, serviceControllerWrites > 0, undefined, error); }
  }

  function reloadObserved(phase, op) {
    if (botRules && phase === 'resource-removed') return showAbsentBot(op) !== null;
    return showUnit(names.unitName, op).NeedDaemonReload === 'no';
  }

  function observeAbsentBot(objects, op) {
    const manager = showAbsentBot(op);
    const bootId = nativeCall('read_boot_id');
    if (typeof bootId !== 'string' || !BOOT_ID.test(bootId)) {
      fail('SERVICE_IO_FAILED', 'read_boot_id', serviceControllerWrites, true);
    }
    const unlinked = linkAbsent(objects.enablementLink);
    const descriptor = observedDescriptor(objects);
    return freezeDeep({
      bootId, objects, manager,
      platformState: unlinked ? buildServicePlatformState('linux', 'absent') : null,
      platformPhase: unlinked ? 'absent' : null, driftReasons: unlinked ? [] : ['activation-drift'],
      resourceFingerprint: linuxServiceResourceFingerprint(descriptor), resourceDescriptor: descriptor,
    });
  }

  function showInstallUnit(op, checkTime) {
    const manager = readTypedManager(op, checkTime);
    const drift = () => managerDrift(op);
    if (manager.NRestarts !== '0' || manager.User !== 'gjc-daemon') drift();
    if (manager.ActiveState === 'inactive') {
      // Never a general interpretation of "no": only our initial template
      // or the exact suppressed instance, before even recording a start.
      if (initialInstallBaseline?.templateSha256 !== null || trialJournalContext !== null ||
          receiptActionBindings.get('daemon-template') !== 'transition-marker-intent:template' ||
          !neverStartedManager(manager)) drift();
      if (objectIdentityReceipts.has('daemon-dropin') &&
          (receiptActionBindings.get('daemon-dropin') !== 'transition-marker-intent:publish:daemon-dropin' ||
           manager.Restart !== 'no' || manager.DropInPaths !== names.dropinPath)) drift();
      assertNoServiceProcess(op);
    } else if (trialJournalContext === null || !runningManager(manager)) drift();
    return manager;
  }

  function daemonReload(op) {
    const result = runArgv([SYSTEMCTL, 'daemon-reload'], op);
    if (result.code !== 0) fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
  }

  function journalCursor(unitName, op) {
    assertNoPendingTail(op);
    const result = runArgv(
      [JOURNALCTL, '-u', unitName, '-b', '-n', '0', '--quiet', '--show-cursor'],
      op,
    );
    if (result.code !== 0 || result.writes !== 0) {
      fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
    }
    return parseJournalCursor(result.stdout, op, serviceControllerWrites);
  }

  function journalRecords(bootId, selectors, op) {
    const result = runArgv([
      JOURNALCTL, '--quiet', '--no-pager', '--output=json', `--output-fields=${JOURNAL_FIELDS}`,
      `--boot=${bootId.slice('linux:'.length).replaceAll('-', '')}`, `--unit=${names.unitName}`,
      ...selectors,
    ], op, journalLimits.bytes);
    if (result.code !== 0 || result.writes !== 0 || result.stderr !== '') {
      fail('SERVICE_IO_FAILED', op, serviceControllerWrites, serviceControllerWrites > 0);
    }
    return parseJournalRecords(result.stdout, op, serviceControllerWrites, typedManager, journalLimits);
  }

  function originalJournalRecord(bootId, cursor, op, errorCode = 'SERVICE_STALE') {
    if (cursor === '') return null;
    const records = journalRecords(bootId, [`--cursor=${cursor}`, '--lines=+1'], op);
    if (records.length !== 1 || records[0].__CURSOR !== cursor ||
        records[0]._BOOT_ID !== bootId.slice('linux:'.length).replaceAll('-', '') ||
        (records[0]._SYSTEMD_UNIT !== names.unitName && records[0].UNIT !== names.unitName)) {
      trialFailure('journal', 'cursor', op, false, 'epoch-lost', errorCode);
    }
    return records[0];
  }

  function assertTrialJournal(trial, op, errorCode = 'SERVICE_STALE', requireRecords = true) {
    const reject = (check) => trialFailure('journal', check, op, false, 'epoch-lost', errorCode);
    const context = trialJournalContext;
    if (context === null || context.trialFingerprint !== canonicalJsonHash(trial)) {
      trialFailure('journal', 'context', op, false, 'startup-receipt-invalidated', errorCode);
    }
    const boundary = originalJournalRecord(trial.bootId, trial.preStartCursor, op, errorCode);
    if (!sameJson(boundary, context.boundaryRecord)) {
      reject('boundary');
    }
    const records = journalRecords(trial.bootId, [
      `_SYSTEMD_UNIT=${names.unitName}`, `_SYSTEMD_INVOCATION_ID=${trial.invocationId}`, `_PID=${trial.mainPid}`,
      trial.preStartCursor === '' ? `--since=@${Math.floor(trial.boundaryMs / 1000)}`
        : `--after-cursor=${trial.preStartCursor}`,
      `--lines=+${journalLimits.records + 1}`,
    ], op);
    const boot = trial.bootId.slice('linux:'.length).replaceAll('-', '');
    let previous = boundary === null ? null : BigInt(boundary.__MONOTONIC_TIMESTAMP);
    const now = nowMs();
    if (!Number.isSafeInteger(now) || now < trial.boundaryMs) reject('clock');
    const earliest = BigInt(trial.boundaryMs) * 1000n;
    const latest = BigInt(now) * 1000n;
    if (requireRecords && records.length === 0) reject('empty');
    if (records.length < context.records.length) reject('truncated');
    for (const [index, record] of records.entries()) {
      const monotonic = BigInt(record.__MONOTONIC_TIMESTAMP);
      const realtime = BigInt(record.__REALTIME_TIMESTAMP);
      if (record._BOOT_ID !== boot || record._SYSTEMD_UNIT !== names.unitName ||
          record._SYSTEMD_INVOCATION_ID !== trial.invocationId || record._PID !== String(trial.mainPid) ||
          (record.UNIT !== undefined && record.UNIT !== names.unitName) ||
          (record.INVOCATION_ID !== undefined && record.INVOCATION_ID !== trial.invocationId)) reject('identity');
      if (record.__CURSOR === trial.preStartCursor) reject('replay');
      if (realtime < earliest || realtime > latest) reject('time');
      if (previous !== null && monotonic < previous) reject('order');
      if (index < context.records.length && !sameJson(record, context.records[index])) reject('prefix');
      previous = monotonic;
    }
    context.records = records;
    return records;
  }

  function journalState() {
    const journal = session.readJournal();
    const latest = journal.entries.at(-1);
    if (!latest) fail('SERVICE_PENDING', 'read_service_journal', serviceControllerWrites);
    return { journal, latest };
  }

  function assertNoPendingTail(op) {
    const journal = session.readJournal();
    if (!plain(journal) || !Array.isArray(journal.entries) ||
        !Object.hasOwn(journal, 'pending')) {
      fail('SERVICE_INVALID', 'read_service_journal', serviceControllerWrites, true);
    }
    if (journal.pending !== null) fail('SERVICE_PENDING', op, serviceControllerWrites);
  }

  function assertJournalTransition(previous, phase, substep, op) {
    const previousIndex = SERVICE_TRANSACTION_PHASES.indexOf(previous.phase);
    const nextIndex = SERVICE_TRANSACTION_PHASES.indexOf(phase);
    const lateStop = phase === 'stopping' && substep === 'intent' &&
      LATE_STOP_PHASES.has(previous.phase) &&
      (previous.substep === 'observed' ||
        (previous.phase === 'starting' && previous.substep === 'intent'));
    if (previousIndex < 0 || nextIndex < 0 || (nextIndex < previousIndex && !lateStop)) {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    if (previous.phase !== phase) return;
    if (phase === 'prepared') {
      if (substep !== 'none') fail('SERVICE_PENDING', op, serviceControllerWrites);
      return;
    }
    const order = { intent: 0, action: 1, observed: 2 };
    if (!Object.hasOwn(order, previous.substep) || !Object.hasOwn(order, substep)) {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    // Recovery intentionally re-enters an observed phase at intent. Repeated
    // action/observed records are also legal replay edges. Other backward
    // substep transitions are rejected before any native mutation.
    if (substep === previous.substep || (previous.substep === 'observed' && substep === 'intent')) return;
    if (order[substep] < order[previous.substep]) fail('SERVICE_PENDING', op, serviceControllerWrites);
  }

  function journalAppend(phase, substep, delayedStart = null) {
    const op = 'append_service_journal';
    const { journal, latest } = journalState();
    // The delayed observation must advance exactly this call's start action.
    // A matching pending tail is not a live observation and cannot be replayed.
    if (delayedStart !== null) delayedStart.checkHead(journal, latest);
    if (journal.pending !== null) {
      // A crash between the journal entry write and the head write completes
      // only by replaying the byte-identical record.
      if (journal.pending.phase !== phase || journal.pending.substep !== substep) {
        fail('SERVICE_PENDING', op, serviceControllerWrites);
      }
      const committed = journal.entries.at(-2);
      if (!committed) fail('SERVICE_PENDING', op, serviceControllerWrites);
      assertJournalTransition(committed, phase, substep, op);
      let replay;
      try {
        replay = buildServiceTransaction({
          ...committed,
          phase,
          substep,
          previousJournalFingerprint: committed.transactionFingerprint,
        });
      } catch {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      if (!sameJson(replay, journal.pending)) fail('SERVICE_PENDING', op, serviceControllerWrites);
      session.appendJournal(replay);
      return replay;
    }
    assertJournalTransition(latest, phase, substep, op);
    let record;
    try {
      record = buildServiceTransaction({
        ...latest,
        phase,
        substep,
        previousJournalFingerprint: latest.transactionFingerprint,
      });
    } catch {
      fail('SERVICE_INVALID', op, serviceControllerWrites);
    }
    delayedStart?.checkTime();
    session.appendJournal(record);
    return record;
  }

  // Every mutating OS call has its own durable edge.  The action record is
  // written before the call, then the exact post-state is read before the
  // observed record is committed. A live publication retry additionally
  // requires the native entry/result retained for that action; intent alone
  // cannot authorize adoption. Keeping this boundary at one-call granularity prevents a
  // grouped native mutation from becoming an unverifiable hybrid.
  function actionMutation(phase, op, mutate, observe, discriminator = `${phase}:${op}`) {
    let latest = journalState().latest;
    const replaying = latest.phase === phase && latest.substep === 'action';
    if (replaying && actionDiscriminators.get(latest.transactionFingerprint) !== discriminator) {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    const publicationKind = publishedObjectKind(discriminator);
    if (replaying && publicationKind !== null) {
      const attempt = publicationAttempts.get(latest.transactionFingerprint);
      if (!attempt?.nativeEntered || attempt.objectKind !== publicationKind ||
          attempt.receipt === null) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
      }
    }
    if (!(latest.phase === phase && (latest.substep === 'intent' || latest.substep === 'action'))) {
      journalAppend(phase, 'intent');
      latest = journalState().latest;
    }
    if (latest.substep === 'intent') {
      journalAppend(phase, 'action');
      latest = journalState().latest;
      actionDiscriminators.set(latest.transactionFingerprint, discriminator);
    }
    // A completed call may have been interrupted before its observation was
    // journaled.  Reconcile that exact state without issuing a second call.
    let observed = false;
    pendingActionReceipts.clear();
    if (replaying) {
      activeReceiptDiscriminator = discriminator;
      try {
        observed = observe();
      } finally {
        activeReceiptDiscriminator = null;
      }
    }
    if (replaying && observed) {
      promoteActionReceipts(discriminator);
      journalAppend(phase, 'observed');
      clearRemovalReceipt(discriminator);
      return false;
    }
    pendingActionReceipts.clear();
    mutate();
    activeReceiptDiscriminator = discriminator;
    try {
      observed = observe();
    } finally {
      activeReceiptDiscriminator = null;
    }
    if (!observed) fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    promoteActionReceipts(discriminator);
    journalAppend(phase, 'observed');
    clearRemovalReceipt(discriminator);
    return true;
  }

  function reconcilePendingAction(phase, op, observe, discriminator = `${phase}:${op}`) {
    const latest = journalState().latest;
    if (latest.phase === phase && latest.substep === 'action') {
      actionMutation(phase, op, () => {}, observe, discriminator);
      return true;
    }
    return false;
  }

  // Journal action records deliberately omit the discriminator.  It is kept
  // only in this controller, so inspect and validate the exact target before
  // opening a native scope.  A broad phase match is unsafe: a pending link
  // edge must never be replayed as a template, resource, or reload edge.
  function actionTarget(discriminator) {
    if (typeof discriminator !== 'string' || discriminator.length === 0) return null;
    if (discriminator.endsWith(':remove:enablement-link')) return 'link-remove';
    if (discriminator.endsWith(':publish:enablement-link')) return 'link-publish';
    if (discriminator.endsWith(':publish:daemon-dropin-directory')) return 'dropin-directory-publish';
    if (discriminator.endsWith(':remove:daemon-dropin-directory')) return 'dropin-directory-remove';
    if (discriminator.endsWith(':publish:daemon-dropin')) return 'dropin-publish';
    if (discriminator.endsWith(':remove:daemon-dropin')) return 'dropin-remove';
    if (discriminator.endsWith(':publish:bot-unit')) return 'bot-unit-publish';
    if (discriminator.endsWith(':remove:bot-unit')) return 'bot-unit-remove';
    if (discriminator.endsWith(':daemon-reload:arm')) return 'reload-arm';
    if (discriminator.endsWith(':daemon-reload:enable')) return 'reload-enable';
    if (discriminator.endsWith(':daemon-reload')) return 'reload';
    if (discriminator.endsWith(':template')) return 'template';
    return null;
  }

  function publishedObjectKind(discriminator) {
    switch (actionTarget(discriminator)) {
      case 'template': return 'daemon-template';
      case 'dropin-directory-publish': return 'daemon-dropin-directory';
      case 'dropin-publish': return 'daemon-dropin';
      case 'bot-unit-publish': return 'bot-unit';
      case 'link-publish': return 'enablement-link';
      default: return typeof discriminator === 'string' && discriminator.endsWith(':enablement-directory')
        ? 'enablement-directory' : null;
    }
  }

  function pendingAction(op, allowedTargets) {
    const { latest } = journalState();
    if (latest.substep !== 'action') return null;
    const discriminator = actionDiscriminators.get(latest.transactionFingerprint);
    if (typeof discriminator !== 'string' || discriminator.length === 0) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
    }
    const target = actionTarget(discriminator);
    if (target === null || !allowedTargets.has(target)) fail('SERVICE_PENDING', op, serviceControllerWrites);
    return Object.freeze({ discriminator, target });
  }

  // Resolve one and only one pending action before the operation's ordinary
  // resource/CAS helpers run.  The postcondition read is the authority for a
  // replay; the native return value is never adopted directly.
  function dispatchPendingAction(scopes, phase, op, pending, resolution = null) {
    if (pending === null) return null;
    const { discriminator, target } = pending;
    const observeObject = (scope, objectKind, predicate) => actionMutation(
      phase, op, () => {}, () => {
        const snapshot = readObject(scope, objectKind, op);
        const observed = predicate(snapshot);
        if (observed && resolution !== null && target.endsWith('-remove')) {
          resolution.value = Object.freeze({
            objectKind,
            tombstone: removalTombstone(snapshot),
          });
        }
        return observed;
      }, discriminator,
    );
    switch (target) {
      case 'link-remove':
        observeObject(scopes.instanceScope, 'enablement-link', (snapshot) => linkAbsent(snapshot));
        break;
      case 'link-publish':
        observeObject(scopes.instanceScope, 'enablement-link', (snapshot) =>
          snapshot.state === 'symlink' && snapshot.target === names.linkTarget);
        break;
      case 'template':
        observeObject(scopes.sharedScope, 'daemon-template', (snapshot) =>
          snapshot.state === 'file' && snapshot.bytes.equals(unitTemplates.daemonTemplate));
        break;
      case 'dropin-directory-publish':
        observeObject(scopes.instanceScope, 'daemon-dropin-directory', (snapshot) =>
          snapshot.state === 'directory');
        break;
      case 'dropin-directory-remove':
        observeObject(scopes.instanceScope, 'daemon-dropin-directory', (snapshot) =>
          linkAbsent(snapshot));
        break;
      case 'dropin-publish':
      case 'bot-unit-publish':
        // The exact bytes are checked again by the fixed helper after this
        // edge is resolved; this read only establishes the action post-state.
        observeObject(scopes.instanceScope,
          target === 'dropin-publish' ? 'daemon-dropin' : 'bot-unit',
          (snapshot) => snapshot.state === 'file');
        break;
      case 'dropin-remove':
      case 'bot-unit-remove':
        observeObject(scopes.instanceScope,
          target === 'dropin-remove' ? 'daemon-dropin' : 'bot-unit',
          (snapshot) => linkAbsent(snapshot));
        break;
      case 'reload':
      case 'reload-arm':
      case 'reload-enable':
        actionMutation(phase, op, () => {}, () => reloadObserved(phase, op), discriminator);
        break;
      default:
        fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    return target;
  }


  function assertHead(op, allowed, discriminatorMatcher = null) {
    const { journal, latest } = journalState();
    if (journal.pending !== null) fail('SERVICE_PENDING', op, serviceControllerWrites);
    const ok = allowed.some((entry) => entry.phase === latest.phase &&
      (entry.substep === undefined || entry.substep === latest.substep));
    if (!ok) fail('SERVICE_PENDING', op, serviceControllerWrites);
    if (latest.substep === 'action') {
      // Journal records intentionally carry no operation discriminator.  A
      // fresh controller therefore cannot safely replay an action edge: it
      // must refuse before snapshot/probe/scope/native reads.  The live
      // controller's discriminator is the only authority for this boundary.
      const discriminator = actionDiscriminators.get(latest.transactionFingerprint);
      if (typeof discriminator !== 'string' || discriminator.length === 0) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
      }
      if (discriminatorMatcher !== null && !discriminatorMatcher(discriminator)) {
        fail('SERVICE_PENDING', op, serviceControllerWrites);
      }
    }
    return latest;
  }

  function assertActionReplayGate(op) {
    const { journal, latest } = journalState();
    if (journal.pending !== null) fail('SERVICE_PENDING', op, serviceControllerWrites);
    if (latest.substep !== 'action') return latest;
    const discriminator = actionDiscriminators.get(latest.transactionFingerprint);
    if (typeof discriminator !== 'string' || discriminator.length === 0) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
    }
    return latest;
  }

  function withScopes(access, op, fn) {
    assertNoPendingTail(op);
    return withScopeSpan(op, () => {
      const instanceScope = openScope(serviceKey, access, op);
      const sharedScope = openScope(null, access, op);
      return fn({ instanceScope, sharedScope });
    });
  }

  function readAllObjects(scopes, op, capture = false) {
    const objects = {
      botUnit: null,
      template: null,
      dropinDirectory: null,
      dropin: null,
      enablementLink: null,
      enablementDirectory: null,
    };
    if (component === 'bot') {
      objects.botUnit = readObject(scopes.instanceScope, 'bot-unit', op);
    } else {
      objects.template = readObject(scopes.sharedScope, 'daemon-template', op);
      objects.dropinDirectory = readObject(scopes.instanceScope, 'daemon-dropin-directory', op);
      objects.dropin = readObject(scopes.instanceScope, 'daemon-dropin', op);
    }
    objects.enablementLink = readObject(scopes.instanceScope, 'enablement-link', op);
    objects.enablementDirectory = readObject(scopes.sharedScope, 'enablement-directory', op);
    if (capture) {
      captureBaselineReceipt('bot-unit', objects.botUnit);
      captureBaselineReceipt('daemon-template', objects.template);
      captureBaselineReceipt('daemon-dropin-directory', objects.dropinDirectory);
      captureBaselineReceipt('daemon-dropin', objects.dropin);
      captureBaselineReceipt('enablement-link', objects.enablementLink);
      captureBaselineReceipt('enablement-directory', objects.enablementDirectory);
    }
    return objects;
  }

  function observedDescriptor(objects) {
    const link = objects.enablementLink?.state === 'symlink' &&
      objects.enablementLink.target === names.linkTarget ? 'owned' : 'absent';
    return {
      kind: 'linux-service-resource/v1',
      component,
      serviceKey,
      botUnitSha256: objects.botUnit?.state === 'file' ? sha256hex(objects.botUnit.bytes) : null,
      templateSha256: objects.template?.state === 'file' ? sha256hex(objects.template.bytes) : null,
      dropinSha256: objects.dropin?.state === 'file' ? sha256hex(objects.dropin.bytes) : null,
      enablementLink: link,
    };
  }

  // Resolve the resource authority from the durable transaction, not from a
  // caller-supplied hash.  Callers may only confirm the already-resolved
  // state; they can never steer stop/remove/final/recovery onto another
  // fingerprint.  `phase` names the linearization boundary being checked.
  function transactionResourcePredicate(transaction, phase, observedFingerprint,
    callerExpectedFingerprint = undefined, derivedExpectedFingerprint = undefined) {
    if (!plain(transaction) || !plain(transaction.transition)) return false;
    const transition = transaction.transition;
    const declared = [
      transition.platformResourceFingerprint,
      transition.expectedBeforeResourceFingerprint,
      transition.expectedAfterResourceFingerprint,
    ];
    if (declared.some((value) => value !== null && !isHex64(value))) return false;
    const absent = transition.expectedBeforeResourceFingerprint === null;
    let allowed;
    switch (phase) {
      case 'transition-marker-intent':
        allowed = absent ? [null] : [transition.expectedBeforeResourceFingerprint];
        break;
      case 'resource-published':
      case 'trial':
      case 'stopping':
        allowed = [transition.platformResourceFingerprint];
        break;
      case 'resource-removed':
        allowed = [transition.platformResourceFingerprint, transition.expectedBeforeResourceFingerprint,
          transition.expectedAfterResourceFingerprint];
        break;
      case 'final':
      case 'activation-observed':
      case 'recovery':
        allowed = [transition.expectedAfterResourceFingerprint, transition.expectedBeforeResourceFingerprint,
          transition.platformResourceFingerprint];
        break;
      default:
        return false;
    }
    if (callerExpectedFingerprint !== undefined && callerExpectedFingerprint !== null &&
        callerExpectedFingerprint !== observedFingerprint) return false;
    if (derivedExpectedFingerprint !== undefined) allowed.push(derivedExpectedFingerprint);
    return allowed.includes(observedFingerprint);
  }

  function expectedDescriptor(bytes, enablementLink) {
    return {
      kind: 'linux-service-resource/v1',
      component,
      serviceKey,
      botUnitSha256: component === 'bot' ? sha256hex(bytes.unit) : null,
      templateSha256: component === 'daemon' ? sha256hex(bytes.template) : null,
      dropinSha256: component === 'daemon' ? sha256hex(bytes.dropin) : null,
      enablementLink,
    };
  }

  function systemd255ProfileFor(objects, op) {
    const template = objects.template;
    if (component !== 'daemon') return botRules;
    const retainedReferences = serviceKey === FIRST_INSTALL_KEY ? session.readReferences() : null;
    const retainedArtifacts = retainedReferences?.value?.current?.artifacts;
    const expectsTemplate = retainedReferences?.present === true &&
      Array.isArray(retainedArtifacts) && retainedArtifacts.some((artifact) =>
        artifact?.artifactKind === 'shared-template' && artifact.artifactFingerprint !== FIRST_INSTALL_SYSTEMD_255_ORIGINAL_SHA256);
    if (!firstInstall && !expectsTemplate) {
      if (template?.state !== 'file' || template.facts.sha256 === FIRST_INSTALL_SYSTEMD_255_ORIGINAL_SHA256) return false;
      if (serviceKey !== FIRST_INSTALL_KEY && unitDirective(template.bytes, 'PrivateNetwork') === null &&
          unitDirective(template.bytes, 'JoinsNamespaceOf') === null) return false;
    }
    // The manager cannot select this profile. Its subject is the one fixed
    // template variant, exact native bytes and fixed deployment scope.
    if (serviceKey !== FIRST_INSTALL_KEY || architecture !== 'x64' ||
        !systemd255SourceMatches || !sameJson(configuration, FIRST_INSTALL_CONFIGURATION) ||
        template?.state !== 'file' || template.facts.sha256 !== FIRST_INSTALL_SYSTEMD_255_TEMPLATE_SHA256 ||
        !template.bytes.equals(firstInstall ? unitTemplates.daemonTemplate : firstInstallTemplates(unitTemplates).daemonTemplate) ||
        template.facts.size !== template.bytes.length || objects.dropin?.state !== 'file') {
      fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'template-drift');
    }
    const marker = parseReleaseFingerprint(objects, component);
    const launch = managerExecArgv(unitDirective(objects.dropin.bytes, 'ExecStart'));
    const restart = unitDirective(objects.dropin.bytes, 'Restart');
    if (marker === null || launch === null || launch.length !== 2 ||
        launch[0] !== configuration.runtimePath || !absoluteUnitPath(launch[1]) ||
        !RESTART_POLICIES.has(restart) || !objects.dropin.bytes.equals(renderLinuxDaemonDropin({
          configuration, entrypointPath: launch[1], releaseFingerprint: marker, restart,
        }))) {
      fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'resource-drift');
    }
    const descriptor = observedDescriptor(objects);
    const resourceFingerprint = linuxServiceResourceFingerprint(descriptor);
    const journal = session.readJournal();
    const latest = journal.entries.at(-1);
    try { validateServiceTransaction(latest); }
    catch { fail('SERVICE_PENDING', op, serviceControllerWrites); }
    if (journal.pending !== null || latest.operation !== 'install' || latest.serviceGeneration !== 1 ||
        latest.platform !== 'linux' || latest.architecture !== 'x64' || latest.component !== component ||
        latest.serviceKey !== serviceKey || latest.old.disposition !== 'absent' ||
        latest.candidate.applicationManifestFingerprint !== marker) {
      fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'resource-drift');
    }
    if (firstInstall && latest.phase !== 'committed') {
      // Before commit, only the private fixed-install service controller and its exact
      // transaction CAS may bind the measured generation. Default/status
      // service controllers never infer that authority from bytes or a manager report.
      const trial = restart === 'no' && descriptor.enablementLink === 'absent' &&
        resourceFingerprint === latest.transition.platformResourceFingerprint;
      const final = restart === 'on-failure' &&
        linuxServiceResourceFingerprint({ ...descriptor, enablementLink: 'owned' }) ===
          latest.transition.expectedAfterResourceFingerprint;
      if (!trial && !final) fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'resource-drift');
      if (descriptor.enablementLink === 'owned') requireIdentityReceipt('enablement-link', objects.enablementLink, op);
      return true;
    }
    if (latest.phase !== 'committed' || latest.substep !== 'observed' ||
        typeof session.readResourceProof !== 'function') fail('SERVICE_PENDING', op, serviceControllerWrites);
    const current = session.readResourceProof('current');
    const references = retainedReferences;
    if (current?.present !== true || references?.present !== true) fail('SERVICE_PENDING', op, serviceControllerWrites);
    const resource = current.value;
    const reference = references.value;
    try {
      validateServiceResourceProof(resource);
      validateServiceReferenceRecord(reference);
    } catch { fail('SERVICE_PENDING', op, serviceControllerWrites); }
    const slot = reference.current;
    const shared = slot?.artifacts.find((artifact) => artifact.artifactKind === 'shared-template');
    const application = slot?.artifacts.find((artifact) => artifact.artifactKind === 'application');
    if (resource.platform !== 'linux' || resource.architecture !== 'x64' || resource.component !== component ||
        resource.serviceKey !== serviceKey || resource.operation !== 'install' || resource.serviceGeneration !== 1 ||
        resource.transactionId !== latest.transactionId || resource.transactionNonce !== latest.transactionNonce ||
        resource.resourceProof !== latest.final.resourceProof ||
        resource.applicationManifestFingerprint !== marker ||
        resource.configurationFingerprint !== serviceConfigurationFingerprint(configuration, { component, platform: 'linux' }) ||
        resource.rolesFingerprint !== serviceRolesFingerprint(roles, 'linux') ||
        resource.platformState.phase !== 'final' || resource.platformResourceFingerprint !== resourceFingerprint ||
        latest.transition.expectedAfterResourceFingerprint !== resourceFingerprint ||
        reference.platform !== resource.platform || reference.architecture !== resource.architecture ||
        reference.component !== component || reference.serviceKey !== serviceKey ||
        reference.serviceGeneration !== resource.serviceGeneration || slot?.serviceGeneration !== resource.serviceGeneration ||
        slot.transactionId !== resource.transactionId || slot.transactionNonce !== resource.transactionNonce ||
        application?.manifestFingerprint !== resource.applicationManifestFingerprint ||
        shared?.artifactFingerprint !== template.facts.sha256 ||
        descriptor.enablementLink !== 'owned' || restart !== 'on-failure') {
      fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'resource-drift');
    }
    return true;
  }

  function effectivePolicyFor(objects, op) {
    return effectiveUnitPolicy(names, objects, configuration, expectedOwner, systemd255ProfileFor(objects, op));
  }

  function isAbsentResourceDescriptor(descriptor) {
    const templateAbsent = descriptor.templateSha256 === null ||
      (initialInstallBaseline !== null && component === 'daemon' &&
        initialInstallBaseline.templateSha256 === descriptor.templateSha256);
    return descriptor.botUnitSha256 === null && templateAbsent &&
      descriptor.dropinSha256 === null && descriptor.enablementLink === 'absent';
  }

  function allDeclaredObjectsAbsent(objects) {
    const keys = component === 'bot'
      ? ['botUnit', 'enablementLink']
      : ['dropinDirectory', 'dropin', 'enablementLink'];
    return keys.every((key) => objects[key] === null || linkAbsent(objects[key]));
  }

  function initialObjectsFingerprint(objects) {
    return canonicalJsonHash(Object.fromEntries(Object.entries(objects).map(([key, value]) => [
      key, value === null ? null : { ...value, bytes: value.bytes === null ? null : value.bytes.toString('hex') },
    ])));
  }

  function trustedInitialSiblings(op) {
    if (typeof session.readSiblingReferences !== 'function') fail('SERVICE_INVALID', op, serviceControllerWrites);
    const siblings = validateSiblings(session.readSiblingReferences(), op);
    return siblings.map(({ serviceKey }) => ({ serviceKey }));
  }

  function readInitialOverrideAbsence(scopes, op) {
    const targets = component === 'bot'
      ? [[scopes.instanceScope, 'bot-dropin-directory']]
      : [[scopes.instanceScope, 'daemon-instance-unit'],
        [scopes.sharedScope, 'daemon-template-dropin-directory']];
    const snapshots = [];
    for (const [scope, objectKind] of targets) {
      let snapshot;
      try { snapshot = readObject(scope, objectKind, op); }
      catch (error) {
        if (!['ServiceLinuxError', 'ServiceStoreError'].includes(error?.name) || error.code === 'SERVICE_ABORTED') throw error;
        fail('SERVICE_PENDING', op, serviceControllerWrites, serviceControllerWrites > 0 || error.ambiguous === true, undefined, error);
      }
      if (snapshot.state !== 'absent' || snapshot.containerIdentity !== null) {
        fail('SERVICE_PENDING', op, serviceControllerWrites, serviceControllerWrites > 0);
      }
      snapshots.push(snapshot);
    }
    return snapshots;
  }

  function assertInitialObjects(objects, siblings, op) {
    const directory = objects.dropinDirectory;
    const ownedDirectory = component === 'daemon' && directory.state === 'directory' &&
      receiptActionBindings.get('daemon-dropin-directory') === 'transition-marker-intent:publish:daemon-dropin-directory';
    const primary = component === 'bot' ? objects.botUnit : objects.dropin;
    if (!linkAbsent(primary) || !linkAbsent(objects.enablementLink) ||
        (component === 'daemon' && !linkAbsent(directory) && !ownedDirectory) ||
        (!linkAbsent(objects.enablementDirectory) && objects.enablementDirectory.state !== 'directory')) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'recreated-resource');
    }
    if (component !== 'daemon') return;
    if (ownedDirectory) requireIdentityReceipt('daemon-dropin-directory', directory, op);
    const template = objects.template;
    if (linkAbsent(template)) {
      if (siblings.length !== 0) fail('SERVICE_STALE', op, serviceControllerWrites, false, 'template-drift');
      return;
    }
    const ownTemplate = receiptActionBindings.get('daemon-template') === 'transition-marker-intent:template';
    if ((siblings.length === 0 && !ownTemplate) || template.state !== 'file' ||
        !template.bytes.equals(unitTemplates.daemonTemplate)) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'template-drift');
    }
    if (ownTemplate) requireIdentityReceipt('daemon-template', template, op);
  }

  function showInitialManager(objects, op) {
    const templatePresent = component === 'daemon' && objects.template.state === 'file';
    const ownNewTemplate = templatePresent && initialInstallBaseline?.templateSha256 === null &&
      receiptActionBindings.get('daemon-template') === 'transition-marker-intent:template';
    if (!templatePresent || ownNewTemplate) {
      // A just-published template may still have systemd's not-found view.
      // Never ask that view for service properties such as ExecStart. Only
      // our own exact template action may instead resolve to the complete
      // loaded sentinel proof below; malformed/partial results never do.
      let manager;
      let loadedTemplate = false;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const result = runArgv(linuxServiceAbsenceArgv(names.unitName), op);
        try { manager = parseLinuxServiceAbsenceResult(result); }
        catch (error) {
          if (ownNewTemplate && error.code === 'SERVICE_PENDING') {
            loadedTemplate = true;
            break;
          }
          fail(error.code, op, serviceControllerWrites, serviceControllerWrites > 0, undefined, error);
        }
      }
      if (!loadedTemplate) return manager;
    }
    if (component === 'daemon' && objects.template.state === 'file') {
      // A trusted sibling's template makes an otherwise absent instance
      // loadable. Require a complete manager result, the exact sentinel and
      // no per-instance policy/activation; this is not a managed-unit proof.
      let previous = null;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const manager = showUnit(names.unitName, op);
        if (manager.LoadState !== 'loaded' || manager.UnitFileState !== 'disabled' ||
            manager.ActiveState !== 'inactive' || manager.SubState !== 'dead' || manager.MainPID !== '0' ||
            manager.InvocationID !== '' || manager.ExecMainStartTimestamp !== '' ||
            manager.FragmentPath !== names.fragmentPath || manager.DropInPaths !== '' ||
            !sameJson(managerExecArgv(manager.ExecStart), ['/usr/bin/false']) ||
            manager.Restart !== 'on-failure' || manager.NeedDaemonReload !== 'no' ||
            (!firstInstall && (manager.Conditions !== '' || manager.Asserts !== '' ||
              manager.ConditionResult !== 'yes' || manager.AssertResult !== 'yes')) ||
            manager.RefuseManualStart !== 'no' || manager.TriggeredBy !== '' ||
            manager.WantedBy !== '' || manager.RequiredBy !== '' ||
            (previous !== null && !sameJson(firstInstall ? stableInstallManager(previous) : { ...previous },
              firstInstall ? stableInstallManager(manager) : { ...manager }))) {
          fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
        }
        if (firstInstall) {
          // No per-instance WorkingDirectory yet, hence no implicit -.mount.
          const policy = effectiveUnitPolicy(names, objects, configuration, expectedOwner, true);
          const sentinel = { ...policy, Environment: [], WorkingDirectory: '', DropInPaths: [],
            After: policy.After.filter((unit) => unit !== '-.mount') };
          if (!ownNewTemplate || loadedPolicyMismatch(manager, sentinel, true, true)) {
            fail('SERVICE_STALE', op, serviceControllerWrites, false, 'template-drift');
          }
        }
        previous = manager;
      }
      return previous;
    }
  }

  function observeInitialInstall(scopes, op) {
    // A cached not-found view cannot rule out a dedicated bot drop-in,
    // daemon instance unit or shared template drop-in directory. Require
    // native read-only, exact-name ENOENT evidence before ordinary/shared reads.
    const overrideBefore = readInitialOverrideAbsence(scopes, op);
    const siblings = component === 'daemon' ? trustedInitialSiblings(op) : [];
    const siblingBefore = snapshotSiblings(siblings, op);
    for (const [key, sibling] of siblingBefore) {
      const siblingNames = objectNames('daemon', key);
      if (sibling.dropinSha256 === null || sibling.manager.LoadState !== 'loaded' ||
          sibling.manager.FragmentPath !== siblingNames.fragmentPath ||
          sibling.manager.DropInPaths !== siblingNames.dropinPath) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'sibling-drift');
      }
    }
    const before = readAllObjects(scopes, op);
    assertInitialObjects(before, siblings, op);
    const fingerprint = initialObjectsFingerprint(before);
    const manager = showInitialManager(before, op);
    const objects = readAllObjects(scopes, op);
    const overrideAfter = readInitialOverrideAbsence(scopes, op);
    if (!sameJson(overrideBefore, overrideAfter) ||
        (initialInstallBaseline !== null &&
          initialInstallBaseline.overrideFingerprint !== canonicalJsonHash(overrideAfter))) {
      fail('SERVICE_PENDING', op, serviceControllerWrites, serviceControllerWrites > 0);
    }
    assertInitialObjects(objects, siblings, op);
    if (fingerprint !== initialObjectsFingerprint(objects) ||
        (initialInstallBaseline !== null && !sameJson(initialInstallBaseline.siblings, siblings))) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
    }
    if (initialInstallBaseline !== null) {
      for (const [key, snapshot] of Object.entries(objects)) {
        if (initialObjectsFingerprint({ [key]: snapshot }) === initialInstallBaseline.objects[key]) continue;
        if (key === 'dropin' && snapshot.state === 'absent' &&
            receiptActionBindings.get('daemon-dropin-directory') === 'transition-marker-intent:publish:daemon-dropin-directory' &&
            sameJson(snapshot.parentIdentity, objects.dropinDirectory.parentIdentity) &&
            sameJson(snapshot.containerIdentity, objects.dropinDirectory.facts)) {
          requireIdentityReceipt('daemon-dropin-directory', objects.dropinDirectory, op);
          continue;
        }
        const bound = snapshot === null ? null : receiptActionBindings.get(snapshot.objectKind);
        if ((key !== 'template' || bound !== 'transition-marker-intent:template') &&
            (key !== 'dropinDirectory' || bound !== 'transition-marker-intent:publish:daemon-dropin-directory')) {
          fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
        }
        requireIdentityReceipt(snapshot.objectKind, snapshot, op);
      }
    }
    const siblingAfter = snapshotSiblings(siblings, op);
    assertSiblingsUnchanged(siblingBefore, siblingAfter, op);
    if (initialInstallBaseline !== null) {
      assertSiblingsUnchanged(initialInstallBaseline.siblingSnapshot, siblingAfter, op);
    }
    const bootId = nativeCall('read_boot_id');
    if (typeof bootId !== 'string' || !BOOT_ID.test(bootId)) {
      fail('SERVICE_IO_FAILED', 'read_boot_id', serviceControllerWrites, true);
    }
    if (initialInstallBaseline === null) {
      initialInstallBaseline = {
        objects: Object.fromEntries(Object.entries(objects).map(([key, value]) =>
          [key, initialObjectsFingerprint({ [key]: value })])),
        overrideFingerprint: canonicalJsonHash(overrideAfter),
        siblings, siblingSnapshot: siblingAfter,
        templateSha256: objects.template?.state === 'file' ? sha256hex(objects.template.bytes) : null,
      };
      for (const snapshot of Object.values(objects)) {
        if (snapshot !== null) captureBaselineReceipt(snapshot.objectKind, snapshot);
      }
    }
    const descriptor = observedDescriptor(objects);
    return freezeDeep({
      bootId, objects, manager, platformState: buildServicePlatformState('linux', 'absent'),
      platformPhase: 'absent', driftReasons: [],
      resourceFingerprint: linuxServiceResourceFingerprint(descriptor), resourceDescriptor: descriptor,
    });
  }

  function assertTransactionPreState(transaction, phase, release, expectedCurrentSha256,
    objects, op, replayTarget = null) {
    const descriptor = observedDescriptor(objects);
    const marker = parseReleaseFingerprint(objects, component);
    const transition = transaction.transition;
    if (replayTarget === 'link-remove') {
      // The link edge is independently replayed before the primary resource
      // replacement.  Its exact intermediate CAS is the old primary bytes
      // and marker with only the owned enablement link absent.
      const currentBytes = component === 'bot' ? objects.botUnit?.bytes : objects.dropin?.bytes;
      const oldDescriptor = { ...descriptor, enablementLink: 'owned' };
      if (transition.expectedBeforeResourceFingerprint === null ||
          expectedCurrentSha256 === null ||
          !Buffer.isBuffer(currentBytes) || sha256hex(currentBytes) !== expectedCurrentSha256 ||
          marker !== transaction.old.applicationManifestFingerprint ||
          linuxServiceResourceFingerprint(oldDescriptor) !==
            transition.expectedBeforeResourceFingerprint) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      return;
    }
    if (replayTarget === 'dropin-directory-publish') {
      // Directory creation precedes the drop-in publish on install.  A crash
      // at this edge is valid only with the invariant template and exact
      // directory present, the primary drop-in still absent, and no link.
      if (component !== 'daemon' || transition.expectedBeforeResourceFingerprint !== null ||
          descriptor.templateSha256 !== templateFingerprint || descriptor.dropinSha256 !== null ||
          descriptor.enablementLink !== 'absent' || expectedCurrentSha256 !== null ||
          objects.dropinDirectory?.state !== 'directory') {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      return;
    }
    // A replayed primary replacement has already crossed the old-byte CAS.
    // Re-evaluate the fresh descriptor against the journal's platform target,
    // not the stale caller hash that authorized the pre-replacement bytes.
    if (replayTarget === 'bot-unit-publish' || replayTarget === 'dropin-publish' ||
        replayTarget === 'reload' || replayTarget === 'reload-arm') {
      const fingerprint = linuxServiceResourceFingerprint(descriptor);
      if (!transactionResourcePredicate(transaction, 'resource-published', fingerprint, undefined) ||
          marker !== release.applicationManifestFingerprint) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      return;
    }
    if (replayTarget === 'template') {
      // A template publish is only replayable at install admission.  An
      // absent template during an update would imply a hybrid shared/object
      // graph and remains a manual cleanup condition.
      if (component !== 'daemon' || transition.expectedBeforeResourceFingerprint !== null ||
          descriptor.templateSha256 !== templateFingerprint || descriptor.dropinSha256 !== null ||
          descriptor.enablementLink !== 'absent' || expectedCurrentSha256 !== null) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      return;
    }
    // After a stop the resource is still the old one, exactly as before the first publication.
    if (phase === 'transition-marker-intent' || transaction.phase === 'quiescent') {
      const observed = isAbsentResourceDescriptor(descriptor) ? null :
        linuxServiceResourceFingerprint(descriptor);
      if (!transactionResourcePredicate(transaction, 'transition-marker-intent', observed, undefined)) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false,
          observed === null ? 'absent-expected' : 'resource-drift');
      }
      if (transition.expectedBeforeResourceFingerprint === null) {
        // Only an install-declared absence may use a null CAS.  A caller hash
        // is not authority for changing that transaction-bound pre-state.
        if (!isAbsentResourceDescriptor(descriptor) || !allDeclaredObjectsAbsent(objects) ||
            expectedCurrentSha256 !== null) {
          fail('SERVICE_STALE', op, serviceControllerWrites, false, 'absent-expected');
        }
      } else {
        if (linuxServiceResourceFingerprint(descriptor) !== transition.expectedBeforeResourceFingerprint ||
            marker !== transaction.old.applicationManifestFingerprint ||
            expectedCurrentSha256 === null) {
          fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
        }
      }
    } else if (phase === 'resource-published') {
      if (!transactionResourcePredicate(transaction, phase,
        linuxServiceResourceFingerprint(descriptor), undefined)) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      if (marker !== release.applicationManifestFingerprint || expectedCurrentSha256 !== null) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
    }
    const currentBytes = component === 'bot' ? objects.botUnit?.bytes : objects.dropin?.bytes;
    if (expectedCurrentSha256 !== null &&
        (!Buffer.isBuffer(currentBytes) || sha256hex(currentBytes) !== expectedCurrentSha256)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
    }
  }

  function probeWith(op, capture = false) {
    // This is deliberately before withScopes/snapshotSiblings and before the
    // first native read.  A fresh controller must never turn an action head
    // into an exploratory probe.
    const latest = assertActionReplayGate(op);
    return withScopes('read-existing', op, (scopes) => {
      if (initialInstallBaseline !== null && latest.operation === 'install' &&
          latest.old.disposition === 'absent' &&
          ['prepared', 'sequence-reserved', 'release-published', 'transition-marker-intent'].includes(latest.phase) &&
          !objectIdentityReceipts.has(component === 'bot' ? 'bot-unit' : 'daemon-dropin')) {
        return observeInitialInstall(scopes, op);
      }
      // Mutating/recovery paths must never mint authority from a fresh
      // controller's first read.  Only an explicitly trusted baseline probe
      // (the initial controller observation) may seed receipts.
      const objects = readAllObjects(scopes, op, capture);
      if (botRules && linkAbsent(objects.botUnit)) return observeAbsentBot(objects, op);
      const manager = showUnit(names.unitName, op);
      if (botRules && !stopIssued && manager.ActiveState === 'inactive') {
        requireIdentityReceipt('bot-unit', objects.botUnit, op);
      }
      if (firstInstall && manager.ActiveState === 'inactive') {
        requireIdentityReceipt('daemon-template', objects.template, op);
        requireIdentityReceipt('daemon-dropin-directory', objects.dropinDirectory, op);
        requireIdentityReceipt('daemon-dropin', objects.dropin, op);
      }
      const bootId = nativeCall('read_boot_id');
      if (typeof bootId !== 'string' || !BOOT_ID.test(bootId)) {
        fail('SERVICE_IO_FAILED', 'read_boot_id', serviceControllerWrites, true);
      }
      let policyManager = manager;
      let stoppedProjection = false;
      if (matchesRunningProjection !== null) {
        if (!systemd255ProfileFor(objects, op) ||
            matchesRunningProjection(latest, bootId, manager) !== true) fail('SERVICE_STALE', op, serviceControllerWrites);
        // Keep raw values in both probe fingerprints. This projection is
        // conditional on B's independent bracket, never the pre-start exception.
        stoppedProjection = manager.ActiveState === 'inactive';
        policyManager = { ...manager, Conditions: '', Asserts: '' };
      }
      const evaluation = evaluatePlatformState(names, objects, policyManager,
        matchesRunningProjection === null ? effectivePolicyFor(objects, op)
          : effectiveUnitPolicy(names, objects, configuration, expectedOwner, true), typedManager, stoppedProjection);
      const descriptor = observedDescriptor(objects);
      return freezeDeep({
        bootId,
        objects,
        manager,
        platformState: evaluation.state,
        platformPhase: evaluation.phase,
        driftReasons: Object.freeze([...evaluation.reasons]),
        resourceFingerprint: linuxServiceResourceFingerprint(descriptor),
        resourceDescriptor: descriptor,
      });
    });
  }

  function renderFor(restart, release, transaction, op) {
    const declared = new Set(
      [transaction.candidate.applicationManifestFingerprint, transaction.old.applicationManifestFingerprint]
        .filter((value) => value !== null),
    );
    if (!declared.has(release.applicationManifestFingerprint)) {
      fail('SERVICE_INVALID', op, serviceControllerWrites);
    }
    return renderRelease(restart, release, op);
  }

  function renderRelease(restart, release, op) {
    assertTemplateSourceIdentity(op);
    const input = {
      configuration,
      entrypointPath: release.entrypointPath,
      restart,
      releaseFingerprint: release.applicationManifestFingerprint,
    };
    try {
      return component === 'bot'
        ? { unit: renderLinuxBotUnit(unitTemplates, input) }
        : { dropin: renderLinuxDaemonDropin(input) };
    } catch (error) {
      if (error?.name === 'ServiceLinuxError') {
        fail(error.code, op, serviceControllerWrites, error.ambiguous, error.reason);
      }
      throw error;
    }
  }

  function verifyExactState(observation, expectedPhase, declaredFingerprint, op) {
    if (observation.platformPhase === null) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true,
        observation.driftReasons[0] ?? 'resource-drift');
    }
    if (observation.platformPhase !== expectedPhase) {
      // A clean but different closed phase is a declared before/after
      // counterpart for replay, never an adoptable state.
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
    }
    if (declaredFingerprint !== undefined &&
        observation.resourceFingerprint !== declaredFingerprint) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
  }

  function validateSiblings(siblings, op) {
    if (!Array.isArray(siblings)) fail('SERVICE_INVALID', op, serviceControllerWrites);
    const seen = new Set();
    for (const sibling of siblings) {
      if (!exactKeys(sibling, ['serviceKey'])) fail('SERVICE_INVALID', op, serviceControllerWrites);
      try {
        validateServiceKey(sibling.serviceKey, 'daemon');
      } catch {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      if (sibling.serviceKey === serviceKey || seen.has(sibling.serviceKey)) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      seen.add(sibling.serviceKey);
    }
    return siblings;
  }

  function snapshotSiblings(siblings, op) {
    const snapshot = new Map();
    for (const sibling of siblings) {
      const siblingNames = objectNames('daemon', sibling.serviceKey);
      withScopeSpan(op, () => {
        const scope = openScope(sibling.serviceKey, 'read-existing', op);
        const dropin = readObject(scope, 'daemon-dropin', op);
        const manager = showUnit(siblingNames.unitName, op);
        const stable = Object.create(null);
        for (const key of SIBLING_STABLE_KEYS) stable[key] = manager[key] ?? '';
        const execStart = managerExecArgv(manager.ExecStart);
        if (execStart === null) fail('SERVICE_IO_FAILED', op, serviceControllerWrites);
        // ExecStart's display also carries invocation timestamps/PID/results.
        // Only the exact executable argv belongs to configuration invariance.
        stable.ExecStart = canonicalJson(execStart);
        snapshot.set(sibling.serviceKey, freezeDeep({
          dropinSha256: dropin.state === 'file' ? sha256hex(dropin.bytes) : null,
          manager: stable,
        }));
      });
    }
    return snapshot;
  }

  function assertSiblingsUnchanged(before, after, op) {
    for (const [key, prior] of before) {
      const current = after.get(key);
      if (!current || current.dropinSha256 !== prior.dropinSha256 ||
          SIBLING_STABLE_KEYS.some((name) => current.manager[name] !== prior.manager[name])) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'sibling-drift');
      }
    }
  }

  function assertTemplateReferencedNowhere(op) {
    // A different shared-template fingerprint is refused while any instance
    // reference exists. This service controller only ever publishes the invariant
    // checked-in template, so a mismatching reference binding is a
    // generation conflict, never something to repair.
    const references = session.readReferences();
    if (!references.present) return;
    for (const slot of ['current', 'previous', 'provisional']) {
      for (const artifact of references.value[slot]?.artifacts ?? []) {
        if (artifact.artifactKind === 'shared-template' &&
            artifact.artifactFingerprint !== templateFingerprint) {
          fail('SERVICE_REFERENCED', op, serviceControllerWrites, false, 'template-referenced');
        }
      }
    }
  }

  function ensureTemplateExact(scopes, phase, op, beforePublish = null) {
    if (component !== 'daemon') return;
    const before = readObject(scopes.sharedScope, 'daemon-template', op);
    if (before.state === 'file' && before.bytes.equals(unitTemplates.daemonTemplate)) {
      if (!reconcilePendingAction(phase, op, () => {
        const after = readObject(scopes.sharedScope, 'daemon-template', op);
        return after.state === 'file' && after.bytes.equals(unitTemplates.daemonTemplate);
      }, `${phase}:template`)) requireIdentityReceipt('daemon-template', before, op);
      return;
    }
    if (before.state === 'absent') {
      assertIntentionalAbsence(
        'daemon-template', phase, `${phase}:template`, op,
      );
      actionMutation(phase, op,
        () => publishObject(scopes.sharedScope, 'daemon-template', unitTemplates.daemonTemplate, null, op, beforePublish),
        () => {
          const after = readObject(scopes.sharedScope, 'daemon-template', op);
          return after.state === 'file' && after.bytes.equals(unitTemplates.daemonTemplate);
        }, `${phase}:template`);
      return;
    }
    // Foreign or drifted template bytes are never adopted or repaired by name.
    fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'template-drift');
  }

  function ensureEnablementDirectory(scopes, phase, op) {
    const before = readObject(scopes.sharedScope, 'enablement-directory', op);
    if (before.state === 'directory') {
      if (!reconcilePendingAction(phase, op,
        () => readObject(scopes.sharedScope, 'enablement-directory', op).state === 'directory',
        `${phase}:enablement-directory`)) {
        requireIdentityReceipt('enablement-directory', before, op);
      }
      return;
    }
    if (before.state !== 'absent') {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    assertIntentionalAbsence(
      'enablement-directory', phase, `${phase}:enablement-directory`, op,
    );
    actionMutation(phase, op,
      () => publishObject(scopes.sharedScope, 'enablement-directory', null, null, op),
      () => readObject(scopes.sharedScope, 'enablement-directory', op).state === 'directory',
      `${phase}:enablement-directory`);
  }

  function applyUnitBytes(scope, phase, objectKind, bytes, before, expectedCurrentSha256, op, beforePublish = null) {
    if (before.state === 'file' && before.bytes.equals(bytes)) {
      if (!reconcilePendingAction(phase, op, () => {
        const after = readObject(scope, objectKind, op);
        return after.state === 'file' && after.bytes.equals(bytes);
      }, `${phase}:publish:${objectKind}`)) requireIdentityReceipt(objectKind, before, op);
      return;
    }
    if (before.state === 'file') {
      if (expectedCurrentSha256 === null || sha256hex(before.bytes) !== expectedCurrentSha256) {
        // On-disk bytes are neither the declared current bytes nor a clean
        // replay of this transaction: hybrid or foreign, never adopted.
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      requireIdentityReceipt(objectKind, before, op);
      actionMutation(phase, op,
        () => publishObject(scope, objectKind, bytes, before, op, beforePublish),
        () => {
          const after = readObject(scope, objectKind, op);
          return after.state === 'file' && after.bytes.equals(bytes);
        }, `${phase}:publish:${objectKind}`);
      return;
    }
    if (before.state === 'absent' || before.state === 'parent-absent') {
      assertIntentionalAbsence(objectKind, phase, `${phase}:publish:${objectKind}`, op);
      if (expectedCurrentSha256 !== null) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'absent-expected');
      }
      actionMutation(phase, op,
        () => publishObject(scope, objectKind, bytes, null, op, beforePublish),
        () => {
          const after = readObject(scope, objectKind, op);
          return after.state === 'file' && after.bytes.equals(bytes);
        }, `${phase}:publish:${objectKind}`);
      return;
    }
    fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
  }

  function removeUnitBytes(scope, phase, objectKind, before, expectedCurrentSha256, op) {
    if (before.state === 'absent' || before.state === 'parent-absent') {
      assertIntentionalAbsence(objectKind, phase, `${phase}:remove:${objectKind}`, op);
      reconcilePendingAction(phase, op, () => linkAbsent(readObject(scope, objectKind, op)),
        `${phase}:remove:${objectKind}`);
      return;
    }
    if (before.state !== 'file') {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    if (expectedCurrentSha256 === null || sha256hex(before.bytes) !== expectedCurrentSha256) {
      // A recreated or different-proof same-name object is never removed.
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    requireIdentityReceipt(objectKind, before, op);
    actionMutation(phase, op,
      () => removeObject(scope, objectKind, before, op),
      () => linkAbsent(readObject(scope, objectKind, op)),
      `${phase}:remove:${objectKind}`);
  }

  function validateTrialContext(trial, op) {
    if (!exactKeys(trial, TRIAL_KEYS) || trial.unitName !== names.unitName ||
        !INVOCATION_ID.test(trial.invocationId) ||
        typeof trial.bootId !== 'string' || !BOOT_ID.test(trial.bootId) ||
        !Number.isSafeInteger(trial.mainPid) || trial.mainPid < 1 ||
        !Number.isSafeInteger(trial.boundaryMs) || trial.boundaryMs < 0 ||
        typeof trial.mainStartTime !== 'string' || trial.mainStartTime.length === 0 ||
        trial.executable !== configuration.runtimePath || trial.owner !== expectedOwner ||
        trial.cgroupPath !== names.cgroupPath ||
        !exactKeys(trial.cgroupIdentity, ['device', 'inode']) ||
        !canonicalUint64(trial.cgroupIdentity.device) ||
        !canonicalUint64(trial.cgroupIdentity.inode) ||
        typeof trial.preStartCursor !== 'string' ||
        !isHex64(trial.treeFingerprint) || !isHex64(trial.cgroupTreeFingerprint) ||
        !isHex64(trial.cgroupMemberFingerprint) || !isHex64(trial.transactionFingerprint) ||
        !isHex64(trial.resourceFingerprint) || !isHex64(trial.releaseFingerprint)) {
      fail('SERVICE_INVALID', op, serviceControllerWrites);
    }
  }

  // Live epoch query: returns null only for a cleanly absent process (unit
  // inactive, no invocation, or the main PID no longer exists). Ambiguous
  // native evidence propagates as an ambiguous service controller error.
  function liveEpoch(op, read = nativeCall) {
    const manager = showUnit(names.unitName, op);
    const mainPid = parseShowPid(manager.MainPID);
    if (!manager.InvocationID || !INVOCATION_ID.test(manager.InvocationID) ||
        mainPid === null || mainPid === 0 || manager.ActiveState !== 'active' || manager.SubState !== 'running') {
      return null;
    }
    const facts = read('read_process_facts', mainPid);
    if (facts === null) return null;
    if (!exactKeys(facts, PROCESS_FACTS_KEYS) || facts.pid !== mainPid || processFactsFingerprint([facts]) === null) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    const tree = read('enumerate_process_tree', mainPid, facts.startTime, facts.executable, facts.owner);
    if (!exactKeys(tree, ['processes', 'treeFingerprint', 'processCount']) ||
        !Array.isArray(tree.processes) || tree.processCount !== tree.processes.length ||
        tree.processes[0]?.pid !== mainPid || !isHex64(tree.treeFingerprint) ||
        processFactsFingerprint(tree.processes) === null) {
      fail('SERVICE_INVALID', op, serviceControllerWrites, true);
    }
    return {
      manager,
      invocationId: manager.InvocationID,
      mainPid,
      mainStartTime: facts.startTime,
      executable: facts.executable,
      owner: facts.owner,
      treeFingerprint: tree.treeFingerprint,
      treeProcesses: tree.processes,
    };
  }

  function lineageMatches(epoch) {
    return epoch !== null &&
      epoch.executable === configuration.runtimePath &&
      epoch.owner === expectedOwner;
  }

  function assertFreshReceipt(op, transaction, expectedResourceFingerprint = undefined) {
    const { latest } = journalState();
    const receiptPhase = latest.phase === 'startup-observed'
      ? latest.substep === 'observed'
      : latest.phase === 'activation-observed' && ['intent', 'action', 'observed'].includes(latest.substep);
    if (transaction === undefined || latest.transactionFingerprint !== transaction.transactionFingerprint ||
        !receiptPhase) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const receipt = session.readStartupProof();
    if (!receipt.present) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const proof = receipt.value;
    // Recovery may instantiate a fresh service controller after a persisted predecessor
    // trial.  Resolve the proof's release against this transaction rather
    // than silently defaulting to the candidate when the in-memory context is
    // absent.
    const expectedApplication = proof?.applicationManifestFingerprint ??
      startupContext?.releaseFingerprint ?? transaction.candidate.applicationManifestFingerprint;
    const bindsCandidate = expectedApplication === transaction.candidate.applicationManifestFingerprint;
    const bindsOld = transaction.old.applicationManifestFingerprint !== null &&
      expectedApplication === transaction.old.applicationManifestFingerprint;
    const expectedResourceProof = expectedApplication === transaction.candidate.applicationManifestFingerprint
      ? transaction.final.resourceProof
      : transaction.old.resourceProof;
    if (!bindsCandidate && !bindsOld) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    if (!plain(proof) || proof.transactionId !== transaction.transactionId ||
        proof.component !== component || proof.serviceKey !== serviceKey ||
        proof.platform !== 'linux' || proof.architecture !== architecture ||
        proof.serviceGeneration !== transaction.serviceGeneration ||
        proof.applicationManifestFingerprint !== expectedApplication ||
        proof.resourceProof !== expectedResourceProof ||
        proof.platformState?.phase !== 'trial') {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const read = settledRead(op);
    const live = liveEpoch(op, read);
    if (live === null || !lineageMatches(live) ||
        proof.processEpochFingerprint !== processEpochFingerprint(live)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    if (proof.bootFingerprint !== bootFingerprint(nativeCall('read_boot_id'))) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'boot-mismatch');
    }
    // Recompute the durable platform-evidence preimage from the journaled
    // trial edge and current native epoch.  A fresh controller must not trust
    // a receipt merely because the process still has the same PID.
    const trialEntry = [...session.readJournal().entries].reverse()
      .find((entry) => entry.phase === 'trial-start-observed' && entry.substep === 'observed');
    const currentCgroup = read('read_linux_service_cgroup', names.cgroupPath);
    const currentTree = {
      processes: live.treeProcesses,
      treeFingerprint: live.treeFingerprint,
      processCount: live.treeProcesses?.length ?? 0,
    };
    if (startupContext === null || !trialEntry ||
        trialEntry.transactionFingerprint !== startupContext.transactionFingerprint || currentCgroup === null ||
        !cgroupMatchesTree(currentCgroup, currentTree, live.mainPid)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    assertTrialJournal(startupContext, op);
    if (proof.platformEvidenceFingerprint !== platformEvidenceFingerprint({
          unitName: names.unitName,
          transactionFingerprint: trialEntry.transactionFingerprint,
          invocationId: live.invocationId,
          mainPid: live.mainPid,
          cgroupPath: names.cgroupPath,
          cgroupIdentity: currentCgroup.identity,
          cgroupTreeFingerprint: currentCgroup.treeFingerprint,
          cgroupMemberFingerprint: cgroupMemberFingerprint(currentCgroup),
          preStartCursor: startupContext.preStartCursor,
        })) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const now = nowMs();
    if (!Number.isSafeInteger(now) || now > proof.expiresAtMs) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    if (expectedResourceFingerprint !== undefined && latest.phase === 'startup-observed') {
      const observation = probeWith(op, false);
      if (observation.resourceFingerprint !== expectedResourceFingerprint) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
    }
    return proof;
  }

  // Re-read every runtime identity immediately before a durable proof/action
  // observation is published.  This closes the async observer and systemd
  // mutation windows where a reboot/restart could otherwise leave a stale
  // receipt bound to a new epoch.
  function checkTrialProcess(live, trial, reject) {
    if (live === null) reject('process-absent');
    if (live.invocationId !== trial.invocationId) reject('invocation');
    if (live.mainPid !== trial.mainPid) reject('pid');
    if (live.mainStartTime !== trial.mainStartTime) reject('process-start');
    if (live.executable !== trial.executable) reject('executable');
    if (live.owner !== trial.owner) reject('owner');
  }

  function checkTrialGroup(cgroup, trial, reject, finalEpoch) {
    if (cgroup === null) reject('cgroup-absent');
    if (!exactKeys(cgroup, CGROUP_KEYS)) reject('cgroup-shape');
    if (!exactKeys(cgroup.identity, ['device', 'inode']) ||
        cgroup.identity.device !== trial.cgroupIdentity.device ||
        cgroup.identity.inode !== trial.cgroupIdentity.inode) reject('cgroup-identity');
    if ((finalEpoch && !Array.isArray(cgroup.processes)) || !cgroup.processes.some((process) => process.pid === trial.mainPid)) {
      reject('cgroup-main');
    }
    if (cgroup.treeFingerprint !== trial.cgroupTreeFingerprint) reject('cgroup-tree');
    if (cgroupMemberFingerprint(cgroup, () => reject('cgroup-state')) !== trial.cgroupMemberFingerprint) {
      reject('cgroup-members');
    }
  }

  function assertFinalEpoch(op, trial, errorCode = 'SERVICE_TRIAL_NOT_OBSERVED', requireJournalRecords = true) {
    const reject = (check) => trialFailure('final', check, op, false, 'epoch-lost', errorCode);
    validateTrialContext(trial, op);
    if (nativeCall('read_boot_id') !== trial.bootId) {
      trialFailure('final', 'boot', op, false, 'boot-mismatch', errorCode);
    }
    const read = settledRead(op);
    const live = liveEpoch(op, read);
    checkTrialProcess(live, trial, reject);
    const cgroup = read('read_linux_service_cgroup', trial.cgroupPath);
    checkTrialGroup(cgroup, trial, reject, true);
    const tree = read('enumerate_process_tree', trial.mainPid,
      trial.mainStartTime, trial.executable, trial.owner);
    if (!exactKeys(tree, ['processes', 'treeFingerprint', 'processCount']) ||
        !Array.isArray(tree.processes) || tree.processCount !== tree.processes.length ||
        tree.processes[0]?.pid !== trial.mainPid || !isHex64(tree.treeFingerprint) ||
        processFactsFingerprint(tree.processes) === null) {
      reject('tree-shape');
    }
    const failure = cgroupTreeFailure(cgroup, tree, trial.mainPid);
    if (failure !== null) reject(failure);
    const records = assertTrialJournal(trial, op, errorCode, requireJournalRecords);
    return { live, cgroup, tree, records };
  }

  function captureFirstInstallTrialEvidence(trial, phase) {
    const op = 'capture_first_install_trial_evidence';
    if (!['trial', 'final-restart-armed'].includes(phase)) fail('SERVICE_INVALID', op, serviceControllerWrites);
    validateTrialContext(trial, op);
    const context = trialJournalContext;
    if (context === null || context.trial === null || context.trialFingerprint !== canonicalJsonHash(trial)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const retained = context.trial;
    const transaction = assertHead(op, phase === 'trial' ? [
      { phase: 'trial-start-observed', substep: 'observed' },
      { phase: 'starting', substep: 'intent' },
      { phase: 'startup-observed', substep: 'observed' },
    ] : [{ phase: 'activation-observed', substep: 'observed' }]);
    const trialEntry = session.readJournal().entries.find((entry) =>
      entry.transactionFingerprint === retained.transactionFingerprint);
    if (transaction.operation !== 'install' || transaction.old.disposition !== 'absent' ||
        transaction.transition.expectedBeforeResourceFingerprint !== null ||
        trialEntry?.phase !== 'trial-start-observed' || trialEntry.substep !== 'observed' ||
        trialEntry.transactionId !== context.transactionId || transaction.transactionId !== context.transactionId ||
        transaction.transactionNonce !== trialEntry.transactionNonce ||
        !sameJson(transaction.transition, trialEntry.transition) || !sameJson(transaction.final, trialEntry.final) ||
        !sameJson(transaction.candidate, trialEntry.candidate) || !sameJson(transaction.old, trialEntry.old)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    const configurationFingerprint = serviceConfigurationFingerprint(configuration, { component, platform: 'linux' });
    if (configurationFingerprint !== context.configurationFingerprint) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
    }
    const rendered = renderFor(phase === 'trial' ? 'no' : 'on-failure', {
      entrypointPath: context.entrypointPath, applicationManifestFingerprint: retained.releaseFingerprint,
    }, transaction, op);
    const descriptor = expectedDescriptor(component === 'bot' ? rendered
      : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin }, 'absent');
    const resourceFingerprint = linuxServiceResourceFingerprint(descriptor);
    if (phase === 'trial' ? resourceFingerprint !== retained.resourceFingerprint ||
        !sameJson(descriptor, context.resourceDescriptor)
      : linuxServiceResourceFingerprint({ ...descriptor, enablementLink: 'owned' }) !==
        transaction.transition.expectedAfterResourceFingerprint) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
    }
    requireLiveIdentityReceipts(op);
    const observeResource = () => {
      const observation = probeWith(op, false);
      assertCompleteResourceReceipts(component, op, { objects: observation.objects });
      verifyExactState(observation, phase, resourceFingerprint, op);
      if (!sameJson(observation.resourceDescriptor, descriptor) ||
          parseReleaseFingerprint(observation.objects, component) !== retained.releaseFingerprint) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      return observation;
    };
    const requireRecords = phase === 'final-restart-armed' || startupContext !== null;
    observeResource();
    assertFinalEpoch(op, retained, 'SERVICE_STALE', requireRecords);
    const observation = observeResource();
    const epoch = assertFinalEpoch(op, retained, 'SERVICE_STALE', requireRecords);
    // Journal reads can race a restart too. Observe the runtime again after
    // the final journal query rather than returning the earlier manager tuple.
    const live = liveEpoch(op);
    const cgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
    const bootId = nativeCall('read_boot_id');
    if (live === null || live.invocationId !== retained.invocationId || live.mainPid !== retained.mainPid ||
        live.mainStartTime !== retained.mainStartTime || live.executable !== retained.executable ||
        live.owner !== retained.owner || bootId !== context.bootId || cgroup === null ||
        !exactKeys(cgroup, CGROUP_KEYS) || live.treeFingerprint !== retained.treeFingerprint ||
        cgroup.treeFingerprint !== retained.cgroupTreeFingerprint || cgroupMemberFingerprint(cgroup) === null ||
        !sameJson(cgroup.identity, retained.cgroupIdentity) ||
        cgroupMemberFingerprint(cgroup) !== retained.cgroupMemberFingerprint ||
        !cgroupMatchesTree(cgroup, { processes: live.treeProcesses, treeFingerprint: live.treeFingerprint,
          processCount: live.treeProcesses.length }, live.mainPid)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const manager = live.manager;
    const evaluation = evaluatePlatformState(names, observation.objects, manager,
      effectivePolicyFor(observation.objects, op), firstInstall);
    verifyExactState({ ...observation, platformPhase: evaluation.phase, driftReasons: evaluation.reasons },
      phase, resourceFingerprint, op);
    if (observation.bootId !== context.bootId || manager.InvocationID !== retained.invocationId ||
        parseShowPid(manager.MainPID) !== retained.mainPid || manager.ActiveState !== 'active' ||
        manager.SubState !== 'running' || `${CGROUP_ROOT}${manager.ControlGroup}` !== retained.cgroupPath) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    assertNoPendingTail(op);
    if (journalState().latest.transactionFingerprint !== transaction.transactionFingerprint) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    return freezeDeep({
      manager: {
        unitName: names.unitName, bootId,
        invocationId: manager.InvocationID, mainPid: parseShowPid(manager.MainPID),
        activeState: manager.ActiveState, subState: manager.SubState,
        cgroupPath: `${CGROUP_ROOT}${manager.ControlGroup}`, cgroupIdentity: { ...cgroup.identity },
        releaseFingerprint: parseReleaseFingerprint(observation.objects, component), configurationFingerprint,
        resourceFingerprint: observation.resourceFingerprint, transactionFingerprint: trialEntry.transactionFingerprint,
      },
      originalBoundary: { preStartCursor: context.preStartCursor, boundaryMs: context.boundaryMs, bootId: context.bootId },
      journalRecords: epoch.records.map((record) => ({
        cursor: record.__CURSOR, unitName: record._SYSTEMD_UNIT,
        bootId: `linux:${record._BOOT_ID.slice(0, 8)}-${record._BOOT_ID.slice(8, 12)}-${record._BOOT_ID.slice(12, 16)}-${record._BOOT_ID.slice(16, 20)}-${record._BOOT_ID.slice(20)}`,
        invocationId: record._SYSTEMD_INVOCATION_ID, pid: parseShowPid(record._PID),
        realtimeMs: Number(BigInt(record.__REALTIME_TIMESTAMP) / 1000n), monotonicUsec: record.__MONOTONIC_TIMESTAMP,
      })),
    });
  }

  function assertFinalActivation(op, expectedPhase, expectedResourceFingerprint) {
    // Linearize on the manager/resource observation first.  Nothing that can
    // publish activation-observed may rely on a manager query made before
    // this probe: a restart between those queries would otherwise permit a
    // stale startup receipt to be journaled as final activation.
    const observation = probeWith(op, false);
    const receipt = session.readStartupProof();
    if (!receipt.present) fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    if (startupContext === null) fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    const manager = observation.manager;
    const mainPid = parseShowPid(manager.MainPID);
    if (!INVOCATION_ID.test(manager.InvocationID) || mainPid === null || mainPid === 0 ||
        manager.ActiveState !== 'active') {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const read = settledRead(op);
    const live = liveEpoch(op, read);
    if (live === null || !lineageMatches(live) || live.invocationId !== manager.InvocationID ||
        live.mainPid !== mainPid) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const facts = read('read_process_facts', mainPid);
    if (facts === null || !exactKeys(facts, PROCESS_FACTS_KEYS) || facts.pid !== mainPid ||
        processFactsFingerprint([facts]) === null) {
      fail('SERVICE_STALE', op, serviceControllerWrites, true, 'epoch-lost');
    }
    if (live.mainStartTime !== facts.startTime || live.executable !== facts.executable ||
        live.owner !== facts.owner) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const tree = read('enumerate_process_tree', mainPid, facts.startTime, facts.executable, facts.owner);
    if (!exactKeys(tree, ['processes', 'treeFingerprint', 'processCount']) ||
        !Array.isArray(tree.processes) || tree.processCount !== tree.processes.length ||
        tree.processes[0]?.pid !== mainPid || !isHex64(tree.treeFingerprint)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, true, 'epoch-lost');
    }
    if (live.treeFingerprint !== tree.treeFingerprint) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const cgroup = read('read_linux_service_cgroup', names.cgroupPath);
    if (cgroup === null || !exactKeys(cgroup, CGROUP_KEYS) ||
        !exactKeys(cgroup.identity, ['device', 'inode']) ||
        !Array.isArray(cgroup.processes) ||
        !cgroup.processes.some((process) => process.pid === mainPid) ||
        (startupContext !== null && (cgroup.treeFingerprint !== startupContext.cgroupTreeFingerprint ||
          cgroupMemberFingerprint(cgroup) !== startupContext.cgroupMemberFingerprint)) ||
        !cgroupMatchesTree(cgroup, tree, mainPid)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    assertTrialJournal(startupContext, op);
    const bootId = nativeCall('read_boot_id');
    if (typeof bootId !== 'string' || !BOOT_ID.test(bootId) ||
        observation.bootId !== bootId) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    if (startupContext !== null && observation.bootId !== startupContext.bootId) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'boot-mismatch');
    }

    // The receipt's epoch and boot fingerprints must describe the exact live
    // process just compared above.
    const proof = receipt.value;
    if (proof.processEpochFingerprint !== processEpochFingerprint({
      mainPid, mainStartTime: facts.startTime, executable: facts.executable, owner: facts.owner,
    }) || proof.bootFingerprint !== bootFingerprint(bootId)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    const now = nowMs();
    if (!Number.isSafeInteger(now) || now > proof.expiresAtMs) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    if (startupContext !== null &&
        (manager.InvocationID !== startupContext.invocationId || mainPid !== startupContext.mainPid ||
         facts.startTime !== startupContext.mainStartTime || facts.executable !== startupContext.executable ||
         facts.owner !== startupContext.owner || tree.treeFingerprint !== startupContext.treeFingerprint ||
         cgroup.identity.device !== startupContext.cgroupIdentity.device ||
         cgroup.identity.inode !== startupContext.cgroupIdentity.inode ||
         proof.platformEvidenceFingerprint !== platformEvidenceFingerprint({
           unitName: startupContext.unitName,
           transactionFingerprint: startupContext.transactionFingerprint,
           invocationId: manager.InvocationID,
           mainPid,
           cgroupPath: startupContext.cgroupPath,
           cgroupIdentity: startupContext.cgroupIdentity,
           cgroupTreeFingerprint: cgroup.treeFingerprint,
           cgroupMemberFingerprint: cgroupMemberFingerprint(cgroup),
           preStartCursor: startupContext.preStartCursor,
         }))) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'epoch-lost');
    }
    // Epoch checks above intentionally precede this probe. Re-read the full
    // normalized manager/resource view immediately before activation is
    // observed; the initial snapshot must never be reused as proof.
    const finalObservation = probeWith(op, false);
    verifyExactState(finalObservation, expectedPhase, undefined, op);
    if (expectedResourceFingerprint !== undefined &&
        finalObservation.resourceFingerprint !== expectedResourceFingerprint) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    if (!transactionResourcePredicate(journalState().latest, 'activation-observed',
      finalObservation.resourceFingerprint, undefined, expectedResourceFingerprint)) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    // The final normalized policy/resource snapshot is only a configuration
    // observation.  Re-read the startup epoch, exact lineage, cgroup/tree
    // membership, and journal cursor after it so a restart during the probe
    // cannot be published as activation-observed.
    assertFinalEpoch(op, startupContext, 'SERVICE_STALE');
    // The reads of the bot may have been repeated since the expiry check above.
    if (botRules && !(nowMs() <= proof.expiresAtMs)) {
      fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
    }
    return finalObservation;
  }

  function publishResource({ phase, restart, release, expectedCurrentSha256, siblings }, op) {
    removalTombstones = new Map();
    const allowedActionTargets = new Set(['link-remove', 'reload']);
    if (component === 'bot') {
      allowedActionTargets.add('bot-unit-publish');
    } else {
      allowedActionTargets.add('template');
      allowedActionTargets.add('dropin-directory-publish');
      allowedActionTargets.add('dropin-publish');
    }
    const transaction = assertHead(op, [
      { phase: 'prepared', substep: 'none' },
      { phase: 'sequence-reserved' },
      { phase: 'release-published' },
      { phase: 'transition-marker-intent' },
      { phase: 'stopping' },
      { phase: 'quiescent' },
      { phase: 'resource-published' },
      { phase: 'startup-observed' },
      { phase: 'activation-observed' },
    ], (discriminator) => discriminator.startsWith(`${phase}:`) &&
      allowedActionTargets.has(actionTarget(discriminator)));
    const pending = pendingAction(op, allowedActionTargets);
    if (phase === 'transition-marker-intent' && transaction.phase !== 'transition-marker-intent') {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    if (phase === 'resource-published' &&
        !['transition-marker-intent', 'quiescent', 'resource-published'].includes(transaction.phase)) {
      fail('SERVICE_PENDING', op, serviceControllerWrites);
    }
    validateSiblings(siblings, op);
    assertTemplateReferencedNowhere(op);
    const rendered = renderFor(restart, release, transaction, op);
    const siblingBefore = snapshotSiblings(siblings, op);
    let replayTarget = null;
    const resolvedRemoval = { value: null };
    withScopes('mutate', op, (scopes) => {
      replayTarget = dispatchPendingAction(scopes, phase, op, pending, resolvedRemoval);
      const initialPublication = phase === 'transition-marker-intent' &&
        transaction.operation === 'install' && transaction.old.disposition === 'absent' &&
        transaction.transition.expectedBeforeResourceFingerprint === null &&
        !objectIdentityReceipts.has(component === 'bot' ? 'bot-unit' : 'daemon-dropin');
      if (initialPublication) {
        observeInitialInstall(scopes, op);
        if (component === 'daemon' && !sameJson(siblings, initialInstallBaseline.siblings)) {
          fail('SERVICE_INVALID', op, serviceControllerWrites);
        }
      }
      // Recheck after each action edge, immediately before every initial
      // native CAS. Only this controller's exact template/directory action
      // receipts may explain a partially published initial resource.
      const beforePublish = () => {
        if (!initialPublication) return;
        observeInitialInstall(scopes, op);
      };
      // Preflight every existing object that this transition may remove,
      // replace, or reuse.  This keeps a post-restart session fail-closed
      // before any native mutation (including link deletion or template
      // when a same-content object has been recreated.
      const current = readAllObjects(scopes, op);
      assertCompleteResourceReceipts(component, op, {
        objects: current, replayTarget, resolvedRemoval: resolvedRemoval.value,
      });
      assertTransactionPreState(
        transaction, phase, release, expectedCurrentSha256, current, op, replayTarget,
      );
      ensureTemplateExact(scopes, phase, op, beforePublish);
      const link = readObject(scopes.instanceScope, 'enablement-link', op);
      if (link.state === 'symlink') {
        // Remove only the proof-owned multi-user.target.wants link.
        actionMutation(phase, op,
          () => removeObject(scopes.instanceScope, 'enablement-link', link, op),
          () => linkAbsent(readObject(scopes.instanceScope, 'enablement-link', op)),
          `${phase}:remove:enablement-link`);
      } else if (!linkAbsent(link)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
      } else {
        assertIntentionalAbsence('enablement-link', phase,
          `${phase}:remove:enablement-link`, op);
      }
      if (component === 'bot') {
        const before = readObject(scopes.instanceScope, 'bot-unit', op);
        applyUnitBytes(scopes.instanceScope, phase, 'bot-unit', rendered.unit, before, expectedCurrentSha256, op, beforePublish);
      } else {
        const directory = readObject(scopes.instanceScope, 'daemon-dropin-directory', op);
        if (directory.state === 'absent') {
          assertIntentionalAbsence('daemon-dropin-directory', phase,
            `${phase}:publish:daemon-dropin-directory`, op);
          actionMutation(phase, op,
            () => publishObject(scopes.instanceScope, 'daemon-dropin-directory', null, null, op, beforePublish),
            () => readObject(scopes.instanceScope, 'daemon-dropin-directory', op).state === 'directory',
            `${phase}:publish:daemon-dropin-directory`);
        } else if (directory.state !== 'directory') {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
        } else {
          requireIdentityReceipt('daemon-dropin-directory', directory, op);
        }
        const before = readObject(scopes.instanceScope, 'daemon-dropin', op);
        applyUnitBytes(scopes.instanceScope, phase, 'daemon-dropin', rendered.dropin, before, expectedCurrentSha256, op, beforePublish);
      }
      if (replayTarget !== 'reload') {
        actionMutation(phase, op,
          () => {
            daemonReload(op);
            // Measured: a stopped unit without its boot link looks never started after this.
            if (restart === 'no') { stopIssued = false; trialUnitLoaded = true; }
          },
          () => showUnit(names.unitName, op).NeedDaemonReload === 'no',
          `${phase}:daemon-reload`);
      }
    });
    const siblingAfter = snapshotSiblings(siblings, op);
    assertSiblingsUnchanged(siblingBefore, siblingAfter, op);
    const observation = probeWith(op);
    const descriptor = expectedDescriptor(
      component === 'bot'
        ? { unit: rendered.unit }
        : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin },
      'absent',
    );
    if (observation.resourceFingerprint !== linuxServiceResourceFingerprint(descriptor)) {
      fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
    }
    if (restart === 'no') {
      // The journal-declared platformResourceFingerprint pins the candidate's
      // T state. The T-marked old resource is instead pinned by the exact
      // expectedCurrentSha256 CAS chain (plan legal tuple family 2).
      const declared = release.applicationManifestFingerprint ===
        transaction.candidate.applicationManifestFingerprint
        ? transaction.transition.platformResourceFingerprint
        : undefined;
      verifyExactState(observation, 'trial', declared, op);
    } else {
      verifyExactState(observation, 'final-restart-armed', undefined, op);
      const finalFingerprint = linuxServiceResourceFingerprint(expectedDescriptor(
        component === 'bot'
          ? { unit: rendered.unit }
          : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin },
        'owned',
      ));
      // The final enabled endpoint must be one of the two transaction-declared
      // fingerprints: the candidate's (update/install commit) or the exact old
      // one (predecessor restoration).
      const declaredEnds = [
        transaction.transition.expectedAfterResourceFingerprint,
        transaction.transition.expectedBeforeResourceFingerprint,
      ];
      if (!declaredEnds.includes(finalFingerprint)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
    }
    return observation;
  }

  function snapshotStartFacts(value, op) {
    if (value === null) trialFailure('start', 'process-absent', op, true);
    if (types.isProxy(value) || !exactKeys(value, PROCESS_FACTS_KEYS)) {
      trialFailure('start', 'process-shape', op, true);
    }
    const facts = {};
    for (const key of PROCESS_FACTS_KEYS) {
      const field = Object.getOwnPropertyDescriptor(value, key);
      if (!field.enumerable || !Object.hasOwn(field, 'value')) trialFailure('start', 'process-shape', op, true);
      facts[key] = field.value;
    }
    return facts;
  }

  // Only a newly dispatched private start can enter this wait. D is not
  // liveness evidence: retain identity, never the sample, for the receipt.
  async function waitForStartProcess(op, observed, initial, actionFingerprint, bootId, boundaryMs, lastTime) {
    const { pid, managerAfter, polls } = observed;
    const manager = stableInstallManager(managerAfter);
    const deadline = boundaryMs + LINUX_SERVICE_CONTROLLER_LIMITS.startupWindowMs;
    const exhausted = () => trialFailure('start', 'process-state', op, true);
    const timeRefusal = () => trialFailure('start', 'process-time', op, true);
    const drift = () => fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'epoch-lost');
    if (initial.pid !== pid || initial.parentPid !== 1 || initial.depth !== 0 ||
        !canonicalUint64(initial.startTime) || initial.startTime === '0' ||
        initial.executable !== configuration.runtimePath || initial.owner !== expectedOwner) drift();
    if (!Number.isSafeInteger(deadline) || !Number.isSafeInteger(lastTime) || lastTime < boundaryMs) timeRefusal();

    function checkTime() {
      installCheckpoint();
      const now = nowMs();
      if (!Number.isSafeInteger(now) || now < lastTime || now >= deadline) timeRefusal();
      lastTime = now;
      return deadline - now;
    }
    function checkHead(journal, latest) {
      if (journal.pending !== null || latest.phase !== 'trial-start-intent' || latest.substep !== 'action' ||
          latest.transactionFingerprint !== actionFingerprint ||
          actionDiscriminators.get(actionFingerprint) !== 'trial-start-intent:start_trial') {
        fail('SERVICE_PENDING', op, serviceControllerWrites, true);
      }
      checkTime();
    }
    function checkManager() {
      if (nativeCall('read_boot_id') !== bootId) drift();
      checkTime();
      if (!sameJson(stableInstallManager(showInstallUnit(op, checkTime)), manager)) drift();
      checkTime();
    }
    function checkIdentity(facts) {
      if (facts.pid !== pid || facts.startTime !== initial.startTime ||
          facts.executable !== initial.executable || facts.owner !== initial.owner ||
          facts.parentPid !== initial.parentPid || facts.depth !== initial.depth) drift();
    }

    for (let attempt = polls; attempt < LINUX_SERVICE_CONTROLLER_LIMITS.startPollAttempts; attempt++) {
      if (checkTime() <= LINUX_SERVICE_CONTROLLER_LIMITS.startPollMs) timeRefusal();
      await sleepMs(LINUX_SERVICE_CONTROLLER_LIMITS.startPollMs);
      checkTime();
      const { journal, latest } = journalState();
      checkHead(journal, latest);
      checkManager();
      const facts = snapshotStartFacts(nativeCall('read_process_facts', pid), op);
      checkTime();
      checkIdentity(facts);
      if (facts.state === 'D') continue;
      if (!LIVE_PROCESS_STATES.has(facts.state)) exhausted();
      return { facts, checkTime, checkHead, checkManager, checkIdentity };
    }
    exhausted();
  }

  // A process that is just ending is missing or cannot be read. The manager then says
  // whether the bot has ended, which is a failed trial. Otherwise the result stands.
  function readBot(op, name, ...args) {
    let value = null;
    let failure = null;
    try { value = nativeCall(name, ...args); } catch (error) {
      if (!['SERVICE_PROCESS_AMBIGUOUS', 'SERVICE_TREE_AMBIGUOUS'].includes(error?.code)) throw error;
      failure = error;
    }
    if (value === null || value.processCount === 0) showUnit(names.unitName, op);
    if (failure !== null) throw failure;
    return value;
  }

  // Native reads for the checks after the bot is ready and before its stop. One sample in
  // state D must not end a healthy operation, so it is read again a few times. The callers
  // compare the identity, refuse a value that is still in state D and check the expiry.
  function settledRead(op) {
    if (!botRules) return nativeCall;
    return (name, ...args) => {
      for (let attempt = 1; ; attempt += 1) {
        const value = readBot(op, name, ...args);
        if (!hasDiskWait(value) || attempt >= SETTLED_READ_ATTEMPTS) return value;
        showUnit(names.unitName, op);
      }
    };
  }

  // The first sample of a new bot. Before systemd has executed the runtime, and while
  // the process waits for the disk (state D), a sample is no evidence: repeat it for
  // the same process within the attempts of the start.
  async function readBotStart(op, observed, bootId) {
    const { pid, managerAfter, polls } = observed;
    const manager = stableInstallManager(managerAfter);
    const drift = () => fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'epoch-lost');
    let startTime = null;
    for (let attempt = polls; ; attempt += 1) {
      const facts = snapshotStartFacts(readBot(op, 'read_process_facts', pid), op);
      startTime ??= facts.startTime;
      if (facts.pid !== pid || facts.startTime !== startTime) drift();
      const executed = facts.executable === configuration.runtimePath && facts.owner === expectedOwner;
      if (executed && facts.state !== 'D') {
        const tree = readBot(op, 'enumerate_process_tree', pid, facts.startTime, facts.executable, facts.owner);
        const cgroup = readBot(op, 'read_linux_service_cgroup', names.cgroupPath);
        if (![tree, cgroup].some(hasDiskWait)) return { facts, tree, cgroup };
      }
      if (attempt >= LINUX_SERVICE_CONTROLLER_LIMITS.startPollAttempts) {
        if (executed) trialFailure('start', 'process-state', op, true);
        return { facts };
      }
      await sleepMs(LINUX_SERVICE_CONTROLLER_LIMITS.startPollMs);
      if (nativeCall('read_boot_id') !== bootId ||
          !sameJson(stableInstallManager(showUnit(names.unitName, op)), manager)) drift();
    }
  }

  function hasDiskWait(value) {
    return (Array.isArray(value?.processes) ? value.processes : [value]).some((process) => process?.state === 'D');
  }

  // Native reads for one round of the bot's startup gate. A process in state D makes
  // the round no evidence, but it must still be the trial process.
  function readAwake(trial, reject, op) {
    return (name, ...args) => {
      const value = readBot(op, name, ...args);
      if (!hasDiskWait(value)) return value;
      const main = (Array.isArray(value.processes) ? value.processes : [value]).find((process) => process?.pid === trial.mainPid);
      if (main?.startTime !== trial.mainStartTime) reject('process-start');
      if (main.executable !== trial.executable) reject('executable');
      if (main.owner !== trial.owner) reject('owner');
      throw DISK_WAIT;
    };
  }

  const api = {
    get writes() { return calls.writes; },
    ...(firstInstall ? { firstInstallTrialDiagnostic: () => trialDiagnostic } : {}),
    unitName: names.unitName,
    cgroupPath: names.cgroupPath,
    captureFirstInstallTrialEvidence,

    // Write-free prediction for the *already authenticated* archive and
    // entrypoint location intent. This is not authority to install or start.
    planFirstInstallResource(release) {
      const op = 'plan_first_linux_install_resource';
      const manifest = release?.manifest;
      const relative = manifest?.entrypoints?.[component];
      if (!isHex64(manifest?.archive?.sha256) || !isHex64(release?.entrypointSha256) ||
          !isHex64(manifest?.manifestFingerprint) ||
          release.applicationManifestFingerprint !== manifest.manifestFingerprint ||
          typeof relative !== 'string' || relative.split('/').some((s) => !s || s === '.' || s === '..' || /[\\:\0]/.test(s)) ||
          release.entrypointPath !== `/opt/gjc-remote/releases/${manifest.archive.sha256}/${relative}`) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const part = (restart, link) => {
        const rendered = renderRelease(restart, release, op);
        const resourceDescriptor = expectedDescriptor(component === 'bot' ? rendered :
          { template: unitTemplates.daemonTemplate, dropin: rendered.dropin }, link);
        return Object.freeze({ resourceDescriptor: Object.freeze(resourceDescriptor),
          resourceFingerprint: linuxServiceResourceFingerprint(resourceDescriptor) });
      };
      return Object.freeze({ trial: part('no', 'absent'), final: part('on-failure', 'owned') });
    },

    // The initial Linux install has no prepared journal authority yet. This
    // deliberately narrower, write-free probe cannot admit an active head.
    probeInitialInstall() {
      const op = 'probe_linux_install_absence';
      assertNoPendingTail(op);
      const journal = session.readJournal();
      if (journal.entries.length !== 0 && !isServiceTransactionSettled(journal.entries.at(-1))) {
        fail('SERVICE_PENDING', op, serviceControllerWrites);
      }
      return withScopes('read-existing', op, (scopes) => observeInitialInstall(scopes, op));
    },

    /**
     * Read-only OS observation: native object snapshots, manager state, boot
     * identity, derived platform state, and the resource fingerprint. No
     * writes, no journal appends. platformPhase describes configuration and
     * activation, not liveness; manager ActiveState/SubState/MainPID carry
     * the runtime observation. Object file bytes remain native Buffers.
     */
    probe() {
      const latest = journalState().latest;
      // Only the explicit prepared admission may seed a physical baseline.
      // Once a transaction has crossed its first durable edge, a public probe
      // is observational and must remain capture-free (especially on a fresh
      // controller recovering an active transaction).
      return probeWith('probe_linux_service', latest.phase === 'prepared' && latest.substep === 'none');
    },

    /**
     * Publishes the T-marked suppressed resource: removes only the
     * proof-owned enablement link, independently publishes the Restart=no
     * unit/drop-in carrying the release fingerprint, runs the global
     * daemon-reload as its own action, and revalidates every referenced sibling instance's
     * effective ExecStart/proof before and after. Idempotent across exact
     * crash replay; anything outside the declared before/after pair fails
     * closed.
     */
    publishSuppressedResource(input) {
      const op = 'publish_suppressed_resource';
      if (!exactKeys(input, ['phase', 'release', 'expectedCurrentSha256', 'siblings'])) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const { phase, release, expectedCurrentSha256, siblings } = input;
      if ((phase !== 'transition-marker-intent' && phase !== 'resource-published') ||
          (expectedCurrentSha256 !== null && !isHex64(expectedCurrentSha256)) ||
          !exactKeys(release, ['entrypointPath', 'applicationManifestFingerprint']) ||
          !absoluteUnitPath(release.entrypointPath) ||
          !isHex64(release.applicationManifestFingerprint)) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      return publishResource({ phase, restart: 'no', release, expectedCurrentSha256, siblings }, op);
    },

    /**
     * The executable trial: persists trial-start-intent, invokes fixed-argv
     * `systemctl start <exact-unit>`, then requires a NEW InvocationID plus
     * MainPID/start time, cgroup membership, and exact executable lineage
     * before journaling trial-start-observed. A zero exit without a new
     * invocation fails the trial.
     */
    async startTrial(input = {}) {
      const op = 'start_trial';
      if (!plain(input) ||
          Reflect.ownKeys(input).some((key) => key !== 'expectedResourceFingerprint')) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      if (Object.hasOwn(input, 'expectedResourceFingerprint') &&
          !isHex64(input.expectedResourceFingerprint)) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const transaction = assertHead(op, [
        { phase: 'transition-marker-intent', substep: 'observed' },
        { phase: 'resource-published', substep: 'observed' },
        { phase: 'quiescent', substep: 'observed' },
        { phase: 'trial-start-intent', substep: 'intent' },
        { phase: 'trial-start-intent', substep: 'action' },
      ], (discriminator) => discriminator === 'trial-start-intent:start_trial');
      requireLiveIdentityReceipts(op);
      const pendingStartAction = transaction.phase === 'trial-start-intent' && transaction.substep === 'action';
      if (pendingStartAction &&
          actionDiscriminators.get(transaction.transactionFingerprint) !== 'trial-start-intent:start_trial') {
        fail('SERVICE_PENDING', op, serviceControllerWrites);
      }
      const before = probeWith(op);
      assertCompleteResourceReceipts(component, op, { objects: before.objects });
      // The trialed release is proven from the published bytes themselves.
      const releaseFingerprint = parseReleaseFingerprint(before.objects, component);
      if (releaseFingerprint === null ||
          (releaseFingerprint !== transaction.candidate.applicationManifestFingerprint &&
            releaseFingerprint !== transaction.old.applicationManifestFingerprint)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      // Candidate trials bind the journal-declared T fingerprint; predecessor
      // restoration trials the old release under the identical suppressed
      // state and the caller pins it with an explicit fingerprint.
      const expectedResource = transaction.transition.platformResourceFingerprint;
      if (releaseFingerprint === transaction.old.applicationManifestFingerprint &&
          releaseFingerprint !== transaction.candidate.applicationManifestFingerprint &&
          !Object.hasOwn(input, 'expectedResourceFingerprint')) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      if (Object.hasOwn(input, 'expectedResourceFingerprint') &&
          input.expectedResourceFingerprint !== expectedResource) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      if (!transactionResourcePredicate(transaction, 'trial', before.resourceFingerprint,
        Object.hasOwn(input, 'expectedResourceFingerprint')
          ? input.expectedResourceFingerprint : undefined)) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      verifyExactState(before, 'trial', expectedResource, op);
      const manager = before.manager;
      const preMainPid = parseShowPid(manager.MainPID);
      if ((!pendingStartAction && manager.ActiveState !== 'inactive' && manager.ActiveState !== 'failed') ||
          (!pendingStartAction && preMainPid !== 0)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
      }
      const cgroupBefore = nativeCall('read_linux_service_cgroup', names.cgroupPath);
      if (!pendingStartAction && cgroupBefore !== null &&
          (cgroupMemberFingerprint(cgroupBefore) === null || cgroupBefore.processCount !== 0)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
      }
      const bootId = before.bootId;
      if (pendingStartAction) {
        if (trialJournalContext === null || trialJournalContext.transactionId !== transaction.transactionId ||
            trialJournalContext.bootId !== bootId || trialJournalContext.resourceFingerprint !== expectedResource) {
          fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
        }
      } else {
        const cursor = journalCursor(names.unitName, op);
        const boundaryMs = nowMs();
        if (!Number.isSafeInteger(boundaryMs) || boundaryMs < 0 ||
            (cursor !== '' && (!CURSOR_VALUE.test(cursor) || cursor.length > LINUX_SERVICE_CONTROLLER_LIMITS.argvElementBytes - 16))) {
          fail('SERVICE_INVALID', op, serviceControllerWrites);
        }
        trialJournalContext = {
          transactionId: transaction.transactionId, resourceFingerprint: expectedResource, bootId,
          preStartCursor: cursor, boundaryMs, boundaryRecord: originalJournalRecord(bootId, cursor, op),
          trial: null, trialFingerprint: null, records: [],
        };
        startupContext = null;
      }
      const { preStartCursor: cursor, boundaryMs } = trialJournalContext;
      const preInvocation = pendingStartAction ? '' : (manager.InvocationID ?? '');
      let freshAction = null;
      if (!(pendingStartAction && manager.ActiveState === 'active' &&
            INVOCATION_ID.test(manager.InvocationID ?? '') && preMainPid > 0)) {
        if (!(journalState().latest.phase === 'trial-start-intent' &&
              (journalState().latest.substep === 'intent' || journalState().latest.substep === 'action'))) {
          journalAppend('trial-start-intent', 'intent');
        }
        if (journalState().latest.substep === 'intent') {
          const action = journalAppend('trial-start-intent', 'action');
          if (firstInstall && transaction.operation === 'install' && transaction.old.disposition === 'absent' &&
              transaction.phase === 'transition-marker-intent' && transaction.substep === 'observed') {
            freshAction = action.transactionFingerprint;
          }
          actionDiscriminators.set(
            journalState().latest.transactionFingerprint,
            'trial-start-intent:start_trial',
          );
        }
        const started = runArgv([SYSTEMCTL, 'start', names.unitName], op);
        if (started.code !== 0) {
          fail('SERVICE_IO_FAILED', op, serviceControllerWrites, false, 'invocation-not-observed');
        }
      }
      let observed = null;
      for (let attempt = 0; attempt < LINUX_SERVICE_CONTROLLER_LIMITS.startPollAttempts; attempt += 1) {
        const managerAfter = showUnit(names.unitName, op);
        const pid = parseShowPid(managerAfter.MainPID);
        if (managerAfter.InvocationID !== undefined &&
            INVOCATION_ID.test(managerAfter.InvocationID) &&
            managerAfter.InvocationID !== preInvocation &&
            pid !== null && pid > 0 && managerAfter.ActiveState === 'active') {
          observed = { managerAfter, pid, polls: attempt + 1 };
          break;
        }
        await sleepMs(LINUX_SERVICE_CONTROLLER_LIMITS.startPollMs);
      }
      if (observed === null) {
        // Zero exit without a new invocation is a failed trial (for example a
        // skipped condition), never a start receipt.
        trialFailure('start', 'invocation-missing', op);
      }
      const { managerAfter, pid } = observed;
      const policyFailure = loadedPolicyFailure(managerAfter, effectivePolicyFor(before.objects, op), typedManager);
      if (policyFailure !== null) trialFailure('start', policyFailure, op, false, 'resource-drift');
      if (managerAfter.SubState !== 'running') trialFailure('start', 'substate', op);
      if (managerAfter.Slice !== SLICE_NAME) trialFailure('start', 'slice', op);
      if (managerAfter.ControlGroup !== names.controlGroup) trialFailure('start', 'control-group', op);
      if (managerAfter.NeedDaemonReload !== 'no') trialFailure('start', 'reload', op);
      const execTimestamp = parseExecTimestamp(managerAfter.ExecMainStartTimestamp);
      // Second-resolution manager timestamps get one second of quantization
      // allowance against the captured boundary.
      if (execTimestamp === null) trialFailure('start', 'timestamp-invalid', op);
      if (execTimestamp + 1000 < boundaryMs) trialFailure('start', 'timestamp-before', op);
      const checkedAt = nowMs();
      if (execTimestamp > checkedAt + 1000) trialFailure('start', 'timestamp-after', op);
      const botStart = botRules ? await readBotStart(op, observed, bootId) : null;
      let facts = botStart === null ? nativeCall('read_process_facts', pid) : botStart.facts;
      let delayedStart = null;
      if (freshAction !== null) {
        facts = snapshotStartFacts(facts, op);
        if (facts.state === 'D') {
          delayedStart = await waitForStartProcess(op, observed, facts, freshAction, bootId, boundaryMs, checkedAt);
          facts = delayedStart.facts;
          delayedStart.checkTime();
        }
      }
      if (facts === null) trialFailure('start', 'process-absent', op, true);
      if (!exactKeys(facts, PROCESS_FACTS_KEYS)) trialFailure('start', 'process-shape', op, true);
      if (processFactsFingerprint([facts], () => trialFailure('start', 'process-state', op, true)) === null) {
        trialFailure('start', 'process-facts', op, true);
      }
      if (facts.executable !== configuration.runtimePath || facts.owner !== expectedOwner) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      const tree = botStart?.tree ?? nativeCall('enumerate_process_tree', pid, facts.startTime, facts.executable, facts.owner);
      delayedStart?.checkTime();
      if (!exactKeys(tree, ['processes', 'treeFingerprint', 'processCount']) ||
          !Array.isArray(tree.processes) || tree.processCount !== tree.processes.length ||
          tree.processes[0]?.pid !== pid || !isHex64(tree.treeFingerprint) ||
          processFactsFingerprint(tree.processes) === null) {
        fail('SERVICE_INVALID', op, serviceControllerWrites, true);
      }
      const cgroup = botStart?.cgroup ?? nativeCall('read_linux_service_cgroup', names.cgroupPath);
      delayedStart?.checkTime();
      if (cgroup === null) trialFailure('start', 'cgroup-absent', op, true);
      if (!exactKeys(cgroup, CGROUP_KEYS)) trialFailure('start', 'cgroup-shape', op, true);
      if (!exactKeys(cgroup.identity, ['device', 'inode'])) trialFailure('start', 'cgroup-identity', op, true);
      if (!cgroup.processes.some((process) => process.pid === pid)) trialFailure('start', 'cgroup-main', op, true);
      if (cgroupMemberFingerprint(cgroup, () => trialFailure('start', 'cgroup-state', op, true)) === null) {
        trialFailure('start', 'cgroup-members', op, true);
      }
      const treeFailure = cgroupTreeFailure(cgroup, tree, pid);
      if (treeFailure !== null) trialFailure('start', treeFailure, op, true);
      if (delayedStart !== null) {
        delayedStart.checkIdentity(snapshotStartFacts(tree.processes[0], op));
        delayedStart.checkIdentity(snapshotStartFacts(cgroup.processes.find((p) => p.pid === pid), op));
        delayedStart.checkManager();
      }
      journalAppend('trial-start-observed', 'observed', delayedStart);
      const trialTransactionFingerprint = journalState().latest.transactionFingerprint;
      const trial = freezeDeep({
        unitName: names.unitName,
        bootId,
        boundaryMs,
        preStartCursor: cursor,
        invocationId: managerAfter.InvocationID,
        mainPid: pid,
        mainStartTime: facts.startTime,
        executable: facts.executable,
        owner: facts.owner,
        cgroupPath: names.cgroupPath,
        cgroupIdentity: freezeDeep({ ...cgroup.identity }),
        treeFingerprint: tree.treeFingerprint,
        cgroupTreeFingerprint: cgroup.treeFingerprint,
        cgroupMemberFingerprint: cgroupMemberFingerprint(cgroup),
        transactionFingerprint: trialTransactionFingerprint,
        resourceFingerprint: expectedResource,
        releaseFingerprint,
      });
      const launch = managerExecArgv(managerAfter.ExecStart);
      if (launch === null || launch.length !== 2 || launch[0] !== configuration.runtimePath ||
          !absoluteUnitPath(launch[1])) fail('SERVICE_INVALID', op, serviceControllerWrites);
      trialJournalContext.trial = trial;
      trialJournalContext.entrypointPath = launch[1];
      trialJournalContext.configurationFingerprint = serviceConfigurationFingerprint(configuration, { component, platform: 'linux' });
      trialJournalContext.resourceDescriptor = freezeDeep({ ...before.resourceDescriptor });
      trialJournalContext.trialFingerprint = canonicalJsonHash(trial);
      return trial;
    },

    /**
     * The 60-second current-run startup gate. Platform epoch revalidation is
     * continuous; application evidence arrives through the injected observer
     * which returns null until its markers exist, or an exact evidence
     * fingerprint plus closed connectivity observation. The proof is persisted
     * before startup-observed is journaled. Startup evidence is current-run
     * only and never a live-health claim.
     */
    async runStartupGate(input) {
      const op = 'run_startup_gate';
      if (!exactKeys(input, ['trial', 'observeApplication'])) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const { trial, observeApplication } = input;
      if (typeof observeApplication !== 'function') fail('SERVICE_INVALID', op, serviceControllerWrites);
      const transaction = assertHead(op, [
        { phase: 'trial-start-observed', substep: 'observed' },
        { phase: 'starting', substep: 'intent' },
      ]);
      validateTrialContext(trial, op);
      if (trialJournalContext === null || trialJournalContext.trialFingerprint !== canonicalJsonHash(trial)) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
      }
      if (trial.transactionFingerprint !== transaction.transactionFingerprint ||
          trial.resourceFingerprint !== transaction.transition.platformResourceFingerprint) {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      journalAppend('starting', 'intent');
      const deadline = trial.boundaryMs + LINUX_SERVICE_CONTROLLER_LIMITS.startupWindowMs;
      let evidence = null;
      const reject = (check) => trialFailure('startup', check, op, false, 'epoch-lost');
      const read = botRules ? readAwake(trial, reject, op) : nativeCall;
      const checkRound = () => {
        const live = liveEpoch(op, read);
        checkTrialProcess(live, trial, reject);
        if (nativeCall('read_boot_id') !== trial.bootId) {
          trialFailure('startup', 'boot', op, false, 'boot-mismatch');
        }
        const cgroup = read('read_linux_service_cgroup', trial.cgroupPath);
        checkTrialGroup(cgroup, trial, reject, false);
        const tree = read('enumerate_process_tree', trial.mainPid,
          trial.mainStartTime, trial.executable, trial.owner);
        const failure = cgroupTreeFailure(cgroup, tree, trial.mainPid);
        if (failure !== null) reject(failure);
      };
      for (;;) {
        let awake = true;
        try { checkRound(); } catch (error) {
          if (error !== DISK_WAIT) throw error;
          awake = false;
        }
        const observed = awake ? await observeApplication(freezeDeep({ ...trial })) : null;
        if (observed !== null) {
          if (!exactKeys(observed, ['applicationEvidenceFingerprint', 'connectivityObservation']) ||
              !isHex64(observed.applicationEvidenceFingerprint) ||
              !SERVICE_STATUS_VALUES.connectivityObservation.includes(observed.connectivityObservation)) {
            fail('SERVICE_INVALID', op, serviceControllerWrites);
          }
          evidence = observed;
          break;
        }
        const now = nowMs();
        if (!Number.isSafeInteger(now) || now >= deadline) {
          fail('SERVICE_STARTUP_TIMEOUT', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
        }
        await sleepMs(LINUX_SERVICE_CONTROLLER_LIMITS.stopPollMs);
      }
      const observedAtMs = nowMs();
      if (!Number.isSafeInteger(observedAtMs) || observedAtMs < trial.boundaryMs ||
          observedAtMs > deadline) {
        fail('SERVICE_STARTUP_TIMEOUT', op, serviceControllerWrites, false, 'startup-receipt-invalidated');
      }
      // Final linearization check: the observer may have awaited while the
      // service restarted or the host rebooted.  Never publish its evidence
      // until the complete platform epoch and log boundary is re-queried.
      assertFinalEpoch(op, trial);
      // The epoch checks above intentionally do not carry a manager policy
      // snapshot. Re-read the complete normalized manager view after them so
      // startup-observed cannot certify a restarted or drifted trial unit.
      const finalObservation = probeWith(op);
      verifyExactState(finalObservation, 'trial', transaction.transition.platformResourceFingerprint, op);
      // The normalized manager/resource probe is not itself an epoch proof:
      // systemd may restart the unit while it is being read.  Re-read every
      // runtime identity and retained original journal evidence after that probe, and
      // publish no startup receipt unless both boundaries describe one
      // uninterrupted trial epoch.
      assertFinalEpoch(op, trial);
      let proof;
      try {
        // The startup proof binds the exact release under trial: the
        // candidate's final resource proof, or the exact old resource proof
        // for a predecessor restoration trial.
        const bindsCandidate = trial.releaseFingerprint ===
          transaction.candidate.applicationManifestFingerprint;
        const bindsOld = transaction.old.applicationManifestFingerprint !== null &&
          trial.releaseFingerprint === transaction.old.applicationManifestFingerprint;
        if (!bindsCandidate && !bindsOld) fail('SERVICE_INVALID', op, serviceControllerWrites);
        proof = buildServiceStartupProof({
          component,
          serviceKey,
          platform: 'linux',
          architecture,
          serviceGeneration: transaction.serviceGeneration,
          transactionId: transaction.transactionId,
          resourceProof: bindsCandidate
            ? transaction.final.resourceProof
            : transaction.old.resourceProof,
          applicationManifestFingerprint: trial.releaseFingerprint,
          bootFingerprint: bootFingerprint(trial.bootId),
          processEpochFingerprint: processEpochFingerprint(trial),
          platformEvidenceFingerprint: platformEvidenceFingerprint({
            unitName: trial.unitName,
            transactionFingerprint: trial.transactionFingerprint,
            invocationId: trial.invocationId,
            mainPid: trial.mainPid,
            cgroupPath: trial.cgroupPath,
            cgroupIdentity: trial.cgroupIdentity,
            cgroupTreeFingerprint: trial.cgroupTreeFingerprint,
            cgroupMemberFingerprint: trial.cgroupMemberFingerprint,
            preStartCursor: trial.preStartCursor,
          }),
          applicationEvidenceFingerprint: evidence.applicationEvidenceFingerprint,
          platformState: buildServicePlatformState('linux', 'trial'),
          startBoundaryMs: trial.boundaryMs,
          observedAtMs,
          expiresAtMs: deadline,
          startupEvidence: 'fresh-current-epoch',
          connectivityObservation: evidence.connectivityObservation,
        });
      } catch {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      session.publishStartupProof(proof, session.readStartupProof());
      startupContext = freezeDeep({ ...trial });
      journalAppend('startup-observed', 'observed');
      return freezeDeep({ startupProof: proof });
    },

    /**
     * First post-gate activation action: publishes the final
     * Restart=on-failure resource while the enablement link stays absent,
     * reloads, and revalidates siblings. Requires a fresh same-epoch startup
     * receipt; a new process epoch invalidates the receipt and recovery
     * resuppresses/retrials instead.
     */
    armFinalRestart(input) {
      const op = 'arm_final_restart';
      removalTombstones = new Map();
      if (!exactKeys(input, ['release', 'siblings'])) fail('SERVICE_INVALID', op, serviceControllerWrites);
      const { release, siblings } = input;
      if (!exactKeys(release, ['entrypointPath', 'applicationManifestFingerprint']) ||
          !absoluteUnitPath(release.entrypointPath) ||
          !isHex64(release.applicationManifestFingerprint)) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const allowedActionTargets = new Set(['template',
        component === 'bot' ? 'bot-unit-publish' : 'dropin-publish', 'reload-arm']);
      let transaction = assertHead(op, [
        { phase: 'startup-observed', substep: 'observed' },
        { phase: 'activation-observed', substep: 'intent' },
        { phase: 'activation-observed', substep: 'action' },
      ], (discriminator) => discriminator.startsWith('activation-observed:') &&
        allowedActionTargets.has(actionTarget(discriminator)));
      const pending = pendingAction(op, allowedActionTargets);
      let replayTarget = null;
      if (pending !== null) {
        withScopes('mutate', op, (scopes) => {
          replayTarget = dispatchPendingAction(scopes, 'activation-observed', op, pending);
        });
        transaction = journalState().latest;
      }
      requireLiveIdentityReceipts(op);
      assertFreshReceipt(op, transaction, transaction.transition.platformResourceFingerprint);
      validateSiblings(siblings, op);
      assertTemplateReferencedNowhere(op);
      const rendered = renderFor('on-failure', release, transaction, op);
      const trialRendered = renderFor('no', release, transaction, op);
      const expectedCurrentSha256 = sha256hex(
        component === 'bot' ? trialRendered.unit : trialRendered.dropin,
      );
      const siblingBefore = snapshotSiblings(siblings, op);
      withScopes('mutate', op, (scopes) => {
        const current = readAllObjects(scopes, op);
        assertCompleteResourceReceipts(component, op, { objects: current, replayTarget });
        const currentFingerprint = linuxServiceResourceFingerprint(observedDescriptor(current));
        const trialResource = transactionResourcePredicate(transaction, 'trial', currentFingerprint, undefined);
        const replayedFinalReload = (replayTarget === 'reload-arm') &&
          currentFingerprint === linuxServiceResourceFingerprint(expectedDescriptor(
            component === 'bot'
              ? { unit: rendered.unit }
              : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin },
            'absent',
          ));
        if (!(replayTarget === 'bot-unit-publish' || replayTarget === 'dropin-publish') &&
            !trialResource && !replayedFinalReload) {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
        }
        ensureTemplateExact(scopes, 'activation-observed', op);
        const link = readObject(scopes.instanceScope, 'enablement-link', op);
        if (!linkAbsent(link)) {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
        }
        if (replayTarget !== 'reload-arm') {
          if (component === 'bot') {
            const before = readObject(scopes.instanceScope, 'bot-unit', op);
            applyUnitBytes(scopes.instanceScope, 'activation-observed', 'bot-unit', rendered.unit, before, expectedCurrentSha256, op);
          } else {
            const before = readObject(scopes.instanceScope, 'daemon-dropin', op);
            applyUnitBytes(scopes.instanceScope, 'activation-observed', 'daemon-dropin', rendered.dropin, before, expectedCurrentSha256, op);
          }
        }
        if (replayTarget !== 'reload-arm') {
          actionMutation('activation-observed', op,
            () => daemonReload(op),
            () => showUnit(names.unitName, op).NeedDaemonReload === 'no',
            'activation-observed:daemon-reload:arm');
        }
      });
      const siblingAfter = snapshotSiblings(siblings, op);
      assertSiblingsUnchanged(siblingBefore, siblingAfter, op);
      const finalFingerprint = linuxServiceResourceFingerprint(expectedDescriptor(
        component === 'bot'
          ? { unit: rendered.unit }
          : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin },
        'owned',
      ));
      if (![
        transaction.transition.expectedAfterResourceFingerprint,
        transaction.transition.expectedBeforeResourceFingerprint,
      ].includes(finalFingerprint)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      const finalObservation = assertFinalActivation(
        op, 'final-restart-armed', linuxServiceResourceFingerprint(expectedDescriptor(
          component === 'bot'
            ? { unit: rendered.unit }
            : { template: unitTemplates.daemonTemplate, dropin: rendered.dropin },
          'absent',
        )),
      );
      return finalObservation;
    },

    /**
     * Boot-activation linearization point: creates only the exact proof-owned
     * multi-user.target.wants link, then queries the complete effective unit
     * and requires the declared final resource fingerprint.
     */
    enableFinal() {
      const op = 'enable_final';
      removalTombstones = new Map();
      const allowedActionTargets = new Set(['link-publish', 'reload-enable']);
      let transaction = assertHead(op, [
        { phase: 'activation-observed', substep: 'observed' },
        { phase: 'activation-observed', substep: 'intent' },
        { phase: 'activation-observed', substep: 'action' },
      ], (discriminator) => discriminator.startsWith('activation-observed:') &&
        allowedActionTargets.has(actionTarget(discriminator)));
      const pending = pendingAction(op, allowedActionTargets);
      if (pending !== null) {
        withScopes('mutate', op, (scopes) => {
          dispatchPendingAction(scopes, 'activation-observed', op, pending);
        });
        transaction = journalState().latest;
      }
      requireLiveIdentityReceipts(op);
      assertFreshReceipt(op, transaction);
      // Boot activation requires the armed final resource first; creating the
      // link over a still-trialing Restart=no resource is refused before any
      // mutation.
      const pre = probeWith(op);
      assertCompleteResourceReceipts(component, op, { objects: pre.objects });
      if (pre.platformPhase === null) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true,
          pre.driftReasons[0] ?? 'resource-drift');
      }
      if (pre.platformPhase !== 'final-restart-armed' && pre.platformPhase !== 'final') {
        fail('SERVICE_STALE', op, serviceControllerWrites, false, 'resource-drift');
      }
      if (!transactionResourcePredicate(transaction, 'final', pre.resourceFingerprint, undefined,
        pre.resourceFingerprint)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      withScopes('mutate', op, (scopes) => {
        const current = readAllObjects(scopes, op);
        // This is the fresh in-scope pre-mutation snapshot.  It must be
        // receipt-complete before the directory/link/reload sequence starts;
        // the post-link snapshot below remains mandatory as well.
        assertCompleteResourceReceipts(component, op, { objects: current });
        ensureEnablementDirectory(scopes, 'activation-observed', op);
        const complete = readAllObjects(scopes, op);
        assertCompleteResourceReceipts(component, op, { objects: complete });
        const link = readObject(scopes.instanceScope, 'enablement-link', op);
        if (linkAbsent(link)) {
          assertIntentionalAbsence('enablement-link', 'activation-observed',
            'activation-observed:publish:enablement-link', op);
          actionMutation('activation-observed', op,
            () => publishObject(scopes.instanceScope, 'enablement-link', null, null, op),
            () => {
              const after = readObject(scopes.instanceScope, 'enablement-link', op);
              return after.state === 'symlink' && after.target === names.linkTarget;
            }, 'activation-observed:publish:enablement-link');
        } else if (link.state !== 'symlink') {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
        } else {
          // A same-target link is still a physical object. Never treat a
          // recreated link as an idempotent enablement success.
          if (!reconcilePendingAction('activation-observed', op, () => {
            const after = readObject(scopes.instanceScope, 'enablement-link', op);
            return after.state === 'symlink' && after.target === names.linkTarget;
          }, 'activation-observed:publish:enablement-link')) requireIdentityReceipt('enablement-link', link, op);
        }
        const postLink = readAllObjects(scopes, op);
        assertCompleteResourceReceipts(component, op, { objects: postLink });
        if (pending === null || actionTarget(pending.discriminator) !== 'reload-enable') {
          actionMutation('activation-observed', op,
            () => daemonReload(op),
            () => showUnit(names.unitName, op).NeedDaemonReload === 'no',
            'activation-observed:daemon-reload:enable');
        }
      });
      const observation = assertFinalActivation(op, 'final', undefined);
      // The committed endpoint must be exactly one of the two
      // transaction-declared resource fingerprints (candidate final, or the
      // exact old final on a predecessor restoration path).
      const declaredEnds = [
        transaction.transition.expectedAfterResourceFingerprint,
        transaction.transition.expectedBeforeResourceFingerprint,
      ].filter((value) => isHex64(value));
      if (!declaredEnds.includes(observation.resourceFingerprint)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      return observation;
    },

    /**
     * Supervisor-first exact stop with bounded lineage proof. Never kills by
     * image name; force is limited to the revalidated systemd cgroup with the
     * exact device/inode/tree CAS. Survivors or ambiguity stay suppressed and
     * surface as manual-cleanup-class failures.
     */
    async stopAndQuiesce(input = {}) {
      const op = 'stop_and_quiesce';
      removalTombstones = new Map();
      if (!plain(input) ||
          Reflect.ownKeys(input).some((key) => key !== 'deadlineMs' && key !== 'expectedResourceFingerprint')) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const deadlineMs = input.deadlineMs ?? LINUX_SERVICE_CONTROLLER_LIMITS.stopDeadlineMs;
      if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 1 ||
          deadlineMs > LINUX_SERVICE_CONTROLLER_LIMITS.stopDeadlineMs ||
          (Object.hasOwn(input, 'expectedResourceFingerprint') &&
            !isHex64(input.expectedResourceFingerprint))) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const transaction = assertHead(op, STOPPABLE_HEADS,
        (discriminator) => discriminator.startsWith('stopping:'));
      requireLiveIdentityReceipts(op);
      const pendingStopAction = transaction.phase === 'stopping' && transaction.substep === 'action';
      const pendingStopDiscriminator = pendingStopAction
        ? actionDiscriminators.get(transaction.transactionFingerprint)
        : null;
      if (pendingStopAction &&
          pendingStopDiscriminator !== 'stopping:stop_and_quiesce' &&
          pendingStopDiscriminator !== 'stopping:terminate-cgroup') {
        fail('SERVICE_PENDING', op, serviceControllerWrites);
      }
      if (!pendingStopAction) journalAppend('stopping', 'intent');
      const before = probeWith(op);
      assertCompleteResourceReceipts(component, op, { objects: before.objects });
      if (before.platformPhase === null) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true,
          before.driftReasons[0] ?? 'resource-drift');
      }
      // The stopped resource must be the exact T state: the
      // journal-declared candidate fingerprint by default, or the
      // caller-pinned exact old T fingerprint when stopping a restored
      // predecessor.
      const expectedResource = transaction.transition.platformResourceFingerprint;
      // Before this transaction has published a unit, the old one is what has to stop.
      const replaced = trialUnitLoaded || transaction.phase !== 'transition-marker-intent';
      if (!transactionResourcePredicate(transaction, 'stopping', before.resourceFingerprint,
        Object.hasOwn(input, 'expectedResourceFingerprint')
          ? input.expectedResourceFingerprint : undefined,
        replaced ? undefined : transaction.transition.expectedBeforeResourceFingerprint ?? undefined)) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      const read = settledRead(op);
      const live = liveEpoch(op, read);
      // A stopping/action head means systemctl stop may already have run.
      // Never issue a second stop when the post-stop state is not provably
      // quiescent; the current root is an unresolved crash boundary.
      const pendingCgroup = pendingStopAction
        ? nativeCall('read_linux_service_cgroup', names.cgroupPath)
        : null;
      if (pendingStopAction && pendingCgroup !== null &&
          cgroupMemberFingerprint(pendingCgroup) === null) {
        fail('SERVICE_PENDING', op, serviceControllerWrites, true, 'tree-not-quiescent');
      }
      if (pendingStopAction &&
          (live !== null || before.manager.ActiveState === 'active' ||
            parseShowPid(before.manager.MainPID) > 0 ||
            (pendingCgroup !== null && pendingCgroup.processCount > 0))) {
        fail('SERVICE_PENDING', op, serviceControllerWrites, true, 'tree-not-quiescent');
      }
      if (live !== null && !lineageMatches(live)) {
        // Never stop a tree that is not the exact T-bound lineage.
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      const beforeCgroup = live === null
        ? pendingCgroup
        : read('read_linux_service_cgroup', names.cgroupPath);
      if (live !== null && (beforeCgroup === null || cgroupMemberFingerprint(beforeCgroup) === null ||
          !beforeCgroup.processes.some((process) => process.pid === live.mainPid) ||
          processFactsFingerprint(live.treeProcesses ?? []) !== processFactsFingerprint(beforeCgroup.processes))) {
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
      }
      let forced = false;
      let terminated = 0;
      if (pendingStopDiscriminator === 'stopping:terminate-cgroup') {
        // A crash after the force action has a distinct replay edge.  Only an
        // exact empty post-state may advance it; never issue a second force or
        // supervisor stop from this head.
        const killedNow = actionMutation('stopping', op, () => {}, () => {
          const after = nativeCall('read_linux_service_cgroup', names.cgroupPath);
          return after === null || (
            cgroupMemberFingerprint(after) !== null && after.processCount === 0
          );
        }, 'stopping:terminate-cgroup');
        if (!killedNow) {
          forced = true;
          terminated = 0;
        }
      } else if (live !== null) {
        if (journalState().latest.substep === 'intent') {
          journalAppend('stopping', 'action');
          actionDiscriminators.set(
            journalState().latest.transactionFingerprint,
            'stopping:stop_and_quiesce',
          );
        }
        stopIssued = true;
        const stopped = runArgv([SYSTEMCTL, 'stop', names.unitName], op);
        if (stopped.code !== 0) fail('SERVICE_IO_FAILED', op, serviceControllerWrites, true);
        const start = nowMs();
        for (;;) {
          const manager = botRules ? showStoppingBot(op) : showUnit(names.unitName, op);
          const cgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
          if (cgroup !== null && cgroupMemberFingerprint(cgroup) === null) {
            fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
          }
          if (cgroup !== null && cgroup.processCount > 0 && beforeCgroup !== null &&
              cgroupMemberFingerprint(cgroup) !== cgroupMemberFingerprint(beforeCgroup)) {
            fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
          }
          const quiet = (manager.ActiveState === 'inactive' || manager.ActiveState === 'failed') &&
            (cgroup === null || cgroup.processCount === 0);
          if (quiet) break;
          if (nowMs() - start >= deadlineMs) {
            const exact = nativeCall('read_linux_service_cgroup', names.cgroupPath);
            if (exact === null) break;
            if (cgroupMemberFingerprint(exact) === null) {
              fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
            }
            if (exact.processCount === 0) break;
            if (!exactKeys(exact, CGROUP_KEYS) ||
                !exactKeys(exact.identity, ['device', 'inode']) ||
                !isHex64(exact.treeFingerprint) || cgroupMemberFingerprint(exact) === null ||
                (beforeCgroup !== null && cgroupMemberFingerprint(exact) !== cgroupMemberFingerprint(beforeCgroup))) {
              fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
            }
            // The stop action has an exact (still-live) observation.  Force
            // termination is a separate native action, never grouped under
            // the systemctl stop edge.
            withScopes('mutate', op, (scopes) => {
              const current = readAllObjects(scopes, op);
              assertCompleteResourceReceipts(component, op, { objects: current });
            });
            journalAppend('stopping', 'observed');
            let killed;
            const killedNow = actionMutation('stopping', op,
              () => {
                killed = nativeCall(
                  'terminate_linux_service_cgroup',
                  names.cgroupPath,
                  exact.identity.device,
                  exact.identity.inode,
                  exact.treeFingerprint,
                );
              },
              () => {
                const after = nativeCall('read_linux_service_cgroup', names.cgroupPath);
                return after === null || after.processCount === 0;
              }, 'stopping:terminate-cgroup');
            if (!killedNow) killed = { tree: 'empty', forced: true, terminated: 0, writes: 0 };
            if (!exactKeys(killed, ['tree', 'forced', 'terminated', 'writes']) ||
                killed.tree !== 'empty' || killed.forced !== true ||
                !Number.isSafeInteger(killed.terminated) || killed.terminated < 0 ||
                killed.terminated > exact.processCount) {
              fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'tree-not-quiescent');
            }
            forced = true;
            terminated = killed.terminated;
            break;
          }
          await sleepMs(LINUX_SERVICE_CONTROLLER_LIMITS.stopPollMs);
        }
      }
      const finalManager = showUnit(names.unitName, op);
      const finalCgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
      if (finalCgroup !== null && cgroupMemberFingerprint(finalCgroup) === null) {
        fail('SERVICE_TREE_SURVIVOR', op, serviceControllerWrites, true, 'tree-not-quiescent');
      }
      if ((finalManager.ActiveState !== 'inactive' && finalManager.ActiveState !== 'failed') ||
          (finalCgroup !== null && finalCgroup.processCount !== 0)) {
        fail('SERVICE_TREE_SURVIVOR', op, serviceControllerWrites, true, 'tree-not-quiescent');
      }
      if (botRules && (finalManager.ActiveState !== 'inactive' || finalManager.SubState !== 'dead')) {
        // A bot that was killed or failed while stopping keeps its unit. The
        // absence check after a removal accepts only a unit that ended cleanly.
        fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
      }
      journalAppend('stopping', 'observed');
      journalAppend('quiescent', 'intent');
      journalAppend('quiescent', 'observed');
      return freezeDeep({ forced, terminated });
    },

    /**
     * Removes the exact owned unit/drop-in/enablement objects after
     * quiescence. The shared daemon template itself is never removed here;
     * see removeSharedTemplate.
     */
    removeResource(input) {
      const op = 'remove_linux_resource';
      if (!exactKeys(input, ['expectedCurrentSha256', 'siblings'])) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const removalHead = journalState().latest;
      if (!(removalHead.phase === 'resource-removed' && removalHead.substep === 'action')) {
        removalTombstones = new Map();
      }
      const { expectedCurrentSha256, siblings } = input;
      if (expectedCurrentSha256 !== null && !isHex64(expectedCurrentSha256)) {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      const allowedActionTargets = new Set(['link-remove',
        component === 'bot' ? 'bot-unit-remove' : 'dropin-remove',
        ...(component === 'daemon' ? ['dropin-directory-remove'] : []), 'reload']);
      assertHead(op, [
        { phase: 'quiescent', substep: 'observed' },
        { phase: 'tombstoned', substep: 'observed' },
        { phase: 'resource-removed' },
      ], (discriminator) => discriminator.startsWith('resource-removed:') &&
        allowedActionTargets.has(actionTarget(discriminator)));
      const pending = pendingAction(op, allowedActionTargets);
      requireLiveIdentityReceipts(op);
      validateSiblings(siblings, op);
      const siblingBefore = snapshotSiblings(siblings, op);
      let replayTarget = null;
      const resolvedRemoval = { value: null };
      withScopes('mutate', op, (scopes) => {
        replayTarget = dispatchPendingAction(scopes, 'resource-removed', op, pending, resolvedRemoval);
        const current = readAllObjects(scopes, op);
        assertCompleteResourceReceipts(component, op, {
          objects: current, replayTarget, resolvedRemoval: resolvedRemoval.value,
        });
        const currentFingerprint = linuxServiceResourceFingerprint(observedDescriptor(current));
        const removalReplayState = replayTarget === 'bot-unit-remove'
          ? component === 'bot' && linkAbsent(current.botUnit) && linkAbsent(current.enablementLink)
          : replayTarget === 'dropin-remove'
            ? component === 'daemon' && current.template?.state === 'file' &&
              current.template.bytes.equals(unitTemplates.daemonTemplate) &&
              linkAbsent(current.dropin) && current.dropinDirectory?.state === 'directory' &&
              linkAbsent(current.enablementLink)
            : replayTarget === 'dropin-directory-remove'
              ? component === 'daemon' && current.template?.state === 'file' &&
                current.template.bytes.equals(unitTemplates.daemonTemplate) &&
                linkAbsent(current.dropin) && linkAbsent(current.dropinDirectory) &&
                linkAbsent(current.enablementLink)
              : false;
        if (!transactionResourcePredicate(journalState().latest, 'resource-removed',
          currentFingerprint, undefined) && !removalReplayState) {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
        }
        const link = readObject(scopes.instanceScope, 'enablement-link', op);
        if (link.state === 'symlink') {
          actionMutation('resource-removed', op,
            () => removeObject(scopes.instanceScope, 'enablement-link', link, op),
            () => linkAbsent(readObject(scopes.instanceScope, 'enablement-link', op)),
            'resource-removed:remove:enablement-link');
        } else if (!linkAbsent(link)) {
          fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'activation-drift');
        } else {
          assertIntentionalAbsence('enablement-link', 'resource-removed',
            'resource-removed:remove:enablement-link', op);
          reconcilePendingAction('resource-removed', op,
            () => linkAbsent(readObject(scopes.instanceScope, 'enablement-link', op)),
            'resource-removed:remove:enablement-link');
        }
        if (component === 'bot') {
          const before = readObject(scopes.instanceScope, 'bot-unit', op);
          removeUnitBytes(scopes.instanceScope, 'resource-removed', 'bot-unit', before, expectedCurrentSha256, op);
        } else {
          const before = readObject(scopes.instanceScope, 'daemon-dropin', op);
          removeUnitBytes(scopes.instanceScope, 'resource-removed', 'daemon-dropin', before, expectedCurrentSha256, op);
          const directory = readObject(scopes.instanceScope, 'daemon-dropin-directory', op);
          if (directory.state === 'directory') {
            actionMutation('resource-removed', op,
              () => removeObject(scopes.instanceScope, 'daemon-dropin-directory', directory, op),
              () => linkAbsent(readObject(scopes.instanceScope, 'daemon-dropin-directory', op)),
              'resource-removed:remove:daemon-dropin-directory');
          } else if (directory.state !== 'absent') {
            fail('SERVICE_MANUAL_CLEANUP', op, serviceControllerWrites, true, 'resource-drift');
        } else {
            reconcilePendingAction('resource-removed', op,
              () => linkAbsent(readObject(scopes.instanceScope, 'daemon-dropin-directory', op)),
              'resource-removed:remove:daemon-dropin-directory');
          }
        }
        if (replayTarget !== 'reload') {
          actionMutation('resource-removed', op,
            () => daemonReload(op),
            () => reloadObserved('resource-removed', op),
            'resource-removed:daemon-reload');
        }
      });
      const siblingAfter = snapshotSiblings(siblings, op);
      assertSiblingsUnchanged(siblingBefore, siblingAfter, op);
      const observation = probeWith(op);
      verifyExactState(observation, 'absent', undefined, op);
      return observation;
    },

    /**
     * Removes the exact invariant daemon template only after the last
     * instance reference is gone. Requires the caller's zero-reference
     * evidence binding the exact on-disk template fingerprint; this service's
     * own reference record must no longer carry a shared-template binding.
     * Drifted or foreign template bytes are never removed. Cross-instance
     * reference enumeration is a confirmed slice-11 store gap; the evidence
     * object is the integration seam for it.
     */
    removeSharedTemplate(input) {
      const op = 'remove_shared_template';
      if (!exactKeys(input, ['evidence'])) fail('SERVICE_INVALID', op, serviceControllerWrites);
      // G004 integration seam: this slice has no store-issued opaque
      // zero-reference receipt/revision.  A caller-shaped {kind,
      // templateFingerprint} object is not authority and must never authorize
      // deleting the shared template.  Keep the operation pending/manual
      // until the store accessor supplies that opaque receipt.
      if (component !== 'daemon') {
        fail('SERVICE_INVALID', op, serviceControllerWrites);
      }
      fail('SERVICE_PENDING', op, serviceControllerWrites, false, 'template-referenced');
    },

    /**
     * Read-only controller-loss/reboot recovery classification. Revalidates
     * the transition proof, activation graph, boot identity, invocation, and
     * tree against the durable journal head and returns the closed recovery
     * classification. It never stops anything by itself and never claims a
     * dead controller stopped a process.
     */
    recoverTrialState() {
      const op = 'recover_trial_state';
      assertActionReplayGate(op);
      const { latest } = journalState();
      const trialPhases = ['trial-start-intent', 'trial-start-observed', 'starting'];
      const preTrialPhases = ['transition-marker-intent', 'quiescent', 'resource-published'];
      const activationPhases = ['startup-observed', 'activation-observed'];
      if (![...trialPhases, ...preTrialPhases, ...activationPhases].includes(latest.phase)) {
        return freezeDeep({ classification: 'not-in-trial', phase: latest.phase });
      }
      // A fresh controller has no trusted physical baseline.  Do not probe
      // native objects and accidentally mint one while classifying recovery.
      if (objectIdentityReceipts.size === 0) {
        return freezeDeep({
          classification: 'manual-cleanup',
          phase: latest.phase,
          reason: 'recreated-resource',
        });
      }
      const observation = probeWith(op, false);
      if (!transactionResourcePredicate(latest, 'recovery',
        observation.platformPhase === 'absent' ? null : observation.resourceFingerprint, undefined)) {
        return freezeDeep({
          classification: 'manual-cleanup',
          phase: latest.phase,
          reason: 'resource-drift',
        });
      }
      // T/activation-graph revalidation: the observed resource must be a
      // closed exact state carrying a release fingerprint this transaction
      // declares (candidate or old); anything else is drift.
      const parsedRelease = parseReleaseFingerprint(observation.objects, component);
      const declaredRelease = parsedRelease !== null &&
        (parsedRelease === latest.candidate.applicationManifestFingerprint ||
          (latest.old.applicationManifestFingerprint !== null &&
            parsedRelease === latest.old.applicationManifestFingerprint));
      const absentResource = observation.platformPhase === 'absent';
      const trialResource = latest.transition.platformResourceFingerprint;
      const predecessorResource = latest.operation !== 'install' &&
        latest.operation !== 'uninstall' &&
        isHex64(latest.transition.expectedBeforeResourceFingerprint) &&
        latest.old.applicationManifestFingerprint !== null &&
        parsedRelease === latest.old.applicationManifestFingerprint &&
        observation.resourceFingerprint === latest.transition.expectedBeforeResourceFingerprint &&
        observation.platformPhase === 'final';
      const declaredResources = new Set([
        trialResource,
        latest.transition.expectedBeforeResourceFingerprint,
        latest.transition.expectedAfterResourceFingerprint,
      ].filter((value) => isHex64(value)));
      const activationResource = latest.phase === 'activation-observed' &&
        declaredResources.has(observation.resourceFingerprint);
      const exactResource = latest.phase === 'activation-observed'
        ? declaredRelease && activationResource &&
          (observation.platformPhase === 'trial' ||
            observation.platformPhase === 'final-restart-armed' ||
            observation.platformPhase === 'final')
        : latest.phase === 'transition-marker-intent' || latest.phase === 'quiescent'
          ? absentResource || predecessorResource
          : declaredRelease && observation.resourceFingerprint === trialResource &&
            observation.platformPhase === 'trial';
      if (!exactResource) {
        return freezeDeep({
          classification: 'manual-cleanup',
          phase: latest.phase,
          reason: 'resource-drift',
        });
      }
      // A predecessor continuation is safe only when this live session has
      // already observed every object it would rely on.  Durable journal
      // bytes and fresh same-content objects are insufficient authority after
      // a restart; return without mutation and require manual cleanup.
      if (predecessorResource && !objectReceiptsPresent(observation.objects,
        component === 'bot'
          ? ['botUnit', 'enablementLink']
          : ['template', 'dropinDirectory', 'dropin', 'enablementLink'])) {
        return freezeDeep({
          classification: 'manual-cleanup',
          phase: latest.phase,
          reason: 'recreated-resource',
        });
      }
      const live = liveEpoch(op);
      let lineage = lineageMatches(live);
      if (lineage && live !== null) {
        const cgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
        lineage = cgroup !== null && cgroupMatchesTree(cgroup, {
          processes: live.treeProcesses,
          treeFingerprint: live.treeFingerprint,
          processCount: live.treeProcesses?.length ?? 0,
        }, live.mainPid);
      }
      if (absentResource && live !== null) {
        return freezeDeep({
          classification: 'manual-cleanup',
          phase: latest.phase,
          reason: 'resource-drift',
        });
      }
      if (latest.phase === 'startup-observed' || latest.phase === 'activation-observed') {
        const receipt = session.readStartupProof();
        if (!receipt.present) {
          return freezeDeep({
            classification: 'manual-cleanup',
            phase: latest.phase,
            reason: 'startup-receipt-invalidated',
          });
        }
        const proof = receipt.value;
        const expectedApplication = proof?.applicationManifestFingerprint;
        const expectedResourceProof = expectedApplication === latest.candidate.applicationManifestFingerprint
          ? latest.final.resourceProof
          : expectedApplication === latest.old.applicationManifestFingerprint
            ? latest.old.resourceProof
            : null;
        if (!plain(proof) || proof.transactionId !== latest.transactionId ||
            proof.component !== component || proof.serviceKey !== serviceKey ||
            proof.platform !== 'linux' || proof.architecture !== architecture ||
            proof.serviceGeneration !== latest.serviceGeneration ||
            !isHex64(expectedResourceProof) || proof.resourceProof !== expectedResourceProof ||
            proof.platformState?.phase !== 'trial') {
          return freezeDeep({
            classification: 'manual-cleanup',
            phase: latest.phase,
            reason: 'startup-receipt-invalidated',
          });
        }
        let evidenceOk = true;
        if (live !== null && lineage) {
          const trialEntry = [...session.readJournal().entries]
            .reverse().find((entry) => entry.phase === 'trial-start-observed' &&
              entry.substep === 'observed');
          if (!trialEntry || startupContext === null ||
              trialEntry.transactionFingerprint !== startupContext.transactionFingerprint) {
            evidenceOk = false;
          } else {
            const currentCgroup = nativeCall('read_linux_service_cgroup', names.cgroupPath);
            const currentTree = {
              processes: live.treeProcesses,
              treeFingerprint: live.treeFingerprint,
              processCount: live.treeProcesses?.length ?? 0,
            };
            try { assertTrialJournal(startupContext, op); }
            catch { evidenceOk = false; }
            evidenceOk = evidenceOk && cgroupMatchesTree(currentCgroup, currentTree, live.mainPid) &&
              proof.platformEvidenceFingerprint === platformEvidenceFingerprint({
                unitName: names.unitName,
                transactionFingerprint: trialEntry.transactionFingerprint,
                invocationId: live.invocationId,
                mainPid: live.mainPid,
                cgroupPath: names.cgroupPath,
                cgroupIdentity: currentCgroup.identity,
                cgroupTreeFingerprint: currentCgroup.treeFingerprint,
                cgroupMemberFingerprint: cgroupMemberFingerprint(currentCgroup),
                preStartCursor: startupContext.preStartCursor,
              });
          }
        }
        const epochOk = live !== null && lineage && evidenceOk &&
          proof.processEpochFingerprint === processEpochFingerprint(live) &&
          proof.bootFingerprint === bootFingerprint(observation.bootId);
        const now = nowMs();
        const fresh = epochOk && Number.isSafeInteger(now) && now <= proof.expiresAtMs;
        if (fresh) {
          return freezeDeep({ classification: 'resume-activation', phase: latest.phase });
        }
        // Reboot, a new invocation, or an expired receipt invalidates the
        // startup evidence; recovery resuppresses, stops the exact tree when
        // provable, and retrials rather than declaring readiness
        // retrospectively.
        if (live === null) {
          return freezeDeep({ classification: 'resuppress-and-retrial', phase: latest.phase });
        }
        return freezeDeep({
          classification: lineage ? 'resuppress-and-retrial' : 'manual-cleanup',
          phase: latest.phase,
          ...(lineage ? {} : { reason: 'resource-drift' }),
        });
      }
      if (preTrialPhases.includes(latest.phase)) {
        // No trial intent was journaled yet: a running tree is unexpected
        // activation that may be stopped only with exact T-bound lineage.
        if (live === null) {
          return freezeDeep({ classification: 'continue', phase: latest.phase });
        }
        return freezeDeep({
          classification: lineage ? 'stop-and-continue' : 'manual-cleanup',
          phase: latest.phase,
          ...(lineage ? {} : { reason: 'resource-drift' }),
        });
      }
      // trial-start-intent / trial-start-observed / starting: no durable gate
      // boundary exists, so a running tree is unexpected activation that may
      // be stopped only with the exact T-bound lineage.
      if (live === null) {
        return freezeDeep({ classification: 'retrial', phase: latest.phase });
      }
      return freezeDeep({
        classification: lineage ? 'stop-and-retrial' : 'manual-cleanup',
        phase: latest.phase,
        ...(lineage ? {} : { reason: 'resource-drift' }),
      });
    },
  };

  // The lifecycle looks up cleanup evidence by the returned object's identity.
  // Register the restricted view itself, not the full service controller behind that view.
  const subject = matchesRunningProjection === null ? api : {
    probe: api.probe, get writes() { return calls.writes; },
  };
  calls = createServiceControllerCallsInternal(Object.freeze({
    ...nativeCalls,
    publish_linux_service_object(...args) {
      if (activePublicationAttempt === null || activePublicationAttempt.objectKind !== args[1]) {
        fail('SERVICE_INVALID', 'publish_linux_service_object', 0);
      }
      // Calls' BEFORE CHECK has now passed. Record actual facade entry, not
      // merely entry to the fallible prepublication guard or journal intent.
      activePublicationAttempt.nativeEntered = true;
      return Reflect.apply(nativeCalls.publish_linux_service_object, undefined, args);
    },
    invoke_linux_service_command: invoke,
  }), subject, [
    'open_linux_service_scope', 'read_linux_service_object',
    'publish_linux_service_object', 'remove_linux_service_object',
    'terminate_linux_service_cgroup', 'invoke_linux_service_command',
  ]);
  return Object.freeze(subject);
}

// Shared with service-linux-bot-recovery.js, which reads the same objects without a controller.
export {
  CGROUP_KEYS, INSTALL_SHOW_PROPERTIES, SNAPSHOT_KEYS, exactKeys, linkAbsent, managerExecArgv, objectNames,
  parseReleaseFingerprint, unitDirective, validLinuxFacts, validLinuxParentIdentity,
};
