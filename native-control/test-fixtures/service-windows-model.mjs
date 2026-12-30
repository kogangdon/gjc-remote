// In-memory model of the Windows service manager, the wrapper process and its log,
// shared by the controller tests and the joined host tests. No SCM, service, file
// or native platform state is touched, and it is not Windows host evidence.
import { createHash } from 'node:crypto';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  buildServiceCursorSet, buildServiceFamilyCursor, buildServiceFileCursor,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  buildWindowsShawlArgv, serializeWindowsCommandLine, windowsServiceConfigFingerprint, windowsServiceName,
  windowsServiceRuntimePolicyFingerprint,
} from '../src/service-windows.js';

export const hash = (value) => createHash('sha256').update(String(value)).digest('hex');
export const hex = (c) => c.repeat(64);
export const roles = Object.freeze({
  management: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1001' }),
  bot: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1002' }),
  recovery: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1003' }),
  daemon: Object.freeze({ kind: 'sid', value: 'S-1-5-21-111111111-222222222-333333333-1004' }),
  system: Object.freeze({ kind: 'sid', value: 'S-1-5-18' }),
});
export const botConfiguration = Object.freeze({
  runtimePath: 'C:\\Program Files\\nodejs\\node.exe', workingDirectory: 'C:\\GJC\\bot',
  homeDirectory: 'C:\\ProgramData\\GJC\\bot', logDirectory: 'C:\\ProgramData\\GJC\\log\\bot',
  channelsConfig: 'C:\\ProgramData\\GJC\\channels.json', expectedHostSetFingerprint: hex('8'), expectedHostCount: 2,
});
export const daemonConfiguration = Object.freeze({
  runtimePath: 'C:\\Program Files\\Bun\\bun.exe', workingDirectory: 'C:\\GJC\\daemon',
  homeDirectory: 'C:\\ProgramData\\GJC\\daemon', logDirectory: 'C:\\ProgramData\\GJC\\log\\daemon',
});
export const shawl = Object.freeze({
  path: 'C:\\ProgramData\\GJC\\shawl\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\shawl.exe',
  sha256: hex('a'), manifestFingerprint: hex('7'), runtimeSha256: hex('b'), entrypointSha256: hex('c'),
});
export const release = (applicationManifestFingerprint = hex('d'), entrypointPath = 'C:\\ProgramData\\GJC\\releases\\current\\bot.js') => ({ entrypointPath, applicationManifestFingerprint });
export const daemonKey = `daemon-host-${'1'.repeat(64)}`;
export const policyFinal = 'restart-3x-10s';

export function launchFor(component = 'bot', serviceKey = 'bot', configuration = component === 'bot' ? botConfiguration : daemonConfiguration, entrypointPath = component === 'bot' ? release().entrypointPath : 'C:\\ProgramData\\GJC\\releases\\current\\daemon.js') {
  const daemon = component === 'daemon';
  const runtimeConfigRoot = daemon ? `${configuration.workingDirectory}\\runtime-config` : null;
  const launch = {
    supervisorPath: shawl.path,
    supervisorSha256: shawl.sha256,
    workingDirectory: configuration.workingDirectory,
    homeDirectory: configuration.homeDirectory,
    runtimePath: configuration.runtimePath,
    runtimeSha256: shawl.runtimeSha256,
    runtimeVersion: daemon ? '1.4.2' : '26.7.0',
    runtimeSourceRevision: daemon ? '744846f844374847c902b5e7fd59b4342a51ef99' : 'b4f23d3619c98bed09af93a21192f6080197a8c6',
    entrypointPath,
    entrypointSha256: shawl.entrypointSha256,
    bootstrapPath: 'C:\\ProgramData\\GJC\\service-bootstrap.js',
    bootstrapSha256: hex('9'),
    bootstrapClosureFingerprint: hex('7'),
    runtimeConfigRoot,
    runtimeConfigRootIdentityFingerprint: daemon ? hex('2') : null,
    runtimeConfigPath: daemon ? `${runtimeConfigRoot}\\.bunfig.toml` : null,
    runtimeConfigSha256: daemon ? 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' : null,
    runtimeConfigIdentityFingerprint: daemon ? hex('3') : null,
    sdkProfilePath: daemon ? 'C:\\ProgramData\\GJC\\daemon-profile' : null,
    scopeFingerprint: hex('4'),
    logDirectory: configuration.logDirectory,
    logAs: component === 'bot' ? 'gjc-remote-bot-wrapper' : `gjc-remote-daemon-${serviceKey}-wrapper`,
    logCmdAs: component === 'bot' ? 'gjc-remote-bot-child' : `gjc-remote-daemon-${serviceKey}-child`,
    channelsConfig: component === 'bot' ? configuration.channelsConfig : null,
    effectiveConfigFingerprint: hex('6'),
    configSourceIdentityFingerprint: hex('5'),
  };
  return Object.freeze({ ...launch, runtimePolicyFingerprint: windowsServiceRuntimePolicyFingerprint(launch, component, serviceKey) });
}

// The fields that the native configuration fingerprint covers. It changes with the
// start type and the failure actions, not only with the launch.
export const win32ConfigFingerprint = windowsServiceConfigFingerprint;

export function serviceResourceDescriptor(component, serviceKey, launch, applicationManifestFingerprint, phase = 'trial', configuration = component === 'bot' ? botConfiguration : daemonConfiguration) {
  const name = windowsServiceName(component, serviceKey);
  const actions = phase === 'final' ? [
    { type: 'restart', delayMs: 10000 }, { type: 'restart', delayMs: 10000 },
    { type: 'restart', delayMs: 10000 }, { type: 'none', delayMs: 0 },
  ] : [];
  const descriptor = {
    name, component, serviceKey, serviceRole: component,
    serviceType: 0x10, startType: phase === 'trial' ? 'demand' : 'auto',
    errorControl: 1, tagId: 0,
    binaryPath: serializeWindowsCommandLine(buildWindowsShawlArgv({ component, serviceKey, launch })),
    loadOrderGroup: '', dependencies: [], accountName: roles[component].value,
    displayName: name, description: `gjc-remote:v1:${applicationManifestFingerprint}`,
    delayedAutoStart: false, failureResetPeriod: phase === 'final' ? 600 : 0,
    failureRebootMessage: '', failureCommand: '',
    failureActionsOnNonCrashFailures: false, failureActions: actions,
    failurePolicy: phase === 'final' ? policyFinal : 'none',
    serviceSidType: 1, requiredPrivileges: [], triggerCount: 0,
    preshutdownTimeout: 180_000, securitySha256: hash('acl'), aclMatches: true,
    accountMatchesRole: true,
    runtimeFingerprint: null,
  };
  return { ...descriptor, configFingerprint: win32ConfigFingerprint(descriptor) };
}

export function copy(value) {
  return value === null ? null : { ...value, runtime: { ...value.runtime }, failureActions: [...value.failureActions], dependencies: [...value.dependencies] };
}

export class FakeWindowsNative {
  constructor({ principals = roles, component = 'bot', serviceKey = 'bot', configuration = botConfiguration, existing = null, stopPending = false, stopPendingPolls = 0, stopAckWrites = 1, mutateOnMutateOpen = false } = {}) {
    this.component = component; this.serviceKey = serviceKey; this.configuration = configuration; this.roles = principals; this.launch = null;
    // Optional application process below the wrapper: { delay, lingers, unreadable, reused }.
    // It appears after `delay` observer opens. After the stop it stays for `lingers` reads,
    // cannot be read for `unreadable` reads, or leaves its PID to another process.
    this.child = null; this.childProcess = null; this.childOpens = 0; this.configDrift = null;
    this.stopPendingMode = stopPending; this.stopPendingPolls = stopPendingPolls; this.stopPendingActive = false; this.stopAckWrites = stopAckWrites;
    this.mutateOnMutateOpen = mutateOnMutateOpen;
    // Queries after a stop request that still see the service running, as with Shawl,
    // which reports the stop from another thread. Null keeps the older direct answers.
    this.lateStop = null; this.lateStopActive = false; this.lateStopLeft = 0;
    // The native setters refuse a stale fingerprint and a service in the wrong state. The
    // joined tests switch this on; the older controller tests drive single steps.
    this.strict = false;
    // Exit code that the manager reports once the wrapper has stopped by itself.
    this.stopExitCode = 0;
    // Queries that report a pending state without a process ID, after a start or at the end of a
    // stop, and opens that still find a deleted service because another program holds it.
    this.startPending = 0; this.startPendingLeft = 0; this.stopTail = 0; this.stopTailLeft = 0;
    this.deleteLingers = 0; this.deletePending = 0;
    this.boot = 'win32:1'; this.service = existing === null ? null : this.normalize(existing); this.process = null; this.nextPid = 5000;
    // Native log observer model: append-only wrapper/child logs, a boot tick
    // clock, and cursor sets built through the shared envelope.
    this.tick = 10_000; this.logs = { wrapper: Buffer.alloc(0), child: Buffer.alloc(0) }; this.cursors = new Map();
    this.readyMode = 'ready'; this.pageBytes = Number.POSITIVE_INFINITY; this.observerSeq = 0;
    this.calls = []; this.writes = 0; this.faults = new Map(); this.facade = Object.freeze(Object.fromEntries([
      'open_win32_service', 'close_win32_service', 'query_win32_service', 'plan_win32_service_resource', 'create_win32_service_disabled',
      'protect_win32_service', 'set_win32_service_marker', 'configure_win32_service_launch',
      'set_win32_service_start_type', 'set_win32_service_failure_actions', 'set_win32_service_failure_actions_flag',
      'start_win32_service', 'stop_win32_service', 'delete_win32_service', 'terminate_win32_service_tree',
      'read_boot_id', 'read_process_facts', 'enumerate_process_tree', 'read_file_facts_no_follow',
      'read_win32_boot_clock', 'open_win32_service_log_observer', 'read_win32_service_log_observer', 'close_service_handle',
    ].map((name) => {
      if (name === 'open_win32_service') return [name, (serviceName, serviceRole, access) => this.open_win32_service(serviceName, serviceRole, this.roles, access)];
      if (name === 'plan_win32_service_resource') return [name, (serviceName, serviceRole, launch, applicationManifestFingerprint, phase) => this.plan_win32_service_resource(serviceName, serviceRole, launch, applicationManifestFingerprint, phase, this.roles)];
      if (name === 'create_win32_service_disabled') return [name, (serviceName, serviceRole, launch, servicePassword) => this.create_win32_service_disabled(serviceName, serviceRole, launch, servicePassword, this.roles)];
      return [name, this[name].bind(this)];
    })));
  }

  normalize(value) {
    const normalized = { serviceType: 0x10, errorControl: 1, tagId: 0, loadOrderGroup: '', dependencies: [], accountName: value.serviceRole, displayName: value.name, delayedAutoStart: false, failureResetPeriod: 0, failureRebootMessage: '', failureCommand: '', failureActionsOnNonCrashFailures: false, serviceSidType: 1, requiredPrivileges: [], triggerCount: 0, preshutdownTimeout: 180_000, securitySha256: hash('acl'), aclMatches: true, accountMatchesRole: true, ...value, runtime: { controlsAccepted: 0, win32ExitCode: 0, serviceExitCode: 0, checkpoint: 0, waitHint: 0, serviceFlags: 0, ...value.runtime } };
    delete normalized.runtimeFingerprint;
    return normalized;
  }

  fault(name, error = { code: 'SERVICE_IO_FAILED', writes: 0 }) { this.faults.set(name, error); }
  call(name, args) {
    this.calls.push([name, ...args]);
    const fault = this.faults.get(name);
    if (fault) { this.faults.delete(name); const error = new Error(`${name} fault`); Object.assign(error, fault); throw error; }
  }
  result(writes = 0, value = undefined) { this.writes += writes; return value === undefined ? { writes } : { ...value, writes }; }
  snapshot() {
    if (this.service === null) return null;
    const service = copy(this.service);
    service.configFingerprint = this.configDrift ?? win32ConfigFingerprint(service);
    // Native snapshots carry only SNAPSHOT_KEYS; descriptor-only identity
    // fields are never reported by query_win32_service.
    delete service.component;
    delete service.serviceKey;
    delete service.runtimeFingerprint;
    delete service.runtime.startTime;
    if (this.process !== null) {
      if (this.stopPendingMode && this.stopPendingActive && this.stopPendingPolls > 0) {
        this.stopPendingPolls -= 1;
        if (this.stopPendingPolls === 0) { this.process = null; service.runtime = { ...service.runtime, state: 'stopped', processId: 0, startTime: '', fingerprint: hash('runtime') }; }
        else service.runtime = { ...service.runtime, state: 'stop-pending', processId: this.process.pid, startTime: this.process.startTime, fingerprint: service.runtime.fingerprint };
      } else if (this.startPendingLeft > 0) { this.startPendingLeft -= 1; service.runtime = { ...service.runtime, state: 'start-pending', processId: 0 };
      } else service.runtime = { ...service.runtime, state: 'running', processId: this.process.pid, startTime: this.process.startTime, fingerprint: service.runtime.fingerprint };
    } else if (service.runtime.processId > 0) {
      // The SCM snapshot reports the wrapper as stopped after controller loss;
      // retain no stale PID that would make the service controller demand process facts.
      service.runtime = { ...service.runtime, state: 'stopped', processId: 0, startTime: '', fingerprint: hash('runtime') };
    }
    delete service.runtime.startTime;
    return service;
  }
  open_win32_service(name, serviceRole, nativeRoles, access) {
    this.call('open_win32_service', [name, serviceRole, nativeRoles, access]);
    if (this.deletePending > 0) { this.deletePending -= 1; if (this.deletePending === 0) this.service = null; }
    if (this.service !== null && this.service.serviceRole !== this.component) {
      const error = new Error('foreign owner'); Object.assign(error, { code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: true }); throw error;
    }
    if (access === 'mutate' && this.mutateOnMutateOpen && this.service !== null) {
      this.mutateOnMutateOpen = false;
      this.configDrift = hash('mutation-between-probes');
    }
    return this.service === null ? null : { name, access };
  }
  close_win32_service(handle) { this.call('close_win32_service', [handle]); return this.result(0); }
  query_win32_service(handle) {
    this.call('query_win32_service', [handle]);
    if (this.lateStopActive && this.process !== null) {
      if (this.lateStopLeft > 0) this.lateStopLeft -= 1;
      else { this.process = null; this.lateStopActive = false; this.service.runtime = { ...this.service.runtime, state: 'stopped', processId: 0, startTime: '', win32ExitCode: this.stopExitCode, fingerprint: hash(`stopped-${this.nextPid}`) };
        if (this.stopTail > 0) { this.stopTailLeft = this.stopTail; this.service.runtime.state = 'stop-pending'; this.service.runtime.fingerprint = hash(`ending-${this.nextPid}`); } }
    } else if (this.stopTailLeft > 0) {
      this.stopTailLeft -= 1;
      if (this.stopTailLeft === 0) { this.service.runtime.state = 'stopped'; this.service.runtime.fingerprint = hash(`stopped-${this.nextPid}`); }
    }
    return this.snapshot();
  }
  plan_win32_service_resource(name, serviceRole, launch, applicationManifestFingerprint, phase, nativeRoles) {
    this.call('plan_win32_service_resource', [...arguments]);
    const descriptor = serviceResourceDescriptor(this.component, this.serviceKey, launch, applicationManifestFingerprint, phase, this.configuration);
    return { descriptor, configFingerprint: descriptor.configFingerprint, writes: 0 };
  }
  create_win32_service_disabled(name, serviceRole, launch, servicePassword, nativeRoles) {
    this.call('create_win32_service_disabled', [...arguments]);
    this.launch = launch;
    this.service = { ...serviceResourceDescriptor(this.component, this.serviceKey, launch, hex('0'), 'trial', this.configuration), startType: 'disabled', description: '', preshutdownTimeout: 10_000, runtime: { state: 'stopped', controlsAccepted: 0, win32ExitCode: 0, serviceExitCode: 0, checkpoint: 0, waitHint: 0, processId: 0, serviceFlags: 0, fingerprint: hash('runtime') } };
    // The published native capability returns its opaque handle directly,
    // without a writes property. Keep physical model effects separate.
    this.writes += 1;
    return { name };
  }
  ended() { return this.process === null && this.service.runtime.state === 'stopped'; }
  expect(name, config, runtime, allowed = true) {
    if (!this.strict || (allowed && config === win32ConfigFingerprint(this.service) && runtime === this.service.runtime.fingerprint)) return;
    throw Object.assign(new Error(`${name} refused`), { code: 'SERVICE_STALE', writes: 0, ambiguous: true });
  }
  protect_win32_service(handle, config, runtime, description) { this.call('protect_win32_service', [handle, config, runtime, description]); this.expect('protect_win32_service', config, runtime, this.service.startType === 'disabled' && this.service.description === ''); this.service.preshutdownTimeout = 180_000; this.service.description = description; return this.result(3); }
  set_win32_service_marker(handle, config, runtime, description) { this.call('set_win32_service_marker', [handle, config, runtime, description]); this.expect('set_win32_service_marker', config, runtime); this.service.description = description; return this.result(1); }
  configure_win32_service_launch(handle, config, runtime, launch) {
    this.call('configure_win32_service_launch', [...arguments].slice(1));
    this.expect('configure_win32_service_launch', config, runtime, this.ended() && ['disabled', 'demand'].includes(this.service.startType));
    this.launch = launch; this.service.binaryPath = serializeWindowsCommandLine(buildWindowsShawlArgv({ component: this.component, serviceKey: this.serviceKey, launch })); this.service.runtimeFingerprint = null; return this.result(1);
  }
  set_win32_service_start_type(handle, config, runtime, type) { this.call('set_win32_service_start_type', [handle, config, runtime, type]); this.expect('set_win32_service_start_type', config, runtime); this.service.startType = type; return this.result(1); }
  set_win32_service_failure_actions(handle, config, runtime, policy) { this.call('set_win32_service_failure_actions', [handle, config, runtime, policy]); this.expect('set_win32_service_failure_actions', config, runtime); this.service.failurePolicy = policy; this.service.failureResetPeriod = policy === 'none' ? 0 : 600; this.service.failureActions = policy === 'none' ? [] : [{ type: 'restart', delayMs: 10000 }, { type: 'restart', delayMs: 10000 }, { type: 'restart', delayMs: 10000 }, { type: 'none', delayMs: 0 }]; return this.result(1); }
  set_win32_service_failure_actions_flag(handle, config, runtime, enabled) { this.call('set_win32_service_failure_actions_flag', [handle, config, runtime, enabled]); this.expect('set_win32_service_failure_actions_flag', config, runtime); this.service.failureActionsOnNonCrashFailures = enabled; return this.result(1); }
  start_win32_service(handle, config, runtime) {
    this.call('start_win32_service', [handle, config, runtime]);
    this.expect('start_win32_service', config, runtime, this.ended() && this.service.startType === 'demand' && this.service.failurePolicy === 'none');
    this.launchProcess();
    return this.result(1);
  }
  // Windows restarts: every process ends, and an automatic service is started again.
  reboot() {
    this.boot = `win32:${Number(this.boot.slice('win32:'.length)) + 1}`; this.tick = 1_000;
    this.process = null; this.childProcess = null; this.lateStopActive = false; this.stopPendingActive = false;
    if (this.service === null) return;
    this.service.runtime = { ...this.service.runtime, state: 'stopped', processId: 0, startTime: '', win32ExitCode: 1077, fingerprint: hash(`booted-${this.boot}`) };
    if (this.service.startType === 'auto') this.launchProcess();
  }
  // Windows applies the restart actions to a wrapper that ended without reporting its stop.
  restartAfterFailure() { if (this.process === null && this.service?.failurePolicy === policyFinal) this.launchProcess(); }
  launchProcess() {
    this.nextPid += 1; this.childProcess = null; this.childOpens = 0; this.startPendingLeft = this.startPending;
    const pid = this.nextPid;
    this.process = { pid, startTime: `start-${pid}`, fingerprint: hash(`epoch-${pid}`), treeFingerprint: hash(`tree-${pid}`), wrapperEpoch: hash(`wrapper-epoch-${pid}`), childEpoch: hash(`child-epoch-${pid}`), logTree: hash(`log-tree-${pid}`),
      binaryPath: this.service.binaryPath };
    this.service.runtime = { ...this.service.runtime, state: 'running', processId: pid, startTime: this.process.startTime, win32ExitCode: 0, fingerprint: hash(this.strict ? `running-${pid}` : 'runtime') };
    this.appendLog('wrapper', `shawl: started ${pid}\n`);
    if (this.readyMode !== 'none') this.appendLog('child', `${JSON.stringify(this.readyEvent(this.readyMode === 'foreign' ? hex('0') : this.process.childEpoch))}\n`);
  }
  appendLog(family, text) { this.logs[family] = Buffer.concat([this.logs[family], Buffer.from(text, 'utf8')]); }
  readyEvent(processEpochFingerprint) {
    const state = this.component === 'bot'
      ? { listener: 'listening', discord: 'connected', expectedHostSetFingerprint: hex('8'), expectedHostCount: 2, connectedHostSetFingerprint: hex('8'), connectedHostCount: 2 }
      : { targetFingerprint: hex('9'), connectionGeneration: 1, attemptedGeneration: 1, acceptedGeneration: 1, registration: 'accepted' };
    if (this.targetFingerprint !== undefined) state.targetFingerprint = this.targetFingerprint;
    return { schemaVersion: 1, kind: 'service-startup-observation', component: this.component, serviceKey: this.serviceKey, processEpochFingerprint, sequence: 1, effectiveConfigFingerprint: this.launch?.effectiveConfigFingerprint ?? hex('6'), configSourceIdentityFingerprint: this.launch?.configSourceIdentityFingerprint ?? hex('5'), state };
  }
  bootFingerprint() { return canonicalJsonHash({ kind: 'windows-boot/v1', bootId: this.boot }); }
  clock() { return { schemaVersion: 1, bootFingerprint: this.bootFingerprint(), tickMs: this.tick, writes: 0 }; }
  epochFields() {
    return this.process === null || (this.child !== null && this.childProcess === null)
      ? { wrapperEpochFingerprint: null, childEpochFingerprint: null, treeFingerprint: null }
      : { wrapperEpochFingerprint: this.process.wrapperEpoch, childEpochFingerprint: this.process.childEpoch, treeFingerprint: this.process.logTree };
  }
  logCursor(consumed) {
    const base = this.component === 'bot' ? 'gjc-remote-bot' : `gjc-remote-daemon-${this.serviceKey}`;
    const family = (name) => {
      const bytes = this.logs[name]; const offset = consumed[name]; const present = bytes.length > 0;
      const prefix = bytes.subarray(0, offset); const partial = offset - (prefix.lastIndexOf(0x0a) + 1);
      return buildServiceFamilyCursor({
        family: name, baseName: `${base}-${name}`, directoryIdentityFingerprint: hash(`dir-${name}`),
        files: present ? [buildServiceFileCursor({ identityFingerprint: hash(`file-${name}`), logicalStartOffset: 0, observedLength: offset, prefixSha256: createHash('sha256').update(prefix).digest('hex') })] : [],
        nextLogicalOffset: offset, partialLineBytes: present ? partial : 0, absenceFingerprint: present ? null : hash(`absent-${name}`),
      });
    };
    const cursor = buildServiceCursorSet({ bootFingerprint: this.bootFingerprint(), serviceKey: this.serviceKey, configFingerprint: this.launch?.effectiveConfigFingerprint ?? hex('6'), families: [family('wrapper'), family('child')] });
    this.cursors.set(cursor.cursorFingerprint, { ...consumed });
    return cursor;
  }
  read_win32_boot_clock() { this.call('read_win32_boot_clock', []); this.tick += 1; return this.clock(); }
  open_win32_service_log_observer(serviceHandle, launch, resumeCursor) {
    this.call('open_win32_service_log_observer', [serviceHandle, launch, resumeCursor]); this.tick += 1;
    if (this.process !== null && this.child !== null && this.childProcess === null) {
      if (this.childOpens >= (this.child.delay ?? 0)) this.childProcess = { pid: this.process.pid + 1000, startTime: `child-${this.process.pid}` };
      this.childOpens += 1;
    }
    let consumed;
    if (resumeCursor === null) consumed = { wrapper: this.logs.wrapper.length, child: this.logs.child.length };
    else {
      consumed = this.cursors.get(resumeCursor.cursorFingerprint);
      if (!consumed || resumeCursor.bootFingerprint !== this.bootFingerprint()) { const error = new Error('cursor CAS'); Object.assign(error, { code: 'SERVICE_STALE', writes: 0 }); throw error; }
    }
    const cursor = resumeCursor ?? this.logCursor(consumed);
    this.observerSeq += 1;
    const handle = { observer: this.observerSeq, consumed: { ...consumed }, cursor, epoch: this.process?.childEpoch ?? null, closed: false };
    return { handle, clock: this.clock(), cursor, ...this.epochFields(), writes: 0 };
  }
  read_win32_service_log_observer(handle, expectedCursorFingerprint, maxBytes) {
    this.call('read_win32_service_log_observer', [handle, expectedCursorFingerprint, maxBytes]);
    const stale = () => { const error = new Error('observer stale'); Object.assign(error, { code: 'SERVICE_STALE', writes: 0 }); throw error; };
    if (handle.closed || expectedCursorFingerprint !== handle.cursor.cursorFingerprint) stale();
    if (handle.epoch !== null && (this.process?.childEpoch ?? null) !== handle.epoch) stale();
    this.tick += 250;
    const beforeCursor = handle.cursor; const chunks = []; let budget = Math.min(maxBytes, this.pageBytes);
    for (const family of ['wrapper', 'child']) {
      const bytes = this.logs[family]; const start = handle.consumed[family]; const take = Math.min(bytes.length - start, budget);
      if (take > 0) { chunks.push({ family, fileIdentityFingerprint: hash(`file-${family}`), logicalOffset: start, bytes: Buffer.from(bytes.subarray(start, start + take)) }); handle.consumed[family] += take; budget -= take; }
    }
    handle.cursor = this.logCursor(handle.consumed);
    const eof = handle.consumed.wrapper === this.logs.wrapper.length && handle.consumed.child === this.logs.child.length;
    return { clock: this.clock(), beforeCursor, afterCursor: handle.cursor, ...this.epochFields(), chunks, eof, continuity: 'complete', writes: 0 };
  }
  close_service_handle(handle) { this.call('close_service_handle', [handle]); handle.closed = true; return this.result(0); }
  stop_win32_service(handle, config, runtime) {
    this.call('stop_win32_service', [handle, config, runtime]);
    this.expect('stop_win32_service', config, runtime);
    if (this.lateStop !== null) { this.lateStopActive = true; this.lateStopLeft = this.lateStop; return this.result(1, this.snapshot()); }
    if (this.stopPendingMode) { this.stopPendingActive = true; this.service.runtime = { ...this.service.runtime, state: 'stop-pending' }; return this.result(this.stopAckWrites, { tree: 'survivor', forced: false, terminated: 0 }); }
    if (!this.retainTree) { this.process = null; this.service.runtime = { ...this.service.runtime, state: 'stopped', processId: 0, startTime: '', fingerprint: hash('runtime') }; }
    return this.result(1, { tree: this.retainTree ? 'survivor' : 'empty', forced: false, terminated: this.retainTree ? 0 : 1 });
  }
  delete_win32_service(handle, config, runtime) { this.call('delete_win32_service', [handle, config, runtime]); this.expect('delete_win32_service', config, runtime, this.ended()); this.deletePending = this.deleteLingers; if (!this.retainAfterDelete && this.deletePending === 0) this.service = null; this.process = null; return this.result(1, { deletionPending: this.retainAfterDelete === true }); }
  terminate_win32_service_tree(handle, config, pid, startTime, executable, owner, treeFingerprint) { this.call('terminate_win32_service_tree', [handle, config, pid, startTime, executable, owner, treeFingerprint]); this.process = null; this.service.runtime = { ...this.service.runtime, state: 'stopped', processId: 0, startTime: '', fingerprint: hash('runtime') }; return this.result(1, { tree: 'empty', forced: true, terminated: 1 }); }
  read_boot_id() { this.call('read_boot_id', []); return this.boot; }
  read_child_facts() {
    const { pid, startTime } = this.childProcess;
    const facts = { pid, startTime, executable: this.child.executable ?? this.configuration.runtimePath, owner: this.roles[this.component].value, state: 'running' };
    if (this.process !== null) return facts;
    if (this.child.unreadable > 0) {
      this.child.unreadable -= 1;
      throw Object.assign(new Error('process is exiting'), { code: 'SERVICE_PROCESS_AMBIGUOUS', writes: 0, ambiguous: true });
    }
    if (this.child.lingers > 0) { this.child.lingers -= 1; return facts; }
    return this.child.reused ? { ...facts, startTime: 'another-process' } : null;
  }
  read_process_facts(pid) { this.call('read_process_facts', [pid]); if (this.childProcess?.pid === pid) return this.read_child_facts(); if (!this.process || this.process.pid !== pid) return null; return { pid, startTime: this.process.startTime, executable: this.launch?.supervisorPath ?? shawl.path, owner: this.roles[this.component].value, state: 'running' }; }
  enumerate_process_tree(pid, startTime, executable, owner) {
    this.call('enumerate_process_tree', [pid, startTime, executable, owner]);
    // The native enumerator refuses a root that has exited; it never reports an empty tree.
    if (!this.process || pid !== this.process.pid) throw Object.assign(new Error('root process exited'), { code: 'SERVICE_TREE_AMBIGUOUS', writes: 0, ambiguous: true });
    // Recovery opens no log observer, so there the child has to appear by the reads of the tree.
    if (this.child?.trees !== undefined && this.childProcess === null) {
      if (this.childOpens >= this.child.trees) this.childProcess = { pid: pid + 1000, startTime: `child-${pid}` };
      this.childOpens += 1;
    }
    if (this.badTree) return { processes: [], processCount: 1, treeFingerprint: this.process.treeFingerprint };
    if (this.childProcess !== null) {
      return { processes: [{ pid, parentPid: 1, startTime, executable, owner }, { ...this.read_child_facts(), parentPid: pid }], processCount: 2, treeFingerprint: hash(`tree-${pid}-with-child`) };
    }
    return { processes: [{ pid, startTime, executable, owner }], processCount: 1, treeFingerprint: this.process.treeFingerprint };
  }
  read_file_facts_no_follow(path) { this.call('read_file_facts_no_follow', [path]); return { path, size: 0, sha256: hash(path) }; }
}
