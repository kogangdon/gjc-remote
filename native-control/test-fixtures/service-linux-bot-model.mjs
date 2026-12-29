// One in-memory host for the joined bot tests: the protected store, the offline
// release, the unit files, systemd 255 and the bot process. The lifecycle, store,
// acquisition, controller, preflight and host under test are the real modules. The
// manager values were measured once on systemd 255 with this unit and a stand-in for
// the bot. The model itself is not Linux host evidence.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { deserialize, serialize } from 'node:v8';
import { managedHostSetFingerprint } from '@gjc-remote/shared/mapping-envelope';
import { linuxBotStartupBinding } from '@gjc-remote/shared/service-startup-observation';
import { createLinuxBotPreflightForTest } from '../src/service-linux-bot-preflight.js';
import { linuxFirstInstallConditionsArgv, linuxFirstInstallShowArgv } from '../src/service-linux.js';
import { linuxServiceAbsenceArgv } from '../src/service-linux-absence-probe.js';
import {
  baseClock, botConfiguration as baseConfiguration, FakeLinuxNative, hex, installProperties, managerDefaults, roles,
} from './service-linux-model.mjs';
import { modeledOfflineNative } from './service-release-model.mjs';
import { FakeServiceNative, nativeError } from './service-store-model.mjs';

export const BOT_UNIT = 'gjc-remote-bot.service';
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
const EXECUTED = Object.freeze({ code: 0, stdout: '', stderr: '', writes: 1 });

export const BOT_HOSTS = Object.freeze({ desk: 'token-of-desk', lab: 'token-of-lab' });
export const botConfiguration = Object.freeze({
  ...baseConfiguration, expectedHostSetFingerprint: managedHostSetFingerprint(new Map(Object.entries(BOT_HOSTS))),
});

// systemd 255 leaves out ExecStart and EnvironmentFiles of a missing unit.
const MISSING_UNIT = Object.freeze({
  Type: '', Restart: 'no', RestartUSec: '100ms', TimeoutStopUSec: '1min 30s', MainPID: '0', UID: '[not set]', NRestarts: '0',
  ExecMainStartTimestamp: '', ExecMainStartTimestampMonotonic: '0', Slice: '', ControlGroup: '', Environment: '', UMask: '0022',
  WorkingDirectory: '', SyslogIdentifier: '', User: '', KillMode: 'control-group', KillSignal: '15', Id: BOT_UNIT,
  Requires: '', Requisite: '', Wants: '', BindsTo: '', PartOf: '', RequiredBy: '', WantedBy: '', Conflicts: '', Before: '',
  After: '', TriggeredBy: '', Description: BOT_UNIT, LoadState: 'not-found', ActiveState: 'inactive', SubState: 'dead',
  FragmentPath: '', DropInPaths: '', UnitFileState: '', RefuseManualStart: 'no', NeedDaemonReload: 'no', ConditionResult: 'no',
  AssertResult: 'no', ConditionTimestampMonotonic: '0', AssertTimestampMonotonic: '0', Conditions: '[unprintable]',
  Asserts: '[unprintable]', StartLimitIntervalUSec: '10s', StartLimitBurst: '5', InvocationID: '',
});

/** One status line of the bot. `hosts` are the connected ones. */
export function botEvent(process, sequence, { listener = 'listening', discord = 'connected', hosts = Object.keys(BOT_HOSTS) } = {}) {
  return JSON.stringify({
    schemaVersion: 1, kind: 'service-startup-observation',
    ...linuxBotStartupBinding({ invocationId: process.invocation, pid: process.pid }), sequence,
    state: { listener, discord, expectedHostSetFingerprint: botConfiguration.expectedHostSetFingerprint,
      expectedHostCount: botConfiguration.expectedHostCount,
      connectedHostSetFingerprint: managedHostSetFingerprint(new Map(hosts.map((host) => [host, '']))), connectedHostCount: hosts.length },
  });
}

// What a healthy bot logs: [milliseconds after the start, message].
const readyLog = (process) => [
  [0, 'HostRegistry: WS server listening on 0.0.0.0:7711'],
  [0, botEvent(process, 1, { listener: 'closed', discord: 'disconnected', hosts: [] })],
  [0, botEvent(process, 2, { discord: 'disconnected', hosts: [] })],
  [0, botEvent(process, 3, { hosts: [] })],
  [0, botEvent(process, 4, { hosts: ['desk'] })],
  [0, botEvent(process, 5)],
];

export class Systemd255Bot extends FakeLinuxNative {
  constructor() {
    super({ component: 'bot', serviceKey: 'bot', configuration: botConfiguration, firstInstall: true });
    this.realAbsenceParents = true;
    this.stopped = null; // The invocation that ended, while its unit still exists.
    this.stopState = 'inactive';
    this.stopAnswers = 0; // Manager answers that still report a stop in progress.
    this.stopping = false;
    this.restarting = false; // Crashed, and systemd waits before it starts the bot again.
    this.startWaits = false; // A start job waits, for example for the network after a boot.
    this.loaded = null; // The unit text of the last reload.
    this.linkLoaded = false; // Whether the boot link existed then. systemd shows it until the next reload.
    this.restarts = 0;
    this.change = null; // Test change of one manager answer.
    this.commands = [];
    this.clock = () => baseClock;
    this.log = readyLog;
    this.pendingLog = [];
    this.messageQueries = 0;
    this.states = null; // Scheduler state for one native read: 'facts', 'tree' or 'cgroup'.
    this.sampling = false;
  }

  // The native reader refuses these objects instead of describing them.
  read_linux_service_object(handle, objectKind) {
    const item = this.object(handle, objectKind);
    if (objectKind === 'bot-dropin-directory' && item !== null) throw nativeError('SERVICE_PENDING', 'read_linux_service_object');
    const unit = this.mapFor().get('bot-unit');
    const trusted = unit?.state === 'file' && unit.identity.mode === 0o100644;
    if (item !== null && ((objectKind === 'bot-unit' && !trusted) ||
        (objectKind === 'enablement-link' && (!trusted || item.target !== `/etc/systemd/system/${BOT_UNIT}`)))) {
      throw nativeError('SERVICE_STALE', 'read_linux_service_object', 0, true);
    }
    return super.read_linux_service_object(handle, objectKind);
  }

  sample(name, read) {
    if (this.sampling) return read();
    const state = this.process === null ? undefined : this.states?.(name);
    this.sampling = true;
    try {
      const value = read();
      if (state !== undefined) for (const process of value.processes ?? [value]) process.state = state;
      return value;
    } finally { this.sampling = false; }
  }

  read_process_facts(pid) { return this.sample('facts', () => super.read_process_facts(pid)); }
  enumerate_process_tree(pid) { return this.sample('tree', () => super.enumerate_process_tree(pid)); }
  read_linux_service_cgroup() { return this.sample('cgroup', () => super.read_linux_service_cgroup()); }

  writeDueLog() {
    while (this.process !== null && this.pendingLog.length > 0 && this.pendingLog[0].at <= this.clock()) {
      const { message, fields } = this.pendingLog.shift();
      this.appendRuntimeJournal({ __REALTIME_TIMESTAMP: String(this.clock() * 1000), MESSAGE: message, ...fields });
    }
  }

  unit() {
    const file = this.mapFor().get('bot-unit');
    return file?.state === 'file' ? file.bytes.toString('utf8') : null;
  }

  manager() {
    const file = this.unit();
    const text = this.loaded ?? file;
    const directive = (name) => text?.split('\n').filter((line) => line.startsWith(`${name}=`))
      .map((line) => line.slice(name.length + 1)).join(' ') ?? '';
    if (text === null) {
      const missing = { ...MISSING_UNIT };
      // Without its file, systemd still knows a running or a failed unit.
      if (this.process !== null) {
        Object.assign(missing, { ActiveState: 'active', SubState: 'running', MainPID: String(this.process.pid),
          UID: roles.bot.value.slice(4), ControlGroup: `/system.slice/${BOT_UNIT}`, InvocationID: this.process.invocation });
      } else if (this.stopped !== null && this.stopState === 'failed') {
        Object.assign(missing, { ActiveState: 'failed', SubState: 'failed', InvocationID: this.stopped });
      }
      this.change?.(missing);
      return missing;
    }
    const enabled = this.mapFor().has('enablement-link') || this.linkLoaded;
    const live = this.process !== null;
    const base = managerDefaults(BOT_UNIT, 'bot', !/^Restart=on-failure$/m.test(text) ? 'trial'
      : enabled ? 'final' : 'final-restart-armed', 'bot');
    if (live) {
      Object.assign(base, { ActiveState: 'active', SubState: 'running', InvocationID: this.process.invocation,
        MainPID: String(this.process.pid), ExecMainStartTimestamp: 'Mon 2024-01-01 00:00:00 UTC' });
    }
    if (text !== file) base.NeedDaemonReload = 'yes';
    if (file === null) base.UnitFileState = 'bad';
    const ran = live || this.stopped !== null;
    Object.assign(base, {
      Id: BOT_UNIT, Conditions: '[unprintable]', Asserts: '[unprintable]',
      ExecStart: `{ path=${botConfiguration.runtimePath} ; argv[]=${directive('ExecStart')} ; ignore_errors=no ; ` +
        'start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }',
      Environment: directive('Environment'), WorkingDirectory: directive('WorkingDirectory'),
      EnvironmentFiles: '/etc/gjc-remote/bot.env (ignore_errors=no)',
      KillSignal: '15', StartLimitIntervalUSec: '10min', NRestarts: String(this.restarts),
      Requires: 'sysinit.target system.slice', Conflicts: 'shutdown.target',
      After: '-.mount basic.target network-online.target sysinit.target system.slice systemd-journald.socket',
      Before: this.linkLoaded ? 'multi-user.target shutdown.target' : 'shutdown.target',
      WantedBy: this.linkLoaded ? 'multi-user.target' : '',
      UID: live ? roles.bot.value.slice(4) : '[not set]', ControlGroup: live ? `/system.slice/${BOT_UNIT}` : '',
      ConditionResult: ran ? 'yes' : 'no', AssertResult: ran ? 'yes' : 'no',
      ConditionTimestampMonotonic: ran ? '1500000' : '0', AssertTimestampMonotonic: ran ? '1500001' : '0',
      ExecMainStartTimestampMonotonic: ran ? '1600000' : '0',
    });
    if (live && this.stopping) {
      Object.assign(base, { ActiveState: 'deactivating', SubState: 'stop-sigterm' });
      this.stopAnswers -= 1;
      if (this.stopAnswers <= 0) this.endProcess();
    }
    if (!live && this.stopped !== null) {
      Object.assign(base, { ActiveState: this.stopState, SubState: this.stopState === 'failed' ? 'failed' : 'dead',
        InvocationID: this.stopped, ExecMainStartTimestamp: 'Mon 2024-01-01 00:00:00 UTC' });
      if (this.restarting) Object.assign(base, { ActiveState: 'activating', SubState: 'auto-restart' });
    }
    this.change?.(base);
    return base;
  }

  endProcess() {
    this.stopped = this.process?.invocation ?? this.stopped;
    this.process = null;
    this.stopping = false;
  }

  /** The process dies. An installed bot is started again after 10 seconds, a trial is not. */
  crash() {
    const installed = /^Restart=on-failure$/m.test(this.loaded);
    this.endProcess();
    Object.assign(this, { restarting: installed, stopState: installed ? 'inactive' : 'failed' });
  }

  reboot({ startWaits = false } = {}) {
    Object.assign(this, { process: null, stopped: null, stopState: 'inactive', stopping: false, restarting: false, loaded: this.unit(),
      linkLoaded: this.mapFor().has('enablement-link'), startWaits: this.unit() !== null && this.mapFor().has('enablement-link') });
    if (!startWaits) this.runWaitingStart();
  }

  // A process keeps the command it was started with, also after a reload.
  begin() {
    super.invoke(['/usr/bin/systemctl', 'start', BOT_UNIT]);
    if (this.process !== null) this.process.launch = /^ExecStart=(.*)$/m.exec(this.loaded ?? this.unit() ?? '')?.[1] ?? null;
  }

  runWaitingStart() {
    if (this.startWaits && this.loaded !== null) this.begin();
    this.startWaits = false;
  }

  terminate_linux_service_cgroup() {
    const { invocation } = this.process;
    const result = super.terminate_linux_service_cgroup();
    Object.assign(this, { stopped: invocation, stopping: false, stopState: 'failed' });
    return result;
  }

  invoke(argv) {
    const [program, action] = argv;
    if (program === '/usr/bin/journalctl') {
      this.writeDueLog();
      if (argv.some((arg) => arg.endsWith(',MESSAGE'))) this.messageQueries += 1;
      return super.invoke(argv);
    }
    const print = (manager, keys) => ({ code: 0, stderr: '', writes: 0,
      stdout: `${Object.entries(manager).filter(([key]) => keys.includes(key)).map(([key, value]) => `${key}=${value}`).join('\n')}\n` });
    if (same(argv, linuxFirstInstallShowArgv(BOT_UNIT)) || same(argv, linuxServiceAbsenceArgv(BOT_UNIT))) {
      const manager = this.manager();
      this.lastInstallShow = manager;
      return print(manager, argv[3].slice('--property='.length).split(','));
    }
    if (same(argv, linuxFirstInstallConditionsArgv(BOT_UNIT))) {
      const records = installProperties(this.lastInstallShow);
      return { code: 0, stderr: '', writes: 0, stdout: records.map((record) => `${JSON.stringify(record)}\n`).join('') };
    }
    assert.equal(program, '/usr/bin/systemctl', `unexpected command: ${argv.join(' ')}`);
    assert.deepEqual(argv.slice(2), action === 'daemon-reload' ? [] : [BOT_UNIT]);
    assert.ok(['start', 'stop', 'daemon-reload', 'reset-failed'].includes(action), `unexpected command: ${argv.join(' ')}`);
    this.commands.push(action);
    if (action === 'reset-failed') {
      if (this.process !== null || this.stopped === null || this.stopState !== 'failed') {
        return { code: 1, stdout: '', stderr: `Unit ${BOT_UNIT} not loaded.\n`, writes: 1 };
      }
      this.stopState = 'inactive';
      // Unless systemd has loaded a boot link, the reset forgets the run and loads a changed
      // unit file. The link on the disk does not matter here.
      if (!this.linkLoaded) Object.assign(this, { stopped: null, loaded: this.unit() ?? this.loaded });
    } else if (action === 'stop') {
      // Without a boot link, a stop also loads a changed unit file.
      if (!this.linkLoaded) this.loaded = this.unit() ?? this.loaded;
      Object.assign(this, { restarting: false, startWaits: false });
      if (this.stopAnswers > 0) this.stopping = true;
      else this.endProcess();
    } else {
      if (action === 'start') this.begin();
      else super.invoke(argv);
      if (action === 'daemon-reload') {
        this.loaded = this.unit();
        this.linkLoaded = this.mapFor().has('enablement-link');
        // systemd forgets the runs and restarts of a unit without a file or without a boot
        // link, unless it still runs or has failed.
        if ((this.loaded === null || !this.mapFor().has('enablement-link')) && this.process === null && this.stopState !== 'failed') {
          Object.assign(this, { stopped: null, restarts: 0 });
        }
      }
      if (action === 'start' && this.process !== null) {
        const started = this.clock();
        this.pendingLog = this.log(this.process).map(([after, message, fields]) => ({ at: started + after, message, fields }));
      }
    }
    return { ...EXECUTED };
  }
}

const RUNTIME_BYTES = Buffer.from('model of the node executable');
export const BOT_ENVIRONMENT = Object.freeze({
  DISCORD_TOKEN: 'secret-discord-token',
  HOST_TOKENS: Object.entries(BOT_HOSTS).map((pair) => pair.join(':')).join(','),
  GJC_BOT_ALLOWED_USERS: '123456789012345678',
  GJC_REMOTE_REQUIRE_ALLOWLIST: '1',
});
export const environmentText = (fields) => Object.entries(fields).map(([key, value]) => `${key}=${value}\n`).join('');

// The files that the preflight reads. `files` and `directories` can be changed by a test.
function createBotFiles() {
  let inode = 100;
  const file = (text, mode) => ({ bytes: Buffer.from(text), mode, inode: ++inode });
  const directory = (mode = 0o755, gid = 0) => ({ mode, gid, uid: 0 });
  const files = new Map([
    ['/etc/gjc-remote/bot.env', file(environmentText(BOT_ENVIRONMENT), 0o600)],
    ['/etc/passwd', file('root:x:0:0:root:/root:/bin/bash\ngjc-bot:x:1001:989::/var/lib/gjc-bot:/usr/sbin/nologin\n', 0o644)],
    [botConfiguration.runtimePath, file(RUNTIME_BYTES, 0o755)],
  ]);
  const directories = new Map(['/', '/usr', '/usr/bin', '/srv', '/var', '/var/lib'].map((path) => [path, directory()]));
  // As on the measured guest: only the group of the bot may pass its working directory.
  directories.set(botConfiguration.workingDirectory, directory(0o750, 989));
  directories.set(botConfiguration.homeDirectory, { mode: 0o700, gid: 989, uid: 1001 });
  const model = { files, directories, file, channels: null, traces: new Set(), closed: 0,
    usedPorts: new Set(), // Held by another account.
    botPort: 7711, botRuns: () => false };
  model.channels = { bytes: Buffer.from(JSON.stringify({ 1: { hostId: 'desk', workDir: '/srv/work' } })), inode: '7' };
  const read = (path, modes) => {
    const value = files.get(path);
    if (value === undefined || !modes.includes(BigInt(value.mode))) throw new Error(`model: ${path} refused`);
    // The content stands in for the change time, which every real write updates.
    return { value, identity: `${value.inode}:${value.mode}:${createHash('sha256').update(value.bytes).digest('hex')}` };
  };
  model.host = {
    readRootFile: (path, modes) => { const { value, identity } = read(path, modes); return { bytes: Buffer.from(value.bytes), identity }; },
    hashRootFile: (path, modes) => {
      const { value, identity } = read(path, modes);
      return { sha256: createHash('sha256').update(value.bytes).digest('hex'), identity };
    },
    lstat(path) {
      const value = directories.get(path);
      if (value === undefined && !files.has(path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
      return { isDirectory: () => value !== undefined, uid: BigInt(value?.uid ?? 0), gid: BigInt(value?.gid ?? 0), mode: BigInt(value?.mode ?? 0) };
    },
    portIsFree: async (port) => model.host.portListeners(port).length === 0,
    portListeners: (port) => [...(model.usedPorts.has(port) ? ['0'] : []), ...(model.botRuns() && port === model.botPort ? ['1001'] : [])],
  };
  const identity = (profile, value, mode) => ({ profile, kind: 'linux-service-object-v1', device: '1', inode: value, mode,
    owner: 'uid:0', securitySha256: hex('e') });
  model.native = {
    open_service_external_root: (path, profile) => ({ handle: { external: path }, profile, absolutePath: path, absence: null, writes: 0,
      rootIdentity: identity('service-bot-config-directory', '6', 0o40750) }),
    read_service_external_object(handle, name) {
      const present = name === 'channels.json' ? model.channels !== null : model.traces.has(name);
      return { kind: present ? 'file' : 'absent', writes: 0,
        identity: present ? identity('service-bot-config-file', model.channels?.inode ?? '8', 0o100640) : null,
        bytes: name === 'channels.json' && present ? model.channels.bytes : null };
    },
  };
  return model;
}

const STORE_WRITES = Object.freeze([
  'open_service_root', 'open_service_directory', 'acquire_service_lock', 'publish_service_file_atomic',
  'remove_service_object_exact', 'publish_service_directory_no_replace', 'begin_service_artifact_write',
  'write_service_artifact_chunk', 'finish_service_artifact_write', 'remove_service_artifact_file_exact',
  'seal_service_directory',
]);
const UNIT_WRITES = Object.freeze(['publish_linux_service_object', 'remove_linux_service_object', 'terminate_linux_service_cgroup']);
const STORE_STATE = Object.freeze(['roots', 'locks', 'identityCounter', 'factCounter', 'totalWrites']);
const SYSTEMD_STATE = Object.freeze(['objects', 'process', 'stopped', 'stopState', 'restarts', 'restarting', 'startWaits', 'loaded', 'linkLoaded', 'invocation',
  'identitySerial', 'journalEntries', 'cursor', 'writes']);

export function createBotModel(release, state = null) {
  const store = new FakeServiceNative();
  const systemd = new Systemd255Bot();
  if (state !== null) {
    const saved = deserialize(state);
    for (const key of STORE_STATE) store[key] = saved.store[key];
    for (const key of SYSTEMD_STATE) systemd[key] = saved.systemd[key];
  }
  const offline = modeledOfflineNative(release, { chunkBytes: 1 << 20 });
  // `refuse(name, args)` may refuse one mutating call before it has any effect.
  const files = createBotFiles();
  const model = { store, systemd, files, release, steps: [], refuse: null, commandWrites: 0, now: baseClock,
    get observed() { return systemd.messageQueries; } };
  systemd.clock = () => model.now;
  files.botRuns = () => systemd.process !== null;
  const step = (name, args) => {
    model.steps.push(name === 'publish_service_file_atomic' || name === 'remove_service_object_exact' ? `${name}:${args[1]}`
      : UNIT_WRITES.includes(name) ? `${name}:${args[1]}` : name);
    return model.refuse?.(model.steps.at(-1), model.steps.length - 1, args) === true;
  };
  const guarded = (owner, name) => [name, (...args) => {
    if (step(name, args)) throw nativeError('SERVICE_IO_FAILED', name);
    return owner.facade[name](...args);
  }];
  model.native = Object.freeze({
    ...store.facade, ...systemd.facade, ...files.native,
    ...Object.fromEntries(STORE_WRITES.map((name) => guarded(store, name))),
    ...Object.fromEntries(UNIT_WRITES.map((name) => guarded(systemd, name))),
    open_service_artifact_source: offline.native.open_service_artifact_source,
    read_service_artifact_chunk: (handle, ...args) => (offline.handles.has(handle) ? offline.native : store.facade)
      .read_service_artifact_chunk(handle, ...args),
    close_service_handle(handle) {
      if (handle?.external !== undefined) { files.closed += 1; return null; }
      if (offline.handles.has(handle)) return offline.native.close_service_handle(handle);
      return (handle?.kind === undefined ? systemd : store).facade.close_service_handle(handle);
    },
  });
  model.invoke = (argv) => {
    const mutates = argv[0] === '/usr/bin/systemctl' && argv[1] !== 'show';
    if (mutates) model.commandWrites += 1;
    if (mutates && step(argv[1], argv)) return { code: 1, stdout: '', stderr: 'refused\n', writes: 1 };
    return systemd.invoke(argv);
  };
  model.preflight = createLinuxBotPreflightForTest({
    runtimeSha256: createHash('sha256').update(RUNTIME_BYTES).digest('hex'), host: files.host,
  });
  model.authorities = () => ({ native: model.native, invoke: model.invoke, preflight: model.preflight,
    clock: () => model.now, sleep: async (ms) => { model.now += ms; } });
  const before = store.totalWrites + systemd.writes;
  model.writes = () => store.totalWrites + systemd.writes - before + model.commandWrites;
  model.save = () => serialize({ store: Object.fromEntries(STORE_STATE.map((key) => [key, store[key]])),
    systemd: Object.fromEntries(SYSTEMD_STATE.map((key) => [key, systemd[key]])) });
  return model;
}

export function botInstallRequest(release) {
  return { schemaVersion: 1, target: { component: 'bot' }, roles, configuration: botConfiguration, source: release.source,
    expected: { serviceGeneration: 0, resourceProof: null, applicationSequenceFloor: 0 } };
}

export function botStatusRequest() {
  return { schemaVersion: 1, target: { component: 'bot' }, roles };
}

export function botUninstallRequest(manifest, applicationSequenceFloor) {
  return { schemaVersion: 1, target: { component: 'bot' }, roles, acceptServiceDisruption: true,
    expected: { serviceGeneration: manifest.serviceGeneration, resourceProof: manifest.resourceProof,
      currentManifestFingerprint: manifest.manifestFingerprint, applicationSequenceFloor } };
}

/** `release` is the new one. */
export function botUpdateRequest(manifest, applicationSequenceFloor, release) {
  return { ...botUninstallRequest(manifest, applicationSequenceFloor), source: release.source };
}

/** `predecessorManifestFingerprint` names the application manifest of the previous release. */
export function botRollbackRequest(manifest, predecessorManifestFingerprint) {
  const { expected: { applicationSequenceFloor, ...expected }, ...request } = botUninstallRequest(manifest, 0);
  return { ...request, expected: { ...expected, predecessorManifestFingerprint } };
}

/** `entry` is the journal entry with the highest number, also when its head was not written. */
export function botRecoverRequest(entry, acceptServiceDisruption = true) {
  return { schemaVersion: 1, target: { component: 'bot' }, roles, acceptServiceDisruption,
    expected: { transactionId: entry.transactionId, journalFingerprint: entry.transactionFingerprint } };
}

// The text of a filled installation slot. It exists only here: a test writes it
// into a temporary copy of the package.
export function botInstallationSlot({ operation, requestSha256, statePath, releasePath }) {
  return `import { readFileSync, writeFileSync } from 'node:fs';
import { deserialize } from 'node:v8';
import { createLinuxBotHost } from './service-linux-bot-host.js';
import { createBotModel } from ${JSON.stringify(import.meta.url)};
const read = (path) => { try { return readFileSync(path); } catch { return null; } };
export const linuxBotInstallation = () => Object.freeze({
  binding: Object.freeze(${JSON.stringify({ operation, requestSha256 })}),
  acquire() {
    const model = createBotModel(deserialize(readFileSync(${JSON.stringify(releasePath)})), read(${JSON.stringify(statePath)}));
    process.on('exit', () => writeFileSync(${JSON.stringify(statePath)}, model.save()));
    return createLinuxBotHost({ operation: ${JSON.stringify(operation)}, ...model.authorities() });
  },
});
`;
}
