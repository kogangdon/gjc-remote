// One in-memory host for the joined bot tests: the protected store, the offline
// release, the unit files, systemd 255 and the bot process. The lifecycle, store,
// acquisition, controller and host under test are the real modules. The manager
// values are those recorded for the daemon on systemd 255; no bot unit has been
// measured, so nothing here is Linux host evidence.
import assert from 'node:assert/strict';
import { deserialize, serialize } from 'node:v8';
import { linuxFirstInstallConditionsArgv, linuxFirstInstallShowArgv } from '../src/service-linux.js';
import { linuxServiceAbsenceArgv } from '../src/service-linux-absence-probe.js';
import { baseClock, botConfiguration, FakeLinuxNative, hex, installProperties, roles } from './service-linux-model.mjs';
import { modeledOfflineNative } from './service-release-model.mjs';
import { FakeServiceNative, nativeError } from './service-store-model.mjs';

export const BOT_UNIT = 'gjc-remote-bot.service';
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
const EXECUTED = Object.freeze({ code: 0, stdout: '', stderr: '', writes: 1 });

export class Systemd255Bot extends FakeLinuxNative {
  constructor() {
    super({ component: 'bot', serviceKey: 'bot', configuration: botConfiguration, firstInstall: true });
    this.realAbsenceParents = true;
    this.stopped = null; // The invocation that ended, while its unit still exists.
    this.stopState = 'inactive';
    this.stopAnswers = 0; // Manager answers that still report a stop in progress.
    this.stopping = false;
    this.restarts = 0;
    this.change = null; // Test change of one manager answer.
    this.commands = [];
  }

  unit() {
    const file = this.mapFor().get('bot-unit');
    return file?.state === 'file' ? file.bytes.toString('utf8') : null;
  }

  manager() {
    const text = this.unit();
    const directive = (name) => text?.split('\n').filter((line) => line.startsWith(`${name}=`))
      .map((line) => line.slice(name.length + 1)).join(' ') ?? '';
    const base = super.manager(BOT_UNIT);
    if (text === null) {
      // systemd 259 left ExecStart out for the missing bot unit; 255 is not measured.
      delete base.ExecStart;
      Object.assign(base, { UnitFileState: '', FragmentPath: '', ControlGroup: '', UID: '[not set]', User: '',
        ConditionResult: 'no', AssertResult: 'no', Id: BOT_UNIT, NRestarts: '0', ConditionTimestampMonotonic: '0',
        AssertTimestampMonotonic: '0', ExecMainStartTimestampMonotonic: '0' });
      this.change?.(base);
      return base;
    }
    const enabled = this.mapFor().has('enablement-link');
    const live = this.process !== null;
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
      Before: enabled ? 'multi-user.target shutdown.target' : 'shutdown.target',
      WantedBy: enabled ? 'multi-user.target' : '',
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
    }
    this.change?.(base);
    return base;
  }

  endProcess() {
    this.stopped = this.process?.invocation ?? this.stopped;
    this.process = null;
    this.stopping = false;
  }

  terminate_linux_service_cgroup() {
    const { invocation } = this.process;
    const result = super.terminate_linux_service_cgroup();
    Object.assign(this, { stopped: invocation, stopping: false, stopState: 'failed' });
    return result;
  }

  invoke(argv) {
    const [program, action] = argv;
    if (program === '/usr/bin/journalctl') return super.invoke(argv);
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
    assert.ok(['start', 'stop', 'daemon-reload'].includes(action), `unexpected command: ${argv.join(' ')}`);
    this.commands.push(action);
    if (action === 'stop') {
      if (this.stopAnswers > 0) this.stopping = true;
      else this.endProcess();
    } else {
      super.invoke(argv);
    }
    return { ...EXECUTED };
  }
}

const STORE_WRITES = Object.freeze([
  'open_service_root', 'open_service_directory', 'acquire_service_lock', 'publish_service_file_atomic',
  'remove_service_object_exact', 'publish_service_directory_no_replace', 'begin_service_artifact_write',
  'write_service_artifact_chunk', 'finish_service_artifact_write', 'remove_service_artifact_file_exact',
  'seal_service_directory',
]);
const UNIT_WRITES = Object.freeze(['publish_linux_service_object', 'remove_linux_service_object', 'terminate_linux_service_cgroup']);
const STORE_STATE = Object.freeze(['roots', 'locks', 'identityCounter', 'factCounter', 'totalWrites']);
const SYSTEMD_STATE = Object.freeze(['objects', 'process', 'stopped', 'invocation', 'identitySerial', 'journalEntries', 'cursor', 'writes']);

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
  const model = { store, systemd, release, steps: [], refuse: null, commandWrites: 0, observed: 0, now: baseClock };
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
    ...store.facade, ...systemd.facade,
    ...Object.fromEntries(STORE_WRITES.map((name) => guarded(store, name))),
    ...Object.fromEntries(UNIT_WRITES.map((name) => guarded(systemd, name))),
    open_service_artifact_source: offline.native.open_service_artifact_source,
    read_service_artifact_chunk: (handle, ...args) => (offline.handles.has(handle) ? offline.native : store.facade)
      .read_service_artifact_chunk(handle, ...args),
    close_service_handle(handle) {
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
  // Doubles for the two authorities that no host can supply yet.
  model.compatibility = async () => {};
  model.observeApplication = async () => {
    model.observed += 1;
    return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' };
  };
  model.authorities = () => ({ native: model.native, invoke: model.invoke, compatibility: model.compatibility,
    observeApplication: model.observeApplication, clock: () => model.now, sleep: async (ms) => { model.now += ms; } });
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

export function botUninstallRequest(manifest, applicationSequenceFloor) {
  return { schemaVersion: 1, target: { component: 'bot' }, roles, acceptServiceDisruption: true,
    expected: { serviceGeneration: manifest.serviceGeneration, resourceProof: manifest.resourceProof,
      currentManifestFingerprint: manifest.manifestFingerprint, applicationSequenceFloor } };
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
