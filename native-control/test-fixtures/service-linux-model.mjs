// In-memory model of systemd, the unit files and the bot or daemon process, shared
// by the controller tests and the joined lifecycle tests. It never calls systemd
// or changes /etc, and it is not Linux host evidence.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { FIRST_INSTALL_KEY } from '../src/service-linux-first-install-scope.js';
import { linuxDaemonDropinDirectoryName, linuxServiceShowArgv, linuxServiceUnitName } from '../src/service-linux.js';

export const hash = (value) => createHash('sha256').update(Buffer.isBuffer(value) ? value : String(value)).digest('hex');
export const hex = (character) => character.repeat(64);
export const roles = Object.freeze({
  management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
  bot: Object.freeze({ kind: 'uid', value: 'uid:1001' }),
  recovery: Object.freeze({ kind: 'uid', value: 'uid:1002' }),
  daemon: Object.freeze({ kind: 'uid', value: 'uid:1003' }),
  system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
});
export const botConfiguration = Object.freeze({
  runtimePath: '/usr/bin/node',
  workingDirectory: '/srv/gjc-remote-bot',
  homeDirectory: '/var/lib/gjc-bot',
  logDirectory: '/var/log/gjc-remote-bot',
  channelsConfig: '/etc/gjc-remote/channels.json',
  expectedHostSetFingerprint: hex('8'),
  expectedHostCount: 2,
});
export const daemonConfiguration = Object.freeze({
  runtimePath: '/usr/bin/bun',
  workingDirectory: '/srv/gjc-remote-daemon',
  homeDirectory: '/var/lib/gjc-daemon',
  logDirectory: '/var/log/gjc-remote-daemon',
});
export const baseClock = Date.UTC(2024, 0, 1);
export const bootId = 'linux:00000000-0000-0000-0000-000000000001';

export function managerDefaults(unitName, component, phase = 'absent', serviceKey = null) {
  const loaded = phase !== 'absent';
  const enabled = phase === 'final';
  const restart = phase === 'trial' ? 'no' : phase === 'final' || phase === 'final-restart-armed' ? 'on-failure' : '';
  const dropin = component === 'daemon' && serviceKey !== null ? `/etc/systemd/system/${linuxDaemonDropinDirectoryName(serviceKey)}/50-gjc-release.conf` : '';
  return {
    LoadState: loaded ? 'loaded' : 'not-found', UnitFileState: loaded ? enabled ? 'enabled' : 'disabled' : 'disabled',
    UID: component === 'bot' ? '1001' : '1003',
    Description: component === 'bot' ? 'gjc-remote bot' : 'gjc-remote daemon (immutable release bound by owned instance drop-in)',
    SyslogIdentifier: component === 'bot' ? 'gjc-remote-bot' : `gjc-remote-daemon-${serviceKey}`,
    ActiveState: 'inactive', SubState: 'dead', InvocationID: '', MainPID: '0',
    ExecMainStartTimestamp: '', Restart: restart, ConditionResult: 'yes', AssertResult: 'yes', Conditions: '', Asserts: '', RefuseManualStart: 'no', TriggeredBy: '',
    WantedBy: enabled ? 'multi-user.target' : '', RequiredBy: '', Before: '', Requires: '', Requisite: '', BindsTo: '', PartOf: '', Conflicts: '', Slice: 'system.slice',
    ControlGroup: `/system.slice/${unitName}`, FragmentPath: `/etc/systemd/system/${component === 'daemon' ? 'gjc-remote-daemon@.service' : unitName}`,
    Type: 'simple', User: component === 'bot' ? 'gjc-bot' : 'gjc-daemon',
    DropInPaths: component === 'daemon' && loaded ? dropin : '',
    EnvironmentFiles: component === 'bot'
      ? '{ path=/etc/gjc-remote/bot.env ; ignore_errors=no ; }'
      : `{ path=/etc/gjc-remote/daemon-${serviceKey}.env ; ignore_errors=no ; }`,
    WorkingDirectory: component === 'bot' ? botConfiguration.workingDirectory : daemonConfiguration.workingDirectory,
    Environment: component === 'bot'
      ? `CHANNELS_CONFIG=${botConfiguration.channelsConfig} HOME=${botConfiguration.homeDirectory} GJC_REMOTE_SYSTEMD_SERVICE=bot`
      : `HOME=${daemonConfiguration.homeDirectory}`,
    ExecStart: component === 'bot' ? '/usr/bin/node /srv/releases/current/daemon.js' : '/usr/bin/bun /srv/releases/current/daemon.js',
    RestartUSec: '10s', KillSignal: 'SIGTERM', KillMode: 'control-group', TimeoutStopUSec: '35s', UMask: '0077',
    After: 'network-online.target', Wants: 'network-online.target', StartLimitIntervalUSec: '600s', StartLimitBurst: '5',
    NeedDaemonReload: 'no',
  };
}

export function snapshot(objectKind, state = 'absent', bytes = null, target = null) {
  return { objectKind, state, parentIdentity: null, containerIdentity: null, bytes, facts: null, target };
}

function identityNumber(seed) {
  return String(Number.parseInt(hash(String(seed)).slice(0, 8), 16));
}

export function fakePhysicalIdentity(seed) {
  return {
    profile: 'service-control-file', kind: 'linux-service-object-v1', device: '1',
    inode: identityNumber(seed), mode: 33188, owner: 'uid:0', securitySha256: hex('e'),
  };
}

export function fakeParentIdentity(seed) {
  return { kind: 'linux-parent-v1', device: '1', inode: identityNumber(seed), mode: 0o40755, owner: 'uid:0' };
}

function installJournalSequence(index) {
  const sequence = 0x2000000000000an + BigInt(index);
  const id = 'abcdef0123456789'.repeat(2);
  return { __SEQNUM: String(sequence), __SEQNUM_ID: id,
    __CURSOR: `s=${id};i=${sequence.toString(16)};b=${bootId.slice(6).replaceAll('-', '')}` };
}

export const installUnit = linuxServiceUnitName('daemon', FIRST_INSTALL_KEY);
export const installShow = [...linuxServiceShowArgv(installUnit)];
installShow[3] += ',Id,ConditionTimestampMonotonic,AssertTimestampMonotonic,ExecMainStartTimestampMonotonic,NRestarts';
export const installQuery = [
  '/usr/bin/busctl', '--system', '--no-pager', '--json=short', 'get-property', 'org.freedesktop.systemd1',
  `/org/freedesktop/systemd1/unit/gjc_2dremote_2ddaemon_40${FIRST_INSTALL_KEY.replaceAll('-', '_2d')}_2eservice`,
  'org.freedesktop.systemd1.Unit', 'Id', 'Conditions', 'Asserts', 'ConditionTimestampMonotonic',
  'AssertTimestampMonotonic', 'ConditionResult', 'AssertResult', 'InvocationID', 'ActiveState', 'SubState',
];

export function installProperties(manager) {
  return [
    { type: 's', data: manager.Id },
    { type: 'a(sbbsi)', data: [] },
    { type: 'a(sbbsi)', data: [] },
    { type: 't', data: Number(manager.ConditionTimestampMonotonic) },
    { type: 't', data: Number(manager.AssertTimestampMonotonic) },
    { type: 'b', data: manager.ConditionResult === 'yes' },
    { type: 'b', data: manager.AssertResult === 'yes' },
    { type: 'ay', data: [...Buffer.from(manager.InvocationID, 'hex')] },
    { type: 's', data: manager.ActiveState },
    { type: 's', data: manager.SubState },
  ];
}

export class FakeLinuxNative {
  constructor({ component = 'bot', serviceKey = 'bot', configuration = botConfiguration, firstInstall = false } = {}) {
    this.firstInstall = firstInstall;
    this.component = component;
    this.serviceKey = serviceKey;
    this.configuration = configuration;
    this.boot = bootId;
    this.objects = new Map();
    this.managers = new Map();
    this.process = null;
    this.calls = [];
    this.writes = 0;
    this.invocation = 0;
    this.identitySerial = 0;
    this.suppressStart = false;
    this.emptyJournal = false;
    this.journalEntries = [{
      ...(firstInstall ? installJournalSequence(0) : { __CURSOR: 'fake-1' }),
      __REALTIME_TIMESTAMP: String((baseClock - 1000) * 1000),
      __MONOTONIC_TIMESTAMP: '1000000', _BOOT_ID: bootId.slice(6).replaceAll('-', ''),
      _SYSTEMD_UNIT: linuxServiceUnitName(component, serviceKey),
    }];
    this.cursor = this.journalEntries[0].__CURSOR;
    this.journalResultMutator = null;
    this.sharedTemplate = null;
    this.siblingManagers = new Map();
    this.siblingDropins = new Map();
    this.managerMutator = null;
    this.afterManagerProbe = null;
    this.managerProbeCount = 0;
    this.omitAbsentExecStart = false;
    this.realAbsenceParents = false;
    this.templateOnlyManager = component === 'daemon';
    this.cgroupMutator = null;
    this.cgroupTree = null;
    this.cgroupIdentity = { device: '1', inode: '2' };
    this.cgroupPartial = false;
    this.mutateOnReload = false;
    this.facade = Object.freeze({
      open_linux_service_scope: this.open_linux_service_scope.bind(this),
      read_linux_service_object: this.read_linux_service_object.bind(this),
      publish_linux_service_object: this.publish_linux_service_object.bind(this),
      remove_linux_service_object: this.remove_linux_service_object.bind(this),
      close_service_handle: this.close_service_handle.bind(this),
      read_boot_id: this.read_boot_id.bind(this),
      read_process_facts: this.read_process_facts.bind(this),
      enumerate_process_tree: this.enumerate_process_tree.bind(this),
      read_linux_service_cgroup: this.read_linux_service_cgroup.bind(this),
      terminate_linux_service_cgroup: this.terminate_linux_service_cgroup.bind(this),
    });
  }

  key(handle) { return handle.key ?? this.serviceKey; }

  mapFor(key = this.serviceKey) {
    if (!this.objects.has(key)) this.objects.set(key, new Map());
    return this.objects.get(key);
  }

  object(handle, kind) {
    const key = this.key(handle);
    if (kind === 'daemon-template' || kind === 'enablement-directory') return this.mapFor('__shared__').get(kind) ?? null;
    return this.mapFor(key).get(kind) ?? null;
  }

  open_linux_service_scope(key, access) {
    this.calls.push(['open_linux_service_scope', key, access]);
    return { handle: { key: key ?? '__shared__', access }, parentIdentity: fakeParentIdentity(key ?? '__shared__'), writes: 0 };
  }

  read_linux_service_object(handle, objectKind) {
    this.calls.push(['read_linux_service_object', objectKind]);
    const item = this.object(handle, objectKind);
    if (item === null) {
      const missing = snapshot(objectKind);
      missing.parentIdentity = fakeParentIdentity(`${this.key(handle)}:parent`);
      if (this.realAbsenceParents && objectKind === 'daemon-dropin') {
        const directory = this.mapFor(this.key(handle)).get('daemon-dropin-directory');
        missing.state = directory === undefined ? 'parent-absent' : 'absent';
        missing.containerIdentity = directory === undefined ? null
          : directory.identity ?? fakeParentIdentity(`${this.key(handle)}:daemon-dropin-directory`);
      }
      return { snapshot: missing, writes: 0 };
    }
    const value = snapshot(objectKind, item.state, item.state === 'file' ? Buffer.from(item.bytes) : null, item.target ?? null);
    value.parentIdentity = fakeParentIdentity(`${this.key(handle)}:parent`);
    value.containerIdentity = fakeParentIdentity(`${this.key(handle)}:${objectKind}:container`);
    const identity = item.identity ?? (value.state === 'directory' ? fakeParentIdentity : fakePhysicalIdentity)(`${this.key(handle)}:${objectKind}`);
    if (value.state === 'file') {
      value.facts = {
        kind: 'linux-file-v1', device: identity.device, inode: identity.inode,
        size: value.bytes.length, sha256: hash(value.bytes), mode: identity.mode,
        owner: identity.owner, securitySha256: identity.securitySha256,
      };
    } else if (value.state === 'symlink') {
      value.facts = { kind: 'linux-symlink-v1', device: identity.device, inode: identity.inode,
        mode: 0o120777, owner: identity.owner };
    } else {
      value.facts = identity;
    }
    return { snapshot: value, writes: 0 };
  }

  publish_linux_service_object(handle, objectKind, bytes, expected) {
    this.calls.push(['publish_linux_service_object', objectKind]);
    if (expected === null && this.object(handle, objectKind) !== null) {
      throw Object.assign(new Error('fake absent-object CAS refused'), {
        code: 'SERVICE_STALE', writes: 0, ambiguous: false,
      });
    }
    const key = this.key(handle);
    const map = objectKind === 'daemon-template' || objectKind === 'enablement-directory' ? this.mapFor('__shared__') : this.mapFor(key);
    map.set(objectKind, bytes === null ? {
      state: objectKind === 'enablement-link' ? 'symlink' : 'directory',
      identity: (objectKind === 'enablement-link' ? fakePhysicalIdentity : fakeParentIdentity)(++this.identitySerial),
    } : {
      state: 'file', bytes: Buffer.from(bytes), identity: fakePhysicalIdentity(++this.identitySerial),
    });
    if (objectKind === 'enablement-link') {
      const target = this.component === 'daemon'
        ? '/etc/systemd/system/gjc-remote-daemon@.service'
        : `/etc/systemd/system/${linuxServiceUnitName(this.component, key)}`;
      map.set(objectKind, { state: 'symlink', target, identity: map.get(objectKind).identity });
    }
    if (objectKind === 'daemon-dropin') this.templateOnlyManager = false;
    this.writes += 1;
    return { snapshot: this.read_linux_service_object(handle, objectKind).snapshot, writes: 1 };
  }

  remove_linux_service_object(handle, objectKind) {
    this.calls.push(['remove_linux_service_object', objectKind]);
    const key = this.key(handle);
    const map = objectKind === 'daemon-template' || objectKind === 'enablement-directory' ? this.mapFor('__shared__') : this.mapFor(key);
    map.delete(objectKind);
    this.writes += 1;
    return { snapshot: snapshot(objectKind, 'absent'), writes: 1 };
  }

  close_service_handle() { return null; }
  read_boot_id() { return this.boot; }
  read_process_facts(pid) {
    if (this.process === null || this.process.pid !== pid) return null;
    return { pid, parentPid: 1, startTime: this.process.startTime, executable: this.configuration.runtimePath, owner: this.component === 'bot' ? roles.bot.value : roles.daemon.value, state: this.process.state ?? 'R', depth: 0 };
  }
  enumerate_process_tree(pid) {
    if (this.process === null || this.process.pid !== pid) return { processes: [], treeFingerprint: hex('0'), processCount: 0 };
    const facts = this.read_process_facts(pid);
    return { processes: [{ ...facts }], treeFingerprint: this.process.treeFingerprint, processCount: 1 };
  }
  read_linux_service_cgroup() {
    if (this.process === null) return null;
    if (this.cgroupMutator !== null) {
      const mutate = this.cgroupMutator;
      this.cgroupMutator = null;
      mutate(this);
    }
    return { identity: { ...this.cgroupIdentity }, processes: [this.cgroupPartial ? { pid: this.process.pid } : { ...this.read_process_facts(this.process.pid) }], treeFingerprint: this.cgroupTree ?? this.process.treeFingerprint, processCount: 1 };
  }
  terminate_linux_service_cgroup() {
    const terminated = this.process === null ? 0 : 1;
    this.process = null;
    this.writes += 1;
    return { tree: 'empty', forced: true, terminated, writes: 1 };
  }

  phase() {
    const map = this.mapFor(this.serviceKey);
    const file = map.get(this.component === 'bot' ? 'bot-unit' : 'daemon-dropin');
    if (file?.state !== 'file') return 'absent';
    const text = file.bytes.toString('utf8');
    if (/^Restart=on-failure$/m.test(text)) return map.has('enablement-link') ? 'final' : 'final-restart-armed';
    return 'trial';
  }

  manager(unitName, key = this.serviceKey) {
    const phase = key === this.serviceKey ? this.phase() : (this.siblingManagers.get(key)?.phase ?? 'trial');
    const manager = managerDefaults(unitName, this.component, phase, key);
    if (this.templateOnlyManager && this.component === 'daemon' && phase === 'absent' &&
        this.mapFor('__shared__').get('daemon-template')?.state === 'file') {
      Object.assign(manager, {
        LoadState: 'loaded', Restart: 'on-failure', ExecStart: '/usr/bin/false',
        DropInPaths: '', Environment: '', WorkingDirectory: '', ControlGroup: '',
      });
    }
    const live = key === this.serviceKey ? this.process : null;
    if (live !== null) {
      manager.ActiveState = 'active'; manager.SubState = 'running'; manager.InvocationID = live.invocation;
      manager.MainPID = String(live.pid); manager.ExecMainStartTimestamp = 'Mon 2024-01-01 00:00:00 UTC';
    }
    return manager;
  }

  appendRuntimeJournal(fields = {}) {
    const record = {
      ...(this.firstInstall ? installJournalSequence(this.journalEntries.length)
        : { __CURSOR: `fake-event-${this.journalEntries.length + 1}` }),
      __REALTIME_TIMESTAMP: String(baseClock * 1000),
      __MONOTONIC_TIMESTAMP: String((this.journalEntries.length + 1) * 1_000_000),
      _BOOT_ID: this.boot.slice(6).replaceAll('-', ''),
      _SYSTEMD_UNIT: linuxServiceUnitName(this.component, this.serviceKey),
      _SYSTEMD_INVOCATION_ID: this.process.invocation, _PID: String(this.process.pid),
      ...fields,
    };
    this.journalEntries.push(record);
    this.cursor = record.__CURSOR;
    return record;
  }

  invoke(argv) {
    this.calls.push(['invoke', ...argv]);
    const [program, action, unitName] = argv;
    if (program === '/usr/bin/journalctl') {
      if (argv.includes('--output=json')) {
        const original = argv.find((arg) => arg.startsWith('--cursor='));
        const after = argv.find((arg) => arg.startsWith('--after-cursor='));
        let records = this.emptyJournal ? [] : [...this.journalEntries];
        if (original !== undefined) {
          records = records.filter((record) => record.__CURSOR === original.slice('--cursor='.length)).slice(0, 1);
        } else {
          if (after !== undefined) {
            const start = records.findIndex((record) => record.__CURSOR === after.slice('--after-cursor='.length));
            records = start === -1 ? [] : records.slice(start + 1);
          }
          records = records.filter((record) => ['_SYSTEMD_UNIT', '_SYSTEMD_INVOCATION_ID', '_PID']
            .every((key) => `${key}=${record[key]}` === argv.find((arg) => arg.startsWith(`${key}=`))));
          records = records.slice(0, Number(argv.at(-1).slice('--lines=+'.length)));
        }
        if (!argv.some((arg) => arg.startsWith('--output-fields=') && arg.endsWith(',MESSAGE'))) {
          records = records.map(({ MESSAGE, ...record }) => record);
        }
        const result = { code: 0, stdout: records.map((record) => `${JSON.stringify(record)}\n`).join(''), stderr: '', writes: 0 };
        if (this.journalResultMutator !== null) this.journalResultMutator(result, argv, records);
        return result;
      }
      return this.emptyJournal
        ? { code: 0, stdout: '', stderr: '', writes: 0 }
        : { code: 0, stdout: `-- cursor: ${this.cursor}\n`, stderr: '', writes: 0 };
    }
    if (this.firstInstall && program === '/usr/bin/busctl') {
      assert.deepEqual(argv, installQuery);
      const records = installProperties(this.lastInstallShow);
      this.mutateProperties?.(records);
      const result = { code: 0, stdout: records.map((record) => `${JSON.stringify(record)}\n`).join(''), stderr: '', writes: 0 };
      this.mutateBusResult?.(result);
      return result;
    }
    if (program !== '/usr/bin/systemctl') return { code: 1, stdout: '', stderr: '', writes: 0 };
    if (action === 'show') {
      const key = unitName.startsWith('gjc-remote-daemon@') ? unitName.slice('gjc-remote-daemon@'.length, -'.service'.length) : this.serviceKey;
      const manager = this.manager(unitName, key);
      if (this.managerMutator !== null) this.managerMutator(manager);
      if (this.omitAbsentExecStart && manager.LoadState === 'not-found') delete manager.ExecStart;
      this.managerProbeCount += 1;
      const narrow = argv[3] === '--property=LoadState,ActiveState,SubState,MainPID';
      if (this.firstInstall && !narrow && unitName === installUnit) {
        assert.deepEqual(argv, installShow);
        this.lastInstallShow = manager;
      }
      const entries = Object.entries(manager).filter(([key]) => !narrow ||
        ['LoadState', 'ActiveState', 'SubState', 'MainPID'].includes(key));
      const result = { code: 0, stdout: `${entries.map(([key, value]) => `${key}=${value}`).join('\n')}\n`, stderr: '', writes: 0 };
      if (this.afterManagerProbe !== null) {
        const mutate = this.afterManagerProbe;
        mutate();
      }
      return result;
    }
    if (action === 'start') {
      if (this.suppressStart) return { code: 0, stdout: '', stderr: '', writes: 0 };
      this.invocation += 1;
      this.process = { pid: 4000 + this.invocation, invocation: String(this.invocation).repeat(32), startTime: `fake-start-${this.invocation}`, treeFingerprint: hex(String(this.invocation + 1)) };
      if (this.emptyJournal) this.journalEntries = [];
      this.emptyJournal = false;
      this.appendRuntimeJournal();
      return { code: 0, stdout: '', stderr: '', writes: 0 };
    }
    if (action === 'stop') { this.process = null; return { code: 0, stdout: '', stderr: '', writes: 0 }; }
    if (action === 'daemon-reload') {
      if (this.mutateOnReload) this.boot = 'linux:00000000-0000-0000-0000-000000000002';
      return { code: 0, stdout: '', stderr: '', writes: 0 };
    }
    return { code: 1, stdout: '', stderr: '', writes: 0 };
  }
}
