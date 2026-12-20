import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  buildServiceArtifactBinding,
  buildServiceCandidateProof,
  buildServiceFinalProof,
  buildServiceManifest,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceReferenceRecord,
  buildServiceReferenceSlot,
  buildServiceResourceProof,
  buildServiceTransaction,
  buildServiceTransitionProof,
  serviceConfigurationFingerprint,
  serviceKeyForTarget,
  serviceRolesFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { createServiceLifecycle } from '../src/service-lifecycle.js';
import { runServiceCli, serviceReceiptBytes } from '../src/service-cli.js';
import { canonicalJsonBytes, canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  FIRST_INSTALL_TARGET, FIRST_INSTALL_KEY, FIRST_INSTALL_NETWORK, FIRST_INSTALL_CONFIGURATION, renderFirstInstallNetworkTemplate,
} from '../src/service-linux-first-install-scope.js';
import { getServiceCleanupEvidenceInternal, recordServiceCleanupOutcomeInternal, runWithServiceStatusCheckpointsInternal } from '../src/service-store.js';
import {
  createLinuxFirstInstallController,
  createLinuxPackageStatusController,
  createLinuxServiceController,
  LINUX_SERVICE_CONTROLLER_LIMITS,
  linuxDaemonTemplateFingerprint,
  linuxDaemonDropinDirectoryName,
  linuxServiceResourceFingerprint,
  linuxServiceShowArgv,
  linuxServiceUnitName,
  loadLinuxServiceTemplates,
  renderLinuxBotUnit,
  renderLinuxDaemonDropin,
} from '../src/service-linux.js';

// Every assertion in this file uses an in-memory fake-native facade. It never
// calls systemd, mutates /etc, invokes a real runner, or claims Linux host
// evidence.
const hash = (value) => createHash('sha256').update(Buffer.isBuffer(value) ? value : String(value)).digest('hex');
const hex = (character) => character.repeat(64);
const roles = Object.freeze({
  management: Object.freeze({ kind: 'uid', value: 'uid:1000' }),
  bot: Object.freeze({ kind: 'uid', value: 'uid:1001' }),
  recovery: Object.freeze({ kind: 'uid', value: 'uid:1002' }),
  daemon: Object.freeze({ kind: 'uid', value: 'uid:1003' }),
  system: Object.freeze({ kind: 'uid', value: 'uid:0' }),
});
const botConfiguration = Object.freeze({
  runtimePath: '/usr/bin/node',
  workingDirectory: '/srv/gjc-remote-bot',
  homeDirectory: '/var/lib/gjc-bot',
  logDirectory: '/var/log/gjc-remote-bot',
  channelsConfig: '/etc/gjc-remote/channels.json',
  expectedHostSetFingerprint: hex('8'),
  expectedHostCount: 2,
});
const daemonConfiguration = Object.freeze({
  runtimePath: '/usr/bin/bun',
  workingDirectory: '/srv/gjc-remote-daemon',
  homeDirectory: '/var/lib/gjc-daemon',
  logDirectory: '/var/log/gjc-remote-daemon',
});
const baseClock = Date.UTC(2024, 0, 1);
const bootId = 'linux:00000000-0000-0000-0000-000000000001';

function release(fingerprint = hex('a')) {
  return { entrypointPath: '/srv/releases/current/daemon.js', applicationManifestFingerprint: fingerprint };
}

function fakeTemplates() {
  // The fake-native model uses the exact checked-in bytes. Service controller construction
  // owns its defensive copy; callers may mutate these buffers afterward.
  return loadLinuxServiceTemplates();
}

function managerDefaults(unitName, component, phase = 'absent', serviceKey = null) {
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
      ? `CHANNELS_CONFIG=${botConfiguration.channelsConfig} HOME=${botConfiguration.homeDirectory}`
      : `HOME=${daemonConfiguration.homeDirectory}`,
    ExecStart: component === 'bot' ? '/usr/bin/node /srv/releases/current/daemon.js' : '/usr/bin/bun /srv/releases/current/daemon.js',
    RestartUSec: '10s', KillSignal: 'SIGTERM', KillMode: 'control-group', TimeoutStopUSec: '35s', UMask: '0077',
    After: 'network-online.target', Wants: 'network-online.target', StartLimitIntervalUSec: '600s', StartLimitBurst: '5',
    NeedDaemonReload: 'no',
  };
}

function snapshot(objectKind, state = 'absent', bytes = null, target = null) {
  return { objectKind, state, parentIdentity: null, containerIdentity: null, bytes, facts: null, target };
}

function identityNumber(seed) {
  return String(Number.parseInt(hash(String(seed)).slice(0, 8), 16));
}

function fakePhysicalIdentity(seed) {
  return {
    profile: 'service-control-file', kind: 'linux-service-object-v1', device: '1',
    inode: identityNumber(seed), mode: 33188, owner: 'uid:0', securitySha256: hex('e'),
  };
}

function fakeParentIdentity(seed) {
  return { kind: 'linux-parent-v1', device: '1', inode: identityNumber(seed), mode: 0o40755, owner: 'uid:0' };
}

function serviceResource(component, serviceKey, { unit = null, template = null, dropin = null, link = 'absent' } = {}) {
  return linuxServiceResourceFingerprint({
    kind: 'linux-service-resource/v1', component, serviceKey,
    botUnitSha256: unit === null ? null : hash(unit),
    templateSha256: template === null ? null : hash(template),
    dropinSha256: dropin === null ? null : hash(dropin),
    enablementLink: link,
  });
}

function transactionFixture({ component = 'bot', serviceKey = 'bot', configuration = botConfiguration, releaseFingerprint = hex('a'), candidateFingerprint = releaseFingerprint, trialReleaseFingerprint = releaseFingerprint, predecessor = false, phase = 'transition-marker-intent', substep = 'observed' } = {}) {
  const templates = fakeTemplates();
  const rel = release(trialReleaseFingerprint);
  const renderInput = (restart) => ({ configuration, entrypointPath: rel.entrypointPath, restart, releaseFingerprint: rel.applicationManifestFingerprint });
  const rendered = component === 'bot'
    ? { unit: renderLinuxBotUnit(templates, renderInput('no')) }
    : { dropin: renderLinuxDaemonDropin(renderInput('no')) };
  const trialResource = component === 'bot'
    ? serviceResource(component, serviceKey, { unit: rendered.unit })
    : serviceResource(component, serviceKey, { template: templates.daemonTemplate, dropin: rendered.dropin });
  const finalRendered = component === 'bot'
    ? { unit: renderLinuxBotUnit(templates, renderInput('on-failure')) }
    : { dropin: renderLinuxDaemonDropin(renderInput('on-failure')) };
  const finalResource = component === 'bot'
    ? serviceResource(component, serviceKey, { unit: finalRendered.unit, link: 'owned' })
    : serviceResource(component, serviceKey, { template: templates.daemonTemplate, dropin: finalRendered.dropin, link: 'owned' });
  const old = predecessor
    ? buildServiceOldProof({ disposition: 'stable', manifestFingerprint: hex('6'), resourceProof: hex('7'), applicationManifestFingerprint: releaseFingerprint, shawlManifestFingerprint: null, serviceGeneration: 1, activation: 'enabled' }, 'linux')
    : buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, 'linux');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: candidateFingerprint, shawlManifestFingerprint: null, releaseSequence: predecessor ? 2 : 1, releaseTreeFingerprint: hex('b'), compatibilityFingerprint: hex('c') }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: predecessor ? finalResource : null, expectedAfterResourceFingerprint: predecessor ? hex('f') : finalResource, platformResourceFingerprint: trialResource, platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: hex('d'), resourceProof: hex('e'), applicationManifestFingerprint: candidateFingerprint, shawlManifestFingerprint: null, serviceGeneration: predecessor ? 2 : 1, activation: 'enabled' }, 'linux');
  const fields = { transactionId: `tx-${serviceKey}`, transactionNonce: '1'.repeat(32), operation: predecessor ? 'update' : 'install', component, serviceKey, platform: 'linux', architecture: 'x64', serviceGeneration: predecessor ? 2 : 1, old, candidate, transition, final };
  const prepared = buildServiceTransaction({ ...fields, phase: 'prepared', substep: 'none', previousJournalFingerprint: predecessor ? hex('0') : null });
  return buildServiceTransaction({ ...fields, phase, substep, previousJournalFingerprint: prepared.transactionFingerprint });
}

function installJournalSequence(index) {
  const sequence = 0x2000000000000an + BigInt(index);
  const id = 'abcdef0123456789'.repeat(2);
  return { __SEQNUM: String(sequence), __SEQNUM_ID: id,
    __CURSOR: `s=${id};i=${sequence.toString(16)};b=${bootId.slice(6).replaceAll('-', '')}` };
}

const installUnit = linuxServiceUnitName('daemon', FIRST_INSTALL_KEY);
const installShow = [...linuxServiceShowArgv(installUnit)];
installShow[3] += ',Id,ConditionTimestampMonotonic,AssertTimestampMonotonic,ExecMainStartTimestampMonotonic,NRestarts';
const installQuery = [
  '/usr/bin/busctl', '--system', '--no-pager', '--json=short', 'get-property', 'org.freedesktop.systemd1',
  `/org/freedesktop/systemd1/unit/gjc_2dremote_2ddaemon_40${FIRST_INSTALL_KEY.replaceAll('-', '_2d')}_2eservice`,
  'org.freedesktop.systemd1.Unit', 'Id', 'Conditions', 'Asserts', 'ConditionTimestampMonotonic',
  'AssertTimestampMonotonic', 'ConditionResult', 'AssertResult', 'InvocationID', 'ActiveState', 'SubState',
];

function installProperties(manager) {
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

class FakeLinuxNative {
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
          records = records.slice(0, 257);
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

function sessionFixture(transaction, { references = { present: false, value: null }, pending = null, siblings = [] } = {}) {
  const state = { entries: [transaction], proof: null, references, pending, siblings };
  return {
    component: transaction.component, serviceKey: transaction.serviceKey, platform: 'linux', architecture: 'x64',
    readJournal: () => ({ entries: [...state.entries], pending: state.pending }),
    appendJournal: (entry) => { state.entries.push(entry); },
    readStartupProof: () => state.proof === null ? { present: false, value: null } : { present: true, value: state.proof },
    publishStartupProof: (proof) => { state.proof = proof; },
    readReferences: () => state.references,
    readSiblingReferences: () => state.siblings,
    state,
  };
}

function serviceControllerFixture(options = {}) {
  const component = options.component ?? 'bot';
  const serviceKey = options.serviceKey ?? (component === 'bot' ? 'bot' : 'daemon-host-' + '1'.repeat(64));
  const configuration = options.configuration ?? (component === 'bot' ? botConfiguration : daemonConfiguration);
  const transaction = options.transaction ?? transactionFixture({ component, serviceKey, configuration, releaseFingerprint: options.releaseFingerprint ?? hex('a') });
  const native = options.native ?? new FakeLinuxNative({ component, serviceKey, configuration });
  const session = options.sessionObject ?? sessionFixture(transaction, options.session);
  const serviceController = createLinuxServiceController({ native: native.facade, session, locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} }, invoke: native.invoke.bind(native), roles, configuration, clock: () => baseClock, sleep: async () => {}, templates: options.templates ?? fakeTemplates() });
  return { serviceController, native, session, transaction, configuration };
}

function linuxStatusFixture(options = {}) {
  const target = options.component === 'daemon' ? { component: 'daemon', hostId: 'status-host' } : { component: 'bot' };
  const fixture = serviceControllerFixture({ ...options, serviceKey: serviceKeyForTarget(target) });
  const { native, session, serviceController, transaction, configuration } = fixture;
  const component = session.component;
  const input = { configuration, entrypointPath: release().entrypointPath, restart: 'on-failure', releaseFingerprint: hex('a') };
  if (component === 'bot') {
    native.mapFor().set('bot-unit', { state: 'file', bytes: renderLinuxBotUnit(fakeTemplates(), input) });
  } else {
    native.mapFor('__shared__').set('daemon-template', { state: 'file', bytes: fakeTemplates().daemonTemplate });
    native.mapFor().set('daemon-dropin-directory', { state: 'directory' });
    native.mapFor().set('daemon-dropin', { state: 'file', bytes: renderLinuxDaemonDropin(input) });
  }
  native.mapFor('__shared__').set('enablement-directory', { state: 'directory' });
  native.mapFor().set('enablement-link', {
    state: 'symlink',
    target: component === 'bot' ? '/etc/systemd/system/gjc-remote-bot.service' : '/etc/systemd/system/gjc-remote-daemon@.service',
  });
  session.state.entries = [buildServiceTransaction({ ...transaction, phase: 'committed', substep: 'observed', previousJournalFingerprint: transaction.transactionFingerprint })];
  const baseline = serviceController.probe();
  assert.equal(baseline.platformPhase, 'final');
  assert.strictEqual(Object.getPrototypeOf(baseline.manager), null);
  assert.throws(() => canonicalJsonBytes(baseline.manager), /JSON objects must be plain objects/);
  const manifest = buildServiceManifest({
    component, serviceKey: session.serviceKey, platform: 'linux', architecture: 'x64', serviceGeneration: 1,
    resourceProof: hex('2'), applicationManifestFingerprint: hex('a'),
    shawlManifestFingerprint: null, predecessorManifestFingerprint: null,
    configuration, configurationFingerprint: serviceConfigurationFingerprint(configuration, { component, platform: 'linux' }),
    roles, rolesFingerprint: serviceRolesFingerprint(roles, 'linux'),
    platformState: buildServicePlatformState('linux', 'final'),
  });
  session.writes = 0;
  session.readManifest = () => ({ present: true, value: manifest });
  let retainedReads = 0;
  session.readRetainedDeploymentEnvelope = (input) => {
    retainedReads += 1;
    assert.deepEqual(input, { purpose: 'application', manifestFingerprint: manifest.applicationManifestFingerprint });
    return { ...input, manifest: {
      manifestFingerprint: input.manifestFingerprint, target: { platform: 'linux', architecture: 'x64' },
      entrypoints: { bot: 'bot/src/bot.js', daemon: 'daemon/src/daemon.js' },
    } };
  };
  session.readResourceProof = () => ({ present: true, value: { resourceProof: manifest.resourceProof, platformResourceFingerprint: baseline.resourceFingerprint } });
  session.readManualCleanup = () => ({ present: false, value: null });
  let closes = 0;
  session.close = () => { closes += 1; };
  native.calls.length = 0;
  native.managerProbeCount = 0;
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: { openReadOnly: () => session }, serviceController, clock: () => baseClock });
  const request = { schemaVersion: 1, target, roles };
  return { ...fixture, baseline, lifecycle, request, closes: () => closes, retainedReads: () => retainedReads };
}

async function publicLinuxStatus(fixture, serviceController = fixture.serviceController) {
  const lifecycle = serviceController === fixture.serviceController ? fixture.lifecycle : createServiceLifecycle({
    platform: 'linux', architecture: 'x64', store: { openReadOnly: () => fixture.session }, serviceController, clock: () => baseClock,
  });
  const result = await runServiceCli({
    argv: ['status'], input: canonicalJsonBytes(fixture.request), lifecycle,
    platform: 'linux', architecture: 'x64',
  });
  assert.deepEqual(JSON.parse(serviceReceiptBytes(result).toString('utf8')), result);
  assert.equal(fixture.native.writes, 0);
  assert.equal(fixture.serviceController.writes, 0);
  assert.equal(fixture.session.writes, 0);
  assert.equal(fixture.native.managerProbeCount, 2);
  assert.equal(fixture.closes(), 1);
  assert.equal(fixture.retainedReads(), 1);
  assert.equal(fixture.native.calls.filter((call) => call[0] === 'invoke').every((call) => call[2] === 'show'), true);
  assert.equal(fixture.native.calls.filter((call) => call[0] === 'open_linux_service_scope').every((call) => call[2] === 'read-existing'), true);
  return result;
}

const registryUnit = 'gjc-first-install-registry.service';
const alternateNetwork = FIRST_INSTALL_NETWORK === 'systemd-private' ? 'guest-loopback' : 'systemd-private';

// A controlled committed-store model, not systemd qualification. The exact
// implicit edges below come from the supplied Ubuntu/systemd255 offline graph;
// runtime UID/conditions/cgroup values remain model inputs and live gates.
function applySystemd255Manager(native, configuration, entrypointPath, manager, network = FIRST_INSTALL_NETWORK) {
  const link = native.mapFor().get('enablement-link');
  const enabled = link?.state === 'symlink' && link.target === '/etc/systemd/system/gjc-remote-daemon@.service';
  Object.assign(manager, {
    ExecStart: `${configuration.runtimePath} ${entrypointPath}`, WorkingDirectory: configuration.workingDirectory,
    Environment: `HOME=${configuration.homeDirectory}`,
    Requires: 'sysinit.target system.slice',
    After: '-.mount basic.target network-online.target sysinit.target system.slice systemd-journald.socket' +
      (network === 'systemd-private' ? ` ${registryUnit}` : ''),
    Requisite: network === 'systemd-private' ? registryUnit : '',
    Before: enabled ? 'multi-user.target shutdown.target' : 'shutdown.target',
    WantedBy: enabled ? 'multi-user.target' : '', Conflicts: 'shutdown.target',
  });
}

function systemd255CommittedFixture(network = FIRST_INSTALL_NETWORK) {
  const component = 'daemon';
  const serviceKey = FIRST_INSTALL_KEY;
  const configuration = { ...FIRST_INSTALL_CONFIGURATION };
  const original = fakeTemplates();
  const template = renderFirstInstallNetworkTemplate(original.daemonTemplate, network);
  const application = {
    target: { platform: 'linux', architecture: 'x64' }, manifestFingerprint: hex('a'),
    archive: { sha256: hex('b') }, inventory: { treeFingerprint: hex('c') },
    entrypoints: { daemon: 'daemon/src/daemon.js' },
  };
  const entrypointPath = `/opt/gjc-remote/releases/${application.archive.sha256}/${application.entrypoints.daemon}`;
  const render = (restart) => renderLinuxDaemonDropin({ configuration, entrypointPath,
    releaseFingerprint: application.manifestFingerprint, restart });
  const unit = render('on-failure');
  const platformResourceFingerprint = serviceResource(component, serviceKey, { template, dropin: unit, link: 'owned' });
  const trialResourceFingerprint = serviceResource(component, serviceKey, { template, dropin: render('no') });
  const tuple = { component, serviceKey, platform: 'linux', architecture: 'x64' };
  const transactionId = 'tx-systemd255-first-install';
  const transactionNonce = '1'.repeat(32);
  const resource = buildServiceResourceProof({
    ...tuple, operation: 'install', serviceGeneration: 1, applicationManifestFingerprint: application.manifestFingerprint,
    shawlManifestFingerprint: null, configurationFingerprint: serviceConfigurationFingerprint(configuration, { component, platform: 'linux' }),
    rolesFingerprint: serviceRolesFingerprint(roles, 'linux'), transactionId, transactionNonce,
    predecessorResourceProof: null, platformResourceFingerprint, platformState: buildServicePlatformState('linux', 'final'),
  });
  const manifest = buildServiceManifest({
    ...tuple, serviceGeneration: 1, resourceProof: resource.resourceProof,
    applicationManifestFingerprint: application.manifestFingerprint, shawlManifestFingerprint: null,
    predecessorManifestFingerprint: null, configuration, configurationFingerprint: resource.configurationFingerprint,
    roles, rolesFingerprint: resource.rolesFingerprint, platformState: resource.platformState,
  });
  const old = buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null,
    applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, 'linux');
  const candidate = buildServiceCandidateProof({ disposition: 'release', applicationManifestFingerprint: application.manifestFingerprint,
    shawlManifestFingerprint: null, releaseSequence: 1, releaseTreeFingerprint: application.inventory.treeFingerprint,
    compatibilityFingerprint: hex('d') }, 'linux');
  const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint,
    expectedBeforeResourceFingerprint: null, expectedAfterResourceFingerprint: platformResourceFingerprint,
    platformResourceFingerprint: trialResourceFingerprint, platformState: buildServicePlatformState('linux', 'trial') }, 'linux');
  const final = buildServiceFinalProof({ disposition: 'stable', manifestFingerprint: manifest.manifestFingerprint,
    resourceProof: resource.resourceProof, applicationManifestFingerprint: application.manifestFingerprint, shawlManifestFingerprint: null,
    serviceGeneration: 1, activation: 'enabled' }, 'linux');
  const prepared = buildServiceTransaction({ ...tuple, transactionId, transactionNonce, operation: 'install', serviceGeneration: 1,
    old, candidate, transition, final, phase: 'prepared', substep: 'none', previousJournalFingerprint: null });
  const committed = buildServiceTransaction({ ...prepared, phase: 'committed', substep: 'observed',
    previousJournalFingerprint: prepared.transactionFingerprint });
  const directoryIdentity = { ...fakePhysicalIdentity('published-application'), profile: 'service-release-directory',
    mode: 0o40750, owner: roles.system.value };
  const appBinding = buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: application.archive.sha256, manifestFingerprint: application.manifestFingerprint,
    treeFingerprint: application.inventory.treeFingerprint, directoryIdentity,
    directoryIdentityFingerprint: canonicalJsonHash(directoryIdentity) }, 'linux');
  const templateBinding = buildServiceArtifactBinding({ artifactKind: 'shared-template', rootKind: null,
    artifactFingerprint: hash(template), manifestFingerprint: null, treeFingerprint: null,
    directoryIdentity: null, directoryIdentityFingerprint: null }, 'linux');
  const reference = buildServiceReferenceRecord({ ...tuple, serviceGeneration: 1, previous: null, provisional: null,
    current: buildServiceReferenceSlot({ serviceGeneration: 1, transactionId, transactionNonce,
      artifacts: [appBinding, templateBinding] }, { component, platform: 'linux' }) });
  const native = new FakeLinuxNative({ component, serviceKey, configuration });
  native.mapFor('__shared__').set('daemon-template', { state: 'file', bytes: template });
  native.mapFor('__shared__').set('enablement-directory', { state: 'directory' });
  native.mapFor().set('daemon-dropin-directory', { state: 'directory' });
  native.mapFor().set('daemon-dropin', { state: 'file', bytes: unit });
  native.mapFor().set('enablement-link', { state: 'symlink', target: '/etc/systemd/system/gjc-remote-daemon@.service' });
  native.managerMutator = (manager) => applySystemd255Manager(native, configuration, entrypointPath, manager, network);
  const session = sessionFixture(committed, { references: { present: true, value: reference } });
  session.readResourceProof = () => ({ present: true, value: resource });
  session.readManifest = () => ({ present: true, value: manifest });
  let retainedReads = 0;
  session.readRetainedDeploymentEnvelope = () => {
    retainedReads += 1;
    return { purpose: 'application', manifestFingerprint: application.manifestFingerprint, manifest: application };
  };
  session.readManualCleanup = () => ({ present: false, value: null });
  session.writes = 0;
  let closes = 0;
  session.close = () => { closes += 1; };
  const fixture = serviceControllerFixture({ component, serviceKey, configuration, transaction: committed, native, sessionObject: session });
  const lifecycle = createServiceLifecycle({ platform: 'linux', architecture: 'x64', store: { openReadOnly: () => session },
    serviceController: fixture.serviceController, clock: () => baseClock });
  return { ...fixture, lifecycle, request: { schemaVersion: 1, target: FIRST_INSTALL_TARGET, roles },
    template, original, resource, manifest, reference, application, appBinding, templateBinding, committed, entrypointPath,
    closes: () => closes, retainedReads: () => retainedReads };
}

function systemd255TrialFixture(mutateSentinel = null, configure = null) {
  const committed = systemd255CommittedFixture();
  const configuration = { ...FIRST_INSTALL_CONFIGURATION };
  const native = new FakeLinuxNative({ component: 'daemon', serviceKey: FIRST_INSTALL_KEY, configuration, firstInstall: true });
  native.omitAbsentExecStart = true;
  native.realAbsenceParents = true;
  native.managerMutator = (manager) => {
    if (manager.LoadState !== 'loaded') return;
    const sentinel = native.phase() === 'absent';
    const active = manager.ActiveState === 'active';
    applySystemd255Manager(native, configuration, committed.entrypointPath, manager);
    Object.assign(manager, {
      Id: installUnit, Conditions: '[unprintable]', Asserts: '[unprintable]',
      EnvironmentFiles: `/etc/gjc-remote/daemon-${FIRST_INSTALL_KEY}.env (ignore_errors=no)`,
      KillSignal: '15', StartLimitIntervalUSec: '10min', NRestarts: '0',
      ConditionResult: active ? 'yes' : 'no', AssertResult: active ? 'yes' : 'no',
      ConditionTimestampMonotonic: active ? '1500000' : '0', AssertTimestampMonotonic: active ? '1500001' : '0',
      ExecMainStartTimestampMonotonic: active ? '1600000' : '0',
      UID: active ? roles.daemon.value.slice(4) : '[not set]', ControlGroup: active ? `/system.slice/${installUnit}` : '',
    });
    if (sentinel) {
      Object.assign(manager, {
        ExecStart: '{ path=/usr/bin/false ; argv[]=/usr/bin/false ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }',
        Environment: '', WorkingDirectory: '', After: manager.After.replace('-.mount ', ''),
      });
      mutateSentinel?.(manager);
    }
  };
  const prepared = buildServiceTransaction({ ...committed.committed, phase: 'prepared', substep: 'none', previousJournalFingerprint: null });
  const transaction = buildServiceTransaction({ ...prepared, phase: 'transition-marker-intent', substep: 'intent',
    previousJournalFingerprint: prepared.transactionFingerprint });
  const session = sessionFixture(transaction);
  session.state.entries = [];
  const options = { native: native.facade, session, locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} },
    invoke: native.invoke.bind(native), roles, configuration, clock: () => baseClock, sleep: async () => {}, templates: undefined };
  const checkpoint = configure?.(options, native, session) ?? (() => {});
  const serviceController = createLinuxFirstInstallController(options, checkpoint);
  serviceController.probeInitialInstall();
  session.state.entries = [prepared, transaction];
  const release = { entrypointPath: `/opt/gjc-remote/releases/${committed.application.archive.sha256}/${committed.application.entrypoints.daemon}`,
    applicationManifestFingerprint: committed.application.manifestFingerprint };
  serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release, expectedCurrentSha256: null, siblings: [] });
  return { serviceController, native, session, transaction, configuration, release, options,
    template: committed.template, original: committed.original, templateBinding: committed.templateBinding };
}

for (const [label, patch] of Object.entries({
  'policy-Environment': { Environment: 'HOME=/private/secret' },
  'policy-normalization': { KillSignal: 'secret' },
  'policy-Restart': { Restart: 'always', NeedDaemonReload: 'yes' },
  'timestamp-before': { ExecMainStartTimestamp: 'Sun 2023-12-31 23:59:58 UTC' },
  'timestamp-after': { ExecMainStartTimestamp: 'Mon 2024-01-01 00:00:02 UTC' },
})) {
  test(`private G004 retains only the first start predicate: ${label}`, async () => {
    const { serviceController, native, session } = systemd255TrialFixture();
    const apply = native.managerMutator;
    native.managerMutator = (manager) => {
      apply(manager);
      if (native.process) Object.assign(manager, patch);
    };
    const writes = serviceController.writes;
    await assert.rejects(serviceController.startTrial({}), (error) => {
      assert.equal(error.code, 'SERVICE_TRIAL_NOT_OBSERVED');
      assert.equal(error.ambiguous, false);
      assert.equal(error.writes, writes);
      assert.equal(error.reason, label.startsWith('policy-') ? 'resource-drift' : 'invocation-not-observed');
      assert.doesNotMatch(JSON.stringify(error), /secret|start\./);
      return true;
    });
    assert.equal(serviceController.firstInstallTrialDiagnostic(), `start.${label}`);
    assert.equal(session.state.entries.at(-1).substep, 'action');
    assert.equal(native.invocation, 1);
  });
}

for (const [label, method, change] of [
  ['process-absent', 'read_process_facts', () => null],
  ['process-shape', 'read_process_facts', (p) => ({ ...p, extra: 'secret' })],
  ['process-state', 'read_process_facts', (p) => ({ ...p, state: 'T' })],
  ['process-facts', 'read_process_facts', (p) => ({ ...p, depth: -1 })],
  ['cgroup-absent', 'read_linux_service_cgroup', () => null],
  ['cgroup-shape', 'read_linux_service_cgroup', (g) => ({ ...g, extra: 'secret' })],
  ['cgroup-identity', 'read_linux_service_cgroup', (g) => ({ ...g, identity: {} })],
  ['cgroup-main', 'read_linux_service_cgroup', (g) => ({ ...g, processes: [] })],
  ['cgroup-members', 'read_linux_service_cgroup', (g) => ({ ...g, processCount: 2 })],
  ['cgroup-state', 'read_linux_service_cgroup', (g) => ({ ...g, processes: [{ ...g.processes[0], state: 'D' }] })],
  ['tree-fingerprint', 'read_linux_service_cgroup', (g) => ({ ...g, treeFingerprint: hex('d') })],
  ['tree-members', 'read_linux_service_cgroup', (g) => ({ ...g, processes: [{ ...g.processes[0], parentPid: 5 }] })],
]) {
  test(`private G004 identifies ${label} without additional observations`, async () => {
    const trace = [];
    const { serviceController, native, session } = systemd255TrialFixture(null, (options, model) => {
      const calls = { ...options.native };
      for (const name of ['read_process_facts', 'enumerate_process_tree', 'read_linux_service_cgroup']) {
        const read = calls[name];
        calls[name] = (...args) => {
          const value = read(...args);
          if (!model.process) return value;
          trace.push(name);
          return name === method ? change(value) : value;
        };
      }
      options.native = calls;
    });
    await assert.rejects(serviceController.startTrial({}), { code: 'SERVICE_TRIAL_NOT_OBSERVED',
      ambiguous: true, writes: serviceController.writes, reason: 'invocation-not-observed' });
    assert.equal(serviceController.firstInstallTrialDiagnostic(), `start.${label}`);
    assert.deepEqual(trace, method === 'read_process_facts' ? [method] :
      ['read_process_facts', 'enumerate_process_tree', method]);
    assert.equal(native.invocation, 1);
    assert.equal(session.state.entries.at(-1).phase, 'trial-start-intent');
  });
}

function delayedTrial({ afterSleep, onRead, onGroup, onManager } = {}) {
  const state = { now: baseClock, sleeps: 0, samples: 0, cancelled: false, grouped: false };
  const fixture = systemd255TrialFixture(null, (options, native, session) => {
    const original = options.native;
    options.native = {
      ...original,
      read_process_facts(pid) {
        if (native.process && !state.samples) {
          native.process.startTime = '14510465';
          native.process.state = 'D';
        }
        const value = original.read_process_facts(pid);
        if (value === null) return value;
        state.samples++;
        return onRead ? onRead(value, state, native) : value;
      },
      read_linux_service_cgroup(...args) {
        const value = original.read_linux_service_cgroup(...args);
        if (state.samples && value) {
          state.grouped = true;
          onGroup?.(value, state, session);
        }
        return value;
      },
    };
    const apply = native.managerMutator;
    native.managerMutator = (manager) => {
      apply(manager);
      if (native.process) onManager?.(manager, state);
    };
    options.clock = () => state.now;
    options.sleep = async (ms) => {
      assert.equal(ms, LINUX_SERVICE_CONTROLLER_LIMITS.startPollMs);
      state.sleeps++;
      state.now += ms;
      if (state.samples) {
        native.process.state = 'S';
        afterSleep?.(native, state, session);
      }
    };
    return () => {
      if (state.cancelled) throw Object.assign(new Error('cancelled'), { code: 'SERVICE_ABORTED' });
    };
  });
  return { ...fixture, state };
}

for (const [count, live] of [[1, 'S'], [2, 'R'], [29, 'S']]) {
  test(`private D wait accepts ${live} after ${count} sleeps on the original start only`, async () => {
    const { serviceController, native, session, state } = delayedTrial({
      afterSleep(n, s) { n.process.state = s.sleeps === count ? live : 'D'; },
    });
    const writes = serviceController.writes;
    const trial = await serviceController.startTrial({});
    assert.equal(trial.mainStartTime, '14510465');
    assert.equal(trial.invocationId, native.process.invocation);
    assert.equal(trial.boundaryMs, baseClock);
    assert.equal(state.sleeps, count);
    assert.equal(state.samples, count + 1);
    assert.equal(serviceController.writes, writes);
    assert.equal(native.invocation, 1);
    assert.equal(serviceController.firstInstallTrialDiagnostic(), null);
    assert.deepEqual(session.state.entries.slice(-3).map(({phase,substep}) => [phase,substep]), [
      ['trial-start-intent', 'intent'], ['trial-start-intent', 'action'], ['trial-start-observed', 'observed'],
    ]);
    await serviceController.runStartupGate({ trial, observeApplication: async () => ({
      applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'startup-only',
    }) });
    assert.ok(session.state.proof);
  });
}

async function refusedWait(fixture, code = 'SERVICE_TRIAL_NOT_OBSERVED') {
  const { serviceController, native, session } = fixture;
  const writes = serviceController.writes;
  await assert.rejects(serviceController.startTrial({}), { code });
  assert.equal(native.invocation, 1);
  assert.equal(serviceController.writes, writes);
  assert.equal(session.state.proof, null);
  assert.equal(session.state.entries.some(e => e.phase === 'trial-start-observed'), false);
}

test('private D wait consumes the original poll budget and never extends a pending action', async () => {
  const f = delayedTrial({ afterSleep(n) { n.process.state = 'D'; } });
  await refusedWait(f);
  assert.equal(f.state.samples, 30);
  assert.equal(f.state.sleeps, 29);
  assert.equal(f.serviceController.firstInstallTrialDiagnostic(), 'start.process-state');
  await assert.rejects(f.serviceController.startTrial({}), { code: 'SERVICE_TRIAL_NOT_OBSERVED', ambiguous: true });
  assert.equal(f.state.sleeps, 29);
  assert.equal(f.native.invocation, 1);
});

test('private D wait never bypasses manager refusal of an active unit without a main PID', async () => {
  const f = delayedTrial({ onManager(m) { m.MainPID = '0'; } });
  await refusedWait(f, 'SERVICE_STALE');
  assert.equal(f.state.samples, 0);
  assert.equal(f.state.sleeps, 0);
});

test('stock Linux rejects D immediately, without consuming a second process sample', async () => {
  const native = new FakeLinuxNative();
  const read = native.facade.read_process_facts;
  let samples = 0;
  native.facade = { ...native.facade, read_process_facts(pid) {
    const facts = read(pid);
    if (facts && ++samples === 1) return { ...facts, startTime: '14510465', state: 'D' };
    return facts;
  } };
  const fixture = serviceControllerFixture({ native });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [] });
  await refusedWait(fixture);
  assert.equal(samples, 1);
});

for (const [name, patch] of Object.entries({
  startTime: { startTime: '14510466' }, parent: { parentPid: 2 }, depth: { depth: 1 },
  pid: { pid: 6000 }, image: { executable: '/other' }, owner: { owner: 'uid:999' },
})) {
  test(`private D wait rejects changed ${name} even on return to S`, async () => {
    const f = delayedTrial({ onRead: (p, s) => s.samples === 1 ? p : { ...p, ...patch } });
    await refusedWait(f, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(f.state.sleeps, 1);
    assert.equal(f.state.grouped, false);
  });
}

for (const startTime of ['0', '001', '18446744073709551616', 'fake-start-1']) {
  test(`private D wait rejects invalid start ticks ${startTime} before sleeping`, async () => {
    const f = delayedTrial({ onRead: p => ({ ...p, startTime }) });
    await refusedWait(f, 'SERVICE_MANUAL_CLEANUP');
    assert.equal(f.state.sleeps, 0);
  });
}

test('private D wait refuses accessor facts without invoking getters', async () => {
  let invoked = false;
  const f = delayedTrial({ onRead: p => ({ ...p, get state() { invoked = true; return 'D'; } }) });
  await refusedWait(f);
  assert.equal(invoked, false);
  assert.equal(f.state.sleeps, 0);
});

for (const [name, setup, code] of [
  ['nonlive state', { afterSleep(n) { n.process.state = 'Z'; } }],
  ['disappearance', { onRead(p,s) { return s.samples === 2 ? null : p; } }],
  ['clock rollback', { afterSleep(n,s) { s.now = baseClock - 1; } }],
  ['invalid clock', { afterSleep(n,s) { s.now = NaN; } }],
  ['no time left to sleep', { onRead(p,s) { s.now = baseClock + 59900; return p; } }],
  ['sleep at cutoff', { afterSleep(n,s) { s.now = baseClock + 60000; } }],
  ['manager at cutoff', { onManager(m,s) { if (s.sleeps) s.now = baseClock + 60000; } }],
  ['last process read expired', { onRead(p,s) { if (s.samples > 1) s.now = baseClock + 60001; return p; } }],
  ['final proof expired', { onGroup(g,s) { s.now = baseClock + 60000; } }],
  ['cancelled', { afterSleep(n,s) { s.cancelled = true; } }, 'SERVICE_ABORTED'],
  ['boot change', { afterSleep(n) { n.boot = 'linux:00000000-0000-0000-0000-000000000002'; } }, 'SERVICE_MANUAL_CLEANUP'],
  ['changed invocation', { afterSleep(n) { n.process.invocation = '2'.repeat(32); } }, 'SERVICE_MANUAL_CLEANUP'],
  ['changed final manager', { onManager(m,s) { if (s.grouped) m.ExecMainStartTimestampMonotonic = '1700000'; } }, 'SERVICE_MANUAL_CLEANUP'],
  ['replacement tree and cgroup', { onRead(p,s,n) { if (s.samples === 2) n.process.startTime = '14510466'; return p; } }, 'SERVICE_MANUAL_CLEANUP'],
  ['pending at append', { onGroup(g,s,session) { session.state.pending = session.state.entries.at(-1); } }, 'SERVICE_PENDING'],
  ['head drift at append', { onGroup(g,s,session) {
    session.state.entries.push({ ...session.state.entries.at(-1), transactionFingerprint: hex('d') });
  } }, 'SERVICE_PENDING'],
]) {
  test(`private D wait stops on ${name}`, async () => {
    const f = delayedTrial(setup);
    await refusedWait(f, code);
    if (code === undefined) {
      const expected = name === 'nonlive state' ? 'process-state' :
        name === 'disappearance' ? 'process-absent' : 'process-time';
      assert.equal(f.serviceController.firstInstallTrialDiagnostic(), `start.${expected}`);
    }
    assert.equal(f.state.sleeps, name === 'no time left to sleep' ? 0 : 1);
  });
}

test('first-install diagnostics retain the original failure across subsequent probes', async () => {
  const { serviceController, native, session } = systemd255TrialFixture();
  native.cgroupPartial = true;
  await assert.rejects(serviceController.startTrial({}), { code: 'SERVICE_TRIAL_NOT_OBSERVED', ambiguous: true });
  assert.equal(serviceController.firstInstallTrialDiagnostic(), 'start.cgroup-members');
  native.cgroupPartial = false;
  native.cgroupTree = hex('c');
  await assert.rejects(serviceController.startTrial({}), { code: 'SERVICE_TRIAL_NOT_OBSERVED', ambiguous: true });
  assert.equal(serviceController.firstInstallTrialDiagnostic(), 'start.cgroup-members');
  assert.equal(native.invocation, 1);
  assert.equal(session.state.entries.at(-1).substep, 'action');
});

for (const label of ['startup.boot', 'startup.cgroup-identity', 'final.process-start', 'journal.empty']) {
  test(`private G004 distinguishes ${label} from initial observation`, async () => {
    const { serviceController, native, session } = systemd255TrialFixture();
    const trial = await serviceController.startTrial({});
    if (label === 'startup.boot') native.boot = 'linux:00000000-0000-0000-0000-000000000002';
    if (label === 'startup.cgroup-identity') native.cgroupIdentity.inode = '99';
    await assert.rejects(serviceController.runStartupGate({ trial, observeApplication: async () => {
      if (label === 'final.process-start') native.process.startTime = 'other';
      if (label === 'journal.empty') native.journalEntries.splice(1);
      return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'startup-only' };
    } }), { code: 'SERVICE_TRIAL_NOT_OBSERVED', ambiguous: false });
    assert.equal(serviceController.firstInstallTrialDiagnostic(), label);
    assert.equal(session.state.proof, null);
    assert.equal(native.invocation, 1);
  });
}

test('pinned G004 systemd255 dependencies apply to the exact build-selected trial template', async () => {
  const fixture = systemd255TrialFixture();
  assert.equal(hash(fixture.original.daemonTemplate), 'ae38b182173d6721f174d850145062222a083f20b765be24e410ad7f77467ac5');
  assert.equal(hash(fixture.template), {
    'systemd-private': '22e210d4437a4980a4a903410dd98f3561866109f710d2e9754ea3fffb8d2763',
    'guest-loopback': 'caee2583bd3c53d98bed3d7df61880835cb8e65c98f48ee12194cfdd21456d50',
  }[FIRST_INSTALL_NETWORK]);
  const observed = fixture.serviceController.probe();
  assert.equal(observed.platformPhase, 'trial');
  assert.equal(observed.manager.Conditions, '[unprintable]');
  assert.equal(observed.manager.AssertResult, 'no');
  assert.equal(observed.manager.UID, '[not set]');
  assert.equal(observed.manager.ControlGroup, '');
  assert.deepEqual(observed.manager.Requires.split(' ').sort(), ['sysinit.target', 'system.slice']);
  assert.equal(observed.manager.Before, 'shutdown.target');
  assert.equal(observed.manager.After.split(' ').includes(registryUnit), FIRST_INSTALL_NETWORK === 'systemd-private');
  assert.equal(observed.manager.Requisite, FIRST_INSTALL_NETWORK === 'systemd-private' ? registryUnit : '');
  assert.equal(observed.resourceDescriptor.templateSha256, fixture.templateBinding.artifactFingerprint);
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({
    applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'startup-only',
  }) });
  assert.equal(fixture.serviceController.firstInstallTrialDiagnostic(), null);
  fixture.serviceController.armFinalRestart({ release: fixture.release, siblings: [] });
  assert.equal(fixture.serviceController.probe().platformPhase, 'final-restart-armed');
  const writes = fixture.serviceController.writes;
  const enabled = fixture.serviceController.enableFinal();
  assert.equal(enabled.platformPhase, 'final');
  assert.equal(fixture.serviceController.writes > writes, true);
  assert.equal(enabled.manager.Before, 'multi-user.target shutdown.target');
  assert.equal(enabled.manager.WantedBy, 'multi-user.target');
  assert.equal(enabled.manager.ConditionResult, 'yes');
  assert.equal(enabled.manager.UID, '1003');
  assert.equal(fixture.native.mapFor().get('enablement-link').target, '/etc/systemd/system/gjc-remote-daemon@.service');
  const commands = fixture.native.calls.filter(([kind]) => kind === 'invoke').map((call) => call.slice(1));
  let brackets = 0;
  for (let i = 0; i < commands.length; i += 1) {
    if (commands[i][0] === '/usr/bin/busctl') assert.fail('unbracketed bus query');
    if (commands[i][1] !== 'show' || commands[i][3] === '--property=LoadState,ActiveState,SubState,MainPID') continue;
    assert.deepEqual(commands.slice(i, i + 3), [installShow, installQuery, installShow]);
    i += 2;
    brackets += 1;
  }
  assert.ok(brackets > 0);
});

for (const [label, change] of [
  ['working-directory mount', (manager) => { manager.After += ' -.mount'; }],
  ['foreign activation', (manager) => { manager.TriggeredBy = 'foreign.timer'; }],
  ['replacement command', (manager) => { manager.ExecStart = '/usr/bin/true'; }],
  ['prior start', (manager) => { manager.ExecMainStartTimestampMonotonic = '1'; }],
]) {
  test(`private G004 rejects template-only sentinel with ${label}`, () => {
    let reached = false;
    assert.throws(() => systemd255TrialFixture((manager) => {
      reached = true;
      change(manager);
    }), (error) => error.code === 'SERVICE_STALE');
    assert.equal(reached, true);
  });
}

for (const [label, mutate] of [
  ['missing property', (rows) => { rows.pop(); }],
  ['extra property', (rows) => { rows.push(rows[0]); }],
  ['wrong unit', (rows) => { rows[0].data = 'other.service'; }],
  ['wrong signature', (rows) => { rows[1].type = 'as'; }],
  ['nonempty conditions', (rows) => { rows[1].data = [['ConditionPathExists', false, false, '/tmp', 0]]; }],
  ['nonempty asserts', (rows) => { rows[2].data = [['AssertPathExists', false, false, '/tmp', 0]]; }],
  ['timestamp disagreement', (rows) => { rows[3].data = 1; }],
  ['numeric boolean', (rows) => { rows[5].data = 0; }],
  ['result disagreement', (rows) => { rows[6].data = true; }],
  ['unexpected invocation', (rows) => { rows[7].data = Array(16).fill(0); }],
  ['reordered states', (rows) => { [rows[8], rows[9]] = [rows[9], rows[8]]; }],
  ['extra key', (rows) => { rows[9].extra = false; }],
]) {
  test(`private G004 refuses typed observation with ${label}`, () => {
    const { serviceController, native } = systemd255TrialFixture();
    native.mutateProperties = mutate;
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_STALE');
    assert.equal(native.writes, 3);
  });
}

for (const result of [{ code: 1 }, { stderr: 'warning' }, { writes: 1 }]) {
  test(`private G004 rejects busctl ${Object.keys(result)[0]} failure`, () => {
    const { serviceController, native } = systemd255TrialFixture();
    native.mutateBusResult = (response) => Object.assign(response, result);
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_IO_FAILED');
  });
}

test('private G004 refuses a display change across otherwise valid typed observations', () => {
  const { serviceController, native } = systemd255TrialFixture();
  const apply = native.managerMutator;
  native.mutateBusResult = () => {
    native.managerMutator = (manager) => { apply(manager); manager.Asserts = ''; };
  };
  assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_STALE');
});

for (const [property, value] of [
  ['NRestarts', '1'], ['ExecMainStartTimestampMonotonic', '1'], ['ExecMainStartTimestamp', 'Mon 2024-01-01 00:00:00 UTC'],
  ['InvocationID', 'a'.repeat(32)], ['ConditionTimestampMonotonic', '1'], ['AssertTimestampMonotonic', '1'],
  ['ConditionResult', 'yes'], ['AssertResult', 'yes'], ['UID', '1003'], ['User', 'other'],
  ['ControlGroup', `/system.slice/${installUnit}`],
]) {
  test(`private G004 refuses stale suppressed trial ${property} before start`, async () => {
    const { serviceController, native } = systemd255TrialFixture();
    const apply = native.managerMutator;
    native.managerMutator = (manager) => { apply(manager); manager[property] = value; };
    await assert.rejects(serviceController.startTrial({}), (error) => error.code === 'SERVICE_STALE');
    assert.equal(native.calls.some((call) => call[2] === 'start'), false);
  });
}

for (const [property, value] of [
  ['UID', '[not set]'], ['UID', '1001'], ['ControlGroup', ''], ['ConditionResult', 'no'], ['AssertResult', 'no'],
  ['ConditionTimestampMonotonic', '0'], ['AssertTimestampMonotonic', '1600001'],
  ['ExecMainStartTimestampMonotonic', '0'], ['NRestarts', '1'],
]) {
  test(`private G004 active trial refuses ${property}=${value}`, async () => {
    const { serviceController, native } = systemd255TrialFixture();
    const trial = await serviceController.startTrial({});
    const apply = native.managerMutator;
    native.managerMutator = (manager) => { apply(manager); manager[property] = value; };
    assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'trial'), (error) => error.code === 'SERVICE_STALE');
  });
}

test('private G004 refuses typed invocation bytes from another active run during start polling', async () => {
  const { serviceController, native } = systemd255TrialFixture();
  native.mutateProperties = (rows) => { if (native.process !== null) rows[7].data[15] ^= 1; };
  await assert.rejects(serviceController.startTrial({}), (error) => error.code === 'SERVICE_STALE');
  assert.equal(native.invocation, 1);
});

for (const [label, mutate] of [
  ['missing sequence', (record) => { delete record.__SEQNUM; }],
  ['missing sequence ID', (record) => { delete record.__SEQNUM_ID; }],
  ['upper-case sequence ID', (record) => { record.__SEQNUM_ID = record.__SEQNUM_ID.toUpperCase(); }],
  ['noncanonical decimal', (record) => { record.__SEQNUM = `0${record.__SEQNUM}`; }],
  ['zero', (record) => { record.__SEQNUM = '0'; record.__CURSOR = `s=${record.__SEQNUM_ID};i=0`; }],
  ['uint64 overflow', (record) => {
    record.__SEQNUM = '18446744073709551616';
    record.__CURSOR = `s=${record.__SEQNUM_ID};i=10000000000000000`;
  }],
  ['lossy sequence mismatch', (record) => { record.__SEQNUM = String(BigInt(record.__SEQNUM) + 1n); }],
  ['mismatched ID', (record) => { record.__SEQNUM_ID = 'a'.repeat(32); }],
  ['missing cursor index', (record) => { record.__CURSOR = `s=${record.__SEQNUM_ID}`; }],
  ['missing cursor ID', (record) => { record.__CURSOR = `i=${BigInt(record.__SEQNUM).toString(16)}`; }],
  ['upper-case index', (record) => {
    record.__CURSOR = `s=${record.__SEQNUM_ID};i=${BigInt(record.__SEQNUM).toString(16).toUpperCase()}`;
  }],
  ['duplicate cursor ID', (record) => { record.__CURSOR += `;s=${record.__SEQNUM_ID}`; }],
  ['duplicate cursor index', (record) => { record.__CURSOR += `;i=${BigInt(record.__SEQNUM).toString(16)}`; }],
]) {
  test(`private G004 rejects journal ${label}`, async () => {
    const { serviceController, native } = systemd255TrialFixture();
    const trial = await serviceController.startTrial({});
    mutate(native.journalEntries[1]);
    assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'trial'), (error) => error.code === 'SERVICE_IO_FAILED');
  });
}

test('private G004 requires sequence metadata on the original journal boundary before start', async () => {
  const { serviceController, native } = systemd255TrialFixture();
  delete native.journalEntries[0].__SEQNUM_ID;
  await assert.rejects(serviceController.startTrial({}), (error) => error.code === 'SERVICE_IO_FAILED');
  assert.equal(native.invocation, 0);
});

test('pinned G004 dependency sets normalize ordering without ignoring missing or additional edges', () => {
  const fixture = systemd255TrialFixture();
  const apply = fixture.native.managerMutator;
  fixture.native.managerMutator = (manager) => {
    apply(manager);
    if (fixture.native.managerProbeCount % 2 === 0) return;
    for (const key of ['Requires', 'After', 'Before', 'Conflicts']) manager[key] = manager[key].split(' ').reverse().join(' ');
  };
  assert.equal(fixture.serviceController.probe().platformPhase, 'trial');
});

for (const variant of ['changed-original', 'duplicate-network', 'alternate-network']) {
  test(`private G004 refuses an existing ${variant} template before publishing anything`, () => {
    const base = systemd255CommittedFixture();
    const native = new FakeLinuxNative({ component: 'daemon', serviceKey: FIRST_INSTALL_KEY,
      configuration: FIRST_INSTALL_CONFIGURATION });
    const session = sessionFixture(base.committed);
    session.state.entries = [];
    const changed = {
      'changed-original': Buffer.from(base.template.toString('utf8').replace('Restart=on-failure', 'Restart=always')),
      'duplicate-network': Buffer.from(base.template.toString('utf8').replace(/PrivateNetwork=(yes|no)\n/, '$&$&')),
      'alternate-network': renderFirstInstallNetworkTemplate(base.original.daemonTemplate, alternateNetwork),
    }[variant];
    native.mapFor('__shared__').set('daemon-template', { state: 'file', bytes: changed });
    const options = { native: native.facade, session, locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} },
      invoke: native.invoke.bind(native), roles, configuration: FIRST_INSTALL_CONFIGURATION,
      clock: () => baseClock, sleep: async () => {}, templates: undefined };
    const serviceController = createLinuxFirstInstallController(options, () => {});
    assert.throws(() => serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' &&
      error.reason === 'template-drift' && error.writes === 0);
    assert.equal(native.mapFor('__shared__').get('daemon-template').bytes, changed);
    assert.equal(native.calls.some((call) => call[0] === 'invoke' || call[0] === 'publish_linux_service_object'), false);
    assert.equal(native.writes, 0);
    assert.equal(serviceController.writes, 0);
    assert.throws(() => createLinuxFirstInstallController({ ...options,
      templates: { botUnit: base.original.botUnit, daemonTemplate: changed } }, () => {}),
    (error) => error.code === 'SERVICE_INVALID' && error.writes === 0);
    assert.equal(native.writes, 0);
  });
}

for (const variant of ['other-service-key', 'other-runtime', 'other-architecture', 'network-override']) {
  test(`private G004 dependency profile refuses ${variant} before acquiring native service authority`, () => {
    const fixture = systemd255CommittedFixture();
    const session = { ...fixture.session,
      ...(variant === 'other-service-key' ? { serviceKey: `daemon-host-${'9'.repeat(64)}` } : {}),
      ...(variant === 'other-architecture' ? { architecture: 'arm64' } : {}),
    };
    const configuration = variant === 'other-runtime'
      ? { ...FIRST_INSTALL_CONFIGURATION, runtimePath: '/usr/bin/bun' } : FIRST_INSTALL_CONFIGURATION;
    assert.throws(() => createLinuxFirstInstallController({ native: fixture.native.facade, session,
      ...(variant === 'network-override' ? { networkProfile: alternateNetwork } : {}),
      locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} }, invoke: fixture.native.invoke.bind(fixture.native),
      roles, configuration, clock: () => baseClock, sleep: async () => {}, templates: undefined }, () => {}),
    (error) => error.code === 'SERVICE_INVALID' && error.writes === 0);
    assert.equal(fixture.native.calls.length, 0);
    assert.equal(fixture.native.writes, 0);
  });
}

for (const [property, missing] of [
  ['Requires', 'sysinit.target'], ['Requires', 'system.slice'],
  ['After', '-.mount'], ['After', 'basic.target'], ['After', 'network-online.target'],
  ['After', 'sysinit.target'], ['After', 'system.slice'], ['After', 'systemd-journald.socket'],
  ['Before', 'shutdown.target'], ['Conflicts', 'shutdown.target'], ['Wants', 'network-online.target'],
  ...(FIRST_INSTALL_NETWORK === 'systemd-private' ? [['After', registryUnit], ['Requisite', registryUnit]] : []),
]) {
  test(`pinned systemd255 ${property} must contain exact observed edge ${missing}`, () => {
    const fixture = systemd255TrialFixture();
    const apply = fixture.native.managerMutator;
    fixture.native.managerMutator = (manager) => {
      apply(manager);
      manager[property] = manager[property].split(' ').filter((edge) => edge !== missing).join(' ');
    };
    assert.equal(fixture.serviceController.probe().platformPhase, null);
    assert.equal(fixture.serviceController.writes, 3);
    assert.equal(fixture.native.writes, 3);
  });
}

for (const property of ['After', 'Wants', 'Before', 'Requires', 'Requisite', 'BindsTo', 'PartOf', 'Conflicts']) {
  test(`pinned systemd255 ${property} refuses an arbitrary new live edge`, () => {
    const fixture = systemd255TrialFixture();
    const apply = fixture.native.managerMutator;
    fixture.native.managerMutator = (manager) => { apply(manager); manager[property] += ' foreign.service'; };
    assert.equal(fixture.serviceController.probe().platformPhase, null);
    assert.equal(fixture.native.writes, 3);
  });
}

for (const running of [false, true]) {
  test(`committed G004 status derives exact enabled policy from retained generation and native link, running=${running}`, async () => {
    const fixture = systemd255CommittedFixture();
    if (running) fixture.native.process = { pid: 4001, invocation: '1'.repeat(32), startTime: 'model-start', treeFingerprint: hex('9') };
    const result = await publicLinuxStatus(fixture);
    assert.equal(result.status, 'ok');
    assert.equal(result.receipt.ownership, 'owned');
    assert.equal(result.receipt.service, running ? 'running' : 'stopped');
    assert.equal(result.receipt.activation, 'enabled');
    assert.equal(result.receipt.tree, 'unknown');
    assert.equal(fixture.native.mapFor().get('enablement-link').target, '/etc/systemd/system/gjc-remote-daemon@.service');
    assert.equal(fixture.serviceController.writes, 0);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.closes(), 1);
    assert.equal(fixture.native.calls.filter((call) => call[0] === 'invoke').every((call) =>
      call[2] === 'show' && call[3] === fixture.serviceController.unitName && call[4] === linuxServiceShowArgv(fixture.serviceController.unitName)[3]), true);
  });
}

// Isolate W's policy and fingerprint checks. The static package callback's
// stricter V2 pins are tested separately against the actual dwait template.
function packageStatusFixture(running, matches = () => true) {
  const fixture = systemd255CommittedFixture();
  const { native, session, configuration } = fixture;
  const invocation = '1'.repeat(32);
  if (running) native.process = { pid: 4001, invocation, startTime: 'model-start', treeFingerprint: hex('9') };
  const apply = native.managerMutator;
  native.managerMutator = manager => {
    apply(manager);
    Object.assign(manager, { InvocationID: invocation, Conditions: '[unprintable]', Asserts: '[unprintable]' });
    if (!running) Object.assign(manager, { UID: '[not set]', ControlGroup: '' });
  };
  const serviceController = createLinuxPackageStatusController({ native: native.facade, session,
    locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} }, invoke: native.invoke.bind(native),
    roles, configuration, clock: () => baseClock, sleep: undefined, templates: undefined,
  }, matches);
  return { fixture, serviceController };
}

for (const running of [false, true]) {
  test(`package W preserves raw manager evidence and enabled ownership, running=${running}`, async () => {
    const { fixture, serviceController } = packageStatusFixture(running);
    const result = await publicLinuxStatus(fixture, serviceController);
    assert.equal(result.status, 'ok');
    assert.equal(result.receipt.service, running ? 'running' : 'stopped');
    assert.equal(result.receipt.ownership, 'owned');
    assert.equal(result.receipt.activation, 'enabled');
    assert.equal(result.receipt.tree, 'unknown');
    assert.equal(serviceController.writes, 0);

    const changed = packageStatusFixture(running);
    const apply = changed.fixture.native.managerMutator;
    changed.fixture.native.managerMutator = manager => {
      apply(manager);
      if (changed.fixture.native.managerProbeCount === 1) manager.Asserts = '';
    };
    const refused = await publicLinuxStatus(changed.fixture, changed.serviceController);
    assert.equal(refused.code, 'SERVICE_PENDING');
  });
}

test('package W inactive policy is neither stock nor the never-started installer exception', () => {
  const { fixture, serviceController } = packageStatusFixture(false);
  const raw = serviceController.probe();
  assert.equal(raw.platformPhase, 'final');
  assert.equal(raw.manager.UID, '[not set]');
  assert.equal(raw.manager.ControlGroup, '');
  assert.equal(raw.manager.Conditions, '[unprintable]');
  assert.equal(raw.manager.Asserts, '[unprintable]');
  assert.equal(fixture.serviceController.probe().platformPhase, null);
  const apply = fixture.native.managerMutator;
  for (const change of [{ ConditionResult: 'no', AssertResult: 'no', InvocationID: '' },
    { UID: '1003' }, { ControlGroup: '/system.slice/unit' }, { ActiveState: 'failed' }]) {
    fixture.native.managerMutator = manager => { apply(manager); Object.assign(manager, change); };
    assert.equal(serviceController.probe().platformPhase, null);
  }
  assert.throws(() => packageStatusFixture(false, () => false).serviceController.probe(), { code: 'SERVICE_STALE' });
});

for (const [label, before, wantedBy] of [
  ['missing-target-ordering', 'shutdown.target', 'multi-user.target'],
  ['missing-target-want', 'multi-user.target shutdown.target', ''],
  ['mixed-disabled-projection', 'shutdown.target', ''],
  ['synthetic-offline-target', 'multi-user.target shutdown.target offline-trial.target', 'multi-user.target'],
  ['foreign-destination', 'multi-user.target shutdown.target', 'multi-user.target foreign.target'],
]) {
  test(`committed G004 exact enabled graph refuses ${label} instead of selecting a manager-reported variant`, () => {
    const fixture = systemd255CommittedFixture();
    const apply = fixture.native.managerMutator;
    fixture.native.managerMutator = (manager) => { apply(manager); manager.Before = before; manager.WantedBy = wantedBy; };
    assert.equal(fixture.serviceController.probe().platformPhase, null);
    assert.equal(fixture.serviceController.writes, 0);
    assert.equal(fixture.native.writes, 0);
  });
}

for (const [property, value] of [['WantedBy', 'multi-user.target foreign.target'], ['RequiredBy', 'multi-user.target'],
  ['TriggeredBy', 'foreign.timer'], ['UnitFileState', 'enabled']]) {
  test(`pinned systemd255 keeps activation proof strict for ${property}`, () => {
    const fixture = systemd255TrialFixture();
    const apply = fixture.native.managerMutator;
    fixture.native.managerMutator = (manager) => { apply(manager); manager[property] = value; };
    if (property === 'UnitFileState') {
      assert.throws(() => fixture.serviceController.probe(), (error) => error.code === 'SERVICE_STALE');
    } else {
      assert.notEqual(fixture.serviceController.probe().platformPhase, 'trial');
    }
    assert.equal(fixture.native.writes, 3);
    assert.equal(fixture.serviceController.writes, 3);
  });
}

test('default status rejects a coherent alternate network template, manager, journal and retained proof', () => {
  const fixture = systemd255CommittedFixture(alternateNetwork);
  assert.throws(() => fixture.serviceController.probe(), (error) => error.code === 'SERVICE_PENDING' &&
    error.reason === 'template-drift' && error.writes === 0);
  assert.equal(fixture.native.writes, 0);
});

for (const variant of ['resource-absent', 'references-absent', 'uncommitted', 'wrong-template-reference',
  'wrong-reference-transaction', 'wrong-resource-generation', 'alternate-network', 'removed-network',
  'missing-template', 'wrong-configuration', 'extra-dropin-directive']) {
  test(`pinned systemd255 ${variant} refuses profile selection without a legacy-policy fallback`, () => {
    const fixture = systemd255CommittedFixture();
    if (variant === 'resource-absent') fixture.session.readResourceProof = () => ({ present: false, value: null });
    if (variant === 'references-absent') fixture.session.state.references = { present: false, value: null };
    if (variant === 'uncommitted') fixture.session.state.entries = [buildServiceTransaction({ ...fixture.committed,
      phase: 'activation-observed', substep: 'observed', previousJournalFingerprint: fixture.committed.transactionFingerprint })];
    if (variant === 'wrong-template-reference' || variant === 'wrong-reference-transaction') {
      const shared = variant === 'wrong-template-reference' ? buildServiceArtifactBinding({ ...fixture.templateBinding,
        artifactFingerprint: hex('f') }, 'linux') : fixture.templateBinding;
      const current = buildServiceReferenceSlot({ ...fixture.reference.current,
        transactionId: variant === 'wrong-reference-transaction' ? 'tx-foreign' : fixture.reference.current.transactionId,
        artifacts: [fixture.appBinding, shared] }, { component: 'daemon', platform: 'linux' });
      fixture.session.state.references = { present: true, value: buildServiceReferenceRecord({ ...fixture.reference, current }) };
    }
    if (variant === 'wrong-resource-generation') fixture.session.readResourceProof = () => ({ present: true,
      value: { ...fixture.resource, serviceGeneration: 2 } });
    if (variant === 'alternate-network') fixture.native.mapFor('__shared__').get('daemon-template').bytes =
      renderFirstInstallNetworkTemplate(fixture.original.daemonTemplate, alternateNetwork);
    if (variant === 'removed-network') fixture.native.mapFor('__shared__').get('daemon-template').bytes = fixture.original.daemonTemplate;
    if (variant === 'missing-template') fixture.native.mapFor('__shared__').delete('daemon-template');
    if (variant === 'wrong-configuration') fixture.configuration.workingDirectory = '/foreign/working-directory';
    if (variant === 'extra-dropin-directive') fixture.native.mapFor().get('daemon-dropin').bytes = Buffer.concat([
      fixture.native.mapFor().get('daemon-dropin').bytes, Buffer.from('After=foreign.service\n'),
    ]);
    assert.throws(() => fixture.serviceController.probe(), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
    assert.equal(fixture.native.writes, 0);
  });
}

test('shipping/default policy does not gain the G004 implicit dependencies from manager reports', () => {
  const fixture = serviceControllerFixture({ component: 'daemon' });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  assert.equal(fixture.serviceController.probe().platformPhase, 'trial');
  fixture.native.managerMutator = (manager) => Object.assign(manager, {
    Requires: 'sysinit.target system.slice', After: '-.mount basic.target network-online.target sysinit.target system.slice systemd-journald.socket',
    Before: 'shutdown.target', Conflicts: 'shutdown.target',
  });
  assert.equal(fixture.serviceController.probe().platformPhase, null);
  assert.equal(fixture.native.mapFor('__shared__').get('daemon-template').bytes.equals(fakeTemplates().daemonTemplate), true);
});

for (const component of ['bot', 'daemon']) {
  for (const running of [false, true]) {
    test(`Linux ${component} status compares real Buffer snapshots and distinguishes enabled from running: ${running}`, async () => {
      const fixture = linuxStatusFixture({ component });
      if (running) fixture.native.process = { pid: 4001, invocation: '1'.repeat(32), startTime: 'fake-start-1', treeFingerprint: hex('2') };
      const file = component === 'bot' ? fixture.baseline.objects.botUnit : fixture.baseline.objects.dropin;
      assert.equal(Buffer.isBuffer(file.bytes), true);
      const next = fixture.serviceController.probe();
      const nextFile = component === 'bot' ? next.objects.botUnit : next.objects.dropin;
      assert.notStrictEqual(file.bytes, nextFile.bytes);
      assert.equal(file.bytes.equals(nextFile.bytes), true);
      fixture.native.calls.length = 0;
      fixture.native.managerProbeCount = 0;
      const result = await publicLinuxStatus(fixture);
      assert.equal(result.status, 'ok');
      assert.equal(result.receipt.ownership, 'owned');
      assert.equal(result.receipt.service, running ? 'running' : 'stopped');
      assert.equal(result.receipt.activation, 'enabled');
      assert.equal(result.receipt.tree, 'unknown');
      assert.equal(result.receipt.startupEvidence, 'unavailable');
      assert.equal(Object.hasOwn(result.receipt, 'objects'), false);
      assert.equal(Object.hasOwn(result.receipt, 'manager'), false);
    });
  }
}

for (const evidence of ['bytes', 'parentIdentity', 'containerIdentity', 'facts', 'link-target', 'bootId', 'invocation', 'manager-policy']) {
  test(`Linux status refuses changed ${evidence} in real service controller observations`, async () => {
    const fixture = linuxStatusFixture();
    let probes = 0;
    const serviceController = { probe() {
      const observation = fixture.serviceController.probe();
      if (++probes !== 2) return observation;
      if (evidence === 'bootId') return { ...observation, bootId: 'linux:00000000-0000-0000-0000-000000000002' };
      if (evidence === 'invocation') return { ...observation, manager: { ...observation.manager, InvocationID: '2'.repeat(32) } };
      if (evidence === 'manager-policy') return { ...observation, manager: { ...observation.manager, Description: 'changed manager policy' } };
      if (evidence === 'link-target') return { ...observation, objects: { ...observation.objects, enablementLink: { ...observation.objects.enablementLink, target: '/foreign.service' } } };
      const file = observation.objects.botUnit;
      // Keep the descriptor/facts hashes fixed: raw byte evidence must also
      // participate in comparison, not just its service controller-reported digest.
      if (evidence === 'bytes') file.bytes[0] ^= 0xff;
      else return { ...observation, objects: { ...observation.objects, botUnit: { ...file, [evidence]: { ...file[evidence], inode: '999999999' } } } };
      return observation;
    } };
    const result = await publicLinuxStatus(fixture, serviceController);
    assert.equal(result.status, 'refused');
    assert.equal(result.code, 'SERVICE_PENDING');
    assert.equal(result.writes, 0);
    assert.equal(result.ambiguous, false);
  });
}

test('Linux status pins the first native Buffer before the next probe can mutate it', async () => {
  const fixture = linuxStatusFixture();
  const observation = fixture.baseline;
  let probes = 0;
  const serviceController = { probe() {
    fixture.serviceController.probe();
    if (++probes === 2) observation.objects.botUnit.bytes[0] ^= 0xff;
    return observation;
  } };
  const result = await publicLinuxStatus(fixture, serviceController);
  assert.equal(result.status, 'refused');
  assert.equal(result.code, 'SERVICE_PENDING');
});

for (const [label, manager] of [
  ['activating', { ActiveState: 'activating', SubState: 'start', MainPID: '0' }],
  ['deactivating', { ActiveState: 'deactivating', SubState: 'stop-sigterm', MainPID: '4001' }],
  ['running without PID', { ActiveState: 'active', SubState: 'running', MainPID: '0' }],
  ['dead with PID', { ActiveState: 'inactive', SubState: 'dead', MainPID: '4001' }],
  ['active but dead', { ActiveState: 'active', SubState: 'dead', MainPID: '4001' }],
  ['inactive but running', { ActiveState: 'inactive', SubState: 'running', MainPID: '0' }],
  ['noncanonical PID', { MainPID: '01' }],
  ['overflow PID', { MainPID: '2147483648' }],
  ['not found but running', { LoadState: 'not-found', ActiveState: 'active', SubState: 'running', MainPID: '4001' }],
]) {
  test(`Linux status refuses stable but incoherent/transitioning manager evidence: ${label}`, async () => {
    const fixture = linuxStatusFixture();
    fixture.native.managerMutator = (value) => Object.assign(value, manager);
    const result = await publicLinuxStatus(fixture);
    assert.equal(result.status, 'refused');
    assert.equal(result.code, 'SERVICE_PENDING');
    assert.equal(result.writes, 0);
    assert.equal(result.ambiguous, false);
  });
}

test('Linux failed/dead zero-PID manager evidence reports stopped, not running', async () => {
  const fixture = linuxStatusFixture();
  fixture.native.managerMutator = (manager) => { manager.ActiveState = 'failed'; };
  const result = await publicLinuxStatus(fixture);
  assert.equal(result.status, 'ok');
  assert.equal(result.receipt.service, 'stopped');
  assert.equal(result.receipt.activation, 'enabled');
});

test('Linux status manager runtime overrides a conflicting abstract service hint', async () => {
  const fixture = linuxStatusFixture();
  const serviceController = { probe: () => ({ ...fixture.serviceController.probe(), service: 'running' }) };
  const result = await publicLinuxStatus(fixture, serviceController);
  assert.equal(result.status, 'ok');
  assert.equal(result.receipt.service, 'stopped');
});

for (const malformed of ['custom-prototype', 'non-string-value']) {
  test(`Linux status refuses malformed manager maps: ${malformed}`, async () => {
    const fixture = linuxStatusFixture();
    const serviceController = { probe() {
      const observation = fixture.serviceController.probe();
      const manager = malformed === 'custom-prototype'
        ? Object.assign(Object.create({ inherited: 'not native' }), observation.manager)
        : { ...observation.manager, MainPID: 0 };
      return { ...observation, manager };
    } };
    const result = await publicLinuxStatus(fixture, serviceController);
    assert.equal(result.status, 'refused');
    assert.equal(result.code, 'SERVICE_PENDING');
    assert.equal(result.writes, 0);
    assert.equal(result.ambiguous, false);
  });
}

for (const malformed of ['changing-runtime-getters', 'throwing-getter', 'setter-only', 'non-enumerable-data', 'symbol-data']) {
  test(`Linux status rejects manager descriptors without executing accessors: ${malformed}`, async () => {
    const fixture = linuxStatusFixture();
    let accessorCalls = 0;
    const reads = { ActiveState: 0, SubState: 0, MainPID: 0 };
    const serviceController = { probe() {
      const observation = fixture.serviceController.probe();
      const manager = Object.assign(Object.create(null), observation.manager);
      if (malformed === 'changing-runtime-getters') {
        for (const [key, running] of [['ActiveState', 'active'], ['SubState', 'running'], ['MainPID', '4001']]) {
          Object.defineProperty(manager, key, { enumerable: true, get() {
            accessorCalls += 1;
            return ++reads[key] <= 2 ? observation.manager[key] : running;
          } });
        }
      } else if (malformed === 'throwing-getter') {
        Object.defineProperty(manager, 'Description', { enumerable: true, get() {
          accessorCalls += 1;
          throw new Error('manager getter must not execute');
        } });
      } else if (malformed === 'setter-only') {
        Object.defineProperty(manager, 'Description', { enumerable: true, set(_) { accessorCalls += 1; } });
      } else if (malformed === 'non-enumerable-data') {
        Object.defineProperty(manager, 'MainPID', { value: '0', enumerable: false });
      } else {
        manager[Symbol('unexpected-manager-field')] = 'not native';
      }
      return { ...observation, manager };
    } };
    const result = await publicLinuxStatus(fixture, serviceController);
    assert.equal(accessorCalls, 0);
    assert.deepEqual(reads, { ActiveState: 0, SubState: 0, MainPID: 0 });
    assert.equal(result.status, 'refused');
    assert.equal(result.code, 'SERVICE_PENDING');
    assert.equal(result.writes, 0);
    assert.equal(result.ambiguous, false);
  });
}

// Baselines are admitted only from the durable prepared boundary.  Tests that
// seed a predecessor therefore perform that explicit admission before moving
// the journal head to transition-marker-intent.
function admitPreparedBaseline(fixture) {
  const current = fixture.session.state.entries[0];
  const prepared = buildServiceTransaction({
    ...current,
    phase: 'prepared',
    substep: 'none',
    previousJournalFingerprint: current.previousJournalFingerprint,
  });
  fixture.session.state.entries[0] = prepared;
  fixture.serviceController.probe();
  fixture.session.state.entries[0] = current;
}

function initialInstallFixture(options = {}) {
  const fixture = serviceControllerFixture(options);
  fixture.session.state.entries = [];
  fixture.native.omitAbsentExecStart = true;
  fixture.native.realAbsenceParents = true;
  return fixture;
}

for (const [field, changed] of [['owner', 'uid:1000'], ['mode', 0o100664]]) {
  test(`Linux refuses a systemd policy file with unsafe ${field}`, () => {
    const model = linuxStatusFixture();
    const unit = model.native.mapFor('bot').get('bot-unit');
    unit.identity = { ...(unit.identity ?? fakePhysicalIdentity('unsafe-unit')), [field]: changed };
    assert.throws(() => model.serviceController.probe(), { code: 'SERVICE_INVALID', writes: 0 });
    assert.equal(model.native.writes, 0);
  });
}

function prepareInitialInstall(fixture) {
  const prepared = buildServiceTransaction({
    ...fixture.transaction, phase: 'prepared', substep: 'none', previousJournalFingerprint: null,
  });
  const transition = buildServiceTransaction({
    ...prepared, phase: 'transition-marker-intent', substep: 'intent',
    previousJournalFingerprint: prepared.transactionFingerprint,
  });
  fixture.session.state.entries = [prepared, transition];
}

function seedTrustedDaemonTemplate(fixture) {
  const siblingKey = `daemon-host-${'2'.repeat(64)}`;
  fixture.session.state.siblings = [{ serviceKey: siblingKey }];
  fixture.native.templateOnlyManager = true;
  fixture.native.mapFor('__shared__').set('daemon-template', {
    state: 'file', bytes: fakeTemplates().daemonTemplate, identity: fakePhysicalIdentity('trusted-template'),
  });
  fixture.native.mapFor(siblingKey).set('daemon-dropin', {
    state: 'file', bytes: renderLinuxDaemonDropin({
      configuration: daemonConfiguration, entrypointPath: release().entrypointPath,
      restart: 'no', releaseFingerprint: hex('a'),
    }),
  });
  return siblingKey;
}

for (const component of ['bot', 'daemon']) {
  test(`${component} initial install admits real-format absence before prepared and publishes without absent ExecStart`, () => {
    const fixture = initialInstallFixture({ component });
    fixture.native.mapFor('__shared__').set('enablement-directory', { state: 'directory' });
    const baseline = fixture.serviceController.probeInitialInstall();
    assert.equal(baseline.platformPhase, 'absent');
    assert.deepEqual(baseline.manager, { LoadState: 'not-found', ActiveState: 'inactive', SubState: 'dead', MainPID: '0' });
    assert.equal(fixture.session.state.entries.length, 0);
    assert.equal(fixture.serviceController.writes, 0);
    const initialShows = fixture.native.calls.filter((call) => call[0] === 'invoke');
    assert.equal(initialShows.length, 2);
    for (const call of initialShows) {
      assert.deepEqual(call.slice(1), ['/usr/bin/systemctl', 'show', fixture.serviceController.unitName,
        '--property=LoadState,ActiveState,SubState,MainPID']);
    }
    prepareInitialInstall(fixture);
    assert.equal(fixture.serviceController.probe().platformPhase, 'absent');
    const published = fixture.serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
    });
    assert.equal(published.platformPhase, 'trial');
    const firstPublish = fixture.native.calls.findIndex((call) => call[0] === 'publish_linux_service_object');
    assert.equal(fixture.native.calls.slice(0, firstPublish).filter((call) => call[0] === 'invoke')
      .every((call) => call[4] === '--property=LoadState,ActiveState,SubState,MainPID'), true);
    assert.equal(fixture.serviceController.writes, component === 'bot' ? 1 : 3);
    assert.equal(fixture.serviceController.writes, fixture.native.writes);
    assert.equal(fixture.serviceController.probe().manager.ExecStart.includes(release().entrypointPath), true);
  });
}

for (const [label, result, code, writes] of [
  ['partial', { code: 0, stdout: 'LoadState=not-found\nActiveState=inactive\nSubState=dead\n', stderr: '', writes: 0 }, 'SERVICE_IO_FAILED', 0],
  ['duplicate', { code: 0, stdout: 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nMainPID=0\n', stderr: '', writes: 0 }, 'SERVICE_IO_FAILED', 0],
  ['extra', { code: 0, stdout: 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nExecStart=\n', stderr: '', writes: 0 }, 'SERVICE_IO_FAILED', 0],
  ['foreign', { code: 0, stdout: 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n', stderr: '', writes: 0 }, 'SERVICE_PENDING', 0],
  ['diagnostic', { code: 4, stdout: '', stderr: 'Unit was not found', writes: 0 }, 'SERVICE_IO_FAILED', 0],
  ['positive writes', { code: 0, stdout: 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n', stderr: '', writes: 3 }, 'SERVICE_IO_FAILED', 3],
]) {
  test(`initial install ${label} manager evidence refuses without publishing and keeps write accounting`, () => {
    const native = new FakeLinuxNative();
    native.invoke = (argv) => { native.calls.push(['invoke', ...argv]); return result; };
    const fixture = initialInstallFixture({ native });
    assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === code && error.writes === writes);
    assert.equal(fixture.serviceController.writes, writes);
    assert.equal(getServiceCleanupEvidenceInternal(fixture.serviceController).writes, writes);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.session.state.entries.length, 0);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object'), false);
  });
}

test('initial daemon install reuses only a live trusted sibling template without publishing it', () => {
  const fixture = initialInstallFixture({ component: 'daemon' });
  const siblingKey = seedTrustedDaemonTemplate(fixture);
  const baseline = fixture.serviceController.probeInitialInstall();
  assert.equal(baseline.platformPhase, 'absent');
  assert.equal(baseline.manager.LoadState, 'loaded');
  assert.equal(baseline.manager.ExecStart, '/usr/bin/false');
  prepareInitialInstall(fixture);
  const published = fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
    siblings: [{ serviceKey: siblingKey }],
  });
  assert.equal(published.platformPhase, 'trial');
  assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object' && call[1] === 'daemon-template'), false);
  assert.equal(fixture.native.writes, 2);
});

test('a new daemon template retaining cached not-found does not trigger a full absent-unit manager read', () => {
  const fixture = initialInstallFixture({ component: 'daemon' });
  fixture.native.templateOnlyManager = false;
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  assert.equal(fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
  }).platformPhase, 'trial');
  const dropinPublish = fixture.native.calls.findIndex((call) => call[0] === 'publish_linux_service_object' && call[1] === 'daemon-dropin');
  assert.equal(fixture.native.calls.slice(0, dropinPublish).filter((call) => call[0] === 'invoke')
    .every((call) => call[4] === '--property=LoadState,ActiveState,SubState,MainPID'), true);
  assert.equal(fixture.serviceController.writes, 3);
});

for (const reusedTemplate of [false, true]) {
  for (const boundary of ['before-baseline', 'after-baseline', 'after-action']) {
    for (const kind of ['directory', 'file', 'symlink']) {
      test(`daemon refuses ${kind} at /etc/systemd/system/gjc-remote-daemon@.service.d ${boundary}, reused template ${reusedTemplate}`, () => {
        const native = new FakeLinuxNative({ component: 'daemon',
          serviceKey: `daemon-host-${'1'.repeat(64)}`, configuration: daemonConfiguration });
        const base = native.facade;
        let templateDropinReads = 0;
        native.facade = Object.freeze({ ...base,
          read_linux_service_object(scope, objectKind) {
            if (objectKind === 'daemon-template-dropin-directory') {
              assert.equal(scope.key, '__shared__');
              templateDropinReads += 1;
            }
            return base.read_linux_service_object(scope, objectKind);
          },
        });
        const fixture = initialInstallFixture({ component: 'daemon', native });
        if (reusedTemplate) seedTrustedDaemonTemplate(fixture);
        else fixture.native.templateOnlyManager = false;
        const foreign = kind === 'directory' ? { state: 'directory' }
          : kind === 'file' ? { state: 'file', bytes: Buffer.from('foreign template drop-in path occupant\n') }
            : { state: 'symlink', target: '/missing/dangling-template-dropin' };
        const inject = () => fixture.native.mapFor('__shared__').set('daemon-template-dropin-directory', foreign);
        if (boundary === 'before-baseline') {
          inject();
          assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
          assert.equal(fixture.session.state.entries.length, 0);
          assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke'), false);
          assert.equal(fixture.native.calls.some((call) => call[0] === 'read_linux_service_object' && call[1] === 'daemon-template'), false);
        } else {
          fixture.serviceController.probeInitialInstall();
          prepareInitialInstall(fixture);
          if (boundary === 'after-baseline') inject();
          else {
            const append = fixture.session.appendJournal;
            fixture.session.appendJournal = (entry) => {
              append(entry);
              if (entry.substep === 'action') inject();
            };
          }
          assert.throws(() => fixture.serviceController.publishSuppressedResource({
            phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
            siblings: fixture.session.state.siblings,
          }), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
          assert.equal(fixture.session.state.entries.at(-1).substep, boundary === 'after-action' ? 'action' : 'intent');
        }
        assert.ok(templateDropinReads > 0);
        assert.equal(fixture.native.mapFor('__shared__').get('daemon-template-dropin-directory'), foreign);
        assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object' ||
          (call[0] === 'invoke' && call[2] === 'start')), false);
        assert.equal(fixture.native.writes, 0);
        assert.equal(fixture.serviceController.writes, 0);
      });
    }
  }
}

for (const variant of ['unsupported', 'query-error', 'wrong-kind', 'missing-writes', 'positive-writes']) {
  test(`daemon shared template drop-in ${variant} refuses without erasing write evidence`, () => {
    const native = new FakeLinuxNative({ component: 'daemon',
      serviceKey: `daemon-host-${'1'.repeat(64)}`, configuration: daemonConfiguration });
    const base = native.facade;
    native.facade = Object.freeze({ ...base,
      read_linux_service_object(scope, kind) {
        if (kind !== 'daemon-template-dropin-directory') return base.read_linux_service_object(scope, kind);
        assert.equal(scope.key, '__shared__');
        if (variant === 'unsupported' || variant === 'query-error') {
          throw Object.assign(new Error('private template drop-in lookup failure'), {
            code: variant === 'unsupported' ? 'SERVICE_UNSUPPORTED' : 'SERVICE_STALE', writes: 0, ambiguous: false,
          });
        }
        const result = base.read_linux_service_object(scope, kind);
        if (variant === 'wrong-kind') result.snapshot.objectKind = 'daemon-dropin-directory';
        if (variant === 'missing-writes') delete result.writes;
        if (variant === 'positive-writes') result.writes = 2;
        return result;
      },
    });
    const fixture = initialInstallFixture({ component: 'daemon', native });
    const writes = variant === 'positive-writes' ? 2 : 0;
    assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === writes);
    assert.equal(fixture.serviceController.writes, writes);
    assert.equal(getServiceCleanupEvidenceInternal(fixture.serviceController).writes, variant === 'missing-writes' ? null : writes);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke' || call[0] === 'publish_linux_service_object'), false);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.session.state.entries.length, 0);
  });
}

for (const kind of ['directory', 'file', 'symlink']) {
  test(`bot cached not-found with an existing dedicated drop-in ${kind} refuses without publishing or starting`, () => {
    const fixture = initialInstallFixture();
    const foreign = kind === 'directory' ? { state: 'directory' }
      : kind === 'file' ? { state: 'file', bytes: Buffer.from('foreign drop-in path occupant\n') }
        : { state: 'symlink', target: '/missing/dangling-bot-dropin' };
    fixture.native.mapFor().set('bot-dropin-directory', foreign);
    assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
    assert.equal(fixture.native.mapFor().get('bot-dropin-directory'), foreign);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke' || call[0] === 'publish_linux_service_object'), false);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.equal(fixture.session.state.entries.length, 0);
  });
}

for (const kind of ['file', 'symlink']) {
  for (const sharedTemplate of [false, true]) {
    test(`daemon cached not-found with a dedicated ${kind}, shared template ${sharedTemplate}, refuses before manager or publication`, () => {
      const fixture = initialInstallFixture({ component: 'daemon' });
      if (sharedTemplate) seedTrustedDaemonTemplate(fixture);
      const foreign = kind === 'file' ? { state: 'file', bytes: Buffer.from('foreign dedicated instance unit\n') }
        : { state: 'symlink', target: '/missing/dangling-instance-unit' };
      fixture.native.mapFor().set('daemon-instance-unit', foreign);
      fixture.native.managerMutator = (manager) => { manager.LoadState = 'not-found'; };
      assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
      assert.equal(fixture.native.mapFor().get('daemon-instance-unit'), foreign);
      assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke' || call[0] === 'publish_linux_service_object'), false);
      assert.equal(fixture.native.calls.some((call) => call[0] === 'read_linux_service_object' && call[1] === 'daemon-template'), false);
      assert.equal(fixture.native.writes, 0);
      assert.equal(fixture.serviceController.writes, 0);
      assert.equal(fixture.session.state.entries.length, 0);
    });
  }
}

for (const variant of ['unsupported', 'query-error', 'wrong-kind', 'wrong-container', 'parent-absent', 'missing-writes', 'positive-writes']) {
  test(`daemon dedicated-unit ${variant} is not native absence evidence`, () => {
    const native = new FakeLinuxNative({ component: 'daemon',
      serviceKey: `daemon-host-${'1'.repeat(64)}`, configuration: daemonConfiguration });
    const base = native.facade;
    native.facade = Object.freeze({ ...base,
      read_linux_service_object(scope, kind) {
        if (kind !== 'daemon-instance-unit') return base.read_linux_service_object(scope, kind);
        assert.equal(scope.key, native.serviceKey);
        if (variant === 'unsupported' || variant === 'query-error') {
          throw Object.assign(new Error('private instance lookup failure'), {
            code: variant === 'unsupported' ? 'SERVICE_UNSUPPORTED' : 'SERVICE_STALE', writes: 0, ambiguous: false,
          });
        }
        const result = base.read_linux_service_object(scope, kind);
        if (variant === 'wrong-kind') result.snapshot.objectKind = 'daemon-template';
        if (variant === 'wrong-container') result.snapshot.containerIdentity = fakeParentIdentity('unexpected-instance-container');
        if (variant === 'parent-absent') result.snapshot.state = 'parent-absent';
        if (variant === 'missing-writes') delete result.writes;
        if (variant === 'positive-writes') result.writes = 2;
        return result;
      },
    });
    const fixture = initialInstallFixture({ component: 'daemon', native });
    const writes = variant === 'positive-writes' ? 2 : 0;
    assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === writes);
    assert.equal(fixture.serviceController.writes, writes);
    assert.equal(getServiceCleanupEvidenceInternal(fixture.serviceController).writes, variant === 'missing-writes' ? null : writes);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke' || call[0] === 'publish_linux_service_object'), false);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.session.state.entries.length, 0);
  });
}

for (const variant of ['unreferenced-template', 'foreign-template', 'missing-sibling', 'template-recreated', 'activated-target']) {
  test(`initial daemon install refuses ${variant} without replacing the template or target`, () => {
    const fixture = initialInstallFixture({ component: 'daemon' });
    const siblingKey = seedTrustedDaemonTemplate(fixture);
    if (variant === 'unreferenced-template') fixture.session.state.siblings = [];
    if (variant === 'foreign-template') fixture.native.mapFor('__shared__').get('daemon-template').bytes = Buffer.from('foreign template\n');
    if (variant === 'missing-sibling') fixture.native.mapFor(siblingKey).delete('daemon-dropin');
    if (variant === 'activated-target') fixture.native.managerMutator = (manager) => { manager.MainPID = '42'; };
    if (variant === 'template-recreated') {
      fixture.serviceController.probeInitialInstall();
      fixture.native.mapFor('__shared__').get('daemon-template').identity = fakePhysicalIdentity('recreated-template');
    }
    assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) =>
      ['SERVICE_MANUAL_CLEANUP', 'SERVICE_STALE'].includes(error.code) && error.writes === 0);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.equal(fixture.session.state.entries.length, 0);
  });
}

for (const [component, objectKind] of [
  ['bot', 'bot-unit'], ['bot', 'bot-dropin-directory'], ['bot', 'enablement-link'],
  ['daemon', 'daemon-instance-unit'], ['daemon', 'daemon-dropin-directory'], ['daemon', 'daemon-dropin'],
]) {
  for (const boundary of ['after-baseline', 'after-action']) {
    test(`${component} initial install refuses ${objectKind} appearing ${boundary} before native writes`, () => {
      const fixture = initialInstallFixture({ component });
      fixture.serviceController.probeInitialInstall();
      prepareInitialInstall(fixture);
      const foreign = objectKind === 'enablement-link'
        ? { state: 'symlink', target: '/etc/systemd/system/gjc-remote-bot.service' }
        : ['daemon-dropin-directory', 'bot-dropin-directory'].includes(objectKind) ? { state: 'directory' }
          : { state: 'file', bytes: Buffer.from('foreign unit or drop-in\n') };
      const inject = () => fixture.native.mapFor().set(objectKind, foreign);
      if (boundary === 'after-baseline') inject();
      else {
        const append = fixture.session.appendJournal;
        fixture.session.appendJournal = (entry) => {
          append(entry);
          if (entry.phase === 'transition-marker-intent' && entry.substep === 'action') inject();
        };
      }
      assert.throws(() => fixture.serviceController.publishSuppressedResource({
        phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
      }), (error) => error.code === (['daemon-instance-unit', 'bot-dropin-directory'].includes(objectKind)
        ? 'SERVICE_PENDING' : 'SERVICE_MANUAL_CLEANUP') && error.writes === 0);
      assert.equal(fixture.native.writes, 0);
      assert.equal(fixture.serviceController.writes, 0);
      assert.equal(fixture.native.mapFor().get(objectKind), foreign);
      assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object'), false);
      assert.equal(fixture.session.state.entries.at(-1).substep, boundary === 'after-action' ? 'action' : 'intent');
    });
  }
}

test('a unit appearing inside the native null-CAS is not overwritten after the absence recheck', () => {
  const native = new FakeLinuxNative();
  const base = native.facade;
  const foreign = { state: 'file', bytes: Buffer.from('foreign CAS contender\n') };
  native.facade = Object.freeze({ ...base,
    publish_linux_service_object(...args) {
      native.mapFor().set('bot-unit', foreign);
      assert.equal(args[3], null);
      return base.publish_linux_service_object(...args);
    },
  });
  const fixture = initialInstallFixture({ native });
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  assert.throws(() => fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
  }), (error) => error.code === 'SERVICE_STALE' && error.writes === 0);
  assert.equal(fixture.native.mapFor().get('bot-unit'), foreign);
  assert.equal(fixture.native.writes, 0);
  assert.equal(fixture.serviceController.writes, 0);
  assert.equal(fixture.session.state.entries.at(-1).substep, 'action');
});

test('same-service controller retry cannot adopt a valid-profile directory rejected by the prepublication guard before native entry', () => {
  const fixture = initialInstallFixture({ component: 'daemon' });
  seedTrustedDaemonTemplate(fixture);
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  const foreign = { state: 'directory', identity: fakeParentIdentity('foreign-directory-before-native-entry') };
  const identity = { ...foreign.identity };
  const append = fixture.session.appendJournal;
  fixture.session.appendJournal = (entry) => {
    append(entry);
    if (entry.phase === 'transition-marker-intent' && entry.substep === 'action') {
      fixture.native.mapFor().set('daemon-dropin-directory', foreign);
    }
  };
  const input = { phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
    siblings: fixture.session.state.siblings };
  const refused = (error) => error.code === 'SERVICE_MANUAL_CLEANUP' &&
    error.reason === 'recreated-resource' && error.writes === 0;
  assert.throws(() => fixture.serviceController.publishSuppressedResource(input), refused);
  const head = fixture.session.state.entries.at(-1);
  assert.equal(head.substep, 'action');
  assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object'), false);
  for (let retry = 0; retry < 2; retry += 1) {
    assert.throws(() => fixture.serviceController.publishSuppressedResource(input), refused);
    assert.equal(fixture.session.state.entries.at(-1), head);
    assert.equal(fixture.native.mapFor().get('daemon-dropin-directory'), foreign);
    assert.deepEqual(foreign.identity, identity);
    assert.equal(fixture.native.mapFor().has('daemon-dropin'), false);
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
  }
  const callsBeforeFresh = fixture.native.calls.length;
  const fresh = serviceControllerFixture({ component: 'daemon', native: fixture.native,
    transaction: fixture.transaction, sessionObject: fixture.session });
  assert.throws(() => fresh.serviceController.publishSuppressedResource(input), refused);
  assert.equal(fixture.native.calls.length, callsBeforeFresh);
  assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object' ||
    (call[0] === 'invoke' && call[2] === 'start')), false);
  assert.equal(fixture.native.mapFor().get('daemon-dropin-directory'), foreign);
  assert.deepEqual(foreign.identity, identity);
});

for (const boundary of ['native-throw', 'recreated-before-observation']) {
  test(`directory publication retry refuses ${boundary} instead of crediting a directory-shaped post-state`, () => {
    const native = new FakeLinuxNative({ component: 'daemon',
      serviceKey: `daemon-host-${'1'.repeat(64)}`, configuration: daemonConfiguration });
    const base = native.facade;
    const foreignIdentity = fakeParentIdentity('foreign-after-native-directory-publication');
    let directoryEntries = 0;
    native.facade = Object.freeze({ ...base,
      publish_linux_service_object(...args) {
        const result = base.publish_linux_service_object(...args);
        if (args[1] !== 'daemon-dropin-directory') return result;
        directoryEntries += 1;
        if (boundary === 'native-throw') {
          throw Object.assign(new Error('native publication has no returned identity'), {
            code: 'SERVICE_IO_FAILED', writes: result.writes, ambiguous: true,
          });
        }
        native.mapFor().get('daemon-dropin-directory').identity = foreignIdentity;
        return result;
      },
    });
    const fixture = initialInstallFixture({ component: 'daemon', native });
    seedTrustedDaemonTemplate(fixture);
    fixture.serviceController.probeInitialInstall();
    prepareInitialInstall(fixture);
    const input = { phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
      siblings: fixture.session.state.siblings };
    assert.throws(() => fixture.serviceController.publishSuppressedResource(input), (error) =>
      error.code === (boundary === 'native-throw' ? 'SERVICE_IO_FAILED' : 'SERVICE_MANUAL_CLEANUP') && error.writes === 1);
    const directory = native.mapFor().get('daemon-dropin-directory');
    const identity = { ...directory.identity };
    const head = fixture.session.state.entries.at(-1);
    assert.equal(head.substep, 'action');
    assert.throws(() => fixture.serviceController.publishSuppressedResource(input), (error) =>
      error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === 1);
    assert.equal(directoryEntries, 1);
    assert.equal(native.mapFor().get('daemon-dropin-directory'), directory);
    assert.deepEqual(directory.identity, identity);
    assert.equal(native.mapFor().has('daemon-dropin'), false);
    assert.equal(native.writes, 1);
    assert.equal(fixture.serviceController.writes, 1);
    assert.equal(fixture.session.state.entries.at(-1), head);
    assert.equal(native.calls.some((call) => call[0] === 'invoke' && call[2] === 'start'), false);
  });
}

for (const boundary of ['between-observations', 'after-action']) {
  test(`initial manager activation ${boundary} refuses before a native publish`, () => {
    const fixture = initialInstallFixture();
    const activate = () => { fixture.native.managerMutator = (manager) => {
      manager.LoadState = 'loaded'; manager.ActiveState = 'active'; manager.SubState = 'running'; manager.MainPID = '42';
    }; };
    if (boundary === 'between-observations') {
      fixture.native.afterManagerProbe = () => { activate(); fixture.native.afterManagerProbe = null; };
      assert.throws(() => fixture.serviceController.probeInitialInstall(), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
      assert.equal(fixture.session.state.entries.length, 0);
    } else {
      fixture.serviceController.probeInitialInstall();
      prepareInitialInstall(fixture);
      const append = fixture.session.appendJournal;
      fixture.session.appendJournal = (entry) => {
        append(entry);
        if (entry.substep === 'action') activate();
      };
      assert.throws(() => fixture.serviceController.publishSuppressedResource({
        phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
      }), (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
      assert.equal(fixture.session.state.entries.at(-1).substep, 'action');
    }
    assert.equal(fixture.native.writes, 0);
    assert.equal(fixture.serviceController.writes, 0);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'publish_linux_service_object'), false);
  });
}

for (const variant of ['dedicated-unit', 'template-dropin', 'active-manager', 'recreated-template', 'recreated-directory']) {
  test(`initial daemon ${variant} race before drop-in CAS preserves both earlier writes and the refused action`, () => {
    const fixture = initialInstallFixture({ component: 'daemon' });
    fixture.serviceController.probeInitialInstall();
    prepareInitialInstall(fixture);
    const append = fixture.session.appendJournal;
    fixture.session.appendJournal = (entry) => {
      append(entry);
      if (entry.substep !== 'action' || fixture.native.writes !== 2) return;
      if (variant === 'dedicated-unit') fixture.native.mapFor().set('daemon-instance-unit', {
        state: 'file', bytes: Buffer.from('foreign instance override\n'),
      });
      if (variant === 'template-dropin') fixture.native.mapFor('__shared__').set('daemon-template-dropin-directory', { state: 'directory' });
      if (variant === 'active-manager') fixture.native.managerMutator = (manager) => {
        manager.ActiveState = 'active'; manager.SubState = 'running'; manager.MainPID = '42';
      };
      if (variant === 'recreated-template') fixture.native.mapFor('__shared__').get('daemon-template').identity = fakePhysicalIdentity('foreign-template-race');
      if (variant === 'recreated-directory') fixture.native.mapFor().get('daemon-dropin-directory').identity = fakeParentIdentity('foreign-directory-race');
    };
    const code = ['dedicated-unit', 'template-dropin'].includes(variant) ? 'SERVICE_PENDING'
      : variant === 'active-manager' ? 'SERVICE_STALE' : 'SERVICE_MANUAL_CLEANUP';
    assert.throws(() => fixture.serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
    }), (error) => error.code === code && error.writes === 2);
    assert.equal(fixture.native.writes, 2);
    assert.equal(fixture.serviceController.writes, 2);
    assert.equal(fixture.native.mapFor().has('daemon-dropin'), false);
    assert.equal(fixture.native.mapFor().has('enablement-link'), false);
    assert.equal(fixture.native.calls.some((call) => call[0] === 'invoke' && call[2] === 'start'), false);
    assert.equal(fixture.session.state.entries.at(-1).substep, 'action');
  });
}

test('initial daemon directory-action replay rechecks dedicated-unit absence before publishing the drop-in', () => {
  const fixture = initialInstallFixture({ component: 'daemon' });
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  const append = fixture.session.appendJournal;
  let crash = true;
  fixture.session.appendJournal = (entry) => {
    if (crash && fixture.native.writes === 2 && entry.substep === 'observed') {
      crash = false;
      throw new Error('test crash after directory native action');
    }
    append(entry);
  };
  const input = { phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] };
  assert.throws(() => fixture.serviceController.publishSuppressedResource(input), /test crash after directory native action/);
  assert.equal(fixture.native.writes, 2);
  const foreign = { state: 'file', bytes: Buffer.from('foreign dedicated instance appeared during replay\n') };
  fixture.native.mapFor().set('daemon-instance-unit', foreign);
  assert.throws(() => fixture.serviceController.publishSuppressedResource(input), (error) => error.code === 'SERVICE_PENDING' && error.writes === 2);
  assert.equal(fixture.native.mapFor().get('daemon-instance-unit'), foreign);
  assert.equal(fixture.native.mapFor().has('daemon-dropin'), false);
  assert.equal(fixture.native.writes, 2);
  assert.equal(fixture.serviceController.writes, 2);
});

test('checked-in templates and renders are byte-exact trial/final policy', () => {
  const sourceTemplates = loadLinuxServiceTemplates();
  assert.match(sourceTemplates.botUnit.toString('utf8'), /@GJC_REMOTE_PROOF_FINGERPRINT@/);
  const unknownTokenTemplates = {
    botUnit: Buffer.from(`${sourceTemplates.botUnit.toString('utf8')}\n# @GJC_REMOTE_UNKNOWN_TOKEN@\n`),
    daemonTemplate: Buffer.from(sourceTemplates.daemonTemplate),
  };
  assert.throws(() => renderLinuxBotUnit(unknownTokenTemplates, {
    configuration: botConfiguration, entrypointPath: '/srv/releases/current/bot.js', restart: 'no', releaseFingerprint: hex('a'),
  }), (error) => error.code === 'SERVICE_INVALID');
  const templates = fakeTemplates();
  assert.ok(templates.botUnit.includes(Buffer.from('@GJC_REMOTE_RESTART@')));
  assert.match(templates.daemonTemplate.toString('utf8'), /ExecStart=\/usr\/bin\/false/);
  assert.equal(linuxDaemonTemplateFingerprint(templates.daemonTemplate), hash(templates.daemonTemplate));
  const input = { configuration: botConfiguration, entrypointPath: '/srv/releases/current/bot.js', releaseFingerprint: hex('a') };
  const trial = renderLinuxBotUnit(templates, { ...input, restart: 'no' }).toString('utf8');
  const final = renderLinuxBotUnit(templates, { ...input, restart: 'on-failure' }).toString('utf8');
  assert.match(trial, /Restart=no/);
  assert.match(final, /Restart=on-failure/);
  assert.doesNotMatch(trial, /@GJC_REMOTE_/);
  assert.match(trial, new RegExp(`# gjc-remote-proof: ${hex('a')}`));
  assert.doesNotMatch(trial, /^(?:Condition[A-Za-z]*|Assert[A-Za-z]*|RefuseManualStart)=/m);
  assert.match(trial, /WorkingDirectory=\/srv\/gjc-remote-bot/);
  assert.match(trial, /Environment=HOME=\/var\/lib\/gjc-bot/);
  const dropin = renderLinuxDaemonDropin({ configuration: daemonConfiguration, entrypointPath: '/srv/releases/current/daemon.js', restart: 'no', releaseFingerprint: hex('b') }).toString('utf8');
  assert.equal(dropin, [
    '# gjc-remote proof-owned instance release pin; managed only by gjc-remote-service.',
    `# gjc-remote-release: ${hex('b')}`,
    '[Service]',
    'ExecStart=',
    'ExecStart=/usr/bin/bun /srv/releases/current/daemon.js',
    'WorkingDirectory=/srv/gjc-remote-daemon',
    'Environment=HOME=/var/lib/gjc-daemon',
    'Restart=no',
    '',
  ].join('\n'));
  assert.match(dropin, /ExecStart=\nExecStart=\/usr\/bin\/bun \/srv\/releases\/current\/daemon\.js/);
  assert.match(dropin, /Restart=no/);
  assert.doesNotMatch(dropin, /HOST_ID/);
});

test('fake-native bot lifecycle uses fixed argv and closed cumulative writes', async () => {
  const { serviceController, native, session, transaction } = serviceControllerFixture();
  assert.equal(serviceController.probe().platformPhase, 'absent');
  assert.equal(serviceController.writes, 0);
  serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const suppressed = serviceController.probe();
  assert.equal(suppressed.platformPhase, 'trial');
  assert.equal(suppressed.manager.LoadState, 'loaded');
  assert.equal(suppressed.manager.UnitFileState, 'disabled');
  assert.equal(suppressed.manager.Restart, 'no');
  assert.equal(suppressed.manager.ConditionResult, 'yes');
  assert.equal(suppressed.manager.AssertResult, 'yes');
  assert.equal(suppressed.manager.TriggeredBy, '');
  assert.equal(suppressed.manager.WantedBy, '');
  assert.equal(suppressed.manager.RequiredBy, '');
  const writesAfterPublish = serviceController.writes;
  assert.ok(writesAfterPublish > 0);
  assert.equal(Object.hasOwn(serviceController, 'firstInstallTrialDiagnostic'), false);
  const trial = await serviceController.startTrial({});
  assert.match(trial.invocationId, /^[0-9a-f]{32}$/);
  assert.equal(trial.mainPid, 4001);
  assert.equal(native.calls.some((call) => call[0] === 'invoke' && call[1] === '/usr/bin/systemctl' && call[2] === 'start' && call[3] === 'gjc-remote-bot.service'), true);
  assert.equal(session.state.entries.at(-1).phase, 'trial-start-observed');
  await serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  assert.ok(session.state.proof);
  serviceController.armFinalRestart({ release: release(), siblings: [] });
  const armed = serviceController.probe();
  assert.equal(armed.platformPhase, 'final-restart-armed');
  assert.equal(armed.manager.Restart, 'on-failure');
  assert.equal(armed.manager.UnitFileState, 'disabled');
  serviceController.enableFinal();
  const committed = serviceController.probe();
  assert.equal(committed.platformPhase, 'final');
  assert.equal(committed.manager.UnitFileState, 'enabled');
  assert.equal(committed.manager.WantedBy, 'multi-user.target');
  assert.equal(serviceController.writes >= writesAfterPublish, true);
  assert.equal(native.calls.filter((call) => call[0] === 'invoke').some((call) => call.includes('sh -c')), false);
  assert.equal(session.state.entries.at(-1).phase, 'activation-observed');
  assert.equal(transaction.transition.platformState.phase, 'trial');
});

test('journal cursor is stdout-shaped and empty journals use an explicit baseline', async () => {
  const fixture = serviceControllerFixture();
  fixture.native.emptyJournal = true;
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  assert.equal(trial.preStartCursor, '');
  const journalInvocation = fixture.native.calls.find((call) => call[0] === 'invoke' && call[1] === '/usr/bin/journalctl');
  assert.deepEqual(journalInvocation.slice(1), ['/usr/bin/journalctl', '-u', 'gjc-remote-bot.service', '-b', '-n', '0', '--quiet', '--show-cursor']);
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
});

for (const empty of [false, true]) {
  test(`startup and activation retain the original journal boundary while tails advance (empty=${empty})`, async () => {
    const fixture = serviceControllerFixture();
    fixture.native.emptyJournal = empty;
    if (!empty) {
      fixture.native.cursor = 's=0123;i=1;b=00000000000000000000000000000001;m=1;t=1;x=1';
      fixture.native.journalEntries[0].__CURSOR = fixture.native.cursor;
    }
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    const original = trial.preStartCursor;
    await fixture.serviceController.runStartupGate({ trial, observeApplication: async (observedTrial) => {
      assert.equal(observedTrial.preStartCursor, original);
      fixture.native.appendRuntimeJournal();
      return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' };
    } });
    const fingerprint = fixture.session.state.proof.platformEvidenceFingerprint;
    fixture.native.appendRuntimeJournal();
    assert.equal(fixture.serviceController.recoverTrialState().classification, 'resume-activation');
    fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
    fixture.native.appendRuntimeJournal();
    fixture.serviceController.enableFinal();
    assert.equal(fixture.serviceController.probe().platformPhase, 'final');
    assert.equal(fixture.session.state.proof.platformEvidenceFingerprint, fingerprint);
    assert.equal(trial.preStartCursor, original);
    assert.notEqual(fixture.native.cursor, original);
    const journalQueries = fixture.native.calls.filter((call) => call[0] === 'invoke' && call[1] === '/usr/bin/journalctl' && call.includes('--output=json'));
    assert.ok(journalQueries.length > 2);
    for (const query of journalQueries) {
      assert.equal(query.includes(`--boot=${bootId.slice(6).replaceAll('-', '')}`), true);
      assert.equal(query.includes('--unit=gjc-remote-bot.service'), true);
      if (query.includes('--lines=+1')) assert.equal(query.includes(`--cursor=${original}`), true);
      else {
        assert.equal(query.includes(`_SYSTEMD_INVOCATION_ID=${trial.invocationId}`), true);
        assert.equal(query.includes(`_PID=${trial.mainPid}`), true);
        assert.equal(query.includes(empty ? `--since=@${Math.floor(trial.boundaryMs / 1000)}` : `--after-cursor=${original}`), true);
      }
    }
  });
}

for (const variant of ['boundary-lost', 'required-record-lost', 'rewind', 'wrong-boot', 'wrong-unit', 'wrong-invocation', 'wrong-pid', 'old-record', 'same-cursor-substitution']) {
  test(`retained journal ${variant} refuses activation without replacing the original boundary`, async () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    fixture.native.appendRuntimeJournal();
    await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
    const original = trial.preStartCursor;
    const records = fixture.native.journalEntries;
    if (variant === 'boundary-lost') records.shift();
    if (variant === 'required-record-lost') records.splice(1, 1);
    if (variant === 'rewind') records.pop();
    if (variant === 'wrong-boot') records[1]._BOOT_ID = 'f'.repeat(32);
    if (variant === 'wrong-unit') records[1]._SYSTEMD_UNIT = 'foreign.service';
    if (variant === 'wrong-invocation') records[1]._SYSTEMD_INVOCATION_ID = 'f'.repeat(32);
    if (variant === 'wrong-pid') records[1]._PID = '9999';
    if (variant === 'old-record') records[1].__REALTIME_TIMESTAMP = String((baseClock - 1000) * 1000);
    if (variant === 'same-cursor-substitution') records[1].__MONOTONIC_TIMESTAMP = '2000001';
    const writes = fixture.serviceController.writes;
    assert.throws(() => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
      (error) => error.code === 'SERVICE_STALE' && error.writes === writes);
    assert.equal(fixture.serviceController.writes, writes);
    assert.equal(fixture.native.phase(), 'trial');
    assert.equal(fixture.native.mapFor().has('enablement-link'), false);
    assert.equal(trial.preStartCursor, original);
  });
}

for (const variant of ['empty', 'malformed', 'duplicate', 'overflow', 'nonzero', 'writes']) {
  test(`current-invocation journal ${variant} cannot be substituted by application evidence`, async () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    fixture.native.journalResultMutator = (result, argv, records) => {
      if (argv.includes('--lines=+1')) return;
      if (variant === 'empty') result.stdout = '';
      if (variant === 'malformed') result.stdout = '{"__CURSOR":"one","__CURSOR":"two"}\n';
      if (variant === 'duplicate') result.stdout += result.stdout;
      if (variant === 'overflow') result.stdout = Array.from({ length: 257 }, (_, index) =>
        `${JSON.stringify({ ...records[0], __CURSOR: `overflow-${index}` })}\n`).join('');
      if (variant === 'nonzero') { result.code = 1; result.stderr = 'required journal unavailable'; }
      if (variant === 'writes') result.writes = 2;
    };
    const writes = fixture.serviceController.writes;
    await assert.rejects(fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({
      applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected',
    }) }), (error) => ['SERVICE_IO_FAILED', 'SERVICE_TRIAL_NOT_OBSERVED'].includes(error.code) &&
      error.writes === writes + (variant === 'writes' ? 2 : 0));
    assert.equal(fixture.session.state.proof, null);
    assert.equal(fixture.native.mapFor().has('enablement-link'), false);
  });
}

test('caller cannot rebase a live trial onto a later journal cursor', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  fixture.native.appendRuntimeJournal();
  await assert.rejects(fixture.serviceController.runStartupGate({ trial: { ...trial, preStartCursor: fixture.native.cursor },
    observeApplication: () => assert.fail('rebased trial must be refused before application observation') }),
  (error) => error.code === 'SERVICE_STALE' && error.reason === 'startup-receipt-invalidated');
  assert.equal(fixture.session.state.proof, null);
});

async function firstInstallEvidenceFixture() {
  const fixture = initialInstallFixture({ component: 'daemon' });
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  return { ...fixture, trial };
}

test('first-install evidence captures actual manager/native/journal facts through trial and restart-armed edges without writes', async () => {
  const fixture = await firstInstallEvidenceFixture();
  const { serviceController, native, session, trial } = fixture;
  native.journalEntries[1].__MONOTONIC_TIMESTAMP = '2000001';
  const writes = serviceController.writes;
  const journalLength = session.state.entries.length;
  const captured = serviceController.captureFirstInstallTrialEvidence(trial, 'trial');
  assert.deepEqual(captured.manager, {
    unitName: serviceController.unitName, bootId, invocationId: native.process.invocation, mainPid: native.process.pid,
    activeState: 'active', subState: 'running', cgroupPath: serviceController.cgroupPath,
    cgroupIdentity: native.cgroupIdentity, releaseFingerprint: hex('a'),
    configurationFingerprint: serviceConfigurationFingerprint(daemonConfiguration, { component: 'daemon', platform: 'linux' }),
    resourceFingerprint: fixture.transaction.transition.platformResourceFingerprint,
    transactionFingerprint: session.state.entries.at(-1).transactionFingerprint,
  });
  assert.deepEqual(captured.originalBoundary, { preStartCursor: 'fake-1', boundaryMs: baseClock, bootId });
  assert.deepEqual(captured.journalRecords, [{
    cursor: native.journalEntries[1].__CURSOR, unitName: serviceController.unitName, bootId,
    invocationId: native.process.invocation, pid: native.process.pid, realtimeMs: baseClock, monotonicUsec: '2000001',
  }]);
  assert.equal(Object.isFrozen(captured.manager), true);
  assert.equal(Object.isFrozen(captured.originalBoundary), true);
  assert.equal(Object.isFrozen(captured.journalRecords[0]), true);
  assert.notEqual(captured.manager.cgroupIdentity, trial.cgroupIdentity);
  assert.equal(serviceController.writes, writes);
  assert.equal(session.state.entries.length, journalLength);
  await serviceController.runStartupGate({ trial, observeApplication: async () => {
    assert.equal(session.state.entries.at(-1).phase, 'starting');
    assert.equal(session.state.entries.at(-1).substep, 'intent');
    assert.equal(serviceController.captureFirstInstallTrialEvidence(trial, 'trial').manager.resourceFingerprint, trial.resourceFingerprint);
    return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'startup-only' };
  } });
  assert.equal(session.state.proof.connectivityObservation, 'startup-only');
  assert.equal(session.state.entries.at(-1).phase, 'startup-observed');
  native.appendRuntimeJournal();
  const beforeArm = serviceController.captureFirstInstallTrialEvidence(trial, 'trial');
  assert.equal(beforeArm.journalRecords.length, 2);
  assert.deepEqual(beforeArm.originalBoundary, captured.originalBoundary);
  serviceController.armFinalRestart({ release: release(), siblings: [] });
  const armedWrites = serviceController.writes;
  assert.equal(session.state.entries.at(-1).phase, 'activation-observed');
  assert.equal(session.state.entries.at(-1).substep, 'observed');
  const beforeEnable = serviceController.captureFirstInstallTrialEvidence(trial, 'final-restart-armed');
  assert.notEqual(beforeEnable.manager.resourceFingerprint, beforeArm.manager.resourceFingerprint);
  assert.equal(linuxServiceResourceFingerprint({
    ...serviceController.probe().resourceDescriptor, enablementLink: 'owned',
  }), fixture.transaction.transition.expectedAfterResourceFingerprint);
  assert.deepEqual(beforeEnable.originalBoundary, captured.originalBoundary);
  assert.equal(beforeEnable.manager.transactionFingerprint, trial.transactionFingerprint);
  assert.equal(serviceController.writes, armedWrites);
  serviceController.enableFinal();
  const finalWrites = serviceController.writes;
  assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'final-restart-armed'),
    (error) => ['SERVICE_STALE', 'SERVICE_MANUAL_CLEANUP'].includes(error.code));
  assert.equal(serviceController.writes, finalWrites);
});

test('pending first-install evidence may observe no records, but cannot lose an already retained record', async () => {
  const fixture = await firstInstallEvidenceFixture();
  const { serviceController, native, trial } = fixture;
  const first = native.journalEntries.pop();
  assert.deepEqual(serviceController.captureFirstInstallTrialEvidence(trial, 'trial').journalRecords, []);
  native.journalEntries.push(first);
  assert.equal(serviceController.captureFirstInstallTrialEvidence(trial, 'trial').journalRecords.length, 1);
  native.journalEntries.pop();
  assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'trial'), (error) => error.code === 'SERVICE_STALE');
});

for (const variant of ['manager-invocation', 'manager-pid', 'manager-stopped', 'manager-cgroup',
  'native-start', 'native-dead', 'native-cgroup', 'foreign-unit', 'journal-invocation', 'journal-loss', 'rebased-trial', 'fresh-service-controller']) {
  test(`first-install evidence refuses independently changed ${variant} instead of echoing the retained trial`, async () => {
    const fixture = await firstInstallEvidenceFixture();
    const { serviceController, native, trial } = fixture;
    serviceController.captureFirstInstallTrialEvidence(trial, 'trial');
    if (variant === 'manager-invocation') native.managerMutator = (manager) => { manager.InvocationID = 'f'.repeat(32); };
    if (variant === 'manager-pid') native.managerMutator = (manager) => { manager.MainPID = '9999'; };
    if (variant === 'manager-stopped') native.managerMutator = (manager) => { manager.ActiveState = 'inactive'; manager.SubState = 'dead'; };
    if (variant === 'manager-cgroup') native.managerMutator = (manager) => { manager.ControlGroup = '/system.slice/foreign.service'; };
    if (variant === 'native-start') native.process.startTime = 'replaced-start-time';
    if (variant === 'native-dead') native.process.state = 'Z';
    if (variant === 'native-cgroup') native.cgroupIdentity = { device: '1', inode: '9999' };
    if (variant === 'foreign-unit') native.mapFor().get('daemon-dropin').bytes = renderLinuxDaemonDropin({
      configuration: daemonConfiguration, entrypointPath: '/foreign/release.js', restart: 'no', releaseFingerprint: hex('a'),
    });
    if (variant === 'journal-invocation') native.journalEntries[1]._SYSTEMD_INVOCATION_ID = 'f'.repeat(32);
    if (variant === 'journal-loss') native.journalEntries = [];
    let capturedTrial = trial;
    if (variant === 'rebased-trial') capturedTrial = { ...trial, preStartCursor: native.cursor };
    const subject = variant === 'fresh-service-controller' ? serviceControllerFixture({ component: 'daemon', native,
      transaction: fixture.transaction, sessionObject: fixture.session }).serviceController : serviceController;
    const writes = subject.writes;
    const nativeWrites = native.writes;
    assert.throws(() => subject.captureFirstInstallTrialEvidence(capturedTrial, 'trial'),
      (error) => ['SERVICE_STALE', 'SERVICE_MANUAL_CLEANUP', 'SERVICE_INVALID'].includes(error.code));
    assert.equal(subject.writes, writes);
    assert.equal(native.writes, nativeWrites);
    assert.equal(native.mapFor().has('enablement-link'), false);
  });
}

test('first-install evidence validates requested resource phase and rechecks manager changes during journal reads', async () => {
  const fixture = await firstInstallEvidenceFixture();
  const { serviceController, native, trial } = fixture;
  assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'final'), (error) => error.code === 'SERVICE_INVALID');
  assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'final-restart-armed'), (error) => error.code === 'SERVICE_PENDING');
  let currentJournalReads = 0;
  native.journalResultMutator = (_result, argv) => {
    if (argv.includes('--lines=+1')) return;
    if (++currentJournalReads === 2) native.managerMutator = (manager) => { manager.InvocationID = 'f'.repeat(32); };
  };
  const writes = serviceController.writes;
  assert.throws(() => serviceController.captureFirstInstallTrialEvidence(trial, 'trial'), (error) => error.code === 'SERVICE_STALE');
  assert.equal(currentJournalReads, 2);
  assert.equal(serviceController.writes, writes);
});

test('first-install capture revalidates new manager and journal facts before each final policy edge', async () => {
  const fixture = await firstInstallEvidenceFixture();
  const { serviceController, native, trial } = fixture;
  await serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'startup-only' }) });
  assert.equal(fixture.session.state.proof.connectivityObservation, 'startup-only');
  serviceController.captureFirstInstallTrialEvidence(trial, 'trial');
  native.managerMutator = (manager) => { manager.InvocationID = 'f'.repeat(32); };
  const writes = serviceController.writes;
  assert.throws(() => serviceController.armFinalRestart({ release: release(), siblings: [] }), (error) => error.code === 'SERVICE_STALE');
  assert.equal(serviceController.writes, writes);
  native.managerMutator = null;
  serviceController.armFinalRestart({ release: release(), siblings: [] });
  serviceController.captureFirstInstallTrialEvidence(trial, 'final-restart-armed');
  native.journalEntries.pop();
  const armedWrites = serviceController.writes;
  assert.throws(() => serviceController.enableFinal(), (error) => error.code === 'SERVICE_STALE');
  assert.equal(serviceController.writes, armedWrites);
  assert.equal(native.mapFor().has('enablement-link'), false);
});

test('first-install daemon capture cannot turn bot-only connectivity evidence into a startup proof', async () => {
  const fixture = await firstInstallEvidenceFixture();
  const { serviceController, native, session, trial } = fixture;
  const writes = serviceController.writes;
  let captured = false;
  await assert.rejects(serviceController.runStartupGate({ trial, observeApplication: async () => {
    assert.equal(session.state.entries.at(-1).phase, 'starting');
    const observation = serviceController.captureFirstInstallTrialEvidence(trial, 'trial');
    assert.equal(observation.manager.invocationId, native.process.invocation);
    assert.ok(observation.journalRecords.length > 0);
    captured = true;
    return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' };
  } }), (error) => error.code === 'SERVICE_INVALID' && error.operation === 'run_startup_gate' && error.writes === writes);
  assert.equal(captured, true);
  assert.equal(session.state.proof, null);
  assert.equal(session.state.entries.at(-1).phase, 'starting');
  assert.equal(serviceController.writes, writes);
  assert.equal(native.mapFor().has('enablement-link'), false);
});

test('R/S transitions across independent process/tree/cgroup reads preserve membership through activation', async () => {
  const native = new FakeLinuxNative();
  const read = native.read_process_facts.bind(native);
  let reads = 0;
  native.read_process_facts = (pid) => {
    const facts = read(pid);
    return facts === null ? null : { ...facts, state: ++reads % 2 === 0 ? 'R' : 'S' };
  };
  native.facade = Object.freeze({ ...native.facade, read_process_facts: native.read_process_facts });
  const fixture = serviceControllerFixture({ native });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
  fixture.serviceController.enableFinal();
  assert.ok(reads > 10);
  assert.equal(fixture.serviceController.probe().platformPhase, 'final');
});

test('managed observation keeps all 45 properties and never fills a missing or empty projection', () => {
  const argv = linuxServiceShowArgv('gjc-remote-bot.service');
  assert.equal(argv[3].slice('--property='.length).split(',').length, 45);
  assert.equal(Object.isFrozen(argv), true);
  const fixture = serviceControllerFixture();
  fixture.native.invoke = () => assert.fail('construction captures the runner');
  assert.deepEqual(fixture.serviceController.probe().manager, Object.assign(Object.create(null), managerDefaults('gjc-remote-bot.service', 'bot')));
  const show = fixture.native.calls.find((call) => call[0] === 'invoke');
  assert.deepEqual(show.slice(1), argv);
  for (const stdout of ['', 'LoadState=loaded\n']) {
    const native = new FakeLinuxNative();
    native.invoke = () => ({ code: 0, stdout, stderr: '', writes: 0 });
    const missing = serviceControllerFixture({ native });
    assert.throws(() => missing.serviceController.probe(), (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 0);
  }
});

for (const [timestamp, accepted] of [
  ['Mon 2024-01-01 09:00:00 KST', true],
  ['Mon 2024-01-01 08:59:58 KST', false],
  ['Mon 2024-01-01 09:00:02 KST', false],
  ['Mon 2024-01-01 09:00:00 CST', false],
  ['Mon 2024-01-01 09:00:00', false],
  ['Tue 2024-01-01 09:00:00 KST', false],
  ['Mon 2024-02-31 09:00:00 KST', false],
]) {
  test(`timezone-bearing start timestamp ${timestamp} ${accepted ? 'binds' : 'refuses'} the actual start boundary`, async () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    fixture.native.managerMutator = (manager) => { if (manager.MainPID !== '0') manager.ExecMainStartTimestamp = timestamp; };
    if (accepted) assert.equal((await fixture.serviceController.startTrial({})).boundaryMs, baseClock);
    else await assert.rejects(fixture.serviceController.startTrial({}), (error) =>
      error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && error.reason === 'invocation-not-observed');
  });
}

for (const [duration, accepted] of [['0min 35s', true], ['0min 34s', false], ['1min 30s', false],
  ['35s 0min', false], ['35s 1s', false], ['35s  0ms', false], ['35s trailing', false]]) {
  test(`composite duration ${duration} ${accepted ? 'matches' : 'cannot replace'} the exact 35-second stop policy`, () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    fixture.native.managerMutator = (manager) => { manager.TimeoutStopUSec = duration; manager.KillSignal = '15'; };
    assert.equal(fixture.serviceController.probe().platformPhase, accepted ? 'trial' : null);
  });
}

test('sibling configuration comparison ignores ExecStart invocation display fields but not the executable argv', () => {
  const fixture = initialInstallFixture({ component: 'daemon' });
  const sibling = seedTrustedDaemonTemplate(fixture);
  let observations = 0;
  let foreign = false;
  fixture.native.managerMutator = (manager) => {
    if (manager.SyslogIdentifier !== `gjc-remote-daemon-${sibling}`) return;
    manager.ExecStart = `{ path=/usr/bin/bun ; argv[]=/usr/bin/bun ${foreign ? '/foreign/release.js' : release().entrypointPath} ; ignore_errors=no ; start_time=Mon 2024-01-01 00:00:00 UTC ; stop_time=n/a ; pid=${++observations} ; code=(null) ; status=0/0 ; }`;
  };
  fixture.serviceController.probeInitialInstall();
  prepareInitialInstall(fixture);
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
    siblings: [{ serviceKey: sibling }] });
  assert.equal(fixture.serviceController.probe().platformPhase, 'trial');
  // Change the sibling's executable argv across the two snapshots of a new
  // resource publication; changing only its display pid did not drift.
  const writes = fixture.serviceController.writes;
  const before = observations;
  fixture.native.afterManagerProbe = () => { if (observations > before) { foreign = true; fixture.native.afterManagerProbe = null; } };
  assert.throws(() => fixture.serviceController.publishSuppressedResource({ phase: 'resource-published', release: release(), expectedCurrentSha256: null,
    siblings: [{ serviceKey: sibling }] }), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'sibling-drift');
  assert.equal(fixture.serviceController.writes, writes);
});

for (const [field, value] of [['state', 'Z'], ['state', 'X'], ['state', 'T'], ['state', 'unknown'],
  ['pid', 9999], ['parentPid', 2], ['startTime', 'reused-pid-start'], ['executable', '/foreign/image'],
  ['owner', 'uid:9999'], ['depth', 1]]) {
  test(`startup refuses changed ${field}=${value} even when the opaque native tree hash is unchanged`, async () => {
    const native = new FakeLinuxNative();
    const base = native.facade;
    let mutate = false;
    native.facade = Object.freeze({ ...base, read_linux_service_cgroup(...args) {
      const result = base.read_linux_service_cgroup(...args);
      if (mutate && result !== null) result.processes[0][field] = value;
      return result;
    } });
    const fixture = serviceControllerFixture({ native });
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    mutate = true;
    await assert.rejects(fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({
      applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected',
    }) }), (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && error.reason === 'epoch-lost');
    assert.equal(fixture.session.state.proof, null);
    assert.equal(fixture.native.mapFor().has('enablement-link'), false);
  });
}

test('a store-shaped pending journal tail refuses Linux observation before native reads', () => {
  const fixture = serviceControllerFixture({ session: { pending: { phase: 'transition-marker-intent', substep: 'action' } } });
  const calls = fixture.native.calls.length;
  const writes = fixture.native.writes;
  assert.throws(() => fixture.serviceController.probe(),
    (error) => error.code === 'SERVICE_PENDING' && error.writes === 0);
  assert.equal(fixture.native.calls.length, calls);
  assert.equal(fixture.native.writes, writes);
});

test('service controller CHECK denies before open and remains sticky across calls', () => {
  const { serviceController, native } = serviceControllerFixture();
  let checks = 0;
  runWithServiceStatusCheckpointsInternal(() => { checks += 1; return false; }, () => {
    let primary;
    assert.throws(() => serviceController.probe(), (error) => { primary = error; return error.code === 'SERVICE_ABORTED'; });
    assert.throws(() => serviceController.probe(), (error) => error === primary);
  });
  assert.equal(checks, 1);
  assert.deepEqual(native.calls, []);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.total, 0);
});

for (const acquisition of [1, 2]) {
  test(`service controller registers scope ${acquisition} before denied AFTER CHECK`, () => {
    const native = new FakeLinuxNative();
    const closed = [];
    native.facade = Object.freeze({ ...native.facade,
      close_service_handle(handle) { closed.push(handle.key); },
    });
    const { serviceController } = serviceControllerFixture({ native });
    let opened = 0;
    const checks = [];
    runWithServiceStatusCheckpointsInternal((event) => {
      checks.push(event);
      return event.operation !== 'open_linux_service_scope' || event.phase !== 'AFTER' || ++opened !== acquisition;
    }, () => assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_ABORTED'));
    assert.deepEqual(closed, acquisition === 1 ? ['bot'] : ['__shared__', 'bot']);
    assert.equal(native.calls.some((call) => call[0] === 'read_linux_service_object'), false);
    assert.equal(checks.some((event) => event.operation === 'close_service_handle'), false);
    const evidence = getServiceCleanupEvidenceInternal(serviceController);
    assert.equal(evidence.cleanup.total, acquisition);
    assert.equal(evidence.cleanup.closed, acquisition);
    assert.equal(evidence.writes, 0);
  });
}

test('sibling scope is registered before its denied AFTER CHECK', () => {
  const fixture = serviceControllerFixture({ component: 'daemon' });
  const closed = [];
  // Capture close ownership before constructing the service controller facade.
  const native = fixture.native;
  native.facade = Object.freeze({ ...native.facade, close_service_handle(handle) { closed.push(handle.key); } });
  const { serviceController } = serviceControllerFixture({ component: 'daemon', native });
  const siblingKey = `daemon-host-${'2'.repeat(64)}`;
  runWithServiceStatusCheckpointsInternal((event) => event.operation !== 'open_linux_service_scope' || event.phase !== 'AFTER', () => {
    assert.throws(() => serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null,
      siblings: [{ serviceKey: siblingKey }],
    }), (error) => error.code === 'SERVICE_ABORTED');
  });
  assert.deepEqual(closed, [siblingKey]);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 1);
  assert.equal(native.writes, 0);
});

for (const primary of [Object.freeze(new Error('private frozen CHECK primary')), undefined, null, false, 0, '']) {
  test(`service controller preserves exact CHECK primary ${String(primary)} through independent failed closes`, () => {
    const native = new FakeLinuxNative();
    const closed = [];
    native.facade = Object.freeze({ ...native.facade,
      close_service_handle(handle) {
        closed.push(handle.key);
        throw Object.freeze(Object.assign(new Error('private close detail'), {
          code: 'SERVICE_IO_FAILED', writes: handle.key === '__shared__' ? 2 : 3, ambiguous: true,
        }));
      },
    });
    const { serviceController } = serviceControllerFixture({ native });
    const descriptors = primary instanceof Error ? Object.getOwnPropertyDescriptors(primary) : null;
    runWithServiceStatusCheckpointsInternal((event) => {
      if (event.operation === 'read_linux_service_object' && event.phase === 'AFTER') throw primary;
      return true;
    }, () => {
      let caught = false;
      try { serviceController.probe(); } catch (error) { caught = true; assert.strictEqual(error, primary); }
      assert.equal(caught, true);
    });
    assert.deepEqual(closed, ['__shared__', 'bot']);
    const evidence = getServiceCleanupEvidenceInternal(serviceController);
    assert.equal(evidence.hasPrimary, true);
    assert.equal(evidence.writes, 5);
    assert.equal(serviceController.writes, 5);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 2);
    assert.equal(evidence.cleanup.closed, 0);
    assert.equal(evidence.cleanup.blockedUnattempted, 0);
    assert.equal(JSON.stringify(evidence).includes('private'), false);
    if (descriptors) {
      assert.deepEqual(Object.getOwnPropertyDescriptors(primary), descriptors);
      assert.deepEqual(getServiceCleanupEvidenceInternal(primary), evidence);
    }
    const before = native.calls.length;
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_PENDING');
    assert.equal(native.calls.length, before);
    assert.equal(closed.length, 2);
  });
}

test('two matching probes close their own scopes without settling or closing borrowed locks', () => {
  const native = new FakeLinuxNative();
  const acquired = [];
  const closed = [];
  const base = native.facade;
  native.facade = Object.freeze({ ...base,
    open_linux_service_scope(...args) { const value = base.open_linux_service_scope(...args); acquired.push(value.handle); return value; },
    close_service_handle(handle) { assert.ok(acquired.includes(handle), 'borrowed locks are not owned'); closed.push(handle); },
  });
  const { serviceController } = serviceControllerFixture({ native });
  const checks = [];
  runWithServiceStatusCheckpointsInternal((event) => { checks.push(event); return true; }, () => {
    assert.deepEqual(serviceController.probe(), serviceController.probe());
  });
  assert.deepEqual(closed, [acquired[1], acquired[0], acquired[3], acquired[2]]);
  assert.equal(new Set(closed).size, 4);
  assert.deepEqual(checks.filter((event) => event.operation === 'read_boot_id').map((event) => event.phase), ['BEFORE', 'AFTER', 'BEFORE', 'AFTER']);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 4);
});

test('actual service controller nested probe spans retain the outer owner until reverse closure', () => {
  const native = new FakeLinuxNative();
  const acquired = [];
  const closed = [];
  const base = native.facade;
  native.facade = Object.freeze({ ...base,
    open_linux_service_scope(...args) { const value = base.open_linux_service_scope(...args); acquired.push(value.handle); return value; },
    close_service_handle(handle) { closed.push(handle); },
  });
  const { serviceController } = serviceControllerFixture({ native });
  native.managerMutator = () => { native.managerMutator = null; assert.equal(serviceController.probe().platformPhase, 'absent'); };
  assert.equal(serviceController.probe().platformPhase, 'absent');
  assert.deepEqual(closed, [acquired[3], acquired[2], acquired[1], acquired[0]]);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 4);
  assert.equal(serviceController.probe().platformPhase, 'absent');
});

for (const phase of ['BEFORE', 'AFTER']) {
  test(`synchronous argv ${phase} CHECK fences command admission and accounts returned writes`, () => {
    const native = new FakeLinuxNative();
    const baseInvoke = native.invoke.bind(native);
    native.invoke = (argv) => ({ ...baseInvoke(argv), writes: 4 });
    const { serviceController } = serviceControllerFixture({ native });
    const primary = Object.freeze(new Error('private command CHECK'));
    runWithServiceStatusCheckpointsInternal((event) => {
      if (event.operation === 'invoke_linux_service_command' && event.phase === phase) {
        assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, phase === 'BEFORE' ? 0 : 4);
        throw primary;
      }
      return true;
    }, () => assert.throws(() => serviceController.probe(), (error) => error === primary));
    assert.equal(native.calls.filter((call) => call[0] === 'invoke').length, phase === 'BEFORE' ? 0 : 1);
    assert.equal(serviceController.writes, phase === 'BEFORE' ? 0 : 4);
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 2);
  });
}

test('command failure writes and independent close writes are disjoint, never cumulative deltas', () => {
  const native = new FakeLinuxNative();
  const primary = Object.freeze(Object.assign(new Error('private command failure'), { code: 'SERVICE_PENDING', writes: 2 }));
  native.invoke = () => { throw primary; };
  native.facade = Object.freeze({ ...native.facade, close_service_handle(handle) {
    throw Object.assign(new Error('private close'), { code: 'SERVICE_IO_FAILED', writes: handle.key === '__shared__' ? 3 : 5 });
  } });
  const { serviceController } = serviceControllerFixture({ native });
  assert.throws(() => serviceController.probe(), (error) => error.cause === primary && error.writes === 2);
  assert.equal(serviceController.writes, 10);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, 10);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.attemptedUnconfirmed, 2);
});

for (const writes of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, undefined]) {
  test(`invalid acquisition write count ${String(writes)} retains ownership and unknown evidence`, () => {
    const native = new FakeLinuxNative();
    const base = native.facade;
    const closed = [];
    native.facade = Object.freeze({ ...base,
      open_linux_service_scope(...args) { return { ...base.open_linux_service_scope(...args), writes }; },
      close_service_handle(handle) { closed.push(handle.key); },
    });
    const { serviceController } = serviceControllerFixture({ native });
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_INVALID');
    assert.deepEqual(closed, ['bot']);
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, null);
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 1);
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_PENDING');
  });
}

for (const missing of [false, true]) {
  test(`unknown command writes (missing=${missing}) are registered before AFTER CHECK`, () => {
    const native = new FakeLinuxNative();
    native.invoke = () => missing ? { code: 0, stdout: '', stderr: '' } : { code: 0, stdout: '', stderr: '', writes: NaN };
    const { serviceController } = serviceControllerFixture({ native });
    const primary = Object.freeze(new Error('private CHECK'));
    runWithServiceStatusCheckpointsInternal((event) => {
      if (event.operation === 'invoke_linux_service_command' && event.phase === 'AFTER') throw primary;
      return true;
    }, () => assert.throws(() => serviceController.probe(), (error) => missing ? error === primary : error.code === 'SERVICE_INVALID'));
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, null);
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.closed, 2);
  });
}

for (const writes of [0, -1, NaN, undefined]) {
  test(`no-primary service controller cleanup uncertainty refuses prepared success (close writes=${String(writes)})`, () => {
    const native = new FakeLinuxNative();
    const closed = [];
    native.facade = Object.freeze({ ...native.facade, close_service_handle(handle) {
      closed.push(handle.key);
      throw Object.assign(new Error('private uncertain close'), { code: 'SERVICE_IO_FAILED', writes });
    } });
    const { serviceController } = serviceControllerFixture({ native });
    assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_MANUAL_CLEANUP');
    assert.deepEqual(closed, ['__shared__', 'bot']);
    const evidence = getServiceCleanupEvidenceInternal(serviceController);
    assert.equal(evidence.hasPrimary, false);
    assert.equal(evidence.writes, writes === 0 ? 0 : null);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 2);
  });
}

for (const writes of [0, undefined]) {
  test(`V2 probe-only subject retains primary failure and unconfirmed close writes=${writes}`, () => {
    const native = new FakeLinuxNative();
    const session = sessionFixture(transactionFixture({ component: 'bot', serviceKey: 'bot',
      configuration: botConfiguration, releaseFingerprint: hex('a') }));
    const facade = { ...native.facade, close_service_handle() {
      throw Object.assign(new Error('close'), { code: 'SERVICE_IO_FAILED', writes });
    } };
    const serviceController = createLinuxPackageStatusController({ native: facade, session,
      locks: { artifact: {}, sharedTemplate: {}, serviceKey: {} }, invoke: native.invoke.bind(native),
      roles, configuration: botConfiguration, clock: () => baseClock, sleep: undefined, templates: undefined,
    }, () => false);
    assert.deepEqual(Object.keys(serviceController).sort(), ['probe', 'writes']);
    assert.throws(() => serviceController.probe(), { code: 'SERVICE_STALE' });
    const evidence = getServiceCleanupEvidenceInternal(serviceController);
    assert.equal(evidence.hasPrimary, true);
    assert.equal(evidence.writes, writes ?? null);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 2);
  });
}

test('CLI status merges actual service controller and store cleanup uncertainty without counting either twice', async () => {
  const native = new FakeLinuxNative();
  let failClose = false;
  native.facade = Object.freeze({ ...native.facade, close_service_handle(handle) {
    if (failClose) throw Object.assign(new Error('private service controller close'), { code: 'SERVICE_IO_FAILED', writes: handle.key === '__shared__' ? 2 : 3 });
  } });
  const fixture = linuxStatusFixture({ native });
  failClose = true;
  const primary = Object.freeze(Object.assign(new Error('private frozen primary'), { code: 'SERVICE_PENDING', writes: 0 }));
  const descriptors = Object.getOwnPropertyDescriptors(primary);
  fixture.session.close = () => {
    fixture.session.writes = 3;
    const failure = Object.assign(new Error('private store close'), { code: 'SERVICE_IO_FAILED', writes: 3 });
    // The fake session publishes the same private store-close report that its
    // thrown failure carries, as the real store's ledger does.
    recordServiceCleanupOutcomeInternal(fixture.session, true, failure, [failure], null, 3);
    throw failure;
  };
  const receipt = await runWithServiceStatusCheckpointsInternal((event) => {
    if (event.operation === 'read_linux_service_object' && event.phase === 'AFTER') throw primary;
    return true;
  }, () => runServiceCli({ argv: ['status'], input: canonicalJsonBytes(fixture.request),
    lifecycle: fixture.lifecycle, platform: 'linux', architecture: 'x64' }));
  assert.equal(receipt.status, 'refused');
  assert.equal(receipt.code, 'SERVICE_PENDING');
  assert.equal(receipt.writes, 8);
  assert.equal(receipt.ambiguous, true);
  const evidence = getServiceCleanupEvidenceInternal(fixture.lifecycle);
  const serviceControllerEvidence = getServiceCleanupEvidenceInternal(fixture.serviceController);
  assert.equal(evidence.writes, 8);
  assert.equal(serviceControllerEvidence.writes, 5);
  assert.equal(evidence.cleanup.total, serviceControllerEvidence.cleanup.total + 1);
  assert.equal(evidence.cleanup.closed, serviceControllerEvidence.cleanup.closed);
  assert.equal(evidence.cleanup.attemptedUnconfirmed, 3);
  assert.equal(evidence.cleanup.failures.filter((failure) => failure.resourceKind === 'LINUX_SCOPE').length, 2);
  assert.deepEqual(getServiceCleanupEvidenceInternal(primary), evidence);
  assert.deepEqual(Object.getOwnPropertyDescriptors(primary), descriptors);
  assert.equal(JSON.stringify(evidence).includes('private'), false);
});

for (const operation of ['open_linux_service_scope', 'read_linux_service_object']) {
  test(`missing ${operation} write receipt is unknown before denied AFTER CHECK`, () => {
    const native = new FakeLinuxNative();
    const base = native.facade;
    const closed = [];
    native.facade = Object.freeze({ ...base,
      [operation](...args) {
        const result = base[operation](...args);
        const { writes, ...missing } = result;
        assert.equal(writes, 0);
        return missing;
      },
      close_service_handle(handle) { closed.push(handle.key); },
    });
    const { serviceController } = serviceControllerFixture({ native });
    const primary = Object.freeze(new Error('private denied AFTER'));
    runWithServiceStatusCheckpointsInternal((event) => {
      if (event.operation === operation && event.phase === 'AFTER') {
        assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, null);
        throw primary;
      }
      return true;
    }, () => assert.throws(() => serviceController.probe(), (error) => error === primary));
    assert.deepEqual(closed, operation === 'open_linux_service_scope' ? ['bot'] : ['__shared__', 'bot']);
    assert.equal(getServiceCleanupEvidenceInternal(serviceController).writes, null);
  });
}

test('zero-write refusal and fixed-argv start without a new invocation stay closed', async () => {
  const fixture = serviceControllerFixture();
  const before = fixture.serviceController.writes;
  assert.throws(() => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: { ...release(), applicationManifestFingerprint: 'not-hex' }, expectedCurrentSha256: null, siblings: [] }), (error) => error.code === 'SERVICE_INVALID' && error.writes === before);
  fixture.native.suppressStart = true;
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await assert.rejects(fixture.serviceController.startTrial({}), (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && error.reason === 'invocation-not-observed');
});

test('same-content recreated unit identity refuses before native mutation', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const item = fixture.native.mapFor('bot').get('bot-unit');
  item.identity = fakePhysicalIdentity('recreated-unit');
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes,
  );
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreation refuses before trial start', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.native.mapFor('bot').get('bot-unit').identity = fakePhysicalIdentity('recreated-before-start');
  const writes = fixture.native.writes;
  await assert.rejects(fixture.serviceController.startTrial({}),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes);
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreation refuses before supervisor stop', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await fixture.serviceController.startTrial({});
  fixture.native.mapFor('bot').get('bot-unit').identity = fakePhysicalIdentity('recreated-before-stop');
  const writes = fixture.native.writes;
  await assert.rejects(fixture.serviceController.stopAndQuiesce(),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes);
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreation refuses before final enablement', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
  fixture.native.mapFor('bot').get('bot-unit').identity = fakePhysicalIdentity('recreated-before-enable');
  const writes = fixture.native.writes;
  assert.throws(() => fixture.serviceController.enableFinal(),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes);
  assert.equal(fixture.native.writes, writes);
});

test('recreated primary caught by the fresh in-scope enable snapshot', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial,
    observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
  // The pre-probe has already read the old identity; mutate before its
  // manager read so only the fresh in-scope snapshot can reject the replay.
  fixture.native.afterManagerProbe = () => {
    fixture.native.mapFor('bot').get('bot-unit').identity = fakePhysicalIdentity('recreated-in-enable-snapshot');
    fixture.native.afterManagerProbe = null;
  };
  const writes = fixture.native.writes;
  assert.throws(() => fixture.serviceController.enableFinal(),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes);
  assert.equal(fixture.native.writes, writes);
});

test('same-content adoption without a current-session identity receipt refuses', () => {
  const fixture = serviceControllerFixture();
  const bytes = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: '/srv/releases/current/daemon.js',
    restart: 'no',
    releaseFingerprint: hex('a'),
  });
  fixture.native.mapFor('bot').set('bot-unit', {
    state: 'file', bytes, identity: fakePhysicalIdentity('preexisting'),
  });
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes,
  );
  assert.equal(fixture.native.writes, writes);
});

test('journal phase regression is rejected before resource mutation', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.serviceController.publishSuppressedResource({ phase: 'resource-published', release: release(), expectedCurrentSha256: null, siblings: [] });
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_PENDING' && error.writes === writes,
  );
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreated shared template refuses before native mutation', () => {
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'2'.repeat(64)}` });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const item = fixture.native.mapFor('__shared__').get('daemon-template');
  item.identity = fakePhysicalIdentity('recreated-template');
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes,
  );
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreated enablement link refuses before native mutation', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.native.mapFor('bot').set('enablement-link', {
    state: 'symlink',
    target: '/etc/systemd/system/gjc-remote-bot.service',
    identity: fakePhysicalIdentity('recreated-link'),
  });
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'resource-published', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writes,
  );
  assert.equal(fixture.native.writes, writes);
});

test('same-content recreated daemon drop-in and directory refuse before native mutation', () => {
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'3'.repeat(64)}` });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const map = fixture.native.mapFor(fixture.native.serviceKey);
  map.get('daemon-dropin').identity = fakePhysicalIdentity('recreated-dropin');
  const writesAfterDropin = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({ phase: 'resource-published', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writesAfterDropin,
  );
  assert.equal(fixture.native.writes, writesAfterDropin);

  // Restore the drop-in receipt by starting a fresh fixture, then recreate
  // only the parent directory to cover the directory identity boundary.
  const second = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'4'.repeat(64)}` });
  second.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const shared = second.native.mapFor(second.native.serviceKey);
  shared.get('daemon-dropin-directory').identity = fakeParentIdentity('recreated-directory');
  const writesAfterDirectory = second.native.writes;
  assert.throws(
    () => second.serviceController.publishSuppressedResource({ phase: 'resource-published', release: release(), expectedCurrentSha256: null, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === writesAfterDirectory,
  );
  assert.equal(second.native.writes, writesAfterDirectory);
});

test('recreated unit and drop-in refuse removal before native mutation', async () => {
  const bot = serviceControllerFixture();
  bot.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await bot.serviceController.stopAndQuiesce();
  const botUnit = bot.native.mapFor('bot').get('bot-unit');
  botUnit.identity = fakePhysicalIdentity('recreated-unit-removal');
  const botWrites = bot.native.writes;
  assert.throws(
    () => bot.serviceController.removeResource({ expectedCurrentSha256: hash(botUnit.bytes), siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === botWrites,
  );
  assert.equal(bot.native.writes, botWrites);

  const daemon = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'5'.repeat(64)}` });
  daemon.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await daemon.serviceController.stopAndQuiesce();
  const dropin = daemon.native.mapFor(daemon.native.serviceKey).get('daemon-dropin');
  dropin.identity = fakePhysicalIdentity('recreated-dropin-removal');
  const daemonWrites = daemon.native.writes;
  assert.throws(
    () => daemon.serviceController.removeResource({ expectedCurrentSha256: hash(dropin.bytes), siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === daemonWrites,
  );
  assert.equal(daemon.native.writes, daemonWrites);
});

test('stopping action replay reconciles quiescence without a second systemctl stop', async () => {
  const native = new FakeLinuxNative();
  const transaction = transactionFixture();
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'stopping' && entry.substep === 'observed') {
        crash = false;
        throw new Error('simulated crash after stop');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ native, transaction, sessionObject: session });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await fixture.serviceController.startTrial({});
  await assert.rejects(fixture.serviceController.stopAndQuiesce(), /simulated crash after stop/);
  const stopCalls = () => native.calls.filter((call) => call[0] === 'invoke' && call[2] === 'stop').length;
  assert.equal(stopCalls(), 1);
  await fixture.serviceController.stopAndQuiesce();
  assert.equal(stopCalls(), 1);
});

test('removal action replay preserves the exact absent primary tombstone', async () => {
  const native = new FakeLinuxNative();
  const transaction = transactionFixture();
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'resource-removed' && entry.substep === 'observed' &&
          baseSession.state.entries.at(-1)?.substep === 'action') {
        crash = false;
        throw new Error('simulated crash after primary removal');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ native, transaction, sessionObject: session });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await fixture.serviceController.stopAndQuiesce();
  const expectedCurrentSha256 = hash(native.mapFor('bot').get('bot-unit').bytes);
  await assert.rejects(
    Promise.resolve().then(() => fixture.serviceController.removeResource({ expectedCurrentSha256, siblings: [] })),
    /simulated crash after primary removal/,
  );
  assert.equal(native.mapFor('bot').has('bot-unit'), false);
  const fresh = serviceControllerFixture({ native, transaction, sessionObject: session });
  assert.throws(
    () => fresh.serviceController.removeResource({ expectedCurrentSha256, siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource' && error.writes === 0,
  );
  const recovered = fixture.serviceController.removeResource({ expectedCurrentSha256, siblings: [] });
  assert.equal(recovered.platformPhase, 'absent');
});

for (const [label, removalCount] of [['drop-in', 1], ['drop-in directory', 2]]) {
  test(`${label} removal replay keeps unrelated daemon receipts`, async () => {
    const serviceKey = `daemon-host-${'b'.repeat(63)}${label === 'drop-in' ? '1' : '2'}`;
    const native = new FakeLinuxNative({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
    const transaction = transactionFixture({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
    const baseSession = sessionFixture(transaction);
    let crash = true;
    const session = {
      ...baseSession,
      appendJournal(entry) {
        const removals = native.calls.filter((call) => call[0] === 'remove_linux_service_object').length;
        if (crash && entry.phase === 'resource-removed' && entry.substep === 'observed' &&
            baseSession.state.entries.at(-1)?.substep === 'action' && removals === removalCount) {
          crash = false;
          throw new Error(`simulated crash after ${label} removal`);
        }
        baseSession.appendJournal(entry);
      },
    };
    const fixture = serviceControllerFixture({ component: 'daemon', serviceKey, native, transaction, sessionObject: session });
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    await fixture.serviceController.stopAndQuiesce();
    const map = native.mapFor(serviceKey);
    const expectedCurrentSha256 = hash(map.get('daemon-dropin').bytes);
    await assert.rejects(
      Promise.resolve().then(() => fixture.serviceController.removeResource({ expectedCurrentSha256, siblings: [] })),
      new RegExp(`simulated crash after ${label} removal`),
    );
    const replayed = fixture.serviceController.removeResource({ expectedCurrentSha256, siblings: [] });
    assert.equal(replayed.platformPhase, 'absent');
  });
}

test('link-removal replay keeps the old primary CAS state until replacement', () => {
  const oldRelease = hex('9');
  const transaction = transactionFixture({
    releaseFingerprint: oldRelease,
    trialReleaseFingerprint: oldRelease,
    candidateFingerprint: hex('a'),
    predecessor: true,
  });
  const native = new FakeLinuxNative();
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'transition-marker-intent' && entry.substep === 'observed' &&
          baseSession.state.entries.at(-1)?.substep === 'action') {
        crash = false;
        throw new Error('simulated crash after link removal');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ native, transaction, sessionObject: session });
  const oldUnit = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: release(oldRelease).entrypointPath,
    restart: 'on-failure',
    releaseFingerprint: oldRelease,
  });
  native.mapFor('bot').set('bot-unit', {
    state: 'file', bytes: oldUnit, identity: fakePhysicalIdentity('link-replay-unit'),
  });
  native.mapFor('bot').set('enablement-link', {
    state: 'symlink', target: '/etc/systemd/system/gjc-remote-bot.service',
    identity: fakePhysicalIdentity('link-replay-link'),
  });
  admitPreparedBaseline(fixture);
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(oldRelease),
      expectedCurrentSha256: hash(oldUnit), siblings: [],
    }),
    /simulated crash after link removal/,
  );
  assert.equal(native.mapFor('bot').has('enablement-link'), false);
  const replayed = fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(oldRelease),
    expectedCurrentSha256: hash(oldUnit), siblings: [],
  });
  assert.equal(replayed.platformPhase, 'trial');
});

test('replacement action replay promotes the observed post-identity before reload', async () => {
  const native = new FakeLinuxNative();
  const transaction = transactionFixture();
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'activation-observed' && entry.substep === 'observed') {
        crash = false;
        throw new Error('simulated crash after replacement');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ native, transaction, sessionObject: session });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({
    trial,
    observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }),
  });
  await assert.rejects(
    Promise.resolve().then(() => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] })),
    /simulated crash after replacement/,
  );
  const publishes = () => native.calls.filter((call) => call[0] === 'publish_linux_service_object').length;
  const beforeReplay = publishes();
  fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
  assert.equal(publishes(), beforeReplay);
});

test('reload-arm replay accepts the exact final-restart-armed post-state', async () => {
  const native = new FakeLinuxNative();
  const transaction = transactionFixture();
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'activation-observed' && entry.substep === 'observed' &&
          baseSession.state.entries.at(-1)?.substep === 'action' &&
          native.calls.at(-2)?.[0] === 'invoke' && native.calls.at(-2)?.[2] === 'daemon-reload') {
        crash = false;
        throw new Error('simulated crash after final restart reload');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ native, transaction, sessionObject: session });
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({
    trial,
    observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }),
});
  await assert.rejects(
    Promise.resolve().then(() => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] })),
    /simulated crash after final restart reload/,
  );
  assert.equal(native.mapFor('bot').get('bot-unit').bytes.includes(Buffer.from('Restart=on-failure')), true);
  const replayed = fixture.serviceController.armFinalRestart({ release: release(), siblings: [] });
  assert.equal(replayed.platformPhase, 'final-restart-armed');
});

test('daemon template action replay resumes without a duplicate publish', async () => {
  const serviceKey = `daemon-host-${'9'.repeat(64)}`;
  const native = new FakeLinuxNative({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
  const transaction = transactionFixture({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      if (crash && entry.phase === 'transition-marker-intent' && entry.substep === 'observed') {
        crash = false;
        throw new Error('simulated daemon crash after template publish');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey, native, transaction, sessionObject: session });
  await assert.rejects(
    Promise.resolve().then(() => fixture.serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
    })),
    /simulated daemon crash after template publish/,
  );
  const publishesBeforeReplay = native.calls.filter((call) => call[0] === 'publish_linux_service_object').length;
  fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
  });
  assert.equal(
    native.calls.filter((call) => call[0] === 'publish_linux_service_object').length,
    publishesBeforeReplay + 2,
  );
});

test('daemon drop-in directory replay permits only the exact pre-drop-in gap', () => {
  const serviceKey = `daemon-host-${'a'.repeat(64)}`;
  const native = new FakeLinuxNative({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
  const transaction = transactionFixture({ component: 'daemon', serviceKey, configuration: daemonConfiguration });
  const baseSession = sessionFixture(transaction);
  let crash = true;
  const session = {
    ...baseSession,
    appendJournal(entry) {
      const publishes = native.calls.filter((call) => call[0] === 'publish_linux_service_object');
      if (crash && entry.phase === 'transition-marker-intent' && entry.substep === 'observed' &&
          baseSession.state.entries.at(-1)?.substep === 'action' && publishes.length === 2) {
        crash = false;
        throw new Error('simulated crash after drop-in directory publish');
      }
      baseSession.appendJournal(entry);
    },
  };
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey, native, transaction, sessionObject: session });
  assert.throws(
    () => fixture.serviceController.publishSuppressedResource({
      phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
    }),
    /simulated crash after drop-in directory publish/,
  );
  assert.equal(native.mapFor(serviceKey).has('daemon-dropin'), false);
  const replayed = fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [],
  });
  assert.equal(replayed.platformPhase, 'trial');
});


test('controller loss and reboot classify without claiming controller death stopped a tree', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  assert.deepEqual(fixture.serviceController.recoverTrialState(), { classification: 'stop-and-retrial', phase: 'trial-start-observed' });
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  assert.equal(fixture.serviceController.recoverTrialState().classification, 'resume-activation');
  fixture.native.boot = 'linux:00000000-0000-0000-0000-000000000002';
  assert.equal(fixture.serviceController.recoverTrialState().classification, 'resuppress-and-retrial');
});

test('pre-suppression recovery refuses predecessor resource without live identity receipts', () => {
  const oldRelease = hex('9');
  const transaction = transactionFixture({
    releaseFingerprint: oldRelease,
    trialReleaseFingerprint: oldRelease,
    candidateFingerprint: hex('a'),
    predecessor: true,
  });
  const fixture = serviceControllerFixture({ transaction });
  const rendered = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: '/srv/releases/current/daemon.js',
    restart: 'on-failure',
    releaseFingerprint: oldRelease,
  });
  const map = fixture.native.mapFor('bot');
  map.set('bot-unit', { state: 'file', bytes: rendered, identity: fakePhysicalIdentity('old-final') });
  map.set('enablement-link', {
    state: 'symlink',
    target: '/etc/systemd/system/gjc-remote-bot.service',
    identity: fakePhysicalIdentity('old-link'),
  });
  assert.deepEqual(fixture.serviceController.recoverTrialState(), {
    classification: 'manual-cleanup',
    phase: 'transition-marker-intent',
    reason: 'recreated-resource',
  });
  map.get('bot-unit').bytes = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: '/srv/releases/current/daemon.js',
    restart: 'on-failure',
    releaseFingerprint: hex('c'),
  });
  assert.deepEqual(fixture.serviceController.recoverTrialState(), {
    classification: 'manual-cleanup',
    phase: 'transition-marker-intent',
    reason: 'recreated-resource',
  });
});

test('daemon template fingerprint and active shared-template references refuse mutation', () => {
  const foreignFingerprint = hex('f');
  const fixture = serviceControllerFixture({
    component: 'daemon',
    serviceKey: `daemon-host-${'1'.repeat(64)}`,
    session: {
      references: {
        present: true,
        value: { current: { artifacts: [{ artifactKind: 'shared-template', artifactFingerprint: foreignFingerprint }] }, previous: null, provisional: null },
      },
    },
  });
  const templates = fakeTemplates();
  assert.equal(linuxDaemonTemplateFingerprint(templates.daemonTemplate), hash(templates.daemonTemplate));
  assert.throws(() => fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] }), (error) => error.code === 'SERVICE_REFERENCED' && error.reason === 'template-referenced' && error.writes === 0);
  assert.equal(fixture.native.writes, 0);
});

test('resource fingerprints keep sibling snapshots independent of runtime epochs', () => {
  const first = linuxServiceResourceFingerprint({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: `daemon-a-${'a'.repeat(64)}`, botUnitSha256: null, templateSha256: hex('1'), dropinSha256: hex('2'), enablementLink: 'absent' });
  const second = linuxServiceResourceFingerprint({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: `daemon-b-${'b'.repeat(64)}`, botUnitSha256: null, templateSha256: hex('1'), dropinSha256: hex('2'), enablementLink: 'absent' });
  assert.notEqual(first, second);
  assert.equal(first, linuxServiceResourceFingerprint({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: `daemon-a-${'a'.repeat(64)}`, botUnitSha256: null, templateSha256: hex('1'), dropinSha256: hex('2'), enablementLink: 'absent' }));
  assert.notEqual(first, linuxServiceResourceFingerprint({ kind: 'linux-service-resource/v1', component: 'daemon', serviceKey: `daemon-a-${'a'.repeat(64)}`, botUnitSha256: null, templateSha256: hex('1'), dropinSha256: hex('2'), enablementLink: 'owned' }));
});

test('predecessor restoration trial requires an explicit old-resource fingerprint', async () => {
  const oldRelease = hex('9');
  const candidateRelease = hex('a');
  const transaction = transactionFixture({ releaseFingerprint: oldRelease, trialReleaseFingerprint: oldRelease, candidateFingerprint: candidateRelease, predecessor: true });
  assert.equal(transaction.old.applicationManifestFingerprint, oldRelease);
  const fixture = serviceControllerFixture({ transaction });
  const oldUnit = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: release(oldRelease).entrypointPath,
    restart: 'on-failure',
    releaseFingerprint: oldRelease,
  });
  assert.match(oldUnit.toString('utf8'), new RegExp(`# gjc-remote-release: ${oldRelease}`));
  fixture.native.mapFor('bot').set('bot-unit', {
    state: 'file', bytes: oldUnit, identity: fakePhysicalIdentity('predecessor-unit'),
  });
  fixture.native.mapFor('bot').set('enablement-link', {
    state: 'symlink', target: '/etc/systemd/system/gjc-remote-bot.service',
    identity: fakePhysicalIdentity('old-link'),
  });
  admitPreparedBaseline(fixture);
  assert.equal(fixture.serviceController.probe().resourceFingerprint, transaction.transition.expectedBeforeResourceFingerprint);
  fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(oldRelease),
    expectedCurrentSha256: hash(oldUnit), siblings: [],
  });
  await assert.rejects(fixture.serviceController.startTrial({}), (error) => error.code === 'SERVICE_INVALID');
  // The old release is a legal predecessor only when its exact T resource is pinned.
  const trial = await fixture.serviceController.startTrial({ expectedResourceFingerprint: transaction.transition.platformResourceFingerprint });
  assert.equal(trial.releaseFingerprint, oldRelease);
});

test('persisted predecessor startup proof resolves against transaction old release after service controller recovery', async () => {
  const oldRelease = hex('9');
  const candidateRelease = hex('a');
  const transaction = transactionFixture({ releaseFingerprint: oldRelease, trialReleaseFingerprint: oldRelease, candidateFingerprint: candidateRelease, predecessor: true });
  const first = serviceControllerFixture({ transaction });
  const oldUnit = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: release(oldRelease).entrypointPath,
    restart: 'on-failure',
    releaseFingerprint: oldRelease,
  });
  first.native.mapFor('bot').set('bot-unit', {
    state: 'file', bytes: oldUnit, identity: fakePhysicalIdentity('predecessor-unit-recovery'),
  });
  first.native.mapFor('bot').set('enablement-link', {
    state: 'symlink', target: '/etc/systemd/system/gjc-remote-bot.service',
    identity: fakePhysicalIdentity('predecessor-link-recovery'),
  });
  admitPreparedBaseline(first);
  assert.equal(first.serviceController.probe().resourceFingerprint, transaction.transition.expectedBeforeResourceFingerprint);
  first.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(oldRelease),
    expectedCurrentSha256: hash(oldUnit), siblings: [],
  });
  const trial = await first.serviceController.startTrial({ expectedResourceFingerprint: transaction.transition.platformResourceFingerprint });
  await first.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  const recovered = serviceControllerFixture({ transaction, native: first.native, sessionObject: first.session });
  assert.throws(
    () => recovered.serviceController.armFinalRestart({ release: release(oldRelease), siblings: [] }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'recreated-resource',
  );
});

test('final startup observation refuses a boot epoch change after application evidence', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await assert.rejects(
    fixture.serviceController.runStartupGate({
      trial,
      observeApplication: async () => {
        fixture.native.boot = 'linux:00000000-0000-0000-0000-000000000002';
        return { applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' };
      },
    }),
    (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && error.reason === 'boot-mismatch',
  );
});

test('final activation observation refuses epoch drift after daemon reload', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.native.mutateOnReload = true;
  assert.throws(
    () => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'boot-mismatch',
  );
});

test('final activation rechecks invocation after the manager probe', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  const finalProbe = fixture.native.managerProbeCount + 2;
  fixture.native.afterManagerProbe = () => {
    if (fixture.native.managerProbeCount === finalProbe) {
      fixture.native.process.invocation = 'f'.repeat(32);
      fixture.native.afterManagerProbe = null;
    }
  };
  assert.throws(
    () => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'epoch-lost',
  );
  assert.equal(sessionHasActivationObserved(fixture.session), true);
});

for (const [label, mutate] of [
  ['InvocationID', (native) => { native.process.invocation = 'f'.repeat(32); }],
  ['boot', (native) => { native.boot = 'linux:00000000-0000-0000-0000-000000000002'; }],
  ['cgroup tree', (native) => { native.cgroupTree = hex('d'); }],
  ['required journal record', (native) => { native.journalEntries = []; }],
]) {
  test(`startup final policy probe rechecks mutated ${label} before publishing`, async () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    const finalPolicyProbe = fixture.native.managerProbeCount + 3;
    fixture.native.afterManagerProbe = () => {
      if (fixture.native.managerProbeCount === finalPolicyProbe) {
        mutate(fixture.native);
        fixture.native.afterManagerProbe = null;
      }
    };
    await assert.rejects(
      fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) }),
      (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && ['epoch-lost', 'boot-mismatch'].includes(error.reason),
    );
    assert.equal(fixture.session.state.entries.some((entry) => entry.phase === 'startup-observed'), false);
  });
}

for (const [label, mutate] of [
  ['InvocationID', (native) => { native.process.invocation = 'f'.repeat(32); }],
  ['boot', (native) => { native.boot = 'linux:00000000-0000-0000-0000-000000000002'; }],
  ['cgroup tree', (native) => { native.cgroupTree = hex('d'); }],
  ['required journal record', (native) => { native.journalEntries = []; }],
]) {
  test(`activation final policy probe rechecks mutated ${label} before publishing`, async () => {
    const fixture = serviceControllerFixture();
    fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
    const trial = await fixture.serviceController.startTrial({});
    await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
    const finalPolicyProbe = fixture.native.managerProbeCount + (label === 'required journal record' ? 6 : 5);
    fixture.native.afterManagerProbe = () => {
      if (fixture.native.managerProbeCount === finalPolicyProbe) {
        mutate(fixture.native);
        fixture.native.afterManagerProbe = null;
      }
    };
    assert.throws(
      () => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
      (error) => error.code === 'SERVICE_STALE' && ['epoch-lost', 'boot-mismatch'].includes(error.reason),
    );
    assert.equal(sessionHasActivationObserved(fixture.session), true);
  });
}

function sessionHasActivationObserved(session) {
  return session.state.entries.some((entry) => entry.phase === 'activation-observed' && entry.substep === 'observed');
}

test('missing and unknown manager properties fail closed', () => {
  for (const omitted of [['NeedDaemonReload'], ['EnvironmentFiles'], ['EnvironmentFiles', 'ExecStart']]) {
    const missing = serviceControllerFixture();
    missing.native.managerMutator = (manager) => { for (const key of omitted) delete manager[key]; };
    assert.throws(() => missing.serviceController.probe(), (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 0);
  }
  const unknown = serviceControllerFixture();
  unknown.native.managerMutator = (manager) => { manager.ConditionResult = 'unknown'; };
  assert.equal(unknown.serviceController.probe().platformPhase, null);
});

for (const failingKeys of [['__shared__'], ['bot'], ['__shared__', 'bot']]) {
  for (const probeFails of [false, true]) {
    test(`scope cleanup refuses ${failingKeys.join('+')} failure with probe failure ${probeFails}`, () => {
      const native = new FakeLinuxNative();
      const closed = [];
      native.facade = Object.freeze({
        ...native.facade,
        close_service_handle(handle) {
          closed.push(handle.key);
          if (failingKeys.includes(handle.key)) {
            throw Object.assign(new Error('private close detail'), {
              code: 'SERVICE_ACCESS_DENIED', operation: 'close_service_handle',
              writes: 1, ambiguous: true,
            });
          }
          return null;
        },
      });
      if (probeFails) native.managerMutator = (manager) => { delete manager.NeedDaemonReload; };
      const { serviceController } = serviceControllerFixture({ native });
      assert.throws(() => serviceController.probe(), (error) => {
        assert.equal(error.code, probeFails ? 'SERVICE_IO_FAILED' : 'SERVICE_MANUAL_CLEANUP');
        assert.equal(error.writes, probeFails ? 0 : failingKeys.length);
        assert.equal(error.ambiguous, !probeFails);
        assert.equal(error.message.includes('private close detail'), false);
        assert.equal(error.cause, undefined);
        return true;
      });
      assert.deepEqual(closed, ['__shared__', 'bot']);
      assert.equal(serviceController.writes, failingKeys.length);
      const evidence = getServiceCleanupEvidenceInternal(serviceController);
      assert.equal(evidence.hasPrimary, probeFails);
      assert.equal(evidence.writes, failingKeys.length);
      assert.equal(evidence.cleanup.closed, 2 - failingKeys.length);
      assert.equal(evidence.cleanup.attemptedUnconfirmed, failingKeys.length);
      assert.ok(evidence.cleanup.failures.every((failure) => failure.resourceKind === 'LINUX_SCOPE'));
      assert.equal(JSON.stringify(evidence).includes('private'), false);
      assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_PENDING');
      assert.deepEqual(closed, ['__shared__', 'bot'], 'uncertain closes are never retried');
    });
  }
}

test('scope cleanup preserves the primary probe failure when all closes succeed', () => {
  const native = new FakeLinuxNative();
  const closed = [];
  native.facade = Object.freeze({
    ...native.facade,
    close_service_handle(handle) { closed.push(handle.key); return null; },
  });
  native.managerMutator = (manager) => { delete manager.NeedDaemonReload; };
  const { serviceController } = serviceControllerFixture({ native });
  assert.throws(() => serviceController.probe(), (error) => error.code === 'SERVICE_IO_FAILED' && error.writes === 0);
  assert.deepEqual(closed, ['__shared__', 'bot']);
});

test('partial scope acquisition closes only the owned instance and retains the open failure', () => {
  const native = new FakeLinuxNative();
  const original = native.facade;
  const closed = [];
  const primary = Object.freeze(Object.assign(new Error('private open detail'), {
    code: 'SERVICE_STALE', operation: 'open_linux_service_scope', writes: 2,
  }));
  native.facade = Object.freeze({
    ...original,
    open_linux_service_scope(key, access) {
      if (key === null) {
        throw primary;
      }
      return original.open_linux_service_scope(key, access);
    },
    close_service_handle(handle) {
      closed.push(handle.key);
      throw Object.assign(new Error('private close detail'), {
        code: 'SERVICE_IO_FAILED', operation: 'close_service_handle', writes: 3, ambiguous: true,
      });
    },
  });
  const { serviceController } = serviceControllerFixture({ native });
  assert.throws(() => serviceController.probe(), (error) => {
    assert.equal(error.code, 'SERVICE_STALE');
    assert.equal(error.operation, 'open_linux_service_scope');
    assert.equal(error.writes, 2);
    assert.equal(error.ambiguous, false);
    assert.equal(error.cause, primary);
    const evidence = getServiceCleanupEvidenceInternal(serviceController);
    assert.equal(evidence.writes, 5);
    assert.equal(evidence.cleanup.attemptedUnconfirmed, 1);
    return true;
  });
  assert.deepEqual(closed, ['bot']);
  assert.equal(serviceController.writes, 5);
});

test('zero-write cleanup failure remains a refusal without claiming a mutation', () => {
  const native = new FakeLinuxNative();
  const closed = [];
  native.facade = Object.freeze({
    ...native.facade,
    close_service_handle(handle) {
      closed.push(handle.key);
      if (handle.key === '__shared__') {
        throw Object.assign(new Error('close refused'), {
          code: 'SERVICE_PENDING', operation: 'close_service_handle', writes: 0, ambiguous: false,
        });
      }
    },
  });
  const { serviceController } = serviceControllerFixture({ native });
  assert.throws(() => serviceController.probe(), (error) =>
    error.code === 'SERVICE_MANUAL_CLEANUP' && error.writes === 0 && error.ambiguous === true);
  assert.deepEqual(closed, ['__shared__', 'bot']);
  assert.equal(serviceController.writes, 0);
  assert.equal(getServiceCleanupEvidenceInternal(serviceController).cleanup.attemptedUnconfirmed, 1);
});

test('missing effective policy properties fail closed before start', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.native.managerMutator = (manager) => { delete manager.WorkingDirectory; };
  assert.throws(() => fixture.serviceController.probe(), (error) => error.code === 'SERVICE_IO_FAILED');
});

test('normalized manager policy accepts systemd ExecStart form but refuses partial cgroup facts', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.native.managerMutator = (manager) => {
    manager.ExecStart = '{ path=/usr/bin/node ; argv[]=/usr/bin/node /srv/releases/current/daemon.js ; ignore_errors=no ; }';
  };
  assert.equal(fixture.serviceController.probe().platformPhase, 'trial');
  fixture.native.managerMutator = null;
  fixture.native.cgroupPartial = true;
  await assert.rejects(fixture.serviceController.startTrial({}), (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED');
});

test('EnvironmentFiles requires the systemd a(sb) shape and non-optional files', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  fixture.native.managerMutator = (manager) => {
    manager.EnvironmentFiles = '{ path=/etc/gjc-remote/bot.env ; ignore_errors=yes ; }';
  };
  assert.equal(fixture.serviceController.probe().platformPhase, null);
});

test('activation refuses cgroup tree drift at the final observation boundary', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.native.cgroupMutator = (native) => { native.cgroupTree = hex('d'); };
  assert.throws(() => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'epoch-lost');
  assert.equal(sessionHasActivationObserved(fixture.session), false);
});

test('activation refuses a startup receipt from another transaction', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  await fixture.serviceController.runStartupGate({ trial, observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }) });
  fixture.session.state.proof = { ...fixture.session.state.proof, transactionId: 'tx-foreign' };
  assert.throws(() => fixture.serviceController.armFinalRestart({ release: release(), siblings: [] }),
    (error) => error.code === 'SERVICE_STALE' && error.reason === 'startup-receipt-invalidated');
});

test('recovery refuses a resource fingerprint outside transaction T', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await fixture.serviceController.startTrial({});
  const map = fixture.native.mapFor(fixture.native.serviceKey);
  map.get('bot-unit').bytes = renderLinuxBotUnit(fakeTemplates(), {
    configuration: botConfiguration,
    entrypointPath: '/srv/releases/current/daemon.js',
    restart: 'no',
    releaseFingerprint: hex('c'),
  });
  assert.deepEqual(fixture.serviceController.recoverTrialState(), {
    classification: 'manual-cleanup',
    phase: 'trial-start-observed',
    reason: 'resource-drift',
  });
});

test('service controller pins template bytes against caller mutation', () => {
  const templates = fakeTemplates();
  const original = Buffer.from(templates.daemonTemplate);
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'1'.repeat(64)}`, templates });
  templates.daemonTemplate.fill(0);
  assert.equal(linuxDaemonTemplateFingerprint(original), linuxDaemonTemplateFingerprint(fixture.serviceController.probe().objects.template?.bytes ?? original));
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  assert.equal(fixture.native.objects.get('__shared__').get('daemon-template').bytes.equals(original), true);
});

test('unit path values containing spaces are explicitly refused', () => {
  assert.throws(() => renderLinuxBotUnit(fakeTemplates(), {
    configuration: { ...botConfiguration, workingDirectory: '/srv/gjc remote-bot' },
    entrypointPath: '/srv/releases/current/bot.js', restart: 'no', releaseFingerprint: hex('a'),
  }), (error) => error.code === 'SERVICE_INVALID');
});

test('shared template removal requires the pending G004 opaque store receipt', () => {
  const fixture = serviceControllerFixture({ component: 'daemon', serviceKey: `daemon-host-${'1'.repeat(64)}` });
  assert.throws(() => fixture.serviceController.removeSharedTemplate({
    evidence: { kind: 'linux-shared-template-zero-references/v1', templateFingerprint: hash(fixture.native.sharedTemplate ?? fakeTemplates().daemonTemplate) },
  }), (error) => error.code === 'SERVICE_PENDING' && error.reason === 'template-referenced');
});

test('each publish mutation has an independent action edge', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [],
  });
  const edges = fixture.session.state.entries
    .filter((entry) => entry.phase === 'transition-marker-intent')
    .map((entry) => entry.substep);
  assert.deepEqual(edges, ['observed', 'intent', 'action', 'observed', 'intent', 'action', 'observed']);
  assert.deepEqual(
    fixture.native.calls.filter((call) => call[0] === 'publish_linux_service_object' ||
      (call[0] === 'invoke' && call[2] === 'daemon-reload'))
      .map((call) => call[0] === 'invoke' ? 'daemon-reload' : call[1]),
    ['bot-unit', 'daemon-reload'],
  );
});

test('a fresh controller refuses an action head without live action and identity receipts', () => {
  const native = new FakeLinuxNative();
  const transaction = transactionFixture();
  const session = sessionFixture(transaction);
  let failObserved = true;
  const faultySession = {
    ...session,
    appendJournal(entry) {
      if (failObserved && entry.phase === 'transition-marker-intent' && entry.substep === 'observed' &&
          session.state.entries.length > 2) {
        failObserved = false;
        throw new Error('simulated crash after native call');
      }
      session.appendJournal(entry);
    },
  };
  const first = serviceControllerFixture({ native, transaction, sessionObject: faultySession });
  assert.throws(() => first.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [],
  }), /simulated crash/);
  const publishesBeforeRecovery = native.calls.filter((call) => call[0] === 'publish_linux_service_object').length;
  native.mapFor('bot').get('bot-unit').identity = fakePhysicalIdentity('recreated-after-crash');
  const recovered = serviceControllerFixture({ native, transaction, sessionObject: faultySession });
  assert.throws(() => recovered.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [],
  }), (error) => error.code === 'SERVICE_MANUAL_CLEANUP' &&
    error.reason === 'recreated-resource' && error.writes === 0);
  assert.equal(
    native.calls.filter((call) => call[0] === 'publish_linux_service_object').length,
    publishesBeforeRecovery,
  );
});

test('cgroup identity replacement invalidates the startup epoch before application evidence', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await fixture.serviceController.startTrial({});
  fixture.native.cgroupMutator = (native) => { native.cgroupIdentity = { device: 'foreign-device', inode: 'foreign-inode' }; };
  await assert.rejects(
    fixture.serviceController.runStartupGate({
      trial,
      observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }),
    }),
    (error) => error.code === 'SERVICE_TRIAL_NOT_OBSERVED' && error.reason === 'epoch-lost',
  );
});

test('fresh recovery rejects platform evidence after a journal cursor drift', async () => {
  const first = serviceControllerFixture();
  first.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  const trial = await first.serviceController.startTrial({});
  await first.serviceController.runStartupGate({
    trial,
    observeApplication: async () => ({ applicationEvidenceFingerprint: hex('1'), connectivityObservation: 'last-observed-connected' }),
  });
  first.native.cursor = 'fake-2';
  const recovered = serviceControllerFixture({ native: first.native, transaction: first.transaction, sessionObject: first.session });
  assert.deepEqual(recovered.serviceController.recoverTrialState(), {
    classification: 'manual-cleanup',
    phase: 'startup-observed',
    reason: 'recreated-resource',
  });
});

test('fresh-controller probe does not mint receipts for subsequent recovery', async () => {
  const first = serviceControllerFixture();
  first.serviceController.publishSuppressedResource({ phase: 'transition-marker-intent', release: release(), expectedCurrentSha256: null, siblings: [] });
  await first.serviceController.startTrial({});
  const recovered = serviceControllerFixture({ native: first.native, transaction: first.transaction, sessionObject: first.session });
  recovered.serviceController.probe();
  const calls = recovered.native.calls.length;
  assert.deepEqual(recovered.serviceController.recoverTrialState(), {
    classification: 'manual-cleanup',
    phase: 'trial-start-observed',
    reason: 'recreated-resource',
  });
  assert.equal(recovered.native.calls.length, calls);
});

test('caller expected resource cannot override transaction T', async () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [],
  });
  const writes = fixture.native.writes;
  await assert.rejects(
    fixture.serviceController.stopAndQuiesce({ expectedResourceFingerprint: hex('f') }),
    (error) => error.code === 'SERVICE_MANUAL_CLEANUP' && error.reason === 'resource-drift',
  );
  assert.equal(fixture.native.writes, writes);
});

test('malformed Linux physical identity is rejected before mutation', () => {
  const fixture = serviceControllerFixture();
  fixture.serviceController.publishSuppressedResource({
    phase: 'transition-marker-intent', release: release(),
    expectedCurrentSha256: null, siblings: [],
  });
  fixture.native.mapFor('bot').get('bot-unit').identity.device = '01';
  const writes = fixture.native.writes;
  assert.throws(
    () => fixture.serviceController.probe(),
    (error) => error.code === 'SERVICE_INVALID' && error.writes === writes,
  );
});

for (const component of ['bot', 'daemon']) {
  test(`first-install planner binds exact ${component} unit bytes and final enablement without side effects`, () => {
    const { serviceController, native, configuration, session } = serviceControllerFixture({ component });
    const relative = `${component}/src/${component}.js`;
    const manifest = { manifestFingerprint: hex('b'), archive: { sha256: hex('a') }, entrypoints: { [component]: relative } };
    const release = { manifest, applicationManifestFingerprint: manifest.manifestFingerprint,
      entrypointPath: `/opt/gjc-remote/releases/${manifest.archive.sha256}/${relative}`, entrypointSha256: hex('c') };
    const plan = serviceController.planFirstInstallResource(release);
    for (const [key, restart, link] of [['trial', 'no', 'absent'], ['final', 'on-failure', 'owned']]) {
      const input = { configuration, entrypointPath: release.entrypointPath, restart, releaseFingerprint: manifest.manifestFingerprint };
      const templates = loadLinuxServiceTemplates();
      const files = component === 'bot' ? { unit: renderLinuxBotUnit(templates, input) } :
        { template: templates.daemonTemplate, dropin: renderLinuxDaemonDropin(input) };
      assert.equal(plan[key].resourceFingerprint, serviceResource(component, session.serviceKey, { ...files, link }));
      assert.equal(plan[key].resourceDescriptor.enablementLink, link);
    }
    for (const replacement of [{ entrypointPath: relative }, { entrypointPath: release.entrypointPath.toUpperCase() },
      { applicationManifestFingerprint: hex('c') }, { entrypointSha256: null }]) {
      assert.throws(() => serviceController.planFirstInstallResource({ ...release, ...replacement }), { code: 'SERVICE_INVALID' });
    }
    assert.equal(native.writes, 0); assert.equal(native.calls.length, 0);
  });
}
