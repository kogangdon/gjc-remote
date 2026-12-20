// Test-only inputs to the package status service controller. No commands are executed.
import { createHash } from 'node:crypto';
import { canonicalJsonHash as hash } from '@gjc-remote/shared/strict-json';
import { LINUX_PACKAGE_PROFILE } from '@gjc-remote/shared/service-lifecycle-envelope';
import { FIRST_INSTALL_NETWORK } from '../src/service-linux-first-install-scope.js';
import {
  createLinuxPackageStatusController, linuxDaemonDropinDirectoryName,
  linuxServiceShowArgv, linuxServiceUnitName,
} from '../src/service-linux.js';

const fragment = '/etc/systemd/system/gjc-remote-daemon@.service';
const parent = (inode) => ({ kind: 'linux-parent-v1', device: '1', inode, mode: 0o40755, owner: 'uid:0' });
function requireObservation(ok, operation = 'replay_bracket') {
  if (!ok) throw Object.assign(new Error(operation), { operation, code: 'SERVICE_STALE', writes: 0 });
}

function modeledObjects(serviceKey, template, dropin, bootId) {
  const scopes = new Set();
  const forbidden = () => requireObservation(false, 'replay_unexpected_native');
  const native = {
    open_linux_service_scope(key, access) {
      requireObservation((key === serviceKey || key === null) && access === 'read-existing');
      const handle = Object.freeze({ key });
      scopes.add(handle);
      return { handle, parentIdentity: parent('1'), writes: 0 };
    },
    close_service_handle(handle) { requireObservation(scopes.delete(handle)); },
    read_linux_service_object(handle, objectKind) {
      const shared = objectKind === 'daemon-template' || objectKind === 'enablement-directory';
      requireObservation(scopes.has(handle) && handle.key === (shared ? null : serviceKey));
      const snapshot = { objectKind, parentIdentity: parent('1'), containerIdentity: null, target: null, bytes: null };
      if (objectKind === 'daemon-template' || objectKind === 'daemon-dropin') {
        const bytes = Buffer.from(shared ? template : dropin);
        snapshot.state = 'file';
        snapshot.bytes = bytes;
        if (!shared) snapshot.containerIdentity = parent('2');
        snapshot.facts = { kind: 'linux-file-v1', device: '1', inode: shared ? '4' : '5', mode: 0o100644,
          owner: 'uid:0', size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
          securitySha256: hash({ kind: 'modeled-security', objectKind }) };
      } else if (objectKind === 'daemon-dropin-directory' || objectKind === 'enablement-directory') {
        snapshot.state = 'directory';
        snapshot.facts = parent(shared ? '3' : '2');
      } else if (objectKind === 'enablement-link') {
        snapshot.state = 'symlink';
        snapshot.containerIdentity = parent('3');
        snapshot.target = fragment;
        snapshot.facts = { kind: 'linux-symlink-v1', device: '1', inode: '6', mode: 0o120777, owner: 'uid:0' };
      } else forbidden();
      return { snapshot, writes: 0 };
    },
    read_boot_id() { return bootId; },
    publish_linux_service_object: forbidden, remove_linux_service_object: forbidden,
    read_process_facts: forbidden, enumerate_process_tree: forbidden,
    read_linux_service_cgroup: forbidden, terminate_linux_service_cgroup: forbidden,
  };
  return { native, scopes };
}

function managerProperties(serviceKey, unit, trial, configuration, entrypointPath) {
  const peer = FIRST_INSTALL_NETWORK === 'systemd-private' ? 'gjc-first-install-registry.service' : '';
  return {
    LoadState: 'loaded', UnitFileState: 'enabled', Type: 'simple', User: 'gjc-daemon', UID: trial.uid,
    Description: 'gjc-remote daemon (immutable release bound by owned instance drop-in)',
    SyslogIdentifier: `gjc-remote-daemon-${serviceKey}`,
    ActiveState: 'active', SubState: 'running', InvocationID: trial.invocation, MainPID: trial.pid,
    ExecMainStartTimestamp: 'Thu 1970-01-01 00:16:40 UTC', Restart: 'on-failure',
    ConditionResult: 'yes', AssertResult: 'yes', Conditions: '[unprintable]', Asserts: '[unprintable]',
    RefuseManualStart: 'no', TriggeredBy: '', WantedBy: 'multi-user.target', RequiredBy: '',
    Before: 'multi-user.target shutdown.target', Requires: 'sysinit.target system.slice', Requisite: peer,
    BindsTo: '', PartOf: '', Conflicts: 'shutdown.target', Slice: 'system.slice',
    EnvironmentFiles: `/etc/gjc-remote/daemon-${serviceKey}.env (ignore_errors=no)`,
    WorkingDirectory: configuration.workingDirectory, ControlGroup: `/system.slice/${unit}`, FragmentPath: fragment,
    DropInPaths: `/etc/systemd/system/${linuxDaemonDropinDirectoryName(serviceKey)}/50-gjc-release.conf`,
    Environment: `HOME=${configuration.homeDirectory}`, ExecStart: `${configuration.runtimePath} ${entrypointPath}`,
    RestartUSec: '10s', KillSignal: '15', KillMode: 'control-group', TimeoutStopUSec: '35s', UMask: '0077',
    After: '-.mount basic.target network-online.target sysinit.target system.slice systemd-journald.socket' + (peer ? ` ${peer}` : ''),
    Wants: 'network-online.target', StartLimitIntervalUSec: '10min', StartLimitBurst: '5', NeedDaemonReload: 'no',
  };
}

// The display strings cannot prove empty Conditions/Asserts. Model the ten
// positional typed properties independently on either side of both shows.
function typedObservation(unit, invocation) {
  return [
    ['s', unit], ['a(sbbsi)', []], ['a(sbbsi)', []], ['t', 1500000], ['t', 1500001],
    ['b', true], ['b', true], ['ay', [...Buffer.from(invocation, 'hex')]], ['s', 'active'], ['s', 'running'],
  ].map(([type, data]) => ({ type, data }));
}

function conditionsMatch(rows, unit, manager) {
  const types = ['s', 'a(sbbsi)', 'a(sbbsi)', 't', 't', 'b', 'b', 'ay', 's', 's'];
  const emptyList = ({ data }) => Array.isArray(data) && data.length === 0;
  return rows.length === types.length && types.every((type, index) => rows[index].type === type) &&
    rows[0].data === unit && emptyList(rows[1]) && emptyList(rows[2]) &&
    rows[3].data === 1500000 && rows[4].data === 1500001 &&
    rows[5].data === true && rows[6].data === true &&
    manager.ConditionResult === 'yes' && manager.AssertResult === 'yes' &&
    manager.Conditions === '[unprintable]' && manager.Asserts === '[unprintable]' &&
    rows[7].data.length === 16 && Buffer.from(rows[7].data).toString('hex') === manager.InvocationID &&
    rows[8].data === manager.ActiveState && rows[9].data === manager.SubState;
}

export function replayStatus({ serviceKey, roles, configuration, template, dropin, entrypointPath, trial, fault }) {
  const unit = linuxServiceUnitName('daemon', serviceKey);
  const before = typedObservation(unit, trial.invocation);
  const spliced = hash({ kind: 'other-invocation', trial }).slice(0, 32);
  const expected = managerProperties(serviceKey, unit, trial, configuration, entrypointPath);
  requireObservation(conditionsMatch(before, unit, expected));
  const { native, scopes } = modeledObjects(serviceKey, template, dropin, trial.bootId);
  let shows = 0, qualified = 0;
  function invoke(argv) {
    requireObservation(++shows <= 2 && hash(argv) === hash(linuxServiceShowArgv(unit)), 'replay_show');
    const wire = { ...expected };
    if (fault === 'projection') wire.InvocationID = spliced;
    const stdout = Object.entries(wire).map(([key, value]) => `${key}=${value}\n`).join('');
    return { code: 0, stdout, stderr: '', writes: 0 };
  }
  return {
    serviceController(session, locks, facts) {
      return createLinuxPackageStatusController({ session, locks, native, invoke, roles, configuration,
        clock: undefined, sleep: undefined, templates: undefined }, (tx, bootId, manager) => {
        if (tx.schemaVersion !== 3 || tx.evidenceProfile !== LINUX_PACKAGE_PROFILE || tx.serviceKey !== serviceKey ||
            tx.phase !== 'committed' || tx.substep !== 'observed' || tx.transactionFingerprint !== facts.transactionFingerprint ||
            tx.final.manifestFingerprint !== facts.manifestFingerprint || tx.final.resourceProof !== facts.resourceProof ||
            tx.transition.expectedAfterResourceFingerprint !== facts.platformResourceFingerprint ||
            tx.candidate.applicationManifestFingerprint !== facts.applicationManifestFingerprint ||
            bootId !== trial.bootId || !conditionsMatch(before, unit, manager) ||
            hash({ ...manager }) !== hash(expected) || shows !== qualified + 1) return false;
        qualified++;
        return true;
      });
    },
    seal() {
      requireObservation(shows === 2 && qualified === 2 && scopes.size === 0);
      const after = typedObservation(unit, fault === 'bracket' ? spliced : trial.invocation);
      requireObservation(conditionsMatch(after, unit, expected) && hash(after) === hash(before));
    },
  };
}
