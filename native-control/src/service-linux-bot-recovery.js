import { createHash } from 'node:crypto';
import { canonicalJson } from '@gjc-remote/shared/strict-json';
import {
  CGROUP_KEYS, INSTALL_SHOW_PROPERTIES, SNAPSHOT_KEYS, exactKeys, linkAbsent, linuxFirstInstallShowArgv,
  linuxServiceResourceFingerprint, managerExecArgv, objectNames, parseReleaseFingerprint, unitDirective,
  validLinuxFacts, validLinuxParentIdentity,
} from './service-linux.js';
import { createServiceControllerCallsInternal } from './service-store.js';

const SYSTEMCTL = '/usr/bin/systemctl';
const NATIVE = Object.freeze([
  'open_linux_service_scope', 'read_linux_service_object', 'publish_linux_service_object', 'remove_linux_service_object',
  'close_service_handle', 'read_linux_service_cgroup',
]);
// systemd kills the unit 35 seconds after the stop signal.
const STOP_POLL_MS = 250;
const STOP_POLLS = 140;
const START_POLLS = 40;

/**
 * The unit of an interrupted bot operation, for a new process that has no memory of the
 * old one. What the host shows now decides, not the journal head: a reboot can start a
 * bot again that the journal calls stopped.
 *
 * It touches only a unit whose bytes are those that the transaction recorded. For an
 * install or uninstall it only stops and removes. For an update or rollback it can bring
 * the old unit back and start it, and nothing else. A unit that root replaced with the
 * same bytes cannot be told apart and is accepted.
 *
 * `previous` belongs to an update or rollback that is given up. `unit()` renders the old
 * unit, and `launches()` gives the commands of both releases. Both are called only when
 * they are needed.
 */
export function createLinuxBotInterruptedResource({
  native, invoke, locks, roles, transaction, previous = null,
  sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }),
}) {
  const operation = 'recover_linux_bot';
  const replacing = ['update', 'rollback'].includes(transaction.operation);
  const names = objectNames('bot', 'bot');
  const known = new Map(); // The physical identity of each object, from its first read.
  let calls;

  function fail(code, ambiguous = false) {
    throw Object.assign(new Error('Linux bot recovery refused'), {
      name: 'ServiceLinuxError', code, operation, writes: calls.writes, ambiguous,
    });
  }
  const need = (condition) => { if (!condition) fail('SERVICE_STALE'); };
  const identity = ({ parentIdentity, containerIdentity, facts, target }) =>
    canonicalJson({ parentIdentity, containerIdentity, facts, target });

  function withScope(access, run) {
    return calls.withScopeSpan(operation, () => {
      const opened = calls.invoke('open_linux_service_scope', 'bot', access);
      if (opened?.writes !== 0 || !validLinuxParentIdentity(opened.parentIdentity)) fail('SERVICE_INVALID', true);
      return run(opened.handle, (kind) => {
        const result = calls.invoke('read_linux_service_object', opened.handle, kind);
        const snapshot = result?.snapshot;
        if (result?.writes !== 0 || !exactKeys(snapshot, SNAPSHOT_KEYS) || snapshot.objectKind !== kind) fail('SERVICE_INVALID', true);
        // Only root-owned objects with the published mode have valid facts.
        need(validLinuxParentIdentity(snapshot.parentIdentity) && validLinuxFacts(snapshot.state, snapshot.facts));
        return snapshot;
      });
    });
  }

  function readObjects() {
    return withScope('read-existing', (_, read) => {
      let dropin;
      // The native reader refuses an occupied name without reading it.
      try { dropin = read('bot-dropin-directory'); } catch (error) { need(error?.code !== 'SERVICE_PENDING'); throw error; }
      const unit = read('bot-unit');
      const link = read('enablement-link');
      need(dropin.state === 'absent' && (linkAbsent(unit) || unit.state === 'file') &&
        (linkAbsent(link) || (link.state === 'symlink' && link.target === names.linkTarget)));
      // The link is removed first, so a link without the unit is not a step of this removal.
      need(!linkAbsent(unit) || linkAbsent(link));
      // The old boot link was in this directory. Without it, the link could not come back.
      need(!replacing || link.state !== 'parent-absent');
      for (const snapshot of [unit, link].filter((item) => !linkAbsent(item))) {
        const current = identity(snapshot);
        need((known.get(snapshot.objectKind) ?? current) === current);
        known.set(snapshot.objectKind, current);
      }
      return { bytes: linkAbsent(unit) ? null : unit.bytes, linked: !linkAbsent(link) };
    });
  }

  function readManager() {
    const result = calls.invoke('invoke_linux_service_command', linuxFirstInstallShowArgv(names.unitName));
    if (result?.code !== 0 || result.writes !== 0 || result.stderr !== '' || typeof result.stdout !== 'string') fail('SERVICE_IO_FAILED');
    // systemd leaves out properties of a unit without a file, so a missing one is allowed here.
    const manager = Object.create(null);
    for (const line of result.stdout.trimEnd().split('\n')) {
      const key = line.slice(0, Math.max(line.indexOf('='), 0));
      if (!INSTALL_SHOW_PROPERTIES.has(key) || Object.hasOwn(manager, key)) fail('SERVICE_IO_FAILED');
      manager[key] = line.slice(key.length + 1);
    }
    return manager;
  }

  const resourceFingerprint = (bytes, enablementLink) => linuxServiceResourceFingerprint({
    kind: 'linux-service-resource/v1', component: 'bot', serviceKey: 'bot',
    botUnitSha256: createHash('sha256').update(bytes).digest('hex'), templateSha256: null, dropinSha256: null, enablementLink,
  });

  // The old unit, byte for byte as it was recorded.
  function previousUnit() {
    const bytes = previous?.unit();
    if (!Buffer.isBuffer(bytes) ||
        resourceFingerprint(bytes, 'owned') !== transaction.transition.expectedBeforeResourceFingerprint) fail('SERVICE_UNSUPPORTED');
    return bytes;
  }

  // Which recorded unit the bytes are. An installed one is recorded with its link, which may
  // be missing: not yet published or removed already. A trial never has one.
  function recordedUnit(bytes, linked) {
    const { operation: recorded, transition } = transaction;
    const owned = resourceFingerprint(bytes, 'owned');
    if (recorded !== 'install' && owned === transition.expectedBeforeResourceFingerprint) return 'old';
    if (recorded === 'uninstall') return null;
    if (owned === transition.expectedAfterResourceFingerprint) return 'final';
    return !linked && resourceFingerprint(bytes, 'absent') === transition.platformResourceFingerprint ? 'trial' : null;
  }

  /** Compares unit, link, manager and processes completely. Changes nothing. */
  function observe() {
    const { bytes, linked } = readObjects();
    const manager = readManager();
    const cgroup = calls.invoke('read_linux_service_cgroup', names.cgroupPath);
    if (cgroup !== null && (!exactKeys(cgroup, CGROUP_KEYS) || !Array.isArray(cgroup.processes) ||
        cgroup.processCount !== cgroup.processes.length)) fail('SERVICE_INVALID', true);
    const processes = cgroup?.processes ?? [];
    const loaded = manager.LoadState === 'loaded';
    need(manager.Id === names.unitName && (loaded || manager.LoadState === 'not-found') && (manager.DropInPaths ?? '') === '' &&
      (!loaded || manager.FragmentPath === names.fragmentPath));
    const state = `${manager.ActiveState}/${manager.SubState}`;
    const quiet = processes.length === 0 && ['inactive/dead', 'failed/failed'].includes(state);
    if (bytes === null) {
      // A process without its unit file cannot be compared with the record. An update and a
      // rollback replace the file and never remove it.
      need(quiet && !replacing);
      return { absent: !loaded && state === 'inactive/dead', present: false, unit: null, linked, quiet, failed: state === 'failed/failed', running: false };
    }
    const unit = recordedUnit(bytes, linked);
    need(unit !== null && parseReleaseFingerprint({ botUnit: { state: 'file', bytes } }, 'bot') ===
      transaction[unit === 'old' ? 'old' : 'candidate'].applicationManifestFingerprint);
    const launch = managerExecArgv(unitDirective(bytes, 'ExecStart'));
    const loadedLaunch = canonicalJson(managerExecArgv(manager.ExecStart));
    need(loaded && launch !== null && manager.User === unitDirective(bytes, 'User'));
    const current = loadedLaunch === canonicalJson(launch);
    // Between the replacement of the file and the reload, systemd still has the other release.
    need(current || (previous !== null && manager.NeedDaemonReload === 'yes' &&
      previous.launches().some((item) => canonicalJson(item) === loadedLaunch)));
    // Known before the first write whether the old unit can be brought back.
    if (previous !== null && unit !== 'old') previousUnit();
    if (processes.length > 0) {
      need(processes.every((process) => process.owner === roles.bot.value));
      if (manager.MainPID === '0') need(manager.ActiveState !== 'active');
      else need(processes.find((process) => String(process.pid) === manager.MainPID)?.executable === launch[0]);
    }
    return { absent: false, present: true, unit, linked, quiet, failed: state === 'failed/failed',
      running: state === 'active/running' && current && manager.NeedDaemonReload === 'no' &&
        processes.some((process) => String(process.pid) === manager.MainPID) };
  }

  function command(action) {
    const argv = action === 'daemon-reload' ? [SYSTEMCTL, action] : [SYSTEMCTL, action, names.unitName];
    // The output is ignored: a stop warns on stderr when the unit file has changed.
    if (calls.invoke('invoke_linux_service_command', Object.freeze(argv))?.code !== 0) fail('SERVICE_IO_FAILED', true);
  }

  /**
   * Stops the unit, also one that looks quiet: after a boot its start can still wait for
   * the network, and a crashed bot waits for its restart. The stop cancels both.
   */
  async function stop() {
    command('stop');
    for (let poll = 0; ; poll += 1) {
      try { if (observe().quiet) return; }
      // A process ended between the list and its facts.
      catch (error) { if (error?.code !== 'SERVICE_TREE_AMBIGUOUS') throw error; }
      if (poll >= STOP_POLLS) fail('SERVICE_TREE_SURVIVOR', true);
      await sleep(STOP_POLL_MS);
    }
  }

  /** Removes the link and the unit of a stopped bot and proves that systemd has forgotten it. */
  function remove() {
    const { quiet, failed } = observe();
    need(quiet);
    // systemd remembers a failed unit also without its file.
    if (failed) command('reset-failed');
    for (const kind of ['enablement-link', 'bot-unit']) {
      withScope('mutate', (scope, read) => {
        const snapshot = read(kind);
        if (linkAbsent(snapshot)) return;
        need(identity(snapshot) === known.get(kind));
        const result = calls.invoke('remove_linux_service_object', scope, kind, snapshot, locks.serviceKey);
        if (!(result?.writes >= 1) || !linkAbsent(result.snapshot)) fail('SERVICE_INVALID', true);
      });
    }
    command('daemon-reload');
    need(observe().absent);
  }

  function publish(kind, bytes) {
    withScope('mutate', (scope, read) => {
      const snapshot = read(kind);
      const absent = linkAbsent(snapshot);
      need(absent ? !known.has(kind) : identity(snapshot) === known.get(kind));
      const result = calls.invoke('publish_linux_service_object', scope, kind, bytes, absent ? null : snapshot, locks.serviceKey);
      if (!(result?.writes >= 1) || result.snapshot?.objectKind !== kind) fail('SERVICE_INVALID', true);
      known.set(kind, identity(result.snapshot));
    });
  }

  /**
   * Brings the old bot back after an update or rollback: its unit, its boot link and one
   * running process. This is like a reboot of an installed bot, not a new trial.
   */
  async function restore() {
    await stop();
    const stopped = observe();
    need(stopped.quiet);
    if (stopped.unit !== 'old') publish('bot-unit', previousUnit());
    if (!stopped.linked) publish('enablement-link', null);
    command('daemon-reload');
    const { unit, linked, quiet, failed } = observe();
    need(unit === 'old' && linked && quiet && readManager().NeedDaemonReload === 'no');
    // A killed bot and a reached start limit both refuse the start until this.
    if (failed) command('reset-failed');
    command('start');
    for (let poll = 0; ; poll += 1) {
      try { if (observe().running) return; }
      // The new process may not have executed the runtime yet, or it is just ending.
      catch (error) { if (!['SERVICE_TREE_AMBIGUOUS', 'SERVICE_STALE'].includes(error?.code)) throw error; }
      if (poll >= START_POLLS) fail('SERVICE_STARTUP_TIMEOUT', true);
      await sleep(STOP_POLL_MS);
    }
  }

  const resource = Object.freeze({ get writes() { return calls.writes; }, observe, stop, remove, restore });
  calls = createServiceControllerCallsInternal(Object.freeze({
    ...Object.fromEntries(NATIVE.map((name) => [name, native[name]])), invoke_linux_service_command: invoke,
  }), resource, ['open_linux_service_scope', 'read_linux_service_object', 'publish_linux_service_object', 'remove_linux_service_object',
    'invoke_linux_service_command']);
  return resource;
}
