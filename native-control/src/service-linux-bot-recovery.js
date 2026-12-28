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
  'open_linux_service_scope', 'read_linux_service_object', 'remove_linux_service_object', 'close_service_handle',
  'read_linux_service_cgroup',
]);
// systemd kills the unit 35 seconds after the stop signal.
const STOP_POLL_MS = 250;
const STOP_POLLS = 140;

/**
 * The unit of an interrupted bot install or uninstall, for a new process that has no memory of the
 * old one. What the host shows now decides, not the journal head: a reboot can start a
 * bot again that the journal calls stopped.
 *
 * It only stops and removes, and only a unit whose bytes are those that the transaction
 * recorded. It never publishes or starts anything. A unit that root replaced with the
 * same bytes cannot be told apart and is accepted.
 */
export function createLinuxBotInterruptedResource({
  native, invoke, locks, roles, transaction,
  sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }),
}) {
  const operation = 'recover_linux_bot';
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
      // A process without its unit file cannot be compared with the record.
      need(quiet);
      return { absent: !loaded && state === 'inactive/dead', present: false, installed: false, quiet, failed: state === 'failed/failed' };
    }
    const fingerprint = (enablementLink) => linuxServiceResourceFingerprint({
      kind: 'linux-service-resource/v1', component: 'bot', serviceKey: 'bot',
      botUnitSha256: createHash('sha256').update(bytes).digest('hex'), templateSha256: null, dropinSha256: null, enablementLink,
    });
    const { operation: recorded, transition, old, candidate } = transaction;
    const installing = recorded === 'install';
    // The installed bot is recorded with its link, which may be missing: not yet published
    // or removed already. The trial of an install never has one.
    const final = fingerprint('owned') === (installing ? transition.expectedAfterResourceFingerprint : transition.expectedBeforeResourceFingerprint);
    need((final || (installing && !linked && fingerprint('absent') === transition.platformResourceFingerprint)) &&
      parseReleaseFingerprint({ botUnit: { state: 'file', bytes } }, 'bot') === (installing ? candidate : old).applicationManifestFingerprint);
    const launch = managerExecArgv(unitDirective(bytes, 'ExecStart'));
    need(loaded && launch !== null && manager.User === unitDirective(bytes, 'User') &&
      canonicalJson(managerExecArgv(manager.ExecStart)) === canonicalJson(launch));
    if (processes.length > 0) {
      need(processes.every((process) => process.owner === roles.bot.value));
      if (manager.MainPID === '0') need(manager.ActiveState !== 'active');
      else need(processes.find((process) => String(process.pid) === manager.MainPID)?.executable === launch[0]);
    }
    return { absent: false, present: true, installed: final && linked, quiet, failed: state === 'failed/failed' };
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

  const resource = Object.freeze({ get writes() { return calls.writes; }, observe, stop, remove });
  calls = createServiceControllerCallsInternal(Object.freeze({
    ...Object.fromEntries(NATIVE.map((name) => [name, native[name]])), invoke_linux_service_command: invoke,
  }), resource, ['open_linux_service_scope', 'read_linux_service_object', 'remove_linux_service_object', 'invoke_linux_service_command']);
  return resource;
}
