import { isServiceTransactionSettled, validateServiceBootClock } from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import {
  WINDOWS_SERVICE_CONTROLLER_LIMITS as LIMITS, WINDOWS_SERVICE_ERROR_CODES, parseWindowsCommandLine,
  validateWindowsServiceSnapshot, windowsServiceConfigFingerprint, windowsServiceName, windowsServiceResourceFingerprint,
} from './service-windows.js';

const MARKER = 'gjc-remote:v1:';
const RESTART = 'restart-3x-10s';
const restart = Object.freeze({ type: 'restart', delayMs: 10_000 });
const POLICIES = Object.freeze({
  none: Object.freeze({ failureActions: [], failureResetPeriod: 0 }),
  [RESTART]: Object.freeze({ failureActions: [restart, restart, restart, { type: 'none', delayMs: 0 }], failureResetPeriod: 600 }),
});
// ERROR_SERVICE_NEVER_STARTED: not started since the computer was started.
const NEVER_STARTED = 1077;
// A process that is just ending can be listed but not read.
const ENDING = new Set(['SERVICE_PROCESS_AMBIGUOUS', 'SERVICE_TREE_AMBIGUOUS']);

/**
 * The service of an interrupted Windows operation, for a new process that has no memory of
 * the old one. What the service manager shows now decides, not the journal head.
 *
 * It touches only a service whose configuration is one that the transaction recorded, or an
 * exact step between two of them. It stops and removes a service, or configures the old one
 * again and starts it, and nothing else.
 *
 * A stopped service names no process, so nothing shows whether its children have ended. It
 * is touched only with a proof; otherwise the computer has to be restarted first.
 *
 * `replaced` says that the old service was stopped already. `previous()` plans the old
 * service again from its release and the present host. It is called only if it is needed.
 */
export function createWindowsInterruptedResource({
  native, session, roles, transaction, finishing, replaced, previous, clock, sleep,
}) {
  const { component, serviceKey, old, candidate, transition } = transaction;
  const name = windowsServiceName(component, serviceKey);
  const owner = roles[component].value;
  const replacing = ['update', 'rollback'].includes(transaction.operation);
  const touching = !finishing && !isServiceTransactionSettled(transaction);
  const markerOf = ({ applicationManifestFingerprint }) => `${MARKER}${applicationManifestFingerprint}`;
  let writes = 0;
  let stopped = false; // Every process of the service has ended, as seen or proved in this run.
  let oldService = null;

  function fail(code, ambiguous = false) {
    throw Object.assign(new Error('Windows service recovery refused'), {
      name: 'ServiceWindowsError', code, operation: 'recover_windows_service', writes, ambiguous,
    });
  }
  const need = (condition) => { if (!condition) fail('SERVICE_STALE'); };

  function call(method, ...args) {
    try {
      const value = Reflect.apply(native[method], undefined, args);
      if (Number.isSafeInteger(value?.writes)) writes += value.writes;
      return value;
    } catch (error) {
      const counted = Number.isSafeInteger(error?.writes);
      if (counted) writes += error.writes;
      return fail(WINDOWS_SERVICE_ERROR_CODES.includes(error?.code) ? error.code : 'SERVICE_IO_FAILED', error?.ambiguous === true || !counted);
    }
  }
  const open = (access) => call('open_win32_service', name, component, access);
  function close(service) {
    // Native deletion has closed the handle already.
    try { call('close_win32_service', service); } catch { /* the first error counts */ }
  }

  // The fingerprint of this service with another start type, other restart actions and
  // another marker. Everything else stays as it was observed.
  function recorded(service, startType, failurePolicy, description) {
    const { runtime, ...fields } = service;
    const value = { ...fields, component, serviceKey, runtimeFingerprint: null, startType, failurePolicy, description, ...POLICIES[failurePolicy] };
    return windowsServiceResourceFingerprint({ ...value, configFingerprint: windowsServiceConfigFingerprint(value) });
  }

  // Which recorded service this is. An update changes one setting after the other: start
  // type, restart actions, command line and marker, and at the end start type and actions.
  function classify(service) {
    const { startType, failurePolicy, description } = service;
    const { failureActions, failureResetPeriod } = service;
    need(Object.hasOwn(POLICIES, failurePolicy) &&
      canonicalJsonHash({ failureActions, failureResetPeriod }) === canonicalJsonHash(POLICIES[failurePolicy]));
    need(service.configFingerprint === windowsServiceConfigFingerprint(service));
    const linked = startType === 'auto' && failurePolicy === RESTART;
    const suppressed = startType === 'demand' && failurePolicy === 'none';
    const oldMarker = old.disposition === 'stable' ? markerOf(old) : null;
    if (oldMarker !== null && description === oldMarker &&
        recorded(service, 'auto', RESTART, oldMarker) === transition.expectedBeforeResourceFingerprint) {
      need(startType !== 'disabled');
      return { unit: 'old', linked };
    }
    need(candidate.disposition === 'release' && [oldMarker, markerOf(candidate)].includes(description) &&
      recorded(service, 'demand', 'none', markerOf(candidate)) === transition.platformResourceFingerprint);
    if (description !== markerOf(candidate)) {
      need(suppressed);
      return { unit: 'mixed', linked: false };
    }
    need(startType !== 'disabled' || (!replacing && failurePolicy === 'none'));
    need(!linked || recorded(service, startType, failurePolicy, description) === transition.expectedAfterResourceFingerprint);
    return { unit: linked ? 'final' : 'trial', linked };
  }

  function read(service) {
    const snapshot = validateWindowsServiceSnapshot(call('query_win32_service', service), 'query_win32_service');
    return { snapshot, ...classify(snapshot) };
  }

  // The wrapper with everything below it. Empty for a stopped service.
  function tree({ snapshot: { binaryPath, runtime: status } }) {
    const { processId: pid, state } = status;
    if (pid === 0) {
      // A service that starts or ends can have no process ID for a moment.
      if (state !== 'stopped') fail('SERVICE_PENDING', writes > 0);
      return { processes: [], root: null, running: false };
    }
    const launch = parseWindowsCommandLine(binaryPath);
    need(launch !== null);
    const facts = call('read_process_facts', pid);
    if (facts === null) fail('SERVICE_PROCESS_AMBIGUOUS', true);
    need(facts.pid === pid && facts.executable === launch[0] && facts.owner === owner);
    const { processes, processCount, treeFingerprint } = call('enumerate_process_tree', pid, facts.startTime, facts.executable, facts.owner);
    need(Array.isArray(processes) && processes.length === processCount && processCount > 0);
    // Shawl starts exactly one application. Windows can add a console host below it. The
    // configured path of the runtime can differ in case from the one that Windows reports.
    const runtime = launch[launch.indexOf('--') + 1].toLowerCase();
    const applications = processes.filter((process) => process.parentPid === pid && process.owner === owner &&
      process.executable.toLowerCase() === runtime);
    return { processes, root: { ...facts, treeFingerprint }, running: state === 'running' && applications.length === 1 };
  }

  // Whether every process of a service without a PID has ended. An automatic service can be
  // started by Windows at any moment, so nothing is proved for it.
  function ended({ startType, failurePolicy, runtime }) {
    if (startType === 'auto') return false;
    if (stopped || runtime.win32ExitCode === NEVER_STARTED) return true;
    // Windows also starts a service again that ended abnormally, whatever its start type is.
    if (failurePolicy !== 'none') return false;
    const entries = session.readJournal().entries.filter(({ transactionId }) => transactionId === transaction.transactionId);
    const last = (name, step) => entries.findLastIndex(({ phase, substep }) => phase === name && (step === undefined || substep === step));
    const started = last('trial-start-intent');
    // A later stop means that the service ran again, whatever was proved before it.
    const stopping = last('stopping');
    if (last('quiescent', 'observed') > Math.max(started, stopping)) return true;
    if (transaction.operation === 'install' && started === -1) return true;
    if (stopping > started) return false;
    const boundary = session.readTrialBoundary();
    if (!boundary.present) return false;
    const now = call('read_win32_boot_clock');
    try { validateServiceBootClock(now); } catch { fail('SERVICE_IO_FAILED', true); }
    return boundary.value.bootFingerprint !== now.bootFingerprint;
  }

  // The launch that gives exactly the recorded old service. A changed .env, runtime or scope
  // catalog gives another one, and then the old service cannot come back.
  function oldLaunch() {
    oldService ??= previous();
    need(oldService.resourceFingerprint === transition.expectedBeforeResourceFingerprint);
    return oldService.launch;
  }

  /** What is there now. Everything that recovery will need is compared here, before a write. */
  function observe() {
    const service = open('query');
    if (service === null) {
      // An update and a rollback change the service and never remove it.
      need(!replacing);
      return { absent: true, present: false, unit: null, linked: false, running: false };
    }
    try {
      const current = read(service);
      const { unit, linked } = current;
      const { processes, running } = tree(current);
      if (touching) {
        if (processes.length === 0) {
          if (!ended(current.snapshot)) fail('SERVICE_PROCESS_AMBIGUOUS');
          stopped = true; // The stop that recovery records next must not take this proof away.
        }
        if (replacing && (replaced || unit !== 'old' || !linked || !running)) oldLaunch();
      }
      return { absent: false, present: true, unit, linked, running };
    } finally { close(service); }
  }

  // Each setter compares the fingerprints that were read directly before it.
  function write(service, method, ...values) {
    const { snapshot } = read(service);
    call(method, service, snapshot.configFingerprint, snapshot.runtime.fingerprint, ...values);
    return read(service);
  }

  const remaining = (processes) => processes.filter(({ pid, startTime }) => {
    try {
      const facts = call('read_process_facts', pid);
      return facts !== null && facts.startTime === startTime;
    } catch (error) {
      if (!ENDING.has(error?.code)) throw error;
      return true;
    }
  });

  async function terminate(service) {
    const current = read(service);
    const { processes, root } = tree(current);
    if (root === null) fail('SERVICE_TREE_SURVIVOR', true);
    call('terminate_win32_service_tree', service, current.snapshot.configFingerprint, root.pid, root.startTime,
      root.executable, root.owner, root.treeFingerprint);
    return processes;
  }

  /**
   * Stops the service and waits for the end of every process below it. The automatic start
   * and the restart actions are taken away first, so Windows does not start it again.
   */
  async function stop() {
    const service = open('mutate');
    need(service !== null);
    try {
      let current = read(service);
      if (current.snapshot.startType === 'auto') current = write(service, 'set_win32_service_start_type', 'demand');
      if (current.snapshot.failurePolicy !== 'none') current = write(service, 'set_win32_service_failure_actions', 'none');
      let { processes } = tree(current);
      if (processes.length === 0) {
        if (!ended(current.snapshot)) fail('SERVICE_PROCESS_AMBIGUOUS', true);
        stopped = true;
        return;
      }
      write(service, 'stop_win32_service');
      let until = clock() + LIMITS.stopWindowMs;
      for (let forced = false; ;) {
        const { processId, state } = read(service).snapshot.runtime;
        if (processId === 0 && state === 'stopped' && remaining(processes).length === 0) break;
        if (clock() >= until) {
          if (forced) fail('SERVICE_TREE_SURVIVOR', true);
          processes = [...processes, ...await terminate(service)];
          forced = true;
          until = clock() + LIMITS.startPollAttempts * LIMITS.startPollMs;
        }
        await sleep(LIMITS.startPollMs);
      }
      stopped = true;
    } finally { close(service); }
  }

  /** Removes a stopped service and waits until the service manager has forgotten its name. */
  async function remove() {
    const service = open('mutate');
    need(service !== null);
    try {
      const { snapshot } = read(service);
      need(snapshot.runtime.processId === 0 && ended(snapshot));
      call('delete_win32_service', service, snapshot.configFingerprint, snapshot.runtime.fingerprint);
    } finally { close(service); }
    for (let poll = 0; ; poll += 1) {
      const left = open('query');
      if (left === null) return;
      close(left);
      if (poll >= LIMITS.startPollAttempts) fail('SERVICE_PENDING', true);
      await sleep(LIMITS.startPollMs);
    }
  }

  /**
   * Configures the stopped service as the old one, starts it, and only then lets Windows
   * start it by itself again. This is like a restart of an installed service, not a trial.
   * `starting` records the start before it happens, so that no earlier proof counts after it.
   */
  async function restore(starting) {
    const launch = oldLaunch();
    const service = open('mutate');
    need(service !== null);
    try {
      let current = read(service);
      need(current.snapshot.runtime.processId === 0 && ended(current.snapshot));
      if (current.snapshot.description !== markerOf(old)) current = write(service, 'set_win32_service_marker', markerOf(old));
      if (current.unit !== 'old') current = write(service, 'configure_win32_service_launch', launch);
      need(current.unit === 'old');
      starting();
      stopped = false;
      write(service, 'start_win32_service');
      for (let poll = 0; ; poll += 1) {
        // The wrapper reports running before it has started the application.
        try { if (tree(read(service)).running) break; } catch (error) {
          if (error?.code !== 'SERVICE_PENDING' && !ENDING.has(error?.code)) throw error;
        }
        if (poll >= LIMITS.startPollAttempts) fail('SERVICE_STARTUP_TIMEOUT', true);
        await sleep(LIMITS.startPollMs);
      }
      write(service, 'set_win32_service_start_type', 'auto');
      need(write(service, 'set_win32_service_failure_actions', RESTART).linked);
    } finally { close(service); }
  }

  return Object.freeze({ get writes() { return writes; }, observe, stop, remove, restore });
}
