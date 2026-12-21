import { createHash } from 'node:crypto';
import { types } from 'node:util';
import {
  linuxServiceResourceFingerprint, linuxServiceShowArgv, linuxServiceUnitName, renderLinuxDaemonDropin,
} from './service-linux.js';
import { LINUX_SUCCESSOR_SERVICE_KEY, linuxSuccessorCommandArgv } from './service-linux-successor-command.js';

// Private Linux x64 successor systemd service controller. It reads the unit objects through
// the successor native surface, changes them only by one compare-and-set call
// each, and drives the manager only through the four fixed commands. It has no
// signal, kill, terminate, restart or retry, and no fallback when a stop is
// slow or fails: it reports what it observed and the caller decides. Only the
// isolated-guest successor controller may construct it.

const SHOW_BYTES = 64 * 1024;
const SYSTEMD_ROOT = '/etc/systemd/system';
const LINK_TARGET = `${SYSTEMD_ROOT}/gjc-remote-daemon@.service`;
const CGROUP_ROOT = '/sys/fs/cgroup/system.slice';
const OBJECT_STATES = new Set(['file', 'directory', 'symlink', 'absent', 'parent-absent']);
const SNAPSHOT_KEYS = Object.freeze(['objectKind', 'state', 'parentIdentity', 'containerIdentity', 'bytes', 'facts', 'target']);
const CGROUP_KEYS = Object.freeze(['identity', 'processes', 'treeFingerprint', 'processCount']);
const RELEASE_KEYS = Object.freeze(['entrypointPath', 'applicationManifestFingerprint']);

function refuse(operation, reason, writes = 0, ambiguous = false, extra = {}) {
  throw Object.assign(new Error('Linux successor systemd service controller refused'), {
    name: 'ServiceLinuxSuccessorSystemdError',
    code: 'SERVICE_LINUX_SUCCESSOR_SYSTEMD_REFUSED',
    operation, reason, writes, ambiguous, ...extra,
  });
}

function plain(value) {
  return value !== null && typeof value === 'object' && !types.isProxy(value) && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exactKeys(value, keys) {
  if (!plain(value)) return false;
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && own.every((key) => typeof key === 'string') &&
    keys.every((key) => Object.hasOwn(value, key));
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function writesOf(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

// A failure of an injected call: keep one module code, the lower-bound write
// count and the ambiguity the callee reported; never its text or output.
function rethrow(operation, error, fallbackReason) {
  const source = error?.code === 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED' && error.cause !== undefined
    ? error.cause : error;
  const nativeCode = typeof source?.code === 'string' ? source.code : null;
  const reason = typeof error?.reason === 'string' ? error.reason
    : typeof source?.reason === 'string' ? source.reason : fallbackReason;
  refuse(operation, reason, writesOf(error?.writes), error?.ambiguous === true, { nativeCode });
}

function validateSnapshot(snapshot, objectKind, operation, writes = 0) {
  const invalid = () => refuse(operation, 'snapshot', writes, writes > 0);
  if (!exactKeys(snapshot, SNAPSHOT_KEYS) || snapshot.objectKind !== objectKind ||
      !OBJECT_STATES.has(snapshot.state) ||
      (snapshot.state === 'file') !== Buffer.isBuffer(snapshot.bytes) ||
      (snapshot.state === 'symlink') !== (typeof snapshot.target === 'string') ||
      !plain(snapshot.parentIdentity)) invalid();
  // A foreign enablement target is inbound-activation drift; never adopted.
  if (snapshot.state === 'symlink' && objectKind === 'enablement-link' && snapshot.target !== LINK_TARGET) {
    refuse(operation, 'activation-drift', writes, true);
  }
  return snapshot;
}

function sessionSurface(session) {
  const lease = session !== null && typeof session === 'object' && !types.isProxy(session)
    ? Object.getOwnPropertyDescriptor(session, 'withLease') : undefined;
  const systemdField = session !== null && typeof session === 'object' && !types.isProxy(session)
    ? Object.getOwnPropertyDescriptor(session, 'systemd') : undefined;
  const methods = ['assertLease', 'assertNativeGate', 'managerCommandAllowed', 'markManagerOutcomeUncertain',
    'openScope', 'readObject', 'publishObject', 'removeObject', 'readCgroup'];
  const systemd = systemdField !== undefined && Object.hasOwn(systemdField, 'value') ? systemdField.value : null;
  if (!plain(session) || lease === undefined || !Object.hasOwn(lease, 'value') || typeof lease.value !== 'function' ||
      types.isProxy(lease.value) || !exactKeys(systemd, methods) ||
      methods.some((name) => {
        const field = Object.getOwnPropertyDescriptor(systemd, name);
        return field === undefined || !Object.hasOwn(field, 'value') || typeof field.value !== 'function' || types.isProxy(field.value);
      })) refuse('create_linux_successor_driver', 'session');
  return { systemd, withLease: lease.value };
}

function parseShow(text, properties, operation) {
  if (Buffer.byteLength(text, 'utf8') > SHOW_BYTES) refuse(operation, 'show');
  const result = Object.create(null);
  const lines = text.endsWith('\n') ? text.slice(0, -1).split('\n') : text.split('\n');
  for (const line of lines) {
    const separator = line.indexOf('=');
    const key = separator > 0 ? line.slice(0, separator) : '';
    if (!properties.has(key) || Object.hasOwn(result, key)) refuse(operation, 'show');
    result[key] = line.slice(separator + 1);
  }
  // A closed observation boundary: a partial response is never read through defaults.
  if (lines.length !== properties.size) refuse(operation, 'show');
  return Object.freeze(result);
}

function validateCgroup(cgroup, operation) {
  if (cgroup === null) return null;
  if (!exactKeys(cgroup, CGROUP_KEYS) || !Array.isArray(cgroup.processes) ||
      !Number.isSafeInteger(cgroup.processCount) || cgroup.processCount !== cgroup.processes.length ||
      !plain(cgroup.identity) || typeof cgroup.treeFingerprint !== 'string') refuse(operation, 'cgroup');
  return cgroup;
}

function commandResult(result, operation) {
  if (!exactKeys(result, ['code', 'stdout', 'stderr', 'writes']) || !Number.isSafeInteger(result.code) ||
      typeof result.stdout !== 'string' || typeof result.stderr !== 'string' ||
      !Number.isSafeInteger(result.writes) || result.writes < 0) refuse(operation, 'result', 0, true);
  return result;
}

/**
 * Only the isolated-guest successor controller may call this. The session owns
 * every native handle and lock; this service controller sees only its lease-bound systemd
 * surface. The returned object has no close because its scope handles are
 * released with the session's root.
 */
export function createLinuxSuccessorController(options) {
  const keys = ['session', 'invoke', 'configuration', 'serviceKey'];
  if (!exactKeys(options, keys)) refuse('create_linux_successor_driver', 'options');
  if (options.serviceKey !== LINUX_SUCCESSOR_SERVICE_KEY) refuse('create_linux_successor_driver', 'service-key');
  if (typeof options.invoke !== 'function' || types.isProxy(options.invoke)) {
    refuse('create_linux_successor_driver', 'invoke');
  }
  if (!plain(options.configuration)) refuse('create_linux_successor_driver', 'options');
  const { systemd, withLease } = sessionSurface(options.session);
  const { configuration, invoke } = options;
  const serviceKey = LINUX_SUCCESSOR_SERVICE_KEY;
  const unit = linuxServiceUnitName('daemon', serviceKey);
  const argvs = linuxSuccessorCommandArgv();
  const showArgv = linuxServiceShowArgv(unit);
  const properties = new Set(showArgv[3].slice('--property='.length).split(','));
  const cgroupPath = `${CGROUP_ROOT}/${unit}`;
  const scopes = { instanceRead: null, sharedRead: null, instanceMutate: null };
  let stopCalled = false;

  function scope(slot, key, access, operation) {
    if (scopes[slot] !== null) return scopes[slot];
    let result;
    try { result = systemd.openScope(key, access); }
    catch (error) { rethrow(operation, error, 'scope'); }
    if (!exactKeys(result, ['handle', 'parentIdentity', 'writes']) || result.handle === null ||
        typeof result.handle !== 'object' || result.writes !== 0) refuse(operation, 'scope');
    scopes[slot] = result.handle;
    return result.handle;
  }

  function read(slot, key, objectKind, operation) {
    const handle = scope(slot, key, 'read-existing', operation);
    let result;
    try { result = systemd.readObject(handle, objectKind); }
    catch (error) { rethrow(operation, error, 'read'); }
    if (!exactKeys(result, ['snapshot', 'writes']) || result.writes !== 0) refuse(operation, 'read');
    return validateSnapshot(result.snapshot, objectKind, operation);
  }

  function expectedOperand(expected, objectKind, state, operation) {
    if (expected === null) return;
    // The stale check itself is native; this refuses an operand of another object before any call.
    if (expected?.objectKind !== objectKind || expected.state !== state) {
      refuse(operation, 'expected');
    }
  }

  function publish(objectKind, bytes, expected, operation, check) {
    const handle = scope('instanceMutate', serviceKey, 'mutate', operation);
    let result;
    try { result = systemd.publishObject(handle, objectKind, bytes, expected); }
    catch (error) { rethrow(operation, error, 'publish'); }
    const writes = exactKeys(result, ['snapshot', 'writes']) ? writesOf(result.writes) : 0;
    if (writes < 1) refuse(operation, 'publish', 0, true);
    validateSnapshot(result.snapshot, objectKind, operation, writes);
    if (!check(result.snapshot)) refuse(operation, 'publish', writes, true);
    return Object.freeze({ snapshot: result.snapshot, writes });
  }

  function remove(objectKind, expected, operation) {
    const handle = scope('instanceMutate', serviceKey, 'mutate', operation);
    let result;
    try { result = systemd.removeObject(handle, objectKind, expected); }
    catch (error) { rethrow(operation, error, 'remove'); }
    const writes = exactKeys(result, ['snapshot', 'writes']) ? writesOf(result.writes) : 0;
    if (writes < 1) refuse(operation, 'remove', 0, true);
    validateSnapshot(result.snapshot, objectKind, operation, writes);
    if (objectKind === 'daemon-dropin-directory'
      ? result.snapshot.state !== 'absent' || writes !== 2
      : result.snapshot.state !== 'absent' && result.snapshot.state !== 'parent-absent') {
      refuse(operation, 'remove', writes, true);
    }
    return Object.freeze({ snapshot: result.snapshot, writes });
  }

  async function command(argv, operation, reason) {
    let result;
    systemd.assertLease();
    const mutating = argv !== showArgv;
    if (mutating && !systemd.managerCommandAllowed()) refuse(operation, 'manager-uncertain', 0, true);
    try { systemd.assertNativeGate(); }
    catch (error) { rethrow(operation, error, 'gate'); }
    try { result = await invoke(argv); }
    catch (error) {
      if (mutating && error?.ambiguous === true) systemd.markManagerOutcomeUncertain();
      rethrow(operation, error, reason);
    }
    let validated;
    try { validated = commandResult(result, operation); }
    catch (error) {
      if (mutating && error?.ambiguous === true) systemd.markManagerOutcomeUncertain();
      throw error;
    }
    if (mutating && validated.code !== 0) {
      systemd.markManagerOutcomeUncertain();
      refuse(operation, 'exit', validated.writes, true);
    }
    return validated;
  }

  function descriptor(objects) {
    return {
      kind: 'linux-service-resource/v1',
      component: 'daemon',
      serviceKey,
      botUnitSha256: null,
      templateSha256: objects.template.state === 'file' ? sha256(objects.template.bytes) : null,
      dropinSha256: objects.dropin.state === 'file' ? sha256(objects.dropin.bytes) : null,
      enablementLink: objects.enablementLink.state === 'symlink' ? 'owned' : 'absent',
    };
  }

  return Object.freeze({
    // The state is returned as measured. After a successor stop the unit is
    // unloaded: InvocationID is empty and MainPID and the timestamps are zero.
    // That is neither an error nor proof that the stop was clean.
    async observe() {
      return withLease(async () => {
        const operation = 'observe_linux_successor_service';
        const objects = {
          template: read('sharedRead', null, 'daemon-template', operation),
          dropinDirectory: read('instanceRead', serviceKey, 'daemon-dropin-directory', operation),
          dropin: read('instanceRead', serviceKey, 'daemon-dropin', operation),
          enablementLink: read('instanceRead', serviceKey, 'enablement-link', operation),
          enablementDirectory: read('sharedRead', null, 'enablement-directory', operation),
        };
        const shown = await command(showArgv, operation, 'show');
        if (shown.code !== 0 || shown.writes !== 0) refuse(operation, 'show');
        const manager = parseShow(shown.stdout, properties, operation);
        let cgroup;
        try { cgroup = systemd.readCgroup(cgroupPath); }
        catch (error) { rethrow(operation, error, 'cgroup'); }
        validateCgroup(cgroup, operation);
        let resourceFingerprint;
        try { resourceFingerprint = linuxServiceResourceFingerprint(descriptor(objects)); }
        catch (error) { rethrow(operation, error, 'resource'); }
        return Object.freeze({ objects: Object.freeze(objects), manager, cgroup, resourceFingerprint });
      });
    },

    async unlinkEnablement(expected) {
      return withLease(async () => {
        const operation = 'unlink_linux_successor_enablement';
        expectedOperand(expected, 'enablement-link', 'symlink', operation);
        if (expected === null) refuse(operation, 'expected');
        return remove('enablement-link', expected, operation);
      });
    },

    async publishDropin(input) {
      return withLease(async () => {
        const operation = 'publish_linux_successor_dropin';
        if (!exactKeys(input, ['restart', 'release', 'expected']) ||
            !exactKeys(input.release, RELEASE_KEYS)) refuse(operation, 'input');
        expectedOperand(input.expected, 'daemon-dropin', 'file', operation);
        let bytes;
        try {
          bytes = renderLinuxDaemonDropin({
            configuration, entrypointPath: input.release.entrypointPath, restart: input.restart,
            releaseFingerprint: input.release.applicationManifestFingerprint,
          });
        } catch { refuse(operation, 'render'); }
        return publish('daemon-dropin', bytes, input.expected, operation,
          (snapshot) => snapshot.state === 'file' && snapshot.bytes.equals(bytes));
      });
    },

    async reload() {
      return withLease(() => command(argvs.reload, 'reload_linux_successor_manager', 'reload'));
    },

    async start() {
      return withLease(() => command(argvs.start, 'start_linux_successor_unit', 'start'));
    },

    // At most once per service controller instance. There is no retry, signal or
    // fallback; a slow or failed stop is reported as observed.
    async stop() {
      return withLease(async () => {
        const operation = 'stop_linux_successor_unit';
        if (stopCalled) refuse(operation, 'stop-repeated');
        stopCalled = true;
        return command(argvs.stop, operation, 'stop');
      });
    },

    async enable() {
      return withLease(() => {
        const operation = 'enable_linux_successor_unit';
        return publish('enablement-link', null, null, operation,
          (snapshot) => snapshot.state === 'symlink');
      });
    },

    async removeDropin(expected) {
      return withLease(async () => {
        const operation = 'remove_linux_successor_dropin';
        expectedOperand(expected, 'daemon-dropin', 'file', operation);
        if (expected === null) refuse(operation, 'expected');
        return remove('daemon-dropin', expected, operation);
      });
    },

    async removeDropinDirectory(expected) {
      return withLease(async () => {
        const operation = 'remove_linux_successor_dropin_directory';
        expectedOperand(expected, 'daemon-dropin-directory', 'directory', operation);
        if (expected === null) refuse(operation, 'expected');
        return remove('daemon-dropin-directory', expected, operation);
      });
    },
  });
}
