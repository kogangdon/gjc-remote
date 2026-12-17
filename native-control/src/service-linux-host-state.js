import { validateServiceRoles } from '@gjc-remote/shared/service-lifecycle-envelope';
import { getVerifiedLinuxControlRootBindingInternal } from './service-store.js';

const CONTROL_PATH = '/var/lib/gjc-remote/service-control';
const HOST_STATE_PATH = '/var/lib/gjc-remote/host-state';
const OPERATION = 'prepare_linux_host_state';
const attemptedSessions = new WeakSet();
const CODES = new Set([
  'SERVICE_ACCESS_DENIED', 'SERVICE_ALREADY_EXISTS', 'SERVICE_INVALID',
  'SERVICE_IO_FAILED', 'SERVICE_MANUAL_CLEANUP', 'SERVICE_PENDING',
  'SERVICE_STALE', 'SERVICE_UNSUPPORTED',
]);
const DECIMAL = /^(?:0|[1-9][0-9]{0,19})$/;

function data(value, keys) {
  try {
    if (value === null || typeof value !== 'object' || Array.isArray(value) ||
        Object.getPrototypeOf(value) !== Object.prototype ||
        Reflect.ownKeys(value).length !== keys.length) return null;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const result = {};
    for (const key of keys) {
      const descriptor = descriptors[key];
      if (!descriptor || descriptor.enumerable !== true ||
          !Object.hasOwn(descriptor, 'value')) return null;
      result[key] = descriptor.value;
    }
    return result;
  } catch { return null; }
}

function own(value, key) {
  try { return Object.getOwnPropertyDescriptor(value, key)?.value; }
  catch { return undefined; }
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function cleanupSnapshot(value) {
  const fields = data(value, ['temporary', 'descriptors']);
  if (!fields || !['absent', 'retained', 'removed', 'unknown'].includes(fields.temporary) ||
      !['closed', 'uncertain'].includes(fields.descriptors)) return null;
  return Object.freeze(fields);
}

function fail(code, writes = 0, ambiguous = false, cleanup = null) {
  const error = new Error(`${OPERATION} failed`);
  Object.assign(error, {
    code: CODES.has(code) ? code : 'SERVICE_IO_FAILED',
    operation: OPERATION,
    writes,
    ambiguous,
    cleanup: cleanup ?? Object.freeze({ temporary: 'unknown', descriptors: 'uncertain' }),
  });
  throw error;
}

function validDecimal(value) {
  return typeof value === 'string' && DECIMAL.test(value) &&
    BigInt(value) <= 18446744073709551615n;
}

function validateBinding(binding) {
  const fields = data(binding, ['platform', 'path', 'device', 'inode', 'rootNonce', 'roles']);
  if (!fields || !Object.isFrozen(binding) || fields.platform !== 'linux' ||
      fields.path !== CONTROL_PATH || !validDecimal(fields.device) ||
      !validDecimal(fields.inode) || typeof fields.rootNonce !== 'string' ||
      !/^[0-9a-f]{32}$/.test(fields.rootNonce)) fail('SERVICE_INVALID');
  try {
    validateServiceRoles(fields.roles, 'linux');
    if (!Object.isFrozen(fields.roles) ||
        !Object.values(fields.roles).every(Object.isFrozen)) fail('SERVICE_INVALID');
  } catch { fail('SERVICE_INVALID'); }
  return fields;
}

// Private first-install composition only. The independently trusted launcher
// supplies a fixed, short-lived OS helper executor; neither this factory nor
// prepare accepts an executable, path, argv, raw fd, environment or options.
// runFixedHelper(binding) synchronously returns the parsed fixed helper reply.
export function createLinuxHostStatePreparerInternal(options) {
  const values = data(options, ['runFixedHelper']);
  if (arguments.length !== 1 || !values || typeof values.runFixedHelper !== 'function') {
    fail('SERVICE_INVALID');
  }
  const runFixedHelper = values.runFixedHelper;
  return Object.freeze({
    prepare(session) {
      const untouched = Object.freeze({ temporary: 'absent', descriptors: 'closed' });
      if (session === null || typeof session !== 'object') {
        fail('SERVICE_INVALID', 0, false, untouched);
      }
      if (attemptedSessions.has(session)) fail('SERVICE_STALE', 0, false, untouched);
      // Mark before acquisition/dispatch. Failure never grants a second create
      // or cleanup attempt, including through another preparer instance.
      attemptedSessions.add(session);
      if (arguments.length !== 1) fail('SERVICE_INVALID', 0, false, untouched);
      let binding;
      try {
        binding = getVerifiedLinuxControlRootBindingInternal(session);
        validateBinding(binding);
      } catch (error) {
        // The store's cumulative counter is not this OS invocation's delta.
        fail(own(error, 'code'), 0, own(error, 'ambiguous') === true, untouched);
      }
      let response;
      try { response = runFixedHelper(binding); }
      catch (error) {
        // A dispatch exception cannot prove non-delivery. Keep only a safely
        // reported lower bound, never exception messages or private OS data.
        fail(own(error, 'code'), count(own(error, 'writes')), true,
          cleanupSnapshot(own(error, 'cleanup')));
      }
      const writes = count(own(response, 'writes'));
      const cleanup = cleanupSnapshot(own(response, 'cleanup'));
      const failed = data(response, ['schemaVersion', 'status', 'code', 'writes', 'ambiguous', 'cleanup']);
      if (failed?.schemaVersion === 1 && failed.status === 'refused' &&
          CODES.has(failed.code) && Number.isSafeInteger(failed.writes) && failed.writes >= 0 &&
          typeof failed.ambiguous === 'boolean' && cleanup) {
        fail(failed.code, writes, failed.ambiguous || cleanup.descriptors !== 'closed', cleanup);
      }
      const result = data(response, [
        'schemaVersion', 'status', 'path', 'device', 'inode', 'owner', 'mode',
        'writes', 'ambiguous', 'cleanup',
      ]);
      if (!result || result.schemaVersion !== 1 || result.status !== 'prepared' ||
          result.path !== HOST_STATE_PATH || !validDecimal(result.device) ||
          !validDecimal(result.inode) || result.owner !== binding.roles.daemon.value ||
          result.mode !== 16832 || !Number.isSafeInteger(result.writes) || result.writes < 7 ||
          result.ambiguous !== false || cleanup?.temporary !== 'removed' ||
          cleanup.descriptors !== 'closed') {
        fail('SERVICE_IO_FAILED', writes, true, cleanup);
      }
      return Object.freeze({
        path: result.path,
        device: result.device,
        inode: result.inode,
        owner: result.owner,
        mode: result.mode,
        writes,
        ambiguous: false,
        cleanup,
      });
    },
  });
}
