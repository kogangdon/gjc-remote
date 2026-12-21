import { types } from 'node:util';
import { linuxServiceUnitName } from './service-linux.js';
import { linuxServiceAbsenceArgv, parseLinuxServiceAbsenceResult } from './service-linux-absence-probe.js';

function fail(code, writes = 0) {
  throw Object.assign(new Error('Linux service absence observation failed'), {
    name: 'ServiceLinuxError', code, operation: 'status', writes, ambiguous: writes > 0,
  });
}

function record(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== keys.length || keys.some((key) =>
    !descriptors[key]?.enumerable || !Object.hasOwn(descriptors[key], 'value'))) return null;
  return Object.fromEntries(keys.map((key) => [key, descriptors[key].value]));
}

/**
 * Absence-only manager authority. It needs no store, locks, configuration or
 * mutation service controller. H separately pins this exact show projection to the unit
 * derived from the validated request; neither exit status nor stderr is ever
 * translated into missing service evidence.
 */
export async function observeLinuxServiceAbsence(options) {
  const input = record(options, ['invoke', 'component', 'serviceKey']);
  if (input === null || typeof input.invoke !== 'function' ||
      !['bot', 'daemon'].includes(input.component)) fail('SERVICE_INVALID');
  let unit;
  try { unit = linuxServiceUnitName(input.component, input.serviceKey); }
  catch { fail('SERVICE_INVALID'); }
  const argv = linuxServiceAbsenceArgv(unit);
  // Both complete observations must independently prove the same closed
  // tuple. Missing/duplicate/extra fields and every other state refuse.
  parseLinuxServiceAbsenceResult(await input.invoke(argv));
  const manager = parseLinuxServiceAbsenceResult(await input.invoke(argv));
  return Object.freeze({
    component: input.component, serviceKey: input.serviceKey, manager, writes: 0,
  });
}
