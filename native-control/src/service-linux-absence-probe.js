import { types } from 'node:util';

const PROPERTIES = Object.freeze(['LoadState', 'ActiveState', 'SubState', 'MainPID']);
const MAX_OUTPUT_BYTES = 64 * 1024;

function fail(code, writes = 0) {
  throw Object.assign(new Error('Linux service absence observation failed'), {
    name: 'ServiceLinuxError', code, operation: 'status', writes, ambiguous: writes > 0,
  });
}

export function linuxServiceAbsenceArgv(unitName) {
  return Object.freeze([
    '/usr/bin/systemctl', 'show', unitName, `--property=${PROPERTIES.join(',')}`,
  ]);
}

export function parseLinuxServiceAbsenceResult(value) {
  const plain = value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
  const writesDescriptor = plain ? Object.getOwnPropertyDescriptor(value, 'writes') : null;
  // Refusal cannot erase a trustworthy positive command-side write count.
  const writes = writesDescriptor?.enumerable && Object.hasOwn(writesDescriptor, 'value') &&
    Number.isSafeInteger(writesDescriptor.value) && writesDescriptor.value > 0 ? writesDescriptor.value : 0;
  const keys = ['code', 'stdout', 'stderr', 'writes'];
  const descriptors = plain ? Object.getOwnPropertyDescriptors(value) : null;
  if (descriptors === null || Reflect.ownKeys(descriptors).length !== keys.length || keys.some((key) =>
    !descriptors[key]?.enumerable || !Object.hasOwn(descriptors[key], 'value'))) {
    fail('SERVICE_IO_FAILED', writes);
  }
  const result = Object.fromEntries(keys.map((key) => [key, descriptors[key].value]));
  if (result.code !== 0 || result.writes !== 0 ||
      typeof result.stdout !== 'string' || typeof result.stderr !== 'string' ||
      result.stderr !== '' || Buffer.byteLength(result.stdout, 'utf8') > MAX_OUTPUT_BYTES) {
    fail('SERVICE_IO_FAILED', writes);
  }
  const lines = result.stdout.endsWith('\n')
    ? result.stdout.slice(0, -1).split('\n') : result.stdout.split('\n');
  const manager = {};
  for (const line of lines) {
    const separator = line.indexOf('=');
    const key = separator > 0 ? line.slice(0, separator) : '';
    if (!PROPERTIES.includes(key) || Object.hasOwn(manager, key)) fail('SERVICE_IO_FAILED');
    manager[key] = line.slice(separator + 1);
  }
  if (PROPERTIES.some((key) => !Object.hasOwn(manager, key))) fail('SERVICE_IO_FAILED');
  if (manager.LoadState !== 'not-found' || manager.ActiveState !== 'inactive' ||
      manager.SubState !== 'dead' || manager.MainPID !== '0') fail('SERVICE_PENDING');
  return Object.freeze(manager);
}
