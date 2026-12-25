// Private one-shot authorization for a reviewed Linux successor management copy.
// The staged copy pins both a protected canonical delegation file and its
// independently supplied digest. Authority is spent only from consume(), which
// the successor adapter calls after its fixed invocation and request checks.
import { constants, closeSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, readSync, realpathSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { posix as posixPath } from 'node:path';
import { types } from 'node:util';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { serviceKeyForTarget, validateServiceLifecycleRequest } from '@gjc-remote/shared/service-lifecycle-envelope';

const LIMITS = Object.freeze({ maxBytes: 256 * 1024, maxDepth: 32, maxNodes: 100_000 });
const HASH = /^[0-9a-f]{64}$/;
const MACHINE = /^[0-9a-f]{32}$/;
const BOOT = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const NONCE = /^[0-9a-f]{32}$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const RECORD_KEYS = Object.freeze(['schemaVersion', 'kind', 'operation', 'request', 'anchorFingerprint', 'bootId',
  'machineId', 'transactionId', 'transactionNonce', 'managementCopySha256', 'stopPoint']);
const FIXED_SERVICE_KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const CONSUMER_STATES = new WeakMap();
const AUTHORITY_STATES = new WeakMap();

// managementCopySha256 pins the pristine reviewed source tree, including its
// null slot. The prepared copy's final digest is reported separately because
// embedding that final digest in the delegation would make it self-referential.

function refuse() {
  throw Object.assign(new Error('Linux successor delegation refused'), {
    code: 'SERVICE_ACCESS_DENIED', writes: 0, ambiguous: false,
  });
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exactData(value, keys) {
  if (!plain(value) || Reflect.ownKeys(value).length !== keys.length) return null;
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function freezeTree(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  if (types.isProxy(value)) refuse();
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) refuse();
    freezeTree(descriptor.value, seen);
  }
  return Object.freeze(value);
}

function snapshotJson(value, depth = 0, nodes = { count: 0, bytes: 0 }, active = new WeakSet()) {
  if (++nodes.count > LIMITS.maxNodes || depth > LIMITS.maxDepth) refuse();
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    nodes.bytes += Buffer.byteLength(value, 'utf8');
    if (nodes.bytes > LIMITS.maxBytes) refuse();
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) refuse();
    return value;
  }
  if (value === null || typeof value !== 'object' || types.isProxy(value) || active.has(value)) refuse();
  active.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) refuse();
      const result = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
        result.push(snapshotJson(descriptor.value, depth + 1, nodes, active));
      }
      return result;
    }
    if (!plain(value)) refuse();
    const result = {};
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') refuse();
      nodes.bytes += Buffer.byteLength(key, 'utf8');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (nodes.bytes > LIMITS.maxBytes || !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) refuse();
      Object.defineProperty(result, key, { value: snapshotJson(descriptor.value, depth + 1, nodes, active),
        enumerable: true, writable: true, configurable: true });
    }
    return result;
  } finally {
    active.delete(value);
  }
}

function ownedBytes(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value)) refuse();
  const typed = Object.getPrototypeOf(Uint8Array.prototype);
  const bufferOf = Object.getOwnPropertyDescriptor(typed, 'buffer').get;
  const lengthOf = Object.getOwnPropertyDescriptor(typed, 'byteLength').get;
  let length;
  try {
    if (types.isSharedArrayBuffer(bufferOf.call(value))) refuse();
    length = lengthOf.call(value);
  } catch {
    refuse();
  }
  if (!Number.isSafeInteger(length) || length < 2 || length > LIMITS.maxBytes) refuse();
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

function validPath(value) {
  return typeof value === 'string' && posixPath.isAbsolute(value) && posixPath.resolve(value) === value && !value.includes('\0') &&
    !/[\x00-\x1f\x7f]/.test(value);
}

function validateDelegation(value) {
  const fields = exactData(value, RECORD_KEYS);
  if (fields === null || fields.schemaVersion !== 1 || fields.kind !== 'linux-successor-management-delegation-v1' ||
      !['update', 'rollback', 'uninstall', 'recover'].includes(fields.operation) || typeof fields.anchorFingerprint !== 'string' ||
      !HASH.test(fields.anchorFingerprint) || typeof fields.bootId !== 'string' || !BOOT.test(fields.bootId) ||
      typeof fields.machineId !== 'string' || !MACHINE.test(fields.machineId) ||
      typeof fields.transactionId !== 'string' || !SAFE_ID.test(fields.transactionId) ||
      typeof fields.transactionNonce !== 'string' || !NONCE.test(fields.transactionNonce) ||
      typeof fields.managementCopySha256 !== 'string' || !HASH.test(fields.managementCopySha256)) refuse();

  let request;
  try {
    request = snapshotJson(fields.request);
    validateServiceLifecycleRequest(fields.operation, request, { platform: 'linux', architecture: 'x64' });
  } catch {
    refuse();
  }
  if (request.target.component !== 'daemon' || serviceKeyForTarget(request.target) !== FIXED_SERVICE_KEY) refuse();
  if (fields.operation === 'update') {
    const root = '/opt/gjc-successor/sources/2';
    const manifest = `${root}/gjc-remote-service-linux-x64.manifest.json`;
    if (!['R1', 'R2'].includes(fields.stopPoint) || request.source.kind !== 'offline' ||
        request.source.applicationManifestPath !== manifest || request.source.applicationSignaturePath !== `${manifest}.sig` ||
        request.source.applicationArchivePath !== `${root}/gjc-remote-service-0.4.0-rc.16-linux-x64.tar.gz`) refuse();
  } else if (fields.stopPoint !== 'none' || request.acceptServiceDisruption !== true ||
      (fields.operation === 'recover' && request.expected.transactionId !== fields.transactionId)) {
    refuse();
  }

  const requestBytes = canonicalJsonBytes(request, LIMITS);
  const requestSha256 = createHash('sha256').update(requestBytes).digest('hex');
  return Object.freeze({ ...fields, request, requestSha256 });
}

/** Validate exact canonical delegation bytes against pins external to that file. */
export function validateLinuxSuccessorDelegationBytesInternal(input) {
  const fields = exactData(input, ['bytes', 'delegationSha256', 'managementCopySha256', 'machineId', 'bootId']);
  if (fields === null || typeof fields.delegationSha256 !== 'string' || !HASH.test(fields.delegationSha256) ||
      typeof fields.managementCopySha256 !== 'string' || !HASH.test(fields.managementCopySha256) ||
      typeof fields.machineId !== 'string' || !MACHINE.test(fields.machineId) ||
      typeof fields.bootId !== 'string' || !BOOT.test(fields.bootId)) refuse();
  const bytes = ownedBytes(fields.bytes);
  if (createHash('sha256').update(bytes).digest('hex') !== fields.delegationSha256) refuse();
  let parsed;
  try {
    parsed = parseCanonicalJsonBytes(bytes, LIMITS);
    if (!canonicalJsonBytes(parsed, LIMITS).equals(bytes)) refuse();
  } catch {
    refuse();
  }
  const delegation = validateDelegation(parsed);
  if (delegation.managementCopySha256 !== fields.managementCopySha256 ||
      delegation.machineId !== fields.machineId || delegation.bootId !== fields.bootId) refuse();
  return freezeTree({ ...delegation, delegationSha256: fields.delegationSha256 });
}

function sameStat(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.uid === right.uid && left.gid === right.gid &&
    left.nlink === right.nlink && left.mode === right.mode && left.size === right.size &&
    left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

function protectedFileBytes(path) {
  if (!validPath(path) || realpath(path) !== path) refuse();
  const named = lstatSync(path, { bigint: true });
  const permissions = named.mode & 0o7777n;
  if (!named.isFile() || named.uid !== 0n || named.nlink !== 1n ||
      ![0o400n, 0o600n].includes(permissions) || named.size < 2n || named.size > BigInt(LIMITS.maxBytes)) refuse();
  const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const descriptor = openSync(path, flags);
  try {
    const opened = fstatSync(descriptor, { bigint: true });
    if (!opened.isFile() || !sameStat(named, opened)) refuse();
    const bytes = Buffer.alloc(Number(opened.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count <= 0) refuse();
      offset += count;
    }
    const probe = Buffer.alloc(1);
    if (readSync(descriptor, probe, 0, 1, offset) !== 0 || !sameStat(opened, fstatSync(descriptor, { bigint: true })) ||
        !sameStat(opened, lstatSync(path, { bigint: true }))) refuse();
    return bytes;
  } finally {
    closeSync(descriptor);
  }
}

/** Read one root-owned, single-link, canonical-input file without following a link. */
export function readLinuxSuccessorProtectedFileInternal(path) {
  return protectedFileBytes(path);
}

function realpath(path) {
  // `realpathSync` is loaded separately to keep all file identity checks explicit.
  return realpathSync(path);
}

function currentIdentity() {
  const machine = readFileSync('/etc/machine-id', 'ascii');
  const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'ascii');
  if (!/^[0-9a-f]{32}\n?$/.test(machine) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n?$/.test(boot)) refuse();
  return Object.freeze({ machineId: machine.trim(), bootId: boot.trim() });
}

function currentProcessAdmitted() {
  try {
    return process.platform === 'linux' && process.arch === 'x64' && process.getuid() === 0 &&
      process.geteuid() === 0 && process.getgid() === 0 && process.getegid() === 0 &&
      process.getgroups().every((gid) => gid === 0);
  } catch {
    return false;
  }
}

function ioFailure() {
  return Object.assign(new Error('Linux successor delegation persistence failed'), {
    code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true,
  });
}

function consumptionDirectory(path) {
  if (!validPath(path) || realpath(path) !== path) refuse();
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory() || stat.uid !== 0n || (stat.mode & 0o7777n) !== 0o700n) refuse();
  return stat;
}

function markerBytes(delegationSha256, requestSha256) {
  return canonicalJsonBytes({ schemaVersion: 1, kind: 'linux-successor-delegation-consumed-v1',
    delegationSha256, requestSha256 }, LIMITS);
}

function markerExists(markerPath, expectedBytes) {
  let named;
  try { named = lstatSync(markerPath, { bigint: true }); }
  catch (error) {
    if (error?.code === 'ENOENT') return false;
    refuse();
  }
  if (!named.isFile() || named.uid !== 0n || named.nlink !== 1n || (named.mode & 0o7777n) !== 0o600n ||
      named.size !== BigInt(expectedBytes.length)) refuse();
  const bytes = protectedFileBytes(markerPath);
  if (!bytes.equals(expectedBytes)) refuse();
  return true;
}

function persistConsumption(directory, delegationSha256, requestSha256) {
  const expected = markerBytes(delegationSha256, requestSha256);
  const path = `${directory}/${delegationSha256}.consumed.json`;
  consumptionDirectory(directory);
  if (markerExists(path, expected)) return false;
  let descriptor;
  try {
    descriptor = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch (error) {
    if (error?.code === 'EEXIST' && markerExists(path, expected)) return false;
    refuse();
  }
  try {
    let offset = 0;
    while (offset < expected.length) {
      const count = writeSync(descriptor, expected, offset, expected.length - offset, offset);
      if (count <= 0) refuse();
      offset += count;
    }
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  const directoryDescriptor = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    fsyncSync(directoryDescriptor);
  } finally {
    closeSync(directoryDescriptor);
  }
  return true;
}

/** Build the inert consumer embedded in a reviewed management copy. */
export function createLinuxSuccessorDelegationConsumerInternal(input) {
  const fields = exactData(input, ['delegationPath', 'consumptionDirectory', 'delegationSha256', 'delegation']);
  if (fields === null || !validPath(fields.delegationPath) || !validPath(fields.consumptionDirectory) ||
      typeof fields.delegationSha256 !== 'string' || !HASH.test(fields.delegationSha256)) {
    throw new TypeError('invalid Linux successor delegation configuration');
  }
  const delegation = validateDelegation(fields.delegation);
  const canonical = canonicalJsonBytes(Object.fromEntries(RECORD_KEYS.map((key) => [key, delegation[key]])), LIMITS);
  if (createHash('sha256').update(canonical).digest('hex') !== fields.delegationSha256) {
    throw new TypeError('invalid Linux successor delegation pin');
  }
  const pinned = freezeTree(parseCanonicalJsonBytes(canonical, LIMITS));
  const requestSha256 = delegation.requestSha256;
  const binding = Object.freeze({ operation: delegation.operation, requestSha256 });
  let attempted = false;
  const consumer = Object.freeze({
    binding,
    consume: Object.freeze(function consumeOnce() {
      if (arguments.length !== 0 || attempted) return null;
      attempted = true;
      if (!currentProcessAdmitted()) return null;
      let identity, checked;
      try {
        identity = currentIdentity();
        if (identity.machineId !== pinned.machineId || identity.bootId !== pinned.bootId) return null;
        const bytes = protectedFileBytes(fields.delegationPath);
        checked = validateLinuxSuccessorDelegationBytesInternal({ bytes,
          delegationSha256: fields.delegationSha256, managementCopySha256: pinned.managementCopySha256,
          machineId: identity.machineId, bootId: identity.bootId });
        if (!canonicalJsonBytes(Object.fromEntries(RECORD_KEYS.map((key) => [key, checked[key]])), LIMITS).equals(canonical)) return null;
      } catch {
        return null;
      }
      let spent;
      try {
        spent = persistConsumption(fields.consumptionDirectory, fields.delegationSha256, requestSha256);
      } catch {
        throw ioFailure();
      }
      if (!spent) return null;
      const authority = freezeTree({ kind: 'linux-successor-delegation-authority-v1', operation: pinned.operation,
        request: pinned.request, requestSha256, delegationSha256: fields.delegationSha256,
        anchorFingerprint: pinned.anchorFingerprint, bootId: pinned.bootId, machineId: pinned.machineId,
        transactionId: pinned.transactionId, transactionNonce: pinned.transactionNonce,
        managementCopySha256: pinned.managementCopySha256, stopPoint: pinned.stopPoint });
      AUTHORITY_STATES.set(authority, { consumer, delegation: pinned });
      return authority;
    }),
  });
  CONSUMER_STATES.set(consumer, { delegation: pinned, delegationSha256: fields.delegationSha256, requestSha256 });
  return consumer;
}

/** Check the opaque authority received from the one-shot consumer against one request. */
export function inspectLinuxSuccessorDelegationAuthorityInternal(input) {
  const fields = exactData(input, ['consumer', 'request', 'authority']);
  const state = fields === null ? null : CONSUMER_STATES.get(fields.consumer);
  if (state === undefined || state === null || fields.authority === null ||
      AUTHORITY_STATES.get(fields.authority)?.consumer !== fields.consumer) refuse();
  let request;
  let requestBytes;
  try {
    request = snapshotJson(fields.request);
    validateServiceLifecycleRequest(state.delegation.operation, request, { platform: 'linux', architecture: 'x64' });
    requestBytes = canonicalJsonBytes(request, LIMITS);
  } catch {
    refuse();
  }
  if (createHash('sha256').update(requestBytes).digest('hex') !== state.requestSha256 ||
      !canonicalJsonBytes(request, LIMITS).equals(canonicalJsonBytes(state.delegation.request, LIMITS))) refuse();
  return Object.freeze({ authorityFingerprint: state.delegationSha256, delegationSha256: state.delegationSha256,
    requestSha256: state.requestSha256, acceptServiceDisruption: request.acceptServiceDisruption === true,
    stopPoint: state.delegation.stopPoint,
    operation: state.delegation.operation, transactionId: state.delegation.transactionId,
    transactionNonce: state.delegation.transactionNonce, anchorFingerprint: state.delegation.anchorFingerprint,
    bootId: state.delegation.bootId, machineId: state.delegation.machineId,
    managementCopySha256: state.delegation.managementCopySha256 });
}
