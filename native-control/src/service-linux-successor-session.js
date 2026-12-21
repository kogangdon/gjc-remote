// Private Linux x64 successor CONTROL session. Isolated qualification only; no
// authority is inferred from holding it. It addresses exactly the CONTROL files
// of the one successor service key through the restricted successor native
// surface, holds the artifact, shared-template and service-key locks until
// close(), and never creates a root or a lock, repairs a head, retries a native
// call or calls an export outside successorNativeContract.capabilities.
import { createHash } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { isDeepStrictEqual, types } from 'node:util';
import { isHex64, parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { validateServiceStoreRegistration } from '@gjc-remote/shared/service-lifecycle-envelope';
import { successorNativeContract } from './service-successor-native-provenance.js';
import { inspectLinuxSuccessorPublication } from './service-linux-successor-publication.js';

export const LINUX_SUCCESSOR_SESSION_REFUSED = 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED';

const KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const RECORD_BYTES = 16 * 1024 * 1024;
const LIST_LIMIT = 1000;
const DIRECTORY = 'service-control-directory';
const FILE = 'service-control-file';
const ENTRY = /^entry-([0-9]{16})\.json$/;
const FLOOR_HISTORY = new RegExp(`^application-linux-x64-r[0-9]{16}-(bootstrap|(reserve|commit|abandon)-[0-9a-f]{64}-${KEY})$`);
const FLOOR_FILES = Object.freeze(['intent.json', 'state.json']);
const NAMESPACES = Object.freeze(['transaction', 'manifest', 'reference', 'tombstone', 'floor', 'manual', 'locks']);
const ROLE_KEYS = ['management', 'bot', 'recovery', 'daemon', 'system'];
const ORIGIN_KEYS = ['bindingFingerprint', 'rootWitness', 'history', 'registration', 'registrationSha256', 'incarnation', 'incarnationSha256'];
const IDENTITY_KEYS = ['profile', 'kind', 'device', 'inode', 'mode', 'owner', 'securitySha256'];
const FACT_KEYS = ['kind', 'device', 'inode', 'size', 'sha256', 'mode', 'owner', 'securitySha256'];
const PUBLICATION_USED = Object.freeze(['open_service_external_root', 'read_service_external_object',
  'read_file_facts_no_follow', 'verify_exact_service_acl']);
const LOCK_ORDER = Object.freeze([['artifact', null, 'artifact'], ['shared-template', null, 'sharedTemplate'], ['service-key', KEY, 'serviceKey']]);
const NATIVE_USED = Object.freeze(['open_successor_control', 'acquire_successor_lock', 'close_service_handle',
  'open_service_directory', 'read_service_file', 'list_service_directory', 'publish_service_file_atomic',
  'remove_service_object_exact']);
const SYSTEMD_USED = Object.freeze(['open_linux_service_scope', 'read_linux_service_object', 'publish_linux_service_object',
  'remove_linux_service_object', 'read_linux_service_cgroup']);
const RECEIPT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const RECEIPT_NONCE = /^[0-9a-f]{32}$/;
const PUBLICATION_BINDING_KEYS = Object.freeze(['schemaVersion', 'kind', 'artifactKind', 'rootKind', 'artifactFingerprint',
  'manifestFingerprint', 'treeFingerprint', 'directoryIdentity', 'directoryIdentityFingerprint', 'bindingFingerprint']);
const PACKAGE_PUBLICATION_BINDING_KEYS = Object.freeze([...PUBLICATION_BINDING_KEYS,
  'evidenceProfile', 'layoutSha256', 'settlementFingerprint']);
const sessionStates = new WeakMap();
const publicationReceipts = new WeakMap();
if (!NATIVE_USED.every((name) => successorNativeContract.capabilities.includes(name))) {
  throw new Error('successor session uses an export outside the native contract');
}
if (!PUBLICATION_USED.every((name) => successorNativeContract.capabilities.includes(name))) {
  throw new Error('successor publication inspection uses an export outside the native contract');
}
if (!SYSTEMD_USED.every((name) => successorNativeContract.capabilities.includes(name))) {
  throw new Error('successor session uses an export outside the native contract');
}

// expect: 'any' accepts null or a file operand, 'file' requires one, 'null' requires create-only.
const RECORDS = Object.freeze({
  'manifest:current': { ns: 'manifest', bound: true, file: 'current.json', expect: 'any', removable: true },
  'manifest:previous': { ns: 'manifest', bound: true, file: 'previous.json', expect: 'any', removable: true },
  'resource:current': { ns: 'manifest', bound: true, file: 'current-resource.json', expect: 'any', removable: true },
  'resource:previous': { ns: 'manifest', bound: true, file: 'previous-resource.json', expect: 'any', removable: true },
  startup: { ns: 'manifest', bound: true, file: 'startup.json', expect: 'any', removable: true },
  references: { ns: 'reference', bound: false, file: `${KEY}.json`, expect: 'file', removable: false },
  tombstone: { ns: 'tombstone', bound: true, file: 'current.json', expect: 'null', removable: false },
  floor: { ns: 'floor', bound: false, file: 'application-linux-x64.json', expect: 'file', removable: false },
  'floor-witness': { ns: 'floor', bound: false, file: 'application-linux-x64.witness.json', expect: 'file', removable: false },
});

const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const lengthOf = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;
const ours = new WeakSet();

function refusal(message, writes, ambiguous, cause) {
  const error = new Error(message, cause === undefined ? undefined : { cause });
  error.code = LINUX_SUCCESSOR_SESSION_REFUSED;
  error.writes = writes;
  error.ambiguous = ambiguous;
  ours.add(error);
  return error;
}

function plain(value) {
  return value !== null && typeof value === 'object' && !types.isProxy(value) && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function exactData(value, keys) {
  if (!plain(value)) return false;
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && keys.every((key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    return field !== undefined && field.enumerable && Object.hasOwn(field, 'value');
  });
}

function own(value, key) {
  const field = Object.getOwnPropertyDescriptor(value, key);
  return field !== undefined && Object.hasOwn(field, 'value') ? field.value : undefined;
}

const decimal = (value) => typeof value === 'string' && /^[0-9]{1,20}$/.test(value);
const uint32 = (value) => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
const isWrites = (value) => Number.isSafeInteger(value) && value >= 0;

function copyBytes(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || types.isSharedArrayBuffer(bufferOf.call(value))) return null;
  const length = lengthOf.call(value);
  if (length === 0 || length > RECORD_BYTES) return null;
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

function identity(value) {
  if (!exactData(value, IDENTITY_KEYS) || typeof value.profile !== 'string' || value.kind !== 'linux-service-object-v1' ||
      !decimal(value.device) || !decimal(value.inode) || !uint32(value.mode) || typeof value.owner !== 'string' ||
      !isHex64(value.securitySha256)) return null;
  return Object.freeze(Object.fromEntries(IDENTITY_KEYS.map((key) => [key, value[key]])));
}

function publicationBinding(value, requirePackage = false) {
  if (!plain(value)) return null;
  const schemaVersion = own(value, 'schemaVersion');
  const keys = schemaVersion === 3 ? PACKAGE_PUBLICATION_BINDING_KEYS
    : schemaVersion === 1 && !requirePackage ? PUBLICATION_BINDING_KEYS : null;
  if (keys === null || !exactData(value, keys)) return null;
  const copy = Object.fromEntries(keys.map((key) => [key, own(value, key)]));
  copy.directoryIdentity = identity(copy.directoryIdentity);
  if (copy.directoryIdentity === null || !isHex64(copy.artifactFingerprint) || !isHex64(copy.manifestFingerprint) ||
      !isHex64(copy.treeFingerprint) || !isHex64(copy.directoryIdentityFingerprint) || !isHex64(copy.bindingFingerprint) ||
      (schemaVersion === 3 && (!isHex64(copy.layoutSha256) || !isHex64(copy.settlementFingerprint)))) return null;
  return Object.freeze(copy);
}

function frozenTree(value, seen = new WeakSet(), root = true) {
  if (value === null || typeof value !== 'object') return !root;
  if (types.isProxy(value) || !Object.isFrozen(value)) return false;
  if (seen.has(value)) return true;
  seen.add(value);
  return Reflect.ownKeys(value).every((key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    return field !== undefined && Object.hasOwn(field, 'value') && frozenTree(field.value, seen, false);
  });
}

function fileFacts(value) {
  if (!exactData(value, FACT_KEYS) || value.kind !== 'linux-file-v1' || !decimal(value.device) || !decimal(value.inode) ||
      !Number.isSafeInteger(value.size) || value.size < 0 || value.size > RECORD_BYTES || !isHex64(value.sha256) ||
      !uint32(value.mode) || typeof value.owner !== 'string' || !isHex64(value.securitySha256)) return null;
  return Object.freeze(Object.fromEntries(FACT_KEYS.map((key) => [key, value[key]])));
}

const sameFacts = (left, right) => FACT_KEYS.every((key) => left[key] === right[key]);

function consistent(bytes, facts) {
  return facts.size === bytes.length && facts.sha256 === createHash('sha256').update(bytes).digest('hex');
}

function entryName(sequence) {
  return `entry-${String(sequence).padStart(16, '0')}.json`;
}

function sequenceOf(bytes) {
  let value;
  try { value = parseStrictJsonBytes(bytes); } catch { return null; }
  if (value === null || typeof value !== 'object' || Array.isArray(value) || !Object.hasOwn(value, 'sequence')) return null;
  return Number.isSafeInteger(value.sequence) && value.sequence > 0 ? value.sequence : null;
}

function validateOpen(input) {
  const refuse = (message) => { throw refusal(message, 0, false); };
  if (!exactData(input, ['native', 'roles', 'origin', 'locks'])) refuse('session input');
  const { native, roles, origin, locks } = input;
  if (native === null || typeof native !== 'object' || types.isProxy(native)) refuse('native surface');
  const fns = new Map();
  for (const name of NATIVE_USED) {
    const fn = native[name];
    if (typeof fn !== 'function' || types.isProxy(fn)) refuse(`native ${name}`);
    fns.set(name, fn);
  }
  for (const name of SYSTEMD_USED) {
    if (!Object.hasOwn(native, name)) continue;
    const fn = native[name];
    if (typeof fn !== 'function' || types.isProxy(fn)) refuse(`native ${name}`);
    fns.set(name, fn);
  }
  const publicationNames = PUBLICATION_USED.filter((name) => Object.hasOwn(native, name));
  if (publicationNames.length !== 0 && publicationNames.length !== PUBLICATION_USED.length) {
    refuse('partial publication native surface');
  }
  for (const name of publicationNames) {
    const fn = native[name];
    if (typeof fn !== 'function' || types.isProxy(fn)) refuse(`native ${name}`);
    fns.set(name, fn);
  }
  if (!exactData(roles, ROLE_KEYS) || !ROLE_KEYS.every((key) => uint32(roles[key]))) refuse('roles');
  const roleDescriptors = Object.freeze(Object.fromEntries(ROLE_KEYS.map((key) => [key, Object.freeze({
    kind: 'uid', value: `uid:${roles[key]}`,
  })])));
  if (!exactData(origin, ORIGIN_KEYS) || !isHex64(origin.bindingFingerprint) || !isHex64(origin.registrationSha256) ||
      !isHex64(origin.incarnationSha256)) refuse('origin');
  const originCopy = { bindingFingerprint: origin.bindingFingerprint };
  for (const key of ['rootWitness', 'history', 'registration']) {
    if ((originCopy[key] = identity(origin[key])) === null) refuse(`origin ${key}`);
  }
  originCopy.registrationSha256 = origin.registrationSha256;
  if ((originCopy.incarnation = identity(origin.incarnation)) === null) refuse('origin incarnation');
  originCopy.incarnationSha256 = origin.incarnationSha256;
  if (!exactData(locks, ['artifact', 'shared-template', 'service-key'])) refuse('locks');
  const lockCopy = {};
  for (const [scope] of LOCK_ORDER) {
    const pair = locks[scope];
    if (!exactData(pair, ['lock', 'witness'])) refuse(`lock ${scope}`);
    const lock = identity(pair.lock);
    const witness = identity(pair.witness);
    if (lock === null || witness === null) refuse(`lock ${scope}`);
    lockCopy[scope] = { lock, witness };
  }
  return {
    native, fns,
    systemdAvailable: SYSTEMD_USED.every((name) => fns.has(name)),
    publicationAvailable: publicationNames.length === PUBLICATION_USED.length,
    roles: roleDescriptors,
    origin: originCopy, locks: lockCopy,
  };
}

export function openLinuxSuccessorSession(input) {
  const { native, fns, roles, origin, locks, systemdAvailable, publicationAvailable } = validateOpen(input);
  const publicationNative = publicationAvailable ? Object.freeze({
    close_service_handle: (...args) => Reflect.apply(fns.get('close_service_handle'), native, args),
    open_service_external_root: (...args) => Reflect.apply(fns.get('open_service_external_root'), native, args),
    read_service_external_object: (...args) => Reflect.apply(fns.get('read_service_external_object'), native, args),
    read_file_facts_no_follow: (...args) => Reflect.apply(fns.get('read_file_facts_no_follow'), native, args),
    verify_exact_service_acl: (...args) => Reflect.apply(fns.get('verify_exact_service_acl'), native, args),
  }) : null;
  const receiptOwner = Object.freeze({});
  let phase = 'open';
  let total = 0;
  let managerOutcomeUncertain = false;
  let call = { writes: 0 };
  let activeLease;
  const leaseContext = new AsyncLocalStorage();
  const stack = [];
  const floorNames = new Set();
  const namespaces = new Map();
  const handles = {};
  let control;
  let rootBinding;
  let journal = null;

  function fail(message, ambiguous = false, cause) {
    if (ambiguous && phase === 'open') phase = 'unusable';
    throw refusal(message, call.writes, ambiguous, cause);
  }
  const need = (condition, message) => { if (!condition) fail(message); };
  const check = (condition, message) => { if (!condition) fail(message, true); };
  const addWrites = (writes) => { call.writes += writes; total += writes; };

  function invoke(name, ...args) {
    try {
      return Reflect.apply(fns.get(name), native, args);
    } catch (error) {
      let writes = 0;
      let ambiguous = true;
      try {
        if (error !== null && typeof error === 'object') {
          if (isWrites(error.writes)) writes = error.writes;
          ambiguous = error.ambiguous !== false || error.code === 'SERVICE_MANUAL_CLEANUP';
        }
      } catch { /* an unreadable native error is ambiguous */ }
      addWrites(writes);
      if (ambiguous && phase === 'open') phase = 'unusable';
      throw refusal(`${name} refused`, call.writes, ambiguous, error);
    }
  }

  const track = (handle) => { stack.push(handle); return handle; };
  const isHandle = (value) => value !== null && typeof value === 'object';
  // A handle the native layer returned must be closed even when the rest of its result is malformed.
  function adopt(result) {
    const handle = plain(result) ? own(result, 'handle') : undefined;
    if (isHandle(handle) && !types.isProxy(handle)) stack.push(handle);
    return handle;
  }

  // Closes every handle above `mark`, last opened first, each exactly once.
  function closeTo(mark) {
    let failed = false;
    while (stack.length > mark) {
      try {
        if (invoke('close_service_handle', stack.pop()) !== undefined) failed = true;
      } catch { failed = true; }
    }
    return failed;
  }

  function scoped(fn) {
    const mark = stack.length;
    let value;
    let failure;
    let failed = false;
    try { value = fn(); } catch (error) { failed = true; failure = error; }
    if (phase === 'open' && closeTo(mark)) {
      phase = 'unusable';
      throw refusal('handle close failed', call.writes, true, failure);
    }
    if (failed) throw failure;
    return value;
  }

  function op(fn) {
    if (phase !== 'open') throw refusal(phase === 'closed' ? 'session closed' : 'session unusable', 0, phase === 'unusable');
    if (leaseContext.getStore() !== activeLease) {
      throw refusal('session lease is active', 0, false);
    }
    call = { writes: 0 };
    try {
      return scoped(fn);
    } catch (error) {
      if (ours.has(error)) throw error;
      phase = 'unusable';
      throw refusal('unexpected session failure', call.writes, true, error);
    }
  }

  function requireLease() {
    if (phase !== 'open') throw refusal(phase === 'closed' ? 'session closed' : 'session unusable', 0, phase === 'unusable');
    if (!activeLease || leaseContext.getStore() !== activeLease) {
      throw refusal('session operation requires the active lease', 0, false);
    }
  }

  async function inspectPublication(input) {
    requireLease();
    if (publicationNative === null) throw refusal('publication native surface is unavailable', 0, false);
    const keys = ['originalCandidate', 'originalBinding', 'candidate', 'binding', 'originalListingFingerprint', 'transactionId', 'transactionNonce',
      'preparedFingerprint', 'reserveObservedFingerprint', 'publicationObservedFingerprint'];
    if (input !== null && typeof input === 'object' && !types.isProxy(input) && Object.hasOwn(input, 'signal')) keys.push('signal');
    if (!exactData(input, keys)) throw refusal('publication receipt input', 0, false);
    const {
      originalCandidate, originalBinding: originalBindingInput, candidate: publishedCandidate, binding: publishedBindingInput,
      originalListingFingerprint, transactionId, transactionNonce,
      preparedFingerprint, reserveObservedFingerprint, publicationObservedFingerprint, signal,
    } = input;
    const originalBinding = publicationBinding(originalBindingInput, true);
    const binding = publicationBinding(publishedBindingInput);
    if (typeof transactionId !== 'string' || !RECEIPT_ID.test(transactionId) ||
        typeof transactionNonce !== 'string' || !RECEIPT_NONCE.test(transactionNonce) ||
        !isHex64(preparedFingerprint) || !isHex64(reserveObservedFingerprint) ||
        !isHex64(publicationObservedFingerprint) ||
        (originalListingFingerprint !== null && !isHex64(originalListingFingerprint)) ||
        originalBinding === null || binding === null || !frozenTree(originalCandidate) || !frozenTree(publishedCandidate)) {
      throw refusal('publication receipt binding', 0, false);
    }
    const lease = activeLease;
    const originalResult = await inspectLinuxSuccessorPublication({
      native: publicationNative, roles, candidate: originalCandidate, binding: originalBinding, originalListingFingerprint,
      ...(signal === undefined ? {} : { signal }),
    });
    requireLease();
    const observedKeys = ['artifactFingerprint', 'bindingFingerprint', 'manifestFingerprint',
      'treeFingerprint', 'originalListingFingerprint', 'baselineListingFingerprint', 'listingFingerprint',
      'rootIdentity', 'entryCount', 'baseline', 'writes'];
    const validObservation = (result, expectedBinding, expectedListingFingerprint) => exactData(result, observedKeys) &&
      result.writes === 0 && result.originalListingFingerprint === expectedListingFingerprint &&
      result.baselineListingFingerprint === result.listingFingerprint &&
      (expectedListingFingerprint === null || result.baselineListingFingerprint === expectedListingFingerprint) &&
      result.artifactFingerprint === expectedBinding.artifactFingerprint &&
      result.bindingFingerprint === expectedBinding.bindingFingerprint &&
      result.manifestFingerprint === expectedBinding.manifestFingerprint && result.treeFingerprint === expectedBinding.treeFingerprint &&
      isHex64(result.baselineListingFingerprint) && isHex64(result.listingFingerprint) &&
      Number.isSafeInteger(result.entryCount) && result.entryCount >= 1 &&
      (result.baseline === 'first-scan' || result.baseline === 'retained');
    if (activeLease !== lease || !validObservation(originalResult, originalBinding, originalListingFingerprint)) {
      throw refusal('publication receipt observation', 0, false);
    }
    const result = await inspectLinuxSuccessorPublication({
      native: publicationNative, roles, candidate: publishedCandidate, binding, originalListingFingerprint: null,
      ...(signal === undefined ? {} : { signal }),
    });
    requireLease();
    if (activeLease !== lease || !validObservation(result, binding, null)) {
      throw refusal('publication receipt observation', 0, false);
    }
    const receipt = Object.freeze(Object.create(null));
    publicationReceipts.set(receipt, {
      owner: receiptOwner,
      lease,
      consumed: false,
      fields: Object.freeze({
        transactionId,
        transactionNonce,
        originalArtifactFingerprint: originalResult.artifactFingerprint,
        originalBindingFingerprint: originalResult.bindingFingerprint,
        originalManifestFingerprint: originalResult.manifestFingerprint,
        originalTreeFingerprint: originalResult.treeFingerprint,
        preparedFingerprint,
        reserveObservedFingerprint,
        publicationObservedFingerprint,
        artifactFingerprint: result.artifactFingerprint,
        bindingFingerprint: result.bindingFingerprint,
        manifestFingerprint: result.manifestFingerprint,
        treeFingerprint: result.treeFingerprint,
        originalListingFingerprint: originalResult.originalListingFingerprint,
        originalBaselineListingFingerprint: originalResult.baselineListingFingerprint,
        originalListingFingerprintAfter: originalResult.listingFingerprint,
        baselineListingFingerprint: result.baselineListingFingerprint,
        listingFingerprint: result.listingFingerprint,
      }),
    });
    return receipt;
  }

  function consumePublicationReceipt(receipt, expected) {
    requireLease();
    const record = publicationReceipts.get(receipt);
    if (record === undefined || record.owner !== receiptOwner || record.lease !== activeLease || record.consumed) {
      throw refusal('publication receipt is absent, spent, or belongs to another lease', 0, false);
    }
    record.consumed = true;
    const keys = ['transactionId', 'transactionNonce', 'originalBindingFingerprint', 'preparedFingerprint', 'reserveObservedFingerprint',
      'publicationObservedFingerprint', 'artifactFingerprint', 'bindingFingerprint', 'manifestFingerprint', 'treeFingerprint'];
    if (!exactData(expected, keys) || !keys.every((key) => expected[key] === record.fields[key])) {
      throw refusal('publication receipt binding mismatch', 0, false);
    }
    return true;
  }

  function leasedInvoke(name, ...args) {
    call = { writes: 0 };
    requireLease();
    let result;
    try {
      result = Reflect.apply(fns.get(name), native, args);
    } catch (error) {
      let writes = 0;
      let ambiguous = false;
      try {
        if (error !== null && typeof error === 'object') {
          if (isWrites(error.writes)) writes = error.writes;
          ambiguous = error.ambiguous === true;
        }
      } catch { ambiguous = true; }
      addWrites(writes);
      if (ambiguous && phase === 'open') phase = 'unusable';
      throw refusal(`${name} refused`, call.writes, ambiguous, error);
    }
    const writes = plain(result) ? own(result, 'writes') : undefined;
    if (isWrites(writes)) addWrites(writes);
    return result;
  }

  function systemdOpenScope(key, access) {
    requireLease();
    need(systemdAvailable, 'systemd native surface');
    need((key === null || key === KEY) && (access === 'read-existing' || access === 'mutate'), 'systemd scope');
    const result = leasedInvoke('open_linux_service_scope', roles, key, access);
    // Register a native handle before checking any other part of the result.
    adopt(result);
    return result;
  }

  function systemdAssertNativeGate() {
    return op(() => {
      const result = systemdOpenScope(null, 'read-existing');
      check(exactData(result, ['handle', 'parentIdentity', 'writes']) && isHandle(result.handle) &&
        plain(result.parentIdentity) && isWrites(result.writes) && result.writes === 0, 'systemd native gate result');
    });
  }

  function systemdManagerCommandAllowed() {
    requireLease();
    return !managerOutcomeUncertain;
  }

  function systemdMarkManagerOutcomeUncertain() {
    requireLease();
    managerOutcomeUncertain = true;
  }

  function systemdReadObject(scope, objectKind) {
    return leasedInvoke('read_linux_service_object', scope, objectKind);
  }

  function systemdPublishObject(scope, objectKind, bytes, expected) {
    return leasedInvoke('publish_linux_service_object', scope, objectKind, bytes, expected, handles.serviceKey);
  }

  function systemdRemoveObject(scope, objectKind, expected) {
    return leasedInvoke('remove_linux_service_object', scope, objectKind, expected, handles.serviceKey);
  }

  function systemdReadCgroup(path) {
    requireLease();
    need(systemdAvailable, 'systemd native surface');
    return leasedInvoke('read_linux_service_cgroup', path);
  }

  async function withLease(callback) {
    if (typeof callback !== 'function' || types.isProxy(callback)) throw refusal('lease callback', 0, false);
    if (phase !== 'open') throw refusal(phase === 'closed' ? 'session closed' : 'session unusable', 0, phase === 'unusable');
    if (activeLease || leaseContext.getStore()) throw refusal('session lease is active', 0, false);
    activeLease = Symbol('successor lease');
    try {
      return await leaseContext.run(activeLease, callback);
    } finally {
      activeLease = undefined;
    }
  }

  function openDirectory(parent, name, access, expected, lock) {
    const result = invoke('open_service_directory', parent, name, access, expected, lock);
    adopt(result);
    check(exactData(result, ['handle', 'identity', 'writes']) && isHandle(result.handle) && isWrites(result.writes) &&
      identity(result.identity) !== null, 'open_service_directory result');
    addWrites(result.writes);
    return result.handle;
  }

  function listDirectory(directory, lock) {
    const result = invoke('list_service_directory', directory, LIST_LIMIT, lock);
    check(exactData(result, ['directoryIdentity', 'entries', 'writes']) && result.writes === 0 &&
      identity(result.directoryIdentity) !== null && Array.isArray(result.entries) && !types.isProxy(result.entries),
    'list_service_directory result');
    const entries = new Map();
    for (const entry of result.entries) {
      const id = exactData(entry, ['name', 'identity']) && typeof entry.name === 'string' ? identity(entry.identity) : null;
      check(id !== null && !entries.has(entry.name), 'list_service_directory entry');
      entries.set(entry.name, id);
    }
    return entries;
  }

  function readFile(directory, name) {
    const result = invoke('read_service_file', directory, name, RECORD_BYTES);
    if (result === null) return Object.freeze({ present: false });
    check(exactData(result, ['bytes', 'facts', 'writes']) && result.writes === 0, 'read_service_file result');
    const bytes = copyBytes(result.bytes);
    const facts = fileFacts(result.facts);
    check(bytes !== null && facts !== null && consistent(bytes, facts), 'read_service_file facts');
    return Object.freeze({ present: true, bytes, facts });
  }

  function publishFile(directory, name, bytes, expected, lock) {
    const result = invoke('publish_service_file_atomic', directory, name, bytes, expected, lock);
    check(exactData(result, ['facts', 'writes']) && isWrites(result.writes), 'publish_service_file_atomic result');
    addWrites(result.writes);
    const facts = fileFacts(result.facts);
    check(facts !== null && consistent(bytes, facts), 'publish_service_file_atomic facts');
    return facts;
  }

  function operand(expected) {
    if (expected === null) return null;
    need(exactData(expected, ['bytes', 'facts']), 'expected operand');
    const bytes = copyBytes(expected.bytes);
    const facts = fileFacts(expected.facts);
    need(bytes !== null && facts !== null && consistent(bytes, facts), 'expected operand');
    return { facts, bytes };
  }

  function namespaceDirectory(name, write) {
    const id = namespaces.get(name);
    need(id !== undefined && id.profile === DIRECTORY, `${name} is not bound`);
    return openDirectory(control, name, write ? 'write-existing' : 'read-existing', id, write ? handles.artifact : null);
  }

  // A child directory is opened only with the identity its parent's listing reports.
  function childDirectory(parent, name, write, lock, listLock) {
    const id = listDirectory(parent, listLock).get(name);
    if (id === undefined) return null;
    need(id.profile === DIRECTORY, `${name} is not a directory`);
    return openDirectory(parent, name, write ? 'write-existing' : 'read-existing', id, write ? lock : null);
  }

  function recordDirectory(spec, write, create) {
    const parent = namespaceDirectory(spec.ns, write);
    if (!spec.bound) return parent;
    if (create && listDirectory(parent, handles.artifact).get(KEY) === undefined) {
      return openDirectory(parent, KEY, 'create-new', null, handles.serviceKey);
    }
    return childDirectory(parent, KEY, write, handles.serviceKey, handles.artifact);
  }

  function lockFor(spec) {
    return spec.bound ? handles.serviceKey : handles.artifact;
  }

  function recordSpec(name) {
    return typeof name === 'string' && Object.hasOwn(RECORDS, name) ? RECORDS[name] : null;
  }

  function floorHistory(write) {
    const floor = namespaceDirectory('floor', write);
    const history = childDirectory(floor, 'history', write, handles.artifact, handles.artifact);
    need(history !== null, 'floor history is absent');
    return history;
  }

  function floorEntry(name, file) {
    need(typeof name === 'string' && floorNames.has(name), 'floor history name was not issued in this session');
    need(file === undefined || FLOOR_FILES.includes(file), 'floor history file');
  }

  function openFloorEntry(name, write) {
    const history = floorHistory(write);
    const id = listDirectory(history, handles.artifact).get(name);
    need(id !== undefined && id.profile === DIRECTORY, 'floor history entry is absent');
    return openDirectory(history, name, write ? 'write-existing' : 'read-existing', id, write ? handles.artifact : null);
  }

  function drain() {
    let failed = false;
    try { failed = closeTo(0); } catch { failed = true; }
    return failed;
  }

  call = { writes: 0 };
  try {
    const opened = invoke('open_successor_control', roles, origin);
    adopt(opened);
    check(exactData(opened, ['handle', 'rootBinding', 'writes']) && isHandle(opened.handle) && isWrites(opened.writes),
      'open_successor_control result');
    addWrites(opened.writes);
    control = opened.handle;
    const binding = opened.rootBinding;
    const directories = plain(binding) ? own(binding, 'directoryIdentities') : undefined;
    check(plain(directories) && own(binding, 'bindingFingerprint') === origin.bindingFingerprint, 'root binding');
    for (const name of NAMESPACES) {
      const raw = own(directories, name);
      if (raw === undefined) continue;
      const id = identity(raw);
      check(id !== null, `root binding ${name}`);
      namespaces.set(name, id);
    }
    rootBinding = Object.freeze({
      bindingFingerprint: origin.bindingFingerprint,
      directoryIdentities: Object.freeze(Object.fromEntries(namespaces)),
    });
    for (const [scope, key, member] of LOCK_ORDER) {
      const acquired = invoke('acquire_successor_lock', control, scope, key, locks[scope]);
      adopt(acquired);
      check(exactData(acquired, ['handle', 'identity', 'writes']) && isHandle(acquired.handle) && isWrites(acquired.writes) &&
        identity(acquired.identity) !== null, 'acquire_successor_lock result');
      addWrites(acquired.writes);
      handles[member] = acquired.handle;
    }
  } catch (error) {
    const failed = drain();
    phase = 'closed';
    if (failed) throw refusal('open failed and handles were not released', call.writes, true, error);
    throw ours.has(error) ? error : refusal('open failed', call.writes, true, error);
  }

  function readJournal() {
    return op(() => {
      journal = null;
      const key = childDirectory(namespaceDirectory('transaction', false), KEY, false, null, handles.artifact);
      need(key !== null, 'transaction directory of the service key is absent');
      const listing = listDirectory(key, handles.serviceKey);
      let head = false;
      const names = [];
      for (const [name, id] of listing) {
        need(id.profile === FILE, `${name} is not a file`);
        if (name === 'head.json') head = true;
        else {
          need(ENTRY.test(name), `unknown journal file ${name}`);
          names.push(name);
        }
      }
      need(head, 'head is absent');
      names.sort();
      names.forEach((name, index) => need(name === entryName(index + 1), 'journal entries have a gap'));
      const current = readFile(key, 'head.json');
      check(current.present, 'head vanished');
      const sequence = sequenceOf(current.bytes);
      need(sequence !== null, 'head sequence');
      need(names.length === sequence || names.length === sequence + 1,
        names.length < sequence ? 'journal entries are missing' : 'journal has more than one entry beyond the head');
      const all = names.map((name, index) => {
        const entry = readFile(key, name);
        check(entry.present, `${name} vanished`);
        return Object.freeze({ name, sequence: index + 1, bytes: entry.bytes, facts: entry.facts });
      });
      const read = all.map(({ sequence: n, bytes, facts }) => Object.freeze({ sequence: n, bytes, facts }));
      const pending = read.length === sequence + 1 ? read.pop() : null;
      journal = { head: { bytes: current.bytes, facts: current.facts }, sequence, pending: pending !== null,
        files: all.map(({ name, facts }) => ({ name, facts })) };
      return Object.freeze({
        head: Object.freeze({ bytes: current.bytes, facts: current.facts }),
        entries: Object.freeze(read), pending,
      });
    });
  }

  function appendEntry(entryBytes, headBytes) {
    return op(() => {
      try {
        need(journal !== null, 'journal was not read in this session');
        need(!journal.pending, 'a pending entry exists');
        const entry = copyBytes(entryBytes);
        const head = copyBytes(headBytes);
        const sequence = journal.sequence + 1;
        need(entry !== null && head !== null && sequenceOf(head) === sequence, 'entry or head bytes');
        const key = childDirectory(namespaceDirectory('transaction', true), KEY, true, handles.serviceKey, handles.artifact);
        need(key !== null, 'transaction directory of the service key is absent');
        const now = readFile(key, 'head.json');
        need(now.present && now.bytes.equals(journal.head.bytes) && sameFacts(now.facts, journal.head.facts),
          'head changed since it was read');
        const listing = listDirectory(key, handles.serviceKey);
        need(listing.size === journal.files.length + 1 && listing.has('head.json') &&
          journal.files.every(({ name }) => listing.has(name)), 'journal files changed since they were read');
        for (const { name, facts } of journal.files) {
          const again = readFile(key, name);
          need(again.present && sameFacts(again.facts, facts), `${name} changed since it was read`);
        }
        publishFile(key, entryName(sequence), entry, null, handles.serviceKey);
        let facts;
        try {
          facts = publishFile(key, 'head.json', head, { facts: journal.head.facts, bytes: Buffer.from(journal.head.bytes) },
            handles.serviceKey);
        } catch (error) {
          if (phase === 'open') phase = 'unusable';
          throw refusal('entry was published; head CAS outcome is uncertain', call.writes, true, error);
        }
        journal = null;
        return Object.freeze({ sequence, writes: call.writes });
      } catch (error) {
        journal = null;
        throw error;
      }
    });
  }

  function readRecord(name) {
    return op(() => {
      const spec = recordSpec(name);
      need(spec !== null, 'record name');
      const directory = recordDirectory(spec, false, false);
      if (directory === null) {
        need(spec.ns === 'tombstone', `${spec.ns} directory of the service key is absent`);
        return Object.freeze({ present: false });
      }
      return readFile(directory, spec.file);
    });
  }

  function publishRecord(name, bytes, expected) {
    return op(() => {
      const spec = recordSpec(name);
      need(spec !== null, 'record name');
      const payload = copyBytes(bytes);
      need(payload !== null, 'record bytes');
      const kind = expected === null ? 'null' : 'file';
      need(spec.expect === 'any' || spec.expect === kind, `${name} expected operand`);
      const compare = operand(expected);
      const directory = recordDirectory(spec, true, spec.ns === 'tombstone');
      need(directory !== null, `${spec.ns} directory of the service key is absent`);
      const facts = publishFile(directory, spec.file, payload, compare, lockFor(spec));
      return Object.freeze({ facts, writes: call.writes });
    });
  }

  function removeRecord(name, expected) {
    return op(() => {
      const spec = recordSpec(name);
      need(spec !== null && spec.removable, 'record name');
      need(expected !== null, 'expected operand');
      const compare = operand(expected);
      const directory = recordDirectory(spec, true, false);
      need(directory !== null, `${spec.ns} directory of the service key is absent`);
      const result = invoke('remove_service_object_exact', directory, spec.file, compare, handles.serviceKey);
      check(exactData(result, ['removed', 'writes']) && result.removed === true && isWrites(result.writes),
        'remove_service_object_exact result');
      addWrites(result.writes);
      return Object.freeze({ removed: true, writes: call.writes });
    });
  }

  function listFloorHistory() {
    return op(() => {
      const listing = listDirectory(floorHistory(false), handles.artifact);
      const result = [];
      for (const name of [...listing.keys()].sort()) {
        const id = listing.get(name);
        if (id.profile !== DIRECTORY) continue;
        need(FLOOR_HISTORY.test(name), `unknown floor history ${name}`);
        floorNames.add(name);
        result.push(Object.freeze({ name, identity: id }));
      }
      return Object.freeze(result);
    });
  }

  function readFloorBindings() {
    return op(() => {
      const directory = namespaceDirectory('floor', false);
      const record = readFile(directory, 'store-registration.json');
      check(record.present && record.facts.sha256 === origin.registrationSha256 &&
        origin.registration.device === record.facts.device && origin.registration.inode === record.facts.inode &&
        origin.registration.mode === record.facts.mode && origin.registration.owner === record.facts.owner &&
        origin.registration.securitySha256 === record.facts.securitySha256, 'store registration identity');
      let registration;
      try {
        registration = parseCanonicalJsonBytes(record.bytes);
        validateServiceStoreRegistration(registration);
      } catch (error) {
        fail('store registration', true, error);
      }
      const rolesMatch = ROLE_KEYS.every((key) => registration.roles[key].kind === roles[key].kind &&
        registration.roles[key].value === roles[key].value);
      check(registration.platform === 'linux' && registration.architecture === 'x64' && rolesMatch &&
        registration.rootBinding.bindingFingerprint === rootBinding.bindingFingerprint &&
        isDeepStrictEqual(registration.rootBinding.directoryIdentities, rootBinding.directoryIdentities) &&
        isDeepStrictEqual(registration.historyRootIdentity, origin.history), 'store registration binding');
      return Object.freeze({
        rootBindingFingerprint: rootBinding.bindingFingerprint,
        registrationFingerprint: registration.registrationFingerprint,
      });
    });
  }

  function listFloorHistoryFiles(name) {
    return op(() => {
      need(typeof name === 'string' && floorNames.has(name), 'floor history name was not issued in this session');
      const listing = listDirectory(openFloorEntry(name, false), handles.artifact);
      const result = [];
      for (const [file, id] of [...listing.entries()].sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))) {
        need(FLOOR_FILES.includes(file) && id.profile === FILE, `unknown floor history file ${file}`);
        result.push(Object.freeze({ name: file, identity: id }));
      }
      return Object.freeze(result);
    });
  }

  function createFloorHistory(name) {
    return op(() => {
      need(typeof name === 'string' && FLOOR_HISTORY.test(name), 'floor history name');
      openDirectory(floorHistory(true), name, 'create-new', null, handles.artifact);
      floorNames.add(name);
      return Object.freeze({ writes: call.writes });
    });
  }

  function readFloorHistory(name, file) {
    return op(() => {
      floorEntry(name, file);
      need(file !== undefined, 'floor history file');
      return readFile(openFloorEntry(name, false), file);
    });
  }

  function publishFloorHistory(name, file, bytes) {
    return op(() => {
      floorEntry(name, file);
      need(file !== undefined, 'floor history file');
      const payload = copyBytes(bytes);
      need(payload !== null, 'floor history bytes');
      const facts = publishFile(openFloorEntry(name, true), file, payload, null, handles.artifact);
      return Object.freeze({ facts, writes: call.writes });
    });
  }

  function close() {
    if (activeLease || leaseContext.getStore()) throw refusal('session lease is active', 0, false);
    if (phase === 'closed') throw refusal('session closed', 0, false);
    const uncertain = phase === 'unusable';
    phase = 'closed';
    call = { writes: 0 };
    const failed = drain();
    if (failed || uncertain) {
      throw refusal(failed ? 'handles were not released' : 'session was uncertain before close', 0, true);
    }
    return Object.freeze({ released: true });
  }

  const session = Object.freeze({
    control,
    roles,
    locks: Object.freeze({ artifact: handles.artifact, sharedTemplate: handles.sharedTemplate, serviceKey: handles.serviceKey }),
    systemd: systemdAvailable ? Object.freeze({
      assertLease: requireLease,
      assertNativeGate: systemdAssertNativeGate,
      managerCommandAllowed: systemdManagerCommandAllowed,
      markManagerOutcomeUncertain: systemdMarkManagerOutcomeUncertain,
      openScope: systemdOpenScope,
      readObject: systemdReadObject,
      publishObject: systemdPublishObject,
      removeObject: systemdRemoveObject,
      readCgroup: systemdReadCgroup,
    }) : null,
    get writes() { return total; },
    readJournal, appendEntry, readRecord, publishRecord, removeRecord,
    listFloorHistory, readFloorBindings, listFloorHistoryFiles,
    createFloorHistory, readFloorHistory, publishFloorHistory, withLease, close,
  });
  sessionStates.set(session, Object.freeze({ inspectPublication, consumePublicationReceipt }));
  return session;
}

export function inspectLinuxSuccessorPublicationForSession(session, input) {
  const state = sessionStates.get(session);
  if (state === undefined) throw refusal('publication inspection requires a live successor session', 0, false);
  return state.inspectPublication(input);
}

export function consumeLinuxSuccessorPublicationReceipt(session, receipt, expected) {
  const state = sessionStates.get(session);
  if (state === undefined) throw refusal('publication receipt requires a live successor session', 0, false);
  return state.consumePublicationReceipt(receipt, expected);
}
