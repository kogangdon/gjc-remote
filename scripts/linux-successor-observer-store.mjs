// Linux x64 single-writer durable storage for the sampled successor observer.
// The evidence directory must be provisioned empty on a private mount for the
// dedicated, unprivileged observer UID before the observer starts.
import { createHash, randomBytes } from 'node:crypto';
import {
  constants, closeSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, readlinkSync,
  readdirSync, realpathSync, renameSync, unlinkSync, writeSync,
} from 'node:fs';
import { isAbsolute } from 'node:path';
import { types } from 'node:util';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '../shared/strict-json.js';
import { linuxSuccessorEvidenceDigest } from './linux-successor-evidence.mjs';

export const LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS = Object.freeze({
  recordBytes: 1 << 20,
  chainBytes: 256 << 20,
  records: 200_000,
});

const CODE = 'LINUX_SUCCESSOR_OBSERVER_STORE_REFUSED';
const ZERO = '0'.repeat(64);
const HEX = /^[0-9a-f]{64}$/;
const RECORD_NAME = /^record-([0-9]{16})\.json$/;
const HEAD_NAME = 'head.sha256';
const LOCK_NAME = 'observer.lock';
const TEMP_HEAD_NAME = 'head.next';
const RECORD_LIMITS = Object.freeze({ maxBytes: LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.recordBytes,
  maxDepth: 16, maxNodes: 200_000 });

function refuse() {
  const error = new Error(CODE);
  error.code = CODE;
  throw error;
}

function check(condition) {
  if (!condition) refuse();
}

function plain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function ownData(value, keys) {
  check(plain(value) && Reflect.ownKeys(value).length === keys.length);
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    Object.defineProperty(result, key, {
      value: descriptor.value, enumerable: true, writable: true, configurable: true,
    });
  }
  return result;
}

function copyJson(value, state = { nodes: 0 }, depth = 0) {
  check(++state.nodes <= RECORD_LIMITS.maxNodes && depth <= RECORD_LIMITS.maxDepth);
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') {
    check(Number.isSafeInteger(value));
    return value;
  }
  check(value !== null && typeof value === 'object' && !types.isProxy(value));
  if (Array.isArray(value)) {
    check(Object.getPrototypeOf(value) === Array.prototype && value.length <= RECORD_LIMITS.maxNodes &&
      Reflect.ownKeys(value).length === value.length + 1);
    const result = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
      result.push(copyJson(descriptor.value, state, depth + 1));
    }
    return result;
  }
  check(plain(value));
  const result = {};
  for (const key of Reflect.ownKeys(value)) {
    check(typeof key === 'string');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor && descriptor.enumerable && Object.hasOwn(descriptor, 'value'));
    Object.defineProperty(result, key, {
      value: copyJson(descriptor.value, state, depth + 1), enumerable: true, writable: true, configurable: true,
    });
  }
  return result;
}

function freezeTree(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeTree(child);
    Object.freeze(value);
  }
  return value;
}

function runtimeUid() {
  check(process.platform === 'linux' && process.arch === 'x64' && typeof process.getuid === 'function' &&
    typeof process.geteuid === 'function');
  const uid = process.getuid();
  check(Number.isSafeInteger(uid) && uid > 0 && process.geteuid() === uid);
  return BigInt(uid);
}

function decodeMountField(value) {
  const remainder = value.replace(/\\[0-7]{3}/g, '');
  check(!remainder.includes('\\'));
  return value.replace(/\\([0-7]{3})/g, (_match, octal) => String.fromCharCode(Number.parseInt(octal, 8)));
}

function verifyPrivateMount(directoryPath) {
  const text = readFileSync('/proc/self/mountinfo', 'utf8');
  const matches = [];
  for (const line of text.split('\n')) {
    if (line.length === 0) continue;
    const fields = line.split(' ');
    const separator = fields.indexOf('-');
    check(separator >= 6 && fields.length > separator + 2);
    if (decodeMountField(fields[4]) === directoryPath) {
      const optional = fields.slice(6, separator);
      matches.push({ options: fields[5].split(','), optional });
    }
  }
  check(matches.length === 1);
  const mount = matches[0];
  check(mount.options.includes('rw') && !mount.options.includes('ro') &&
    !mount.optional.some(value => value.startsWith('shared:') || value.startsWith('master:') ||
      value.startsWith('propagate_from:')));
}

function sameFileIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size && left.mode === right.mode &&
    left.uid === right.uid && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

function verifyDirectory(fd, directoryPath, uid) {
  const held = fstatSync(fd, { bigint: true });
  const named = lstatSync(directoryPath, { bigint: true });
  check(held.isDirectory() && named.isDirectory() && held.dev === named.dev && held.ino === named.ino &&
    held.uid === uid && named.uid === uid && (held.mode & 0o7777n) === 0o700n && (named.mode & 0o7777n) === 0o700n);
  check(readlinkSync(`/proc/self/fd/${fd}`) === directoryPath);
  verifyPrivateMount(directoryPath);
}

function openDirectory(directoryValue) {
  let fd = null;
  try {
    check(typeof directoryValue === 'string' && isAbsolute(directoryValue) && Buffer.byteLength(directoryValue, 'utf8') <= 4096);
    const uid = runtimeUid();
    const directoryPath = realpathSync(directoryValue);
    const flags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
    fd = openSync(directoryPath, flags);
    verifyDirectory(fd, directoryPath, uid);
    return { fd, uid, directoryPath, base: `/proc/self/fd/${fd}` };
  } catch {
    if (fd !== null) closeSync(fd);
    refuse();
  }
}

function filePath(base, name) {
  check(/^(?:head\.sha256|head\.next|observer\.lock|record-[0-9]{16}\.json)$/.test(name));
  return `${base}/${name}`;
}

function verifyRegularFile(fd, uid, maximumBytes, expectedSize = null) {
  const info = fstatSync(fd, { bigint: true });
  check(info.isFile() && info.nlink === 1n && info.uid === uid && (info.mode & 0o7777n) === 0o600n &&
    info.size >= 0n && info.size <= BigInt(maximumBytes));
  if (expectedSize !== null) check(info.size === BigInt(expectedSize));
  return info;
}

function readProtectedFile(base, name, uid, maximumBytes, expectedSize = null) {
  const fd = openSync(filePath(base, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = verifyRegularFile(fd, uid, maximumBytes, expectedSize);
    const bytes = readFileSync(fd);
    const after = verifyRegularFile(fd, uid, maximumBytes, expectedSize);
    check(sameFileIdentity(before, after) && bytes.length === Number(after.size));
    return bytes;
  } finally {
    closeSync(fd);
  }
}

function writeAll(fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const written = writeSync(fd, bytes, offset, bytes.length - offset, null);
    check(Number.isSafeInteger(written) && written > 0);
    offset += written;
  }
}

function createProtectedFile(base, name, uid, bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length > 0);
  const fd = openSync(filePath(base, name), constants.O_RDWR | constants.O_CREAT |
    constants.O_EXCL | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    verifyRegularFile(fd, uid, bytes.length, 0);
    writeAll(fd, bytes);
    fsyncSync(fd);
    verifyRegularFile(fd, uid, bytes.length, bytes.length);
  } finally {
    closeSync(fd);
  }
}

function recordName(index) {
  check(Number.isSafeInteger(index) && index >= 0 && index < LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.records);
  return `record-${String(index).padStart(16, '0')}.json`;
}

function parseHead(base, uid) {
  const bytes = readProtectedFile(base, HEAD_NAME, uid, 65, 65);
  check(bytes[64] === 0x0a);
  const head = bytes.subarray(0, 64).toString('ascii');
  check(HEX.test(head));
  return head;
}

function directoryNames(base) {
  return readdirSync(base).sort();
}

function snapshot(directory, { lockToken = null, requiredHead = null } = {}) {
  verifyDirectory(directory.fd, directory.directoryPath, directory.uid);
  const names = directoryNames(directory.base);
  check(names.includes(HEAD_NAME));
  const hasLock = names.includes(LOCK_NAME);
  if (lockToken === null) check(!hasLock);
  else {
    check(hasLock && readProtectedFile(directory.base, LOCK_NAME, directory.uid, 64, 64)
      .equals(Buffer.from(lockToken, 'ascii')));
  }
  check(!names.includes(TEMP_HEAD_NAME));

  const recordNames = names.filter(name => RECORD_NAME.test(name));
  check(recordNames.length <= LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.records);
  const expectedNames = recordNames.map((name, index) => {
    const match = RECORD_NAME.exec(name);
    check(match && Number(match[1]) === index && name === recordName(index));
    return name;
  });
  check(names.length === expectedNames.length + 1 + (hasLock ? 1 : 0));
  check(names.every(name => name === HEAD_NAME || (hasLock && name === LOCK_NAME) ||
    RECORD_NAME.test(name)));

  const head = parseHead(directory.base, directory.uid);
  if (requiredHead !== null) check(head === requiredHead);
  const records = [];
  let previous = ZERO;
  let totalBytes = 0;
  for (let index = 0; index < expectedNames.length; index += 1) {
    const bytes = readProtectedFile(directory.base, expectedNames[index], directory.uid,
      LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.recordBytes);
    check(bytes.length > 0);
    totalBytes += bytes.length;
    check(totalBytes <= LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.chainBytes);
    const record = parseCanonicalJsonBytes(bytes, RECORD_LIMITS);
    check(plain(record) && record.index === index && record.previous === previous);
    previous = linuxSuccessorEvidenceDigest(record);
    records.push(record);
  }
  check(previous === head);
  check(parseHead(directory.base, directory.uid) === head);
  return { records: freezeTree(records), head };
}

function ensureLock(directory, lockFd, lockToken) {
  verifyDirectory(directory.fd, directory.directoryPath, directory.uid);
  const held = verifyRegularFile(lockFd, directory.uid, 64, 64);
  const named = lstatSync(filePath(directory.base, LOCK_NAME), { bigint: true });
  check(named.isFile() && named.nlink === 1n && named.dev === held.dev && named.ino === held.ino &&
    named.uid === directory.uid && (named.mode & 0o7777n) === 0o600n);
  check(readProtectedFile(directory.base, LOCK_NAME, directory.uid, 64, 64).equals(Buffer.from(lockToken, 'ascii')));
}

function storeRefusal(state) {
  state.failed = true;
  refuse();
}

/**
 * Open one precreated, empty private mount for the dedicated observer UID.
 * Records are immutable canonical JSON files and `head.sha256` is the separate
 * durable CAS authority. A failed or ambiguous write permanently poisons this
 * store instance; it never repairs or retries persisted state.
 */
export function createLinuxSuccessorObserverStore(input) {
  let values;
  try { values = ownData(input, ['directory']); } catch { refuse(); }
  const directory = openDirectory(values.directory);
  let lockFd = null;
  const lockToken = randomBytes(32).toString('hex');
  const state = { failed: false, closed: false, head: ZERO, index: 0, bytes: 0 };
  try {
    check(directoryNames(directory.base).length === 0);
    lockFd = openSync(filePath(directory.base, LOCK_NAME), constants.O_RDWR | constants.O_CREAT | constants.O_EXCL |
      constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
    verifyRegularFile(lockFd, directory.uid, 64, 0);
    writeAll(lockFd, Buffer.from(lockToken, 'ascii'));
    fsyncSync(lockFd);
    verifyRegularFile(lockFd, directory.uid, 64, 64);
    fsyncSync(directory.fd);
    createProtectedFile(directory.base, HEAD_NAME, directory.uid, Buffer.from(`${ZERO}\n`, 'ascii'));
    fsyncSync(directory.fd);
    check(snapshot(directory, { lockToken, requiredHead: ZERO }).records.length === 0);
  } catch {
    if (lockFd !== null) closeSync(lockFd);
    closeSync(directory.fd);
    refuse();
  }

  function assertActive() {
    check(!state.closed && !state.failed && lockFd !== null);
    ensureLock(directory, lockFd, lockToken);
  }

  function run(operation) {
    try {
      assertActive();
      return operation();
    } catch {
      storeRefusal(state);
    }
  }

  function readChain() {
    return run(() => {
      const current = snapshot(directory, { lockToken, requiredHead: state.head });
      check(current.records.length === state.index);
      return current.records;
    });
  }

  // This process is the directory's only writer, so an append extends the chain
  // it already verified. The lock, directory and stored head are checked every
  // time; readChain, close and export re-read and re-link every record.
  function append(recordValue, expectedValue) {
    return run(() => {
      const expected = ownData(expectedValue, ['previousHeadSha256', 'proposedHeadSha256']);
      check(typeof expected.previousHeadSha256 === 'string' && HEX.test(expected.previousHeadSha256) &&
        typeof expected.proposedHeadSha256 === 'string' && HEX.test(expected.proposedHeadSha256));
      const previousHeadSha256 = state.head;
      check(expected.previousHeadSha256 === previousHeadSha256 &&
        parseHead(directory.base, directory.uid) === previousHeadSha256);

      const record = copyJson(recordValue);
      const bytes = canonicalJsonBytes(record, RECORD_LIMITS);
      check(bytes.length > 0 && bytes.length <= LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.recordBytes &&
        record.index === state.index && record.previous === previousHeadSha256 &&
        state.bytes + bytes.length <= LINUX_SUCCESSOR_OBSERVER_STORE_LIMITS.chainBytes);
      const proposed = linuxSuccessorEvidenceDigest(record);
      check(expected.proposedHeadSha256 === proposed);

      const name = recordName(state.index);
      createProtectedFile(directory.base, name, directory.uid, bytes);
      fsyncSync(directory.fd);

      const temporary = Buffer.from(`${proposed}\n`, 'ascii');
      createProtectedFile(directory.base, TEMP_HEAD_NAME, directory.uid, temporary);
      fsyncSync(directory.fd);
      check(parseHead(directory.base, directory.uid) === previousHeadSha256);
      renameSync(filePath(directory.base, TEMP_HEAD_NAME), filePath(directory.base, HEAD_NAME));
      fsyncSync(directory.fd);

      check(readProtectedFile(directory.base, name, directory.uid, bytes.length, bytes.length).equals(bytes) &&
        parseHead(directory.base, directory.uid) === proposed);
      state.head = proposed;
      state.index += 1;
      state.bytes += bytes.length;
      return Object.freeze({ previousHeadSha256, headSha256: proposed, durable: true });
    });
  }

  function close() {
    if (state.closed) return;
    let failed = state.failed;
    try {
      if (!failed) {
        assertActive();
        const current = snapshot(directory, { lockToken, requiredHead: state.head });
        check(current.records.length === state.index);
        unlinkSync(filePath(directory.base, LOCK_NAME));
        fsyncSync(directory.fd);
        check(!directoryNames(directory.base).includes(LOCK_NAME));
      }
    } catch {
      failed = true;
    } finally {
      state.failed ||= failed;
      state.closed = true;
      if (lockFd !== null) closeSync(lockFd);
      lockFd = null;
      closeSync(directory.fd);
    }
    if (failed) refuse();
  }

  const store = {
    append,
    readChain,
    close,
    get headSha256() {
      return run(() => {
        const value = parseHead(directory.base, directory.uid);
        check(value === state.head);
        return value;
      });
    },
    get failed() { return state.failed; },
  };
  return Object.freeze(store);
}

/**
 * Read a closed store for the offline evidence verifier. The returned head is
 * read from the independently persisted `head.sha256`, never reconstructed as
 * the verifier's expected head from the record chain.
 */
export function exportLinuxSuccessorObserverEvidence(input) {
  let values;
  try { values = ownData(input, ['directory']); } catch { refuse(); }
  const directory = openDirectory(values.directory);
  try {
    const result = snapshot(directory);
    check(result.records.length > 0);
    return Object.freeze({ records: result.records, headSha256: result.head });
  } catch {
    refuse();
  } finally {
    closeSync(directory.fd);
  }
}
