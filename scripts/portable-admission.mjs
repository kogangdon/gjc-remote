import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { bundleTreeFingerprint, DEPLOYMENT_ENVELOPE_LIMITS } from '../shared/deployment-envelope.js';
import { buildForegroundNativePins } from '../shared/foreground-package.js';
import { assertStrictText, isHex64, parseStrictJsonBytes, utf8Compare } from '../shared/strict-json.js';
import { contractRevision } from '../native-control/src/capabilities.js';
import { verifyForegroundNativeBytes } from '../native-control/src/foreground-native.js';

const LIMITS = Object.freeze({
  receiptBytes: DEPLOYMENT_ENVELOPE_LIMITS.inventoryBytes,
  archiveBytes: DEPLOYMENT_ENVELOPE_LIMITS.archiveBytes,
  fileBytes: DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes,
  totalBytes: DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes,
  files: DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries,
  directories: DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries,
  pathBytes: DEPLOYMENT_ENVELOPE_LIMITS.pathBytes,
  pathSegments: DEPLOYMENT_ENVELOPE_LIMITS.pathSegments,
  metadataBytes: 1024 * 1024,
  signatureBytes: 16 * 1024,
  trustBytes: 64 * 1024,
  addonBytes: 256 * 1024 * 1024,
});
const RECEIPT_LIMITS = Object.freeze({ maxBytes: LIMITS.receiptBytes, maxDepth: 8, maxNodes: 400_032 });
const INPUT_KEYS = ['role', 'root', 'archive', 'receipt', 'receiptSha256', 'source', 'lockSha256', 'bunSha256'];
const RECEIPT_KEYS = ['class', 'role', 'source', 'lockSha256', 'zipSha256', 'count', 'inventory'];
const NATIVE_ROOT = 'node_modules/@gjc-remote/native-control';
const NATIVE_PATHS = Object.freeze({
  package: `${NATIVE_ROOT}/package.json`,
  addon: `${NATIVE_ROOT}/build/Release/native_control.node`,
  manifest: `${NATIVE_ROOT}/build/Release/native-control.manifest.json`,
  signature: `${NATIVE_ROOT}/build/Release/native-control.manifest.json.sig`,
  trust: `${NATIVE_ROOT}/release-keys/trusted.json`,
});
const NATIVE_MAXIMUMS = new Map([
  [NATIVE_PATHS.package, LIMITS.metadataBytes],
  [NATIVE_PATHS.addon, LIMITS.addonBytes],
  [NATIVE_PATHS.manifest, LIMITS.metadataBytes],
  [NATIVE_PATHS.signature, LIMITS.signatureBytes],
  [NATIVE_PATHS.trust, LIMITS.trustBytes],
]);
const RUNTIME_PATH = 'runtime/bun.exe';
const PINNED_TRUST_PATH = fileURLToPath(new URL('../native-control/release-keys/trusted.json', import.meta.url));
const STAT_FIELDS = ['dev', 'ino', 'mode', 'size', 'nlink', 'mtimeNs', 'ctimeNs'];
const ZERO_HASH = '0'.repeat(64);
const WINDOWS_RESERVED_SEGMENT = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i;

function fail(code) {
  const error = new Error(`PORTABLE_ADMISSION_${code}`);
  error.name = 'PortableAdmissionError';
  error.code = error.message;
  throw error;
}

function plain(value) {
  return value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
}

function exact(value, keys) {
  return plain(value) && Reflect.ownKeys(value).length === keys.length && keys.every((key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    return field?.enumerable && Object.hasOwn(field, 'value');
  });
}

function pathRecord(path, size = 0, sha256 = ZERO_HASH) {
  return { path, size, sha256, executablePolicy: 'forbidden' };
}

function validatePaths(entries) {
  // Reuse the shared strict Windows path, caseless tree-alias and prefix checks.
  // Paths are never normalized into an inventory match.
  for (const { path } of entries) {
    if (typeof path !== 'string' || path.split('/').some((part) => part.length > 255)) fail('PATH_INVALID');
  }
  try { bundleTreeFingerprint(entries, { platform: 'win32' }); } catch { fail('PATH_INVALID'); }
}

function localAbsolutePath(value) {
  try { assertStrictText(value, 'portable path', LIMITS.pathBytes); } catch { fail('PATH_INVALID'); }
  if (!isAbsolute(value) || resolve(value) !== value || /^[\\/]{2}/.test(value)) fail('PATH_INVALID');
  if (process.platform === 'win32' && (!/^[A-Za-z]:\\/.test(value) || value.includes('/'))) fail('PATH_INVALID');
  const tail = value.slice(parse(value).root.length);
  const segments = tail.split(sep);
  // Host locations use Windows path syntax, not bundle-member reservations.
  if (!tail || segments.length > LIMITS.pathSegments || segments.some((segment) =>
    !segment || segment === '.' || segment === '..' || segment.length > 255 ||
    /[\\<>:"|?*]/.test(segment) || /[. ]$/.test(segment) || WINDOWS_RESERVED_SEGMENT.test(segment))) fail('PATH_INVALID');
  return value;
}

function samePath(left, right) {
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function within(root, path) {
  const prefix = `${root}${sep}`;
  return samePath(root, path) || (path.length >= prefix.length && samePath(prefix, path.slice(0, prefix.length)));
}

function sameFacts(left, right) {
  return STAT_FIELDS.every((field) => left[field] === right[field]);
}

async function objectFacts(path, kind) {
  const facts = await lstat(path, { bigint: true });
  if (STAT_FIELDS.some((field) => typeof facts[field] !== 'bigint') || facts.ino <= 0n || facts.isSymbolicLink() ||
      (kind === 'file' ? !facts.isFile() || facts.nlink !== 1n : !facts.isDirectory()) ||
      !samePath(await realpath(path), path)) fail('FILE_INVALID');
  return facts;
}

async function rememberAncestors(path, snapshots) {
  let current = dirname(path);
  while (true) {
    snapshots.push([current, await objectFacts(current, 'directory'), true]);
    const parent = dirname(current);
    if (parent === current) return;
    current = parent;
  }
}

async function observeFile(path, maximum, { size, sha256, collect = false } = {}) {
  if (Buffer.byteLength(path, 'utf8') > LIMITS.pathBytes) fail('PATH_INVALID');
  const before = await objectFacts(path, 'file');
  if (before.size < 0n || before.size > BigInt(maximum) ||
      (size !== undefined && before.size !== BigInt(size))) fail('FILE_INVALID');
  const flags = fsConstants.O_RDONLY | (process.platform === 'win32' ? 0 :
    (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  const handle = await open(path, flags);
  try {
    if (!sameFacts(before, await handle.stat({ bigint: true }))) fail('FILE_INVALID');
    const bytes = collect ? Buffer.alloc(Number(before.size)) : null;
    const buffer = bytes ?? Buffer.alloc(64 * 1024);
    const hash = createHash('sha256');
    let offset = 0;
    while (offset < Number(before.size)) {
      const start = collect ? offset : 0;
      const length = Math.min(64 * 1024, Number(before.size) - offset);
      const { bytesRead } = await handle.read(buffer, start, length, offset);
      if (bytesRead === 0) fail('FILE_INVALID');
      hash.update(buffer.subarray(start, start + bytesRead));
      offset += bytesRead;
    }
    if ((await handle.read(Buffer.alloc(1), 0, 1, offset)).bytesRead !== 0 ||
        !sameFacts(before, await handle.stat({ bigint: true })) ||
        !sameFacts(before, await objectFacts(path, 'file'))) fail('FILE_INVALID');
    const digest = hash.digest('hex');
    if (sha256 !== undefined && digest !== sha256) fail('HASH_INVALID');
    return { facts: before, bytes, sha256: digest };
  } finally {
    await handle.close();
  }
}

function validateReceipt(value, input) {
  if (!exact(value, RECEIPT_KEYS) || value.class !== 'local-checkout-transport-only' || value.role !== input.role ||
      value.source !== input.source || value.lockSha256 !== input.lockSha256 || !isHex64(value.zipSha256) ||
      !Number.isSafeInteger(value.count) || value.count < 1 || value.count > LIMITS.files || !plain(value.inventory)) {
    fail('RECEIPT_INVALID');
  }
  const paths = Object.keys(value.inventory);
  if (paths.length !== value.count) fail('RECEIPT_INVALID');
  const entries = [];
  const directories = new Set();
  let total = 0;
  for (const path of paths) {
    if (Buffer.byteLength(path, 'utf8') > LIMITS.pathBytes) fail('PATH_INVALID');
    const tuple = value.inventory[path];
    if (!Array.isArray(tuple) || tuple.length !== 2 || !Number.isSafeInteger(tuple[0]) ||
        Object.is(tuple[0], -0) || tuple[0] < 0 || !isHex64(tuple[1])) fail('RECEIPT_INVALID');
    if (tuple[0] > LIMITS.fileBytes) fail('LIMIT_EXCEEDED');
    total += tuple[0];
    if (total > LIMITS.totalBytes) fail('LIMIT_EXCEEDED');
    entries.push(pathRecord(path, tuple[0], tuple[1]));
    const parts = path.split('/');
    if (parts.length > LIMITS.pathSegments) fail('PATH_INVALID');
    for (let index = 1; index < parts.length; index += 1) {
      directories.add(parts.slice(0, index).join('/'));
      if (directories.size > LIMITS.directories) fail('LIMIT_EXCEEDED');
    }
    if (parts.some((part) => part.toLowerCase().toUpperCase() === 'LOCAL-DEV.JSON') ||
        parts.some((part, index) => part.toLowerCase().toUpperCase() === 'NATIVE-CONTROL' &&
          parts.slice(0, index + 1).join('/') !== NATIVE_ROOT) ||
        (parts.at(-1).toLowerCase().toUpperCase() === 'NATIVE_CONTROL.NODE' && path !== NATIVE_PATHS.addon)) fail('NATIVE_PATH_INVALID');
  }
  entries.sort((left, right) => utf8Compare(left.path, right.path));
  validatePaths(entries);
  const files = new Map(entries.map((entry) => [entry.path, entry]));
  for (const [path, maximum] of [
    [RUNTIME_PATH, LIMITS.archiveBytes],
    [`${input.role}/src/${input.role}.js`, LIMITS.fileBytes],
    ...NATIVE_MAXIMUMS,
  ]) {
    const entry = files.get(path);
    if (!entry || entry.size < 1) fail('RECEIPT_INVALID');
    if (entry.size > maximum) fail('LIMIT_EXCEEDED');
  }
  if (files.get(RUNTIME_PATH).sha256 !== input.bunSha256) fail('HASH_INVALID');
  return { files, directories };
}

async function walkTree(root, expected, snapshots) {
  const seenFiles = new Set();
  const seenDirectories = new Set();
  const identities = new Set();
  const nativeBytes = new Map();
  const remember = (path, facts) => {
    const identity = `${facts.dev}:${facts.ino}`;
    if (identities.has(identity)) fail('TREE_INVALID');
    identities.add(identity);
    snapshots.push([path, facts, false]);
  };
  const walk = async (relative) => {
    const absolute = relative ? join(root, ...relative.split('/')) : root;
    if (Buffer.byteLength(absolute, 'utf8') > LIMITS.pathBytes) fail('PATH_INVALID');
    const before = await objectFacts(absolute, 'directory');
    remember(absolute, before);
    const directory = await opendir(absolute);
    for await (const entry of directory) {
      const path = relative ? `${relative}/${entry.name}` : entry.name;
      if (Buffer.byteLength(path, 'utf8') > LIMITS.pathBytes || path.split('/').length > LIMITS.pathSegments ||
          entry.isSymbolicLink()) fail('TREE_INVALID');
      const child = join(root, ...path.split('/'));
      const facts = await lstat(child, { bigint: true });
      if (facts.isDirectory() && !facts.isSymbolicLink()) {
        if (!expected.directories.has(path) || seenDirectories.has(path)) fail('TREE_INVALID');
        seenDirectories.add(path);
        if (seenDirectories.size > LIMITS.directories) fail('LIMIT_EXCEEDED');
        await walk(path);
      } else {
        const record = expected.files.get(path);
        if (!record || seenFiles.has(path) || !facts.isFile() || facts.isSymbolicLink()) fail('TREE_INVALID');
        seenFiles.add(path);
        if (seenFiles.size > LIMITS.files) fail('LIMIT_EXCEEDED');
        const observed = await observeFile(child, NATIVE_MAXIMUMS.get(path) ?? LIMITS.fileBytes, {
          size: record.size, sha256: record.sha256, collect: NATIVE_MAXIMUMS.has(path),
        });
        remember(child, observed.facts);
        if (observed.bytes !== null) nativeBytes.set(path, observed.bytes);
      }
    }
    if (!sameFacts(before, await objectFacts(absolute, 'directory'))) fail('TREE_INVALID');
  };
  await walk('');
  if (seenFiles.size !== expected.files.size || seenDirectories.size !== expected.directories.size) fail('TREE_INVALID');
  return nativeBytes;
}

async function checkSnapshots(snapshots) {
  for (const [path, before, identityOnly] of snapshots) {
    const after = await objectFacts(path, before.isDirectory() ? 'directory' : 'file');
    // Unrelated siblings may change an ancestor's timestamps and link count.
    if (identityOnly ? ['dev', 'ino', 'mode'].some((field) => before[field] !== after[field]) : !sameFacts(before, after)) {
      fail('TREE_INVALID');
    }
  }
}

/**
 * Offline transport-checkout integrity only: no extraction, import of checkout
 * code, addon loading, network, or mapped-image admission. The caller MUST first
 * protect the receipt/hash, extraction root and replaceable ancestors, and use
 * native Windows checks to exclude all reparse points and ADS. JavaScript
 * lstat/realpath observations do not prove those ACL/no-reparse/ADS prerequisites
 * or keep the files immutable after this function returns.
 */
export async function admitPortable(input) {
  try {
    if (!exact(input, INPUT_KEYS)) fail('INPUT_INVALID');
    // Capture only own data properties before the first asynchronous operation.
    const values = Object.fromEntries(INPUT_KEYS.map((key) => [key, input[key]]));
    if (!['bot', 'daemon'].includes(values.role) || typeof values.source !== 'string' || !/^[0-9a-f]{40}$/.test(values.source) ||
        !['receiptSha256', 'lockSha256', 'bunSha256'].every((key) => isHex64(values[key]))) fail('INPUT_INVALID');
    for (const key of ['root', 'archive', 'receipt']) values[key] = localAbsolutePath(values[key]);
    if (within(values.root, values.archive) || within(values.root, values.receipt) ||
        samePath(values.archive, values.receipt)) fail('PATH_INVALID');
    const snapshots = [];
    for (const path of [values.root, values.archive, values.receipt, PINNED_TRUST_PATH]) {
      await rememberAncestors(path, snapshots);
    }
    const receipt = await observeFile(values.receipt, LIMITS.receiptBytes, { sha256: values.receiptSha256, collect: true });
    snapshots.push([values.receipt, receipt.facts, false]);
    let metadata;
    try { metadata = parseStrictJsonBytes(receipt.bytes, RECEIPT_LIMITS); } catch { fail('RECEIPT_INVALID'); }
    const expected = validateReceipt(metadata, values);
    const archive = await observeFile(values.archive, LIMITS.archiveBytes, { sha256: metadata.zipSha256 });
    if (archive.facts.size === 0n) fail('FILE_INVALID');
    snapshots.push([values.archive, archive.facts, false]);
    const native = await walkTree(values.root, expected, snapshots);
    const trust = await observeFile(PINNED_TRUST_PATH, LIMITS.trustBytes, { collect: true });
    snapshots.push([PINNED_TRUST_PATH, trust.facts, false]);
    try {
      verifyForegroundNativeBytes({
        nativeDescriptor: {
          packageName: '@gjc-remote/native-control', packageVersion: '2.1.0', napiVersion: 8,
          contractVersion: 5, contractRevision, keys: buildForegroundNativePins(trust.bytes),
        },
        packageBytes: native.get(NATIVE_PATHS.package),
        addonBytes: native.get(NATIVE_PATHS.addon),
        manifestBytes: native.get(NATIVE_PATHS.manifest),
        signatureBytes: native.get(NATIVE_PATHS.signature),
        trustedBytes: native.get(NATIVE_PATHS.trust),
      });
    } catch { fail('NATIVE_INVALID'); }
    await checkSnapshots(snapshots);
    return Object.freeze({
      role: values.role, root: values.root, runtime: join(values.root, ...RUNTIME_PATH.split('/')),
      archiveSha256: archive.sha256, files: expected.files.size,
    });
  } catch (error) {
    if (error?.name === 'PortableAdmissionError') throw error;
    fail('FILE_INVALID');
  }
}
