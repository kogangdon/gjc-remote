import { createHash } from 'node:crypto';
import {
  closeSync, constants, fsyncSync, fstatSync, lstatSync, openSync, readSync, realpathSync, unlinkSync, writeSync,
} from 'node:fs';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32, inflateRawSync } from 'node:zlib';
import {
  buildShawlDeploymentManifest,
  DEPLOYMENT_ENVELOPE_LIMITS,
  deploymentBootstrapAssetNames,
  SHAWL_UPSTREAM,
  shawlDeploymentManifestFingerprint,
  validateShawlDeploymentManifest,
} from '@gjc-remote/shared/deployment-envelope';
import { assertStrictText, canonicalJsonBytes } from '@gjc-remote/shared/strict-json';

// Prepares the two unsigned Shawl inputs (manifest and executable) from the
// retained upstream archive. It never executes the image, never signs, never
// downloads and never overwrites. Signing stays with sign-deployment-manifest.mjs.

const FLAGS = Object.freeze([
  '--zip', '--zip-sha256', '--asset-id', '--version-output', '--key-id', '--release-sequence', '--project-tag', '--output-directory',
]);
const PATH_MAX_BYTES = 4096;
const ZIP_FILE_MAX_BYTES = 64 * 1024 * 1024;
const VERSION_OUTPUT_FILE_MAX_BYTES = 1024;
const VERSION_OUTPUT_MAX_BYTES = 256;
const ZIP_MAX_ENTRIES = 8;
const ZIP_MAX_EXTRA_BYTES = 1024;
const ZIP_MAX_NAME_BYTES = 128;
const ZIP_ENTRY_MAX_BYTES = DEPLOYMENT_ENVELOPE_LIMITS.archiveBytes;
const MANIFEST_LIMITS = Object.freeze({ maxBytes: DEPLOYMENT_ENVELOPE_LIMITS.manifestBytes, maxDepth: 32, maxNodes: 100_000 });
const RECEIPT_LIMITS = Object.freeze({ maxBytes: 64 * 1024, maxDepth: 8, maxNodes: 2000 });
const NAMES = deploymentBootstrapAssetNames('win32', 'x64');
const EXECUTABLE_NAME = 'shawl.exe';
const ASSET_NAME = `shawl-${SHAWL_UPSTREAM.tag}-win64.zip`;
const SHA256 = /^[0-9a-f]{64}$/;
const POSITIVE_INTEGER = /^[1-9][0-9]{0,15}$/;

// The pinned upstream archive is expected to contain only shawl.exe. That is an
// assumption this tool could not verify without downloading the archive, so any
// other entry is tolerated only as a regular file whose name is not an
// executable or script type; every entry name, size and CRC is reported in the
// receipt and the operator reviews it. Other entries are never extracted.
const EXECUTABLE_NAME_SUFFIX = /\.(?:exe|dll|com|bat|cmd|scr|msi|msp|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|sys|cpl|lnk|jar|hta|pif|reg)$/i;

export class ShawlManifestError extends Error {
  constructor(code, writes = 0) {
    super(code);
    this.code = code;
    this.writes = writes;
  }
}

function fail(code, writes = 0) {
  throw new ShawlManifestError(code, writes);
}

// ---------------------------------------------------------------- ZIP reader

const EOCD_SIGNATURE = 0x06054b50;
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const DESCRIPTOR_SIGNATURE = 0x08074b50;
const EOCD_BYTES = 22;
const CENTRAL_BYTES = 46;
const LOCAL_BYTES = 30;
const ENCRYPTION_FLAGS = 0x0001 | 0x0040 | 0x2000;
const ALLOWED_FLAGS = 0x0002 | 0x0004 | 0x0008 | 0x0800;
const DATA_DESCRIPTOR_FLAG = 0x0008;

function need(bytes, offset, length) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset + length > bytes.length) fail('SHAWL_ZIP_INVALID');
}

function checkExtra(extra) {
  let offset = 0;
  while (offset < extra.length) {
    if (offset + 4 > extra.length) fail('SHAWL_ZIP_INVALID');
    const id = extra.readUInt16LE(offset);
    const size = extra.readUInt16LE(offset + 2);
    if (offset + 4 + size > extra.length) fail('SHAWL_ZIP_INVALID');
    if (id === 0x0001) fail('SHAWL_ZIP_ZIP64');
    offset += 4 + size;
  }
}

function checkEntryName(name) {
  if (name.length === 0 || name.length > ZIP_MAX_NAME_BYTES) fail('SHAWL_ZIP_ENTRY_NAME');
  // One closed charset excludes path separators, drive letters, NUL, controls,
  // non-ASCII and a leading dot (the first character must be alphanumeric or _).
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(name) || name.endsWith('.')) fail('SHAWL_ZIP_ENTRY_NAME');
}

function parseCentralEntry(bytes, offset) {
  need(bytes, offset, CENTRAL_BYTES);
  if (bytes.readUInt32LE(offset) !== CENTRAL_SIGNATURE) fail('SHAWL_ZIP_INVALID');
  const entry = {
    madeBy: bytes.readUInt16LE(offset + 4),
    flags: bytes.readUInt16LE(offset + 8),
    method: bytes.readUInt16LE(offset + 10),
    crc: bytes.readUInt32LE(offset + 16),
    compressedLength: bytes.readUInt32LE(offset + 20),
    byteLength: bytes.readUInt32LE(offset + 24),
    nameLength: bytes.readUInt16LE(offset + 28),
    extraLength: bytes.readUInt16LE(offset + 30),
    commentLength: bytes.readUInt16LE(offset + 32),
    disk: bytes.readUInt16LE(offset + 34),
    externalAttributes: bytes.readUInt32LE(offset + 38),
    localOffset: bytes.readUInt32LE(offset + 42),
  };
  if (entry.compressedLength === 0xFFFFFFFF || entry.byteLength === 0xFFFFFFFF || entry.localOffset === 0xFFFFFFFF ||
      entry.disk === 0xFFFF) fail('SHAWL_ZIP_ZIP64');
  if (entry.disk !== 0) fail('SHAWL_ZIP_MULTIDISK');
  if (entry.flags & ENCRYPTION_FLAGS) fail('SHAWL_ZIP_ENCRYPTED');
  if (entry.flags & ~ALLOWED_FLAGS) fail('SHAWL_ZIP_METHOD');
  if (entry.method !== 0 && entry.method !== 8) fail('SHAWL_ZIP_METHOD');
  if (entry.extraLength > ZIP_MAX_EXTRA_BYTES || entry.commentLength !== 0) fail('SHAWL_ZIP_INVALID');
  const total = CENTRAL_BYTES + entry.nameLength + entry.extraLength;
  need(bytes, offset, total);
  entry.nameBytes = bytes.subarray(offset + CENTRAL_BYTES, offset + CENTRAL_BYTES + entry.nameLength);
  checkExtra(bytes.subarray(offset + CENTRAL_BYTES + entry.nameLength, offset + total));
  entry.name = entry.nameBytes.toString('latin1');
  checkEntryName(entry.name);
  entry.next = offset + total;
  return entry;
}

function checkRegularFile(entry) {
  const host = entry.madeBy >>> 8;
  if (host === 3) {
    const type = (entry.externalAttributes >>> 16) & 0o170000;
    if (type !== 0 && type !== 0o100000) fail('SHAWL_ZIP_ENTRY_TYPE');
  } else if (host === 0 && (entry.externalAttributes & 0x10) !== 0) {
    fail('SHAWL_ZIP_ENTRY_TYPE');
  }
}

// Verifies the local header against the central entry and returns where the
// entry's bytes (header, data and optional descriptor) end.
function verifyLocalEntry(bytes, entry) {
  const offset = entry.localOffset;
  need(bytes, offset, LOCAL_BYTES);
  if (bytes.readUInt32LE(offset) !== LOCAL_SIGNATURE) fail('SHAWL_ZIP_INVALID');
  const flags = bytes.readUInt16LE(offset + 6);
  const method = bytes.readUInt16LE(offset + 8);
  const crc = bytes.readUInt32LE(offset + 14);
  const compressedLength = bytes.readUInt32LE(offset + 18);
  const byteLength = bytes.readUInt32LE(offset + 22);
  const nameLength = bytes.readUInt16LE(offset + 26);
  const extraLength = bytes.readUInt16LE(offset + 28);
  if (flags !== entry.flags || method !== entry.method) fail('SHAWL_ZIP_INVALID');
  if (extraLength > ZIP_MAX_EXTRA_BYTES) fail('SHAWL_ZIP_INVALID');
  need(bytes, offset, LOCAL_BYTES + nameLength + extraLength);
  const nameStart = offset + LOCAL_BYTES;
  if (!bytes.subarray(nameStart, nameStart + nameLength).equals(entry.nameBytes)) {
    fail('SHAWL_ZIP_INVALID');
  }
  checkExtra(bytes.subarray(nameStart + nameLength, nameStart + nameLength + extraLength));
  const descriptor = (flags & DATA_DESCRIPTOR_FLAG) !== 0;
  const agrees = (local, central) => local === central || (descriptor && local === 0);
  if (!agrees(crc, entry.crc) || !agrees(compressedLength, entry.compressedLength) || !agrees(byteLength, entry.byteLength)) {
    fail('SHAWL_ZIP_INVALID');
  }
  entry.dataStart = nameStart + nameLength + extraLength;
  let end = entry.dataStart + entry.compressedLength;
  need(bytes, entry.dataStart, entry.compressedLength);
  if (descriptor) {
    need(bytes, end, 12);
    if (bytes.readUInt32LE(end) === DESCRIPTOR_SIGNATURE) end += 4;
    need(bytes, end, 12);
    if (bytes.readUInt32LE(end) !== entry.crc || bytes.readUInt32LE(end + 4) !== entry.compressedLength ||
        bytes.readUInt32LE(end + 8) !== entry.byteLength) fail('SHAWL_ZIP_INVALID');
    end += 12;
  }
  return end;
}

function extractEntry(bytes, entry) {
  const stored = bytes.subarray(entry.dataStart, entry.dataStart + entry.compressedLength);
  let data;
  if (entry.method === 0) {
    if (entry.compressedLength !== entry.byteLength) fail('SHAWL_ZIP_INVALID');
    data = stored;
  } else {
    let result;
    try {
      result = inflateRawSync(stored, { info: true, maxOutputLength: Math.max(entry.byteLength, 1) });
    } catch {
      fail('SHAWL_ZIP_INVALID');
    }
    if (result.engine.bytesWritten !== entry.compressedLength || result.buffer.length !== entry.byteLength) fail('SHAWL_ZIP_INVALID');
    data = result.buffer;
  }
  if ((crc32(data) >>> 0) !== entry.crc) fail('SHAWL_ZIP_CRC_MISMATCH');
  return data;
}

export function readShawlZip(bytes) {
  if (!Buffer.isBuffer(bytes)) fail('SHAWL_ZIP_INVALID');
  try {
    if (bytes.length < EOCD_BYTES) fail('SHAWL_ZIP_INVALID');
    const end = bytes.length - EOCD_BYTES;
    if (end >= 20 && bytes.readUInt32LE(end - 20) === ZIP64_LOCATOR_SIGNATURE) fail('SHAWL_ZIP_ZIP64');
    if (bytes.readUInt32LE(end) !== EOCD_SIGNATURE) fail('SHAWL_ZIP_INVALID');
    const disk = bytes.readUInt16LE(end + 4);
    const directoryDisk = bytes.readUInt16LE(end + 6);
    const countHere = bytes.readUInt16LE(end + 8);
    const count = bytes.readUInt16LE(end + 10);
    const directoryBytes = bytes.readUInt32LE(end + 12);
    const directoryOffset = bytes.readUInt32LE(end + 16);
    const commentLength = bytes.readUInt16LE(end + 20);
    if (countHere === 0xFFFF || count === 0xFFFF || directoryBytes === 0xFFFFFFFF || directoryOffset === 0xFFFFFFFF) {
      fail('SHAWL_ZIP_ZIP64');
    }
    if (disk !== 0 || directoryDisk !== 0 || countHere !== count) fail('SHAWL_ZIP_MULTIDISK');
    if (commentLength !== 0) fail('SHAWL_ZIP_INVALID');
    if (count > ZIP_MAX_ENTRIES) fail('SHAWL_ZIP_ENTRY_LIMIT');
    if (directoryOffset + directoryBytes !== end) fail('SHAWL_ZIP_INVALID');

    const entries = [];
    const seen = new Set();
    let position = directoryOffset;
    let total = 0;
    for (let index = 0; index < count; index += 1) {
      const entry = parseCentralEntry(bytes, position);
      position = entry.next;
      const identity = entry.name.toLowerCase();
      if (seen.has(identity)) fail('SHAWL_ZIP_ENTRY_NAME');
      seen.add(identity);
      total += entry.byteLength;
      if (total > ZIP_ENTRY_MAX_BYTES) fail('SHAWL_ZIP_ENTRY_LIMIT');
      entries.push(entry);
    }
    if (position !== end) fail('SHAWL_ZIP_INVALID');

    // The local entries must tile [0, directoryOffset) exactly: no leading,
    // interior or trailing bytes outside an entry the central directory names.
    let cursor = 0;
    for (const entry of [...entries].sort((left, right) => left.localOffset - right.localOffset)) {
      if (entry.localOffset !== cursor) fail('SHAWL_ZIP_INVALID');
      cursor = verifyLocalEntry(bytes, entry);
    }
    if (cursor !== directoryOffset) fail('SHAWL_ZIP_INVALID');

    let executable = null;
    for (const entry of entries) {
      checkRegularFile(entry);
      if (entry.name !== EXECUTABLE_NAME && EXECUTABLE_NAME_SUFFIX.test(entry.name)) fail('SHAWL_ZIP_ENTRY_UNEXPECTED');
      const data = extractEntry(bytes, entry);
      if (entry.name === EXECUTABLE_NAME) executable = data;
    }
    if (executable === null) fail('SHAWL_ZIP_EXECUTABLE_MISSING');
    return {
      entries: entries.map((entry) => ({ name: entry.name, byteLength: entry.byteLength, crc32: entry.crc.toString(16).padStart(8, '0') })),
      executable: Buffer.from(executable),
    };
  } catch (error) {
    if (error instanceof ShawlManifestError) throw error;
    return fail('SHAWL_ZIP_INVALID');
  }
}

// ------------------------------------------------------------------ PE check

const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
const PE32_PLUS_MAGIC = 0x20b;
const SECURITY_DIRECTORY_INDEX = 4;

// A statement about the image's certificate table (IMAGE_DIRECTORY_ENTRY_SECURITY)
// only. It is not a Windows trust evaluation: no signature is parsed or verified.
export function inspectShawlPe(image) {
  if (!Buffer.isBuffer(image) || image.length < 0x40 || image.readUInt16LE(0) !== 0x5a4d) fail('SHAWL_PE_INVALID');
  const peOffset = image.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset + 24 > image.length || image.readUInt32LE(peOffset) !== 0x00004550) fail('SHAWL_PE_INVALID');
  const machine = image.readUInt16LE(peOffset + 4);
  const sectionCount = image.readUInt16LE(peOffset + 6);
  const optionalSize = image.readUInt16LE(peOffset + 20);
  const optional = peOffset + 24;
  if (machine !== IMAGE_FILE_MACHINE_AMD64) fail('SHAWL_PE_INVALID');
  if (optional + 112 > image.length || optionalSize < 112 || optional + optionalSize > image.length) fail('SHAWL_PE_INVALID');
  if (image.readUInt16LE(optional) !== PE32_PLUS_MAGIC) fail('SHAWL_PE_INVALID');
  const directoryCount = image.readUInt32LE(optional + 108);
  if (directoryCount <= SECURITY_DIRECTORY_INDEX || directoryCount > 16 || optionalSize < 112 + directoryCount * 8) fail('SHAWL_PE_INVALID');
  if (sectionCount === 0 || optional + optionalSize + sectionCount * 40 > image.length) fail('SHAWL_PE_INVALID');
  const entry = optional + 112 + SECURITY_DIRECTORY_INDEX * 8;
  const address = image.readUInt32LE(entry);
  const size = image.readUInt32LE(entry + 4);
  if (address !== 0 || size !== 0) fail('SHAWL_PE_SIGNED');
  return Object.freeze({
    machine: IMAGE_FILE_MACHINE_AMD64,
    certificateTable: Object.freeze({ address, size }),
    authenticode: 'unsigned',
  });
}

// ----------------------------------------------------------- manifest assembly

export function parseVersionOutput(bytes) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return fail('SHAWL_VERSION_OUTPUT_INVALID');
  }
  if (text.endsWith('\r\n')) text = text.slice(0, -2);
  else if (text.endsWith('\n')) text = text.slice(0, -1);
  try {
    assertStrictText(text, 'Shawl version output', VERSION_OUTPUT_MAX_BYTES);
  } catch {
    fail('SHAWL_VERSION_OUTPUT_INVALID');
  }
  if (text.includes('\uFEFF') || !text.includes(SHAWL_UPSTREAM.version)) fail('SHAWL_VERSION_OUTPUT_INVALID');
  return text;
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function buildShawlManifestFiles(input) {
  const { zipBytes, zipName, zipSha256, assetId, versionOutputBytes, keyId, releaseSequence, projectTag } = input;
  if (typeof zipSha256 !== 'string' || !SHA256.test(zipSha256) || !Number.isSafeInteger(assetId) || assetId < 1 ||
      !Number.isSafeInteger(releaseSequence) || releaseSequence < 1) fail('SHAWL_ARGUMENTS_INVALID');
  const archiveSha256 = sha256Hex(zipBytes);
  if (archiveSha256 !== zipSha256) fail('SHAWL_ZIP_DIGEST_MISMATCH');
  if (zipName !== ASSET_NAME) fail('SHAWL_ASSET_NAME_INVALID');
  const archive = readShawlZip(zipBytes);
  const pe = inspectShawlPe(archive.executable);
  const versionOutput = parseVersionOutput(versionOutputBytes);
  const executableSha256 = sha256Hex(archive.executable);
  let manifest;
  try {
    manifest = buildShawlDeploymentManifest({
      signingKeyId: keyId,
      releaseSequence,
      target: { platform: 'win32', architecture: 'x64' },
      upstream: {
        repository: SHAWL_UPSTREAM.repository,
        tag: SHAWL_UPSTREAM.tag,
        commit: SHAWL_UPSTREAM.commit,
        assetId,
        assetName: zipName,
        zipSha256: archiveSha256,
      },
      executable: {
        name: EXECUTABLE_NAME,
        byteLength: archive.executable.length,
        sha256: executableSha256,
        version: SHAWL_UPSTREAM.version,
        versionOutput,
        authenticode: pe.authenticode,
      },
      projectAsset: { repository: 'kogangdon/gjc-remote', tag: projectTag, name: NAMES.shawlExecutable },
    });
  } catch {
    fail('SHAWL_MANIFEST_INVALID');
  }
  const receipt = {
    schemaVersion: 1,
    kind: 'shawl-manifest-build-receipt',
    archive: { name: zipName, byteLength: zipBytes.length, sha256: archiveSha256 },
    assetId,
    entries: archive.entries,
    executable: { name: EXECUTABLE_NAME, byteLength: archive.executable.length, sha256: executableSha256 },
    pe: {
      machine: `0x${pe.machine.toString(16)}`,
      certificateTable: { address: pe.certificateTable.address, size: pe.certificateTable.size },
      authenticode: pe.authenticode,
    },
    versionOutput,
    versionOutputSource: 'operator-supplied',
    manifestFingerprint: shawlDeploymentManifestFingerprint(manifest),
    outputs: { manifest: NAMES.shawlManifest, executable: NAMES.shawlExecutable },
    executed: false,
    signed: false,
    writes: 2,
  };
  return {
    manifest,
    manifestBytes: canonicalJsonBytes(manifest, MANIFEST_LIMITS),
    executableBytes: archive.executable,
    receipt,
  };
}

// ---------------------------------------------------------------- file access

function safeText(value, maximum = PATH_MAX_BYTES) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum ||
      /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(value) || /[\uD800-\uDFFF]/u.test(value)) {
    fail('SHAWL_ARGUMENTS_INVALID');
  }
  return value;
}

function absolutePath(value) {
  value = safeText(value);
  if (!isAbsolute(value) || resolve(value) !== value) fail('SHAWL_ARGUMENTS_INVALID');
  return value;
}

function positiveInteger(value) {
  if (!POSITIVE_INTEGER.test(value) || !Number.isSafeInteger(Number(value))) fail('SHAWL_ARGUMENTS_INVALID');
  return Number(value);
}

export function parseArguments(args) {
  if (args.length !== FLAGS.length * 2) fail('SHAWL_ARGUMENTS_INVALID');
  const options = new Map();
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index];
    const value = args[index + 1];
    if (!FLAGS.includes(flag) || options.has(flag) || typeof value !== 'string' || value.length === 0 || value.startsWith('--')) {
      fail('SHAWL_ARGUMENTS_INVALID');
    }
    options.set(flag, value);
  }
  const zipSha256 = options.get('--zip-sha256');
  if (!SHA256.test(zipSha256)) fail('SHAWL_ARGUMENTS_INVALID');
  return {
    zip: absolutePath(options.get('--zip')),
    zipSha256,
    assetId: positiveInteger(options.get('--asset-id')),
    versionOutput: absolutePath(options.get('--version-output')),
    keyId: safeText(options.get('--key-id'), DEPLOYMENT_ENVELOPE_LIMITS.keyIdBytes),
    releaseSequence: positiveInteger(options.get('--release-sequence')),
    projectTag: safeText(options.get('--project-tag'), DEPLOYMENT_ENVELOPE_LIMITS.selectorBytes),
    outputDirectory: absolutePath(options.get('--output-directory')),
  };
}

export function readBoundedFile(path, maximum) {
  let fd;
  try {
    const named = lstatSync(path, { bigint: true });
    if (!named.isFile() || named.size > BigInt(maximum)) fail('SHAWL_FILE_INVALID');
    const flags = process.platform === 'win32' ? constants.O_RDONLY : constants.O_RDONLY | constants.O_NOFOLLOW;
    fd = openSync(path, flags);
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.dev !== named.dev || before.ino !== named.ino || before.size > BigInt(maximum)) {
      fail('SHAWL_FILE_INVALID');
    }
    const bytes = Buffer.alloc(Number(before.size) + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd, { bigint: true });
    const finalNamed = lstatSync(path, { bigint: true });
    if (BigInt(length) !== before.size ||
        [after, finalNamed].some((stat) => !stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino ||
          stat.size !== before.size || stat.mtimeNs !== before.mtimeNs || stat.ctimeNs !== before.ctimeNs)) {
      fail('SHAWL_FILE_INVALID');
    }
    return bytes.subarray(0, length);
  } catch (error) {
    if (error instanceof ShawlManifestError) throw error;
    return fail('SHAWL_FILE_INVALID');
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

const DEFAULT_IO = Object.freeze({ openSync, writeSync, fsyncSync, closeSync, unlinkSync });

// Creates every file exclusively. Nothing is written unless the directory is a
// real directory and no target exists. If a later file fails, files this call
// created are removed; the refusal reports how many remain on disk.
export function writeExclusiveOutputs(directory, files, io = DEFAULT_IO) {
  let facts;
  try { facts = lstatSync(directory); } catch { fail('SHAWL_OUTPUT_INVALID'); }
  if (!facts.isDirectory()) fail('SHAWL_OUTPUT_INVALID');
  const paths = files.map((file) => join(directory, file.name));
  for (const path of paths) {
    try {
      lstatSync(path);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      fail('SHAWL_OUTPUT_INVALID');
    }
    fail('SHAWL_OUTPUT_EXISTS');
  }
  const created = [];
  for (let index = 0; index < files.length; index += 1) {
    let fd;
    try {
      fd = io.openSync(paths[index], constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o644);
      created.push(paths[index]);
      const bytes = files[index].bytes;
      let written = 0;
      while (written < bytes.length) written += io.writeSync(fd, bytes, written, bytes.length - written);
      io.fsyncSync(fd);
      io.closeSync(fd);
      fd = undefined;
    } catch {
      if (fd !== undefined) { try { io.closeSync(fd); } catch { /* best effort */ } }
      const remaining = [];
      for (const path of created) {
        try { io.unlinkSync(path); } catch { remaining.push(path); }
      }
      fail(index === 0 ? 'SHAWL_OUTPUT_FAILED' : 'SHAWL_OUTPUT_PARTIAL', remaining.length);
    }
  }
  return paths;
}

export function verifyWrittenOutputs(paths, files) {
  for (let index = 0; index < files.length; index += 1) {
    let actual;
    try { actual = readBoundedFile(paths[index], files[index].bytes.length); } catch { fail('SHAWL_OUTPUT_MISMATCH', files.length); }
    if (!actual.equals(files[index].bytes)) fail('SHAWL_OUTPUT_MISMATCH', files.length);
  }
}

export function run(args) {
  const options = parseArguments(args);
  const zipBytes = readBoundedFile(options.zip, ZIP_FILE_MAX_BYTES);
  const versionOutputBytes = readBoundedFile(options.versionOutput, VERSION_OUTPUT_FILE_MAX_BYTES);
  const built = buildShawlManifestFiles({
    zipBytes,
    zipName: basename(options.zip),
    zipSha256: options.zipSha256,
    assetId: options.assetId,
    versionOutputBytes,
    keyId: options.keyId,
    releaseSequence: options.releaseSequence,
    projectTag: options.projectTag,
  });
  validateShawlDeploymentManifest(built.manifest);
  const files = [
    { name: NAMES.shawlExecutable, bytes: built.executableBytes },
    { name: NAMES.shawlManifest, bytes: built.manifestBytes },
  ];
  const paths = writeExclusiveOutputs(options.outputDirectory, files);
  verifyWrittenOutputs(paths, files);
  return Buffer.concat([canonicalJsonBytes(built.receipt, RECEIPT_LIMITS), Buffer.from('\n')]);
}

function isMain() {
  try {
    return process.argv[1] !== undefined && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isMain()) {
  try {
    process.stdout.write(run(process.argv.slice(2)));
  } catch (error) {
    const known = error instanceof ShawlManifestError && /^[A-Z0-9_]+$/.test(error.code);
    const code = known ? error.code : 'SHAWL_BUILD_FAILED';
    const writes = known ? error.writes : 0;
    process.stderr.write(`${JSON.stringify({ schemaVersion: 1, kind: 'shawl-manifest-build-refusal', code, writes })}\n`);
    process.exitCode = 1;
  }
}
