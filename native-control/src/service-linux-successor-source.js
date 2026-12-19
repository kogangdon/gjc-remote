// The administrator protects the sources and this verifier for their entire
// lifetime. This observation neither admits a caller nor authorizes a write.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, opendir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { DEPLOYMENT_ENVELOPE_LIMITS, deploymentBootstrapAssetNames } from '@gjc-remote/shared/deployment-envelope';
import { parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { readDeploymentInputFile, verifyPinnedDeploymentProvenance } from './deployment-provenance.js';
import { inspectApplicationArchive, openLinuxFirstInstallArchive } from './service-archive.js';
import { inspectLinuxCandidate, linuxCaptureLimit, SERVICE_COMPATIBILITY_LIMITS } from './service-compatibility.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from './service-linux-install-candidate.js';
import { parseBunProductionLock, SERVICE_PRODUCTION_WORKSPACES } from './service-production-closure.js';
import { SDK_EXTERNAL_STATE_REQUIREMENTS } from './service-sdk-contract.js';

const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const identityFields = ['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'nlink', 'ctimeNs', 'mtimeNs'];
const alias = 'node_modules/@gjc-remote/native-control';

function refusal(code = 'SERVICE_SCOPE_MISMATCH') {
  return Object.assign(new Error('successor source inspection refused'), {
    code, writes: 0, ambiguous: code === 'SERVICE_IO_FAILED',
  });
}

function checkSignal(signal) {
  if (signal !== undefined && aborted.call(signal)) throw refusal('SERVICE_ABORTED');
}

function sameObject(before, after) {
  if (identityFields.some((key) => typeof before[key] !== 'bigint' || before[key] !== after[key])) throw refusal();
}

// Walk one component at a time relative to retained Linux directory handles.
// Check the public names as well as the handles before returning any data.
async function retain(objects, parent, name, maximum) {
  const directory = maximum === undefined;
  const path = parent ? `/proc/self/fd/${parent.fd}/${name}` : '/';
  const absolute = parent ? `${parent.absolute === '/' ? '' : parent.absolute}/${name}` : '/';
  const before = await lstat(path, { bigint: true });
  if (before.uid !== 0n || (before.mode & 0o022n) !== 0n || before.ino <= 0n ||
      (directory ? !before.isDirectory() : !before.isFile() || before.nlink !== 1n ||
        before.size <= 0n || before.size > BigInt(maximum))) throw refusal();
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK |
    (directory ? constants.O_DIRECTORY : 0));
  const object = { handle, fd: handle.fd, before, absolute };
  objects.push(object);
  sameObject(before, await handle.stat({ bigint: true }));
  sameObject(before, await lstat(absolute, { bigint: true }));
  return object;
}

async function unchanged(objects) {
  for (const { handle, before, absolute } of objects) {
    sameObject(before, await handle.stat({ bigint: true }));
    sameObject(before, await lstat(absolute, { bigint: true }));
  }
}

async function* chunks({ handle, before }, signal) {
  let position = 0;
  const length = Number(before.size);
  while (position < length) {
    checkSignal(signal);
    const buffer = Buffer.allocUnsafe(Math.min(65536, length - position));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
    if (!bytesRead) throw refusal();
    position += bytesRead;
    yield buffer.subarray(0, bytesRead);
  }
  checkSignal(signal);
  if ((await handle.read(Buffer.alloc(1), 0, 1, position)).bytesRead !== 0) throw refusal();
}

async function readMetadata(file, signal) {
  const bytes = Buffer.alloc(Number(file.before.size));
  let offset = 0;
  for await (const part of chunks(file, signal)) offset += part.copy(bytes, offset);
  return bytes;
}

async function capture(archive, files, signal) {
  const captured = new Map();
  let index = 0;
  let total = 0;
  await archive.consume(async ({ path, size }, parts) => {
    checkSignal(signal);
    const expected = files[index++];
    if (expected?.path !== path || expected.size !== size) throw refusal();
    const limit = linuxCaptureLimit(path);
    if (limit !== null && (!size || size > limit || (total += size) > SERVICE_COMPATIBILITY_LIMITS.markerBytes)) {
      throw refusal();
    }
    const bytes = limit === null ? null : Buffer.alloc(size);
    const hash = createHash('sha256');
    let offset = 0;
    for await (const part of parts) {
      checkSignal(signal);
      if (offset + part.length > size) throw refusal();
      hash.update(part);
      bytes?.set(part, offset);
      offset += part.length;
    }
    if (offset !== size || hash.digest('hex') !== expected.sha256) throw refusal();
    if (bytes) captured.set(path, bytes);
  });
  if (index !== files.length) throw refusal();
  return captured;
}

function checkPackages(captured, version) {
  const { lock } = parseBunProductionLock(captured.get('bun.lock'));
  for (const workspace of ['', ...SERVICE_PRODUCTION_WORKSPACES]) {
    const path = workspace ? `${workspace}/package.json` : 'package.json';
    const pkg = parseStrictJsonBytes(captured.get(path), { maxBytes: linuxCaptureLimit(path), maxDepth: 32, maxNodes: 100_000 });
    const locked = lock.workspaces[workspace];
    const name = workspace ? `@gjc-remote/${workspace}` : 'gjc-remote';
    const expected = workspace === 'native-control' ? '2.1.0' : version;
    // Bun omits the root version in its v1 lock.
    if (pkg.name !== name || locked.name !== name || pkg.version !== expected ||
        ((workspace || Object.hasOwn(locked, 'version')) && locked.version !== expected) ||
        (!workspace && !isDeepStrictEqual(pkg.workspaces, SERVICE_PRODUCTION_WORKSPACES))) throw refusal();
    for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      if (!isDeepStrictEqual(pkg[key], locked[key])) throw refusal();
    }
    if (['bot', 'daemon', 'native-control'].includes(workspace) &&
        pkg.dependencies?.['@gjc-remote/shared'] !== version) throw refusal();
    if (['bot', 'daemon'].includes(workspace) && pkg.dependencies?.['@gjc-remote/native-control'] !== '*') throw refusal();
    if (workspace === 'daemon' &&
        pkg.dependencies[SDK_EXTERNAL_STATE_REQUIREMENTS.packageName] !== SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion) {
      throw refusal();
    }
  }
}

function checkNativeCopies(files) {
  const originals = new Map();
  for (const file of files) {
    if (file.path.startsWith('native-control/') && !file.path.startsWith('native-control/node_modules/')) {
      originals.set(file.path.slice('native-control/'.length), file);
    }
  }
  for (const purpose of ['application', 'shawl']) {
    const path = `deployment-keys/${purpose}-trusted.json`;
    const installed = readDeploymentInputFile(fileURLToPath(new URL(`../${path}`, import.meta.url)), 64 * 1024);
    const entry = originals.get(path);
    if (entry?.size !== installed.length || entry.executablePolicy !== 'forbidden' ||
        entry.sha256 !== createHash('sha256').update(installed).digest('hex')) throw refusal();
  }
  // Dependencies under node_modules belong to their own packages. Compare
  // every other file in both directions, including JS, not just the addon.
  const counts = new Map();
  for (const file of files) {
    const path = `/${file.path}`;
    if (path.endsWith(`/${alias}`)) throw refusal();
    const at = path.lastIndexOf(`/${alias}/`);
    if (at < 0) continue;
    const root = path.slice(1, at + alias.length + 1);
    const relative = path.slice(root.length + 2);
    if (!counts.has(root)) counts.set(root, 0);
    if (relative.startsWith('node_modules/')) continue;
    const source = originals.get(relative);
    if (!source || source.sha256 !== file.sha256 || source.size !== file.size ||
        source.executablePolicy !== file.executablePolicy) throw refusal();
    counts.set(root, counts.get(root) + 1);
  }
  if (!counts.has(alias) || [...counts.values()].some((count) => count !== originals.size)) throw refusal();
}

async function inspect(generation, signal, objects) {
  const sequence = generation === 1 ? 15 : 16;
  const version = `0.4.0-rc.${sequence}`;
  const { applicationManifest, applicationSignature } = deploymentBootstrapAssetNames('linux', 'x64');
  const archiveName = `gjc-remote-service-${version}-linux-x64.tar.gz`;
  let directory;
  for (const name of ['/', 'opt', 'gjc-successor', 'sources', String(generation)]) {
    checkSignal(signal);
    directory = await retain(objects, directory, name);
  }
  const checkListing = async () => {
    const expected = new Set([applicationManifest, applicationSignature, archiveName]);
    const listing = await opendir(`/proc/self/fd/${directory.fd}`, { bufferSize: 4 });
    try {
      for (;;) {
        const entry = await listing.read();
        if (entry === null) break;
        if (!expected.delete(entry.name)) throw refusal();
      }
      if (expected.size !== 0) throw refusal();
    } finally {
      try { await listing.close(); } catch { throw refusal('SERVICE_IO_FAILED'); }
    }
  };
  await checkListing();
  const metadata = await retain(objects, directory, applicationManifest, DEPLOYMENT_ENVELOPE_LIMITS.manifestBytes);
  const signature = await retain(objects, directory, applicationSignature, DEPLOYMENT_ENVELOPE_LIMITS.signatureBytes);
  const { manifest } = verifyPinnedDeploymentProvenance({ purpose: 'application', platform: 'linux', architecture: 'x64',
    manifestBytes: await readMetadata(metadata, signal), signatureBytes: await readMetadata(signature, signal) });
  if (manifest.releaseVersion !== version || manifest.releaseId !== `v${version}` || manifest.releaseSequence !== sequence ||
      manifest.archive.name !== archiveName || manifest.entrypoints.daemon !== 'daemon/src/daemon.js' ||
      (generation === 1 && (manifest.manifestFingerprint !== FIRST_INSTALL_MANIFEST ||
        manifest.archive.sha256 !== FIRST_INSTALL_ARCHIVE))) throw refusal();
  const file = await retain(objects, directory, archiveName, manifest.archive.byteLength);
  if (file.before.size !== BigInt(manifest.archive.byteLength)) throw refusal();
  const first = await inspectApplicationArchive({ manifest, chunks: chunks(file, signal) });
  await unchanged(objects);
  checkSignal(signal);
  const archive = await openLinuxFirstInstallArchive({ manifest, chunks: chunks(file, signal) });
  let captured;
  try {
    if (!isDeepStrictEqual(first, archive.inspection)) throw refusal();
    captured = await capture(archive, first.files, signal);
  } finally {
    try { await archive.close(); } catch { throw refusal('SERVICE_IO_FAILED'); }
  }
  checkSignal(signal);
  // Keep the first pass's consumeApplicationArchive brand private.
  const result = Object.freeze({ manifest, inspection: archive.inspection });
  checkNativeCopies(first.files);
  checkPackages(captured, version);
  await inspectLinuxCandidate(result, captured);
  const recheck = async () => {
    await checkListing();
    await unchanged(objects);
  };
  await recheck();
  return { result, manifest, file, recheck };
}

function classify(error) {
  return ['DEPLOYMENT_FILE_CLOSE_UNCONFIRMED', 'NATIVE_PROVENANCE_TRUST_UNAVAILABLE', 'SERVICE_IO_FAILED']
    .includes(error?.code) ? refusal('SERVICE_IO_FAILED') : refusal();
}

// Close in reverse order, each object exactly once, even after a failed close.
async function closeObjects(objects) {
  let failure;
  while (objects.length > 0) {
    const { handle } = objects.pop();
    try { await handle.close(); } catch { failure = refusal('SERVICE_IO_FAILED'); }
  }
  return failure;
}

function start(generation, signal, count) {
  if (count > 2 || (generation !== 1 && generation !== 2)) throw refusal();
  // Brand-check without consulting caller-supplied accessors or abort reasons.
  if (signal !== undefined) {
    try { aborted.call(signal); } catch { throw refusal(); }
  }
  checkSignal(signal);
  if (process.platform !== 'linux' || process.arch !== 'x64' || !constants.O_NOFOLLOW ||
      !constants.O_DIRECTORY || !constants.O_NONBLOCK) throw refusal();
}

async function verified(generation, signal, objects) {
  try {
    return { state: await inspect(generation, signal, objects) };
  } catch (error) {
    return { failure: classify(error) };
  }
}

export async function inspectLinuxSuccessorSource(generation, signal) {
  start(generation, signal, arguments.length);
  const objects = [];
  const { state, failure: inspected } = await verified(generation, signal, objects);
  const failure = await closeObjects(objects) ?? inspected;
  if (failure?.ambiguous) throw failure;
  checkSignal(signal);
  if (failure) throw failure;
  return state.result;
}

// Read the archive again and hand every file to onFile, checking each body and
// the whole archive against the signed inventory and manifest.
async function deliver({ result, manifest, file, recheck }, signal, onFile) {
  const { inspection } = result;
  const whole = createHash('sha256');
  let total = 0;
  async function* archiveChunks() {
    for await (const part of chunks(file, signal)) {
      whole.update(part);
      total += part.length;
      yield part;
    }
  }
  const archive = await openLinuxFirstInstallArchive({ manifest, chunks: archiveChunks() });
  try {
    if (!isDeepStrictEqual(archive.inspection, inspection)) throw refusal();
    let index = 0;
    await archive.consume(async (record, parts) => {
      checkSignal(signal);
      const entry = inspection.files[index++];
      if (entry?.path !== record.path || entry.size !== record.size) throw refusal();
      const hash = createHash('sha256');
      let seen = 0;
      await onFile(entry, (async function* () {
        for await (const part of parts) {
          checkSignal(signal);
          if (seen + part.length > entry.size) throw refusal();
          hash.update(part);
          seen += part.length;
          yield part;
        }
      })());
      if (seen !== entry.size || hash.digest('hex') !== entry.sha256) throw refusal();
    });
    if (index !== inspection.files.length) throw refusal();
  } finally {
    try { await archive.close(); } catch { throw refusal('SERVICE_IO_FAILED'); }
  }
  if (total !== manifest.archive.byteLength || whole.digest('hex') !== manifest.archive.sha256) throw refusal();
  checkSignal(signal);
  await recheck();
}

// Same verification as inspectLinuxSuccessorSource, but the retained objects stay
// open until close() so the caller can copy the release out of the signed bundle.
export async function openLinuxSuccessorSource(generation, signal) {
  start(generation, signal, arguments.length);
  const objects = [];
  const { state, failure: inspected } = await verified(generation, signal, objects);
  let failure = inspected;
  if (!failure) {
    try { checkSignal(signal); } catch (error) { failure = error; }
  }
  if (failure) {
    failure = await closeObjects(objects) ?? failure;
    if (failure.ambiguous) throw failure;
    checkSignal(signal);
    throw failure;
  }
  // open -> consuming -> consumed | failed; close ends every state.
  let phase = 'open';
  return Object.freeze({
    candidate: state.result,
    async consume(onFile) {
      if (phase !== 'open') throw refusal();
      phase = 'consuming';
      if (typeof onFile !== 'function') {
        phase = 'failed';
        throw refusal();
      }
      try {
        await deliver(state, signal, onFile);
        phase = 'consumed';
      } catch (error) {
        phase = 'failed';
        const failed = classify(error);
        if (failed.ambiguous) throw failed;
        checkSignal(signal);
        throw failed;
      }
    },
    async close() {
      if (phase === 'closed' || phase === 'consuming') throw refusal();
      phase = 'closed';
      const closing = await closeObjects(objects);
      if (closing) throw closing;
    },
  });
}
