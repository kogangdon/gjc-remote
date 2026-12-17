// G003 only. The provisioner must already have protected the offline source
// and its complete ancestry. Neither this verifier nor an archive hash admits
// the privileged caller. Only the store's bound operation can stage the result.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { verifyPinnedDeploymentProvenance, readDeploymentInputFile } from './deployment-provenance.js';
import { openLinuxFirstInstallArchive } from './service-archive.js';
import { installLinuxPackageInternal } from './service-artifacts.js';
import { takeLinuxInstallClaimInternal } from './service-store.js';

export const FIRST_INSTALL_MANIFEST = '7fcce1e7e07fcd4e06ff2ba74c6cec3990d10431ea65692575f9bdfb4b499b2e';
export const FIRST_INSTALL_ARCHIVE = '6c4fd377c178a2c474e2196fb6bfe827739dbbe0a383f336441e9678562bed7d';
const nativeManifest = 'native-control/build/Release/native-control.manifest.json';
const candidates = new WeakMap();

function refusal(code = 'SERVICE_SCOPE_MISMATCH', ambiguous = false) {
  return Object.assign(new Error('first-install candidate verification refused'), { code, writes: 0, ambiguous });
}

async function* archiveChunks(handle, length, signal) {
  // Positional reads start both passes at zero on the same open object.
  let at = 0;
  while (at < length) {
    signal?.throwIfAborted();
    const buffer = Buffer.allocUnsafe(Math.min(65536, length - at));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, at);
    if (!bytesRead) throw refusal();
    at += bytesRead;
    yield buffer.subarray(0, bytesRead);
  }
  signal?.throwIfAborted();
  if ((await handle.read(Buffer.alloc(1), 0, 1, at)).bytesRead !== 0) throw refusal();
}

async function assertUnchanged(handle, before) {
  const after = await handle.stat({ bigint: true });
  if (['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'nlink', 'ctimeNs', 'mtimeNs'].some((key) => after[key] !== before[key])) throw refusal();
}

async function retire(state) {
  try {
    await state.archive?.close();
  } finally {
    // Keep the terminal close result, but not the parser, writer or source.
    state.archive = null;
    state.signal = null;
    try { await state.handle.close(); } catch { throw refusal('SERVICE_IO_FAILED', true); }
    finally { state.handle = null; }
  }
}

export async function verifyLinuxFirstInstallCandidate(source, signal) {
  let handle;
  let archive;
  try {
    signal?.throwIfAborted();
    const { manifest } = verifyPinnedDeploymentProvenance({ purpose: 'application', platform: 'linux', architecture: 'x64',
      manifestBytes: readDeploymentInputFile(source.applicationManifestPath, 1024 * 1024),
      signatureBytes: readDeploymentInputFile(source.applicationSignaturePath, 8192) });
    if (manifest.manifestFingerprint !== FIRST_INSTALL_MANIFEST || manifest.archive.sha256 !== FIRST_INSTALL_ARCHIVE ||
        manifest.entrypoints.daemon !== 'daemon/src/daemon.js' || manifest.nativeControl.manifestPath !== nativeManifest) throw refusal();
    handle = await open(source.applicationArchivePath, constants.O_NOFOLLOW | constants.O_RDONLY | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size !== BigInt(manifest.archive.byteLength)) throw refusal();
    const chunks = () => archiveChunks(handle, manifest.archive.byteLength, signal);
    const hash = createHash('sha256');
    for await (const chunk of chunks()) hash.update(chunk);
    if (hash.digest('hex') !== manifest.archive.sha256) throw refusal();
    await assertUnchanged(handle, before);
    signal?.throwIfAborted();
    archive = await openLinuxFirstInstallArchive({ manifest, chunks: chunks() });
    signal?.throwIfAborted();
    const candidate = Object.freeze({ manifest, inspection: archive.inspection });
    candidates.set(candidate, { handle, before, archive, signal, retirement: null, claimed: false,
      path: source.applicationArchivePath });
    return candidate;
  } catch (error) {
    if (handle) await retire({ handle, archive });
    if (error?.code === 'DEPLOYMENT_FILE_CLOSE_UNCONFIRMED' || error?.code === 'NATIVE_PROVENANCE_TRUST_UNAVAILABLE') {
      throw refusal('SERVICE_IO_FAILED', true);
    }
    throw refusal(signal?.aborted ? 'SERVICE_ABORTED' : 'SERVICE_SCOPE_MISMATCH');
  }
}

async function consume(state, onFile) {
  const { handle, before, archive, signal } = state;
  let callbackFailed = false;
  try {
    signal?.throwIfAborted();
    await assertUnchanged(handle, before);
    await archive.consume(async (record, parts) => {
      signal?.throwIfAborted();
      try {
        await onFile(record, parts);
      } catch (error) {
        callbackFailed = true;
        throw error;
      }
    });
    await assertUnchanged(handle, before);
    signal?.throwIfAborted();
  } catch (error) {
    if (!callbackFailed && signal?.aborted) throw refusal('SERVICE_ABORTED');
    throw error;
  }
}

export function pendingLinuxCandidateInternal(candidate, source) {
  const state = candidates.get(candidate);
  return !!state && !state.claimed && !state.retirement && state.path === source?.applicationArchivePath;
}

// No exported parser, sink selector, or independent writer. In particular the
// caller never receives the private deliver closure, even on an early failure.
export async function installLinuxCandidateInternal(candidate, token) {
  const state = candidates.get(candidate);
  if (arguments.length !== 2 || !state || state.claimed || state.retirement) throw refusal();
  const claim = takeLinuxInstallClaimInternal(token, candidate);
  if (!claim || claim.input.manifest !== candidate.manifest) throw refusal();
  const { input, install } = claim;
  state.claimed = true;
  let delivered = false;
  const finish = () => state.retirement ??= retire(state);
  const deliver = async (onFile) => {
    if (delivered || state.retirement) throw refusal();
    delivered = true;
    try {
      await consume(state, onFile);
    } finally {
      await finish();
    }
  };
  try {
    return await installLinuxPackageInternal(input, Object.freeze({ ...install, deliver }));
  } finally {
    await finish();
  }
}

export async function closeLinuxFirstInstallCandidate(candidate) {
  const state = candidates.get(candidate);
  if (!state || (state.claimed && !state.retirement)) throw refusal();
  state.retirement ??= retire(state);
  await state.retirement;
}
