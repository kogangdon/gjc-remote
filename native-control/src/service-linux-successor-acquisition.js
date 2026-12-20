// Private Linux x64 successor step `publish-release`: copy release B out of the
// retained, already verified signed bundle into /opt/gjc-remote staging, seal it
// and publish it by one no-replace rename into releases/<archive sha256>.
// Under the three held successor locks only. It neither verifies the bundle nor
// re-reads the published tree; the caller does that with
// inspectLinuxSuccessorPublication. It never retries, resumes, removes or adopts
// anything: whatever a failure leaves in staging stays there for manual cleanup.
import { performance } from 'node:perf_hooks';
import { isDeepStrictEqual, types } from 'node:util';
import {
  APPLICATION_BUNDLE_INVENTORY_PATH,
  DEPLOYMENT_ENVELOPE_LIMITS,
  bundleTreeFingerprint,
} from '@gjc-remote/shared/deployment-envelope';
import {
  buildServiceArtifactBinding,
  serviceNativeIdentityFingerprint,
  validateServiceArtifactBinding,
  validateServiceNativeIdentity,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { isHex64 } from '@gjc-remote/shared/strict-json';

const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const CODE = 'SERVICE_LINUX_SUCCESSOR_ACQUISITION_REFUSED';
const SERVICE_KEY = 'gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134';
const NONCE = /^[0-9a-f]{32}$/;
// One bound for the whole call, on a monotonic clock. The stock acquisition's
// 600 second deadline is known to be too small: the same per-file path took
// 777.68 s for the rc.15 bundle (33,425 files, 397 MB) on a WSL2 guest. 1800 s
// leaves a factor of about 2.3 over that measurement. Checked between files,
// before seal and before publish; the rename itself is never abandoned.
const BOUND_MS = 1800 * 1000;
// addon.cc kServiceArtifactChunkMax: write_service_artifact_chunk takes 1..1 MiB.
const CHUNK_BYTES = 1024 * 1024;
// list_service_directory accepts at most 100001 entries for a non-control root.
const LIST_LIMIT = DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries + 1;
const FILE_KEYS = ['path', 'size', 'sha256', 'executablePolicy'];
const POLICIES = ['forbidden', 'required'];
const NATIVE = [
  'open_successor_artifact_root', 'open_service_directory', 'list_service_directory',
  'begin_service_artifact_write', 'write_service_artifact_chunk', 'finish_service_artifact_write',
  'seal_service_directory', 'publish_service_directory_no_replace', 'close_service_handle',
];

function refuse() {
  return new Error('refused');
}

function ownValue(value, key) {
  try {
    if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return undefined;
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor !== undefined && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
  } catch {
    return undefined;
  }
}

function field(value, ...path) {
  return path.reduce((current, key) => ownValue(current, key), value);
}

// Plain data only: own string keys, data descriptors, no proxy, no extra key.
function exactData(value, required, optional = []) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype) return null;
  const own = Reflect.ownKeys(value);
  if (own.some((key) => typeof key !== 'string' || (!required.includes(key) && !optional.includes(key)))) return null;
  const snapshot = {};
  for (const key of own) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!Object.hasOwn(descriptor, 'value')) return null;
    snapshot[key] = descriptor.value;
  }
  return required.every((key) => Object.hasOwn(snapshot, key)) ? snapshot : null;
}

function deepFreeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

const frozenCopy = (value) => deepFreeze(structuredClone(value));

function validate(input) {
  const fields = exactData(input, ['session', 'native', 'source', 'transaction', 'original'], ['signal']);
  if (fields === null) throw refuse();
  const { session, native, source, transaction, original, signal } = fields;
  // Session authority and its lease runner are read only as data properties.
  const control = ownValue(session, 'control');
  const lock = field(session, 'locks', 'artifact');
  const withLease = ownValue(session, 'withLease');
  if (control === null || typeof control !== 'object' || lock === null || typeof lock !== 'object' ||
      typeof withLease !== 'function' || native === null || typeof native !== 'object') throw refuse();
  const natives = {};
  for (const name of NATIVE) {
    natives[name] = native[name];
    if (typeof natives[name] !== 'function') throw refuse();
  }
  const identity = exactData(transaction, ['serviceKey', 'transactionNonce']);
  if (identity === null || identity.serviceKey !== SERVICE_KEY || typeof identity.transactionNonce !== 'string' ||
      !NONCE.test(identity.transactionNonce)) throw refuse();
  const parts = exactData(source, ['candidate', 'consume', 'close']);
  if (parts === null || typeof parts.consume !== 'function' || typeof parts.close !== 'function') throw refuse();
  const candidate = Object.isFrozen(parts.candidate) ? exactData(parts.candidate, ['manifest', 'inspection']) : null;
  if (candidate === null) throw refuse();
  const { manifest, inspection } = candidate;
  const archiveSha256 = field(manifest, 'archive', 'sha256');
  const manifestFingerprint = field(manifest, 'manifestFingerprint');
  const treeFingerprint = field(manifest, 'inventory', 'treeFingerprint');
  const inventoryBytes = field(manifest, 'inventory', 'byteLength');
  const inventorySha256 = field(manifest, 'inventory', 'sha256');
  const facts = Object.isFrozen(inspection) ? exactData(inspection, ['schemaVersion', 'kind', 'manifestFingerprint',
    'archiveByteLength', 'archiveSha256', 'entryCount', 'inventoryFingerprint', 'treeFingerprint', 'files']) : null;
  if (field(manifest, 'target', 'platform') !== 'linux' || field(manifest, 'target', 'architecture') !== 'x64' ||
      ![archiveSha256, manifestFingerprint, treeFingerprint, inventorySha256].every(isHex64) ||
      !Number.isSafeInteger(inventoryBytes) || facts === null || facts.schemaVersion !== 1 ||
      facts.kind !== 'application-archive-inspection' || facts.manifestFingerprint !== manifestFingerprint ||
      facts.archiveSha256 !== archiveSha256 || facts.treeFingerprint !== treeFingerprint ||
      facts.archiveByteLength !== field(manifest, 'archive', 'byteLength')) throw refuse();
  const { files } = facts;
  if (!Array.isArray(files) || !Object.isFrozen(files) || files.length !== facts.entryCount ||
      files.length !== field(manifest, 'archive', 'entryCount') ||
      files.length > DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries + 1) throw refuse();
  let inventory = null;
  const payload = [];
  for (const entry of files) {
    const record = Object.isFrozen(entry) ? exactData(entry, FILE_KEYS) : null;
    if (record === null || typeof record.path !== 'string' || !Number.isSafeInteger(record.size) ||
        record.size < 0 || record.size > DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes ||
        !isHex64(record.sha256) || !POLICIES.includes(record.executablePolicy)) throw refuse();
    if (record.path === APPLICATION_BUNDLE_INVENTORY_PATH) {
      if (inventory !== null) throw refuse();
      inventory = record;
    } else {
      // The native layer refuses these names after earlier writes; refuse before any.
      if (record.path.split('/').some((segment) => Buffer.byteLength(segment, 'utf8') > 255 ||
          segment.startsWith('.gjc-service-'))) throw refuse();
      payload.push(record);
    }
  }
  // The shared inventory rules for paths (no empty, dot or dot-dot segment, no
  // backslash, no leading slash, no mutable-state segment, sorted, no file/
  // directory collision) are applied through the tree fingerprint the signed
  // manifest already carries.
  if (inventory === null || inventory.size !== inventoryBytes || inventory.sha256 !== inventorySha256 ||
      inventory.executablePolicy !== 'forbidden' ||
      bundleTreeFingerprint(payload, { platform: 'linux' }) !== treeFingerprint) throw refuse();
  // A's release, the only input beyond the brief: the journal relations compare B with it.
  const release = exactData(original, ['artifactFingerprint', 'directoryIdentity']);
  if (release === null || !isHex64(release.artifactFingerprint) || release.artifactFingerprint === archiveSha256) throw refuse();
  validateServiceNativeIdentity(release.directoryIdentity, 'linux', 'service-release-directory');
  return {
    natives, native, session, withLease, control, lock, signal, original: structuredClone(release), files,
    archiveSha256, manifestFingerprint, treeFingerprint,
    consume: parts.consume, source,
    scratchName: `${identity.serviceKey}-${identity.transactionNonce}-application`,
  };
}

function checkpoint(ctx) {
  if (ctx.signal !== undefined && aborted.call(ctx.signal)) throw refuse();
  if (performance.now() - ctx.start > BOUND_MS) throw refuse();
}

function account(state, error) {
  const writes = ownValue(error, 'writes');
  if (ownValue(error, 'ambiguous') === true) state.unknown = true;
  if (!Number.isSafeInteger(writes) || writes < 0) {
    state.unknown = true;
    return 0;
  }
  state.writes += writes;
  return writes;
}

function call(ctx, name, ...args) {
  try {
    return Reflect.apply(ctx.natives[name], ctx.native, args);
  } catch (error) {
    const writes = account(ctx.state, error);
    // A native error that reports a write after the rename attempt means the
    // rename completed (the failed-rename path reports none).
    if (name === 'publish_service_directory_no_replace' && writes >= 1) ctx.state.published = true;
    throw error;
  }
}

function receive(ctx, raw, keys) {
  const writes = ownValue(raw, 'writes');
  const counted = Number.isSafeInteger(writes) && writes >= 0;
  if (counted) ctx.state.writes += writes;
  const values = exactData(raw, keys);
  if (values === null || !counted) {
    ctx.state.unknown = true;
    throw refuse();
  }
  return values;
}

// Every handle this call opened, in order of opening. A handle leaves the
// ledger exactly once: closed, or consumed natively by a finished writer.
function adopt(ctx, raw) {
  const handle = ownValue(raw, 'handle');
  if (handle === null || typeof handle !== 'object' || ctx.ledger.includes(handle)) throw refuse();
  ctx.ledger.push(handle);
  return handle;
}

function release(ctx, handle) {
  ctx.ledger.pop();
  call(ctx, 'close_service_handle', handle);
}

function closeAll(ctx) {
  let failure = null;
  while (ctx.ledger.length > 0) {
    try {
      call(ctx, 'close_service_handle', ctx.ledger.pop());
    } catch (error) {
      failure ??= error;
    }
  }
  return failure;
}

function openRoot(ctx, kind) {
  const raw = call(ctx, 'open_successor_artifact_root', ctx.control, kind);
  const handle = adopt(ctx, raw);
  const values = receive(ctx, raw, ['handle', 'rootBinding', 'writes']);
  const identity = field(values.rootBinding, 'identity');
  if (values.writes !== 0 || typeof field(identity, 'device') !== 'string' || typeof field(identity, 'inode') !== 'string') {
    throw refuse();
  }
  return { handle, identity: frozenCopy(identity) };
}

function ensureAbsent(ctx, directory, name) {
  const raw = call(ctx, 'list_service_directory', directory, LIST_LIMIT, ctx.lock);
  const values = receive(ctx, raw, ['directoryIdentity', 'entries', 'writes']);
  if (values.writes !== 0 || !Array.isArray(values.entries) || values.entries.length > LIST_LIMIT ||
      values.entries.some((entry) => typeof ownValue(entry, 'name') !== 'string' || ownValue(entry, 'name') === name)) {
    throw refuse();
  }
}

function createDirectory(ctx, parent, name) {
  checkpoint(ctx);
  const raw = call(ctx, 'open_service_directory', parent, name, 'create-new', null, ctx.lock);
  const handle = adopt(ctx, raw);
  const values = receive(ctx, raw, ['handle', 'identity', 'writes']);
  validateServiceNativeIdentity(values.identity, 'linux', 'service-staging-directory');
  return { handle, identity: frozenCopy(values.identity) };
}

async function streamFile(ctx, parent, entry, chunks) {
  const name = entry.path.slice(entry.path.lastIndexOf('/') + 1);
  const profile = entry.executablePolicy === 'required' ? 'service-release-executable' : 'service-release-file';
  if (chunks === null || chunks === undefined || typeof chunks[Symbol.asyncIterator] !== 'function') throw refuse();
  checkpoint(ctx);
  const begun = call(ctx, 'begin_service_artifact_write', parent, name, entry.size, entry.sha256, ctx.lock);
  const writer = adopt(ctx, begun);
  receive(ctx, begun, ['handle', 'identity', 'writes']);
  let offset = 0;
  let empties = 0;
  for await (const part of chunks) {
    if (!Buffer.isBuffer(part) || part.length > entry.size - offset) throw refuse();
    if (part.length === 0) {
      // As in the stock writer: an empty file may see one empty chunk, no write.
      if (entry.size !== 0 || (empties += 1) > 1) throw refuse();
      continue;
    }
    for (let at = 0; at < part.length; at += CHUNK_BYTES) {
      const piece = part.subarray(at, Math.min(at + CHUNK_BYTES, part.length));
      checkpoint(ctx);
      const written = receive(ctx, call(ctx, 'write_service_artifact_chunk', writer, offset, piece), ['nextOffset', 'writes']);
      if (written.nextOffset !== offset + piece.length) throw refuse();
      offset = written.nextOffset;
    }
  }
  if (offset !== entry.size) throw refuse();
  checkpoint(ctx);
  let finished;
  try {
    finished = call(ctx, 'finish_service_artifact_write', writer, profile);
  } catch (error) {
    // addon.cc FinishServiceArtifactWrite closes the writer on every failure
    // except the argument check (SERVICE_INVALID), which leaves it open.
    if (ownValue(error, 'code') !== 'SERVICE_INVALID') ctx.ledger.pop();
    throw error;
  }
  // A returned finish has consumed the writer natively, whatever it reported.
  ctx.ledger.pop();
  const values = receive(ctx, finished, ['facts', 'writes']);
  if (field(values.facts, 'size') !== entry.size || field(values.facts, 'sha256') !== entry.sha256) throw refuse();
}

async function writeFile(ctx, entry, chunks) {
  const { stack, candidate } = ctx.tree;
  const directories = entry.path.split('/').slice(0, -1);
  let common = 0;
  while (common < stack.length && common < directories.length && stack[common].name === directories[common]) common += 1;
  while (stack.length > common) release(ctx, stack.pop().handle);
  for (let index = common; index < directories.length; index += 1) {
    const parent = stack.at(-1) ?? candidate;
    const created = createDirectory(ctx, parent.handle, directories[index]);
    const node = { name: directories[index], identity: created.identity, children: [] };
    parent.node.children.push(node);
    stack.push({ name: node.name, node, handle: created.handle });
    ctx.directoryCount += 1;
  }
  const parent = stack.at(-1) ?? candidate;
  await streamFile(ctx, parent.handle, entry, chunks);
}

function sameEntry(entry, expected) {
  const record = Object.isFrozen(entry) ? exactData(entry, FILE_KEYS) : null;
  return record !== null && FILE_KEYS.every((key) => record[key] === expected[key]);
}

function sealDirectory(ctx, handle, identity) {
  checkpoint(ctx);
  const raw = call(ctx, 'seal_service_directory', handle, identity, ctx.lock);
  const values = receive(ctx, raw, ['handle', 'identity', 'writes']);
  validateServiceNativeIdentity(values.identity, 'linux', 'service-release-directory');
  const { identity: sealed } = values;
  if (values.handle !== handle || sealed.kind !== identity.kind || sealed.device !== identity.device ||
      sealed.inode !== identity.inode || sealed.owner !== identity.owner) throw refuse();
  return frozenCopy(sealed);
}

// Children first, each reopened by name with the identity returned when it was
// created, so only the current path is ever open.
function sealTree(ctx, node, handle) {
  for (const child of node.children) {
    checkpoint(ctx);
    const raw = call(ctx, 'open_service_directory', handle, child.name, 'write-existing', child.identity, ctx.lock);
    const opened = adopt(ctx, raw);
    const values = receive(ctx, raw, ['handle', 'identity', 'writes']);
    if (values.writes !== 0 || !isDeepStrictEqual(values.identity, child.identity)) throw refuse();
    sealTree(ctx, child, opened);
    release(ctx, opened);
  }
  return sealDirectory(ctx, handle, node.identity);
}

// The relations scripts/linux-successor-journal.mjs observe() demands of the
// `publish-release` evidence, beyond the shared binding validator.
function assertJournalRelations(ctx, binding) {
  // Schema 1, kind application and the candidate's manifest and tree fingerprints
  // hold by construction of the binding; the artifact fingerprint differs from A's
  // because that was checked before the first write.
  // The owner is uid:0 because the native identity validator demands it of every
  // release-directory identity inside the binding.
  const identity = binding.directoryIdentity;
  for (const other of [ctx.original.directoryIdentity, ctx.releases.identity]) {
    if (identity.device !== other.device || identity.inode === other.inode) throw refuse();
  }
}

async function run(ctx, input) {
  Object.assign(ctx, validate(input));
  checkpoint(ctx);
  const { state } = ctx;
  const staging = openRoot(ctx, 'staging');
  ctx.releases = openRoot(ctx, 'releases');
  if (ctx.original.directoryIdentity.device !== ctx.releases.identity.device) throw refuse();
  ensureAbsent(ctx, staging.handle, ctx.scratchName);
  ensureAbsent(ctx, ctx.releases.handle, ctx.archiveSha256);
  const scratch = createDirectory(ctx, staging.handle, ctx.scratchName);
  const candidate = createDirectory(ctx, scratch.handle, 'candidate');
  ctx.tree = { stack: [], candidate: { handle: candidate.handle, node: { name: 'candidate', identity: candidate.identity, children: [] } } };
  ctx.directoryCount = 0;
  let index = 0;
  let busy = false;
  let consuming = true;
  const onFile = async (entry, chunks) => {
    if (busy || !consuming || state.stopped) {
      state.stopped = true;
      throw refuse();
    }
    busy = true;
    try {
      checkpoint(ctx);
      const expected = ctx.files[index];
      if (expected === undefined || !sameEntry(entry, expected)) throw refuse();
      index += 1;
      await writeFile(ctx, entry, chunks);
    } catch (error) {
      state.stopped = true;
      throw error;
    } finally {
      busy = false;
    }
  };
  try {
    await Reflect.apply(ctx.consume, ctx.source, [onFile]);
  } finally {
    consuming = false;
  }
  if (state.stopped || busy || index !== ctx.files.length) throw refuse();
  while (ctx.tree.stack.length > 0) release(ctx, ctx.tree.stack.pop().handle);
  checkpoint(ctx);
  const sealed = sealTree(ctx, ctx.tree.candidate.node, candidate.handle);
  checkpoint(ctx);
  // Once invoked, rename settlement is never preempted; post-rename expiry is reported as late.
  const raw = call(ctx, 'publish_service_directory_no_replace', candidate.handle, ctx.releases.handle,
    ctx.archiveSha256, sealed, ctx.lock);
  state.published = true;
  const values = receive(ctx, raw, ['handle', 'identity', 'writes']);
  if (values.handle !== candidate.handle || values.writes < 1 || !isDeepStrictEqual(values.identity, sealed)) throw refuse();
  if (performance.now() - ctx.start > BOUND_MS) {
    state.late = true;
    throw refuse();
  }
  const directoryIdentity = frozenCopy(values.identity);
  const binding = frozenCopy(buildServiceArtifactBinding({
    artifactKind: 'application',
    rootKind: 'releases',
    artifactFingerprint: ctx.archiveSha256,
    manifestFingerprint: ctx.manifestFingerprint,
    treeFingerprint: ctx.treeFingerprint,
    directoryIdentity,
    directoryIdentityFingerprint: serviceNativeIdentityFingerprint(directoryIdentity, 'linux', 'service-release-directory'),
  }, 'linux'));
  assertJournalRelations(ctx, binding);
  return {
    binding,
    releaseIdentity: binding.directoryIdentity,
    entryCount: ctx.files.length,
    directoryCount: ctx.directoryCount,
    byteLength: ctx.files.reduce((total, entry) => total + entry.size, 0),
  };
}

function refusal(state) {
  const message = !state.published ? CODE : state.late
    ? `${CODE}: the time bound was exceeded after the rename; the release IS published`
    : `${CODE}: failed after the rename; the release IS published`;
  return Object.assign(new Error(message), {
    code: CODE, writes: state.writes, ambiguous: state.writes > 0 || state.unknown, published: state.published,
  });
}

export async function publishLinuxSuccessorRelease(input) {
  const ctx = {
    start: performance.now(),
    ledger: [],
    state: { writes: 0, unknown: false, published: false, late: false, stopped: false },
  };
  const fields = exactData(input, ['session', 'native', 'source', 'transaction', 'original'], ['signal']);
  const session = fields?.session;
  const withLease = ownValue(session, 'withLease');
  if (typeof withLease !== 'function') throw refusal(ctx.state);
  ctx.session = session;
  ctx.withLease = withLease;
  let entered = false;
  try {
    return await Reflect.apply(ctx.withLease, ctx.session, [async () => {
      entered = true;
      let outcome = null;
      let failed = false;
      try {
        outcome = await run(ctx, input);
      } catch {
        failed = true;
      }
      const closeFailure = closeAll(ctx);
      if (failed || closeFailure !== null) throw refusal(ctx.state);
      return Object.freeze({ ...outcome, writes: ctx.state.writes });
    }]);
  } catch (error) {
    // A lease can reject before invoking the callback (for example, an unusable session).
    // Preserve its write and ambiguity evidence without counting callback failures twice.
    if (!entered) account(ctx.state, error);
    throw refusal(ctx.state);
  }
}
