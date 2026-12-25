// Isolated successor-floor receipt fixtures. The floor unit seam substitutes only
// receipt consumption; the session seam keeps the production session and publication
// algorithms, using ephemeral test trust and the production Linux physical readers.
import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { isDeepStrictEqual, types } from 'node:util';
import { runInThisContext } from 'node:vm';
import * as deploymentEnvelope from '../../shared/deployment-envelope.js';
import * as strictJson from '../../shared/strict-json.js';
import * as lifecycle from '../../shared/service-lifecycle-envelope.js';
import { inspectLinuxSuccessorJournal } from '../../scripts/linux-successor-journal.mjs';
import {
  readLinuxPublicationSelection,
  scanLinuxPublicationTree,
  SERVICE_COMPATIBILITY_LIMITS,
} from '../src/service-compatibility.js';
import { successorNativeContract } from '../src/service-successor-native-provenance.js';

const hash = (value) => createHash('sha256').update(value).digest('hex');
const floorSource = readFileSync(new URL('../src/service-linux-successor-floor.js', import.meta.url), 'utf8');
const floorBodyStart = floorSource.indexOf('// Split floor transition of the private Linux successor');
if (floorBodyStart < 0) throw new Error('successor floor unit source anchor');
const floorBody = floorSource.slice(floorBodyStart)
  .replaceAll('export function reserveLinuxSuccessorFloor', 'function reserveLinuxSuccessorFloor')
  .replaceAll('export function commitLinuxSuccessorFloor', 'function commitLinuxSuccessorFloor');
const compileFloor = runInThisContext(`(dependencies) => {
  const { createHash, types, canonicalJsonBytes, canonicalJsonHash, isHex64, parseCanonicalJsonBytes,
    inspectLinuxSuccessorJournal, buildServiceFloorHistoryIntent, buildServiceFloorHistoryState,
    buildServiceFloorWitness, buildServiceFinalProof, buildServiceManifest, buildServiceOldProof,
    buildServiceResourceProof, buildServiceSequenceFloor, serviceNativeIdentityFingerprint,
    validateLinuxPackageJournalPrefix, validateServiceArtifactBinding, validateServiceManifest,
    validateServiceReferenceRecord, validateServiceResourceProof, validateServiceJournalHead,
    validateServiceTransaction, validateServiceFloorHistoryIntent, validateServiceFloorHistoryState,
    validateServiceFloorWitness, validateServiceCandidateProof, validateServiceFinalProof,
    validateServiceOldProof, validateServiceKey, validateServiceNativeFileFacts,
    validateServiceNativeIdentity, validateServiceSequenceFloor, consumeLinuxSuccessorPublicationReceipt } = dependencies;
  ${floorBody}
  return { reserveLinuxSuccessorFloor, commitLinuxSuccessorFloor };
}`);

function floorDependencies(consumeLinuxSuccessorPublicationReceipt) {
  return {
    createHash, types, ...strictJson, inspectLinuxSuccessorJournal, ...lifecycle,
    consumeLinuxSuccessorPublicationReceipt,
  };
}

// This seam is deliberately limited to the bespoke in-memory floor unit tests.
// It cannot issue or consume a receipt accepted by the production session module.
export function createSuccessorFloorUnitSeam() {
  const receipts = new WeakMap();
  function issueReceipt(session, expected) {
    const receipt = Object.freeze(Object.create(null));
    receipts.set(receipt, { session, expected: structuredClone(expected), consumed: false });
    return receipt;
  }
  function consumeLinuxSuccessorPublicationReceipt(session, receipt, expected) {
    const record = receipts.get(receipt);
    if (record === undefined || record.session !== session || record.consumed) {
      throw new Error('test floor receipt absent, spent, or foreign');
    }
    record.consumed = true;
    if (!isDeepStrictEqual(record.expected, expected)) throw new Error('test floor receipt binding mismatch');
    return true;
  }
  const floor = compileFloor(floorDependencies(consumeLinuxSuccessorPublicationReceipt));
  return Object.freeze({ ...floor, issueReceipt });
}

function freezeTree(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeTree(child);
    Object.freeze(value);
  }
  return value;
}

function defaultBinding() {
  const directoryIdentity = Object.freeze({ profile: 'service-release-directory', kind: 'linux-service-object-v1',
    device: '64768', inode: '91001', mode: 0o40550, owner: 'uid:0', securitySha256: hash('fixture release root') });
  return lifecycle.buildServiceArtifactBinding({ artifactKind: 'application', rootKind: 'releases',
    artifactFingerprint: hash('successor lease fixture archive'), manifestFingerprint: hash('successor lease fixture manifest'),
    treeFingerprint: hash('successor lease fixture tree'), directoryIdentity,
    directoryIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint(directoryIdentity, 'linux', 'service-release-directory') }, 'linux');
}

function defaultOriginalBinding() {
  const binding = defaultBinding();
  const directoryIdentity = { ...binding.directoryIdentity, inode: '91002' };
  const record = {
    ...binding,
    schemaVersion: 3,
    artifactFingerprint: hash('successor lease fixture original archive'),
    manifestFingerprint: hash('successor lease fixture original manifest'),
    treeFingerprint: hash('successor lease fixture original tree'),
    directoryIdentity,
    directoryIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint(directoryIdentity, 'linux', 'service-release-directory'),
    evidenceProfile: lifecycle.LINUX_PACKAGE_PROFILE,
    layoutSha256: hash('successor lease fixture original layout'),
    settlementFingerprint: hash('successor lease fixture original settlement'),
    bindingFingerprint: null,
  };
  record.bindingFingerprint = lifecycle.serviceArtifactBindingFingerprint(record);
  return lifecycle.validateServiceArtifactBinding(record, 'linux');
}

function createPinnedCandidate(binding, pins, keyPair) {
  const inventoryPath = deploymentEnvelope.APPLICATION_BUNDLE_INVENTORY_PATH;
  const payloads = new Map([
    [inventoryPath, Buffer.from('{"schemaVersion":1,"payloadEntries":[]}')],
    ['package.json', Buffer.from('{"name":"successor-lease-test"}\n')],
    ['daemon/index.js', Buffer.from('export const fixture = true;\n')],
    ['native-control/build/Release/native_control.node', Buffer.from('test-only native fixture bytes')],
  ]);
  const files = Object.freeze([...payloads].map(([path, bytes]) => Object.freeze({ path, size: bytes.length,
    sha256: hash(bytes), executablePolicy: path.endsWith('.node') ? 'required' : 'forbidden' }))
    .sort((left, right) => strictJson.utf8Compare(left.path, right.path)));
  const inventoryBytes = payloads.get(inventoryPath);
  const manifest = freezeTree({ target: { platform: 'linux', architecture: 'x64' },
    manifestFingerprint: binding.manifestFingerprint,
    archive: { sha256: binding.artifactFingerprint, byteLength: [...payloads.values()].reduce((sum, bytes) => sum + bytes.length, 0),
      entryCount: files.length },
    inventory: { byteLength: inventoryBytes.length, sha256: hash(inventoryBytes), treeFingerprint: binding.treeFingerprint } });
  const manifestBytes = strictJson.canonicalJsonBytes(manifest);
  const signature = sign(null, manifestBytes, keyPair.privateKey);
  if (!verify(null, manifestBytes, keyPair.publicKey, signature)) throw new Error('successor fixture trust verification');
  pins.set(manifest, Object.freeze({ purpose: 'application', manifestBytes, signature }));
  const inspection = Object.freeze({ schemaVersion: 1, kind: 'application-archive-inspection',
    manifestFingerprint: manifest.manifestFingerprint, archiveByteLength: manifest.archive.byteLength,
    archiveSha256: manifest.archive.sha256, entryCount: files.length,
    inventoryFingerprint: strictJson.canonicalJsonHash(files), treeFingerprint: manifest.inventory.treeFingerprint, files });
  return Object.freeze({ candidate: Object.freeze({ manifest, inspection }), payloads });
}

function publicationInspector(pins, keyPair) {
  const source = readFileSync(new URL('../src/service-linux-successor-publication.js', import.meta.url), 'utf8');
  const start = source.indexOf('const aborted =');
  if (start < 0) throw new Error('successor publication test source anchor');
  const body = source.slice(start).replace('export async function inspectLinuxSuccessorPublication',
    'async function inspectLinuxSuccessorPublication');
  const compile = runInThisContext(`(dependencies) => {
    const { performance, setImmediate, types, APPLICATION_BUNDLE_INVENTORY_PATH, DEPLOYMENT_ENVELOPE_LIMITS,
      isHex64, serviceNativeIdentityFingerprint, validateServiceArtifactBinding, validateServiceRoles,
      assertPinnedDeploymentManifest, inspectLinuxCandidate, readLinuxPublicationSelection,
      scanLinuxPublicationTree, SERVICE_COMPATIBILITY_LIMITS } = dependencies;
    ${body}
    return inspectLinuxSuccessorPublication;
  }`);
  function assertPinnedDeploymentManifest(manifest, purpose) {
    const record = pins.get(manifest);
    if (record === undefined || record.purpose !== purpose || purpose !== 'application' ||
        !verify(null, record.manifestBytes, keyPair.publicKey, record.signature) ||
        !record.manifestBytes.equals(strictJson.canonicalJsonBytes(manifest))) {
      throw Object.assign(new Error('DEPLOYMENT_PINNED_PROVENANCE_REQUIRED'), {
        code: 'DEPLOYMENT_PINNED_PROVENANCE_REQUIRED', writes: 0,
      });
    }
    return manifest;
  }
  async function inspectLinuxCandidate(candidate, captured) {
    assertPinnedDeploymentManifest(candidate.manifest, 'application');
    if (!Object.isFrozen(candidate) || !Object.isFrozen(candidate.inspection) || !(captured instanceof Map)) {
      throw new Error('test publication inspection shape');
    }
    for (const [path, bytes] of captured) {
      const entry = candidate.inspection.files.find((value) => value.path === path);
      if (!entry || !Buffer.isBuffer(bytes) || bytes.length !== entry.size || hash(bytes) !== entry.sha256) {
        throw new Error('test publication captured-byte mismatch');
      }
    }
  }
  return compile({ performance, setImmediate, types,
    APPLICATION_BUNDLE_INVENTORY_PATH: deploymentEnvelope.APPLICATION_BUNDLE_INVENTORY_PATH,
    DEPLOYMENT_ENVELOPE_LIMITS: deploymentEnvelope.DEPLOYMENT_ENVELOPE_LIMITS,
    isHex64: strictJson.isHex64, serviceNativeIdentityFingerprint: lifecycle.serviceNativeIdentityFingerprint,
    validateServiceArtifactBinding: lifecycle.validateServiceArtifactBinding,
    validateServiceRoles: lifecycle.validateServiceRoles, assertPinnedDeploymentManifest,
    inspectLinuxCandidate, readLinuxPublicationSelection, scanLinuxPublicationTree, SERVICE_COMPATIBILITY_LIMITS });
}

function compileSession(inspectLinuxSuccessorPublication) {
  const source = readFileSync(new URL('../src/service-linux-successor-session.js', import.meta.url), 'utf8');
  const start = source.indexOf('const KEY = ');
  if (start < 0) throw new Error('successor session test source anchor');
  const body = source.slice(start).replaceAll('export function openLinuxSuccessorSession', 'function openLinuxSuccessorSession')
    .replaceAll('export function inspectLinuxSuccessorPublicationForSession', 'function inspectLinuxSuccessorPublicationForSession')
    .replaceAll('export function consumeLinuxSuccessorPublicationReceipt', 'function consumeLinuxSuccessorPublicationReceipt');
  const compile = runInThisContext(`(dependencies) => {
    const { createHash, AsyncLocalStorage, isDeepStrictEqual, types, isHex64, parseCanonicalJsonBytes,
      parseStrictJsonBytes, validateServiceStoreRegistration, successorNativeContract,
      inspectLinuxSuccessorPublication } = dependencies;
    const LINUX_SUCCESSOR_SESSION_REFUSED = 'SERVICE_LINUX_SUCCESSOR_SESSION_REFUSED';
    ${body}
    return { openLinuxSuccessorSession, inspectLinuxSuccessorPublicationForSession,
      consumeLinuxSuccessorPublicationReceipt };
  }`);
  return compile({ createHash, AsyncLocalStorage, isDeepStrictEqual, types, isHex64: strictJson.isHex64,
    parseCanonicalJsonBytes: strictJson.parseCanonicalJsonBytes, parseStrictJsonBytes: strictJson.parseStrictJsonBytes,
    validateServiceStoreRegistration: lifecycle.validateServiceStoreRegistration, successorNativeContract,
    inspectLinuxSuccessorPublication });
}

function roleDescriptors(roles) {
  return Object.freeze(Object.fromEntries(Object.entries(roles).map(([name, uid]) => [name,
    Object.freeze({ kind: 'uid', value: `uid:${uid}` })])));
}

export function externalNative(publications, roles) {
  const roots = publications.map(({ binding, candidate, payloads }) => {
    const rootPath = `/opt/gjc-remote/releases/${binding.artifactFingerprint}`;
    const sdkRootIdentity = { ...binding.directoryIdentity, profile: 'service-sdk-install-directory',
      securitySha256: hash(`successor test SDK root ACL:${binding.artifactFingerprint}`) };
    const objects = new Map([['', { kind: 'directory', identity: sdkRootIdentity, bytes: null }]]);
    return { rootPath, sdkRootIdentity, objects, candidate, payloads };
  });
  if (new Set(roots.map(({ rootPath }) => rootPath)).size !== roots.length) {
    throw new Error('successor fixture roots must be distinct');
  }
  const rootsByPath = new Map(roots.map((root) => [root.rootPath, root]));
  const identities = new Set(roots.map(({ sdkRootIdentity }) => `${sdkRootIdentity.device}:${sdkRootIdentity.inode}`));
  let nextInode = 1000000n;
  const newIdentity = (root, kind, executable = false) => {
    let inode;
    const { device, owner } = root.sdkRootIdentity;
    do { inode = String(nextInode++); } while (identities.has(`${device}:${inode}`));
    identities.add(`${device}:${inode}`);
    return { profile: kind === 'directory' ? 'service-sdk-install-directory' : 'service-sdk-install-file',
      kind: 'linux-service-object-v1', device, inode,
      mode: kind === 'directory' ? 0o040550 : executable ? 0o100550 : 0o100440,
      owner, securitySha256: hash(`${kind}:${inode}`) };
  };
  for (const root of roots) {
    const ensureDirectory = (path) => {
      if (root.objects.has(path)) return;
      const parent = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
      ensureDirectory(parent);
      root.objects.set(path, { kind: 'directory', identity: newIdentity(root, 'directory'), bytes: null });
    };
    for (const entry of root.candidate.inspection.files) {
      const segments = entry.path.split('/');
      for (let index = 1; index < segments.length; index += 1) ensureDirectory(segments.slice(0, index).join('/'));
      root.objects.set(entry.path, { kind: 'file', identity: newIdentity(root, 'file', entry.executablePolicy === 'required'),
        bytes: Buffer.from(root.payloads.get(entry.path)) });
    }
  }
  let nextHandle = 0;
  const handles = new Map();
  const rootListings = [];
  function openRoot(path, profile, observedRoles) {
    const root = rootsByPath.get(path);
    if (!root || profile !== 'sdk-install' || !isDeepStrictEqual(observedRoles, roles)) {
      throw new Error('test external root binding');
    }
    const handle = Object.freeze({ id: ++nextHandle });
    handles.set(handle, root);
    return { handle, absolutePath: path, profile, rootIdentity: structuredClone(root.sdkRootIdentity), absence: null, writes: 0 };
  }
  function readObject(handle, relativePath, mode, maximum) {
    const root = handles.get(handle);
    if (!root || !Number.isSafeInteger(maximum) || maximum < 0 ||
        !['facts', 'directory', 'bytes', 'first-line'].includes(mode)) throw new Error('test external read');
    const item = root.objects.get(relativePath);
    if (mode === 'directory' && relativePath === '') {
      rootListings.push([...rootsByPath].find(([, value]) => value === root)[0]);
    }
    if (!item) return { kind: 'absent', identity: null, entries: null, bytes: null,
      absence: { parentIdentity: structuredClone(root.sdkRootIdentity), missingSegments: [relativePath] }, writes: 0 };
    const entries = item.kind === 'directory'
      ? [...root.objects].filter(([path]) => path !== '' && (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '') === relativePath)
        .map(([path, child]) => ({ name: path.slice(path.lastIndexOf('/') + 1), kind: child.kind,
          identity: structuredClone(child.identity) })).sort((left, right) => strictJson.utf8Compare(left.name, right.name))
      : null;
    let bytes = null;
    if (mode === 'bytes' || mode === 'first-line') {
      if (item.kind !== 'file') throw new Error('test external bytes on directory');
      bytes = Buffer.from(item.bytes);
      if (mode === 'first-line') {
        const newline = bytes.indexOf(10);
        if (newline >= 0) bytes = bytes.subarray(0, newline + 1);
      }
      if (bytes.length > maximum) throw new Error('test external byte limit');
    }
    return { kind: item.kind, identity: structuredClone(item.identity), entries, bytes, absence: null, writes: 0 };
  }
  function readFacts(absolutePath, maximum) {
    const root = roots.find(({ rootPath }) => absolutePath.startsWith(`${rootPath}/`));
    if (!root) throw new Error('test external facts path');
    const relativePath = absolutePath.slice(root.rootPath.length + 1);
    const item = root.objects.get(relativePath);
    if (!item || item.kind !== 'file' || !Number.isSafeInteger(maximum) || maximum < 1 || item.bytes.length > maximum) {
      throw new Error('test external facts unavailable');
    }
    return { kind: 'linux-file-v1', device: item.identity.device, inode: item.identity.inode,
      size: item.bytes.length, sha256: hash(item.bytes), mode: item.identity.mode,
      owner: item.identity.owner, securitySha256: item.identity.securitySha256 };
  }
  function verifyAcl(path, observedRoles, profile) {
    if (!isDeepStrictEqual(observedRoles, roles)) throw new Error('test external ACL roles');
    const root = roots.find(({ rootPath }) => path === rootPath || path.startsWith(`${rootPath}/`));
    if (!root) return false;
    const relativePath = path === root.rootPath ? '' : path.slice(root.rootPath.length + 1);
    const item = root.objects.get(relativePath);
    if (!item) return false;
    const expected = item.kind === 'directory' ? 'service-release-directory'
      : (item.identity.mode & 0o111) !== 0 ? 'service-release-executable' : 'service-release-file';
    return profile === expected;
  }
  return {
    handles,
    rootListings,
    wrap(base) {
      return Object.freeze({ ...base,
        open_service_external_root: openRoot,
        read_service_external_object: readObject,
        read_file_facts_no_follow: readFacts,
        verify_exact_service_acl: verifyAcl,
        close_service_handle(handle) {
          if (handles.has(handle)) {
            handles.delete(handle);
            return undefined;
          }
          return base.close_service_handle(handle);
        },
      });
    },
  };
}

function assembleSuccessorLeaseProof({
  journalInspector = inspectLinuxSuccessorJournal,
  binding,
  originalBinding,
  candidate,
  originalCandidate,
  payloads,
  originalPayloads,
  inspectLinuxSuccessorPublication,
}) {
  if (originalBinding.schemaVersion !== 3 || originalBinding.artifactFingerprint === binding.artifactFingerprint) {
    throw new Error('successor fixture requires a distinct schema-three original binding');
  }
  if (typeof inspectLinuxSuccessorPublication !== 'function' ||
      !(payloads instanceof Map) || !(originalPayloads instanceof Map)) {
    throw new TypeError('successor fixture requires verified candidates and publication inspection');
  }
  const session = compileSession(inspectLinuxSuccessorPublication);
  const floor = compileFloor({ ...floorDependencies(session.consumeLinuxSuccessorPublicationReceipt),
    inspectLinuxSuccessorJournal: journalInspector });
  const models = [];
  function openSession(input) {
    const model = externalNative([
      { binding: originalBinding, candidate: originalCandidate, payloads: originalPayloads },
      { binding, candidate, payloads },
    ], roleDescriptors(input.roles));
    models.push(model);
    return session.openLinuxSuccessorSession({ ...input, native: model.wrap(input.native) });
  }
  function receiptInput(fields) {
    return Object.freeze({ originalCandidate, originalBinding, candidate, binding,
      originalListingFingerprint: fields.originalListingFingerprint ?? null,
      transactionId: fields.transactionId, transactionNonce: fields.transactionNonce,
      preparedFingerprint: fields.preparedFingerprint, reserveObservedFingerprint: fields.reserveObservedFingerprint,
      publicationObservedFingerprint: fields.publicationObservedFingerprint });
  }
  function receiptInputForJournal(entries, overrides = {}) {
    const prepared = entries.find((entry) => entry.action === 'prepared');
    const reserveObserved = entries.find((entry) => entry.action === 'reserve' && entry.substep === 'observed');
    const publicationObserved = entries.find((entry) => entry.action === 'publish-release' && entry.substep === 'observed');
    if (!prepared || !reserveObserved || !publicationObserved ||
        prepared.references?.current?.bindingFingerprint !== originalBinding.bindingFingerprint) {
      throw new Error('successor fixture journal receipt anchor');
    }
    return receiptInput({
      transactionId: prepared.transactionId, transactionNonce: prepared.transactionNonce,
      preparedFingerprint: prepared.transactionFingerprint, reserveObservedFingerprint: reserveObserved.transactionFingerprint,
      publicationObservedFingerprint: publicationObserved.transactionFingerprint, ...overrides });
  }
  function receiptBindings(input) {
    return Object.freeze({ transactionId: input.transactionId, transactionNonce: input.transactionNonce,
      originalBindingFingerprint: input.originalBinding.bindingFingerprint, preparedFingerprint: input.preparedFingerprint,
      reserveObservedFingerprint: input.reserveObservedFingerprint,
      publicationObservedFingerprint: input.publicationObservedFingerprint,
      artifactFingerprint: binding.artifactFingerprint, bindingFingerprint: binding.bindingFingerprint,
      manifestFingerprint: binding.manifestFingerprint, treeFingerprint: binding.treeFingerprint });
  }
  return Object.freeze({ originalCandidate, originalBinding, candidate, binding,
    openLinuxSuccessorSession: openSession,
    inspectLinuxSuccessorPublicationForSession: session.inspectLinuxSuccessorPublicationForSession,
    consumeLinuxSuccessorPublicationReceipt: session.consumeLinuxSuccessorPublicationReceipt,
    reserveLinuxSuccessorFloor: floor.reserveLinuxSuccessorFloor,
    commitLinuxSuccessorFloor: floor.commitLinuxSuccessorFloor,
    receiptInput, receiptInputForJournal, receiptBindings,
    openExternalHandles: () => models.reduce((count, model) => count + model.handles.size, 0),
    externalRootInspections: () => models.flatMap((model) => model.rootListings),
  });
}

export function createSuccessorLeaseProofFromCandidates(input) {
  return assembleSuccessorLeaseProof(input);
}

export function createSuccessorLeaseProof({ publication = null, originalBinding: originalBindingInput = null } = {}) {
  const binding = freezeTree(structuredClone(publication ?? defaultBinding()));
  const originalBinding = freezeTree(structuredClone(originalBindingInput ?? defaultOriginalBinding()));
  const keyPair = generateKeyPairSync('ed25519');
  const pins = new WeakMap();
  const { candidate: originalCandidate, payloads: originalPayloads } = createPinnedCandidate(originalBinding, pins, keyPair);
  const { candidate, payloads } = createPinnedCandidate(binding, pins, keyPair);
  return assembleSuccessorLeaseProof({ binding, originalBinding, candidate, originalCandidate,
    payloads, originalPayloads, inspectLinuxSuccessorPublication: publicationInspector(pins, keyPair) });
}
