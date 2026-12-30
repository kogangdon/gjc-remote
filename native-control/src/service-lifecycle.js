import path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  LINUX_PACKAGE_PROFILE,
  SERVICE_OPERATIONS,
  buildServiceCandidateProof,
  buildServiceFinalProof,
  buildServiceManifest,
  buildServiceManualCleanup,
  buildServiceOldProof,
  buildServicePlatformState,
  buildServiceReferenceRecord,
  buildServiceReferenceSlot,
  buildServiceResourceProof,
  buildServiceStatusReceipt,
  buildServiceTombstone,
  buildServiceTransaction,
  buildServiceTransitionProof,
  isServiceTransactionSettled,
  serviceConfigurationFingerprint,
  serviceKeyForTarget,
  serviceRolesFingerprint,
  validateServiceArtifactBinding,
  validateServiceLifecycleRequest,
  validateServiceNativeIdentity,
  validateServiceTransaction,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { canonicalJsonHash } from '@gjc-remote/shared/strict-json';
import { observeServiceCleanupOutcomeInternal, recordServiceCleanupOutcomeInternal } from './service-store.js';

const MUTATIONS = new Set(['install', 'update', 'rollback', 'uninstall']);
const MANUAL_REASONS = new Set([
  'foreign-resource',
  'hybrid-proof',
  'recreated-resource',
  'torn-protected-state',
  'activation-drift',
  'ambiguous-process-tree',
  'process-tree-overflow',
  'incompatible-predecessor',
  'platform-evidence-gap',
]);
const HEX = /^[0-9a-f]{64}$/;
const NONCE = /^[0-9a-f]{32}$/;
const LINUX_RELEASE_ROOT = '/opt/gjc-remote/releases';
const SAFE_ERROR_CODE = /^(?:SERVICE|DEPLOYMENT|NATIVE|RELEASE|INVENTORY)_[A-Z0-9_]{1,63}$/;
const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const hash = (v) => canonicalJsonHash(v);

function fail(code, operation, writes = 0, cause) {
  const error = new Error(`${operation} failed`);
  error.name = 'ServiceLifecycleError'; error.code = code; error.operation = operation;
  error.writes = Number.isSafeInteger(writes) && writes >= 0 ? writes : 0;
  if (cause !== undefined) error.cause = cause;
  throw error;
}
function required(object, name, operation, ...args) {
  if (!object || typeof object[name] !== 'function') fail('SERVICE_INVALID', operation);
  return object[name](...args);
}
async function requiredAsync(object, name, operation, ...args) {
  return Promise.resolve(required(object, name, operation, ...args));
}
function writesOf(session, serviceController) {
  return (Number.isSafeInteger(session?.writes) ? session.writes : 0) +
    (serviceController !== session && Number.isSafeInteger(serviceController?.writes) ? serviceController.writes : 0);
}
async function settleLifecycleCleanup(subject, session, acquisition, primary, operation, serviceController) {
  const failures = [];
  try { await acquisition?.close?.(); } catch (error) { failures.push(error); }
  try { required(session, 'close', 'close_service_store'); } catch (error) { failures.push(error); }
  const evidence = recordServiceCleanupOutcomeInternal(subject, primary.hasPrimary, primary.value, failures, session, writesOf(session, serviceController), serviceController);
  if (!primary.hasPrimary && (failures.length !== 0 || evidence.writes === null ||
      evidence.cleanup?.blockedUnattempted > 0 || evidence.cleanup?.attemptedUnconfirmed > 0)) {
    fail('SERVICE_MANUAL_CLEANUP', operation, writesOf(session, serviceController));
  }
}
function nonce() { return randomBytes(16).toString('hex'); }
function validHash(v) { return typeof v === 'string' && HEX.test(v); }
function validWindowsRelativePath(value) {
  return typeof value === 'string' && value.length > 0 &&
    !path.win32.isAbsolute(value) && !value.includes('\\') &&
    !value.includes('\0') && value.split('/').every((segment) =>
      segment.length > 0 && segment !== '.' && segment !== '..');
}
function validRelativeEntrypoint(value, platform) {
  return platform === 'win32' ? validWindowsRelativePath(value) :
    typeof value === 'string' && value.length > 0 &&
    Buffer.byteLength(value, 'utf8') <= 4096 && !/[\\\0]/.test(value) &&
    !/^[A-Za-z]:/.test(value) && value.split('/').length <= 64 &&
    value.split('/').every((segment) => segment.length > 0 &&
      segment !== '.' && segment !== '..');
}
function sameWindowsPath(left, right) {
  return typeof left === 'string' && typeof right === 'string' &&
    left.replaceAll('/', '\\').toLowerCase() ===
      right.replaceAll('/', '\\').toLowerCase();
}
function sameArtifactPath(left, right, platform) {
  return platform === 'win32' ? sameWindowsPath(left, right) :
    typeof left === 'string' && left === right;
}
function validArtifactAbsolutePath(value, platform) {
  return typeof value === 'string' && !value.includes('\0') &&
    (platform === 'win32'
      ? value.length <= 32768 && path.win32.isAbsolute(value)
      : Buffer.byteLength(value, 'utf8') < 4096 &&
        !value.includes('\\') && path.posix.isAbsolute(value) &&
        path.posix.normalize(value) === value);
}
function matchesArtifactPath(value, fingerprint, relativePath, platform) {
  return validArtifactAbsolutePath(value, platform) && (platform === 'win32'
    ? value.toLowerCase().endsWith(
      `\\${fingerprint}\\${relativePath.replaceAll('/', '\\')}`.toLowerCase(),
    )
    : value === `${LINUX_RELEASE_ROOT}/${fingerprint}/${relativePath}`);
}
function validAbsoluteEntrypoint(v, platform) {
  return typeof v === 'string' && v.length > 0 &&
    (platform === 'win32' ? /^(?:[A-Za-z]:[\\/]|\\\\)/.test(v) : v.startsWith('/'));
}
function validNonce(v) { return typeof v === 'string' && NONCE.test(v); }
function same(left, right) { try { return hash(left) === hash(right); } catch { return false; } }
function linuxStatusManager(manager) {
  if (manager === null || typeof manager !== 'object' ||
      (Object.getPrototypeOf(manager) !== null && !plain(manager))) return null;
  // parseShowOutput returns a null-prototype string dictionary. Normalize
  // only this known native record, preserving every manager property. Inspect
  // descriptors before reading values: accessors must never execute or change
  // runtime evidence between comparison and receipt construction.
  const descriptors = Object.getOwnPropertyDescriptors(manager);
  const keys = Reflect.ownKeys(descriptors);
  if (!keys.every((key) => typeof key === 'string' && descriptors[key].enumerable &&
      Object.hasOwn(descriptors[key], 'value') && typeof descriptors[key].value === 'string')) return null;
  return Object.fromEntries(keys.map((key) => [key, descriptors[key].value]));
}
function statusProbeFingerprint(probe, platform) {
  try {
    const observation = { ...probe, resourceFingerprint: probe?.resourceFingerprint ?? null, platformPhase: probe?.platformPhase ?? null };
    if (platform === 'linux' && Object.hasOwn(observation, 'manager')) {
      observation.manager = linuxStatusManager(observation.manager);
      if (observation.manager === null) return null;
    }
    if (platform === 'linux' && Object.hasOwn(observation, 'objects')) {
      if (!plain(observation.objects)) return null;
      // Only native Linux object bytes are binary. Encode them losslessly for
      // this private comparison; retain every identity/facts field and keep
      // strict JSON unchanged for durable records and public receipts.
      observation.objects = Object.fromEntries(Object.entries(observation.objects).map(([key, snapshot]) => {
        if (snapshot === null) return [key, null];
        if (!plain(snapshot) || (snapshot.bytes !== null && !Buffer.isBuffer(snapshot.bytes))) throw new TypeError('invalid Linux object bytes');
        return [key, { ...snapshot, bytes: snapshot.bytes === null ? null : snapshot.bytes.toString('hex') }];
      }));
    }
    return hash(observation);
  } catch { return null; }
}
function safeErrorCode(error) {
  try {
    const code = error?.code;
    return typeof code === 'string' && SAFE_ERROR_CODE.test(code) ? code : null;
  } catch { return null; }
}
function knownWritesFrom(value) {
  try {
    const count = value?.writes;
    return Number.isSafeInteger(count) && count >= 0 ? count : 0;
  } catch { return 0; }
}
function safeErrorAmbiguous(error) {
  try { return error?.ambiguous === true; } catch { return false; }
}
function safeErrorAmbiguity(error) {
  try {
    const ambiguous = error?.ambiguous;
    return typeof ambiguous === 'boolean' ? ambiguous : null;
  } catch { return null; }
}
function exactZeroWriteError(error, code, operation) {
  try {
    return error?.code === code && error?.operation === operation &&
      error?.writes === 0 && error?.ambiguous === false;
  } catch { return false; }
}
function safeErrorReason(error) {
  try {
    const reason = error?.reason;
    return typeof reason === 'string' ? reason : null;
  } catch { return null; }
}

function bootFingerprint(platform, bootId) {
  return typeof bootId === 'string' && bootId.length > 0
    ? hash({ kind: `${platform === 'win32' ? 'windows' : 'linux'}-boot/v1`, bootId })
    : null;
}

// Linux's native resource fingerprint is a hash of the complete descriptor
// (unit/drop-in bytes, enablement link, and manager state).  The Linux service controller
// also needs the hash of the primary unit/drop-in bytes for its on-disk CAS;
// these are deliberately different authorities.
function rawResourceSha256(probe, component) {
  const descriptor = probe?.resourceDescriptor;
  if (!plain(descriptor)) return null;
  const field = component === 'bot' ? 'botUnitSha256' : 'dropinSha256';
  const value = descriptor[field];
  return value === null || value === undefined ? null : validHash(value) ? value : null;
}

function releaseFingerprint(value) {
  return value?.applicationManifestFingerprint ?? value?.manifestFingerprint ??
    value?.manifest?.manifestFingerprint ?? null;
}

/* Entrypoints remain signed component-relative names here. Lifecycle
 * planning resolves only an intent; launch paths come from observed location
 * receipts, never an absolute manifest path or the controller's cwd. */
function normalizeEntrypoint(value, component, platform) {
  const manifest = value?.manifest ?? value?.application ?? value?.applicationManifest ?? value;
  const signedPath = manifest?.entrypoints?.[component];
  if (!validRelativeEntrypoint(signedPath, platform) ||
      (value?.entrypointPath !== undefined && value.entrypointPath !== signedPath) ||
      (manifest?.entrypointPath !== undefined && manifest.entrypointPath !== signedPath)) {
    fail('SERVICE_SCOPE_MISMATCH', 'acquire_release');
  }
  return signedPath;
}

function normalizeRelease(value, request, platform) {
  if (!plain(value)) fail('SERVICE_INVALID', 'acquire_release');
  const manifest = value.manifest ?? value.application ?? value.applicationManifest ?? value;
  const applicationManifestFingerprint = releaseFingerprint(value) ?? releaseFingerprint(manifest);
  const shawl = value.shawlManifest ?? value.shawl?.manifest ?? null;
  const shawlManifestFingerprint = value.shawlManifestFingerprint ?? shawl?.manifestFingerprint ?? null;
  const compatibilityFingerprint = value.compatibilityFingerprint ?? manifest.compatibilityFingerprint ??
    (manifest.compatibility ? hash(manifest.compatibility) : null);
  const releaseSequence = value.releaseSequence ?? manifest.releaseSequence;
  const releaseTreeFingerprint = value.releaseTreeFingerprint ?? manifest.inventory?.treeFingerprint ?? manifest.releaseTreeFingerprint;
  if (!validHash(applicationManifestFingerprint) || (platform === 'win32' && !validHash(shawlManifestFingerprint)) ||
      !Number.isSafeInteger(releaseSequence) || releaseSequence < 1 || !validHash(releaseTreeFingerprint) ||
      !validHash(compatibilityFingerprint)) fail('SERVICE_INVALID', 'acquire_release');
  const entrypointPath = normalizeEntrypoint(value, request.target.component, platform);
  return Object.freeze({
    manifest, shawlManifest: shawl, applicationManifestFingerprint, shawlManifestFingerprint,
    releaseSequence, releaseTreeFingerprint, compatibilityFingerprint, entrypointPath,
  });
}

const LOCATION_INTENT_KEYS = Object.freeze([
  'schemaVersion', 'rootKind', 'artifactFingerprint', 'relativePath',
  'absoluteRoot', 'absolutePath', 'anchorIdentityFingerprint',
  'missingSegments', 'existingDirectoryIdentity', 'intentFingerprint', 'writes',
]);
const LOCATION_BINDING_KEYS = Object.freeze([
  'schemaVersion', 'kind', 'artifactKind', 'rootKind', 'artifactFingerprint',
  'manifestFingerprint', 'treeFingerprint', 'directoryIdentity',
  'directoryIdentityFingerprint', 'bindingFingerprint',
]);
const PUBLISHED_LOCATION_KEYS = Object.freeze([
  'binding', 'schemaVersion', 'publishedPath', 'absolutePath',
  'directoryIdentity', 'fileIdentity', 'fileSha256', 'writes',
]);

function exactPlain(value, keys) {
  return plain(value) && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key));
}

function signedEntrypoint(manifest, component, operation, platform = manifest?.target?.platform ?? 'win32') {
  const value = manifest?.entrypoints?.[component];
  if (!validRelativeEntrypoint(value, platform)) fail('SERVICE_SCOPE_MISMATCH', operation);
  return value;
}

function planApplicationLocation(session, manifest, component, operation) {
  return planArtifactIntent(session, 'application', manifest,
    signedEntrypoint(manifest, component, operation), operation);
}

function planShawlLocation(session, manifest, operation) {
  const relativePath = manifest?.executable?.name;
  if (!validWindowsRelativePath(relativePath)) fail('SERVICE_SCOPE_MISMATCH', operation);
  return planArtifactIntent(session, 'shawl', manifest, relativePath, operation);
}

function planArtifactIntent(session, purpose, manifest, relativePath, operation) {
  const platform = session.platform ?? manifest?.target?.platform;
  const artifactFingerprint = purpose === 'application'
    ? manifest?.archive?.sha256
    : manifest?.executable?.sha256;
  const intent = required(session, 'planArtifactLocation', operation, {
    purpose, manifest, relativePath,
  });
  if (!exactPlain(intent, LOCATION_INTENT_KEYS) ||
      !Object.isFrozen(intent) ||
      intent.schemaVersion !== 1 ||
      intent.rootKind !== (purpose === 'application' ? 'releases' : 'shawl') ||
      !validHash(artifactFingerprint) ||
      intent.artifactFingerprint !== artifactFingerprint ||
      intent.relativePath !== relativePath ||
      !validArtifactAbsolutePath(intent.absoluteRoot, platform) ||
      !validArtifactAbsolutePath(intent.absolutePath, platform) ||
      !validHash(intent.anchorIdentityFingerprint) ||
      !validHash(intent.intentFingerprint) ||
      !Array.isArray(intent.missingSegments) || intent.missingSegments.length === 0 ||
      intent.missingSegments.some((segment) => typeof segment !== 'string' ||
        segment.length === 0 || segment === '.' || segment === '..' ||
        /[\\/\0]/.test(segment) ||
        (platform === 'win32' && segment.includes(':'))) || intent.writes !== 0) {
    fail('SERVICE_PENDING', operation);
  }
  if (!matchesArtifactPath(intent.absolutePath, artifactFingerprint, relativePath, platform) ||
      (platform === 'linux' && (purpose !== 'application' || intent.absoluteRoot !== LINUX_RELEASE_ROOT))) {
    fail('SERVICE_SCOPE_MISMATCH', operation);
  }
  return intent;
}

// The native reader returns the directory that contains the file. Only a file
// directly below the artifact root has the root's own identity.
function windowsContainingDirectory(location, binding, relativePath) {
  const directory = location.directoryIdentity;
  const root = binding.directoryIdentity;
  if (!relativePath.includes('/')) return same(directory, root);
  try {
    validateServiceNativeIdentity(root, 'win32', 'service-release-directory');
    validateServiceNativeIdentity(directory, 'win32', 'service-release-directory');
    validateServiceNativeIdentity(location.fileIdentity, 'win32');
  } catch { return false; }
  return [directory, location.fileIdentity].every((identity) =>
    identity.owner === root.owner && identity.volumeSerial === root.volumeSerial);
}

function publishedArtifactLocation(
  publication,
  manifest,
  artifactKind,
  relativePath,
  operation,
  intent = null,
  version = 1,
) {
  const platform = manifest?.target?.platform ?? 'win32';
  const binding = publication?.binding;
  const rootKind = artifactKind === 'application' ? 'releases' : 'shawl';
  const artifactFingerprint = artifactKind === 'application'
    ? manifest?.archive?.sha256
    : manifest?.executable?.sha256;
  const treeFingerprint = artifactKind === 'application'
    ? manifest?.inventory?.treeFingerprint
    : null;
  if (!exactPlain(publication, ['binding', 'locations']) ||
      !Object.isFrozen(publication) || !Object.isFrozen(publication.locations) ||
      !exactPlain(binding, version === 3
        ? [...LOCATION_BINDING_KEYS, 'evidenceProfile', 'layoutSha256', 'settlementFingerprint']
        : LOCATION_BINDING_KEYS) ||
      binding.schemaVersion !== version || binding.kind !== 'service-artifact-binding' ||
      binding.artifactKind !== artifactKind || binding.rootKind !== rootKind ||
      binding.artifactFingerprint !== artifactFingerprint ||
      binding.manifestFingerprint !== manifest.manifestFingerprint ||
      binding.treeFingerprint !== treeFingerprint ||
      !validHash(binding.directoryIdentityFingerprint) ||
      !validHash(binding.bindingFingerprint) ||
      !Array.isArray(publication.locations)) {
    fail('SERVICE_SCOPE_MISMATCH', operation);
  }
  if (platform === 'linux') {
    try { validateServiceArtifactBinding(binding, platform); }
    catch (error) { fail('SERVICE_SCOPE_MISMATCH', operation, 0, error); }
  }
  const matches = publication.locations.filter((location) =>
    location?.publishedPath === relativePath);
  if (matches.length !== 1) fail('SERVICE_PENDING', operation);
  const location = matches[0];
  if (!exactPlain(location, PUBLISHED_LOCATION_KEYS) ||
      !Object.isFrozen(location) ||
      !same(location.binding, binding) || location.schemaVersion !== 1 ||
      location.publishedPath !== relativePath ||
      !matchesArtifactPath(location.absolutePath, artifactFingerprint, relativePath, platform) ||
      !validHash(location.fileSha256) || location.writes !== 0 ||
      !plain(location.directoryIdentity) ||
      location.directoryIdentity.profile !== 'service-release-directory' ||
      !plain(location.fileIdentity) ||
      (platform === 'win32' && !windowsContainingDirectory(location, binding, relativePath)) ||
      !['service-release-file', 'service-release-executable'].includes(
        location.fileIdentity.profile,
      ) || (artifactKind === 'shawl' &&
        location.fileSha256 !== manifest.executable.sha256)) {
    fail('SERVICE_PENDING', operation);
  }
  if (platform === 'linux') {
    try {
      validateServiceNativeIdentity(binding.directoryIdentity, platform, 'service-release-directory');
      validateServiceNativeIdentity(location.directoryIdentity, platform, 'service-release-directory');
      validateServiceNativeIdentity(location.fileIdentity, platform);
      if (artifactKind !== 'application' ||
          location.directoryIdentity.owner !== binding.directoryIdentity.owner ||
          location.fileIdentity.owner !== binding.directoryIdentity.owner) {
        fail('SERVICE_PENDING', operation);
      }
    } catch (error) {
      fail('SERVICE_PENDING', operation, 0, error);
    }
  }
  if (intent !== null && (!exactPlain(intent, LOCATION_INTENT_KEYS) ||
      intent.relativePath !== relativePath ||
      intent.artifactFingerprint !== binding.artifactFingerprint ||
      intent.rootKind !== binding.rootKind ||
      !sameArtifactPath(intent.absolutePath, location.absolutePath, platform))) {
    fail('SERVICE_STALE', operation);
  }
  return location;
}

function publishedApplicationLocation(publication, manifest, component, operation, intent = null, version = 1) {
  return publishedArtifactLocation(
    publication,
    manifest,
    'application',
    signedEntrypoint(manifest, component, operation),
    operation,
    intent,
    version,
  );
}

function publishedShawlLocation(publication, manifest, operation, intent = null) {
  const relativePath = manifest?.executable?.name;
  if (!validWindowsRelativePath(relativePath)) fail('SERVICE_SCOPE_MISMATCH', operation);
  return publishedArtifactLocation(
    publication,
    manifest,
    'shawl',
    relativePath,
    operation,
    intent,
  );
}

function releaseFromPublication(release, publication, component, operation, intent = null, version = 1) {
  const location = publishedApplicationLocation(
    publication,
    release.manifest,
    component,
    operation,
    intent,
    version,
  );
  return Object.freeze({
    ...release,
    entrypointPath: location.absolutePath,
    entrypointSha256: location.fileSha256,
    publicationReceipts: Object.freeze({
      ...(release.publicationReceipts ?? {}),
      application: Object.freeze({ publication, location }),
    }),
  });
}

function releaseWithShawlPublication(release, manifest, publication, operation, intent = null) {
  const location = publishedShawlLocation(publication, manifest, operation, intent);
  return Object.freeze({
    ...release,
    shawlManifest: manifest,
    supervisorPath: location.absolutePath,
    supervisorSha256: location.fileSha256,
    publicationReceipts: Object.freeze({
      ...(release.publicationReceipts ?? {}),
      shawl: Object.freeze({ publication, location }),
    }),
  });
}

function authenticatedOldRelease(
  session,
  manifest,
  platform,
  operation,
  slot = 'current',
  retainedManifest = null,
  publication = null,
) {
  if (platform !== 'win32' || !manifest?.present) return null;
  if (retainedManifest === null) {
    if (typeof session?.readRetainedDeploymentEnvelope !== 'function') fail('SERVICE_PENDING', operation);
    const retained = required(session, 'readRetainedDeploymentEnvelope', operation, {
      purpose: 'application', manifestFingerprint: manifest.value.applicationManifestFingerprint,
    });
    retainedManifest = retained?.manifest;
  }
  if (!validHash(manifest.value.applicationManifestFingerprint) ||
      retainedManifest?.manifestFingerprint !== manifest.value.applicationManifestFingerprint) {
    fail('SERVICE_PENDING', operation);
  }
  if (publication === null) {
    try {
      publication = required(session, 'readPublicationReceipt', operation, {
        slot, artifactKind: 'application',
      });
    } catch (error) {
      if (error?.code === 'SERVICE_STALE') {
        fail('SERVICE_PENDING', operation, writesOf(session), error);
      }
      throw error;
    }
  }
  const component = manifest.value.component ?? session.component;
  const release = releaseFromPublication({
    manifest: retainedManifest,
    applicationManifestFingerprint: manifest.value.applicationManifestFingerprint,
    shawlManifestFingerprint: manifest.value.shawlManifestFingerprint,
  }, publication, component, operation);
  const shawlFingerprint = manifest.value.shawlManifestFingerprint;
  if (!validHash(shawlFingerprint) ||
      typeof session?.readRetainedDeploymentEnvelope !== 'function') {
    fail('SERVICE_PENDING', operation);
  }
  const retainedShawl = required(session, 'readRetainedDeploymentEnvelope', operation, {
    purpose: 'shawl', manifestFingerprint: shawlFingerprint,
  });
  const shawlManifest = retainedShawl?.manifest;
  if (!plain(shawlManifest) || shawlManifest.manifestFingerprint !== shawlFingerprint) {
    fail('SERVICE_PENDING', operation);
  }
  let shawlPublication;
  try {
    shawlPublication = required(session, 'readPublicationReceipt', operation, {
      slot, artifactKind: 'shawl',
    });
  } catch (error) {
    if (error?.code === 'SERVICE_STALE') {
      fail('SERVICE_PENDING', operation, writesOf(session), error);
    }
    throw error;
  }
  return releaseWithShawlPublication(
    release,
    shawlManifest,
    shawlPublication,
    operation,
  );
}

function authenticatedLinuxStatusMetadata(session, current) {
  const operation = 'status';
  const fingerprint = current.applicationManifestFingerprint;
  if (!validHash(fingerprint) ||
      typeof session.readRetainedDeploymentEnvelope !== 'function') {
    fail('SERVICE_PENDING', operation);
  }
  const retained = required(session, 'readRetainedDeploymentEnvelope', operation, {
    purpose: 'application', manifestFingerprint: fingerprint,
  });
  const manifest = retained?.manifest;
  if (retained?.purpose !== 'application' ||
      retained.manifestFingerprint !== fingerprint ||
      manifest?.manifestFingerprint !== fingerprint) {
    fail('SERVICE_PENDING', operation);
  }
  if (current.component !== session.component || current.serviceKey !== session.serviceKey ||
      current.platform !== session.platform || current.architecture !== session.architecture ||
      manifest.target?.platform !== session.platform ||
      manifest.target?.architecture !== session.architecture) {
    fail('SERVICE_SCOPE_MISMATCH', operation);
  }
  signedEntrypoint(manifest, session.component, operation);
  // The protected reader authenticates the signature/schema, tuple, retained
  // service scope and referenced artifact (or pending transaction/floor).
  // This is metadata authority only: no publication/location or launch path.
  return Object.freeze({ manifest, applicationManifestFingerprint: fingerprint });
}

function oldProof(receipt, platform) {
  if (!receipt?.present) return buildServiceOldProof({ disposition: 'absent', manifestFingerprint: null, resourceProof: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, serviceGeneration: 0, activation: 'disabled-not-startable' }, platform);
  const value = receipt.value;
  return buildServiceOldProof({ disposition: 'stable', manifestFingerprint: value.manifestFingerprint, resourceProof: value.resourceProof, applicationManifestFingerprint: value.applicationManifestFingerprint, shawlManifestFingerprint: value.shawlManifestFingerprint ?? null, serviceGeneration: value.serviceGeneration, activation: 'enabled' }, platform);
}
function candidateProof(release, platform, uninstall = false) {
  return buildServiceCandidateProof(uninstall
    ? { disposition: 'none', applicationManifestFingerprint: null, shawlManifestFingerprint: null, releaseSequence: 0, releaseTreeFingerprint: null, compatibilityFingerprint: null }
    : { disposition: 'release', applicationManifestFingerprint: release.applicationManifestFingerprint, shawlManifestFingerprint: release.shawlManifestFingerprint, releaseSequence: release.releaseSequence, releaseTreeFingerprint: release.releaseTreeFingerprint, compatibilityFingerprint: release.compatibilityFingerprint }, platform);
}
function phaseState(platform, phase) { return buildServicePlatformState(platform, phase); }
function receiptPublication(publication) {
  if (!publication) return null;
  if (Array.isArray(publication.artifacts)) return publication.artifacts;
  if (publication.binding) return [publication.binding];
  if (publication.kind === 'service-artifact-binding') return [publication];
  return null;
}
function combinePublications(...publications) {
  const artifacts = publications.flatMap((publication) => receiptPublication(publication) ?? []);
  return artifacts.length === 0 ? null : { artifacts };
}
function referencesFor(tx, current, previous, provisional = null) {
  const slot = (entry, publication) => {
    if (!entry) return null;
    const artifacts = receiptPublication(publication);
    if (!artifacts || artifacts.length === 0) fail('SERVICE_PENDING', 'publish_references');
    if (tx.platform === 'win32' && entry === current?.value) {
      const kinds = new Set(artifacts.map((artifact) => artifact.artifactKind));
      if (!kinds.has('application') || !kinds.has('shawl')) fail('SERVICE_PENDING', 'publish_references');
    }
    if (tx.platform === 'linux' && tx.component === 'daemon' &&
        !artifacts.some((artifact) => artifact.artifactKind === 'shared-template')) {
      fail('SERVICE_PENDING', 'publish_references');
    }
    return buildServiceReferenceSlot({
      serviceGeneration: entry.serviceGeneration,
      // Rotating current to previous retains the original transaction
      // identity; the successor transaction owns only the new current slot.
      transactionId: entry.transactionId ?? tx.transactionId,
      transactionNonce: entry.transactionNonce ?? tx.transactionNonce,
      artifacts,
    }, { platform: tx.platform, component: tx.component });
  };
  return buildServiceReferenceRecord({ serviceKey: tx.serviceKey, component: tx.component, platform: tx.platform, architecture: tx.architecture, serviceGeneration: tx.serviceGeneration, current: slot(current?.value, current?.publication), previous: slot(previous?.value, previous?.publication), provisional: slot(provisional?.value, provisional?.publication) });
}
// The final records of an update or rollback, built again from what the journal and the old
// manifest hold. They must be the ones that the transaction recorded.
function replacementRecords(head, oldManifest) {
  const { serviceKey, component, platform, architecture, serviceGeneration, old, candidate, transition, final } = head;
  const { configuration, configurationFingerprint, roles, rolesFingerprint } = oldManifest;
  const shared = { serviceKey, component, platform, architecture, serviceGeneration, configurationFingerprint, rolesFingerprint,
    applicationManifestFingerprint: candidate.applicationManifestFingerprint, shawlManifestFingerprint: candidate.shawlManifestFingerprint,
    platformState: phaseState(platform, 'final') };
  const resource = buildServiceResourceProof({ ...shared, operation: head.operation, transactionId: head.transactionId,
    transactionNonce: head.transactionNonce, predecessorResourceProof: old.resourceProof,
    platformResourceFingerprint: transition.expectedAfterResourceFingerprint });
  const manifest = buildServiceManifest({ ...shared, configuration, roles, predecessorManifestFingerprint: old.manifestFingerprint,
    resourceProof: resource.resourceProof });
  if (resource.resourceProof !== final.resourceProof || manifest.manifestFingerprint !== final.manifestFingerprint) {
    fail('SERVICE_STALE', 'recover');
  }
  return { resource, manifest };
}
function startupEvidenceFromProof(startup, probe, manifest, resource, platform, ownership, service, tree, now) {
  if (ownership === 'absent') return 'none';
  if (!startup?.present || !plain(startup.value)) return 'unavailable';
  const proof = startup.value;
  const bindsCurrent = ownership === 'owned' &&
    proof.serviceGeneration === manifest.serviceGeneration &&
    proof.resourceProof === resource.resourceProof &&
    proof.applicationManifestFingerprint === manifest.applicationManifestFingerprint;
  if (!bindsCurrent || (probe.platformPhase ?? probe.platformState?.phase) === 'absent') return 'invalidated';
  const currentBoot = bootFingerprint(platform, probe.bootId);
  if (currentBoot !== null && proof.bootFingerprint !== currentBoot) return 'invalidated';
  if (service === 'running' && tree === 'exact-current' && Number.isSafeInteger(now) && now <= proof.expiresAtMs) {
    return 'fresh-current-epoch';
  }
  return 'historical-current-epoch';
}
function linuxRuntimeService(manager, physicalAbsent) {
  manager = linuxStatusManager(manager);
  if (manager === null || typeof manager.MainPID !== 'string' ||
      !/^(?:0|[1-9][0-9]{0,9})$/.test(manager.MainPID) || Number(manager.MainPID) > 0x7fffffff) {
    fail('SERVICE_PENDING', 'status');
  }
  const pid = Number(manager.MainPID);
  const quiet = ['inactive', 'failed'].includes(manager.ActiveState) && manager.SubState === 'dead' && pid === 0;
  if (manager.LoadState === 'not-found' && physicalAbsent && manager.ActiveState === 'inactive' && quiet) return 'missing';
  if (!physicalAbsent && ['loaded', 'masked'].includes(manager.LoadState)) {
    if (manager.ActiveState === 'active' && manager.SubState === 'running' && pid > 0) return 'running';
    if (quiet) return 'stopped';
  }
  // A transition or contradictory manager tuple is not a stable runtime
  // observation. Do not invent a recovery transaction or emit a clean
  // 'transitioning' receipt (which the public status contract forbids).
  fail('SERVICE_PENDING', 'status');
}
function statusFromProbe(probe, manifest, resource, platform, architecture, now, recovery = 'clean', tx = null, startup = null) {
  if (!plain(probe)) fail('SERVICE_INVALID', 'probe_status');
  const durable = validHash(manifest?.manifestFingerprint) && validHash(resource?.resourceProof) &&
    manifest.resourceProof === resource.resourceProof;
  const observedPhase = probe.platformPhase ?? probe.platformState?.phase;
  const physicalAbsent = observedPhase === 'absent';
  const resourceMatches = validHash(probe.resourceFingerprint) &&
    validHash(resource?.platformResourceFingerprint) &&
    probe.resourceFingerprint === resource.platformResourceFingerprint;
  const explicitOwnership = ['absent', 'owned', 'foreign', 'ambiguous'].includes(probe.ownership)
    ? probe.ownership : null;
  // A missing native resource alongside durable O/R metadata is not a clean
  // absence: it is a torn or manually altered installation.  Only an empty
  // store (or a durable uninstalled state with no current records) is absent.
  const ownership = durable
    ? (explicitOwnership === 'foreign' ? 'foreign' :
      explicitOwnership === 'ambiguous' || explicitOwnership === 'absent' ? 'ambiguous' :
      resourceMatches && !physicalAbsent && !probe.driftReasons?.length ? 'owned' : 'ambiguous')
    : (explicitOwnership === 'foreign' || explicitOwnership === 'ambiguous'
      ? explicitOwnership : recovery !== 'clean' ? 'ambiguous' : physicalAbsent ? 'absent' : 'foreign');
  const serviceSnapshot = plain(probe.service) ? probe.service : null;
  const serviceState = typeof probe.service === 'string' ? probe.service :
    serviceSnapshot?.runtime?.state;
  // Linux platformPhase describes installed configuration/activation, not
  // whether systemd currently has a live main process. Manager evidence is
  // authoritative when present; Windows retains its existing runtime shape.
  const service = platform === 'linux' && Object.hasOwn(probe, 'manager')
    ? linuxRuntimeService(probe.manager, physicalAbsent)
    : ['running', 'stopped', 'missing', 'transitioning', 'unknown'].includes(serviceState)
      ? serviceState
      : physicalAbsent ? 'missing' : platform === 'linux' ? 'unknown' :
        ['trial', 'final-restart-armed'].includes(observedPhase) ? 'transitioning' :
        ['final', 'final-auto'].includes(observedPhase) ? 'running' : 'unknown';
  const platformActivation = plain(probe.platformState) ? probe.platformState.activation : null;
  const phaseActivation = ['final', 'final-auto'].includes(observedPhase) ? 'enabled' :
    ['trial', 'final-restart-armed'].includes(observedPhase) ? 'suppressed-controller-startable' :
    observedPhase === 'created-protected' ? 'disabled-not-startable' : null;
  const activation = ['enabled', 'suppressed-controller-startable', 'disabled-not-startable', 'drifted', 'unknown'].includes(probe.activation)
    ? probe.activation
    : ['enabled', 'suppressed-controller-startable', 'disabled-not-startable', 'drifted', 'unknown'].includes(platformActivation)
      ? platformActivation
      : phaseActivation ?? (physicalAbsent ? 'disabled-not-startable' : 'unknown');
  const treeObservation = probe.tree ?? probe.process?.tree;
  const tree = ['empty', 'exact-current', 'ambiguous', 'overflow', 'unknown'].includes(treeObservation)
    ? treeObservation
    : treeObservation?.processCount === 0 ? 'empty'
      : plain(treeObservation) && validHash(treeObservation.treeFingerprint) ? 'exact-current'
        : physicalAbsent ? 'empty' : 'unknown';
  if (['ambiguous', 'foreign'].includes(ownership) && recovery === 'clean') recovery = 'manual-cleanup';
  const startupEvidence = startupEvidenceFromProof(startup, probe, manifest, resource, platform, ownership, service, tree, now);
  return Object.freeze({ ...buildServiceStatusReceipt({
    component: manifest.component, serviceKey: manifest.serviceKey, platform, architecture,
    serviceGeneration: ownership === 'owned' ? manifest.serviceGeneration : 0,
    manifestFingerprint: ownership === 'owned' ? manifest.manifestFingerprint : null,
    resourceProof: ownership === 'owned' ? resource.resourceProof : null,
    transactionFingerprint: recovery === 'pending' ? tx?.transactionFingerprint ?? null : null,
    ownership, service, activation, tree,
    startupEvidence,
    connectivityObservation: probe.connectivityObservation ?? 'unknown', providerHealth: 'unknown', workspaceHealth: 'unknown',
    supervisorProvenance: platform === 'linux' ? 'not-applicable' : (ownership === 'owned' ? 'project-attested-unsigned-upstream' : 'unknown'),
    recovery, observedAtMs: now,
  }), writes: 0 });
}

export class ServiceLifecycle {
  #options;
  constructor(options = {}) { if (!plain(options)) fail('SERVICE_INVALID', 'create_service_lifecycle'); this.#options = Object.freeze({ ...options }); }
  #platform(request) { return this.#options.platform ?? request?.platform ?? process.platform; }
  #architecture(request) { return this.#options.architecture ?? request?.architecture ?? (process.arch === 'arm64' ? 'arm64' : 'x64'); }
  #preflight(operation, request) {
    if (!this.#options.store) fail('SERVICE_INVALID', 'open_service_store');
    // Status is probe-only. Linux absence uses its narrow manager observer;
    // mutation service controller construction still requires existing durable evidence.
    if (operation !== 'status' && !this.#options.serviceController && typeof this.#options.createServiceController !== 'function') fail('SERVICE_INVALID', 'create_service_driver');
    if (MUTATIONS.has(operation)) {
      if (!this.#options.native) fail('SERVICE_INVALID', 'create_service_driver');
      if (operation !== 'uninstall' && typeof this.#options.observeApplication !== 'function') fail('SERVICE_INVALID', 'run_startup_gate');
      if (operation === 'install' || operation === 'update') {
        if (!this.#options.acquisition && typeof this.#options.createAcquisition !== 'function') fail('SERVICE_INVALID', 'create_service_acquisition');
        if (typeof this.#options.compatibility !== 'function') fail('SERVICE_INVALID', 'verify_compatibility');
      }
      if (operation !== 'uninstall' && typeof this.#options.planResource !== 'function') fail('SERVICE_INVALID', 'plan_resource');
    }
    // Recovery is classified against the durable journal before any edge is
    // replayed. Authorities are gated after classification so unknown/manual
    // outcomes remain write-free while continuation paths fail closed before
    // their first journal or native write.
    if (operation === 'recover' && !this.#options.native) fail('SERVICE_INVALID', 'create_service_driver');
    void request;
  }
  #open(mode, request) {
    const source = this.#options.store;
    if (typeof source === 'function') return source({ mode, request });
    const method = mode === 'read-only' ? 'openReadOnly' : mode === 'recovery' ? 'openRecovery' : 'openMutation';
    return required(source, method, 'open_service_store', request);
  }
  #openMutation(operation, request, platform) {
    const store = this.#options.store;
    const observed = (open) => {
      const attempt = observeServiceCleanupOutcomeInternal(store, open);
      try { return attempt.run(); } catch (error) {
        const evidence = attempt.evidence();
        if (evidence !== null) {
          recordServiceCleanupOutcomeInternal(this, true, error, [], store, evidence.writes);
          if (evidence.writes === null || evidence.cleanup?.blockedUnattempted > 0 || evidence.cleanup?.attemptedUnconfirmed > 0) {
            // Preserve the first refusal and its known lower bound; never retry
            // an apparent virgin store or competing creator after an uncertain close.
            const uncertain = Object.assign(new Error('service store acquisition failed'), {
              code: safeErrorCode(error) ?? 'SERVICE_MANUAL_CLEANUP', operation,
              writes: Math.max(knownWritesFrom(evidence), knownWritesFrom(error)), ambiguous: true,
            });
            throw uncertain;
          }
        }
        throw error;
      }
    };
    try { return observed(() => this.#open('mutation', request)); } catch (error) {
      if (operation !== 'install' ||
          !exactZeroWriteError(error, 'SERVICE_STORE_ABSENT', 'open_service_store')) {
        throw error;
      }
      if (request.expected.serviceGeneration !== 0 || request.expected.resourceProof !== null ||
          request.expected.applicationSequenceFloor !== 0 ||
          (platform === 'win32' && request.expected.shawlSequenceFloor !== 0)) {
        fail('SERVICE_STALE', operation);
      }
      let session;
      try {
        session = observed(() => required(store, 'bootstrap', 'bootstrap_service_store'));
      } catch (bootstrapError) {
        if (!exactZeroWriteError(bootstrapError, 'SERVICE_ALREADY_EXISTS', 'open_service_root')) {
          throw bootstrapError;
        }
        return observed(() => this.#open('mutation', request));
      }
      return session;
    }
  }
  async #serviceController(session, request, release) {
    if (!this.#options.serviceController && typeof this.#options.createServiceController !== 'function') fail('SERVICE_INVALID', 'create_service_driver');
    const context = {
      session, request, release, native: this.#options.native,
      publicationReceipts: release?.publicationReceipts ?? null,
    };
    if (typeof session?.handoffServiceControllerLocks === 'function') {
      context.locks = required(session, 'handoffServiceControllerLocks', 'handoff_driver_locks');
    } else if (typeof this.#options.createServiceController === 'function' || typeof this.#options.serviceController === 'function') {
      fail('SERVICE_INVALID', 'handoff_driver_locks');
    }
    const serviceController = typeof this.#options.serviceController === 'function' ? await this.#options.serviceController(context) : this.#options.serviceController ?? await this.#options.createServiceController(context);
    if (!serviceController || typeof serviceController !== 'object') fail('SERVICE_INVALID', 'create_service_driver');
    return serviceController;
  }
  async #acquisition(session, request) {
    const sourceDescription = request.source ?? this.#options.recoverySource;
    const native = sourceDescription?.kind === 'github-release' ? null : this.#options.native;
    const acquisition = typeof this.#options.acquisition === 'function'
      ? await this.#options.acquisition({ session, request, native, source: sourceDescription })
      : this.#options.acquisition ?? await this.#options.createAcquisition({ session, request, native, source: sourceDescription });
    if (!acquisition || typeof acquisition.readManifests !== 'function' || typeof acquisition.reserve !== 'function' || typeof acquisition.publish !== 'function' || typeof acquisition.close !== 'function') fail('SERVICE_INVALID', 'create_service_acquisition');
    return acquisition;
  }
  #recoveryAuthorities(classifier, phase, operation) {
    if (classifier === 'manual-cleanup' || classifier === 'not-in-trial') return;
    const acquisitionPhase = phase === 'prepared' || phase === 'sequence-reserved';
    const trialContinuation = operation !== 'uninstall' &&
      ['continue', 'resume', 'retrial', 'stop-and-retrial', 'resuppress-and-retrial', 'stop-and-continue', 'resume-activation'].includes(classifier);
    if (acquisitionPhase && (!this.#options.acquisition && typeof this.#options.createAcquisition !== 'function')) fail('SERVICE_PENDING', 'recover');
    if (trialContinuation && typeof this.#options.observeApplication !== 'function') fail('SERVICE_PENDING', 'recover');
    if (acquisitionPhase && typeof this.#options.compatibility !== 'function') fail('SERVICE_PENDING', 'recover');
  }
  #append(session, tx, phase, substep) {
    const journal = required(session, 'readJournal', 'read_service_journal');
    const previous = journal.entries.at(-1);
    return required(session, 'appendJournal', 'append_service_journal', buildServiceTransaction({ ...tx, phase, substep, previousJournalFingerprint: previous?.transactionFingerprint ?? tx.previousJournalFingerprint ?? null }));
  }
  async #persistManual(session, tx, operation, error, serviceController) {
    // A failed manual marker publication leaves the transaction ambiguous. Do
    // not let that secondary failure disappear behind the original error: the
    // caller must receive a bounded manual-cleanup refusal instead.
    const persistFailure = () => {
      const sanitized = new Error(`${operation} failed`);
      sanitized.name = 'ServiceLifecycleError';
      sanitized.code = 'SERVICE_MANUAL_CLEANUP';
      sanitized.operation = operation;
      sanitized.writes = writesOf(session, serviceController);
      sanitized.ambiguous = true;
      throw sanitized;
    };
    if (!tx || typeof session?.publishManualCleanup !== 'function') return persistFailure();
    const code = safeErrorCode(error);
    const requestedReason = safeErrorReason(error);
    // Native service controllers use more detailed drift labels than the shared envelope
    // permits. Preserve recognized reasons and classify every other mismatch
    // as an evidence gap rather than constructing an invalid record.
    let reason = 'platform-evidence-gap';
    if (MANUAL_REASONS.has(requestedReason)) reason = requestedReason;
    else if (requestedReason === null && code === 'SERVICE_ACCESS_DENIED') reason = 'foreign-resource';
    else if (requestedReason === null && safeErrorAmbiguous(error)) reason = 'ambiguous-process-tree';
    const action = reason === 'foreign-resource'
      ? 'remove-foreign-activation'
      : ['ambiguous-process-tree', 'process-tree-overflow'].includes(reason)
        ? 'quiesce-recorded-process-tree'
        : reason === 'recreated-resource'
          ? 'remove-unmarked-resource'
          : reason === 'incompatible-predecessor'
            ? 'restore-recorded-predecessor'
            : 'repair-protected-control-store';
    try {
      const observed = typeof serviceController?.probe === 'function' ? serviceController.probe() : null;
      const latest = session.readJournal().entries.at(-1) ?? tx;
      const observedFingerprint = validHash(observed?.resourceFingerprint) ? observed.resourceFingerprint : null;
      const observedDisposition = observed?.ownership === 'foreign' ? 'foreign'
        : observed?.tree === 'ambiguous' ? 'ambiguous'
          : observedFingerprint === null ? 'torn' : 'hybrid';
      const record = buildServiceManualCleanup({ component: tx.component, serviceKey: tx.serviceKey, platform: tx.platform, architecture: tx.architecture, serviceGeneration: tx.serviceGeneration, transactionId: tx.transactionId, journalFingerprint: latest.transactionFingerprint, phase: latest.phase, reason, operatorAction: action, expectedDisposition: tx.old.disposition === 'absent' ? 'absent' : 'stable-old', expectedOldProofFingerprint: tx.old.oldFingerprint, observedDisposition, observedFingerprint, blockedUntilOperatorAction: true });
      const expected = required(session, 'readManualCleanup', 'read_manual_cleanup');
      const published = await Promise.resolve(session.publishManualCleanup(record, expected));
      // The native store returns a receipt. Treat an absent, malformed, or
      // mismatched receipt as a persistence failure; otherwise callers could
      // report the original operation while no durable manual marker exists.
      if (!plain(published) || published.present !== true || !plain(published.value) ||
          published.value.manualCleanupFingerprint !== record.manualCleanupFingerprint ||
          !same(published.value, record)) {
        return persistFailure();
      }
    } catch {
      return persistFailure();
    }
  }
  async #mutate(operation, request) {
    const platform = this.#platform(request); const architecture = this.#architecture(request);
    try { validateServiceLifecycleRequest(operation, request, { platform, architecture }); } catch (error) { fail('SERVICE_INVALID', operation, 0, error); }
    this.#preflight(operation, request);
    const checks = this.#options.firstInstallChecks;
    const installChecks = platform === 'linux' && operation === 'install' && request.target.component === 'daemon'
      ? checks : undefined;
    const profile = checks?.evidenceProfile;
    const packageInstall = profile === LINUX_PACKAGE_PROFILE;
    if ((installChecks !== undefined && typeof installChecks?.revalidateCompatibility !== 'function') ||
        (profile !== undefined && (!packageInstall || installChecks === undefined || architecture !== 'x64' ||
          request.source.kind !== 'offline' || request.expected.applicationSequenceFloor !== 0))) {
      fail('SERVICE_INVALID', 'recheck_install_compatibility');
    }
    const session = this.#openMutation(operation, request, platform); let serviceController = null; let acquisition = null; let tx = null;
    let finalCompatibilityPending = false;
    const replacing = operation === 'update' || operation === 'rollback';
    let checkReplacement = null;
    const checkInstallWork = () => {
      if (installChecks !== undefined) required(installChecks, 'checkpoint', 'check_first_install');
    };
    const primary = { hasPrimary: false, value: undefined };
    try {
      if (!session || session.component !== request.target.component || session.platform !== platform || session.architecture !== architecture || session.serviceKey !== serviceKeyForTarget(request.target)) fail('SERVICE_SCOPE_MISMATCH', 'open_service_store');
      const current = required(session, 'readManifest', 'read_manifest', 'current');
      const currentResource = required(session, 'readResourceProof', 'read_resource_proof', 'current');
      const references = required(session, 'readReferences', 'read_references');
      const journal = required(session, 'readJournal', 'read_service_journal');
      const manual = required(session, 'readManualCleanup', 'read_manual_cleanup');
      const startup = required(session, 'readStartupProof', 'read_startup_proof');
      // Compare both sequence floors while the session still has the
      // artifact fence and before constructing a service controller or appending the
      // prepared journal edge.
      // Rollback has no caller-supplied floor CAS: its retained publication
      // and the current stable floor witness are admitted together by the
      // store's rollback assertion below.  Do not manufacture a floor CAS
      // from undefined request fields (or mutate a journal before that
      // admission succeeds).
      let floorCas = null;
      if (operation !== 'rollback') {
        const floorInput = { applicationSequenceFloor: request.expected.applicationSequenceFloor };
        if (platform === 'win32') floorInput.shawlSequenceFloor = request.expected.shawlSequenceFloor;
        floorCas = required(session, 'assertFloorCas', 'assert_floor_cas', floorInput);
        if (!plain(floorCas) || !plain(floorCas.application) || !plain(floorCas.application.floor) ||
            !Number.isSafeInteger(floorCas.application.floor.committedSequence) ||
            (platform === 'win32' && (!plain(floorCas.shawl) || !plain(floorCas.shawl.floor) ||
              !Number.isSafeInteger(floorCas.shawl.floor.committedSequence)))) {
          fail('SERVICE_PENDING', operation);
        }
      }
      const siblings = platform === 'linux'
        ? required(session, 'readSiblingReferences', 'read_sibling_references')
        : [];
      if (typeof session.acceptProvisionalMetadata !== 'function' ||
          typeof session.publishCurrentMetadata !== 'function') {
        fail('SERVICE_INVALID', operation);
      }
      if (manual.present || journal.pending !== null || (journal.entries.at(-1) && !isServiceTransactionSettled(journal.entries.at(-1)))) fail(manual.present ? 'SERVICE_MANUAL_CLEANUP' : 'SERVICE_PENDING', operation);
      // The store binds roles/configuration in every durable manifest.  Check
      // that authority before constructing a service controller or appending `prepared`.
      const requestedRolesFingerprint = serviceRolesFingerprint(request.roles, platform);
      if (current.present && (current.value.rolesFingerprint !== requestedRolesFingerprint ||
          !same(current.value.roles, request.roles))) fail('SERVICE_SCOPE_MISMATCH', operation);
      const oldManifest = current.present ? current.value : { serviceGeneration: 0, manifestFingerprint: null, applicationManifestFingerprint: null, shawlManifestFingerprint: null, component: request.target.component, serviceKey: session.serviceKey, platform, architecture, configuration: request.configuration };
      const serviceControllerRequest = request.configuration ? request : { ...request, configuration: oldManifest.configuration };
      if (!serviceControllerRequest.configuration) fail('SERVICE_SCOPE_MISMATCH', operation);
      const boundConfigurationFingerprint = serviceConfigurationFingerprint(serviceControllerRequest.configuration, { component: request.target.component, platform });
      if (current.present && current.value.configurationFingerprint !== boundConfigurationFingerprint) fail('SERVICE_SCOPE_MISMATCH', operation);
      if (currentResource.present && (currentResource.value.rolesFingerprint !== requestedRolesFingerprint || currentResource.value.configurationFingerprint !== boundConfigurationFingerprint)) fail('SERVICE_SCOPE_MISMATCH', operation);
      const oldResource = currentResource.present ? currentResource.value : { resourceProof: null, platformResourceFingerprint: null };
      const old = oldProof(current, platform);
      if (operation === 'install' ? (old.disposition !== 'absent' || request.expected.serviceGeneration !== 0 || request.expected.resourceProof !== null) : (old.disposition !== 'stable' || request.expected.serviceGeneration !== old.serviceGeneration || request.expected.resourceProof !== old.resourceProof || (request.expected.currentManifestFingerprint && request.expected.currentManifestFingerprint !== old.manifestFingerprint))) fail('SERVICE_STALE', operation);
      let release = null; let publicationResult = null; let previousEntry = null; let plannedIntents = null;
      let initialReferences = null;
      if (operation === 'rollback') {
        if (!request.expected.predecessorManifestFingerprint || !references.present || !references.value?.previous) fail('SERVICE_STALE', operation);
        previousEntry = references.value.previous;
        const retained = required(session, 'readRetainedDeploymentEnvelope', 'read_retained_deployment_envelope', { purpose: 'application', manifestFingerprint: request.expected.predecessorManifestFingerprint });
        const retainedManifest = retained?.manifest;
        if (!retainedManifest || retainedManifest.manifestFingerprint !== request.expected.predecessorManifestFingerprint) fail('SERVICE_SCOPE_MISMATCH', operation);
        const previousApplicationPublication = required(session, 'readPublicationReceipt', 'read_publication_receipt', { slot: 'previous', artifactKind: 'application' });
        if (typeof session.assertApplicationRollback !== 'function') fail('SERVICE_PENDING', operation);
        try {
          required(session, 'assertApplicationRollback', 'assert_application_rollback', { manifest: retainedManifest, publication: previousApplicationPublication });
        } catch (error) {
          if (['SERVICE_SCOPE_MISMATCH', 'SERVICE_STALE'].includes(error?.code)) throw error;
          fail('SERVICE_PENDING', operation, writesOf(session, serviceController), error);
        }
        let retainedShawlManifest = null;
        let previousShawlPublication = null;
        if (platform === 'win32') {
          const shawl = required(session, 'readRetainedDeploymentEnvelope', 'read_retained_deployment_envelope', { purpose: 'shawl', manifestFingerprint: previousEntry.artifacts.find((v) => v.artifactKind === 'shawl')?.manifestFingerprint });
          previousShawlPublication = required(session, 'readPublicationReceipt', 'read_publication_receipt', { slot: 'previous', artifactKind: 'shawl' });
          retainedShawlManifest = shawl.manifest;
          if (typeof session.assertShawlRollback !== 'function') fail('SERVICE_PENDING', operation);
          try {
            required(session, 'assertShawlRollback', 'assert_shawl_rollback', { manifest: retainedShawlManifest, publication: previousShawlPublication });
          } catch (error) {
            if (['SERVICE_SCOPE_MISMATCH', 'SERVICE_STALE'].includes(error?.code)) throw error;
            fail('SERVICE_PENDING', operation, writesOf(session, serviceController), error);
          }
        }
        release = normalizeRelease({ manifest: retainedManifest, shawlManifest: retainedShawlManifest, applicationManifestFingerprint: retainedManifest.manifestFingerprint, shawlManifestFingerprint: retainedShawlManifest?.manifestFingerprint ?? (platform === 'win32' ? old.shawlManifestFingerprint : null), releaseSequence: retainedManifest.releaseSequence, releaseTreeFingerprint: retainedManifest.inventory?.treeFingerprint ?? retainedManifest.releaseTreeFingerprint, compatibilityFingerprint: retainedManifest.compatibilityFingerprint ?? hash(retainedManifest.compatibility ?? {}), entrypointPath: retainedManifest.entrypointPath ?? retainedManifest.entrypoints?.[request.target.component] }, request, platform);
        release = releaseFromPublication(
          release,
          previousApplicationPublication,
          request.target.component,
          operation,
        );
        if (platform === 'win32') {
          release = releaseWithShawlPublication(
            release,
            retainedShawlManifest,
            previousShawlPublication,
            operation,
          );
        }
        publicationResult = { application: { publication: previousApplicationPublication } };
        if (platform === 'win32') publicationResult.shawl = { publication: previousShawlPublication };
      } else if (operation !== 'uninstall') {
        acquisition = await this.#acquisition(session, request);
        const manifests = await requiredAsync(acquisition, 'readManifests', 'read_service_acquisition_manifests');
        release = normalizeRelease({ manifest: manifests.application, shawlManifest: manifests.shawl, applicationManifestFingerprint: manifests.application?.manifestFingerprint, shawlManifestFingerprint: manifests.shawl?.manifestFingerprint, releaseSequence: manifests.application?.releaseSequence, releaseTreeFingerprint: manifests.application?.inventory?.treeFingerprint ?? manifests.application?.releaseTreeFingerprint, compatibilityFingerprint: manifests.application?.compatibilityFingerprint ?? (manifests.application?.compatibility ? hash(manifests.application.compatibility) : null), entrypointPath: manifests.application?.entrypointPath ?? manifests.application?.entrypoints?.[request.target.component] }, request, platform);
        const applicationPublication = manifests.applicationPublication ?? null;
        const shawlPublication = platform === 'win32' ? manifests.shawlPublication ?? null : null;
        if (packageInstall && applicationPublication !== null) fail('SERVICE_STALE', operation);
        const applicationIntent = applicationPublication === null
          ? planApplicationLocation(session, release.manifest, request.target.component, operation)
          : null;
        const shawlManifest = manifests.shawl;
        const shawlIntent = platform === 'win32' && shawlPublication === null
          ? planShawlLocation(session, shawlManifest, operation)
          : null;
        // The trial plan binds either a native absence intent or a positive
        // protected publication to the signed archive's entrypoint digest.
        // Neither a manifest absolute path nor cwd grants launch authority.
        const entry = manifests.signedEntrypoint;
        if (!exactPlain(entry, ['path', 'sha256', 'size']) || !Object.isFrozen(entry) ||
            entry.path !== signedEntrypoint(release.manifest, request.target.component, operation, platform) ||
            !validHash(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size < 0 ||
            (platform === 'win32' && !validHash(shawlManifest?.executable?.sha256))) {
          fail('SERVICE_PENDING', operation);
        }
        if (applicationPublication !== null) {
          release = releaseFromPublication(release, applicationPublication, request.target.component, operation);
          if (release.entrypointSha256 !== entry.sha256 ||
              (platform === 'linux' && applicationPublication.binding.directoryIdentity.owner !== request.roles.system.value)) {
            fail('SERVICE_SCOPE_MISMATCH', operation);
          }
        }
        if (shawlPublication !== null) release = releaseWithShawlPublication(release, shawlManifest, shawlPublication, operation);
        plannedIntents = { application: applicationIntent, shawl: shawlIntent };
        release = Object.freeze({
          ...release,
          entrypointPath: applicationIntent === null ? release.entrypointPath : applicationIntent.absolutePath,
          entrypointSha256: entry.sha256,
          ...(platform === 'win32' ? {
            shawlManifest,
            supervisorPath: shawlIntent === null ? release.supervisorPath : shawlIntent.absolutePath,
            supervisorSha256: shawlManifest.executable.sha256,
          } : {}),
        });
      }
      // An update has to advance beyond this service's own release. The host-wide number can
      // be higher, for example after a rollback. A wrong number is refused before `prepared`.
      let ownSequence = null;
      if (operation === 'update') {
        const own = required(session, 'readRetainedDeploymentEnvelope', 'read_retained_deployment_envelope', { purpose: 'application', manifestFingerprint: old.applicationManifestFingerprint });
        ownSequence = own?.manifest?.releaseSequence;
        if (!Number.isSafeInteger(ownSequence)) fail('SERVICE_PENDING', operation);
        if (release.releaseSequence <= ownSequence) fail('RELEASE_SEQUENCE_NOT_ADVANCING', operation);
      }
      // On Windows the first install of a second component can meet a higher number as well.
      if (operation === 'update' || (operation === 'install' && platform === 'win32')) {
        const { floor } = required(session, 'readApplicationFloor', 'read_application_floor');
        if (release.releaseSequence < floor.highestReservedSequence) fail('RELEASE_SEQUENCE_DOWNGRADE', operation);
        if (release.releaseSequence === floor.highestReservedSequence &&
            release.applicationManifestFingerprint !== floor.highestReservedManifestFingerprint) fail('RELEASE_SEQUENCE_CONFLICT', operation);
        if (platform === 'win32') {
          const { floor: shawlFloor } = required(session, 'readShawlFloor', 'read_shawl_floor');
          const { releaseSequence, manifestFingerprint } = release.shawlManifest;
          if (releaseSequence < shawlFloor.highestReservedSequence) fail('RELEASE_SEQUENCE_DOWNGRADE', operation);
          if (releaseSequence === shawlFloor.highestReservedSequence &&
              manifestFingerprint !== shawlFloor.highestReservedManifestFingerprint) fail('RELEASE_SEQUENCE_CONFLICT', operation);
          // The references cannot name one application release with two supervisor manifests.
          const retained = (kind) => references.value?.previous?.artifacts.find(({ artifactKind }) => artifactKind === kind)?.manifestFingerprint;
          if (retained('application') === release.applicationManifestFingerprint &&
              retained('shawl') !== manifestFingerprint) fail('SERVICE_SCOPE_MISMATCH', operation);
        }
      }
      if (replacing && platform === 'win32') {
        // Linux compares its releases in the bot host. A candidate is verified when it is acquired.
        for (const slot of operation === 'rollback' ? ['current', 'previous'] : ['current']) {
          required(session, 'verifyInstalledNativeControl', 'verify_installed_native_control', { slot });
        }
      }
      const beforeResource = operation === 'install' ? null : oldResource.platformResourceFingerprint;
      if (operation !== 'install' && !validHash(beforeResource)) fail('SERVICE_SCOPE_MISMATCH', operation);
      const planned = operation === 'uninstall' ? null : await this.#options.planResource({ operation, request, release, old, session, platform, architecture });
      const validPlanPart = (part) => plain(part) && Object.keys(part).length === 2 && validHash(part.resourceFingerprint) && plain(part.resourceDescriptor) && Object.keys(part.resourceDescriptor).length > 0;
      if (operation !== 'uninstall' && (!plain(planned) || Object.keys(planned).length !== 2 || !validPlanPart(planned.trial) || !validPlanPart(planned.final))) fail('SERVICE_INVALID', 'plan_resource');
      const trialResource = operation === 'uninstall' ? beforeResource : planned.trial.resourceFingerprint;
      const finalResource = operation === 'uninstall' ? null : planned.final.resourceFingerprint;
      // Own the service controller (and its cleanup ledger) before the first pre-host-state
      // scope acquisition. A failure here cannot create the daemon directory.
      if (installChecks !== undefined) {
        serviceController = await this.#serviceController(session, serviceControllerRequest, release);
        checkInstallWork();
        const baseline = required(serviceController, 'probeInitialInstall', 'probe_initial_install');
        if (!plain(baseline) || baseline.platformPhase !== 'absent') fail('SERVICE_STALE', operation, writesOf(session, serviceController));
      }
      // No prepared journal or provisional metadata yet. An admitted host can
      // already have counted its separate daemon-state initialization writes.
      if (operation !== 'uninstall' && operation !== 'rollback') {
        await this.#options.compatibility({ operation, request, release, old, session });
      }
      checkInstallWork();
      const generation = old.serviceGeneration + 1;
      const candidate = candidateProof(release, platform, operation === 'uninstall');
      const transactionId = request.transactionId ?? `svc-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const transactionNonce = nonce();
      const configuration = request.configuration ?? oldManifest.configuration;
      const configurationFingerprint = operation === 'uninstall' ? hash(configuration ?? {}) : serviceConfigurationFingerprint(configuration, { component: request.target.component, platform });
      const rolesFingerprint = serviceRolesFingerprint(request.roles, platform);
      const predictedResource = operation === 'uninstall' ? null : buildServiceResourceProof({ serviceKey: session.serviceKey, component: request.target.component, platform, architecture, operation, serviceGeneration: generation, applicationManifestFingerprint: candidate.applicationManifestFingerprint ?? old.applicationManifestFingerprint, shawlManifestFingerprint: candidate.shawlManifestFingerprint ?? old.shawlManifestFingerprint, configurationFingerprint, rolesFingerprint, transactionId, transactionNonce, predecessorResourceProof: old.resourceProof, platformResourceFingerprint: finalResource, platformState: phaseState(platform, 'final') });
      const provisionalManifest = operation === 'uninstall' ? null : buildServiceManifest({ serviceKey: session.serviceKey, component: request.target.component, platform, architecture, serviceGeneration: generation, applicationManifestFingerprint: candidate.applicationManifestFingerprint, shawlManifestFingerprint: candidate.shawlManifestFingerprint, predecessorManifestFingerprint: operation === 'install' ? null : old.manifestFingerprint, configuration, configurationFingerprint, roles: request.roles, rolesFingerprint, resourceProof: predictedResource.resourceProof, platformState: phaseState(platform, 'final') });
      const transition = buildServiceTransitionProof({ oldFingerprint: old.oldFingerprint, candidateFingerprint: candidate.candidateFingerprint, expectedBeforeResourceFingerprint: operation === 'install' ? null : beforeResource, expectedAfterResourceFingerprint: operation === 'uninstall' ? null : finalResource, platformResourceFingerprint: operation === 'uninstall' ? beforeResource : trialResource, platformState: phaseState(platform, 'trial') }, platform);
      const final = buildServiceFinalProof({ disposition: operation === 'uninstall' ? 'absent' : 'stable', manifestFingerprint: operation === 'uninstall' ? null : provisionalManifest.manifestFingerprint, resourceProof: operation === 'uninstall' ? null : predictedResource.resourceProof, applicationManifestFingerprint: operation === 'uninstall' ? null : candidate.applicationManifestFingerprint, shawlManifestFingerprint: operation === 'uninstall' ? null : candidate.shawlManifestFingerprint, serviceGeneration: operation === 'uninstall' ? 0 : generation, activation: operation === 'uninstall' ? 'disabled-not-startable' : 'enabled' }, platform);
      const prepared = buildServiceTransaction({
        ...(packageInstall ? { schemaVersion: 3, evidenceProfile: LINUX_PACKAGE_PROFILE, publicationEvidence: null } : {}),
        transactionId, transactionNonce, operation, component: request.target.component, serviceKey: session.serviceKey,
        platform, architecture, serviceGeneration: generation, old, candidate, transition, final, phase: 'prepared',
        substep: 'none', previousJournalFingerprint: journal.head?.present ? journal.head.value.transactionFingerprint : null,
      });
      if (operation === 'install' && platform !== 'linux') tx = prepared;
      const serviceControllerRelease = release ?? (operation === 'uninstall'
        ? authenticatedOldRelease(session, current, platform, operation)
        : null);
      if (platform === 'win32' && (!serviceControllerRelease || !validAbsoluteEntrypoint(serviceControllerRelease.entrypointPath, platform) || !validHash(serviceControllerRelease.applicationManifestFingerprint))) {
        fail('SERVICE_PENDING', operation);
      }
      serviceController ??= await this.#serviceController(session, serviceControllerRequest, serviceControllerRelease);
      if (typeof serviceController.probe !== 'function') fail('SERVICE_INVALID', 'probe_mutation');
      // A genuinely absent systemd unit has no complete managed property
      // view. Admit Linux's scoped physical/manager absence before prepared;
      // the service controller rechecks it at the native publication CAS. All managed
      // and Windows probes retain their prepared journal authority.
      const initial = platform === 'linux' && operation === 'install'
        ? required(serviceController, 'probeInitialInstall', 'probe_initial_install') : null;
      if (platform === 'linux' && operation === 'install' &&
          (!plain(initial) || initial.platformPhase !== 'absent')) fail('SERVICE_STALE', operation);
      if (operation === 'uninstall' || replacing) {
        // An open journal blocks every later mutation. Refuse a service that is
        // not the recorded, running one before `prepared`, without any write.
        const installed = required(serviceController, 'probe', 'probe_mutation');
        if (!plain(installed) || installed.platformPhase !== 'final' ||
            installed.resourceFingerprint !== beforeResource ||
            (platform === 'win32' && installed.service?.runtime?.state !== 'running')) {
          fail('SERVICE_STALE', operation, writesOf(session, serviceController));
        }
        if (replacing && platform === 'win32') {
          const installedRelease = authenticatedOldRelease(session, current, platform, operation);
          const expected = { installed: beforeResource, trial: trialResource, final: finalResource };
          checkReplacement = (stopping) => requiredAsync(this.#options, 'checkReplacement', 'check_service_replacement',
            { session, request, release, installed: installedRelease, expected, stopping });
          await checkReplacement(false);
        }
        if (platform === 'win32') {
          // The store binds the trial boundary to the latest transaction, which is
          // still the installation here. Remove the proof first: without its boundary
          // it would close the store. A failure in between leaves the service running
          // and this command repeatable.
          if (startup.present) required(session, 'removeStartupProof', 'remove_startup_proof', startup);
          const boundary = required(session, 'readTrialBoundary', 'read_trial_boundary');
          if (boundary.present) required(session, 'removeTrialBoundary', 'remove_trial_boundary', boundary);
        }
      }
      tx = prepared;
      checkInstallWork();
      this.#append(session, tx, 'prepared', 'none');
      if (operation !== 'uninstall') {
        required(session, 'acceptProvisionalMetadata', 'accept_provisional_metadata', {
          transaction: tx,
          manifest: provisionalManifest,
          resource: predictedResource,
        });
      }
      const observed = initial ?? required(serviceController, 'probe', 'probe_mutation');
      // Linux publication/removal uses the raw unit/drop-in CAS; Windows
      // authenticates the complete SCM resource fingerprint instead.
      const expectedCurrentResource = operation === 'install'
        ? null
        : platform === 'linux'
          ? rawResourceSha256(observed, request.target.component)
          : beforeResource;
      if (operation !== 'install' && !validHash(expectedCurrentResource)) fail('SERVICE_SCOPE_MISMATCH', operation);
      if (operation !== 'install' && observed.resourceFingerprint !== beforeResource) fail('SERVICE_STALE', operation);
      if (operation === 'install' && observed.platformPhase !== 'absent') fail('SERVICE_STALE', operation);
      if (operation !== 'uninstall' && operation !== 'rollback') {
        const appFloor = required(session, 'readApplicationFloor', 'read_application_floor');
        const shawlFloor = platform === 'win32' ? required(session, 'readShawlFloor', 'read_shawl_floor') : null;
        await requiredAsync(acquisition, 'reserve', 'reserve_service_acquisition', { transaction: tx, currentApplicationSequence: ownSequence ?? appFloor.floor.committedSequence, currentShawlSequence: platform === 'win32' ? shawlFloor.floor.committedSequence : null });
        checkInstallWork();
        this.#append(session, tx, 'sequence-reserved', 'observed');
        const reservedJournal = required(session, 'readJournal', 'read_service_journal');
        const reserved = reservedJournal.entries.at(-1);
        try { validateServiceTransaction(reserved); }
        catch (error) { fail('SERVICE_PENDING', operation, writesOf(session, serviceController), error); }
        if (reservedJournal.pending !== null || reserved.phase !== 'sequence-reserved' || reserved.substep !== 'observed' ||
            reservedJournal.head?.present !== true || reservedJournal.head.value.transactionFingerprint !== reserved.transactionFingerprint ||
            reserved.previousJournalFingerprint !== tx.transactionFingerprint ||
            !same(reserved, buildServiceTransaction({ ...tx, phase: 'sequence-reserved', substep: 'observed', previousJournalFingerprint: reserved.previousJournalFingerprint }))) {
          fail('SERVICE_PENDING', operation, writesOf(session, serviceController));
        }
        publicationResult = await requiredAsync(acquisition, 'publish', 'publish_service_acquisition', { transaction: reserved });
        checkInstallWork();
        if (packageInstall) {
          const settled = required(session, 'readJournal', 'read_service_journal');
          const intent = settled.entries.at(-2);
          const observed = settled.entries.at(-1);
          const binding = publicationResult?.application?.publication?.binding;
          try {
            validateServiceTransaction(intent);
            validateServiceTransaction(observed);
            validateServiceArtifactBinding(binding, platform);
          } catch (error) {
            fail('SERVICE_MANUAL_CLEANUP', operation, writesOf(session, serviceController), error);
          }
          const publicationEvidence = intent.publicationEvidence;
          if (settled.pending !== null || settled.head?.present !== true || settled.entries.length !== 4 ||
              !same(settled.entries[0], prepared) || !same(settled.entries[1], reserved) ||
              intent.phase !== 'publication-intent' || intent.schemaVersion !== 3 ||
              !same(intent, buildServiceTransaction({ ...reserved, phase: 'publication-intent', substep: 'intent',
                publicationEvidence, previousJournalFingerprint: reserved.transactionFingerprint })) ||
              !same(observed, buildServiceTransaction({ ...reserved, phase: 'publication-observed', substep: 'observed',
                publicationEvidence, previousJournalFingerprint: intent.transactionFingerprint })) ||
              observed.transactionFingerprint !== settled.head.value?.transactionFingerprint ||
              binding.schemaVersion !== 3 || observed.transactionFingerprint !== binding.settlementFingerprint ||
              publicationEvidence.archiveSha256 !== release.manifest.archive.sha256 ||
              publicationEvidence.archiveSha256 !== binding.artifactFingerprint ||
              publicationEvidence.layoutSha256 !== binding.layoutSha256 ||
              !same(publicationEvidence.sourceIdentity, binding.directoryIdentity)) {
            fail('SERVICE_MANUAL_CLEANUP', operation, writesOf(session, serviceController));
          }
        }
        this.#append(session, tx, 'release-published', 'observed');
        // Publication may already have written immutable bytes. Refuse any
        // divergence before publishing a unit or starting a trial, preserving
        // the cumulative effects and the durable manual-cleanup boundary.
        let bound;
        try {
          bound = releaseFromPublication(release, publicationResult?.application?.publication, request.target.component, operation, plannedIntents.application, tx.schemaVersion);
          if (platform === 'win32') {
            bound = releaseWithShawlPublication(
              bound,
              release.shawlManifest,
              publicationResult?.shawl?.publication,
              operation,
              plannedIntents.shawl,
            );
          }
        } catch (error) {
          fail('SERVICE_MANUAL_CLEANUP', operation, writesOf(session, serviceController), error);
        }
        if (bound.entrypointSha256 !== release.entrypointSha256 ||
            !sameArtifactPath(bound.entrypointPath, release.entrypointPath, platform) ||
            (platform === 'linux' && bound.publicationReceipts.application.publication.binding.directoryIdentity.owner !== request.roles.system.value) ||
            ['application', 'shawl'].some((kind) => release.publicationReceipts?.[kind] &&
              !same(release.publicationReceipts[kind].publication, bound.publicationReceipts[kind].publication)) ||
            (platform === 'win32' && (bound.supervisorSha256 !== release.supervisorSha256 ||
              !sameWindowsPath(bound.supervisorPath, release.supervisorPath)))) {
          fail('SERVICE_MANUAL_CLEANUP', operation, writesOf(session, serviceController));
        }
        release = bound;
        if (installChecks !== undefined) {
          await requiredAsync(installChecks, 'afterPublication', 'verify_published_compatibility',
            { session, request, release, publication: publicationResult.application.publication });
        }
      }
      if (operation !== 'rollback' && operation !== 'uninstall' && !acquisition) fail('SERVICE_INVALID', operation);
      checkInstallWork();
      const provisionalSlot = () => {
        const template = platform === 'linux' && request.target.component === 'daemon'
          ? required(session, 'createSharedTemplateBinding', 'create_shared_template_binding') : null;
        return buildServiceReferenceSlot({
          serviceGeneration: generation, transactionId: tx.transactionId, transactionNonce: tx.transactionNonce,
          artifacts: receiptPublication(combinePublications(
            publicationResult?.application?.publication, publicationResult?.shawl?.publication, template,
          )),
        }, { platform, component: request.target.component });
      };
      if (replacing && operation === 'update') {
        // Protect the new release while the old one stays current. The release before the
        // current one already has a slot, and a record cannot name one release twice.
        const provisional = provisionalSlot();
        const application = (slot) => slot?.artifacts.find(({ artifactKind }) => artifactKind === 'application')?.bindingFingerprint;
        if (application(references.value?.previous) !== application(provisional)) {
          initialReferences = required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({
            serviceKey: session.serviceKey, component: request.target.component, platform, architecture,
            serviceGeneration: old.serviceGeneration, current: references.value?.current ?? null,
            previous: references.value?.previous ?? null, provisional,
          }), references);
        }
      }
      this.#append(session, tx, 'transition-marker-intent', 'intent');
      if (operation === 'uninstall') {
        // The Linux controller acts only on observed heads and records only its own
        // steps. The probe above observed the resource, and the published receipt
        // below the tombstone. The Windows controller records both edges itself.
        if (platform === 'linux') this.#append(session, tx, 'transition-marker-intent', 'observed');
        await requiredAsync(serviceController, 'stopAndQuiesce', 'stop_and_quiesce', { expectedResourceFingerprint: beforeResource });
        this.#append(session, tx, 'tombstoned', 'intent');
        const tombstone = buildServiceTombstone({ component: request.target.component, serviceKey: session.serviceKey, platform, architecture, serviceGeneration: generation, transactionId: tx.transactionId, transactionFingerprint: session.readJournal().entries.at(-1).transactionFingerprint, resourceProof: old.resourceProof, currentManifestFingerprint: old.manifestFingerprint, applicationSequenceFloor: floorCas.application.floor.committedSequence, shawlSequenceFloor: platform === 'win32' ? floorCas.shawl.floor.committedSequence : null });
        required(session, 'publishTombstone', 'publish_tombstone', tombstone, required(session, 'readTombstone', 'read_tombstone'));
        if (platform === 'linux') this.#append(session, tx, 'tombstoned', 'observed');
        await requiredAsync(serviceController, 'removeResource', 'remove_resource', platform === 'linux' ? { expectedCurrentSha256: expectedCurrentResource, siblings } : { expectedResourceFingerprint: beforeResource });
        if (platform === 'linux' && startup.present) required(session, 'removeStartupProof', 'remove_startup_proof', startup);
        // Recovery may remove the older pair only while the references still name it.
        this.#removePair(session, 'previous');
        const empty = buildServiceReferenceRecord({ serviceKey: session.serviceKey, component: request.target.component, platform, architecture, serviceGeneration: generation, current: null, previous: null, provisional: null });
        required(session, 'publishReferences', 'publish_references', empty, references);
        this.#append(session, tx, 'references-released', 'observed');
        this.#removePair(session, 'current');
      } else {
        if (replacing) {
          // The old service stops with its own configuration. Only then is that replaced.
          this.#append(session, tx, 'transition-marker-intent', 'observed');
          // The publication took time. A configuration that has changed since would be refused
          // only after the stop, and then nothing could start the old service again.
          if (checkReplacement !== null) await checkReplacement(true);
          const stopped = await requiredAsync(serviceController, 'stopAndQuiesce', 'stop_and_quiesce', { expectedResourceFingerprint: beforeResource });
          // Windows can restart a terminated service by itself, also while it is being
          // configured. The old configuration stays, so the old service can come back.
          if (platform === 'win32' && stopped?.forced !== false) fail('SERVICE_PENDING', operation, writesOf(session, serviceController));
        }
        const suppressed = { phase: replacing ? 'resource-published' : 'transition-marker-intent', release: { entrypointPath: release.entrypointPath, applicationManifestFingerprint: release.applicationManifestFingerprint }, expectedCurrentSha256: expectedCurrentResource };
        if (platform === 'linux') suppressed.siblings = siblings;
        const published = await requiredAsync(serviceController, 'publishSuppressedResource', 'publish_suppressed_resource', suppressed);
        if (!plain(published) || published.resourceFingerprint !== trialResource || !same(published.resourceDescriptor, planned.trial.resourceDescriptor)) fail('SERVICE_MANUAL_CLEANUP', operation);
        if (operation === 'install') {
          // Protect the observed release, and for a Linux daemon the shared template
          // that the suppressed resource has now established, before starting a
          // trial; final publication may only promote this exact slot by CAS.
          const provisional = provisionalSlot();
          initialReferences = required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({
            serviceKey: session.serviceKey, component: request.target.component, platform, architecture,
            serviceGeneration: old.serviceGeneration, current: null, previous: null, provisional,
          }), references);
        }
        if (installChecks !== undefined) await requiredAsync(installChecks, 'armWitness', 'arm_install_witness', { session, request, release, planned, tx });
        checkInstallWork();
        const trial = await requiredAsync(serviceController, 'startTrial', 'start_trial', { expectedResourceFingerprint: trialResource });
        if (!plain(trial) || trial.resourceFingerprint !== trialResource) fail('SERVICE_MANUAL_CLEANUP', operation);
        await requiredAsync(serviceController, 'runStartupGate', 'run_startup_gate', { trial, observeApplication: this.#options.observeApplication });
        if (installChecks !== undefined) await requiredAsync(installChecks, 'revalidateWitness', 'recheck_install_witness', trial, 'trial');
        checkInstallWork();
        if (platform === 'linux') await requiredAsync(serviceController, 'armFinalRestart', 'arm_final_restart', { release: { entrypointPath: release.entrypointPath, applicationManifestFingerprint: release.applicationManifestFingerprint }, siblings });
        let activation;
        if (platform === 'linux') {
          if (installChecks !== undefined) await requiredAsync(installChecks, 'revalidateWitness', 'recheck_install_witness', trial, 'final-restart-armed');
          checkInstallWork();
          activation = await requiredAsync(serviceController, 'enableFinal', 'enable_final');
        } else {
          await requiredAsync(serviceController, 'armFinalRestart', 'arm_final_restart');
          activation = await requiredAsync(serviceController, 'enableFinal', 'enable_final');
        }
        finalCompatibilityPending = installChecks !== undefined;
        checkInstallWork();
        if (!plain(activation) || !validHash(activation.resourceFingerprint)) fail('SERVICE_PENDING', operation);
        const activated = activation.resourceFingerprint;
        if (activated !== finalResource || !same(activation.resourceDescriptor, planned.final.resourceDescriptor)) fail('SERVICE_MANUAL_CLEANUP', operation);
        if (installChecks !== undefined) {
          // Enablement follows the last witness phase. Recheck the published SDK
          // after that mutation, before committing any current metadata.
          if (await requiredAsync(installChecks, 'revalidateCompatibility', 'recheck_install_compatibility') !== true) {
            fail('SERVICE_STALE', 'recheck_install_compatibility', writesOf(session, serviceController));
          }
          checkInstallWork();
          finalCompatibilityPending = false;
        }
        const resource = buildServiceResourceProof({ serviceKey: session.serviceKey, component: request.target.component, platform, architecture, operation, serviceGeneration: generation, applicationManifestFingerprint: candidate.applicationManifestFingerprint, shawlManifestFingerprint: candidate.shawlManifestFingerprint, configurationFingerprint, rolesFingerprint, transactionId: tx.transactionId, transactionNonce: tx.transactionNonce, predecessorResourceProof: old.resourceProof, platformResourceFingerprint: activated, platformState: phaseState(platform, 'final') });
        const manifest = buildServiceManifest({ serviceKey: session.serviceKey, component: request.target.component, platform, architecture, serviceGeneration: generation, applicationManifestFingerprint: candidate.applicationManifestFingerprint, shawlManifestFingerprint: candidate.shawlManifestFingerprint, predecessorManifestFingerprint: operation === 'install' ? null : old.manifestFingerprint, configuration, configurationFingerprint, roles: request.roles, rolesFingerprint, resourceProof: resource.resourceProof, platformState: phaseState(platform, 'final') });
        if (operation !== 'install') {
          // Rotate the predecessor pair in the same resource-then-manifest
          // order used by the store's pair publication contract. The store never
          // replaces the older pair, so it is removed first.
          this.#removePair(session, 'previous');
          required(session, 'publishResourceProof', 'publish_resource_proof', 'previous', oldResource, required(session, 'readResourceProof', 'read_resource_proof', 'previous'));
          required(session, 'publishManifest', 'publish_manifest', 'previous', oldManifest, required(session, 'readManifest', 'read_manifest', 'previous'));
        }
        required(session, 'publishCurrentMetadata', 'publish_current_metadata', { transaction: tx, manifest, resource, expectedManifest: current, expectedResource: currentResource });
        const currentPublication = combinePublications(publicationResult?.application?.publication ?? publicationResult?.application, publicationResult?.shawl?.publication ?? publicationResult?.shawl);
        const previousPublication = references.present ? { artifacts: references.value.current?.artifacts } : null;
        const previousValue = operation === 'install' ? null : {
          ...oldManifest,
          transactionId: references.value.current?.transactionId ?? null,
          transactionNonce: references.value.current?.transactionNonce ?? null,
        };
        const templatePublication = platform === 'linux' && request.target.component === 'daemon'
          ? (typeof session.createSharedTemplateBinding === 'function'
            ? required(session, 'createSharedTemplateBinding', 'create_shared_template_binding')
            : fail('SERVICE_PENDING', 'create_shared_template_binding'))
          : null;
        const refs = referencesFor(tx, { value: manifest, publication: combinePublications(currentPublication, templatePublication) }, operation === 'install' ? null : { value: previousValue, publication: previousPublication });
        required(session, 'publishReferences', 'publish_references', refs, initialReferences ?? references);
      }
      this.#append(session, tx, 'committed', 'observed');
      return Object.freeze({ operation, transactionId: tx.transactionId, transactionFingerprint: tx.transactionFingerprint, serviceGeneration: generation, writes: writesOf(session, serviceController) });
    } catch (error) {
      try {
      const errorCode = safeErrorCode(error);
      if (tx && (finalCompatibilityPending || safeErrorAmbiguous(error) || errorCode === 'SERVICE_MANUAL_CLEANUP' || errorCode === 'SERVICE_SCOPE_MISMATCH' || errorCode === 'SERVICE_STALE')) await this.#persistManual(session, tx, operation, error, serviceController);
      if (!finalCompatibilityPending && error?.name === 'ServiceLifecycleError') throw error;
      const wrapped = new Error(`${operation} failed`);
      wrapped.name = 'ServiceLifecycleError';
      if (errorCode !== null) wrapped.code = errorCode;
      wrapped.operation = operation;
      wrapped.writes = writesOf(session, serviceController);
      const ambiguous = safeErrorAmbiguity(error);
      if (ambiguous !== null) wrapped.ambiguous = ambiguous;
      Object.defineProperty(wrapped, 'cause', { value: error });
      throw wrapped;
      } catch (delivered) {
        primary.hasPrimary = true; primary.value = delivered;
        throw delivered;
      }
    } finally { await settleLifecycleCleanup(this, session, acquisition, primary, operation, serviceController); }
  }
  async install(request) { return this.#mutate('install', request); }
  async update(request) { return this.#mutate('update', request); }
  async rollback(request) { return this.#mutate('rollback', request); }
  async uninstall(request) { return this.#mutate('uninstall', request); }
  async #absentStatus(request, platform, architecture) {
    const component = request.target.component;
    const serviceKey = serviceKeyForTarget(request.target);
    if (platform === 'linux') {
      if (typeof this.#options.observeLinuxAbsence !== 'function') fail('SERVICE_PENDING', 'status');
      const observation = await this.#options.observeLinuxAbsence(Object.freeze({ component, serviceKey }));
      if (!plain(observation)) fail('SERVICE_PENDING', 'status');
      const descriptors = Object.getOwnPropertyDescriptors(observation);
      const writesDescriptor = descriptors.writes;
      if (writesDescriptor?.enumerable && Object.hasOwn(writesDescriptor, 'value') &&
          Number.isSafeInteger(writesDescriptor.value) && writesDescriptor.value > 0) {
        // Positive status writes are refusal evidence, not a zero-write
        // observation. The CLI marks any positive status count ambiguous.
        fail('SERVICE_PENDING', 'status', writesDescriptor.value);
      }
      const keys = ['component', 'serviceKey', 'manager', 'writes'];
      if (Reflect.ownKeys(descriptors).length !== keys.length || keys.some((key) =>
        !descriptors[key]?.enumerable || !Object.hasOwn(descriptors[key], 'value'))) fail('SERVICE_PENDING', 'status');
      if (descriptors.component.value !== component || descriptors.serviceKey.value !== serviceKey) fail('SERVICE_SCOPE_MISMATCH', 'status');
      const manager = linuxStatusManager(descriptors.manager.value);
      if (descriptors.writes.value !== 0 || manager === null || Object.keys(manager).length !== 4 ||
          manager.LoadState !== 'not-found' || manager.ActiveState !== 'inactive' ||
          manager.SubState !== 'dead' || manager.MainPID !== '0') fail('SERVICE_PENDING', 'status');
    }
    return Object.freeze({
      ...buildServiceStatusReceipt({
        component, serviceKey, platform, architecture,
        serviceGeneration: 0, manifestFingerprint: null, resourceProof: null,
        transactionFingerprint: null,
        ownership: 'absent', service: 'missing', activation: 'disabled-not-startable', tree: 'empty',
        startupEvidence: 'none', connectivityObservation: 'unknown',
        providerHealth: 'unknown', workspaceHealth: 'unknown',
        supervisorProvenance: platform === 'linux' ? 'not-applicable' : 'unknown',
        recovery: 'clean', observedAtMs: this.#options.clock?.() ?? Date.now(),
      }),
      writes: 0,
    });
  }
  // Keeps the evidence of handles that a refused opening could not close.
  #openObserved(mode, request) {
    const acquisition = observeServiceCleanupOutcomeInternal(this.#options.store, () => this.#open(mode, request));
    try { return { session: acquisition.run(), acquisition }; } catch (error) {
      const evidence = acquisition.evidence();
      if (evidence !== null) recordServiceCleanupOutcomeInternal(this, true, error, [], this.#options.store, evidence.writes);
      throw error;
    }
  }
  async status(request) {
    const platform = this.#platform(request); const architecture = this.#architecture(request);
    try { validateServiceLifecycleRequest('status', request, { platform, architecture }); } catch (error) { fail('SERVICE_INVALID', 'status', 0, error); }
    this.#preflight('status', request);
    const { session, acquisition } = this.#openObserved('read-only', request);
    if (session === null) {
      const evidence = acquisition.evidence();
      let hasPrimary = false; let primary;
      try { return await this.#absentStatus(request, platform, architecture); }
      catch (error) { hasPrimary = true; primary = error; throw error; }
      finally {
        recordServiceCleanupOutcomeInternal(this, hasPrimary, primary, [], evidence === null ? null : this.#options.store, evidence === null ? 0 : evidence.writes);
      }
    }
    let hasPrimary = false; let primary; let serviceController = null;
    try {
      if (session.component !== request.target.component || session.platform !== platform || session.architecture !== architecture || session.serviceKey !== serviceKeyForTarget(request.target)) fail('SERVICE_SCOPE_MISMATCH', 'status');
      const manifest = required(session, 'readManifest', 'read_manifest', 'current');
      const resource = required(session, 'readResourceProof', 'read_resource_proof', 'current');
      if (manifest.present && (manifest.value.rolesFingerprint !== serviceRolesFingerprint(request.roles, platform) || !same(manifest.value.roles, request.roles))) fail('SERVICE_SCOPE_MISMATCH', 'status');
      const journal = required(session, 'readJournal', 'read_service_journal');
      const startup = typeof session.readStartupProof === 'function'
        ? session.readStartupProof()
        : { present: false, value: null };
      const manual = typeof session.readManualCleanup === 'function' ? session.readManualCleanup() : { present: false, value: null };
      // Empty protected state is not manager absence. Linux must query the
      // exact target even after bootstrap, without constructing a mutation
      // service controller or acquiring configuration/launch authority.
      if (!manifest.present && !resource.present &&
          journal.entries.length === 0 && journal.pending === null) {
        if (platform === 'linux' && (manual.present || startup.present)) fail(manual.present ? 'SERVICE_MANUAL_CLEANUP' : 'SERVICE_PENDING', 'status');
        return await this.#absentStatus(request, platform, architecture);
      }
      // A committed uninstall or a withdrawn install is recorded absence, handled like an
      // empty store: Windows reports it from the protected records without a query of the
      // SCM, and Linux still asks systemd for the exact unit.
      const settled = journal.entries.at(-1);
      if (!manifest.present && !resource.present && !manual.present && !startup.present &&
          journal.pending === null && (settled?.phase === 'withdrawn' ||
            (settled?.phase === 'committed' && settled.final?.disposition === 'absent'))) {
        return await this.#absentStatus(request, platform, architecture);
      }
      // An unfinished first install has no manifest, so there is no recorded configuration
      // to compare a Linux unit with. The request is valid; the open recovery is the answer.
      if (platform === 'linux' && !manifest.present &&
          (manual.present || journal.pending !== null || (settled && settled.phase !== 'committed'))) {
        fail(manual.present ? 'SERVICE_MANUAL_CLEANUP' : 'SERVICE_PENDING', 'status');
      }
      const persistedConfiguration = manifest.present ? manifest.value.configuration : undefined;
      const statusRelease = manifest.present
        ? platform === 'linux'
          ? authenticatedLinuxStatusMetadata(session, manifest.value)
          : authenticatedOldRelease(session, manifest, platform, 'status')
        : null;
      if (platform === 'win32' && (!statusRelease || !validHash(statusRelease.applicationManifestFingerprint))) fail('SERVICE_PENDING', 'status');
      const statusRequest = persistedConfiguration && !request.configuration
        ? { ...request, configuration: persistedConfiguration }
        : request;
      serviceController = await this.#serviceController(session, statusRequest, statusRelease);
      // Pin the first byte/identity evidence before awaiting another probe:
      // Buffer-bearing native snapshots are not themselves deeply immutable.
      const firstFingerprint = statusProbeFingerprint(await requiredAsync(serviceController, 'probe', 'probe_status'), platform);
      const second = await requiredAsync(serviceController, 'probe', 'probe_status');
      if (firstFingerprint === null || firstFingerprint !== statusProbeFingerprint(second, platform)) fail('SERVICE_PENDING', 'status');
      const fallback = { component: request.target.component, serviceKey: session.serviceKey, serviceGeneration: 0, manifestFingerprint: null };
      const currentManifest = manifest.present ? manifest.value : fallback;
      const latest = journal.entries.at(-1);
      const pending = journal.pending !== null || (latest && !isServiceTransactionSettled(latest));
      const recovery = manual.present ? 'manual-cleanup' : pending ? 'pending' : 'clean';
      const evidenceProbe = manifest.present && resource.present
        ? second
        : second?.ownership === 'owned' ? { ...second, ownership: 'ambiguous' } : second;
      return statusFromProbe(evidenceProbe, currentManifest, resource.present ? resource.value : { resourceProof: null }, platform, architecture, this.#options.clock?.() ?? Date.now(), recovery, pending ? (journal.pending ?? latest) : null, startup);
    } catch (error) {
      hasPrimary = true; primary = error;
      throw error;
    } finally {
      let cleanupFailed = false; let cleanupError;
      try { required(session, 'close', 'close_service_store'); } catch (error) {
        cleanupFailed = true; cleanupError = error;
      }
      const evidence = recordServiceCleanupOutcomeInternal(this, hasPrimary, primary, cleanupFailed ? [cleanupError] : [], session, writesOf(session, serviceController), serviceController);
      if (!hasPrimary) {
        if (cleanupFailed || evidence.writes === null || evidence.cleanup?.blockedUnattempted > 0 ||
            evidence.cleanup?.attemptedUnconfirmed > 0) fail('SERVICE_MANUAL_CLEANUP', 'status', writesOf(session, serviceController));
        // Status may never return its prepared zero-write receipt after a
        // store/service controller (including cleanup) actually recorded protected writes.
        if (writesOf(session, serviceController) !== 0) fail('SERVICE_MANUAL_CLEANUP', 'status', writesOf(session, serviceController));
      }
    }
  }
  async recover(request) {
    const platform = this.#platform(request); const architecture = this.#architecture(request);
    try { validateServiceLifecycleRequest('recover', request, { platform, architecture }); } catch (error) { fail('SERVICE_INVALID', 'recover', 0, error); }
    if (this.#options.interruptedResource !== undefined) return this.#recoverObserved(request, platform, architecture);
    const acceptServiceDisruption = request.acceptServiceDisruption;
    this.#preflight('recover', request); const session = this.#open('recovery', request); let serviceController = null; let replayAcquisition = null; let classified = false;
    const primary = { hasPrimary: false, value: undefined };
    try {
      const journal = required(session, 'readJournal', 'read_service_journal'); const head = journal.entries.at(-1); if (!head || head.transactionId !== request.expected.transactionId || head.transactionFingerprint !== request.expected.journalFingerprint) fail('SERVICE_STALE', 'recover');
      if (journal.pending !== null && journal.pending !== undefined && !same(journal.pending, head)) fail('SERVICE_PENDING', 'recover');
      const committedIndex = journal.entries.reduce((index, entry, position) => entry?.phase === 'committed' ? position : index, -1);
      if (journal.entries.slice(committedIndex + 1).some((entry) => entry?.transactionId !== head.transactionId)) fail('SERVICE_PENDING', 'recover');
      // A journal entry is the recovery authority.  Rebuilding it here also
      // checks all four proof edges (O/C/T/F); accepting a caller-shaped
      // transaction would allow adoption of a different operation.
      let transaction = null;
      try { transaction = buildServiceTransaction(head); } catch { /* classifier may still reconcile protected metadata before refusing */ }
      if (transaction !== null && (!same(transaction, head) || transaction.transactionId !== request.expected.transactionId ||
          transaction.transactionFingerprint !== request.expected.journalFingerprint ||
          transaction.transition.oldFingerprint !== transaction.old.oldFingerprint ||
          transaction.transition.candidateFingerprint !== transaction.candidate.candidateFingerprint ||
          transaction.final.serviceGeneration !== (transaction.operation === 'uninstall' ? 0 : transaction.serviceGeneration))) transaction = null;
      if (head.phase === 'committed') fail('SERVICE_PENDING', 'recover');
      const manifest = required(session, 'readManifest', 'read_manifest', 'current');
      const release = manifest.present
        ? authenticatedOldRelease(session, manifest, platform, 'recover')
        : null;
      if (platform === 'win32' && manifest.present && (!release || !validAbsoluteEntrypoint(release.entrypointPath, platform) || !validHash(release.applicationManifestFingerprint))) fail('SERVICE_PENDING', 'recover');
      // Authenticate the retained candidate, publication root, and protected
      // configuration before constructing a service controller.  A prepared first install
      // has no current manifest, so blindly constructing a Linux/Windows
      // service controller here would pass null configuration/release into platform code.
      let candidateRelease = null;
      let retainedManifest = null;
      let candidatePublication = null;
      let candidateShawlPublication = null;
      let recoveryConfiguration = manifest.present ? manifest.value.configuration : null;
      if (['prepared', 'sequence-reserved'].includes(head.phase) && transaction === null) fail('SERVICE_PENDING', 'recover');
      const candidateFingerprint = transaction?.candidate?.applicationManifestFingerprint ?? null;
      if (candidateFingerprint !== null) {
        if (typeof session.readRetainedDeploymentEnvelope !== 'function') fail('SERVICE_PENDING', 'recover');
        const retained = required(session, 'readRetainedDeploymentEnvelope', 'read_retained_deployment_envelope', {
          purpose: 'application', manifestFingerprint: candidateFingerprint,
        });
        retainedManifest = retained?.manifest ?? null;
        if (!plain(retainedManifest) || retainedManifest.manifestFingerprint !== candidateFingerprint) fail('SERVICE_PENDING', 'recover');
        const candidateSlot = transaction.operation === 'rollback' ? 'previous' : 'provisional';
        if (typeof session.readPublicationReceipt === 'function') {
          try {
            candidatePublication = session.readPublicationReceipt({
              slot: candidateSlot, artifactKind: 'application',
            });
          } catch (error) {
            if (error?.code !== 'SERVICE_STALE') throw error;
          }
        }
        let retainedShawl = null;
        if (transaction.candidate.shawlManifestFingerprint !== null) {
          if (typeof session.readRetainedDeploymentEnvelope !== 'function') fail('SERVICE_PENDING', 'recover');
          const retainedShawlEnvelope = required(session, 'readRetainedDeploymentEnvelope', 'read_retained_deployment_envelope', {
            purpose: 'shawl', manifestFingerprint: transaction.candidate.shawlManifestFingerprint,
          });
          retainedShawl = retainedShawlEnvelope?.manifest ?? null;
          if (!plain(retainedShawl) || retainedShawl.manifestFingerprint !== transaction.candidate.shawlManifestFingerprint) fail('SERVICE_PENDING', 'recover');
          if (platform === 'win32' && typeof session.readPublicationReceipt === 'function') {
            try {
              candidateShawlPublication = session.readPublicationReceipt({
                slot: candidateSlot, artifactKind: 'shawl',
              });
            } catch (error) {
              if (error?.code !== 'SERVICE_STALE') throw error;
            }
          }
        }
        candidateRelease = normalizeRelease({
          manifest: retainedManifest,
          shawlManifest: retainedShawl,
          applicationManifestFingerprint: candidateFingerprint,
          shawlManifestFingerprint: transaction.candidate.shawlManifestFingerprint,
          releaseSequence: transaction.candidate.releaseSequence,
          releaseTreeFingerprint: transaction.candidate.releaseTreeFingerprint,
          compatibilityFingerprint: transaction.candidate.compatibilityFingerprint,
          entrypointPath: retainedManifest.entrypointPath ?? retainedManifest.entrypoints?.[transaction.component],
        }, request, platform);
        if (platform === 'linux') {
          if (candidatePublication === null) fail('SERVICE_PENDING', 'recover');
          candidateRelease = releaseFromPublication(
            candidateRelease, candidatePublication, transaction.component, 'recover',
          );
        }
        if (platform === 'win32') {
          if (candidatePublication === null || candidateShawlPublication === null ||
              retainedShawl === null) {
            // A release-published candidate is not necessarily present in a
            // reference slot yet. Do not substitute current O or an intent
            // path for candidate C; reopening that publication is a separate
            // store-authority slice.
            fail('SERVICE_PENDING', 'recover');
          }
          candidateRelease = releaseFromPublication(
            candidateRelease,
            candidatePublication,
            transaction.component,
            'recover',
          );
          candidateRelease = releaseWithShawlPublication(
            candidateRelease,
            retainedShawl,
            candidateShawlPublication,
            'recover',
          );
        }
        recoveryConfiguration ??= retainedManifest.configuration ?? null;
      }
      if (!recoveryConfiguration && typeof session.readProvisionalMetadata === 'function') {
        const provisional = session.readProvisionalMetadata();
        recoveryConfiguration = provisional?.value?.manifest?.configuration ?? provisional?.manifest?.configuration ?? null;
      }
      if (transaction && (head.phase === 'prepared' || head.phase === 'sequence-reserved') &&
          transaction.operation !== 'uninstall' && transaction.operation !== 'rollback') {
        if (!candidateRelease || !plain(recoveryConfiguration)) fail('SERVICE_PENDING', 'recover');
        let configurationFingerprint;
        try { configurationFingerprint = serviceConfigurationFingerprint(recoveryConfiguration, { component: transaction.component, platform }); } catch { fail('SERVICE_PENDING', 'recover'); }
        const authenticatedFingerprint = manifest.present
          ? manifest.value.configurationFingerprint
          : retainedManifest?.configurationFingerprint ?? null;
        if (!validHash(authenticatedFingerprint) || authenticatedFingerprint !== configurationFingerprint) fail('SERVICE_PENDING', 'recover');
      }
      const recoveryRequest = recoveryConfiguration ? { ...request, configuration: recoveryConfiguration } : request;
      // Bind a fresh service controller to the authenticated candidate release. Passing
      // the persisted predecessor would make SCM/ExecStart probes authenticate
      // the wrong transition state.
      const serviceControllerRelease = candidateRelease ?? release;
      if (transaction && transaction.operation !== 'uninstall' && transaction.operation !== 'rollback' &&
          (!candidateRelease || !recoveryConfiguration)) fail('SERVICE_PENDING', 'recover');
      serviceController = await this.#serviceController(session, recoveryRequest, serviceControllerRelease);
      let classification;
      try {
        classification = required(serviceController, 'recoverTrialState', 'recover_trial_state');
      } catch (error) {
        // Native classifiers intentionally expose only trial/activation
        // heads.  The earlier acquisition heads have their own journal/floor
        // admission below and are not guessed from platform state.
        if (['prepared', 'sequence-reserved', 'release-published'].includes(head.phase) && error?.code === 'SERVICE_PENDING') {
          classification = { classification: 'not-in-trial', phase: head.phase };
        } else throw error;
      }
      if (!plain(classification)) fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
      const recovery = classification.recovery;
      const named = classification.classification;
      if (recovery !== undefined && named !== undefined && recovery !== named) fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
      const classifier = recovery ?? named;
      const known = new Set(['manual-cleanup', 'resume-activation', 'stop-and-continue', 'resuppress-and-retrial', 'retrial', 'stop-and-retrial', 'continue', 'resume', 'not-in-trial']);
      if (!known.has(classifier) || classification.phase !== head.phase) fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
      // `not-in-trial` is an observation, not permission to replay a journal
      // edge. Refuse orchestration replay; classification itself may already
      // have reconciled protected journal or trial-boundary metadata.
      if (classifier === 'not-in-trial') fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
      this.#recoveryAuthorities(classifier, head.phase, transaction?.operation ?? null);
      classified = true;
      if (classifier === 'manual-cleanup') {
        const error = Object.assign(new Error('manual cleanup required'), { code: 'SERVICE_MANUAL_CLEANUP', ambiguous: true, reason: classification.reason });
        await this.#persistManual(session, head, 'recover', error, serviceController);
        fail('SERVICE_MANUAL_CLEANUP', 'recover', writesOf(session, serviceController));
      }
      if (transaction === null) fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));

      const operation = transaction.operation;
      const requireDisruptionAcceptance = () => {
        if (!acceptServiceDisruption) fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
      };
      // Manual handling above and this already-removed uninstall tail are
      // the existing metadata-only continuations. Earlier classifier branches
      // can select stop/start/activation even at a later-looking phase, so
      // phase alone (or a tail advanced by classification) grants no exception.
      const metadataOnly = operation === 'uninstall' &&
        (classifier === 'continue' || classifier === 'resume') &&
        (head.phase === 'resource-removed' || head.phase === 'references-released');
      if (!metadataOnly) requireDisruptionAcceptance();
      let releaseForServiceController = candidateRelease
        ? { entrypointPath: candidateRelease.entrypointPath, applicationManifestFingerprint: candidateRelease.applicationManifestFingerprint }
        : release;
      if ((head.phase === 'prepared' || head.phase === 'sequence-reserved') &&
          transaction.operation !== 'uninstall' && transaction.operation !== 'rollback') {
        await Promise.resolve(this.#options.compatibility({
          operation: transaction.operation, request, release: candidateRelease, old: transaction.old, session,
        }));
      }
      const expectedResource = transaction.transition.platformResourceFingerprint;
      const probe = () => required(serviceController, 'probe', 'probe_recovery');
      const siblings = platform === 'linux' && typeof session.readSiblingReferences === 'function'
        ? required(session, 'readSiblingReferences', 'read_sibling_references') : [];
      let currentHead = head;
      const refresh = () => {
        const latest = required(session, 'readJournal', 'read_service_journal').entries.at(-1);
        if (plain(latest) && latest.transactionId === transaction.transactionId && validHash(latest.transactionFingerprint)) {
          currentHead = latest;
          transaction = latest;
        }
        return currentHead;
      };
      const append = (phase, substep = 'observed') => {
        const next = this.#append(session, transaction, phase, substep);
        currentHead = next;
        transaction = next;
        return next;
      };
      const stop = async () => {
        requireDisruptionAcceptance();
        if (typeof serviceController.stopAndQuiesce !== 'function') fail('SERVICE_PENDING', 'recover');
        const observed = probe();
        const fingerprint = observed?.resourceFingerprint;
        if (!validHash(fingerprint) || (transaction.old.disposition !== 'absent' && fingerprint !== transaction.transition.expectedBeforeResourceFingerprint && fingerprint !== expectedResource)) fail('SERVICE_PENDING', 'recover');
        // stopAndQuiesce authenticates the live service resource fingerprint
        // on both service controllers. Raw unit/drop-in bytes are reserved for Linux
        // publication/removal CAS below.
        const result = await requiredAsync(serviceController, 'stopAndQuiesce', 'stop_and_quiesce', { expectedResourceFingerprint: fingerprint });
        refresh();
        return result;
      };
      const publishSuppressed = async () => {
        requireDisruptionAcceptance();
        if (!releaseForServiceController || typeof serviceController.publishSuppressedResource !== 'function') fail('SERVICE_PENDING', 'recover');
        const observed = probe();
        const expectedCurrentResource = transaction.operation === 'install'
          ? null
          : platform === 'linux'
            ? rawResourceSha256(observed, transaction.component)
            : observed?.resourceFingerprint;
        if (transaction.operation !== 'install' && !validHash(expectedCurrentResource)) fail('SERVICE_PENDING', 'recover');
        const input = { phase: 'transition-marker-intent', release: releaseForServiceController, expectedCurrentSha256: expectedCurrentResource };
        if (platform === 'linux') input.siblings = siblings;
        const result = await requiredAsync(serviceController, 'publishSuppressedResource', 'publish_suppressed_resource', input);
        refresh();
        return result;
      };
      const start = async () => {
        requireDisruptionAcceptance();
        if (typeof serviceController.startTrial !== 'function') fail('SERVICE_PENDING', 'recover');
        const trial = await requiredAsync(serviceController, 'startTrial', 'start_trial', { expectedResourceFingerprint: expectedResource });
        refresh();
        if (!plain(trial) || trial.resourceFingerprint !== expectedResource) fail('SERVICE_PENDING', 'recover');
        if (typeof serviceController.runStartupGate !== 'function' || typeof this.#options.observeApplication !== 'function') fail('SERVICE_PENDING', 'recover');
        const result = await requiredAsync(serviceController, 'runStartupGate', 'run_startup_gate', { trial, observeApplication: this.#options.observeApplication });
        refresh();
        return result;
      };
      const activate = async () => {
        requireDisruptionAcceptance();
        if (typeof serviceController.armFinalRestart !== 'function' || typeof serviceController.enableFinal !== 'function') fail('SERVICE_PENDING', 'recover');
        if (platform === 'linux') {
          await requiredAsync(serviceController, 'armFinalRestart', 'arm_final_restart', { release: releaseForServiceController, siblings });
          refresh();
          requireDisruptionAcceptance();
          const result = await requiredAsync(serviceController, 'enableFinal', 'enable_final', { siblings });
          refresh();
          return result;
        }
        await requiredAsync(serviceController, 'armFinalRestart', 'arm_final_restart');
        refresh();
        requireDisruptionAcceptance();
        const result = await requiredAsync(serviceController, 'enableFinal', 'enable_final');
        refresh();
        return result;
      };
      const finishMetadata = async (activation) => {
        // Metadata is committed only after the native final receipt and exact
        // transaction binding are available.  No receipt is synthesized from
        // the classifier alone.
        if (!plain(activation) || !validHash(activation.resourceFingerprint)) fail('SERVICE_PENDING', 'recover');
        const finalResource = activation.resourceFingerprint;
        if (operation === 'uninstall') fail('SERVICE_PENDING', 'recover');
        if (!validHash(finalResource) || finalResource !== transaction.transition.expectedAfterResourceFingerprint) fail('SERVICE_PENDING', 'recover');
        const current = required(session, 'readManifest', 'read_manifest', 'current');
        const currentResource = required(session, 'readResourceProof', 'read_resource_proof', 'current');
        if (typeof session.publishCurrentMetadata !== 'function' || !candidateRelease || !manifest.present) fail('SERVICE_PENDING', 'recover');
        const configuration = manifest.value.configuration;
        const configurationFingerprint = manifest.value.configurationFingerprint;
        const rolesFingerprint = manifest.value.rolesFingerprint;
        const resource = buildServiceResourceProof({
          serviceKey: transaction.serviceKey, component: transaction.component, platform, architecture,
          operation, serviceGeneration: transaction.serviceGeneration,
          applicationManifestFingerprint: transaction.candidate.applicationManifestFingerprint,
          shawlManifestFingerprint: transaction.candidate.shawlManifestFingerprint,
          configurationFingerprint, rolesFingerprint, transactionId: transaction.transactionId,
          transactionNonce: transaction.transactionNonce, predecessorResourceProof: transaction.old.resourceProof,
          platformResourceFingerprint: finalResource, platformState: phaseState(platform, 'final'),
        });
        if (resource.resourceProof !== transaction.final.resourceProof ||
            transaction.final.applicationManifestFingerprint !== transaction.candidate.applicationManifestFingerprint ||
            transaction.final.serviceGeneration !== transaction.serviceGeneration) fail('SERVICE_PENDING', 'recover');
        const nextManifest = buildServiceManifest({
          serviceKey: transaction.serviceKey, component: transaction.component, platform, architecture,
          serviceGeneration: transaction.serviceGeneration,
          applicationManifestFingerprint: transaction.candidate.applicationManifestFingerprint,
          shawlManifestFingerprint: transaction.candidate.shawlManifestFingerprint,
          predecessorManifestFingerprint: operation === 'install' ? null : transaction.old.manifestFingerprint,
          configuration, configurationFingerprint, roles: request.roles, rolesFingerprint,
          resourceProof: resource.resourceProof, platformState: phaseState(platform, 'final'),
        });
        required(session, 'publishCurrentMetadata', 'publish_current_metadata', { transaction, manifest: nextManifest, resource, expectedManifest: current, expectedResource: currentResource });
        const references = required(session, 'readReferences', 'read_references');
        if (typeof session.publishReferences !== 'function') fail('SERVICE_PENDING', 'recover');
        const applicationPublication = typeof session.readPublicationReceipt === 'function'
          ? (() => { try { return session.readPublicationReceipt({ slot: 'provisional', artifactKind: 'application' }); } catch { return null; } })() : null;
        const shawlPublication = platform === 'win32' && typeof session.readPublicationReceipt === 'function'
          ? (() => { try { return session.readPublicationReceipt({ slot: 'provisional', artifactKind: 'shawl' }); } catch { return null; } })() : null;
        const publication = combinePublications(applicationPublication, shawlPublication);
        const previousManifest = operation === 'install' ? null : required(session, 'readManifest', 'read_manifest', 'previous');
        const previousPublication = operation === 'install' ? null : { artifacts: references.value?.current?.artifacts ?? [] };
        const refs = referencesFor(transaction, { value: nextManifest, publication }, operation === 'install' ? null : { value: previousManifest.present ? previousManifest.value : manifest.value, publication: previousPublication });
        required(session, 'publishReferences', 'publish_references', refs, references);
      };
      const completeTrial = async () => {
        await start();
        const activation = await activate();
        await finishMetadata(activation);
        append('committed');
        return Object.freeze({ operation: 'recover', transactionId: transaction.transactionId, transactionFingerprint: transaction.transactionFingerprint, writes: writesOf(session, serviceController) });
      };
      const transitionObserved = () => currentHead.phase === 'transition-marker-intent' && currentHead.substep === 'observed';

      // The classifier names the only admissible native edge.  Every edge is
      // idempotent in the concrete service controller/store and independently rechecks
      // the transaction head, receipts, locks, and platform CAS.
      if (['prepared', 'sequence-reserved'].includes(head.phase)) {
        // Rollback and uninstall have no acquisition edge.  Replaying an
        // install/update acquisition here could reserve or publish a release
        // unrelated to the recorded transition, so refuse before any write.
        if (transaction.operation === 'rollback' || transaction.operation === 'uninstall') {
          fail('SERVICE_PENDING', 'recover');
        }
        try { replayAcquisition = await this.#acquisition(session, recoveryRequest); } catch (error) {
          if (error?.code === 'SERVICE_INVALID' || error?.code === 'SERVICE_ACQUISITION_INVALID') fail('SERVICE_PENDING', 'recover');
          throw error;
        }
        const acquisition = replayAcquisition;
        if (typeof acquisition.reserve !== 'function' || typeof acquisition.publish !== 'function') fail('SERVICE_PENDING', 'recover');
        const appFloor = required(session, 'readApplicationFloor', 'read_application_floor');
        const shawlFloor = platform === 'win32' ? required(session, 'readShawlFloor', 'read_shawl_floor') : null;
        if (head.phase === 'sequence-reserved') {
          const active = appFloor?.floor?.activeReservation;
          if (!plain(active) || active.transactionId !== transaction.transactionId || active.transactionNonce !== transaction.transactionNonce ||
              active.manifestFingerprint !== transaction.candidate.applicationManifestFingerprint || active.sequence !== transaction.candidate.releaseSequence) fail('SERVICE_PENDING', 'recover');
          if (platform === 'win32') {
            const shawlActive = shawlFloor?.floor?.activeReservation;
            if (!plain(shawlActive) || shawlActive.transactionId !== transaction.transactionId || shawlActive.transactionNonce !== transaction.transactionNonce ||
                shawlActive.manifestFingerprint !== transaction.candidate.shawlManifestFingerprint || shawlActive.sequence !== transaction.candidate.releaseSequence) fail('SERVICE_PENDING', 'recover');
          }
        }
        if (head.phase === 'prepared') {
          await requiredAsync(acquisition, 'reserve', 'reserve_service_acquisition', { transaction, currentApplicationSequence: appFloor.floor.committedSequence, currentShawlSequence: platform === 'win32' ? shawlFloor.floor.committedSequence : null });
          append('sequence-reserved');
        }
        if (head.phase === 'prepared' || head.phase === 'sequence-reserved') {
          const publicationResult = await requiredAsync(acquisition, 'publish', 'publish_service_acquisition', { transaction: buildServiceTransaction({ ...transaction, phase: 'sequence-reserved', substep: 'observed', previousJournalFingerprint: session.readJournal().entries.at(-1).transactionFingerprint }) });
          if (platform === 'win32') {
            if (!same(publicationResult?.application?.manifest, retainedManifest)) {
              fail('SERVICE_SCOPE_MISMATCH', 'recover');
            }
            // candidateRelease was already bound to the authenticated
            // provisional/previous receipt above (recovery refuses without
            // one). This replay confirms the acquisition still reports the
            // exact same publication rather than silently adopting a new one.
            const replayed = releaseFromPublication(
              { ...candidateRelease, publicationReceipts: undefined },
              publicationResult.application.publication,
              transaction.component,
              'recover',
            );
            if (!sameWindowsPath(replayed.entrypointPath, candidateRelease.entrypointPath) ||
                replayed.entrypointSha256 !== candidateRelease.entrypointSha256) {
              fail('SERVICE_STALE', 'recover');
            }
            releaseForServiceController = {
              entrypointPath: candidateRelease.entrypointPath,
              applicationManifestFingerprint: candidateRelease.applicationManifestFingerprint,
            };
          }
          append('release-published');
        }
      }
      if (currentHead.phase === 'release-published') {
        const appFloor = required(session, 'readApplicationFloor', 'read_application_floor');
        const floor = appFloor?.floor;
        if (!plain(floor) || floor.committedManifestFingerprint !== transaction.candidate.applicationManifestFingerprint ||
            floor.committedSequence !== transaction.candidate.releaseSequence ||
            floor.committedTransactionId !== transaction.transactionId ||
            floor.committedTransactionNonce !== transaction.transactionNonce ||
            !validHash(floor.committedTransactionFingerprint)) fail('SERVICE_PENDING', 'recover');
        if (platform === 'win32') {
          const shawlFloor = required(session, 'readShawlFloor', 'read_shawl_floor')?.floor;
          if (!plain(shawlFloor) || shawlFloor.committedManifestFingerprint !== transaction.candidate.shawlManifestFingerprint ||
              shawlFloor.committedTransactionId !== transaction.transactionId || shawlFloor.committedTransactionNonce !== transaction.transactionNonce ||
              !validHash(shawlFloor.committedTransactionFingerprint)) fail('SERVICE_PENDING', 'recover');
        }
      }
      if (classifier === 'stop-and-continue') {
        await stop();
        if (operation !== 'uninstall') {
          if (!transitionObserved() && (currentHead.phase === 'transition-marker-intent' || currentHead.phase === 'quiescent')) await publishSuppressed();
          if (currentHead.phase === 'resource-published') return await completeTrial();
        }
      } else if (classifier === 'continue' || classifier === 'resume') {
        if (operation !== 'uninstall') {
          if (!transitionObserved() && (currentHead.phase === 'transition-marker-intent' || currentHead.phase === 'quiescent')) await publishSuppressed();
          if (currentHead.phase === 'resource-published') return await completeTrial();
        }
      }
      if (currentHead.phase === 'release-published' && operation !== 'uninstall') {
        await publishSuppressed();
        return await completeTrial();
      }
      if (['retrial', 'stop-and-retrial', 'resuppress-and-retrial'].includes(classifier)) {
        if (classifier !== 'retrial') await stop();
        if (classifier === 'resuppress-and-retrial') await publishSuppressed();
        return await completeTrial();
      } else if (classifier === 'resume' && ['trial-start-intent', 'trial-start-observed', 'starting'].includes(head.phase)) {
        return await completeTrial();
      } else if (classifier === 'resume-activation') {
        if (head.phase === 'startup-observed') {
          if (typeof serviceController.runStartupGate !== 'function' || !classification.trial) fail('SERVICE_PENDING', 'recover');
          await requiredAsync(serviceController, 'runStartupGate', 'run_startup_gate', { trial: classification.trial, observeApplication: this.#options.observeApplication });
        }
        const activation = await activate();
        await finishMetadata(activation);
        append('committed');
        return Object.freeze({ operation: 'recover', transactionId: transaction.transactionId, transactionFingerprint: transaction.transactionFingerprint, writes: writesOf(session, serviceController) });
      }
      if (operation !== 'uninstall' && (currentHead.phase === 'stopping' || currentHead.phase === 'quiescent')) {
        if (currentHead.phase === 'stopping') await stop();
        if (!transitionObserved()) await publishSuppressed();
        return await completeTrial();
      }
      if (['stopping', 'quiescent', 'tombstoned', 'resource-removed', 'references-released'].includes(head.phase)) {
        if (head.phase === 'stopping') await stop();
        if (operation === 'uninstall') {
          if (head.phase === 'quiescent' || head.phase === 'stopping') {
            if (typeof session.publishTombstone !== 'function') fail('SERVICE_PENDING', 'recover');
            const appFloor = required(session, 'readApplicationFloor', 'read_application_floor');
            const shawlFloor = platform === 'win32' ? required(session, 'readShawlFloor', 'read_shawl_floor') : null;
            append('tombstoned', 'intent');
            const tombstone = buildServiceTombstone({ component: transaction.component, serviceKey: transaction.serviceKey, platform, architecture, serviceGeneration: transaction.serviceGeneration, transactionId: transaction.transactionId, transactionFingerprint: session.readJournal().entries.at(-1).transactionFingerprint, resourceProof: transaction.old.resourceProof, currentManifestFingerprint: transaction.old.manifestFingerprint, applicationSequenceFloor: appFloor.floor.committedSequence, shawlSequenceFloor: platform === 'win32' ? shawlFloor.floor.committedSequence : null });
            required(session, 'publishTombstone', 'publish_tombstone', tombstone, required(session, 'readTombstone', 'read_tombstone'));
          }
          if (head.phase !== 'resource-removed' && head.phase !== 'references-released') {
            requireDisruptionAcceptance();
            await requiredAsync(serviceController, 'removeResource', 'remove_resource', platform === 'linux' ? { expectedCurrentSha256: rawResourceSha256(probe(), transaction.component), siblings } : { expectedResourceFingerprint: transaction.transition.platformResourceFingerprint });
            append('resource-removed');
          }
          const startup = typeof session.readStartupProof === 'function' ? required(session, 'readStartupProof', 'read_startup_proof') : { present: false, value: null };
          if (startup.present && typeof session.removeStartupProof === 'function') required(session, 'removeStartupProof', 'remove_startup_proof', startup);
          if (head.phase !== 'references-released') {
            const references = required(session, 'readReferences', 'read_references');
            const empty = buildServiceReferenceRecord({ serviceKey: transaction.serviceKey, component: transaction.component, platform, architecture, serviceGeneration: transaction.serviceGeneration, current: null, previous: null, provisional: null });
            required(session, 'publishReferences', 'publish_references', empty, references); append('references-released');
          }
          for (const slot of ['current', 'previous']) { const m = required(session, 'readManifest', 'read_manifest', slot); const r = required(session, 'readResourceProof', 'read_resource_proof', slot); if (m.present) required(session, 'removeManifest', 'remove_manifest', slot, m); if (r.present) required(session, 'removeResourceProof', 'remove_resource_proof', slot, r); }
          append('committed');
          return Object.freeze({ operation: 'recover', transactionId: transaction.transactionId, transactionFingerprint: transaction.transactionFingerprint, writes: writesOf(session, serviceController) });
        }
      }
      fail('SERVICE_PENDING', 'recover', writesOf(session, serviceController));
    } catch (error) {
      try {
      if (!classified || error?.name === 'ServiceLifecycleError') throw error;
      const sanitized = new Error('recover failed');
      sanitized.name = 'ServiceLifecycleError';
      sanitized.code = error?.code === 'SERVICE_MANUAL_CLEANUP' ? 'SERVICE_MANUAL_CLEANUP' : 'SERVICE_PENDING';
      sanitized.operation = 'recover';
      sanitized.writes = writesOf(session, serviceController);
      if (sanitized.code === 'SERVICE_MANUAL_CLEANUP') sanitized.ambiguous = true;
      throw sanitized;
      } catch (delivered) {
        primary.hasPrimary = true; primary.value = delivered;
        throw delivered;
      }
    } finally { await settleLifecycleCleanup(this, session, replayAcquisition, primary, 'recover', serviceController); }
  }
  #removePair(session, slot) {
    const manifest = required(session, 'readManifest', 'read_manifest', slot);
    if (manifest.present) required(session, 'removeManifest', 'remove_manifest', slot, manifest);
    const proof = required(session, 'readResourceProof', 'read_resource_proof', slot);
    if (proof.present) required(session, 'removeResourceProof', 'remove_resource_proof', slot, proof);
  }
  // Only the references and the commit are missing: both records of the installed bot exist.
  #finishInstall(session, head, append) {
    if (head.phase === 'committed') return;
    const references = required(session, 'readReferences', 'read_references');
    if (!references.present) fail('SERVICE_STALE', 'recover');
    if (references.value.current === null) {
      required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({
        serviceKey: head.serviceKey, component: head.component, platform: head.platform, architecture: head.architecture,
        serviceGeneration: head.serviceGeneration, current: references.value.provisional, previous: null, provisional: null,
      }), references);
    }
    append('committed', 'observed');
  }
  // What the trial left. On Windows the startup proof names the boundary, so it goes first.
  #removeTrialRecords(session, head) {
    const startup = required(session, 'readStartupProof', 'read_startup_proof');
    if (startup.present) required(session, 'removeStartupProof', 'remove_startup_proof', startup);
    if (head.platform !== 'win32') return;
    const boundary = required(session, 'readTrialBoundary', 'read_trial_boundary');
    if (boundary.present) required(session, 'removeTrialBoundary', 'remove_trial_boundary', boundary);
  }
  // Gives an unfinished first install up. The published release and its number stay, so the
  // same release can be installed again.
  async #withdrawInstall(session, head, append, resource, { absent, present }) {
    if (head.phase === 'withdrawn') return;
    if (present) {
      append('stopping', 'intent');
      await resource.stop();
    }
    // A stopped Windows service names no process. The next recover needs this record.
    if (head.platform === 'win32') append('quiescent', 'observed');
    if (!absent) await resource.remove();
    this.#removeTrialRecords(session, head);
    this.#removePair(session, 'current');
    const references = required(session, 'readReferences', 'read_references');
    if (references.present && references.value.provisional !== null) {
      required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({
        serviceKey: head.serviceKey, component: head.component, platform: head.platform, architecture: head.architecture,
        serviceGeneration: head.old.serviceGeneration, current: null, previous: null, provisional: null,
      }), references);
    }
    required(session, 'settleWithdrawnSequence', 'settle_withdrawn_sequence');
    append('withdrawn', 'observed');
  }
  // The records of an update or rollback while they are rotated. The old pair is always in
  // one of the two slots.
  #replacedPairs(session, head) {
    const slots = ['current', 'previous'].map((slot) => ({
      manifest: required(session, 'readManifest', 'read_manifest', slot).value,
      resource: required(session, 'readResourceProof', 'read_resource_proof', slot).value,
    }));
    const manifest = slots.find((slot) => slot.manifest?.manifestFingerprint === head.old.manifestFingerprint)?.manifest;
    const resource = slots.find((slot) => slot.resource?.resourceProof === head.old.resourceProof)?.resource;
    if (!manifest || !resource) fail('SERVICE_STALE', 'recover');
    return { old: { manifest, resource }, next: replacementRecords(head, manifest) };
  }
  // Only records are missing: the new bot is active. The older predecessor may be gone
  // already, so the old installation cannot be the current one again.
  #finishReplacement(session, head, append, { old, next }) {
    if (head.phase === 'committed') return;
    for (const [slot, pair] of [['previous', old], ['current', next]]) {
      const manifest = required(session, 'readManifest', 'read_manifest', slot);
      const manifestLeft = manifest.present && manifest.value.manifestFingerprint !== pair.manifest.manifestFingerprint;
      if (manifestLeft) required(session, 'removeManifest', 'remove_manifest', slot, manifest);
      const proof = required(session, 'readResourceProof', 'read_resource_proof', slot);
      const proofLeft = proof.present && proof.value.resourceProof !== pair.resource.resourceProof;
      if (proofLeft) required(session, 'removeResourceProof', 'remove_resource_proof', slot, proof);
      if (!proof.present || proofLeft) {
        required(session, 'publishResourceProof', 'publish_resource_proof', slot, pair.resource,
          required(session, 'readResourceProof', 'read_resource_proof', slot));
      }
      if (!manifest.present || manifestLeft) {
        required(session, 'publishManifest', 'publish_manifest', slot, pair.manifest,
          required(session, 'readManifest', 'read_manifest', slot));
      }
    }
    const references = required(session, 'readReferences', 'read_references');
    if (!references.present) fail('SERVICE_STALE', 'recover');
    if (references.value.serviceGeneration !== head.serviceGeneration) {
      // A release that was the previous one already has no provisional slot.
      const { current, previous, provisional } = references.value;
      required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({
        serviceKey: head.serviceKey, component: head.component, platform: head.platform, architecture: head.architecture,
        serviceGeneration: head.serviceGeneration, previous: current, provisional: null,
        current: provisional ?? buildServiceReferenceSlot({ serviceGeneration: head.serviceGeneration, transactionId: head.transactionId,
          transactionNonce: head.transactionNonce, artifacts: previous?.artifacts ?? [] }, { platform: head.platform, component: head.component }),
      }), references);
    }
    append('committed', 'observed');
  }
  // Gives an update or rollback up. The old release is installed and runs again. The new
  // release and its number stay, so the same update can be repeated.
  async #restoreReplaced(session, head, append, resource, { unit, linked, running }, replaced) {
    if (head.phase === 'withdrawn') return;
    // Both releases run the same program file. Once the replacement of the unit has begun, a
    // running bot can be the new one, also under the old unit.
    if (replaced || unit !== 'old' || !linked || !running) {
      append('stopping', 'intent');
      if (head.platform === 'win32') {
        await resource.stop();
        append('quiescent', 'observed');
        // The recorded end replaces the boundary as a proof, and the store removes a boundary
        // only here, not after the next `stopping`.
        this.#removeTrialRecords(session, head);
      }
      // The Windows service has to be stopped again if this process ends after the start. The
      // Linux resource needs no record: systemd shows every process of the unit.
      await resource.restore(() => append('stopping', 'intent'));
    }
    this.#removeTrialRecords(session, head);
    const references = required(session, 'readReferences', 'read_references');
    if (references.value?.provisional) {
      const { schemaVersion, kind, referenceRecordFingerprint, ...fields } = references.value;
      required(session, 'publishReferences', 'publish_references', buildServiceReferenceRecord({ ...fields, provisional: null }), references);
    }
    required(session, 'settleWithdrawnSequence', 'settle_withdrawn_sequence');
    append('withdrawn', 'observed');
  }
  // Finishes an interrupted uninstall, gives an interrupted first install up, or brings the
  // old bot back after an interrupted update or rollback, from what
  // the host shows now. The host supplies `interruptedResource`; without it, recover replays
  // the journal head as above. Every comparison comes before the first write, so a refusal
  // also keeps a manual record. Each step looks at what is left, so an interrupted recover
  // can be repeated.
  async #recoverObserved(request, platform, architecture) {
    if (request.acceptServiceDisruption !== true) fail('SERVICE_PENDING', 'recover');
    const { session } = this.#openObserved('recovery', request);
    let resource = null;
    let changing = false;
    const primary = { hasPrimary: false, value: undefined };
    try {
      if (session.component !== request.target.component || session.platform !== platform || session.architecture !== architecture ||
          session.serviceKey !== serviceKeyForTarget(request.target)) fail('SERVICE_SCOPE_MISMATCH', 'recover');
      const journal = required(session, 'readJournal', 'read_service_journal');
      const head = journal.entries.at(-1);
      if (!head || head.transactionId !== request.expected.transactionId ||
          head.transactionFingerprint !== request.expected.journalFingerprint) fail('SERVICE_STALE', 'recover');
      const installing = head.operation === 'install';
      const uninstalling = head.operation === 'uninstall';
      const replacing = !installing && !uninstalling;
      const manual = required(session, 'readManualCleanup', 'read_manual_cleanup');
      if (isServiceTransactionSettled(head) && journal.pending === null && !manual.present) fail('SERVICE_NOT_PENDING', 'recover');
      const holds = (slot, { manifestFingerprint, resourceProof }) =>
        (required(session, 'readManifest', 'read_manifest', slot).value?.manifestFingerprint ?? null) === manifestFingerprint &&
        (required(session, 'readResourceProof', 'read_resource_proof', slot).value?.resourceProof ?? null) === resourceProof;
      // An update or rollback can be given up only while both pairs are still those of the
      // last committed transaction. The rotation starts with the removal of the older one.
      const committed = journal.entries.findLast((entry) => entry.phase === 'committed' && entry.transactionId !== head.transactionId);
      const finishing = head.phase !== 'withdrawn' && ((installing && (head.phase === 'committed' || holds('current', head.final))) ||
        (replacing && !(holds('current', head.old) && committed !== undefined && holds('previous', committed.old))));
      const pairs = replacing && finishing ? this.#replacedPairs(session, head) : null;
      if (replacing) {
        const { value: reference } = required(session, 'readReferences', 'read_references');
        const application = reference?.current?.artifacts.find(({ artifactKind }) => artifactKind === 'application');
        const rotated = finishing && reference?.serviceGeneration === head.serviceGeneration;
        if (!rotated && (reference?.serviceGeneration !== head.old.serviceGeneration ||
            reference.current?.transactionId !== committed?.transactionId ||
            application?.manifestFingerprint !== head.old.applicationManifestFingerprint)) fail('SERVICE_STALE', 'recover');
      }
      // Recorded before the first change of the link or the unit. A Windows service is
      // stopped before it is changed, and Windows may have started it again since.
      const begun = platform === 'win32' ? 'stopping' : 'resource-published';
      const replaced = replacing && journal.entries.some((entry) => entry.transactionId === head.transactionId && entry.phase === begun);
      resource = await this.#options.interruptedResource({ session, transaction: head, finishing, replaced,
        installed: () => authenticatedOldRelease(session, required(session, 'readManifest', 'read_manifest', 'current'), platform, 'recover') });
      const observed = resource.observe();
      const { absent, present, unit, linked } = observed;
      if (finishing && (unit !== 'final' || !linked)) fail('SERVICE_STALE', 'recover');
      // These records are written only after the unit was proved absent, or the old one back.
      const released = (uninstalling ? ['references-released', 'committed'] : ['withdrawn']).includes(head.phase);
      if (released && (replacing ? unit !== 'old' || !linked : !absent)) fail('SERVICE_STALE', 'recover');

      changing = true;
      if (manual.present) required(session, 'clearManualCleanup', 'clear_manual_cleanup', manual, head.old);
      if (journal.pending !== null) required(session, 'appendJournal', 'append_service_journal', journal.pending);
      const append = (phase, substep) => this.#append(session, head, phase, substep);
      if (finishing && installing) this.#finishInstall(session, head, append);
      else if (finishing) this.#finishReplacement(session, head, append, pairs);
      else if (installing) await this.#withdrawInstall(session, head, append, resource, { absent, present });
      else if (replacing) await this.#restoreReplaced(session, head, append, resource, observed, replaced);
      else if (!released) {
        if (present) {
          append('stopping', 'intent');
          await resource.stop();
          append('quiescent', 'observed');
        }
        const tombstone = required(session, 'readTombstone', 'read_tombstone');
        if (!tombstone.present) {
          append('tombstoned', 'intent');
          const { transactionFingerprint } = required(session, 'readJournal', 'read_service_journal').entries.at(-1);
          const { floor } = required(session, 'readApplicationFloor', 'read_application_floor');
          const shawl = platform === 'win32' ? required(session, 'readShawlFloor', 'read_shawl_floor').floor : null;
          required(session, 'publishTombstone', 'publish_tombstone', buildServiceTombstone({
            component: head.component, serviceKey: head.serviceKey, platform, architecture, serviceGeneration: head.serviceGeneration,
            transactionId: head.transactionId, transactionFingerprint, resourceProof: head.old.resourceProof,
            currentManifestFingerprint: head.old.manifestFingerprint, applicationSequenceFloor: floor.committedSequence,
            shawlSequenceFloor: shawl?.committedSequence ?? null,
          }), tombstone);
          append('tombstoned', 'observed');
        }
        if (!absent) {
          append('resource-removed', 'intent');
          await resource.remove();
        }
        append('resource-removed', 'observed');
        const startup = required(session, 'readStartupProof', 'read_startup_proof');
        if (startup.present) required(session, 'removeStartupProof', 'remove_startup_proof', startup);
        // The older pair can be removed only while the references still name it.
        this.#removePair(session, 'previous');
        const references = required(session, 'readReferences', 'read_references');
        const empty = buildServiceReferenceRecord({ serviceKey: head.serviceKey, component: head.component, platform, architecture,
          serviceGeneration: head.serviceGeneration, current: null, previous: null, provisional: null });
        if (!references.present || !same(references.value, empty)) required(session, 'publishReferences', 'publish_references', empty, references);
        append('references-released', 'observed');
      }
      if (uninstalling && head.phase !== 'committed') {
        // Never commit an older pair that is still there: it would close the store.
        this.#removePair(session, 'previous');
        this.#removePair(session, 'current');
        append('committed', 'observed');
      }
      const last = required(session, 'readJournal', 'read_service_journal').entries.at(-1);
      return Object.freeze({ operation: 'recover', transactionId: head.transactionId, transactionFingerprint: last.transactionFingerprint,
        writes: writesOf(session, resource) });
    } catch (error) {
      // A read that failed before the first change leaves nothing in doubt. Handles that
      // could not be closed are reported by the cleanup evidence below.
      const wrapped = Object.assign(new Error('recover failed'), { name: 'ServiceLifecycleError',
        code: safeErrorCode(error) ?? 'SERVICE_IO_FAILED', operation: 'recover', writes: writesOf(session, resource),
        ambiguous: changing && safeErrorAmbiguous(error) });
      Object.defineProperty(wrapped, 'cause', { value: error });
      primary.hasPrimary = true; primary.value = wrapped;
      throw wrapped;
    } finally { await settleLifecycleCleanup(this, session, null, primary, 'recover', resource); }
  }
  async run(operation, request) { if (!SERVICE_OPERATIONS.includes(operation)) fail('SERVICE_INVALID', operation); return this[operation](request); }
}

export function createServiceLifecycle(options) { return new ServiceLifecycle(options); }
export const createLifecycleOrchestrator = createServiceLifecycle;
export default createServiceLifecycle;
