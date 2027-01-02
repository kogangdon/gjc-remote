import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { posix, win32 } from 'node:path';
import {
  APPLICATION_BUNDLE_INVENTORY_PATH,
  DEPLOYMENT_ENVELOPE_LIMITS,
  LINUX_FIRST_INSTALL_SCOPE_ROOT_IDS,
  buildBundleInventory,
  assertFirstServiceInstallCompatible,
  assertFirstServiceInstallSdkContentCompatible,
  assertReleaseTransitionCompatible,
  validateApplicationDeploymentManifest,
  validateBundleInventory,
} from '@gjc-remote/shared/deployment-envelope';
import { DEPLOYMENT_FORMAT_REGISTRY } from '@gjc-remote/shared/deployment-format-registry';
import { canonicalJsonHash, isHex64, parseCanonicalJsonBytes, parseStrictJsonBytes, utf8Compare } from '@gjc-remote/shared/strict-json';
import * as admissionEnvelope from '@gjc-remote/shared/admission-envelope';
import * as genesisEnvelope from '@gjc-remote/shared/genesis-envelope';
import * as mappingEnvelope from '@gjc-remote/shared/mapping-envelope';
import {
  LINUX_PACKAGE_PROFILE,
  serviceNativeIdentityFingerprint,
  serviceConfigurationFingerprint,
  validateServiceArtifactBinding,
  validateServiceArtifactFileFacts,
  serviceRolesFingerprint,
  validateServiceKey,
  validateServiceNativeIdentity,
  validateServiceRoles,
  win32PhysicalSecurityIdentityFingerprint,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import {
  isControlRoot,
  isLegacyRetainedWrapper,
  isManagedV1Wrapper,
  validateManagedMappingRecord,
  validateManagedChannelsV2,
} from '@gjc-remote/shared/mapping-envelope';
import { parseChannelMap } from '@gjc-remote/shared/bot-configuration.js';
import { validateManualCleanup } from '@gjc-remote/shared/recovery-envelope';
import * as recoveryEnvelope from '@gjc-remote/shared/recovery-envelope';
import * as publicationEnvelope from '@gjc-remote/shared/publication-envelope';
import * as successorEnvelope from '@gjc-remote/shared/successor-envelope';
import {
  parseBunProductionLock,
  resolveBunProductionClosure,
  collectBunPackageClosure,
  SERVICE_PRODUCTION_WORKSPACES,
} from './service-production-closure.js';
import { validateManagedHistoryMarker } from '@gjc-remote/shared/successor-envelope';
import {
  validateWorkspaceLifecycleCheckpoint,
  validateWorkspaceLifecycleHead,
  validateWorkspaceLifecycleTransaction,
} from '@gjc-remote/shared/workspace-lifecycle-envelope';
import { createServiceNative } from './service-platform-dependencies.js';
import { assertPinnedDeploymentManifest, readDeploymentInputFile, verifyPinnedDeploymentProvenance } from './deployment-provenance.js';
import { verifyPinnedNativeBuildManifest } from './native-provenance.js';
import { verifyFirstInstallEnvironment } from './service-linux-first-install-config.js';
import { FIRST_INSTALL_ARCHIVE, FIRST_INSTALL_MANIFEST } from './service-linux-install-candidate.js';
import { createFirstInstallPublicationGuardInternal } from './service-linux-publication-protection.js';
import {
  assertSdkExternalStateContract,
  SDK_EXTERNAL_STATE_REQUIREMENTS,
} from './service-sdk-contract.js';

const SDK_INVENTORY_LIMITS = Object.freeze({
  maxBytes: DEPLOYMENT_ENVELOPE_LIMITS.inventoryBytes,
  maxDepth: 16,
  maxNodes: DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries * 6 + 32,
});
const SDK_INVENTORY_MAX_BYTES = DEPLOYMENT_ENVELOPE_LIMITS.inventoryBytes;
const SDK_METADATA_MAX_BYTES = 1024 * 1024;
const WIN32_PHYSICAL_IDENTITY_KIND = 'gjc-remote/win32-physical-security-identity/v1';

export const SERVICE_COMPATIBILITY_LIMITS = Object.freeze({
  inventoryEntries: 100_000,
  depth: 64,
  markerBytes: 64 * 1024 * 1024,
  catalogBytes: 256 * 1024,
  jsonBytes: 1024 * 1024,
  sessionHeaderBytes: 16 * 1024,
});
const DIRECTORY_LISTING_HASH_LIMITS = Object.freeze({
  maxDepth: 2,
  maxNodes: SERVICE_COMPATIBILITY_LIMITS.inventoryEntries * 4 + 1,
});

export const SERVICE_COMPATIBILITY_ROOT_PROFILES = Object.freeze([
  'config',
  'retained-state',
  'sdk-install',
  'sdk-profile',
]);

const ROOT_PROFILES = new Set(SERVICE_COMPATIBILITY_ROOT_PROFILES);
const COMPONENTS = new Set(['bot', 'daemon']);
const ROLE_KEYS = Object.freeze(['management', 'bot', 'recovery', 'daemon', 'system']);
const CATALOG_KEYS = Object.freeze([
  'schemaVersion', 'kind', 'serviceKey', 'rolesFingerprint', 'workDirs',
  'nativeWorkspaceRoots', 'sdk', 'scopeFingerprint',
]);
const ROOT_REF_KEYS = Object.freeze(['path', 'identityFingerprint']);
const SDK_KEYS = Object.freeze([
  'installationRoot', 'profileRoot', 'packageVersion', 'lockIntegrity',
  'sdkExternalStateContractFingerprint', 'provenanceManifestPath',
  'provenanceSignaturePath', 'stateIdentityAttestation',
]);
const ATTESTATION_KEYS = Object.freeze([
  'schemaVersion', 'profileIdentityFingerprint', 'sdkExternalStateContractFingerprint',
  'guarantee', 'attestationFingerprint',
]);
const OPEN_ROOT_KEYS = Object.freeze([
  'handle', 'profile', 'absolutePath', 'rootIdentity', 'absence', 'writes',
]);
const OBSERVATION_KEYS = Object.freeze([
  'kind', 'identity', 'absence', 'bytes', 'entries', 'writes',
]);
const DIRECTORY_ENTRY_KEYS = Object.freeze(['name', 'kind', 'identity']);
const REGISTRY_DOMAINS = Object.freeze([
  DEPLOYMENT_FORMAT_REGISTRY.bot,
  DEPLOYMENT_FORMAT_REGISTRY.daemonAppSession,
  DEPLOYMENT_FORMAT_REGISTRY.workspaceLifecycle,
]);
const REGISTRY_FORMAT_IDS = new Map(REGISTRY_DOMAINS.map(({ domain, formats }) => [
  domain,
  new Set(formats.map((format) => format.formatId)),
]));
const CONTROL_CHARS = /[\p{Cc}\p{Cs}\u2028\u2029]/u;
const RECEIPT_BRANDS = new WeakSet();
const path = Object.freeze(Object.fromEntries(['join', 'dirname', 'basename'].map((method) => [
  method, (value, ...rest) => (value.startsWith('/') ? posix : win32)[method](value, ...rest),
])));

function rolePlatform(roles) {
  return roles.system.kind === 'uid' ? 'linux' : 'win32';
}

function nativeFingerprint(identity, expectedProfile = undefined) {
  return serviceNativeIdentityFingerprint(identity,
    identity?.kind === 'linux-service-object-v1' ? 'linux' : 'win32', expectedProfile);
}

function physicalObjectKey(identity) {
  return identity.kind === 'linux-service-object-v1'
    ? `${identity.device}:${identity.inode}` : `${identity.volumeSerial}:${identity.fileId}`;
}

function refuse(reason) {
  const error = new TypeError(`SERVICE_COMPATIBILITY_${reason.toUpperCase().replaceAll('-', '_')}`);
  error.code = `SERVICE_COMPATIBILITY_${reason.toUpperCase().replaceAll('-', '_')}`;
  error.operation = 'observe_service_compatibility';
  error.writes = 0;
  if (reason === 'native-close') error.ambiguous = true;
  throw error;
}

function exactData(value, keys) {
  try {
    if (value === null || typeof value !== 'object' || Array.isArray(value) ||
        Object.getPrototypeOf(value) !== Object.prototype) return null;
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.length !== keys.length || ownKeys.some((key) => typeof key !== 'string' || !keys.includes(key))) return null;
    const copy = {};
    for (const key of keys) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
      copy[key] = descriptor.value;
    }
    return copy;
  } catch {
    return null;
  }
}

function exactArray(value, maximum) {
  try {
    if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) return null;
    const keys = Reflect.ownKeys(value);
    if (keys.length !== value.length + 1 || keys.some((key) => typeof key !== 'string') || value.length > maximum) return null;
    const copy = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return null;
      copy.push(descriptor.value);
    }
    return copy;
  } catch {
    return null;
  }
}

function freezeCopy(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return Buffer.from(value);
  if (Array.isArray(value)) return Object.freeze(value.map(freezeCopy));
  const result = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') refuse('evidence-shape');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) refuse('evidence-shape');
    Object.defineProperty(result, key, {
      value: freezeCopy(descriptor.value), enumerable: true, writable: false, configurable: false,
    });
  }
  return Object.freeze(result);
}

function text(value, maximum, reason) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum ||
      CONTROL_CHARS.test(value)) refuse(reason);
  return value;
}

function windowsPath(value, reason) {
  text(value, 4096, reason);
  if (!/^[A-Z]:\\/.test(value) || value.includes('/') || value !== win32.normalize(value) ||
      value.startsWith('\\\\?\\') || value.startsWith('\\\\.\\') ||
      (value.length > 3 && value.endsWith('\\'))) refuse(reason);
  if (value.slice(3).split('\\').some((part) => part === '' || part === '.' || part === '..' ||
      /[<>:"|?*]/.test(part) || /[. ]$/.test(part) ||
      /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i.test(part))) refuse(reason);
  return value;
}

function linuxPath(value, reason) {
  text(value, 4095, reason);
  if (value === '/' || !value.startsWith('/') || value.includes('\\') ||
      value !== posix.normalize(value) || value.endsWith('/') ||
      value.slice(1).split('/').length > SERVICE_COMPATIBILITY_LIMITS.depth ||
      value.slice(1).split('/').some((part) => part === '' || part === '.' || part === '..')) refuse(reason);
  return value;
}

function servicePath(value, platform, reason) {
  return platform === 'linux' ? linuxPath(value, reason) : windowsPath(value, reason);
}

function relativePath(value, reason, allowEmpty = false, platform = 'win32') {
  if (allowEmpty && value === '') return value;
  text(value, 4096, reason);
  if (value.startsWith('/') || value.includes('\\')) refuse(reason);
  const parts = value.split('/');
  if (parts.length > SERVICE_COMPATIBILITY_LIMITS.depth || parts.some((part) => part === '' || part === '.' ||
      part === '..' || (platform === 'win32' && (/[<>:"|?*]/.test(part) || /[. ]$/.test(part) ||
      /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i.test(part))))) refuse(reason);
  return value;
}

function componentRootProfile(component, profile, directory) {
  if (profile === 'sdk-install') return directory ? 'service-sdk-install-directory' : 'service-sdk-install-file';
  if (profile === 'sdk-profile') return 'service-daemon-private-directory';
  const componentName = component === 'bot' ? 'bot' : 'daemon';
  return `service-${componentName}-${profile === 'config' ? 'config' : 'retained'}-${directory ? 'directory' : 'file'}`;
}

function identityFingerprint(identity, component, profile, directory, roles) {
  const expectedProfile = componentRootProfile(component, profile, directory);
  const platform = rolePlatform(roles);
  try {
    validateServiceNativeIdentity(identity, platform, expectedProfile);
  } catch {
    refuse('native-identity');
  }
  const expectedOwner = ['retained-state', 'sdk-profile'].includes(profile) ? roles[component].value : roles.management.value;
  if (identity.owner !== expectedOwner &&
      !(platform === 'linux' && profile !== 'retained-state' && identity.owner === roles.system.value)) refuse('native-owner');
  return serviceNativeIdentityFingerprint(identity, platform, expectedProfile);
}

function absenceFingerprint(value) {
  const absence = exactData(value, ['parentIdentity', 'missingSegments']);
  const segments = absence && exactArray(absence.missingSegments, SERVICE_COMPATIBILITY_LIMITS.depth);
  if (!absence || !segments || segments.length === 0) refuse('anchored-absence');
  try {
    const parent = absence.parentIdentity;
    nativeFingerprint(parent, parent.kind === 'linux-service-object-v1' &&
      parent.profile === 'service-preserved-container-directory' ? parent.profile : undefined);
  } catch { refuse('anchored-absence'); }
  if (segments.some((segment) => typeof segment !== 'string' || segment.length === 0 ||
      segment === '.' || segment === '..' || segment.includes('/') || segment.includes('\\') || CONTROL_CHARS.test(segment))) {
    refuse('anchored-absence');
  }
  return canonicalJsonHash({ parentIdentity: absence.parentIdentity, missingSegments: segments });
}

function externalObject(native, handle, relative, mode, maximum) {
  const value = native.read_service_external_object(handle, relative, mode, maximum);
  const observation = exactData(value, OBSERVATION_KEYS);
  if (!observation || observation.writes !== 0 || !['absent', 'directory', 'file'].includes(observation.kind)) {
    refuse('native-observation');
  }
  if (observation.kind === 'absent') {
    if (observation.identity !== null || observation.bytes !== null || observation.entries !== null) refuse('native-absence');
    absenceFingerprint(observation.absence);
  } else {
    if (observation.absence !== null) refuse('native-observation');
    if (observation.kind === 'directory') {
      if (observation.bytes !== null || !Array.isArray(observation.entries)) refuse('native-directory');
    } else if (observation.entries !== null ||
        (mode === 'bytes' || mode === 'first-line'
          ? !(Buffer.isBuffer(observation.bytes) || observation.bytes instanceof Uint8Array)
          : observation.bytes !== null)) {
      refuse('native-file');
    }
  }
  return observation;
}

function openRoot(native, absolutePath, profile, component, roles, required) {
  if (!ROOT_PROFILES.has(profile)) refuse('root-profile');
  const value = native.open_service_external_root(absolutePath, profile);
  const opened = exactData(value, OPEN_ROOT_KEYS);
  if (!opened || opened.profile !== profile || opened.absolutePath !== absolutePath || opened.writes !== 0 ||
      opened.handle === null || typeof opened.handle !== 'object') {
    if (opened?.handle !== null && typeof opened?.handle === 'object') {
      try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
    }
    refuse('native-root');
  }
  if (opened.rootIdentity === null) {
    try {
      if (required || opened.absence === null) refuse('root-absent');
      const fingerprint = absenceFingerprint(opened.absence);
      return { handle: opened.handle, identity: null, identityFingerprint: null,
        absenceFingerprint: fingerprint };
    } catch (error) {
      try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
      throw error;
    }
  }
  try {
    if (opened.absence !== null) refuse('native-root');
    return {
      handle: opened.handle,
      identity: opened.rootIdentity,
      identityFingerprint: identityFingerprint(opened.rootIdentity, component, profile, true, roles),
      absenceFingerprint: null,
    };
  } catch (error) {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
    throw error;
  }
}

function parseJson(bytes, maximum, reason) {
  try {
    return parseStrictJsonBytes(bytes, { maxBytes: maximum, maxDepth: 64, maxNodes: 100_000 });
  } catch {
    refuse(reason);
  }
}

function readFile(native, handle, relative, maximum, component, profile, roles, mode = 'bytes',
  observe = externalObject) {
  relativePath(relative, 'relative-path', false, rolePlatform(roles));
  const observation = observe(native, handle, relative, mode, maximum);
  if (observation.kind === 'absent') return observation;
  if (observation.kind !== 'file') refuse('expected-file');
  identityFingerprint(observation.identity, component, profile, false, roles);
  if (mode === 'bytes' || mode === 'first-line') {
    if (observation.bytes.byteLength > maximum) refuse('file-size');
  }
  return observation;
}

function chargeBudget(budget, entries, markerBytes) {
  budget.entries += entries;
  budget.markerBytes += markerBytes;
  if (!Number.isSafeInteger(budget.entries) || !Number.isSafeInteger(budget.markerBytes) ||
      budget.entries > SERVICE_COMPATIBILITY_LIMITS.inventoryEntries ||
      budget.markerBytes > SERVICE_COMPATIBILITY_LIMITS.markerBytes) refuse('inventory-limit');
}

function rootObservation(rootId, profile, absolutePath, identity, absence, listing, count, markerBytes) {
  return Object.freeze({
    rootId,
    profile,
    pathFingerprint: canonicalJsonHash(absolutePath),
    rootIdentityFingerprint: identity,
    absenceFingerprint: absence,
    listingFingerprint: listing,
    entryCount: count,
    markerBytes,
  });
}

function validateEntries(entries, component, profile, roles, budget, depth) {
  const values = exactArray(entries, SERVICE_COMPATIBILITY_LIMITS.inventoryEntries);
  if (!values || depth > SERVICE_COMPATIBILITY_LIMITS.depth) refuse('inventory-incomplete');
  let previous = null;
  const aliases = new Set();
  const platform = rolePlatform(roles);
  return values.map((value) => {
    const entry = exactData(value, DIRECTORY_ENTRY_KEYS);
    if (!entry || !['file', 'directory'].includes(entry.kind)) refuse('directory-entry');
    text(entry.name, 255, 'directory-entry-name');
    if (entry.name === '.' || entry.name === '..' || entry.name.includes('/') || entry.name.includes('\\') ||
        (platform === 'win32' && (/[<>:"|?*]/.test(entry.name) || /[. ]$/.test(entry.name) ||
        /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i.test(entry.name))) ||
        (previous !== null && utf8Compare(previous, entry.name) >= 0)) refuse('directory-entry');
    previous = entry.name;
    const alias = platform === 'linux' ? entry.name : entry.name.toLowerCase().toUpperCase();
    if (aliases.has(alias)) refuse('directory-alias');
    aliases.add(alias);
    const fingerprint = identityFingerprint(entry.identity, component, profile, entry.kind === 'directory', roles);
    chargeBudget(budget, 1, Buffer.byteLength(entry.name, 'utf8'));
    return Object.freeze({ name: entry.name, kind: entry.kind, identity: entry.identity, identityFingerprint: fingerprint });
  });
}

function scanTree(native, handle, rootIdentity, component, profile, roles, budget, prefix = '') {
  return scanObservedTree((relative, mode) => externalObject(native, handle, relative, mode, 0),
    rootIdentity, component, profile, roles, budget, prefix);
}

function scanObservedTree(read, rootIdentity, component, profile, roles, budget, prefix) {
  const first = read(prefix, 'directory');
  const expectedRoot = nativeFingerprint(rootIdentity, rootIdentity.profile);
  if (first.kind !== 'directory' || nativeFingerprint(first.identity, rootIdentity.profile) !== expectedRoot) {
    refuse('root-drift');
  }
  const beforeEntries = budget.entries;
  const beforeBytes = budget.markerBytes;
  const queue = [{ relative: prefix, entries: first.entries, depth: 0 }];
  const inventory = [];
  const physicalPaths = new Map([[physicalObjectKey(rootIdentity), prefix]]);
  while (queue.length > 0) {
    const current = queue.pop();
    const entries = validateEntries(current.entries, component, profile, roles, budget, current.depth + 1);
    for (const entry of entries) {
      const relative = current.relative === '' ? entry.name : `${current.relative}/${entry.name}`;
      relativePath(relative, 'inventory-path', false, rolePlatform(roles));
      const physicalKey = physicalObjectKey(entry.identity);
      if (physicalPaths.has(physicalKey)) refuse('directory-alias');
      physicalPaths.set(physicalKey, relative);
      inventory.push({ path: relative, kind: entry.kind, identity: entry.identity,
        identityFingerprint: entry.identityFingerprint });
      const recheck = read(relative, entry.kind === 'directory' ? 'directory' : 'facts');
      if (recheck.kind !== entry.kind || nativeFingerprint(
        recheck.identity, entry.identity.profile) !== entry.identityFingerprint) refuse('root-drift');
      if (entry.kind === 'directory') queue.push({ relative, entries: recheck.entries, depth: current.depth + 1 });
    }
  }
  inventory.sort((left, right) => utf8Compare(left.path, right.path));
  const listingFingerprint = canonicalJsonHash(inventory.map(({ path: relative, kind, identityFingerprint }) => ({
    path: relative, kind, identityFingerprint,
  })), DIRECTORY_LISTING_HASH_LIMITS);
  return Object.freeze({
    items: Object.freeze(inventory.map(Object.freeze)),
    listingFingerprint,
    entryCount: budget.entries - beforeEntries,
    markerBytes: budget.markerBytes - beforeBytes,
  });
}

function observeDirectory(native, {
  rootId, absolutePath, profile, component, roles, required = true,
  expectedIdentityFingerprint = undefined, budget,
  prefix = '', inspect = undefined,
}) {
  servicePath(absolutePath, rolePlatform(roles), 'root-path');
  const opened = openRoot(native, absolutePath, profile, component, roles, required);
  if (opened.identity === null) {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
    return Object.freeze({
      observation: rootObservation(rootId, profile, absolutePath, null, opened.absenceFingerprint, null, 0, 0),
      items: Object.freeze([]),
      result: null,
      rootIdentityFingerprint: null,
    });
  }
  if (expectedIdentityFingerprint !== undefined && opened.identityFingerprint !== expectedIdentityFingerprint) {
    try { native.close_service_handle(opened.handle); } catch { /* preserve drift refusal */ }
    refuse('root-drift');
  }
  try {
    const tree = scanTree(native, opened.handle, opened.identity, component, profile, roles, budget, prefix);
    const pathFingerprint = prefix === '' ? absolutePath : path.join(absolutePath, ...prefix.split('/'));
    const rootIdFingerprint = prefix === '' ? opened.identityFingerprint :
      tree.items.find((item) => item.path === prefix)?.identityFingerprint;
    const observation = rootObservation(rootId, profile, pathFingerprint,
      rootIdFingerprint ?? opened.identityFingerprint, null, tree.listingFingerprint, tree.entryCount, tree.markerBytes);
    const result = inspect ? inspect({ handle: opened.handle, tree, rootIdentity: opened.identity }) : null;
    return Object.freeze({ observation, items: tree.items, result,
      rootIdentityFingerprint: opened.identityFingerprint });
  } finally {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
  }
}

function observeFile(native, {
  rootId, absolutePath, profile, component, roles, required = true, maximum, mode = 'bytes', budget,
}) {
  servicePath(absolutePath, rolePlatform(roles), 'file-path');
  const parent = path.dirname(absolutePath);
  const opened = openRoot(native, parent, profile, component, roles, true);
  try {
    const relative = path.basename(absolutePath);
    const observation = externalObject(native, opened.handle, relative, mode, maximum);
    if (observation.kind === 'absent') {
      if (required) refuse('declared-file-missing');
      if (budget) {
        chargeBudget(budget, 1, Buffer.byteLength(relative, 'utf8'));
      }
      return Object.freeze({ observation: rootObservation(rootId, profile, absolutePath, null,
        absenceFingerprint(observation.absence), null, 0, 0), bytes: null, value: null });
    }
    if (observation.kind !== 'file') refuse('expected-file');
    const fingerprint = identityFingerprint(observation.identity, component, profile, false, roles);
    if (mode !== 'bytes' || observation.bytes.byteLength > maximum) refuse('file-read-mode');
    const bytes = Buffer.from(observation.bytes);
    const payloadFingerprint = createHash('sha256').update(bytes).digest('hex');
    if (budget) {
      chargeBudget(budget, 1, Buffer.byteLength(relative, 'utf8'));
    }
    return Object.freeze({
      observation: rootObservation(rootId, profile, absolutePath, opened.identityFingerprint, null,
        canonicalJsonHash({ fileIdentityFingerprint: fingerprint, payloadFingerprint }), 1, 0),
      bytes,
      value: parseJson(bytes, maximum, 'declared-file-json'),
    });
  } finally {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
  }
}

function validateRootRefs(input, name) {
  const values = exactArray(input, 1000);
  if (!values) refuse(`${name}-schema`);
  const refs = [];
  let previous = null;
  const keys = new Set();
  for (const value of values) {
    const record = exactData(value, ROOT_REF_KEYS);
    if (!record || !isHex64(record.identityFingerprint)) refuse(`${name}-entry`);
    const absolutePath = windowsPath(record.path, `${name}-path`);
    const folded = absolutePath.toLowerCase().toUpperCase();
    if (keys.has(folded) || (previous !== null && utf8Compare(previous, absolutePath) >= 0)) refuse(`${name}-order`);
    keys.add(folded);
    previous = absolutePath;
    refs.push(Object.freeze({ path: absolutePath, identityFingerprint: record.identityFingerprint }));
  }
  for (let left = 0; left < refs.length; left += 1) {
    for (let right = left + 1; right < refs.length; right += 1) {
      const a = refs[left].path.toLowerCase().toUpperCase().replace(/\\$/, '');
      const b = refs[right].path.toLowerCase().toUpperCase().replace(/\\$/, '');
      if (a === b || a.startsWith(`${b}\\`) || b.startsWith(`${a}\\`)) refuse(`${name}-overlap`);
    }
  }
  return Object.freeze(refs);
}

function assertDisjointRoots(...groups) {
  const roots = groups.flat();
  for (let left = 0; left < roots.length; left += 1) {
    const a = roots[left].path.toLowerCase().toUpperCase().replace(/\\$/, '');
    for (let right = left + 1; right < roots.length; right += 1) {
      const b = roots[right].path.toLowerCase().toUpperCase().replace(/\\$/, '');
      if (a === b || a.startsWith(`${b}\\`) || b.startsWith(`${a}\\`)) refuse('scope-root-overlap');
    }
  }
}

function validateAttestation(value) {
  const record = exactData(value, ATTESTATION_KEYS);
  if (!record || record.schemaVersion !== 1 || !isHex64(record.profileIdentityFingerprint) ||
      !isHex64(record.sdkExternalStateContractFingerprint) || record.guarantee !== 'operator-attested-identity' ||
      !isHex64(record.attestationFingerprint) ||
      canonicalJsonHash(Object.fromEntries(Object.entries(record).filter(([key]) =>
        key !== 'attestationFingerprint'))) !== record.attestationFingerprint) refuse('sdk-attestation');
  return Object.freeze(record);
}

function validateSdkScope(value) {
  if (value === null) return null;
  const record = exactData(value, SDK_KEYS);
  if (!record || record.packageVersion !== SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion ||
      record.lockIntegrity !== SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity ||
      !isHex64(record.sdkExternalStateContractFingerprint)) refuse('sdk-scope');
  if ((record.profileRoot === null) !== (record.stateIdentityAttestation === null)) refuse('sdk-attestation');
  const result = Object.freeze({
    installationRoot: windowsPath(record.installationRoot, 'sdk-installation-root'),
    profileRoot: record.profileRoot === null ? null : windowsPath(record.profileRoot, 'sdk-profile-root'),
    packageVersion: record.packageVersion,
    lockIntegrity: record.lockIntegrity,
    sdkExternalStateContractFingerprint: record.sdkExternalStateContractFingerprint,
    provenanceManifestPath: relativePath(record.provenanceManifestPath, 'sdk-provenance-path'),
    provenanceSignaturePath: relativePath(record.provenanceSignaturePath, 'sdk-signature-path'),
    stateIdentityAttestation: record.stateIdentityAttestation === null
      ? null : validateAttestation(record.stateIdentityAttestation),
  });
  if (result.provenanceManifestPath === result.provenanceSignaturePath) refuse('sdk-provenance-path');
  return result;
}

function validateCatalog(bytes, binding) {
  const value = parseJson(bytes, SERVICE_COMPATIBILITY_LIMITS.catalogBytes, 'scope-catalog');
  const record = exactData(value, CATALOG_KEYS);
  if (!record || record.schemaVersion !== 1 || record.kind !== 'windows-service-state-scope' ||
      record.serviceKey !== binding.serviceKey ||
      record.rolesFingerprint !== serviceRolesFingerprint(binding.roles, 'win32') ||
      !isHex64(record.scopeFingerprint)) refuse('scope-catalog');
  const workDirs = validateRootRefs(record.workDirs, 'workdirs');
  const nativeWorkspaceRoots = validateRootRefs(record.nativeWorkspaceRoots, 'workspace-roots');
  const sdk = validateSdkScope(record.sdk);
  assertDisjointRoots(workDirs, nativeWorkspaceRoots, sdk === null ? [] : [
    { path: sdk.installationRoot },
    ...(sdk.profileRoot === null ? [] : [{ path: sdk.profileRoot }]),
  ]);
  if (binding.component === 'bot' &&
      (workDirs.length !== 0 || nativeWorkspaceRoots.length !== 0 || sdk !== null)) refuse('scope-component');
  if (binding.component === 'daemon' && sdk === null) refuse('sdk-scope-missing');
  if (sdk !== null && sdk.profileRoot !== null &&
      (sdk.installationRoot.toLowerCase().toUpperCase() === sdk.profileRoot.toLowerCase().toUpperCase() ||
      sdk.installationRoot.toLowerCase().toUpperCase().startsWith(`${sdk.profileRoot.toLowerCase().toUpperCase()}\\`) ||
      sdk.profileRoot.toLowerCase().toUpperCase().startsWith(`${sdk.installationRoot.toLowerCase().toUpperCase()}\\`))) {
    refuse('sdk-scope-overlap');
  }
  const normalized = Object.freeze({
    schemaVersion: record.schemaVersion,
    kind: record.kind,
    serviceKey: record.serviceKey,
    rolesFingerprint: record.rolesFingerprint,
    workDirs,
    nativeWorkspaceRoots,
    sdk,
    scopeFingerprint: record.scopeFingerprint,
  });
  const expected = canonicalJsonHash(Object.fromEntries(Object.entries(normalized).filter(([key]) =>
    key !== 'scopeFingerprint')));
  if (expected !== normalized.scopeFingerprint) refuse('scope-fingerprint');
  return normalized;
}

function recordFormat(formats, domain, formatId) {
  if (!REGISTRY_FORMAT_IDS.get(domain)?.has(formatId)) refuse('unregistered-format');
  formats[domain].add(formatId);
}

function registeredFormatDefinition(domain, value) {
  const definition = REGISTRY_DOMAINS.find((candidate) => candidate.domain === domain);
  if (!definition || value === null || typeof value !== 'object' || Array.isArray(value)) refuse('unknown-format');
  const matches = definition.formats.filter(({ marker }) =>
    Object.entries(marker).every(([key, expected]) => value[key] === expected));
  if (matches.length !== 1) refuse('unknown-or-ambiguous-format');
  return matches[0];
}

function registeredFormat(domain, value) {
  return registeredFormatDefinition(domain, value).formatId;
}

const FORMAT_VALIDATORS = new Map([
  ['shared/admission-envelope.js', admissionEnvelope],
  ['shared/genesis-envelope.js', genesisEnvelope],
  ['shared/mapping-envelope.js', mappingEnvelope],
  ['shared/publication-envelope.js', publicationEnvelope],
  ['shared/recovery-envelope.js', recoveryEnvelope],
  ['shared/successor-envelope.js', successorEnvelope],
]);
const FORMAT_VALIDATOR_ALIASES = new Map([
  ['admission-ack', 'validateAdmissionAckRecord'],
  ['authority-baseline', 'validateBaselineSnapshot'],
  ['genesis-finality', 'validateZFinality'],
  ['legacy-retained-wrapper', 'isLegacyRetainedWrapper'],
  ['managed-v1-wrapper', 'isManagedV1Wrapper'],
  ['management-control-root', 'isControlRoot'],
  ['mapping-recovery-bk', 'validateMappingRecoveryBackup'],
  ['mapping-recovery-pub', 'validateMappingRecoveryPublication'],
  ['mapping-recovery-rc', 'validateMappingRecoveryCheckpoint'],
  ['mapping-recovery-tx', 'validateMappingRecoveryTransaction'],
  ['reader-fence-binding', 'validateFenceBinding'],
  ['reader-lease-binding', 'validateLeaseBinding'],
  ['token-generation-floor', 'validateTokenFloor'],
]);

function relatedBotRecord(records, kind, source, fields) {
  const matches = records.filter((record) => record.kind === kind && fields.every(([left, right]) =>
    record[left] === source[right]));
  if (matches.length === 0) refuse('bot-format-relation-missing');
  const fingerprints = new Set(matches.map((record) => canonicalJsonHash(record)));
  if (fingerprints.size !== 1) refuse('bot-format-relation-ambiguous');
  return matches[0];
}

function relatedByFingerprint(records, kind, source, sourceField, recordField) {
  return relatedBotRecord(records, kind, source, [[sourceField, recordField]]);
}

function readerVersionFloorFor(records, source) {
  return relatedBotRecord(records, 'reader-version-floor', source, [
    ['anchorFingerprint', 'anchorFingerprint'], ['readerVersionFloor', 'readerVersion'],
  ]);
}

function botValidatorName(format) {
  const kind = format.marker.kind;
  if (typeof kind === 'string') {
    return FORMAT_VALIDATOR_ALIASES.get(kind) ?? `validate${kind.split('-').map((part) =>
      `${part[0].toUpperCase()}${part.slice(1)}`).join('')}`;
  }
  if (format.marker.mappingVersion === 1) return 'validateManagedMappingRecord';
  if (format.marker.readerVersion === 2 && format.source === 'shared/genesis-envelope.js') {
    return 'validateReaderRelations';
  }
  return null;
}

function botValidatorArguments(name, value, records) {
  switch (name) {
    case 'validateAdmissionAckRecord':
      return [value];
    case 'validateAdmissionGrant':
      return [value, relatedByFingerprint(records, 'admission-request', value, 'requestFingerprint', 'requestFingerprint')];
    case 'validateAuthorityCommitSnapshot':
      return [value, relatedByFingerprint(records, 'authority-reservation', value, 'reservationFingerprint', 'reservationFingerprint')];
    case 'validateFenceBinding':
      return [value,
        relatedByFingerprint(records, 'authority-commit-snapshot', value, 'authorityCommitSnapshotFingerprint', 'authorityCommitSnapshotFingerprint'),
        readerVersionFloorFor(records, value)];
    case 'validateFinalityProof': {
      const request = relatedBotRecord(records, 'genesis-request', value, [['genesisTxId', 'genesisTxId']]);
      const finality = relatedByFingerprint(records, 'genesis-finality', value, 'zFinalityFingerprint', 'zFinalityFingerprint');
      if (value.ackFingerprint === null) return [value, request, finality];
      const ack = relatedByFingerprint(records, 'admission-ack', value, 'ackFingerprint', 'ackFingerprint');
      return [value, request, finality, ack, ack.readerProjectionFingerprint];
    }
    case 'validateGenesisAuthorityReceipt':
      return [value, relatedBotRecord(records, 'genesis-authority-request', value,
        [['genesisTxId', 'genesisTxId'], ['requestFingerprint', 'requestFingerprint']])];
    case 'validateGenesisReceipt': {
      const request = relatedBotRecord(records, 'genesis-request', value, [['genesisTxId', 'genesisTxId']]);
      const finality = relatedBotRecord(records, 'genesis-finality', value, [['genesisTxId', 'genesisTxId']]);
      const proof = relatedByFingerprint(records, 'finality-proof', value,
        'finalityProofFingerprint', 'finalityProofFingerprint');
      return [value, request, finality, proof];
    }
    case 'validateLeaseBinding':
      return [value, relatedByFingerprint(records, 'reader-fence-binding', value, 'fenceBindingFingerprint', 'fenceBindingFingerprint')];
    case 'validateMappingRecoveryBackup':
    case 'validateMappingRecoveryPublication':
      return [value, relatedBotRecord(records, 'mapping-recovery-tx', value, [['txId', 'txId']])];
    case 'validateMappingRecoveryCheckpoint': {
      const transaction = relatedBotRecord(records, 'mapping-recovery-tx', value, [['txId', 'txId']]);
      const publication = relatedBotRecord(records, 'mapping-recovery-pub', value, [['txId', 'txId']]);
      const backup = relatedBotRecord(records, 'mapping-recovery-bk', value, [['txId', 'txId']]);
      return [value, transaction, publication, backup];
    }
    case 'validatePublicationP':
      return [value, relatedByFingerprint(records, 'publication-u', value, 'uFingerprint', 'publication-uFingerprint')];
    case 'validatePublicationS':
      return [value, relatedByFingerprint(records, 'publication-p', value, 'pFingerprint', 'publication-pFingerprint')];
    case 'validatePublicationC':
      return [value, relatedByFingerprint(records, 'publication-s', value, 'sFingerprint', 'publication-sFingerprint')];
    case 'validatePublicationQ':
      return [value, relatedByFingerprint(records, 'publication-c', value, 'cFingerprint', 'publication-cFingerprint')];
    case 'validatePublicationZp':
      return [value, relatedByFingerprint(records, 'publication-q', value, 'qFingerprint', 'publication-qFingerprint')];
    case 'validatePublicationK':
      return [value, relatedByFingerprint(records, 'publication-zp', value, 'zpFingerprint', 'publication-zpFingerprint')];
    case 'validatePublicationY':
      return [value, relatedByFingerprint(records, 'publication-k', value, 'kFingerprint', 'publication-kFingerprint')];
    case 'validatePublicationState':
      return [value, relatedBotRecord(records, 'publication-transaction', value, [['txId', 'txId']])];
    case 'validateReaderProjection': {
      const finality = relatedByFingerprint(records, 'genesis-finality', value, 'zFinalityFingerprint', 'zFinalityFingerprint');
      const tokenFloor = relatedByFingerprint(records, 'token-generation-floor', finality,
        'tokenFloorFingerprint', 'floorFingerprint');
      return [value, readerVersionFloorFor(records, value), tokenFloor, finality.zFinalityFingerprint];
    }
    case 'validateReaderRelations':
      return [value, readerVersionFloorFor(records, value)];
    case 'validateZFinality': {
      const request = relatedBotRecord(records, 'genesis-request', value, [['genesisTxId', 'genesisTxId']]);
      const tokenFloor = relatedByFingerprint(records, 'token-generation-floor', value, 'tokenFloorFingerprint', 'floorFingerprint');
      const precommit = relatedByFingerprint(records, 'genesis-precommit-proof', value,
        'precommitFingerprint', 'precommitFingerprint');
      return [value, request, tokenFloor, precommit];
    }
    case 'validateAttestedTokenFloorProof':
      return [value,
        relatedByFingerprint(records, 'token-floor-reservation', value, 'reservationFingerprint', 'floorFingerprint'),
        relatedByFingerprint(records, 'token-config-attestation', value, 'attestationFingerprint', 'attestationFingerprint')];
    default:
      return [value];
  }
}

function validateBotRegisteredRecords(values, formats) {
  if (values.some((value) => Array.isArray(value) && value.length === 0)) refuse('unregistered-bot-format');
  const records = values.flatMap((value) => Array.isArray(value) ? value : [value]);
  if (records.some((record) => record === null || typeof record !== 'object' || Array.isArray(record))) {
    refuse('unregistered-bot-format');
  }
  for (const record of records) {
    const format = registeredFormatDefinition('bot-mapping-reader', record);
    const validators = FORMAT_VALIDATORS.get(format.source);
    const name = botValidatorName(format);
    const validator = validators?.[name];
    if (typeof validator !== 'function') refuse('unvalidated-bot-format');
    try {
      const result = validator(...botValidatorArguments(name, record, records));
      if (result === false) refuse('unvalidated-bot-format');
    } catch {
      refuse('unvalidated-bot-format');
    }
    recordFormat(formats, 'bot-mapping-reader', format.formatId);
  }
}

function parseSessionHeader(native, handle, relative, expectedIdentityFingerprint,
  component, profile, roles, formats) {
  const observation = readFile(native, handle, relative, SERVICE_COMPATIBILITY_LIMITS.sessionHeaderBytes,
    component, profile, roles, 'first-line');
  if (observation.kind !== 'file') refuse('session-header');
  if (nativeFingerprint(observation.identity,
      componentRootProfile(component, profile, false)) !== expectedIdentityFingerprint) refuse('root-drift');
  const bytes = Buffer.from(observation.bytes);
  const newline = bytes.indexOf(0x0a);
  const line = newline === -1 ? bytes : bytes.subarray(0, newline);
  const json = line.length > 0 && line.at(-1) === 0x0d ? line.subarray(0, line.length - 1) : line;
  const header = parseJson(json, SERVICE_COMPATIBILITY_LIMITS.sessionHeaderBytes, 'session-header');
  if (header === null || typeof header !== 'object' || Array.isArray(header) ||
      header.type !== 'session' || header.version !== SDK_EXTERNAL_STATE_REQUIREMENTS.transcriptVersion) {
    refuse('unsupported-session-format');
  }
  recordFormat(formats, 'daemon-app-session', registeredFormat('daemon-app-session', header));
}

function scanSessionSubtree(native, handle, workDir, relative, component, roles, budget, formats) {
  const observation = externalObject(native, handle, relative, 'directory', 0);
  if (observation.kind === 'absent') {
    return rootObservation('daemon-workdir-session', 'retained-state', path.join(workDir, relative), null,
      absenceFingerprint(observation.absence), null, 0, 0);
  }
  if (observation.kind !== 'directory') refuse('session-root-type');
  const tree = scanTree(native, handle, observation.identity, component, 'retained-state', roles, budget, relative);
  for (const item of tree.items) {
    // <session>/local holds files of the agent. They can have any name and are no transcripts.
    const [, , folder, ...below] = item.path.split('/');
    if (folder === 'local' && below.length > 0) continue;
    if (item.kind === 'file' && item.path.toLowerCase().endsWith('.jsonl')) {
      parseSessionHeader(native, handle, item.path, item.identityFingerprint,
        component, 'retained-state', roles, formats);
    }
  }
  const identity = identityFingerprint(observation.identity, component, 'retained-state', true, roles);
  return rootObservation('daemon-workdir-session', 'retained-state', path.join(workDir, relative), identity,
    null, tree.listingFingerprint, tree.entryCount, tree.markerBytes);
}

function inspectWorkspaceRecords(native, binding, rootRef, items, formats) {
  const lifecycleWorkspaces = new Set();
  for (const item of items) {
    const parts = item.path.split('/');
    if (parts.length >= 2 && parts[1] === 'lifecycle') {
      if ((parts.length === 2 && item.kind !== 'directory') || parts.length > 3 ||
          (parts.length === 3 && (item.kind !== 'file' ||
            !['transaction.json', 'checkpoint.json', 'manual-cleanup.json', 'head.json'].includes(parts[2])))) {
        refuse('unknown-workspace-lifecycle');
      }
      lifecycleWorkspaces.add(parts[0]);
    }
  }
  for (const workspaceId of lifecycleWorkspaces) {
    const prefix = `${workspaceId}/lifecycle`;
    const files = items.filter((item) => item.path.startsWith(`${prefix}/`) && item.kind === 'file');
    let transaction = null;
    let checkpoint = null;
    for (const item of files) {
      const name = item.path.slice(item.path.lastIndexOf('/') + 1);
      if (!['transaction.json', 'checkpoint.json', 'manual-cleanup.json', 'head.json'].includes(name)) {
        refuse('unknown-workspace-lifecycle');
      }
      const opened = openRoot(native, rootRef.path, 'retained-state', 'daemon', binding.roles, true);
      try {
        if (opened.identityFingerprint !== rootRef.identityFingerprint) refuse('root-drift');
        const observed = readFile(native, opened.handle, item.path, SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
          'daemon', 'retained-state', binding.roles);
        if (observed.kind !== 'file' || serviceNativeIdentityFingerprint(observed.identity,
            'win32', 'service-daemon-retained-file') !== item.identityFingerprint) {
          refuse('workspace-lifecycle-drift');
        }
        const record = parseJson(Buffer.from(observed.bytes), SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
          'workspace-lifecycle-json');
        if (name === 'transaction.json') {
          transaction = validateWorkspaceLifecycleTransaction(record);
          recordFormat(formats, 'workspace-lifecycle', registeredFormat('workspace-lifecycle', record));
        } else if (name === 'checkpoint.json') {
          checkpoint = record;
        } else if (name === 'head.json') {
          validateWorkspaceLifecycleHead(record);
          recordFormat(formats, 'workspace-lifecycle', registeredFormat('workspace-lifecycle', record));
        } else {
          validateManualCleanup(record);
          recordFormat(formats, 'workspace-lifecycle', registeredFormat('workspace-lifecycle', record));
        }
      } finally {
        try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
      }
    }
    if (checkpoint !== null) {
      if (transaction === null) refuse('workspace-transaction-missing');
      validateWorkspaceLifecycleCheckpoint(checkpoint, transaction);
      recordFormat(formats, 'workspace-lifecycle', registeredFormat('workspace-lifecycle', checkpoint));
    }
  }
}

function observeWorkDir(native, binding, rootRef, index, budget, formats, observations) {
  const rootId = `daemon-workdir-${String(index).padStart(4, '0')}`;
  const sessionPath = path.join(rootRef.path, '.gjc-remote-session');
  const opened = openRoot(native, rootRef.path, 'retained-state', 'daemon', binding.roles, true);
  if (opened.identityFingerprint !== rootRef.identityFingerprint) {
    try { native.close_service_handle(opened.handle); } catch { /* preserve drift refusal */ }
    refuse('root-drift');
  }
  try {
    const result = scanSessionSubtree(native, opened.handle, rootRef.path,
      '.gjc-remote-session', 'daemon', binding.roles, budget, formats);
    observations.push(Object.freeze({ ...result, rootId, pathFingerprint: canonicalJsonHash(sessionPath) }));
  } finally {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
  }
}

async function inspectDaemonScope(native, binding, catalog, budget, observations, formats) {
  for (let index = 0; index < catalog.workDirs.length; index += 1) {
    observeWorkDir(native, binding, catalog.workDirs[index], index, budget, formats, observations);
  }
  for (let index = 0; index < catalog.nativeWorkspaceRoots.length; index += 1) {
    const rootRef = catalog.nativeWorkspaceRoots[index];
    const result = observeDirectory(native, {
      rootId: `daemon-workspace-root-${String(index).padStart(4, '0')}`,
      absolutePath: rootRef.path,
      profile: 'retained-state',
      component: 'daemon',
      roles: binding.roles,
      expectedIdentityFingerprint: rootRef.identityFingerprint,
      budget,
    });
    observations.push(result.observation);
    inspectWorkspaceRecords(native, binding, rootRef, result.items, formats);
  }
  return inspectSdkInstallation(native, binding, catalog.sdk, budget, observations);
}

function closeServiceHandle(native, handle) {
  try {
    native.close_service_handle(handle);
  } catch {
    refuse('native-close');
  }
}

// The profile is private to the daemon and holds credentials. Only the root itself is proved
// against the attestation of the operator; what is in it is neither listed nor read.
function observeSdkProfileRoot(native, binding, sdk, observations) {
  const openedProfile = openRoot(native, sdk.profileRoot, 'sdk-profile', 'daemon', binding.roles, true);
  try {
    if (openedProfile.identityFingerprint !== sdk.stateIdentityAttestation.profileIdentityFingerprint ||
        sdk.stateIdentityAttestation.sdkExternalStateContractFingerprint !==
          sdk.sdkExternalStateContractFingerprint) refuse('sdk-profile-attestation');
    observations.push(rootObservation('daemon-sdk-profile-root', 'retained-state', sdk.profileRoot,
      openedProfile.identityFingerprint, null, null, 0, 0));
  } finally {
    closeServiceHandle(native, openedProfile.handle);
  }
}

function physicalSecurityFacts(value) {
  try {
    return win32PhysicalSecurityIdentityFingerprint({
      attributes: value.attributes,
      fileId: value.fileId,
      owner: value.owner,
      securitySha256: value.securitySha256,
      volumeSerial: value.volumeSerial,
      kind: WIN32_PHYSICAL_IDENTITY_KIND,
    });
  } catch {
    refuse('sdk-physical-identity');
  }
}

function assertSdkPhysicalIdentity(profileIdentity, rawFacts) {
  if (physicalSecurityFacts(profileIdentity) !== physicalSecurityFacts(rawFacts)) {
    refuse('sdk-physical-identity-mismatch');
  }
}

function readSdkRawFacts(native, absolutePath, maximum) {
  let value;
  try {
    value = native.read_file_facts_no_follow(absolutePath, maximum);
  } catch {
    refuse('sdk-file-facts-unavailable');
  }
  try {
    validateServiceArtifactFileFacts(value, 'win32');
  } catch {
    refuse('sdk-file-facts-invalid');
  }
  if (value.size > maximum) refuse('sdk-file-size');
  return value;
}

function sdkInventoryEntryMap(inventory) {
  return new Map(inventory.payloadEntries.map((entry) => [entry.path, entry]));
}

function sdkPackageRootForInventoryPath(value) {
  const segments = value.split('/');
  if (segments.length === 2 && SERVICE_PRODUCTION_WORKSPACES.includes(segments[0]) &&
      segments[1].toLowerCase() === 'package.json') {
    if (segments[1] !== 'package.json') refuse('sdk-package-root-case');
    return segments[0];
  }
  if (segments.at(-1)?.toLowerCase() !== 'package.json') return null;
  if (segments.at(-1) !== 'package.json') refuse('sdk-package-root-case');
  let moduleIndex = -1;
  for (let index = segments.length - 2; index >= 0; index -= 1) {
    if (segments[index].toLowerCase() === 'node_modules') {
      if (segments[index] !== 'node_modules') refuse('sdk-package-root-case');
      moduleIndex = index;
      break;
    }
  }
  if (moduleIndex < 0) return null;
  const packageLength = segments[moduleIndex + 1]?.startsWith('@') ? 2 : 1;
  if (moduleIndex + packageLength + 1 !== segments.length - 1) return null;
  return segments.slice(0, moduleIndex + packageLength + 1).join('/');
}

function validateSdkInstalledLayout(treeItems, sdk, manifest, inventory) {
  const expected = new Map();
  const folded = new Map();
  const add = (value, kind) => {
    const relative = relativePath(value, 'sdk-layout-path');
    const alias = relative.toLowerCase().toUpperCase();
    if (folded.has(alias) && folded.get(alias) !== relative) refuse('sdk-layout-alias');
    folded.set(alias, relative);
    const previous = expected.get(relative);
    if (previous !== undefined && previous !== kind) refuse('sdk-layout-kind');
    expected.set(relative, kind);
  };
  const addFile = (relativePath) => {
    const segments = relativePath.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      add(segments.slice(0, index).join('/'), 'directory');
    }
    add(relativePath, 'file');
  };
  for (const entry of inventory.payloadEntries) addFile(entry.path);
  addFile(manifest.inventory.path);
  addFile(sdk.provenanceManifestPath);
  addFile(sdk.provenanceSignaturePath);
  if (expected.size !== treeItems.length) refuse('sdk-install-layout');
  for (const item of treeItems) {
    if (expected.get(item.path) !== item.kind) refuse('sdk-install-layout');
  }
}

function observeSdkFileFacts(native, installation, sdk, relativePathValue, expectedEntry, treeByPath, cache) {
  const relative = relativePath(relativePathValue, 'sdk-file-path');
  const treeItem = treeByPath.get(relative);
  if (!treeItem || treeItem.kind !== 'file') refuse('sdk-file-not-in-installation');
  const observation = externalObject(native, installation.handle, relative, 'facts', 0);
  if (observation.kind !== 'file' ||
      serviceNativeIdentityFingerprint(observation.identity, 'win32', 'service-sdk-install-file') !==
        treeItem.identityFingerprint) refuse('sdk-file-profile-drift');
  const maximum = expectedEntry === null ? DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes :
    Math.max(expectedEntry.size, 1);
  const absolutePath = path.join(sdk.installationRoot, ...relative.split('/'));
  const rawFacts = readSdkRawFacts(native, absolutePath, maximum);
  assertSdkPhysicalIdentity(observation.identity, rawFacts);
  if (expectedEntry !== null &&
      (rawFacts.size !== expectedEntry.size || rawFacts.sha256 !== expectedEntry.sha256)) {
    refuse('sdk-file-inventory-mismatch');
  }
  const cached = Object.freeze({ rawFacts, identityFingerprint: treeItem.identityFingerprint });
  cache.set(relative, cached);
  return cached;
}

function readSdkFile(native, installation, sdk, relativePathValue, maximum, expectedEntry, treeByPath, cache) {
  const relative = relativePath(relativePathValue, 'sdk-file-path');
  if (expectedEntry !== null && expectedEntry.size > maximum) refuse('sdk-metadata-limit');
  const treeItem = treeByPath.get(relative);
  if (!treeItem || treeItem.kind !== 'file') refuse('sdk-file-not-in-installation');
  const observation = readFile(native, installation.handle, relative, maximum,
    'daemon', 'sdk-install', installation.roles);
  if (observation.kind !== 'file' ||
      serviceNativeIdentityFingerprint(observation.identity, 'win32', 'service-sdk-install-file') !==
        treeItem.identityFingerprint) refuse('sdk-file-profile-drift');
  const bytes = Buffer.from(observation.bytes);
  const absolutePath = path.join(sdk.installationRoot, ...relative.split('/'));
  const rawFacts = readSdkRawFacts(native, absolutePath, Math.max(bytes.byteLength, 1));
  assertSdkPhysicalIdentity(observation.identity, rawFacts);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (rawFacts.size !== bytes.byteLength || rawFacts.sha256 !== sha256 ||
      (expectedEntry !== null && (rawFacts.size !== expectedEntry.size ||
        rawFacts.sha256 !== expectedEntry.sha256))) refuse('sdk-file-content-mismatch');
  cache.set(relative, Object.freeze({
    rawFacts,
    identityFingerprint: treeItem.identityFingerprint,
    bytes,
  }));
  return Object.freeze({ bytes, rawFacts, identity: observation.identity });
}

function readSdkInventoryStream(native, absolutePath, expectedFacts) {
  let value;
  try {
    value = native.open_service_artifact_source(absolutePath, SDK_INVENTORY_MAX_BYTES, expectedFacts);
  } catch {
    refuse('sdk-inventory-source-open');
  }
  const opened = exactData(value, ['handle', 'facts', 'writes']);
  if (!opened || opened.handle === null || typeof opened.handle !== 'object' || opened.writes !== 0) {
    if (opened?.handle !== null && typeof opened?.handle === 'object') {
      closeServiceHandle(native, opened.handle);
    }
    refuse('sdk-inventory-source-open');
  }
  let bytes;
  try {
    try {
      validateServiceArtifactFileFacts(opened.facts, 'win32');
    } catch {
      refuse('sdk-inventory-source-facts');
    }
    if (canonicalJsonHash(opened.facts) !== canonicalJsonHash(expectedFacts) ||
        opened.facts.size === 0 || opened.facts.size > SDK_INVENTORY_MAX_BYTES) {
      refuse('sdk-inventory-source-facts');
    }
    bytes = Buffer.allocUnsafe(opened.facts.size);
    const digest = createHash('sha256');
    let offset = 0;
    let eof = false;
    while (offset < opened.facts.size) {
      let chunkValue;
      try {
        chunkValue = native.read_service_artifact_chunk(opened.handle, offset, 1024 * 1024);
      } catch {
        refuse('sdk-inventory-source-read');
      }
      const chunk = exactData(chunkValue, ['bytes', 'nextOffset', 'eof', 'writes']);
      if (!chunk || chunk.writes !== 0 || !(Buffer.isBuffer(chunk.bytes) || chunk.bytes instanceof Uint8Array) ||
          chunk.bytes.byteLength === 0 || chunk.bytes.byteLength > 1024 * 1024 ||
          chunk.nextOffset !== offset + chunk.bytes.byteLength ||
          chunk.nextOffset > opened.facts.size || chunk.eof !== (chunk.nextOffset === opened.facts.size)) {
        refuse('sdk-inventory-source-chunk');
      }
      const piece = Buffer.from(chunk.bytes.buffer, chunk.bytes.byteOffset, chunk.bytes.byteLength);
      piece.copy(bytes, offset);
      digest.update(piece);
      offset = chunk.nextOffset;
      eof = chunk.eof;
    }
    if (offset !== opened.facts.size || !eof || digest.digest('hex') !== expectedFacts.sha256) {
      refuse('sdk-inventory-source-incomplete');
    }
  } finally {
    closeServiceHandle(native, opened.handle);
  }
  return bytes;
}

function inventoryPackageRoots(inventory) {
  const roots = new Set();
  const rootEntries = new Map();
  for (const entry of inventory.payloadEntries) {
    if (entry.path.split('/').at(-1)?.toLowerCase() !== 'package.json') continue;
    const root = sdkPackageRootForInventoryPath(entry.path);
    if (root === null) continue;
    if (rootEntries.has(root)) refuse('sdk-package-root-duplicate');
    roots.add(root);
    rootEntries.set(root, entry);
  }
  for (const workspace of SERVICE_PRODUCTION_WORKSPACES) {
    if (!rootEntries.has(workspace)) refuse('sdk-workspace-package-missing');
  }
  return { roots, rootEntries };
}

function createSdkPackageRootReader({ packageRoots, rootEntries, treeByPath, readPackageFile }) {
  const packageMetadata = new Map();
  return async (root) => {
    if (!packageRoots.has(root)) return null;
    const entry = rootEntries.get(root);
    if (!entry || entry.size === 0 || entry.size > SDK_METADATA_MAX_BYTES) refuse('sdk-package-json-limit');
    let captured = packageMetadata.get(root);
    if (!captured) {
      captured = readPackageFile(root, entry);
      packageMetadata.set(root, captured);
    }
    const rootDirectory = treeByPath.get(root);
    if (!rootDirectory || rootDirectory.kind !== 'directory') refuse('sdk-package-root-missing');
    return { realRoot: rootDirectory.identityFingerprint, packageBytes: captured.bytes };
  };
}

/** @internal Exercise the package-root callback through the production closure contract. */
export function createSdkPackageRootReaderForTest(input) {
  const fields = exactData(input, ['packageRoots', 'rootEntries', 'treeByPath', 'readPackageFile']);
  if (!fields || !(fields.packageRoots instanceof Set) || Object.getPrototypeOf(fields.packageRoots) !== Set.prototype ||
      !(fields.rootEntries instanceof Map) || Object.getPrototypeOf(fields.rootEntries) !== Map.prototype ||
      !(fields.treeByPath instanceof Map) || Object.getPrototypeOf(fields.treeByPath) !== Map.prototype ||
      typeof fields.readPackageFile !== 'function') refuse('test-adapter');
  return createSdkPackageRootReader(fields);
}

async function resolveSdkNodes({ manifest, inventoryByPath, packageRoots, readPackageRoot, readBytes }) {
  const lockEntry = inventoryByPath.get('bun.lock');
  if (!lockEntry || lockEntry.size === 0 || lockEntry.size > SDK_METADATA_MAX_BYTES ||
      lockEntry.sha256 !== manifest.source.bunLockSha256) refuse('sdk-lock-inventory-binding');
  let lock;
  try { lock = parseBunProductionLock(readBytes(lockEntry)); } catch { refuse('sdk-lock-invalid'); }
  if (lock.sha256 !== manifest.source.bunLockSha256) refuse('sdk-lock-signed-hash');
  const workspaces = Object.keys(lock.lock.workspaces).filter((key) => key !== '').sort();
  if (workspaces.length !== SERVICE_PRODUCTION_WORKSPACES.length ||
      workspaces.some((value, index) => value !== [...SERVICE_PRODUCTION_WORKSPACES].sort()[index])) {
    refuse('sdk-workspace-set-mismatch');
  }
  const sourceWorkspaces = SERVICE_PRODUCTION_WORKSPACES.map((workspace) => {
    const raw = lock.lock.workspaces[workspace];
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw) ||
        Object.getPrototypeOf(raw) !== Object.prototype) refuse('sdk-workspace-lock-identity');
    const name = Object.getOwnPropertyDescriptor(raw, 'name');
    const version = Object.getOwnPropertyDescriptor(raw, 'version');
    if (!name || !version || !Object.hasOwn(name, 'value') || !Object.hasOwn(version, 'value') ||
        typeof name.value !== 'string' || typeof version.value !== 'string') refuse('sdk-workspace-lock-identity');
    return Object.freeze({ path: workspace, packageName: name.value, packageVersion: version.value });
  });
  let closure;
  try {
    closure = await resolveBunProductionClosure({
      lock, contract: { sourceWorkspaces }, platform: manifest.target.platform,
      architecture: manifest.target.architecture, packageRoots, readPackageRoot,
    });
  } catch { refuse('sdk-production-closure'); }
  const { nodes, admittedRoots, closedRoots } = closure;
  if (admittedRoots.size + closedRoots.size !== packageRoots.size) refuse('sdk-package-root-unadmitted');
  return { nodes, closedRoots };
}

function sdkResolutionFingerprint(nodes, inventoryByPath) {
  const resolution = [...nodes.values()].map((node) => ({
    key: node.key, root: node.root, identity: node.identity, integrity: node.integrity,
    packageSha256: inventoryByPath.get(`${node.root}/package.json`)?.sha256,
    edges: node.edges,
  })).sort((left, right) => utf8Compare(left.key, right.key));
  return canonicalJsonHash(resolution, SDK_INVENTORY_LIMITS);
}

/** @internal */
export async function deriveSdkSubject({ manifest, inventory, readPackageRoot, readBytes, verifyFile }) {
  const inventoryByPath = sdkInventoryEntryMap(inventory);
  const { roots: packageRoots } = inventoryPackageRoots(inventory);
  const { nodes, closedRoots } = await resolveSdkNodes({ manifest, inventoryByPath, packageRoots, readPackageRoot, readBytes });
  const recordsByOwner = new Map([...nodes.values()].map((node) => {
    const prefix = `${node.root}/`;
    const records = inventory.payloadEntries.filter((entry) => entry.path.startsWith(prefix)).map((entry) => {
      const packageRelativePath = entry.path.slice(prefix.length);
      if (packageRelativePath === '' || packageRelativePath === 'node_modules' ||
          packageRelativePath.startsWith('node_modules/') || packageRelativePath.includes('/node_modules/')) return null;
      return Object.freeze({ ...entry, packageRelativePath });
    }).filter((entry) => entry !== null);
    return [node.key, Object.freeze(records)];
  }));
  const ownedPaths = new Set(['package.json', 'bun.lock', APPLICATION_BUNDLE_INVENTORY_PATH,
    ...[...closedRoots].map((root) => `${root}/package.json`)]);
  for (const records of recordsByOwner.values()) {
    for (const record of records) {
      if (ownedPaths.has(record.path)) refuse('sdk-package-record-duplicate');
      ownedPaths.add(record.path);
    }
  }
  for (const entry of inventory.payloadEntries) {
    if (!ownedPaths.has(entry.path)) refuse('sdk-package-inventory-unowned');
    verifyFile(entry);
  }
  const sdkEdge = nodes.get('workspace:daemon')?.edges.find((edge) =>
    edge.name === SDK_EXTERNAL_STATE_REQUIREMENTS.packageName && edge.kind === 'dependency');
  const sdkNode = sdkEdge && nodes.get(sdkEdge.targetKey);
  if (!sdkNode || sdkNode.identity !==
      `${SDK_EXTERNAL_STATE_REQUIREMENTS.packageName}@${SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion}` ||
      sdkNode.integrity !== SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity) refuse('sdk-package-lock-identity');
  let sdkClosure;
  try {
    sdkClosure = collectBunPackageClosure({ nodes, rootKey: sdkNode.key, recordsByOwner, requireExternal: true });
  } catch { refuse('sdk-package-closure'); }
  const records = sdkClosure.recordsByOwner.get(sdkNode.key) ?? [];
  const config = records.find((record) => record.packageRelativePath === 'src/config/config-schema-version.ts');
  const session = records.find((record) => record.packageRelativePath === 'src/session/session-manager.ts');
  if (!config || !session || config.size > SDK_METADATA_MAX_BYTES || session.size > SDK_METADATA_MAX_BYTES) {
    refuse('sdk-marker-source-missing');
  }
  let derived;
  try {
    derived = assertSdkExternalStateContract({ packages: sdkClosure.packages,
      configSchemaVersionSource: readBytes(config), sessionManagerSource: readBytes(session),
      sdkExternalStateContractFingerprint: manifest.compatibility.roles.daemon.sdkExternalStateContractFingerprint });
  } catch { refuse('sdk-external-state-contract'); }
  return Object.freeze({ sdkContract: derived.sdkContract, closureFingerprint: derived.closureFingerprint,
    resolutionFingerprint: sdkResolutionFingerprint(nodes, inventoryByPath), nodes, inventoryByPath, sdkNode });
}

async function inspectSdkInstallation(native, binding, sdk, budget, observations) {
  // A management-only scope still proves the SDK package, never a personal profile.
  if (sdk.profileRoot !== null) observeSdkProfileRoot(native, binding, sdk, observations);
  const installation = openRoot(native, sdk.installationRoot, 'sdk-install', 'daemon', binding.roles, true);
  installation.roles = binding.roles;
  try {
    const manifestPath = relativePath(sdk.provenanceManifestPath, 'sdk-provenance-path');
    const signaturePath = relativePath(sdk.provenanceSignaturePath, 'sdk-signature-path');
    const budgetBeforeRoot = { entries: budget.entries, markerBytes: budget.markerBytes };
    const tree = scanTree(native, installation.handle, installation.identity,
      'daemon', 'sdk-install', binding.roles, budget);
    const treeByPath = new Map(tree.items.map((item) => [item.path, item]));
    const observedFacts = new Map();
    const manifestObservation = readSdkFile(native, installation, sdk, manifestPath,
      SDK_METADATA_MAX_BYTES, null, treeByPath, observedFacts);
    const signatureObservation = readSdkFile(native, installation, sdk, signaturePath,
      16 * 1024, null, treeByPath, observedFacts);
    const verified = verifyPinnedDeploymentProvenance({
      purpose: 'application',
      manifestBytes: manifestObservation.bytes,
      signatureBytes: signatureObservation.bytes,
      platform: 'win32',
      architecture: 'x64',
    }).manifest;
    let inventoryFacts;
    const inventoryRelative = relativePath(verified.inventory.path, 'sdk-inventory-path');
    const inventoryTreeItem = treeByPath.get(inventoryRelative);
    if (!inventoryTreeItem || inventoryTreeItem.kind !== 'file') refuse('sdk-inventory-missing');
    const inventoryProfileFacts = externalObject(native, installation.handle, inventoryRelative, 'facts', 0);
    if (inventoryProfileFacts.kind !== 'file' ||
        serviceNativeIdentityFingerprint(inventoryProfileFacts.identity, 'win32', 'service-sdk-install-file') !==
          inventoryTreeItem.identityFingerprint) refuse('sdk-inventory-profile-facts');
    const inventoryAbsolutePath = path.join(sdk.installationRoot, ...inventoryRelative.split('/'));
    inventoryFacts = readSdkRawFacts(native, inventoryAbsolutePath, SDK_INVENTORY_MAX_BYTES);
    assertSdkPhysicalIdentity(inventoryProfileFacts.identity, inventoryFacts);
    if (inventoryFacts.size !== verified.inventory.byteLength ||
        inventoryFacts.sha256 !== verified.inventory.sha256) refuse('sdk-inventory-manifest-binding');
    const inventoryBytes = readSdkInventoryStream(native, inventoryAbsolutePath, inventoryFacts);
    const inventoryProfileAfter = externalObject(native, installation.handle, inventoryRelative, 'facts', 0);
    const inventoryFactsAfter = readSdkRawFacts(native, inventoryAbsolutePath, SDK_INVENTORY_MAX_BYTES);
    if (inventoryProfileAfter.kind !== 'file' ||
        serviceNativeIdentityFingerprint(inventoryProfileAfter.identity, 'win32', 'service-sdk-install-file') !==
          inventoryTreeItem.identityFingerprint ||
        canonicalJsonHash(inventoryFactsAfter) !== canonicalJsonHash(inventoryFacts)) {
      refuse('sdk-inventory-root-drift');
    }
    let inventoryValue;
    try {
      inventoryValue = parseCanonicalJsonBytes(inventoryBytes, SDK_INVENTORY_LIMITS);
      validateBundleInventory(inventoryValue, { platform: 'win32' });
      validateApplicationDeploymentManifest(verified, inventoryValue);
    } catch {
      refuse('sdk-inventory-invalid');
    }
    if (verified.target.platform !== 'win32' || verified.target.architecture !== 'x64' ||
        verified.compatibility.roles.daemon.sdkExternalStateContractFingerprint !==
          sdk.sdkExternalStateContractFingerprint ||
        binding.candidate.compatibility.roles.daemon.sdkExternalStateContractFingerprint !==
          sdk.sdkExternalStateContractFingerprint) refuse('sdk-signed-contract');
    validateSdkInstalledLayout(tree.items, sdk, verified, inventoryValue);
    observations.push(rootObservation(
      'daemon-sdk-installation-root', 'sdk-install', sdk.installationRoot,
      installation.identityFingerprint, null, tree.listingFingerprint,
      budget.entries - budgetBeforeRoot.entries,
      budget.markerBytes - budgetBeforeRoot.markerBytes,
    ));
    const { roots: packageRoots, rootEntries } = inventoryPackageRoots(inventoryValue);
    const packageObservedFacts = new Map(observedFacts);
    const readPackageRoot = createSdkPackageRootReader({
      packageRoots,
      rootEntries,
      treeByPath,
      readPackageFile: (root, entry) => readSdkFile(native, installation, sdk,
        `${root}/package.json`, SDK_METADATA_MAX_BYTES, entry, treeByPath, packageObservedFacts),
    });
    const subject = await deriveSdkSubject({ manifest: verified, inventory: inventoryValue, readPackageRoot,
      readBytes: (entry) => readSdkFile(native, installation, sdk, entry.path,
        SDK_METADATA_MAX_BYTES, entry, treeByPath, packageObservedFacts).bytes,
      verifyFile: (entry) => observeSdkFileFacts(native, installation, sdk, entry.path, entry,
        treeByPath, packageObservedFacts),
    });
    const finalTree = scanTree(native, installation.handle, installation.identity,
      'daemon', 'sdk-install', binding.roles, {
        entries: 0,
        markerBytes: 0,
      });
    if (finalTree.listingFingerprint !== tree.listingFingerprint) refuse('sdk-install-tree-drift');
    return subject.sdkContract;
  } finally {
    closeServiceHandle(native, installation.handle);
  }
}

// Each of these objects makes the bot select the managed authority, whatever is in it. One that
// does not admit the management account exists as well.
function managedTrace(plain, observe, isAbsent) {
  let found;
  try { found = observe(); } catch (error) {
    if (plain && error?.code === 'SERVICE_ACCESS_DENIED') refuse('managed-traces');
    throw error;
  }
  if (plain && !isAbsent(found)) refuse('managed-traces');
  return found;
}

// Returns whether the channels are a plain map. Such a map has no format marker, every release
// reads it and the service never writes it, so no retained format is recorded for it.
function inspectBotChannels(native, binding, observations, formats) {
  const absolutePath = binding.channelsConfig;
  const file = observeFile(native, {
    rootId: 'bot-channels-config', absolutePath, profile: 'config', component: 'bot',
    roles: binding.roles, required: true, maximum: SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
  });
  let routes = null;
  try {
    // No plain map can have one of these keys.
    if (Object.hasOwn(file.value, 'managementStamp') || Object.hasOwn(file.value, 'version')) validateManagedChannelsV2(file.value);
    else routes = Object.values(parseChannelMap(file.value));
  } catch { refuse('unsupported-channels-format'); }
  const plain = routes !== null;
  if (plain) {
    // The bot would log in and then end without naming the reason.
    if (binding.plainHostIds === null) refuse('plain-channels-environment');
    if (routes.some(({ hostId }) => !binding.plainHostIds.includes(hostId))) refuse('channel-host-unknown');
  } else {
    recordFormat(formats, 'bot-mapping-reader', registeredFormat('bot-mapping-reader', file.value));
  }
  observations.push(file.observation);
  const isAbsent = ({ kind }) => kind === 'absent';
  const parent = path.dirname(absolutePath);
  const historyPath = path.join(parent, `.${path.basename(absolutePath)}.managed-history.json`);
  const blockerPath = path.join(parent, `.${path.basename(absolutePath)}.genesis-bootstrap-blocker`);
  const opened = openRoot(native, parent, 'config', 'bot', binding.roles, true);
  try {
    const history = managedTrace(plain,
      () => externalObject(native, opened.handle, path.basename(historyPath), 'facts', 0), isAbsent);
    if (history.kind === 'absent') {
      observations.push(rootObservation('bot-managed-history', 'config', historyPath, null,
        absenceFingerprint(history.absence), null, 0, 0));
    } else {
      if (history.kind !== 'file') refuse('managed-history-type');
      identityFingerprint(history.identity, 'bot', 'config', false, binding.roles);
      const bytes = readFile(native, opened.handle, path.basename(historyPath), SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
        'bot', 'config', binding.roles);
      if (serviceNativeIdentityFingerprint(bytes.identity, 'win32', 'service-bot-config-file') !==
          serviceNativeIdentityFingerprint(history.identity, 'win32', 'service-bot-config-file')) {
        refuse('managed-history-drift');
      }
      const marker = parseJson(Buffer.from(bytes.bytes), SERVICE_COMPATIBILITY_LIMITS.jsonBytes, 'managed-history-json');
      validateManagedHistoryMarker(marker);
      recordFormat(formats, 'bot-mapping-reader', registeredFormat('bot-mapping-reader', marker));
      observations.push(rootObservation('bot-managed-history', 'config', historyPath,
        opened.identityFingerprint, null,
        canonicalJsonHash({ fileIdentityFingerprint: serviceNativeIdentityFingerprint(
          history.identity, 'win32', 'service-bot-config-file'),
        payloadFingerprint: createHash('sha256').update(bytes.bytes).digest('hex') }), 1, 0));
    }
    const blocker = managedTrace(plain,
      () => externalObject(native, opened.handle, path.basename(blockerPath), 'facts', 0), isAbsent);
    if (blocker.kind === 'file') refuse('genesis-blocker-present');
    if (blocker.kind === 'directory') refuse('genesis-blocker-type');
    observations.push(rootObservation('bot-genesis-blocker', 'config', blockerPath, null,
      absenceFingerprint(blocker.absence), null, 0, 0));
  } finally {
    try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
  }
  return plain;
}

function inspectBotRetained(native, binding, plain, budget, observations, formats) {
  const rootPath = path.join(path.dirname(binding.channelsConfig), '.gjc-remote-control');
  // An empty control directory counts as well, so a plain map needs its absence.
  const result = managedTrace(plain, () => observeDirectory(native, {
    rootId: 'bot-control-state', absolutePath: rootPath, profile: 'retained-state',
    component: 'bot', roles: binding.roles, required: false, budget,
  }), ({ rootIdentityFingerprint }) => rootIdentityFingerprint === null);
  observations.push(result.observation);
  if (result.items.length === 0) return;
  const byPath = new Map(result.items.map((item) => [item.path, item]));
  const retainedRecords = [];
  const root = byPath.get('control-root.json');
  let activeWrapperName = null;
  if (root && root.kind !== 'file') refuse('control-root-type');
  if (root) {
    const opened = openRoot(native, rootPath, 'retained-state', 'bot', binding.roles, true);
    try {
      if (opened.identityFingerprint !== result.rootIdentityFingerprint) refuse('root-drift');
      const control = readFile(native, opened.handle, 'control-root.json', SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
        'bot', 'retained-state', binding.roles);
      if (serviceNativeIdentityFingerprint(control.identity, 'win32', 'service-bot-retained-file') !==
          root.identityFingerprint) refuse('control-root-drift');
      const record = parseJson(Buffer.from(control.bytes), SERVICE_COMPATIBILITY_LIMITS.jsonBytes, 'control-root-json');
      if (!isControlRoot(record)) refuse('control-root');
      retainedRecords.push(record);
      recordFormat(formats, 'bot-mapping-reader', registeredFormat('bot-mapping-reader', record));
      const wrapperName = record.wrapperRelativeName;
      activeWrapperName = wrapperName;
      const wrapperRecord = byPath.get(wrapperName);
      if (!wrapperRecord || wrapperRecord.kind !== 'file') refuse('control-wrapper-missing');
      const wrapperObservation = readFile(native, opened.handle, wrapperName, SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
        'bot', 'retained-state', binding.roles);
      if (serviceNativeIdentityFingerprint(wrapperObservation.identity, 'win32', 'service-bot-retained-file') !==
          wrapperRecord.identityFingerprint) refuse('control-wrapper-drift');
      const wrapper = parseJson(Buffer.from(wrapperObservation.bytes), SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
        'control-wrapper-json');
      retainedRecords.push(wrapper);
      const valid = record.wrapperKind === 'managed-v1-wrapper'
        ? isManagedV1Wrapper(wrapper)
        : isLegacyRetainedWrapper(wrapper);
      if (!valid || wrapper.wrapperFingerprint !== record.wrapperFingerprint ||
          wrapper.anchorFingerprint !== record.anchorFingerprint || wrapper.fenceGeneration !== record.fenceGeneration) {
        refuse('control-wrapper');
      }
      recordFormat(formats, 'bot-mapping-reader', registeredFormat('bot-mapping-reader', wrapper));
    } finally {
      try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
    }
  }
  if (!root && (byPath.has('managed-v1-wrapper.json') || byPath.has('legacy-retained.json'))) {
    refuse('control-root-missing');
  }
  for (const item of result.items) {
    if (item.kind === 'directory' && item.path !== 'bot-state') refuse('unknown-bot-retained-directory');
  }
  for (const item of result.items) {
    if (item.kind === 'directory' || item.path === 'control-root.json' || item.path === activeWrapperName) continue;
    if (!item.path.endsWith('.json')) refuse('unknown-bot-retained-file');
    const opened = openRoot(native, rootPath, 'retained-state', 'bot', binding.roles, true);
    try {
      const file = readFile(native, opened.handle, item.path, SERVICE_COMPATIBILITY_LIMITS.jsonBytes,
        'bot', 'retained-state', binding.roles);
      if (serviceNativeIdentityFingerprint(file.identity, 'win32', 'service-bot-retained-file') !==
          item.identityFingerprint) refuse('bot-retained-drift');
      const record = parseJson(Buffer.from(file.bytes), SERVICE_COMPATIBILITY_LIMITS.jsonBytes, 'bot-retained-json');
      retainedRecords.push(record);
    } finally {
      try { native.close_service_handle(opened.handle); } catch { refuse('native-close'); }
    }
  }
  validateBotRegisteredRecords(retainedRecords, formats);
}

function makeFormats(component, sets) {
  const domains = component === 'bot'
    ? [DEPLOYMENT_FORMAT_REGISTRY.bot]
    : [DEPLOYMENT_FORMAT_REGISTRY.daemonAppSession, DEPLOYMENT_FORMAT_REGISTRY.workspaceLifecycle];
  return Object.freeze(Object.fromEntries(domains.map(({ domain }) => [
    domain,
    Object.freeze([...sets[domain]].sort(utf8Compare)),
  ])));
}

function makeReceipt(serviceKey, scopeFingerprint, observations, formats, sdkContractFingerprint, nativeAuthority,
  coverage = 'declared-roots-only') {
  const roots = [...observations].sort((left, right) => utf8Compare(left.rootId, right.rootId));
  for (let index = 1; index < roots.length; index += 1) {
    if (roots[index - 1].rootId === roots[index].rootId) refuse('duplicate-root');
  }
  const receipt = {
    schemaVersion: 1,
    serviceKey,
    scopeFingerprint,
    rootObservations: roots,
    observedRetainedFormats: formats,
    sdkExternalStateContractFingerprint: sdkContractFingerprint,
    coverage,
    receiptFingerprint: null,
  };
  receipt.receiptFingerprint = canonicalJsonHash(Object.fromEntries(Object.entries(receipt).filter(([key]) =>
    key !== 'receiptFingerprint')));
  const frozen = freezeCopy(receipt);
  if (nativeAuthority) RECEIPT_BRANDS.add(frozen);
  return frozen;
}

async function observeScope(native, binding, nativeAuthority) {
  const budget = { entries: 0, markerBytes: 0 };
  const observations = [];
  const sets = Object.fromEntries(REGISTRY_DOMAINS.map(({ domain }) => [domain, new Set()]));
  const catalogFile = observeFile(native, {
    rootId: 'service-authority-catalog',
    absolutePath: path.join(binding.workingDirectory, 'service-authority.json'),
    profile: 'config', component: binding.component, roles: binding.roles,
    required: true, maximum: SERVICE_COMPATIBILITY_LIMITS.catalogBytes, budget,
  });
  observations.push(catalogFile.observation);
  const catalog = validateCatalog(catalogFile.bytes, binding);
  let observedSdkContract = null;
  if (binding.component === 'bot') {
    const plain = inspectBotChannels(native, binding, observations, sets);
    inspectBotRetained(native, binding, plain, budget, observations, sets);
  } else {
    observedSdkContract = await inspectDaemonScope(native, binding, catalog, budget, observations, sets);
  }
  const observedRetainedFormats = makeFormats(binding.component, sets);
  const scopeReceipt = makeReceipt(binding.serviceKey, catalog.scopeFingerprint, observations,
    observedRetainedFormats, observedSdkContract?.sdkExternalStateContractFingerprint ?? null,
    nativeAuthority);
  return Object.freeze({ scopeReceipt, observedRetainedFormats, observedSdkContract });
}

function captureBinding(input, testOnly = false) {
  const fields = exactData(input, [
    'candidate', 'component', 'serviceKey', 'roles', 'workingDirectory', 'channelsConfig', 'plainHostIds',
  ]);
  if (!fields || !COMPONENTS.has(fields.component)) refuse('binding');
  try { validateServiceKey(fields.serviceKey, fields.component); } catch { refuse('service-key'); }
  const roleFields = exactData(fields.roles, ROLE_KEYS);
  if (!roleFields) refuse('roles');
  try { validateServiceRoles(roleFields, 'win32'); } catch { refuse('roles'); }
  const roles = Object.freeze(Object.fromEntries(ROLE_KEYS.map((key) => {
    const principal = exactData(roleFields[key], ['kind', 'value']);
    if (!principal) refuse('roles');
    return [key, Object.freeze(principal)];
  })));
  const workingDirectory = windowsPath(fields.workingDirectory, 'working-directory');
  const channelsConfig = fields.component === 'bot'
    ? windowsPath(fields.channelsConfig, 'channels-config')
    : fields.channelsConfig === null ? null : refuse('channels-config');
  // The hosts that the bot knows with a plain channel map, or null if it cannot start with one.
  const plainHostIds = fields.plainHostIds === null ? null : exactArray(fields.plainHostIds, 4096);
  if (fields.plainHostIds !== null && (!plainHostIds || fields.component !== 'bot' ||
      plainHostIds.some((hostId) => typeof hostId !== 'string'))) refuse('host-ids');
  try {
    validateApplicationDeploymentManifest(fields.candidate);
    if (fields.candidate.target.platform !== 'win32' || fields.candidate.target.architecture !== 'x64') refuse('candidate-target');
    if (!testOnly) assertPinnedDeploymentManifest(fields.candidate, 'application');
  } catch (error) {
    if (error?.code?.startsWith('SERVICE_COMPATIBILITY_')) throw error;
    refuse('candidate-provenance');
  }
  return Object.freeze({ candidate: fields.candidate, component: fields.component,
    serviceKey: fields.serviceKey, roles, workingDirectory, channelsConfig, plainHostIds });
}

function createObserver(native, binding, nativeAuthority = true) {
  let evidence = null;
  let failed = false;
  const capture = async () => {
    if (failed) refuse('observer-failed');
    if (evidence !== null) return evidence;
    try {
      evidence = await observeScope(native, binding, nativeAuthority);
      return evidence;
    } catch (error) {
      failed = true;
      throw error;
    }
  };
  // The host derives the Launch scope from readServiceAuthorityScope; the
  // observed receipt must bind the same catalog fingerprint.
  const observedFor = async (expected) => {
    const observed = await capture();
    if (!RECEIPT_BRANDS.has(observed.scopeReceipt)) refuse('receipt-provenance');
    if (expected !== undefined) {
      const fields = exactData(expected, ['expectedScopeFingerprint']);
      if (!fields || typeof fields.expectedScopeFingerprint !== 'string') refuse('binding');
      if (observed.scopeReceipt.scopeFingerprint !== fields.expectedScopeFingerprint) refuse('scope-drift');
    }
    return observed;
  };
  const assertFirstInstall = async (expected = undefined) => {
    const observed = await observedFor(expected);
    return assertFirstServiceInstallCompatible({
      candidate: binding.candidate,
      component: binding.component,
      scopeReceipt: observed.scopeReceipt,
      observedRetainedFormats: observed.observedRetainedFormats,
      observedSdkContract: observed.observedSdkContract,
    });
  };
  const revalidate = async () => {
    if (failed || evidence === null) refuse('observer-not-observed');
    try {
      const current = await observeScope(native, binding, nativeAuthority);
      if (current.scopeReceipt.receiptFingerprint !== evidence.scopeReceipt.receiptFingerprint ||
          canonicalJsonHash(current.observedRetainedFormats) !== canonicalJsonHash(evidence.observedRetainedFormats) ||
          canonicalJsonHash(current.observedSdkContract) !== canonicalJsonHash(evidence.observedSdkContract)) refuse('scope-drift');
      return true;
    } catch (error) {
      failed = true;
      throw error;
    }
  };
  // Windows update: the signed candidate must read every observed retained
  // format and keep the stable target/runtime/native/wire/SDK contracts of the
  // authenticated current release, which stays the rollback predecessor.
  const assertUpdate = async (input) => {
    const fields = exactData(input, ['current', 'expectedScopeFingerprint']);
    if (!fields) refuse('binding');
    const observed = await observedFor({ expectedScopeFingerprint: fields.expectedScopeFingerprint });
    try {
      return assertReleaseTransitionCompatible({
        current: fields.current,
        candidate: binding.candidate,
        predecessor: fields.current,
        component: binding.component,
        observedRetainedFormats: observed.observedRetainedFormats,
        sdkExternalStateContractFingerprint: binding.component === 'daemon'
          ? observed.observedSdkContract?.sdkExternalStateContractFingerprint ?? null
          : null,
      });
    } catch (error) {
      if (error?.code?.startsWith('SERVICE_COMPATIBILITY_')) throw error;
      return refuse('transition-incompatible');
    }
  };
  return Object.freeze({ assertFirstInstall, assertUpdate, revalidate });
}

/**
 * Read-only projection of the protected service-authority catalog used to
 * derive the Windows service Launch before any service write. The catalog is
 * opened through the native external-root authority and fully validated,
 * including its self fingerprint and roles binding. The compatibility
 * observer re-reads the same catalog and the host compares both fingerprints.
 */
export function readServiceAuthorityScope(native, input) {
  const fields = exactData(input, ['component', 'serviceKey', 'roles', 'workingDirectory']);
  if (!fields || !COMPONENTS.has(fields.component) || native === null || typeof native !== 'object') refuse('binding');
  try { validateServiceKey(fields.serviceKey, fields.component); } catch { refuse('service-key'); }
  try { validateServiceRoles(fields.roles, 'win32'); } catch { refuse('roles'); }
  const binding = Object.freeze({
    component: fields.component, serviceKey: fields.serviceKey, roles: fields.roles,
    workingDirectory: windowsPath(fields.workingDirectory, 'working-directory'),
  });
  const catalogFile = observeFile(native, {
    rootId: 'service-authority-catalog',
    absolutePath: path.join(binding.workingDirectory, 'service-authority.json'),
    profile: 'config', component: binding.component, roles: binding.roles,
    required: true, maximum: SERVICE_COMPATIBILITY_LIMITS.catalogBytes,
  });
  const catalog = validateCatalog(catalogFile.bytes, binding);
  return Object.freeze({
    scopeFingerprint: catalog.scopeFingerprint,
    sdkProfileRoot: catalog.sdk === null ? null : catalog.sdk.profileRoot,
  });
}

/**
 * Build a single-operation observer over already-bound effective service
 * configuration. The production caller must bind paths and component to its
 * verified request before constructing this object; this observer never accepts
 * caller-supplied roots, format sets, receipts, SDK contracts, or trust keys.
 */
export function createServiceCompatibilityObserver(input) {
  if (process.platform !== 'win32') refuse('windows-only');
  const binding = captureBinding(input);
  return createObserver(createServiceNative({ roles: binding.roles }), binding, true);
}

/** @internal Fake observations can exercise refusals but never receive native-evidence authority. */
export function createServiceCompatibilityObserverForTest(input) {
  const fields = exactData(input, ['binding', 'native']);
  if (!fields || fields.native === null || typeof fields.native !== 'object') refuse('test-adapter');
  const binding = captureBinding(fields.binding, true);
  for (const name of ['open_service_external_root', 'read_service_external_object', 'close_service_handle']) {
    if (typeof fields.native[name] !== 'function') refuse('test-adapter');
  }
  const native = { ...fields.native };
  return createObserver(Object.freeze(native), binding, false);
}

const LINUX_AUTHORITY_CATALOG = '/etc/gjc-first-install/g003-first-install-v1/service-authority.json';
const LINUX_HOST_STATE = '/var/lib/gjc-remote/host-state';
const LINUX_PATH_SOURCE = Object.freeze({
  packageVersion: '0.20.0',
  packageSha256: '725536de8d7643c9a2dba98d05fccac3cb747071d03a308ece18ff78f3e957d9',
  dirsSha256: '199442b56a47bd10540a3582df856c8beae1ba289f8a19ae1ff557a0790b10fa',
  envFileSha256: 'f2dc28f746b90f6c7e75a89dc3de0a7b228d04b93af49fcb830c5835b042f4bd',
});
const LINUX_PATH_ENV_KEYS = new Set([
  'HOME', 'GJC_CONFIG_DIR', 'PI_CONFIG_DIR', 'GJC_CODING_AGENT_DIR', 'PI_CODING_AGENT_DIR',
  'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME',
]);
// Selection is capped at 80 signed file entries per open; each handle also
// tracks the native prefix, child-count, and name-byte history independently.
const LINUX_PUBLICATION_BATCH_FILES = 80;
const LINUX_EXTERNAL_HISTORY_LIMITS = Object.freeze({
  entries: 100_000,
  nameBytes: 64 * 1024 * 1024,
});
const LINUX_BOUND_INSTALL_KEYS = Object.freeze(['generation', 'roles', 'managementGid', 'peerUid', 'peerUrl',
  'scopeFingerprint', 'environmentSha256', 'runtimeSha256', 'target', 'serviceKey', 'source', 'configuration']);

// Mirror PrepareLinuxExternalHistory: request plus opened prefixes, then all
// listed children; bytes count the relative request and full relative paths.
function linuxExternalHistoryBase(relative) {
  const segments = relative === '' ? [] : relative.split('/');
  let prefix = '';
  let nameBytes = Buffer.byteLength(relative, 'utf8');
  for (const segment of segments) {
    prefix = prefix === '' ? segment : `${prefix}/${segment}`;
    nameBytes += Buffer.byteLength(prefix, 'utf8');
  }
  return { entries: segments.length + 1, nameBytes };
}

function linuxExternalHistoryCharge(relative, observation) {
  const charge = linuxExternalHistoryBase(relative);
  const children = observation.entries;
  if (children === null) return charge;
  if (!Array.isArray(children)) refuse('native-directory');
  for (const value of children) {
    const entry = exactData(value, DIRECTORY_ENTRY_KEYS);
    if (!entry || typeof entry.name !== 'string' || !['file', 'directory'].includes(entry.kind)) {
      refuse('native-directory');
    }
    const child = relative === '' ? entry.name : `${relative}/${entry.name}`;
    charge.nameBytes += Buffer.byteLength(child, 'utf8');
  }
  charge.entries += children.length;
  if (!Number.isSafeInteger(charge.entries) || !Number.isSafeInteger(charge.nameBytes)) refuse('inventory-limit');
  return charge;
}

function linuxExternalHistoryExceeded(used, charge) {
  return charge.entries > LINUX_EXTERNAL_HISTORY_LIMITS.entries ||
    charge.nameBytes > LINUX_EXTERNAL_HISTORY_LIMITS.nameBytes ||
    used.entries > LINUX_EXTERNAL_HISTORY_LIMITS.entries - charge.entries ||
    used.nameBytes > LINUX_EXTERNAL_HISTORY_LIMITS.nameBytes - charge.nameBytes;
}

function createLinuxPublicationReader(native, binding, initial) {
  let opened = initial;
  let used = { entries: 0, nameBytes: 0 };
  const rotate = () => {
    const previous = opened;
    opened = null;
    if (previous !== initial) closeServiceHandle(native, previous.handle);
    const next = openRoot(native, binding.installationRoot, 'sdk-install', 'daemon', binding.roles, true);
    if (next.identityFingerprint !== initial.identityFingerprint) {
      closeServiceHandle(native, next.handle);
      refuse('sdk-publication-identity');
    }
    opened = next;
    used = { entries: 0, nameBytes: 0 };
  };
  const read = (relative, mode, maximum = 0) => {
    relativePath(relative, 'relative-path', true, 'linux');
    const base = linuxExternalHistoryBase(relative);
    // Native charges the listed children before it returns a directory. Start
    // each noninitial listing on an empty handle so that child charges cannot
    // make an otherwise recoverable observation fail inside the native call.
    if ((mode === 'directory' && (used.entries !== 0 || used.nameBytes !== 0)) ||
        linuxExternalHistoryExceeded(used, base)) rotate();
    if (linuxExternalHistoryExceeded({ entries: 0, nameBytes: 0 }, base)) refuse('inventory-limit');
    const observation = externalObject(native, opened.handle, relative, mode, maximum);
    const charge = linuxExternalHistoryCharge(relative, observation);
    if (linuxExternalHistoryExceeded(used, charge)) refuse('inventory-limit');
    used.entries += charge.entries;
    used.nameBytes += charge.nameBytes;
    return observation;
  };
  const close = () => {
    if (opened && opened !== initial) {
      const previous = opened;
      opened = null;
      closeServiceHandle(native, previous.handle);
    }
  };
  return { read, close };
}

function linuxPending(reason) {
  throw Object.assign(new Error(`Linux compatibility evidence unavailable: ${reason}`), {
    code: 'SERVICE_PENDING', operation: 'observe_service_compatibility', writes: 0, ambiguous: false,
  });
}

function stringMap(value, reason, maximum = 64) {
  if (value === null || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).length > maximum) refuse(reason);
  const result = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = typeof key === 'string' && Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') ||
        typeof descriptor.value !== 'string' || CONTROL_CHARS.test(descriptor.value) ||
        Buffer.byteLength(descriptor.value, 'utf8') > 4095) refuse(reason);
    result[key] = descriptor.value;
  }
  return result;
}

/** Pure model of the pinned utils 0.20.0 path branches; this grants no OS authority. */
export function resolveLinuxSdkStatePaths(input) {
  const fields = exactData(input, ['workingDirectory', 'homeDirectory', 'accountHome',
    'environment', 'projectEnvironment', 'xdgDirectories']);
  if (!fields) refuse('linux-path-input');
  const workingDirectory = linuxPath(fields.workingDirectory, 'linux-workdir');
  const environment = stringMap(fields.environment, 'linux-path-environment');
  if (Object.keys(environment).some((key) => !LINUX_PATH_ENV_KEYS.has(key))) refuse('linux-path-environment');
  if (environment.HOME !== undefined && environment.HOME !== fields.homeDirectory) refuse('linux-path-environment');
  const project = exactData(fields.projectEnvironment, ['values', 'dynamic']);
  const dynamic = project && exactArray(project.dynamic, 64);
  if (!project || !dynamic || dynamic.some((key) => typeof key !== 'string')) refuse('linux-project-environment');
  const values = stringMap(project.values, 'linux-project-environment');
  const trusted = (key) => {
    const value = environment[key];
    return value && !(Object.hasOwn(values, key) && (dynamic.includes(key) || values[key] === value))
      ? value : undefined;
  };
  const usableHome = (value) => typeof value === 'string' && posix.isAbsolute(value) &&
    posix.normalize(value) !== '/' ? value : null;
  const runtimeHome = usableHome(fields.homeDirectory);
  const accountHome = usableHome(fields.accountHome);
  const ambiguous = Object.hasOwn(values, 'HOME') && (dynamic.includes('HOME') || values.HOME === runtimeHome);
  const home = (!ambiguous && runtimeHome) || accountHome;
  if (!home) linuxPending('trusted-home');
  const configName = (key) => {
    const value = trusted(key)?.trim();
    return value && !posix.normalize(value).split(/[\\/]/).includes('..') ? value : undefined;
  };
  const configRoot = linuxPath(posix.join(home, configName('GJC_CONFIG_DIR') ??
    configName('PI_CONFIG_DIR') ?? '.gjc'), 'linux-sdk-config-root');
  const override = trusted('GJC_CODING_AGENT_DIR') ?? trusted('PI_CODING_AGENT_DIR');
  const agentDir = override ? linuxPath(posix.resolve(workingDirectory, override), 'linux-sdk-agent-root') :
    posix.join(configRoot, 'agent');
  const xdgEligible = agentDir === posix.join(configRoot, 'agent');
  const directories = fields.xdgDirectories;
  if (directories === null || typeof directories !== 'object' || Object.getPrototypeOf(directories) !== Object.prototype) {
    refuse('linux-xdg-observations');
  }
  const consumed = new Set();
  const category = (key) => {
    const value = trusted(key);
    // In the signed source, existsSync is inside this nonempty-env branch.
    if (!value) return { root: configRoot, agent: agentDir };
    const directory = linuxPath(posix.resolve(workingDirectory, value, 'gjc'), 'linux-xdg-path');
    const observed = Object.getOwnPropertyDescriptor(directories, directory);
    if (!observed || !observed.enumerable || !Object.hasOwn(observed, 'value') ||
        typeof observed.value !== 'boolean') linuxPending('target-uid-xdg-observation');
    consumed.add(directory);
    return xdgEligible && observed.value ? { root: directory, agent: directory } : { root: configRoot, agent: agentDir };
  };
  const data = category('XDG_DATA_HOME');
  const state = category('XDG_STATE_HOME');
  const cache = category('XDG_CACHE_HOME');
  if (Reflect.ownKeys(directories).some((key) => !consumed.has(key))) refuse('linux-xdg-observations');
  const projectRoots = [];
  for (let current = workingDirectory; ; current = posix.dirname(current)) {
    projectRoots.push(posix.join(current, '.gjc'));
    if (current === '/') break;
  }
  return freezeCopy({ homeDirectory: home, workDirs: [workingDirectory], nativeWorkspaceRoots: [],
    configRoot, profileRoot: agentDir, dataRoot: data.root, stateRoot: state.root, cacheRoot: cache.root,
    agentDataRoot: data.agent, agentStateRoot: state.agent, agentCacheRoot: cache.agent,
    projectRoots, hostStateRoot: LINUX_HOST_STATE });
}

const LINUX_NATIVE_ALIAS = 'node_modules/@gjc-remote/native-control';
const LINUX_NATIVE_ADDON = 'native-control/build/Release/native_control.node';

export function linuxCaptureLimit(relative) {
  const alias = relative.lastIndexOf(`${LINUX_NATIVE_ALIAS}/`);
  if (alias === 0 || (alias > 0 && relative[alias - 1] === '/')) {
    relative = `native-control${relative.slice(alias + LINUX_NATIVE_ALIAS.length)}`;
  }
  if (relative === 'bun.lock' || relative.endsWith('/package.json') || relative === 'package.json' ||
      relative.endsWith('/src/config/config-schema-version.ts') || relative.endsWith('/src/session/session-manager.ts') ||
      relative.endsWith('/src/dirs.ts') || relative.endsWith('/src/env-file.ts') ||
      relative === 'native-control/build/Release/native-control.manifest.json') return SDK_METADATA_MAX_BYTES;
  if (relative === 'native-control/build/Release/native-control.manifest.json.sig') return 16 * 1024;
  if (relative === 'native-control/release-keys/trusted.json') return 64 * 1024;
  return null;
}

function bytesForEntry(captured, entry) {
  if (!entry) refuse('sdk-file-not-in-installation');
  const bytes = captured.get(entry.path);
  if (!bytes || bytes.byteLength !== entry.size ||
      createHash('sha256').update(bytes).digest('hex') !== entry.sha256) refuse('sdk-file-content-mismatch');
  return bytes;
}

/** @internal Validate every captured record, including metadata not used by the SDK graph. */
export function validateLinuxCapturedMetadata(inventory, captured) {
  if (!(captured instanceof Map) || Object.getPrototypeOf(captured) !== Map.prototype ||
      Reflect.ownKeys(captured).length !== 0) refuse('sdk-metadata-binding');
  const records = [];
  let markerBytes = 0;
  for (const entry of inventory.payloadEntries) {
    const maximum = linuxCaptureLimit(entry.path);
    if (maximum === null) continue;
    if (entry.size === 0 || entry.size > maximum ||
        (markerBytes += entry.size) > SERVICE_COMPATIBILITY_LIMITS.markerBytes) refuse('sdk-metadata-limit');
    if (!Buffer.isBuffer(captured.get(entry.path))) refuse('sdk-metadata-binding');
    bytesForEntry(captured, entry);
    records.push([entry.path, entry.sha256]);
  }
  if (records.length !== captured.size) refuse('sdk-metadata-binding');
  return { markerBytes, entryCount: records.length, digest: canonicalJsonHash(records, SDK_INVENTORY_LIMITS) };
}

function assertLinuxNativeMetadata(manifest, inventoryByPath, captured) {
  const nativeMetadata = verifyPinnedNativeBuildManifest({
    packageBytes: bytesForEntry(captured, inventoryByPath.get('native-control/package.json')),
    manifestBytes: bytesForEntry(captured, inventoryByPath.get(manifest.nativeControl.manifestPath)),
    signatureBytes: bytesForEntry(captured, inventoryByPath.get(`${manifest.nativeControl.manifestPath}.sig`)),
    bundledTrustBytes: bytesForEntry(captured, inventoryByPath.get('native-control/release-keys/trusted.json')),
    platform: 'linux', architecture: 'x64',
  });
  const addon = inventoryByPath.get(LINUX_NATIVE_ADDON);
  if (nativeMetadata.manifestFingerprint !== manifest.nativeControl.manifestFingerprint ||
      nativeMetadata.contractVersion !== manifest.nativeControl.contractVersion ||
      nativeMetadata.contractRevision !== manifest.nativeControl.contractRevision ||
      nativeMetadata.napi !== 8 || nativeMetadata.addonBytesVerification !== 'required' ||
      nativeMetadata.addonLoadVerification !== 'required' || nativeMetadata.addonExportVerification !== 'required' ||
      !addon || addon.sha256 !== nativeMetadata.addonSha256 || addon.executablePolicy !== 'required') {
    refuse('sdk-native-provenance');
  }
  return nativeMetadata;
}

export async function inspectLinuxCandidate(candidate, captured) {
  const { manifest, inspection } = candidate;
  const files = exactArray(inspection.files, DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries + 1);
  if (!files || files.length !== manifest.archive.entryCount) refuse('sdk-install-layout');
  const inspectedFiles = new Map(files.map((entry) => [entry.path, entry]));
  const inventoryEntry = inspectedFiles.get(APPLICATION_BUNDLE_INVENTORY_PATH);
  if (inspectedFiles.size !== files.length || inventoryEntry?.size !== manifest.inventory.byteLength ||
      inventoryEntry.sha256 !== manifest.inventory.sha256 || inventoryEntry.executablePolicy !== 'forbidden') {
    refuse('sdk-file-inventory-mismatch');
  }
  const inventory = buildBundleInventory({ payloadEntries: files.filter((entry) => entry !== inventoryEntry) },
    { platform: 'linux' });
  validateApplicationDeploymentManifest(manifest, inventory);
  if (inspection.manifestFingerprint !== manifest.manifestFingerprint ||
      inspection.archiveByteLength !== manifest.archive.byteLength || inspection.archiveSha256 !== manifest.archive.sha256 ||
      inspection.entryCount !== files.length || inspection.inventoryFingerprint !== inventory.inventoryFingerprint ||
      inspection.treeFingerprint !== inventory.treeFingerprint) refuse('sdk-file-inventory-mismatch');
  const metadata = validateLinuxCapturedMetadata(inventory, captured);
  const nativeMetadata = assertLinuxNativeMetadata(manifest, sdkInventoryEntryMap(inventory), captured);
  const { roots, rootEntries } = inventoryPackageRoots(inventory);
  const subject = await deriveSdkSubject({ manifest, inventory,
    readPackageRoot: async (root) => roots.has(root) ? {
      realRoot: `${manifest.archive.sha256}/${root}`, packageBytes: bytesForEntry(captured, rootEntries.get(root)),
    } : null,
    readBytes: (entry) => bytesForEntry(captured, entry),
    verifyFile(entry) {
      const inspected = inspectedFiles.get(entry.path);
      if (!inspected || inspected.size !== entry.size || inspected.sha256 !== entry.sha256 ||
          inspected.executablePolicy !== entry.executablePolicy) refuse('sdk-file-inventory-mismatch');
    },
  });
  const pathSource = linuxPathSource(subject, (entry) => bytesForEntry(captured, entry));
  const critical = new Set([manifest.entrypoints.daemon, LINUX_NATIVE_ADDON, 'bun.lock', 'package.json',
    manifest.nativeControl.manifestPath, `${manifest.nativeControl.manifestPath}.sig`,
    'native-control/release-keys/trusted.json', `${subject.sdkNode.root}/src/config/config-schema-version.ts`,
    `${subject.sdkNode.root}/src/session/session-manager.ts`, `${pathSource.packageRoot}/src/dirs.ts`,
    `${pathSource.packageRoot}/src/env-file.ts`]);
  // The daemon imports the packaged alias. Check every admitted copy, not
  // just the workspace file used to verify the native build signature.
  if (!roots.has(LINUX_NATIVE_ALIAS)) refuse('sdk-native-provenance');
  for (const [root, entry] of rootEntries) {
    critical.add(entry.path);
    if (root !== LINUX_NATIVE_ALIAS && !root.endsWith(`/${LINUX_NATIVE_ALIAS}`)) continue;
    for (const original of [LINUX_NATIVE_ADDON, 'native-control/package.json', manifest.nativeControl.manifestPath,
      `${manifest.nativeControl.manifestPath}.sig`, 'native-control/release-keys/trusted.json']) {
      const path = `${root}${original.slice('native-control'.length)}`;
      const copy = subject.inventoryByPath.get(path);
      const source = subject.inventoryByPath.get(original);
      if (!copy || copy.sha256 !== source.sha256 || copy.size !== source.size ||
          copy.executablePolicy !== source.executablePolicy) refuse('sdk-native-provenance');
      critical.add(path);
    }
  }
  const entries = [...critical].sort(utf8Compare).map((path) => {
    const entry = subject.inventoryByPath.get(path);
    if (!entry) refuse('sdk-file-not-in-installation');
    return entry;
  });
  return Object.freeze({ subject, metadata, nativeMetadata, pathSource, roots, rootEntries, entries });
}

function linuxPathSource(subject, readBytes) {
  const edge = subject.sdkNode.edges.find((item) => item.name === '@gajae-code/utils' && item.kind === 'dependency');
  const utility = edge && subject.nodes.get(edge.targetKey);
  if (!utility || utility.version !== LINUX_PATH_SOURCE.packageVersion) linuxPending('sdk-path-source-version');
  const definitions = [['package.json', LINUX_PATH_SOURCE.packageSha256],
    ['src/dirs.ts', LINUX_PATH_SOURCE.dirsSha256], ['src/env-file.ts', LINUX_PATH_SOURCE.envFileSha256]];
  for (const [relative, expected] of definitions) {
    const entry = subject.inventoryByPath.get(`${utility.root}/${relative}`);
    if (!entry || entry.sha256 !== expected || entry.size > SDK_METADATA_MAX_BYTES ||
        createHash('sha256').update(readBytes(entry)).digest('hex') !== expected) linuxPending('sdk-path-source');
  }
  return freezeCopy({ packageRoot: utility.root, ...LINUX_PATH_SOURCE });
}

function linuxAccountHome(roles) {
  let response;
  try {
    response = execFileSync('/usr/bin/getent', ['passwd', roles.daemon.value.slice(4)], {
      env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LC_ALL: 'C' },
      encoding: 'utf8', timeout: 2000, maxBuffer: 4096, windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch { linuxPending('daemon-nss-home'); }
  if (!response.endsWith('\n') || response.slice(0, -1).includes('\n')) linuxPending('daemon-nss-home');
  const fields = response.slice(0, -1).split(':');
  if (fields.length !== 7 || fields[0] !== 'gjc-daemon' ||
      `uid:${fields[2]}` !== roles.daemon.value) linuxPending('daemon-nss-home');
  return linuxPath(fields[5], 'linux-account-home');
}

function linuxEffectivePaths(binding) {
  const environmentPath = `/etc/gjc-remote/daemon-${binding.serviceKey}.env`;
  const bytes = readDeploymentInputFile(environmentPath, 4096);
  try { verifyFirstInstallEnvironment(bytes, binding); } finally { bytes.fill(0); }
  // The fixed EnvironmentFile admits only connection keys and the shutdown
  // deadline. HOME comes from the bound unit; no XDG/profile/config selector is
  // inherited. Competing project env files are proved absent below, not parsed.
  return resolveLinuxSdkStatePaths({ workingDirectory: binding.configuration.workingDirectory,
    homeDirectory: binding.configuration.homeDirectory, accountHome: linuxAccountHome(binding.roles),
    environment: { HOME: binding.configuration.homeDirectory }, projectEnvironment: { values: {}, dynamic: [] },
    xdgDirectories: {} });
}

function linuxCatalog(native, binding, rootPaths, sdkContract) {
  const file = observeFile(native, { rootId: 'service-authority-catalog', absolutePath: LINUX_AUTHORITY_CATALOG,
    profile: 'config', component: 'daemon', roles: binding.roles,
    required: true, maximum: SERVICE_COMPATIBILITY_LIMITS.catalogBytes });
  const record = exactData(file.value, ['schemaVersion', 'kind', 'serviceKey', 'rolesFingerprint',
    'configurationFingerprint', 'sdk', 'rootPaths', 'scopeFingerprint']);
  const expected = { schemaVersion: 1, kind: 'linux-service-state-scope', serviceKey: binding.serviceKey,
    rolesFingerprint: serviceRolesFingerprint(binding.roles, 'linux'),
    configurationFingerprint: serviceConfigurationFingerprint(binding.configuration, { component: 'daemon', platform: 'linux' }),
    sdk: { installationRoot: binding.installationRoot, packageVersion: SDK_EXTERNAL_STATE_REQUIREMENTS.packageVersion,
      lockIntegrity: SDK_EXTERNAL_STATE_REQUIREMENTS.lockIntegrity,
      sdkExternalStateContractFingerprint: sdkContract.sdkExternalStateContractFingerprint }, rootPaths };
  if (!record || record.scopeFingerprint !== binding.scopeFingerprint ||
      canonicalJsonHash(expected) !== record.scopeFingerprint ||
      canonicalJsonHash(Object.fromEntries(Object.entries(record).filter(([key]) => key !== 'scopeFingerprint'))) !==
        record.scopeFingerprint) refuse('scope-catalog');
  return file.observation;
}

function sameLinuxObject(left, right) {
  return ['device', 'inode', 'mode', 'owner'].every((key) => left[key] === right[key]);
}

function linuxRootDefinitions(rootPaths) {
  return [
    ['daemon-workdir-root', rootPaths.workDirs[0], true], ['daemon-home-root', rootPaths.homeDirectory, true],
    ['daemon-host-state-root', rootPaths.hostStateRoot, true],
    ['daemon-workdir-session', posix.join(rootPaths.workDirs[0], '.gjc-remote-session'), false],
    ['daemon-workdir-project', rootPaths.projectRoots[0], false],
    ['daemon-sdk-config-root', rootPaths.configRoot, false], ['daemon-sdk-profile-root', rootPaths.profileRoot, false],
    ['daemon-sdk-data-root', rootPaths.dataRoot, false], ['daemon-sdk-state-root', rootPaths.stateRoot, false],
    ['daemon-sdk-cache-root', rootPaths.cacheRoot, false],
    ...rootPaths.projectRoots.slice(1).map((value, index) =>
      [`daemon-project-ancestor-${String(index).padStart(4, '0')}`, value, false]),
  ];
}

const LINUX_RUNTIME_CONFIG_NAMES = new Set([
  '.env', '.env.local', '.env.development', '.env.development.local', 'bunfig.toml', '.bunfig.toml',
]);

function linuxRuntimeConfigRoot(rootId) {
  return rootId === 'daemon-workdir-root' || rootId === 'daemon-home-root';
}

function observeLinuxRoots(native, binding, rootPaths, sdkContract, hostState) {
  const observations = [linuxCatalog(native, binding, rootPaths, sdkContract)];
  const budget = { entries: 0, markerBytes: 0 };
  const sets = Object.fromEntries(REGISTRY_DOMAINS.map(({ domain }) => [domain, new Set()]));
  const roots = linuxRootDefinitions(rootPaths);
  const identities = new Map();
  const remember = (identity, absolutePath) => {
    const physical = `${identity.device}:${identity.inode}`;
    const prior = identities.get(physical);
    if (prior !== undefined && prior !== absolutePath) refuse('scope-root-alias');
    identities.set(physical, absolutePath);
  };
  for (const [rootId, absolutePath, required] of roots) {
    const result = observeDirectory(native, { rootId, absolutePath, profile: 'retained-state',
      component: 'daemon', roles: binding.roles, required, budget,
      inspect({ handle, tree, rootIdentity }) {
        if (rootId === 'daemon-host-state-root' && (!sameLinuxObject(rootIdentity, hostState) ||
            rootIdentity.owner !== binding.roles.daemon.value || rootIdentity.mode !== 0o40700 || tree.items.length !== 0)) {
          refuse('host-state-drift');
        }
        for (const item of tree.items) {
          if (item.kind === 'file' && item.path.endsWith('.jsonl')) {
            parseSessionHeader(native, handle, item.path, item.identityFingerprint,
              'daemon', 'retained-state', binding.roles, sets);
          }
        }
        if (rootId.startsWith('daemon-sdk-')) {
          const structural = new Set();
          for (const directory of [rootPaths.configRoot, rootPaths.profileRoot, rootPaths.dataRoot,
            rootPaths.stateRoot, rootPaths.cacheRoot, rootPaths.agentDataRoot, rootPaths.agentStateRoot, rootPaths.agentCacheRoot]) {
            const relative = posix.relative(absolutePath, directory);
            if (relative === '' || relative === '..' || relative.startsWith('../') || posix.isAbsolute(relative)) continue;
            const segments = relative.split('/');
            for (let index = 1; index <= segments.length; index += 1) structural.add(segments.slice(0, index).join('/'));
          }
          if (tree.items.some((item) => item.kind !== 'directory' || !structural.has(item.path))) {
            linuxPending('retained-sdk-configuration-schema');
          }
        } else if ((rootId.startsWith('daemon-project-ancestor-') || rootId === 'daemon-workdir-project') &&
            tree.items.length !== 0) {
          linuxPending('retained-sdk-configuration-schema');
        }
        if (linuxRuntimeConfigRoot(rootId) && tree.items.some((item) => LINUX_RUNTIME_CONFIG_NAMES.has(item.path))) {
          refuse('competing-runtime-config');
        }
        remember(rootIdentity, absolutePath);
        for (const item of tree.items) remember(item.identity, posix.join(absolutePath, item.path));
      },
    });
    observations.push(result.observation);
  }
  if (LINUX_FIRST_INSTALL_SCOPE_ROOT_IDS.some((id) => !observations.some((root) => root.rootId === id))) {
    refuse('inventory-incomplete');
  }
  return Object.freeze({ observations, formats: makeFormats('daemon', sets) });
}

/** @internal Read-only post-publication checks; does not issue a compatibility receipt. */
export function revalidateLinuxRootIdentities(native, binding, rootPaths, subject, baseline, hostState) {
  const catalog = linuxCatalog(native, binding, rootPaths, subject.sdkContract);
  if (canonicalJsonHash(catalog) !== canonicalJsonHash(baseline.observations.find((root) =>
    root.rootId === 'service-authority-catalog'))) refuse('scope-drift');
  for (const [rootId, absolutePath, required] of linuxRootDefinitions(rootPaths)) {
    const opened = openRoot(native, absolutePath, 'retained-state', 'daemon', binding.roles, required);
    try {
      const expected = baseline.observations.find((root) => root.rootId === rootId);
      if (!expected || opened.identityFingerprint !== expected.rootIdentityFingerprint ||
          opened.absenceFingerprint !== expected.absenceFingerprint ||
          (rootId === 'daemon-host-state-root' && !sameLinuxObject(opened.identity, hostState))) refuse('scope-drift');
      // No traversal/opening of live host-state files: lock/SQLite bookkeeping
      // is not an empty-prestart violation or permission to inspect a lock.
      if (linuxRuntimeConfigRoot(rootId)) {
        for (const name of LINUX_RUNTIME_CONFIG_NAMES) {
          const result = externalObject(native, opened.handle, name, 'facts', 0);
          if (result.kind !== 'absent') refuse('competing-runtime-config');
          const { parentIdentity, missingSegments } = result.absence;
          if (missingSegments.length !== 1 || missingSegments[0] !== name ||
              nativeFingerprint(parentIdentity) !== opened.identityFingerprint) refuse('anchored-absence');
        }
      }
    } finally { closeServiceHandle(native, opened.handle); }
  }
}

/** @internal Read-only projection, deliberately unbranded and insufficient to authorize installation. */
export function readLinuxServiceCompatibilityRoots(native, input) {
  const fields = exactData(input, ['binding', 'rootPaths', 'sdkContract', 'hostState']);
  if (!fields || native === null || typeof native !== 'object') refuse('binding');
  validateServiceRoles(fields.binding.roles, 'linux');
  return observeLinuxRoots(native, fields.binding, fields.rootPaths, fields.sdkContract, fields.hostState);
}

function linuxSourceSubject(subject, manifest, pathSource) {
  return freezeCopy({ manifestFingerprint: manifest.manifestFingerprint,
    inventorySha256: manifest.inventory.sha256, treeFingerprint: manifest.inventory.treeFingerprint,
    closureFingerprint: subject.closureFingerprint,
    resolutionFingerprint: subject.resolutionFingerprint,
    sdkExternalStateContractFingerprint: subject.sdkContract.sdkExternalStateContractFingerprint, pathSource });
}

function readLinuxInstalledFile(native, opened, binding, entry, captured, observe = externalObject) {
  const limit = linuxCaptureLimit(entry.path);
  const observed = readFile(native, opened.handle, entry.path, limit ?? 0,
    'daemon', 'sdk-install', binding.roles, limit === null ? 'facts' : 'bytes', observe);
  if (observed.kind !== 'file') refuse('sdk-file-not-in-installation');
  if (((observed.identity.mode & 0o111) !== 0) !== (entry.executablePolicy === 'required')) {
    refuse('sdk-file-profile-drift');
  }
  if (limit !== null) {
    captured.set(entry.path, Buffer.from(observed.bytes));
    bytesForEntry(captured, entry);
    return observed.identity;
  }
  // The addon and daemon entrypoint need actual body hashes, not metadata
  // capture. Correlate the no-follow reader with the roles-bound observation.
  const absolute = posix.join(binding.installationRoot, entry.path);
  const raw = native.read_file_facts_no_follow(absolute, Math.max(entry.size, 1));
  try { validateServiceArtifactFileFacts(raw, 'linux'); } catch { refuse('sdk-file-facts-invalid'); }
  // Linux external ACL evidence includes its own verified role-policy/default
  // ACL domain. It is not the raw artifact-reader security-hash domain.
  if (!sameLinuxObject(raw, observed.identity) || raw.size !== entry.size || raw.sha256 !== entry.sha256) {
    refuse('sdk-file-inventory-mismatch');
  }
  return observed.identity;
}

function assertLinuxPublicationBinding(binding) {
  try {
    if (binding?.evidenceProfile !== LINUX_PACKAGE_PROFILE) refuse('sdk-publication');
    validateServiceArtifactBinding(binding, 'linux');
  } catch { refuse('sdk-publication'); }
}

/** @internal Pure physical correlation only; supplied facts cannot mint an installation receipt. */
export function assertLinuxPublicationLocations(publication, binding, manifest, inventory, tree, rootIdentity) {
  assertLinuxPublicationBinding(publication.binding);
  // The layout was checked before publication. Independently enforce the same
  // ownership boundary on all selected files and their directories.
  const protectedEntry = (identity) => identity?.owner === 'uid:0' && Number.isSafeInteger(identity.mode) &&
    (identity.mode & 0o7022) === 0;
  if (!protectedEntry(rootIdentity) || tree.items.some((item) => !protectedEntry(item.identity))) {
    refuse('sdk-publication-permissions');
  }
  const locations = exactArray(publication.locations, DEPLOYMENT_ENVELOPE_LIMITS.payloadEntries);
  if (!locations || locations.length === 0) refuse('sdk-publication-location');
  const entries = sdkInventoryEntryMap(inventory);
  const treeByPath = new Map(tree.items.map((item) => [item.path, item]));
  const seen = new Set();
  for (const value of locations) {
    const location = exactData(value, ['binding', 'schemaVersion', 'publishedPath', 'absolutePath',
      'directoryIdentity', 'fileIdentity', 'fileSha256', 'writes']);
    if (!location || location.schemaVersion !== 1 || location.writes !== 0 ||
        canonicalJsonHash(location.binding) !== canonicalJsonHash(publication.binding)) refuse('sdk-publication-location');
    const relative = relativePath(location.publishedPath, 'sdk-publication-location', false, 'linux');
    const entry = entries.get(relative);
    const file = treeByPath.get(relative);
    const parentPath = posix.dirname(relative);
    const parent = parentPath === '.' ? rootIdentity : treeByPath.get(parentPath)?.identity;
    if (!entry || !file || file.kind !== 'file' || !parent || seen.has(relative) ||
        location.absolutePath !== `${binding.installationRoot}/${relative}` ||
        location.fileSha256 !== entry.sha256) refuse('sdk-publication-location');
    try {
      validateServiceNativeIdentity(location.directoryIdentity, 'linux', 'service-release-directory');
      validateServiceNativeIdentity(location.fileIdentity, 'linux', entry.executablePolicy === 'required'
        ? 'service-release-executable' : 'service-release-file');
    } catch { refuse('sdk-publication-location'); }
    if (!sameLinuxObject(location.directoryIdentity, parent) || !sameLinuxObject(location.fileIdentity, file.identity)) {
      refuse('sdk-publication-location-identity');
    }
    seen.add(relative);
  }
  if (!seen.has(manifest.entrypoints.daemon) || !seen.has(manifest.nativeControl.manifestPath)) {
    refuse('sdk-publication-location');
  }
}

// Each native observation charges all path prefixes and listed children,
// not just the leaf. Bound handle history without resetting the walk's
// inventory budget, physical alias map or expected directory identities.
/** @internal Read-only tree projection; does not establish publication. */
export function scanLinuxPublicationTree(native, binding, initial) {
  const reader = createLinuxPublicationReader(native, binding, initial);
  try {
    return scanObservedTree(reader.read, initial.identity, 'daemon', 'sdk-install', binding.roles,
      { entries: 0, markerBytes: 0 }, '');
  } finally { reader.close(); }
}

/** @internal Unbranded projection of selected physical objects; never a complete tree listing. */
export function readLinuxPublicationSelection(native, binding, entries, directoryIdentity, relativeParents = false) {
  if (typeof relativeParents !== 'boolean') refuse('binding');
  const items = new Map();
  const captured = new Map();
  const physical = new Set();
  const budget = { entries: 0, markerBytes: 0 };
  const remember = (path, kind, identity, identityFingerprint, sha256 = null) => {
    const key = physicalObjectKey(identity);
    if (physical.has(key) || items.has(path)) refuse('directory-alias');
    physical.add(key);
    items.set(path, { path, kind, identity, identityFingerprint, sha256 });
  };
  let expectedRoot = null;
  let rootIdentity = null;
  const withRoot = (inspect) => {
    const initial = openRoot(native, binding.installationRoot, 'sdk-install', 'daemon', binding.roles, true);
    try {
      if (!sameLinuxObject(initial.identity, directoryIdentity) ||
          (expectedRoot !== null && initial.identityFingerprint !== expectedRoot)) refuse('sdk-publication-identity');
      expectedRoot ??= initial.identityFingerprint;
      rootIdentity ??= initial.identity;
      physical.add(physicalObjectKey(initial.identity));
      const reader = createLinuxPublicationReader(native, binding, initial);
      try { return inspect(initial, reader.read); }
      finally { reader.close(); }
    } finally { closeServiceHandle(native, initial.handle); }
  };
  if (!entries.length || entries.length > SERVICE_COMPATIBILITY_LIMITS.inventoryEntries) refuse('inventory-limit');
  for (let index = 0; index < entries.length; index += LINUX_PUBLICATION_BATCH_FILES) {
    withRoot((opened, read) => {
      for (const entry of entries.slice(index, index + LINUX_PUBLICATION_BATCH_FILES)) {
        const relative = relativePath(entry.path, 'relative-path', false, 'linux');
        const segments = relative.split('/');
        if (segments.length > SERVICE_COMPATIBILITY_LIMITS.depth) refuse('inventory-limit');
        for (let depth = 1; depth < segments.length; depth += 1) {
          const parent = segments.slice(0, depth).join('/');
          if (items.has(parent)) {
            if (items.get(parent).kind !== 'directory') refuse('sdk-layout-kind');
            continue;
          }
          chargeBudget(budget, 1, 0);
          if (relativeParents) {
            const directory = read(parent, 'directory');
            if (directory.kind !== 'directory') refuse('sdk-layout-kind');
            remember(parent, 'directory', directory.identity,
              nativeFingerprint(directory.identity, 'service-sdk-install-directory'));
          } else {
            const directory = openRoot(native, posix.join(binding.installationRoot, parent),
              'sdk-install', 'daemon', binding.roles, true);
            try { remember(parent, 'directory', directory.identity, directory.identityFingerprint); }
            finally { closeServiceHandle(native, directory.handle); }
          }
        }
        chargeBudget(budget, 1, linuxCaptureLimit(relative) === null ? 0 : entry.size);
        const observe = (_native, _handle, path, mode, maximum) => read(path, mode, maximum);
        const identity = readLinuxInstalledFile(native, opened, binding, entry, captured, observe);
        remember(relative, 'file', identity, nativeFingerprint(identity, 'service-sdk-install-file'), entry.sha256);
      }
    });
  }
  const facts = [...items.values()].map((item) => [item.path, item.identityFingerprint, item.sha256]);
  const digest = canonicalJsonHash({ kind: 'linux-package-v3/critical-objects', root: expectedRoot,
    installationRoot: binding.installationRoot, facts: canonicalJsonHash(facts, DIRECTORY_LISTING_HASH_LIMITS) });
  return { items, rootIdentity, captured, observation: rootObservation('daemon-sdk-published', 'sdk-install',
    binding.installationRoot, expectedRoot, null, digest, budget.entries, budget.markerBytes) };
}

async function inspectLinuxPublished(native, binding, expected, publication) {
  const manifest = binding.manifest;
  const receipt = exactData(publication, ['binding', 'locations']);
  if (!receipt) refuse('sdk-publication');
  assertLinuxPublicationBinding(receipt.binding);
  if (receipt.binding.artifactKind !== 'application' || receipt.binding.manifestFingerprint !== manifest.manifestFingerprint ||
      receipt.binding.artifactFingerprint !== manifest.archive.sha256 ||
      receipt.binding.treeFingerprint !== manifest.inventory.treeFingerprint) refuse('sdk-publication');
  const { roots, rootEntries, entries } = expected;
  const { items, rootIdentity, captured, observation } = readLinuxPublicationSelection(native, binding, entries,
    receipt.binding.directoryIdentity);
  assertLinuxPublicationLocations(receipt, binding, manifest, { payloadEntries: entries },
    { items: [...items.values()] }, rootIdentity);
  const { inventoryByPath } = expected.subject;
  assertLinuxNativeMetadata(manifest, inventoryByPath, captured);
  const { nodes } = await resolveSdkNodes({ manifest, inventoryByPath, packageRoots: roots,
    readPackageRoot: async (root) => roots.has(root) ? {
      realRoot: items.get(root)?.identityFingerprint,
      packageBytes: bytesForEntry(captured, rootEntries.get(root)),
    } : null,
    readBytes: (entry) => bytesForEntry(captured, entry),
  });
  // The closure is a contract over signed inventory, not live file bodies.
  // Reuse it only after matching its marker sources and resolving the live graph.
  const resolutionFingerprint = sdkResolutionFingerprint(nodes, inventoryByPath);
  if (resolutionFingerprint !== expected.subject.resolutionFingerprint) refuse('sdk-publication-drift');
  const subject = { ...expected.subject, nodes, sdkNode: nodes.get(expected.subject.sdkNode.key), resolutionFingerprint };
  const pathSource = linuxPathSource(subject, (entry) => bytesForEntry(captured, entry));
  return Object.freeze({ subject, pathSource, observation });
}

function assertLinuxReleaseAbsent(native, binding) {
  const absent = openRoot(native, binding.installationRoot, 'sdk-install', 'daemon', binding.roles, false);
  try {
    if (absent.identity !== null) refuse('sdk-release-already-published');
    return absent.absenceFingerprint;
  } finally { closeServiceHandle(native, absent.handle); }
}

function linuxObservationReceipt(binding, roots, subject, sdkObservation) {
  return makeReceipt(binding.serviceKey, binding.scopeFingerprint, [...roots.observations, sdkObservation],
    roots.formats, subject.sdkContract.sdkExternalStateContractFingerprint, true, 'linux-effective-roots');
}

function assertLinuxObservedCompatible(binding, receipt, roots, subject) {
  if (!RECEIPT_BRANDS.has(receipt)) refuse('receipt-provenance');
  return assertFirstServiceInstallCompatible({ candidate: binding.manifest, component: 'daemon',
    scopeReceipt: receipt, observedRetainedFormats: roots.formats, observedSdkContract: subject.sdkContract });
}

/** Private composition: the installer supplies its same-FD-verified, roles-bound controller facade. */
export function createLinuxFirstInstallCompatibility(input) {
  const fields = exactData(input, ['native']);
  if (arguments.length !== 1 || !fields || fields.native === null || typeof fields.native !== 'object' ||
      !Object.isFrozen(fields.native)) refuse('binding');
  const native = {};
  for (const name of ['open_service_external_root', 'read_service_external_object', 'read_file_facts_no_follow',
    'close_service_handle']) {
    const descriptor = Object.getOwnPropertyDescriptor(fields.native, name);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') ||
        typeof descriptor.value !== 'function') refuse('binding');
    native[name] = descriptor.value.bind(fields.native);
  }
  Object.freeze(native);
  if (process.platform !== 'linux' || process.arch !== 'x64') refuse('candidate-target');
  const protection = createFirstInstallPublicationGuardInternal();
  let operation = null;
  let failed = false;
  let prerequisite = null;
  const verifyPublicationProtectionPrerequisite = async (input) => {
    if (failed || prerequisite !== null || operation !== null) refuse('observer-failed');
    try {
      const fields = exactData(input, ['candidate', 'binding']);
      const candidate = fields && exactData(fields.candidate, ['manifest', 'inspection']);
      const binding = fields && exactData(fields.binding, LINUX_BOUND_INSTALL_KEYS);
      if (!candidate || !binding || !isHex64(binding.generation) || !isHex64(binding.scopeFingerprint)) refuse('binding');
      assertPinnedDeploymentManifest(candidate.manifest, 'application');
      if (candidate.manifest.target.platform !== 'linux' || candidate.manifest.target.architecture !== 'x64' ||
          candidate.manifest.manifestFingerprint !== FIRST_INSTALL_MANIFEST ||
          candidate.manifest.archive.sha256 !== FIRST_INSTALL_ARCHIVE) refuse('candidate-target');
      const observed = protection.verifyPrerequisite();
      prerequisite = { candidate: fields.candidate, bindingFingerprint: canonicalJsonHash(binding) };
      return observed;
    } catch (error) { failed = true; throw error; }
  };
  const verifyCandidate = async (input) => {
    if (failed || operation !== null) refuse('observer-failed');
    try {
      const fields = exactData(input, ['candidate', 'source', 'request', 'binding', 'session', 'hostState', 'captured']);
      if (!fields || prerequisite === null || fields.candidate !== prerequisite.candidate ||
          canonicalJsonHash(fields.binding) !== prerequisite.bindingFingerprint) refuse('binding');
      const candidate = exactData(fields.candidate, ['manifest', 'inspection']);
      if (!candidate) refuse('candidate-provenance');
      assertPinnedDeploymentManifest(candidate.manifest, 'application');
      validateApplicationDeploymentManifest(candidate.manifest);
      if (candidate.manifest.target.platform !== 'linux' || candidate.manifest.target.architecture !== 'x64' ||
          fields.request?.target?.component !== 'daemon') refuse('candidate-target');
      const bound = exactData(fields.binding, LINUX_BOUND_INSTALL_KEYS);
      const hostState = exactData(fields.hostState, ['path', 'device', 'inode', 'owner', 'mode', 'writes', 'ambiguous', 'cleanup']);
      if (!bound || !hostState || hostState.path !== LINUX_HOST_STATE || hostState.ambiguous !== false ||
          !Number.isSafeInteger(hostState.writes) || hostState.writes < 1) refuse('binding');
      validateServiceRoles(bound.roles, 'linux');
      validateServiceKey(bound.serviceKey, 'daemon');
      if (fields.session?.serviceKey !== bound.serviceKey || fields.session.platform !== 'linux' ||
          !isHex64(bound.scopeFingerprint) || !isHex64(bound.environmentSha256) ||
          canonicalJsonHash(fields.source) !== canonicalJsonHash(bound.source) ||
          canonicalJsonHash(fields.request.source) !== canonicalJsonHash(bound.source) ||
          canonicalJsonHash(fields.request.target) !== canonicalJsonHash(bound.target) ||
          canonicalJsonHash(fields.request.configuration) !== canonicalJsonHash(bound.configuration) ||
          canonicalJsonHash(fields.request.roles) !== canonicalJsonHash(bound.roles)) refuse('binding');
      const binding = freezeCopy({ serviceKey: bound.serviceKey, roles: bound.roles, configuration: bound.configuration,
        target: bound.target, peerUrl: bound.peerUrl, scopeFingerprint: bound.scopeFingerprint,
        environmentSha256: bound.environmentSha256, manifest: candidate.manifest,
        installationRoot: `/opt/gjc-remote/releases/${candidate.manifest.archive.sha256}` });
      for (const value of Object.values(binding.configuration)) linuxPath(value, 'configuration-path');
      protection.revalidate();
      const inspected = await inspectLinuxCandidate(candidate, fields.captured);
      const rootPaths = linuxEffectivePaths(binding);
      const roots = observeLinuxRoots(native, binding, rootPaths, inspected.subject.sdkContract, hostState);
      const releaseAbsence = assertLinuxReleaseAbsent(native, binding);
      protection.revalidate();
      const archive = canonicalJsonHash({ kind: 'linux-package-v3/signed-archive',
        path: fields.source.applicationArchivePath, manifest: binding.manifest.manifestFingerprint,
        archive: binding.manifest.archive.sha256 });
      const sdkObservation = rootObservation('daemon-sdk-candidate', 'sdk-install', fields.source.applicationArchivePath,
        archive, null, canonicalJsonHash({ kind: 'linux-package-v3/captured-metadata', archive,
          digest: inspected.metadata.digest }), inspected.metadata.entryCount, inspected.metadata.markerBytes);
      const receipt = linuxObservationReceipt(binding, roots, inspected.subject, sdkObservation);
      assertLinuxObservedCompatible(binding, receipt, roots, inspected.subject);
      operation = { native, binding, candidate: fields.candidate, session: fields.session,
        hostState: freezeCopy(hostState), rootPaths, roots, inspected,
        requestFingerprint: canonicalJsonHash(fields.request),
        content: linuxSourceSubject(inspected.subject, candidate.manifest, inspected.pathSource), releaseAbsence, published: null };
      const selected = new Set(inspected.entries.map(({ path }) => path));
      selected.add(APPLICATION_BUNDLE_INVENTORY_PATH);
      for (const path of fields.captured.keys()) selected.add(path);
      const entries = candidate.inspection.files.filter(({ path }) => selected.has(path));
      if (entries.length !== selected.size) refuse('sdk-file-not-in-installation');
      return Object.freeze({ scopeReceipt: receipt, sdkContent: operation.content,
        entries: Object.freeze(entries), nativeMetadata: inspected.nativeMetadata });
    } catch (error) { failed = true; throw error; }
  };
  const verifyPublished = async (input) => {
    if (failed || operation === null) refuse('observer-not-observed');
    try {
      const fields = exactData(input, ['candidate', 'request', 'binding', 'session', 'release', 'publication']);
      const op = operation;
      if (!fields || op.published !== null || fields.candidate !== op.candidate || fields.session !== op.session ||
          fields.release?.applicationManifestFingerprint !== op.binding.manifest.manifestFingerprint ||
          canonicalJsonHash(fields.binding) !== prerequisite.bindingFingerprint ||
          canonicalJsonHash(fields.request) !== op.requestFingerprint) refuse('binding');
      protection.verifyPublished();
      const published = await inspectLinuxPublished(op.native, op.binding, op.inspected, fields.publication);
      protection.revalidate();
      const content = linuxSourceSubject(published.subject, op.binding.manifest, published.pathSource);
      try {
        assertFirstServiceInstallSdkContentCompatible({ manifest: op.binding.manifest, candidate: op.content, published: content });
      } catch { refuse('sdk-candidate-publication-mismatch'); }
      const rootPaths = linuxEffectivePaths(op.binding);
      if (canonicalJsonHash(rootPaths) !== canonicalJsonHash(op.rootPaths)) refuse('scope-drift');
      const roots = observeLinuxRoots(op.native, op.binding, rootPaths, published.subject.sdkContract, op.hostState);
      if (canonicalJsonHash(roots) !== canonicalJsonHash(op.roots)) refuse('scope-drift');
      const receipt = linuxObservationReceipt(op.binding, roots, published.subject, published.observation);
      assertLinuxObservedCompatible(op.binding, receipt, roots, published.subject);
      protection.revalidate();
      op.published = { publication: freezeCopy(fields.publication), receipt, content };
      return Object.freeze({ scopeReceipt: receipt, sdkContent: content });
    } catch (error) { failed = true; throw error; }
  };
  const revalidate = async () => {
    if (failed || operation === null) refuse('observer-not-observed');
    const op = operation;
    try {
      if (op.published !== null) {
        protection.revalidate();
        const published = await inspectLinuxPublished(op.native, op.binding, op.inspected, op.published.publication);
        if (published.observation.rootIdentityFingerprint !==
              op.published.receipt.rootObservations.find((root) => root.rootId === 'daemon-sdk-published').rootIdentityFingerprint ||
            published.observation.listingFingerprint !==
              op.published.receipt.rootObservations.find((root) => root.rootId === 'daemon-sdk-published').listingFingerprint ||
            canonicalJsonHash(linuxSourceSubject(published.subject, op.binding.manifest, published.pathSource)) !==
              canonicalJsonHash(op.content)) refuse('sdk-publication-drift');
        const rootPaths = linuxEffectivePaths(op.binding);
        if (canonicalJsonHash(rootPaths) !== canonicalJsonHash(op.rootPaths)) refuse('scope-drift');
        revalidateLinuxRootIdentities(op.native, op.binding, rootPaths, published.subject, op.roots, op.hostState);
        protection.revalidate();
        return true;
      }
      protection.revalidate();
      const rootPaths = linuxEffectivePaths(op.binding);
      const roots = observeLinuxRoots(op.native, op.binding, rootPaths, op.inspected.subject.sdkContract, op.hostState);
      if (canonicalJsonHash(rootPaths) !== canonicalJsonHash(op.rootPaths) ||
          canonicalJsonHash(roots) !== canonicalJsonHash(op.roots)) refuse('scope-drift');
      if (assertLinuxReleaseAbsent(op.native, op.binding) !== op.releaseAbsence) refuse('sdk-release-absence-drift');
      protection.revalidate();
      return true;
    } catch (error) { failed = true; throw error; }
  };
  return Object.freeze({ verifyPublicationProtectionPrerequisite, verifyCandidate, verifyPublished, revalidate });
}
