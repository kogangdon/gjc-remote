import { performance } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { types } from 'node:util';
import { APPLICATION_BUNDLE_INVENTORY_PATH, DEPLOYMENT_ENVELOPE_LIMITS } from '@gjc-remote/shared/deployment-envelope';
import { isHex64 } from '@gjc-remote/shared/strict-json';
import {
  serviceNativeIdentityFingerprint,
  validateServiceArtifactBinding,
  validateServiceRoles,
} from '@gjc-remote/shared/service-lifecycle-envelope';
import { assertPinnedDeploymentManifest } from './deployment-provenance.js';
import {
  inspectLinuxCandidate,
  readLinuxPublicationSelection,
  scanLinuxPublicationTree,
  SERVICE_COMPATIBILITY_LIMITS,
} from './service-compatibility.js';

const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
// One bound per release, on a monotonic clock. Under the three successor locks a
// WSL2 guest took 907.1 s for rc.15 (35,519 entries) and 975.5 s for rc.16
// (35,614), so 1800 s leaves a factor of about 1.8.
const BOUND_MS = 1800 * 1000;
const BINDING_KEYS = Object.freeze(['schemaVersion', 'kind', 'artifactKind', 'rootKind', 'artifactFingerprint',
  'manifestFingerprint', 'treeFingerprint', 'directoryIdentity', 'directoryIdentityFingerprint', 'bindingFingerprint']);
const PACKAGE_BINDING_KEYS = Object.freeze([...BINDING_KEYS, 'evidenceProfile', 'layoutSha256', 'settlementFingerprint']);
const IDENTITY_KEYS = Object.freeze(['profile', 'kind', 'device', 'inode', 'mode', 'owner', 'securitySha256']);

function requireObservation(condition) {
  if (!condition) throw new Error('publication observation');
}

function exactData(value, keys) {
  return value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, 'value');
    });
}

function snapshotBinding(value) {
  requireObservation(value !== null && typeof value === 'object' && !types.isProxy(value));
  const version = Object.getOwnPropertyDescriptor(value, 'schemaVersion');
  const keys = version?.value === 1 ? BINDING_KEYS : version?.value === 3 ? PACKAGE_BINDING_KEYS : null;
  requireObservation(keys !== null && exactData(value, keys));
  const copy = {};
  for (const key of keys) copy[key] = Object.getOwnPropertyDescriptor(value, key).value;
  requireObservation(exactData(copy.directoryIdentity, IDENTITY_KEYS));
  const directoryIdentity = {};
  for (const key of IDENTITY_KEYS) directoryIdentity[key] = Object.getOwnPropertyDescriptor(copy.directoryIdentity, key).value;
  copy.directoryIdentity = Object.freeze(directoryIdentity);
  return Object.freeze(copy);
}

function isAmbiguous(error) {
  if (error === null || (typeof error !== 'object' && typeof error !== 'function')) return false;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(error, 'ambiguous');
    return Object.hasOwn(descriptor ?? {}, 'value') && descriptor.value === true;
  } catch { return false; }
}

function publicationFiles(candidate, binding) {
  requireObservation(Object.isFrozen(candidate) && exactData(candidate, ['manifest', 'inspection']));
  const { manifest, inspection } = candidate;
  assertPinnedDeploymentManifest(manifest, 'application');
  validateServiceArtifactBinding(binding, 'linux');
  requireObservation(manifest.target.platform === 'linux' && manifest.target.architecture === 'x64' &&
    binding.artifactKind === 'application' && binding.artifactFingerprint === manifest.archive.sha256 &&
    binding.manifestFingerprint === manifest.manifestFingerprint &&
    binding.treeFingerprint === manifest.inventory.treeFingerprint);
  requireObservation(Object.isFrozen(inspection) && exactData(inspection, ['schemaVersion', 'kind',
    'manifestFingerprint', 'archiveByteLength', 'archiveSha256', 'entryCount', 'inventoryFingerprint', 'treeFingerprint', 'files']));
  const { files } = inspection;
  requireObservation(inspection.schemaVersion === 1 &&
    inspection.kind === 'application-archive-inspection' && inspection.manifestFingerprint === manifest.manifestFingerprint &&
    inspection.archiveByteLength === manifest.archive.byteLength && inspection.archiveSha256 === manifest.archive.sha256 &&
    inspection.treeFingerprint === manifest.inventory.treeFingerprint && Array.isArray(files) && Object.isFrozen(files) &&
    files.length === inspection.entryCount && files.length === manifest.archive.entryCount &&
    files.length <= SERVICE_COMPATIBILITY_LIMITS.inventoryEntries);
  let inventory = false;
  for (const entry of files) {
    requireObservation(Object.isFrozen(entry) && exactData(entry, ['path', 'size', 'sha256', 'executablePolicy']) &&
      Number.isSafeInteger(entry.size) && entry.size >= 0 &&
      entry.size <= DEPLOYMENT_ENVELOPE_LIMITS.unpackedPayloadBytes);
    if (entry.path === APPLICATION_BUNDLE_INVENTORY_PATH) {
      requireObservation(!inventory && entry.size === manifest.inventory.byteLength &&
        entry.sha256 === manifest.inventory.sha256 && entry.executablePolicy === 'forbidden');
      inventory = true;
    }
  }
  requireObservation(inventory);
  return files;
}

// The compatibility readers rotate handles internally. Check every close, even
// on cancellation, and every reopen including rotations between content batches.
function checkedReader(native, root, directoryIdentity, roles, check, cleanup) {
  let expectedRoot;
  function close(handle) {
    try {
      requireObservation(native.close_service_handle(handle) === undefined);
    } catch (error) {
      cleanup.uncertain = true;
      throw error;
    }
    check();
  }
  return {
    open_service_external_root(path, profile) {
      check();
      requireObservation(path === root);
      const opened = native.open_service_external_root(path, profile, roles);
      try {
        requireObservation(exactData(opened, ['handle', 'absolutePath', 'profile', 'rootIdentity', 'absence', 'writes']));
        const { handle, absolutePath, rootIdentity, absence, writes } = opened;
        requireObservation(handle !== null && typeof handle === 'object' && absolutePath === path &&
          opened.profile === 'sdk-install' && profile === opened.profile && absence === null && writes === 0);
        if (path === root) {
          // Release ACL and SDK ACL digests are different security domains.
          const fingerprint = serviceNativeIdentityFingerprint(rootIdentity, 'linux', 'service-sdk-install-directory');
          requireObservation(['device', 'inode', 'mode', 'owner'].every((key) => rootIdentity[key] === directoryIdentity[key]));
          expectedRoot ??= fingerprint;
          requireObservation(fingerprint === expectedRoot);
        }
        check();
        return opened;
      } catch (error) {
        if (opened?.handle != null) close(opened.handle);
        throw error;
      }
    },
    close_service_handle: close,
    requireReleaseAcl(path, profile) {
      check();
      requireObservation(native.verify_exact_service_acl(path, roles, profile) === true);
      check();
    },
    read_service_external_object(...args) {
      check();
      return native.read_service_external_object(...args);
    },
    read_file_facts_no_follow(...args) {
      check();
      return native.read_file_facts_no_follow(...args);
    },
  };
}

function scan(reader, scope, original, profiles) {
  const opened = reader.open_service_external_root(scope.installationRoot, 'sdk-install');
  try {
    const identity = opened.rootIdentity;
    const identityFingerprint = serviceNativeIdentityFingerprint(identity, 'linux', 'service-sdk-install-directory');
    const tree = scanLinuxPublicationTree(reader, scope, { handle: opened.handle, identity, identityFingerprint });
    requireObservation(original === null || tree.listingFingerprint === original);
    // sdk-install alone also admits non-release inputs. Check the stricter
    // release policy on the fixed root and all listed paths on both scans.
    reader.requireReleaseAcl(scope.installationRoot, 'service-release-directory');
    for (const item of tree.items) {
      const { owner, mode } = item.identity;
      const directory = item.kind === 'directory';
      const profile = directory ? 'service-release-directory' : profiles.get(item.path);
      requireObservation(profile !== undefined);
      const required = directory || (mode & 0o111) !== 0 ? 0o550 : 0o440;
      requireObservation(owner === scope.roles.system.value && (mode & ~0o777) === (directory ? 0o040000 : 0o100000) &&
        (mode & 0o022) === 0 && (mode & required) === required);
      reader.requireReleaseAcl(`${scope.installationRoot}/${item.path}`, profile);
    }
    return { tree, rootIdentity: Object.freeze({ ...identity }) };
  } finally {
    reader.close_service_handle(opened.handle);
  }
}

/** @internal Diagnostic only. The caller owns the roles-bound session and release fences. */
export async function inspectLinuxSuccessorPublication(input) {
  const cleanup = { uncertain: false };
  try {
    const deadline = performance.now() + BOUND_MS;
    const keys = ['native', 'roles', 'candidate', 'binding', 'originalListingFingerprint'];
    if (Object.hasOwn(input, 'signal')) keys.push('signal');
    requireObservation(exactData(input, keys));
    const { native, roles, candidate, originalListingFingerprint, signal } = input;
    const binding = snapshotBinding(input.binding);
    const check = () => requireObservation((signal === undefined || !aborted.call(signal)) && performance.now() < deadline);
    check();
    // null: nothing was retained, so this call's first scan is the baseline.
    requireObservation(originalListingFingerprint === null || isHex64(originalListingFingerprint));
    requireObservation(Object.isFrozen(roles) && exactData(roles,
      ['management', 'bot', 'recovery', 'daemon', 'system']) &&
      Object.values(roles).every((role) => Object.isFrozen(role) && exactData(role, ['kind', 'value'])));
    validateServiceRoles(roles, 'linux');
    const files = publicationFiles(candidate, binding);
    const profiles = new Map(files.map(entry => [entry.path,
      entry.executablePolicy === 'required' ? 'service-release-executable' : 'service-release-file']));
    const scope = { roles, installationRoot: `/opt/gjc-remote/releases/${binding.artifactFingerprint}` };
    const reader = checkedReader(native, scope.installationRoot, { ...binding.directoryIdentity }, roles, check, cleanup);
    const { tree, rootIdentity } = scan(reader, scope, originalListingFingerprint, profiles);
    const baseline = originalListingFingerprint ?? tree.listingFingerprint;
    await setImmediate();
    check();
    // Parent identities use Linux-supported directory observations relative to
    // the checked release-root handle. Selection also rejects aliases, and
    // bundle-files.json is hashed as an ordinary non-captured file.
    const { items, captured } = readLinuxPublicationSelection(reader, scope, files, rootIdentity, true);
    requireObservation(items.size === tree.entryCount);
    for (const item of tree.items) {
      const selected = items.get(item.path);
      requireObservation(selected?.kind === item.kind && selected.identityFingerprint === item.identityFingerprint);
    }
    await setImmediate();
    check();
    await inspectLinuxCandidate(candidate, captured);
    await setImmediate();
    check();
    const { listingFingerprint, entryCount } = scan(reader, scope, baseline, profiles).tree;
    await setImmediate();
    check();
    return Object.freeze({
      artifactFingerprint: binding.artifactFingerprint,
      bindingFingerprint: binding.bindingFingerprint,
      manifestFingerprint: candidate.manifest.manifestFingerprint,
      treeFingerprint: binding.treeFingerprint,
      originalListingFingerprint,
      baselineListingFingerprint: baseline,
      listingFingerprint,
      rootIdentity,
      entryCount,
      baseline: originalListingFingerprint === null ? 'first-scan' : 'retained',
      writes: 0,
    });
  } catch (error) {
    throw Object.assign(new Error('SERVICE_LINUX_SUCCESSOR_PUBLICATION_REFUSED'), {
      code: 'SERVICE_LINUX_SUCCESSOR_PUBLICATION_REFUSED', writes: 0,
      ambiguous: cleanup.uncertain || isAmbiguous(error),
    });
  }
}
