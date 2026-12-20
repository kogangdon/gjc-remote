// Offline integrity only. The independent issuer of the three pins must exclude
// release, deployment and first-install keys. No key discovery or load authority.
import { createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import {
  canonicalJsonBytes, isHex64, parseCanonicalJsonBytes, parseStrictJsonBytes,
} from '@gjc-remote/shared/strict-json';
import { nativeFingerprint as digest, sameNativeMetadata, validateNativePackageContract } from './native-provenance.js';

export const SUCCESSOR_NATIVE_PURPOSE = 'gjc.successor.controller-native/v1';
const policyPurpose = 'gjc.successor.controller-native-policy/v1';
const signatures = Object.freeze({
  open_successor_control: Object.freeze(['roles', 'expectedBinding']),
  acquire_successor_lock: Object.freeze(['rootHandle', 'scope', 'serviceKey', 'expectedPair']),
  close_service_handle: Object.freeze(['handle']),
  open_successor_artifact_root: Object.freeze(['controlRootHandle', 'rootKind']),
  open_service_directory: Object.freeze(['parentHandle', 'name', 'access', 'expectedIdentity', 'lockHandle']),
  read_service_file: Object.freeze(['parentHandle', 'name', 'maxBytes']),
  list_service_directory: Object.freeze(['directoryHandle', 'maxEntries', 'lockHandle']),
  publish_service_file_atomic: Object.freeze(['parentHandle', 'name', 'bytes', 'expected', 'lockHandle']),
  remove_service_object_exact: Object.freeze(['parentHandle', 'name', 'expected', 'lockHandle']),
  begin_service_artifact_write: Object.freeze(['parentHandle', 'name', 'expectedSize', 'expectedSha256', 'artifactLockHandle']),
  write_service_artifact_chunk: Object.freeze(['writerHandle', 'expectedOffset', 'bytes']),
  finish_service_artifact_write: Object.freeze(['writerHandle', 'finalProfile']),
  seal_service_directory: Object.freeze(['directoryHandle', 'expectedIdentity', 'artifactLockHandle']),
  publish_service_directory_no_replace: Object.freeze(['source', 'destinationParent', 'name', 'expectedSourceIdentity', 'artifactLockHandle']),
  open_service_external_root: Object.freeze(['absolutePath', 'profile', 'roles']),
  read_service_external_object: Object.freeze(['externalRootHandle', 'relativePath', 'mode', 'maxBytes']),
  read_file_facts_no_follow: Object.freeze(['path', 'maxBytes']),
  verify_exact_service_acl: Object.freeze(['path', 'roles', 'profile']),
  open_linux_service_scope: Object.freeze(['roles', 'serviceKey', 'access']),
  read_linux_service_object: Object.freeze(['scopeHandle', 'objectKind']),
  publish_linux_service_object: Object.freeze(['scopeHandle', 'objectKind', 'bytes', 'expected', 'lockHandle']),
  remove_linux_service_object: Object.freeze(['scopeHandle', 'objectKind', 'expected', 'lockHandle']),
  read_boot_id: Object.freeze([]),
  read_process_facts: Object.freeze(['pid']),
  read_linux_service_cgroup: Object.freeze(['cgroupPath']),
});
export const successorNativeContract = Object.freeze({
  contractVersion: 5, contractRevision: 3, napi: 8, successorSessionVersion: 2,
  capabilities: Object.freeze(Object.keys(signatures)), capabilitySignatures: signatures,
});
const exportNames = [...successorNativeContract.capabilities, 'native_control_contract'];
const limits = { maxBytes: 1024 * 1024, maxDepth: 16, maxNodes: 10000 };

function refuse() {
  throw Object.assign(new Error('SUCCESSOR_NATIVE_PROVENANCE_INVALID'), { code: 'SUCCESSOR_NATIVE_PROVENANCE_INVALID' });
}

function data(value, key, enumerable) {
  const field = Object.getOwnPropertyDescriptor(value, key);
  if (!field || !Object.hasOwn(field, 'value') || field.enumerable !== enumerable) refuse();
  return field.value;
}

function exact(value, keys, prototype = Object.prototype, ordered = false) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Object.getPrototypeOf(value) !== prototype) refuse();
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || (ordered && keys.some((key, i) => actual[i] !== key))) refuse();
  if (!ordered) for (const key of keys) data(value, key, true);
  return value;
}

// Live reports, unlike canonical metadata, also bind own-key order and descriptors.
function assertReport(value, expected) {
  if (typeof expected !== 'object') {
    if (value !== expected) refuse();
    return;
  }
  const keys = Reflect.ownKeys(expected);
  exact(value, keys, Object.getPrototypeOf(expected), true);
  if (Array.isArray(value) !== Array.isArray(expected)) refuse();
  for (const key of keys) assertReport(data(value, key, key !== 'length'), expected[key]);
}

function readExports(addon) {
  exact(addon, exportNames, Object.prototype, true);
  return exportNames.map((name) => {
    const fn = data(addon, name, false);
    if (typeof fn !== 'function' || types.isProxy(fn) || types.isAsyncFunction(fn) || types.isGeneratorFunction(fn)) refuse();
    return fn;
  });
}

export function assertSuccessorNativeExports(addon) {
  try {
    const before = readExports(addon);
    if (new Set(before).size !== exportNames.length) refuse();
    assertReport(Reflect.apply(before.at(-1), undefined, []), successorNativeContract);
    if (readExports(addon).some((fn, i) => fn !== before[i])) refuse();
  } catch { refuse(); }
}

const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const lengthOf = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;
function bytes(value, maximum = limits.maxBytes) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || types.isSharedArrayBuffer(bufferOf.call(value))) refuse();
  const length = lengthOf.call(value);
  if (!length || length > maximum) refuse();
  const copy = Buffer.alloc(length);
  copy.set(value);
  return copy;
}

function decode(value, size) {
  if (typeof value !== 'string' || value.length !== 4 * Math.ceil(size / 3)) refuse();
  const decoded = Buffer.from(value, 'base64');
  if (decoded.length !== size || decoded.toString('base64') !== value) refuse();
  return decoded;
}

function metadata(m, p, signature) {
  const manifest = parseCanonicalJsonBytes(m, limits);
  const policy = exact(parseCanonicalJsonBytes(p, limits), [
    'schemaVersion', 'purpose', 'authorizedPurpose', 'platform', 'architecture', 'sourceTreeSha256', 'keys',
  ]);
  exact(signature, ['schemaVersion', 'purpose', 'platform', 'architecture', 'keyId', 'algorithm', 'signature']);
  if (policy.schemaVersion !== 1 || policy.purpose !== policyPurpose || policy.authorizedPurpose !== SUCCESSOR_NATIVE_PURPOSE ||
      policy.platform !== 'linux' || policy.architecture !== 'x64' || !isHex64(policy.sourceTreeSha256) ||
      !Array.isArray(policy.keys) || policy.keys.length !== 1 || signature.schemaVersion !== 1 ||
      signature.purpose !== SUCCESSOR_NATIVE_PURPOSE || signature.platform !== 'linux' || signature.architecture !== 'x64' ||
      signature.algorithm !== 'ed25519' || typeof signature.signature !== 'string') refuse();
  const selected = exact(policy.keys[0], ['keyId', 'algorithm', 'publicKeySpki']);
  if (selected.algorithm !== 'ed25519' || selected.keyId !== signature.keyId || typeof selected.keyId !== 'string' ||
      !/^successor-[A-Za-z0-9][A-Za-z0-9._-]{0,117}$/.test(selected.keyId)) refuse();
  const der = decode(selected.publicKeySpki, 44);
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519' || !der.equals(key.export({ format: 'der', type: 'spki' }))) refuse();
  if (!isHex64(manifest.sha256) || !sameNativeMetadata(manifest, {
    ...successorNativeContract, package: '@gjc-remote/native-control', version: '2.1.0', platform: 'linux', arch: 'x64',
    addon: 'native_successor_controller.node', sourceTreeSha256: policy.sourceTreeSha256, sha256: manifest.sha256,
  })) refuse();
  const policySha256 = digest(p), manifestSha256 = digest(m);
  const preimage = Buffer.concat([Buffer.from('GJC-SUCCESSOR-CONTROLLER-NATIVE-V1\0'), canonicalJsonBytes({
    purpose: SUCCESSOR_NATIVE_PURPOSE, policySha256, manifestSha256,
    platform: 'linux', architecture: 'x64', keyId: selected.keyId, algorithm: 'ed25519',
  })]);
  return { preimage, key, signingKeyFingerprint: digest(der), policySha256, manifestSha256, manifest };
}

export function successorNativeSignaturePreimage(manifestBytes, policyBytes, signature) {
  try {
    return metadata(bytes(manifestBytes), bytes(policyBytes), signature).preimage;
  } catch { refuse(); }
}

export function verifySuccessorNativeBuildManifest(input) {
  try {
    exact(input, ['manifestBytes', 'policyBytes', 'signatureBytes', 'packageBytes', 'addonBytes',
      'expectedSourceTreeSha256', 'expectedPolicySha256', 'expectedSigningKeyFingerprint']);
    const signature = parseCanonicalJsonBytes(bytes(input.signatureBytes, 16384), limits);
    const { preimage, key, signingKeyFingerprint, policySha256, manifestSha256, manifest } =
      metadata(bytes(input.manifestBytes), bytes(input.policyBytes), signature);
    if (input.expectedSourceTreeSha256 !== manifest.sourceTreeSha256 || input.expectedPolicySha256 !== policySha256 ||
        input.expectedSigningKeyFingerprint !== signingKeyFingerprint ||
        !verify(null, preimage, key, decode(signature.signature, 64))) refuse();
    const pkg = parseStrictJsonBytes(bytes(input.packageBytes), limits);
    const addonSha256 = digest(bytes(input.addonBytes, 16 * 1024 * 1024));
    if (!validateNativePackageContract(pkg) || pkg.version !== manifest.version || pkg.name !== manifest.package ||
        manifest.sha256 !== addonSha256) refuse();
    return Object.freeze({ purpose: SUCCESSOR_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
      manifestSha256, policySha256, addonSha256, sourceTreeSha256: manifest.sourceTreeSha256,
      signingKeyFingerprint, activation: 'not-authorized' });
  } catch { refuse(); }
}
