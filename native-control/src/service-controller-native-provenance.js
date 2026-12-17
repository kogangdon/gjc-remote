// Offline controller-only integrity. Explicit candidate policy is NOT pinned
// application/native release authority, deployment admission or a loading API.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJsonBytes, parseCanonicalJsonBytes, parseStrictJsonBytes } from '@gjc-remote/shared/strict-json';
import { capabilities, capabilitySignatures, contractRevision } from './capabilities.js';
import { sameNativeMetadata, validateNativePackageContract } from './native-provenance.js';

export const CONTROLLER_NATIVE_PURPOSE = 'gjc.first-install.controller-native/v1';
export const controllerNativeContract = Object.freeze({
  contractVersion: 5, contractRevision, napi: 8, controllerSessionVersion: 3,
  controllerDurability: 'syncfs-v2',
  capabilities: Object.freeze([...capabilities, 'begin_install_v3', 'consume_install_v3',
    'seal_install_v3', 'publish_install_v3', 'close_install_v3']),
  capabilitySignatures: Object.freeze({
    ...capabilitySignatures,
    begin_install_v3: Object.freeze(['originalRoot', 'artifactLock', 'binding']),
    consume_install_v3: Object.freeze(['session', 'frame']),
    seal_install_v3: Object.freeze(['session', 'directoryHandle', 'expectedIdentity']),
    publish_install_v3: Object.freeze(['session', 'destinationHandle', 'intentBinding']),
    close_install_v3: Object.freeze(['session']),
  }),
});
const policyPurpose = 'gjc.first-install.controller-native-policy/v1';
const limits = { maxBytes: 1024 * 1024, maxDepth: 16, maxNodes: 10000 };
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
function refuse() {
  throw Object.assign(new Error('FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID'), {
    code: 'FIRST_INSTALL_CONTROLLER_PROVENANCE_INVALID',
  });
}
function bytes(value, maximum = limits.maxBytes) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || types.isSharedArrayBuffer(value.buffer) ||
      value.length < 1 || value.length > maximum) refuse();
  return Buffer.from(value);
}
function exact(value, keys) {
  if (value === null || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).length !== keys.length || keys.some((key) => {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        return !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value');
      })) refuse();
  return value;
}
// Unlike parsed metadata, a live report can carry accessors, hidden keys or
// sparse arrays. Compare own data against the fixed shape without invoking them.
function assertReport(value, expected) {
  if (typeof expected !== 'object') {
    if (value !== expected) refuse();
    return;
  }
  if (value === null || typeof value !== 'object' || types.isProxy(value) ||
      Array.isArray(value) !== Array.isArray(expected) || Object.getPrototypeOf(value) !== Object.getPrototypeOf(expected)) refuse();
  const keys = Reflect.ownKeys(expected);
  if (Reflect.ownKeys(value).length !== keys.length) refuse();
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !Object.hasOwn(field, 'value') || field.enumerable !== Object.prototype.propertyIsEnumerable.call(expected, key)) refuse();
    assertReport(field.value, expected[key]);
  }
}
export function assertControllerNativeExports(addon) {
  try {
    if (addon === null || typeof addon !== 'object' || types.isProxy(addon) ||
        Object.getPrototypeOf(addon) !== Object.prototype ||
        Reflect.ownKeys(addon).length !== controllerNativeContract.capabilities.length + 1) refuse();
    const fields = Object.getOwnPropertyDescriptors(addon);
    const names = [...controllerNativeContract.capabilities, 'native_control_contract'];
    for (const name of names) {
      if (!Object.hasOwn(fields, name)) refuse();
      const field = fields[name];
      if (!Object.hasOwn(field, 'value') || typeof field.value !== 'function' || types.isProxy(field.value) ||
          types.isAsyncFunction(field.value) || types.isGeneratorFunction(field.value)) refuse();
    }
    const report = Reflect.apply(fields.native_control_contract.value, undefined, []);
    assertReport(report, controllerNativeContract);
    // The report call must not swap a method before the caller captures it.
    if (Object.getPrototypeOf(addon) !== Object.prototype || Reflect.ownKeys(addon).length !== names.length ||
        names.some((name) => {
          const field = Object.getOwnPropertyDescriptor(addon, name);
          return !field || !Object.hasOwn(field, 'value') || field.value !== fields[name].value;
        })) refuse();
  } catch { refuse(); }
}
function metadata(manifestBytes, policyBytes, signature) {
  const manifest = parseCanonicalJsonBytes(manifestBytes, limits);
  const policy = exact(parseCanonicalJsonBytes(policyBytes, limits), [
    'schemaVersion', 'purpose', 'authorizedPurpose', 'platform', 'architecture', 'sourceTreeSha256', 'keys',
  ]);
  exact(signature, ['schemaVersion', 'purpose', 'platform', 'architecture', 'keyId', 'algorithm', 'signature']);
  if (policy.schemaVersion !== 1 || policy.purpose !== policyPurpose || policy.authorizedPurpose !== CONTROLLER_NATIVE_PURPOSE ||
      policy.platform !== 'linux' || policy.architecture !== 'x64' || !/^[a-f0-9]{64}$/.test(policy.sourceTreeSha256) ||
      signature.schemaVersion !== 1 || signature.purpose !== CONTROLLER_NATIVE_PURPOSE || signature.platform !== 'linux' ||
      signature.architecture !== 'x64' || signature.algorithm !== 'ed25519' ||
      !Array.isArray(policy.keys) || policy.keys.length !== 1) refuse();
  const selected = exact(policy.keys[0], ['keyId', 'algorithm', 'publicKeySpki']);
  if (selected.algorithm !== 'ed25519' || selected.keyId !== signature.keyId ||
      typeof selected.keyId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(selected.keyId) ||
      typeof selected.publicKeySpki !== 'string' || selected.publicKeySpki.length > 344) refuse();
  const der = Buffer.from(selected.publicKeySpki, 'base64');
  if (der.toString('base64') !== selected.publicKeySpki) refuse();
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519' || !der.equals(key.export({ format: 'der', type: 'spki' }))) refuse();
  return { manifest, policy, key, keyFingerprint: digest(der) };
}
export function controllerNativeSignaturePreimage(manifestBytes, policyBytes, signature) {
  try {
    const m = bytes(manifestBytes), p = bytes(policyBytes);
    metadata(m, p, signature);
    return Buffer.concat([Buffer.from('GJC-FIRST-INSTALL-CONTROLLER-NATIVE-V1\0'), canonicalJsonBytes({
      purpose: CONTROLLER_NATIVE_PURPOSE, policySha256: digest(p), manifestSha256: digest(m),
      platform: 'linux', architecture: 'x64', keyId: signature.keyId, algorithm: 'ed25519',
    })]);
  } catch { refuse(); }
}
export function verifyControllerNativeBuildManifest({ manifestBytes, policyBytes, signatureBytes, packageBytes, addonBytes }) {
  try {
    const m = bytes(manifestBytes), p = bytes(policyBytes), s = bytes(signatureBytes, 16384);
    const signature = parseCanonicalJsonBytes(s, limits);
    const checked = metadata(m, p, signature);
    const payload = bytes(addonBytes, 16 * 1024 * 1024);
    const pkg = parseStrictJsonBytes(bytes(packageBytes), limits);
    const addonSha256 = digest(payload);
    if (!validateNativePackageContract(pkg) || !sameNativeMetadata(checked.manifest, {
      ...controllerNativeContract, package: pkg.name, version: pkg.version,
      platform: 'linux', arch: 'x64', addon: 'native_control.node', sha256: addonSha256,
    }) || typeof signature.signature !== 'string') refuse();
    const signed = Buffer.from(signature.signature, 'base64');
    if (signed.length !== 64 || signed.toString('base64') !== signature.signature ||
        !verify(null, controllerNativeSignaturePreimage(m, p, signature), checked.key, signed)) refuse();
    return Object.freeze({ purpose: CONTROLLER_NATIVE_PURPOSE, platform: 'linux', architecture: 'x64',
      manifestSha256: digest(m), policySha256: digest(p), addonSha256,
      sourceTreeSha256: checked.policy.sourceTreeSha256, signingKeyFingerprint: checked.keyFingerprint,
      activation: 'not-authorized' });
  } catch { refuse(); }
}
