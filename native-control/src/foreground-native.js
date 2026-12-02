import { Buffer } from 'node:buffer';
import { createPublicKey } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { basename, dirname, join } from 'node:path';
import {
  FOREGROUND_EXTERNAL_PREREQUISITES,
  FOREGROUND_NATIVE_PATHS,
  buildForegroundNativePins,
  foregroundDescriptorBytes,
  verifyForegroundPackage,
} from '@gjc-remote/shared/foreground-package.js';
import {
  parseCanonicalJsonBytes,
  parseStrictJsonBytes,
} from '@gjc-remote/shared/strict-json';
import { capabilities, contractRevision } from './capabilities.js';
import {
  nativeFingerprint,
  sameNativeMetadata,
  validateBuildManifest,
  validateNativeAddonContract,
  verifyManifestSignature,
} from './native-provenance.js';

const metadataLimits = Object.freeze({ maxBytes: 1024 * 1024, maxDepth: 64, maxNodes: 100_000 });
const signatureLimits = Object.freeze({ maxBytes: 16 * 1024, maxDepth: 8, maxNodes: 64 });
const fileLimits = Object.freeze({
  package: metadataLimits.maxBytes,
  manifest: metadataLimits.maxBytes,
  signature: signatureLimits.maxBytes,
  trust: 64 * 1024,
  addon: 256 * 1024 * 1024,
});
const nativeIdentityFields = ['packageName', 'packageVersion', 'napiVersion', 'contractVersion', 'contractRevision', 'keys'];
const keyFields = ['keyId', 'algorithm', 'publicKeySpkiDer', 'spkiSha256'];
const statFields = ['dev', 'ino', 'mode', 'size', 'nlink', 'mtimeNs', 'ctimeNs'];
const byteLengthGetter = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), 'byteLength',
).get;
const typedArraySet = Uint8Array.prototype.set;
const requireNative = createRequire(import.meta.url);

// Bun's --define replaces these identifiers with build-owned literals. Neither
// an environment variable nor adjacent metadata can opt in or select a root.
const buildSelection = typeof __GJC_FOREGROUND_BUILD__ === 'undefined'
  ? undefined : __GJC_FOREGROUND_BUILD__;
const descriptorSelection = typeof __GJC_FOREGROUND_DESCRIPTOR__ === 'undefined'
  ? undefined : __GJC_FOREGROUND_DESCRIPTOR__;
// Windows Bun 1.4.5 reports a virtual B:/~BUN/root/ entry and an encoded
// file: URL; neither identifies the physical directory holding the payload.
const windowsCompiledMain = process.platform === 'win32' &&
  typeof Bun !== 'undefined' && typeof Bun.main === 'string' &&
  /^B:\/~BUN\/root\/[^/\\]+\.exe$/i.test(Bun.main) &&
  /^file:\/\/\/B:\/(?:%7E|~)BUN\/root\//i.test(import.meta.url);
const compiledRuntime = /^file:\/\/\/(?:B:\/)?(?:\$|%24)bunfs\/root\/[^/\\]+\.exe$/i.test(import.meta.url) ||
  (typeof Bun !== 'undefined' && typeof Bun.main === 'string' &&
    /^(?:B:)?[\\/]\$bunfs[\\/]root[\\/][^/\\]+\.exe$/i.test(Bun.main)) || windowsCompiledMain;
const foregroundExecutable = /^gjc-remote-(?:bot|daemon)\.exe$/i.test(basename(process.execPath));

function refuse(operation = 'load_native_control') {
  const error = new Error(`${operation} refused: foreground native verification failed`);
  error.code = 'ERR_NATIVE_CONTROL_REFUSED';
  error.operation = operation;
  error.reason = 'foreground-native-addon-unverified';
  error.writes = 0;
  error.ambiguous = false;
  throw error;
}

function freeze(value) {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

let embeddedDescriptor = null;
try {
  if (buildSelection === true && descriptorSelection !== undefined) {
    embeddedDescriptor = freeze(parseCanonicalJsonBytes(
      foregroundDescriptorBytes(descriptorSelection), metadataLimits,
    ));
  }
} catch {
  // An invalid build binding is a permanent refusal, never checkout mode.
}
let admission = null;
let admissionPromise = null;
// A rejected image may remain in the module cache; fresh snapshots cannot
// turn its failed load-time verdict into a verified mapping on a later call.
let nativeLoadFailed = false;

export function isForegroundNativeInvocation() {
  return compiledRuntime || foregroundExecutable || buildSelection !== undefined || descriptorSelection !== undefined;
}

function dataRecord(value, fields) {
  if (value === null || typeof value !== 'object' ||
      Object.getPrototypeOf(value) !== Object.prototype) refuse('verify_foreground_native_bytes');
  const names = Reflect.ownKeys(value);
  if (names.length !== fields.length || names.some((name) => !fields.includes(name))) {
    refuse('verify_foreground_native_bytes');
  }
  const values = {};
  for (const name of fields) {
    const field = Object.getOwnPropertyDescriptor(value, name);
    if (!field || !field.enumerable || !Object.hasOwn(field, 'value')) refuse('verify_foreground_native_bytes');
    values[name] = field.value;
  }
  return values;
}

function snapshotNativeDescriptor(value) {
  const native = dataRecord(value, nativeIdentityFields);
  if (native.packageName !== '@gjc-remote/native-control' || native.packageVersion !== '2.1.0' ||
      native.napiVersion !== 8 || native.contractVersion !== 5 || native.contractRevision !== contractRevision ||
      !Array.isArray(native.keys) || Object.getPrototypeOf(native.keys) !== Array.prototype ||
      native.keys.length < 1 || native.keys.length > 32 ||
      Reflect.ownKeys(native.keys).length !== native.keys.length + 1) refuse('verify_foreground_native_bytes');
  const keys = [];
  for (let index = 0; index < native.keys.length; index += 1) {
    const field = Object.getOwnPropertyDescriptor(native.keys, String(index));
    if (!field || !field.enumerable || !Object.hasOwn(field, 'value')) refuse('verify_foreground_native_bytes');
    const key = dataRecord(field.value, keyFields);
    if (keyFields.some((name) => typeof key[name] !== 'string')) refuse('verify_foreground_native_bytes');
    keys.push(Object.freeze(key));
  }
  return Object.freeze({ ...native, keys: Object.freeze(keys) });
}

function snapshotBytes(value, maximum) {
  if (!Buffer.isBuffer(value)) refuse('verify_foreground_native_bytes');
  const length = Reflect.apply(byteLengthGetter, value, []);
  if (!Number.isSafeInteger(length) || length < 1 || length > maximum) refuse('verify_foreground_native_bytes');
  const bytes = Buffer.alloc(length);
  Reflect.apply(typedArraySet, bytes, [value]);
  return bytes;
}

function verifyByteSnapshots(native, bytes) {
  const operation = 'verify_foreground_native_bytes';
  const manifest = parseStrictJsonBytes(bytes.manifest, metadataLimits);
  const packageJson = parseStrictJsonBytes(bytes.package, metadataLimits);
  const sidecar = dataRecord(parseStrictJsonBytes(bytes.signature, signatureLimits), ['keyId', 'algorithm', 'signature']);
  const physicalPins = buildForegroundNativePins(bytes.trust);
  if (!sameNativeMetadata(native.keys, physicalPins) ||
      !validateBuildManifest(manifest, packageJson, bytes.addon, 'win32', 'x64')) refuse(operation);
  const signingKey = native.keys.find((key) => key.keyId === sidecar.keyId);
  if (!signingKey || signingKey.algorithm !== sidecar.algorithm ||
      typeof sidecar.signature !== 'string' || sidecar.signature.length === 0) refuse(operation);
  const signatureBytes = Buffer.from(sidecar.signature, 'base64');
  if (signatureBytes.toString('base64') !== sidecar.signature ||
      (sidecar.algorithm === 'ed25519' && signatureBytes.length !== 64)) refuse(operation);
  // Authority comes from the immutable descriptor, not the adjacent trust file.
  const keys = native.keys.map((key) => ({
    keyId: key.keyId,
    algorithm: key.algorithm,
    publicKeyPem: createPublicKey({
      key: Buffer.from(key.publicKeySpkiDer, 'base64'), format: 'der', type: 'spki',
    }).export({ format: 'pem', type: 'spki' }).toString(),
  }));
  const result = verifyManifestSignature(bytes.manifest, sidecar, { version: 1, keys });
  if (!result.ok) refuse(operation);
  return Object.freeze({
    assurance: 'descriptor-bound-native-bytes-only',
    manifestSha256: nativeFingerprint(bytes.manifest),
    addonSha256: manifest.sha256,
    platform: 'win32',
    architecture: 'x64',
    contractVersion: native.contractVersion,
    contractRevision: native.contractRevision,
    napiVersion: native.napiVersion,
    signingKeyId: signingKey.keyId,
    signingKeySpkiSha256: signingKey.spkiSha256,
    signatureAlgorithm: result.algorithm,
    addonLoadVerification: 'required',
    addonExportVerification: 'required',
    externalPrerequisites: FOREGROUND_EXTERNAL_PREREQUISITES,
  });
}

// Data-only verification. This receipt does not load code, establish runtime
// admission, or prove the caller's descriptor is an independently trusted one.
export function verifyForegroundNativeBytes(input) {
  const operation = 'verify_foreground_native_bytes';
  try {
    const values = dataRecord(input, [
      'nativeDescriptor', 'manifestBytes', 'signatureBytes', 'packageBytes', 'trustedBytes', 'addonBytes',
    ]);
    const native = snapshotNativeDescriptor(values.nativeDescriptor);
    const bytes = {
      manifest: snapshotBytes(values.manifestBytes, fileLimits.manifest),
      signature: snapshotBytes(values.signatureBytes, fileLimits.signature),
      package: snapshotBytes(values.packageBytes, fileLimits.package),
      trust: snapshotBytes(values.trustedBytes, fileLimits.trust),
      addon: snapshotBytes(values.addonBytes, fileLimits.addon),
    };
    return verifyByteSnapshots(native, bytes);
  } catch {
    refuse(operation);
  }
}

function samePath(left, right) {
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function currentExecutablePath() {
  if (!compiledRuntime || buildSelection !== true || embeddedDescriptor === null ||
      process.platform !== 'win32' || process.arch !== 'x64' || process.versions.bun !== '1.4.5') refuse();
  const path = realpathSync(process.execPath);
  if (!samePath(path, process.execPath) || basename(path) !== `gjc-remote-${embeddedDescriptor.role}.exe`) refuse();
  return path;
}

function objectFacts(path, kind) {
  const facts = lstatSync(path, { bigint: true });
  if (facts.isSymbolicLink() || (kind === 'file' ? !facts.isFile() : !facts.isDirectory()) ||
      facts.ino <= 0n || !samePath(realpathSync(path), path) ||
      (kind === 'file' && facts.nlink !== 1n)) refuse();
  return facts;
}

export function sameFacts(left, right) {
  return statFields.every((name) => left[name] === right[name]);
}

function assertSnapshots(snapshots) {
  for (const [path, kind, expected] of snapshots) {
    if (!sameFacts(expected, objectFacts(path, kind))) refuse();
  }
}

function rootSnapshots(packageRoot, executablePath) {
  return [
    [executablePath, 'file'],
    [packageRoot, 'directory'],
    [join(packageRoot, 'resources'), 'directory'],
    [join(packageRoot, 'resources', 'native-control'), 'directory'],
    [join(packageRoot, 'resources', 'native-control', 'build'), 'directory'],
    [join(packageRoot, 'resources', 'native-control', 'build', 'Release'), 'directory'],
    [join(packageRoot, 'resources', 'native-control', 'release-keys'), 'directory'],
  ].map(([path, kind]) => [path, kind, objectFacts(path, kind)]);
}

// The earliest packaged entry awaits this BEFORE dynamically importing its app.
// Integrity checks supplement external EXE/ACL admission; they do not attest it.
export async function admitForegroundNative() {
  const operation = 'admit_foreground_native';
  if (arguments.length !== 0) refuse(operation);
  try {
    const executablePath = currentExecutablePath();
    if (admissionPromise === null) {
      admissionPromise = (async () => {
        const receipt = await verifyForegroundPackage({ descriptor: embeddedDescriptor });
        if (currentExecutablePath() !== executablePath ||
            !samePath(receipt.executablePath, executablePath) ||
            !samePath(receipt.packageRoot, dirname(executablePath))) refuse(operation);
        const snapshots = rootSnapshots(dirname(executablePath), executablePath);
        admission = Object.freeze({ executablePath, descriptor: embeddedDescriptor, receipt, snapshots });
        return receipt;
      })();
    }
    const receipt = await admissionPromise;
    if (admission === null || admission.executablePath !== executablePath) refuse(operation);
    assertSnapshots(admission.snapshots);
    return receipt;
  } catch {
    refuse(operation);
  }
}

function readStableBytes(path, maximum, expected) {
  let descriptor;
  try {
    const named = objectFacts(path, 'file');
    if (named.size < 1n || named.size > BigInt(maximum) || named.size !== BigInt(expected.size)) refuse();
    const flags = process.platform === 'win32'
      ? constants.O_RDONLY : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
    descriptor = openSync(path, flags);
    const before = fstatSync(descriptor, { bigint: true });
    if (!before.isFile() || !sameFacts(named, before)) refuse();
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, null);
      if (count === 0) refuse();
      offset += count;
    }
    if (!sameFacts(before, fstatSync(descriptor, { bigint: true })) ||
        !sameFacts(before, objectFacts(path, 'file')) || nativeFingerprint(bytes) !== expected.sha256) refuse();
    return { bytes, snapshot: [path, 'file', before] };
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function loadForegroundVerifiedAddon() {
  if (arguments.length !== 0 || nativeLoadFailed) refuse();
  try {
    const executablePath = currentExecutablePath();
    if (admission === null || admission.descriptor !== embeddedDescriptor ||
        admission.executablePath !== executablePath) refuse();
    assertSnapshots(admission.snapshots);
    const packageRoot = dirname(executablePath);
    const entries = new Map(admission.receipt.inventory.payloadEntries.map((entry) => [entry.path, entry]));
    const files = {};
    for (const [name, relative] of Object.entries(FOREGROUND_NATIVE_PATHS)) {
      const expected = entries.get(relative);
      if (!expected) refuse();
      files[name] = readStableBytes(join(packageRoot, ...relative.split('/')), fileLimits[name], expected);
    }
    verifyByteSnapshots(embeddedDescriptor.native, {
      manifest: files.manifest.bytes,
      signature: files.signature.bytes,
      package: files.package.bytes,
      trust: files.trust.bytes,
      addon: files.addon.bytes,
    });
    const snapshots = [...admission.snapshots, ...Object.values(files).map((file) => file.snapshot)];
    assertSnapshots(snapshots);
    const addon = requireNative(join(packageRoot, ...FOREGROUND_NATIVE_PATHS.addon.split('/')));
    assertSnapshots(snapshots);
    if (addon === null || typeof addon !== 'object') refuse();
    const descriptors = Object.getOwnPropertyDescriptors(addon);
    for (const name of [...capabilities, 'native_control_contract']) {
      if (!descriptors[name] || typeof descriptors[name].value !== 'function') refuse();
    }
    const contract = Reflect.apply(descriptors.native_control_contract.value, addon, []);
    if (!validateNativeAddonContract(contract)) refuse();
    assertSnapshots(snapshots);
    return addon;
  } catch {
    nativeLoadFailed = true;
    refuse();
  }
}
